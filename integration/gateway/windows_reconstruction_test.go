package gateway

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/cmd"
	"github.com/project-copacetic/copacetic/pkg/types"
)

type windowsSample struct {
	app     string
	source  string
	release string
	appFile string
	// Zero-based COPY layers in the pinned source, used only as a test oracle.
	payloadLayers []int
}

// TestWindowsReconstruction exercises registry-to-registry image assembly, NOT
// runtime compatibility. Opt in with COPA_BUILDKIT_ADDR (a Linux OCI worker) and
// COPA_WINDOWS_TEST_REPO (a fully qualified repository where the test may push).
func TestWindowsReconstruction(t *testing.T) {
	destination := os.Getenv("COPA_WINDOWS_TEST_REPO")
	if destination == "" {
		t.Skip("set COPA_WINDOWS_TEST_REPO to enable Windows test image pushes")
	}
	require.NotEmpty(t, buildkitAddr, "set COPA_BUILDKIT_ADDR to a Linux BuildKit worker")
	t.Setenv("COPA_EXPERIMENTAL", "1")
	repo, err := name.NewRepository(destination, name.StrictValidation)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	bk, err := testEnv.Client(ctx)
	require.NoError(t, err)
	workers, err := bk.ListWorkers(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, workers)
	for _, worker := range workers {
		require.NotEmpty(t, worker.Platforms)
		for _, platform := range worker.Platforms {
			require.Equal(t, "linux", platform.OS, "this experiment requires a Linux-only builder")
		}
	}

	for _, tc := range []struct{ name, source string }{
		// Windows Exporter 0.32.2 has one Windows image plus an attestation.
		{"hostprocess-index", "ghcr.io/prometheus-community/windows-exporter@sha256:8c6c3ee99fe76a53d5c00834cf6b278daca1011e4de9fe5306b731e51d5f030c"},
		{"hostprocess-v2", "mcr.microsoft.com/oss/v2/kubernetes/windows-host-process-containers-base-image@sha256:ccb070e2abf8be0f599a4062d63a41b3afbbd55068d3f9e6a92aedff47342475"},
	} {
		require.NoError(t, ctx.Err())
		t.Run(tc.name, func(t *testing.T) {
			tag := repo.Tag(fmt.Sprintf("%s-%d", tc.name, time.Now().UnixNano()))
			command := cmd.NewPatchCmd()
			command.SilenceUsage = true
			command.SetArgs([]string{"--image", tc.source, "--tag", tag.Name(), "--push", "--progress", "quiet"})
			require.ErrorContains(t, command.ExecuteContext(ctx), "Windows HostProcess base detected")
			_, err := remote.Head(tag, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
			var registryErr *transport.Error
			require.ErrorAs(t, err, &registryErr)
			require.Equal(t, http.StatusNotFound, registryErr.StatusCode, "must not publish a HostProcess result")
		})
	}

	for _, sample := range []windowsSample{
		{
			app: "dotnetapp", release: "ltsc2022", appFile: "Files/app/dotnetapp.exe",
			source:        "mcr.microsoft.com/dotnet/samples@sha256:2ebd95e625767387aa1daa3360a59f4411ee6d0e77c7c9abc8d1c351a834362a",
			payloadLayers: []int{5, 7},
		},
		{
			app: "aspnetapp", release: "ltsc2022", appFile: "Files/app/aspnetapp.exe",
			source:        "mcr.microsoft.com/dotnet/samples@sha256:9256187d94f845c0b6b2cd482528b6bcd3bd384bbcb3d6f5b7ea332d6df52234",
			payloadLayers: []int{5, 7, 10},
		},
		{
			app: "nats", release: "ltsc2022", appFile: "Files/nats-server.exe",
			source:        "index.docker.io/library/nats@sha256:ad9de8f09f3634777b25adb56728db4ae6804eb3e93cf167d338af2569150272",
			payloadLayers: []int{2, 3},
		},
		{
			app: "orchard", release: "ltsc2025", appFile: "Files/app/OrchardCore.Cms.Web.dll",
			source:        "index.docker.io/orchardproject/orchardcore-cms-windows@sha256:b0fce76f9f73811b4e7eb4fa092ed75df883798d5a7f9fa59b048dab9134f79a",
			payloadLayers: []int{5, 7, 9},
		},
	} {
		require.NoError(t, ctx.Err())
		t.Run(sample.app, func(t *testing.T) {
			tag := repo.Tag(fmt.Sprintf("%s-%s-%d", sample.app, sample.release, time.Now().UnixNano()))
			sample.reconstruct(ctx, t, tag)
		})
	}
}

func (s *windowsSample) reconstruct(ctx context.Context, t *testing.T, tag name.Tag) {
	t.Helper()
	command := cmd.NewPatchCmd()
	command.SetArgs([]string{"--addr", buildkitAddr, "--image", s.source, "--tag", tag.Name(), "--push", "--progress", "quiet"})
	require.NoError(t, command.ExecuteContext(ctx))
	t.Logf("pushed %s", tag.Name())
	read := func(ref string) (v1.Image, *v1.ConfigFile) {
		t.Helper()
		d, err := name.ParseReference(ref)
		require.NoError(t, err)
		img, err := remote.Image(d, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
		require.NoError(t, err)
		cfg, err := img.ConfigFile()
		require.NoError(t, err)
		return img, cfg
	}
	source, original := read(s.source)
	base, target := read("mcr.microsoft.com/windows/nanoserver:" + s.release + "-amd64")
	image, actual := read(tag.Name())
	require.NotEqual(t, original.OSVersion, actual.OSVersion)
	require.Equal(t, target.Platform(), actual.Platform())
	require.Equal(t, original.Config.Entrypoint, actual.Config.Entrypoint)
	require.Equal(t, original.Config.Cmd, actual.Config.Cmd)
	require.Equal(t, original.Config.User, actual.Config.User)
	require.Equal(t, original.Config.WorkingDir, actual.Config.WorkingDir)
	require.Equal(t, original.Config.ExposedPorts, actual.Config.ExposedPorts)
	require.Equal(t, original.Config.Healthcheck, actual.Config.Healthcheck)
	require.Subset(t, actual.Config.Env, original.Config.Env)
	if s.app == "nats" {
		require.Equal(t, original.Config.Env, actual.Config.Env)
	} else {
		require.Contains(t, actual.Config.Env, `DOTNET_ROOT=C:\Program Files\dotnet`)
	}
	require.Equal(t, s.source, actual.Config.Labels[types.AnnotationPatchOriginName])
	before, err := base.Manifest()
	require.NoError(t, err)
	after, err := image.Manifest()
	require.NoError(t, err)
	require.Len(t, before.Layers, 1)
	require.Equal(t, s.source, after.Annotations[types.AnnotationPatchOriginName])
	require.Len(t, after.Layers, 2)
	require.Equal(t, before.Layers[0].Digest, after.Layers[0].Digest)
	require.Len(t, actual.RootFS.DiffIDs, 2)
	require.Equal(t, target.RootFS.DiffIDs[0], actual.RootFS.DiffIDs[0])
	want := windowsPayload(t, source, s.payloadLayers, false)
	got := windowsPayload(t, image, []int{1}, true)
	require.Contains(t, want, s.appFile)
	if s.app == "nats" {
		require.Contains(t, want, "Files/nats-server.conf")
	} else {
		require.Contains(t, want, "Files/Program Files/dotnet/dotnet.exe")
	}
	require.Equal(t, want, got)
	t.Logf("verified %d application and runtime files on %s", len(got), actual.OSVersion)
}

// Stream registry layers, without loading the image or extracting files to disk.
func windowsPayload(t *testing.T, img v1.Image, indices []int, reconstructed bool) map[string]digest.Digest {
	t.Helper()
	layers, err := img.Layers()
	require.NoError(t, err)
	cfg, err := img.ConfigFile()
	require.NoError(t, err)
	require.Len(t, cfg.RootFS.DiffIDs, len(layers))
	files := map[string]digest.Digest{}
	for _, i := range indices {
		require.Less(t, i, len(layers))
		r, err := layers[i].Uncompressed()
		require.NoError(t, err)
		defer r.Close()
		// Bound the decompressed stream, including headers and padding.
		limit := &io.LimitedReader{R: r, N: (512 << 20) + 1}
		diff := digest.Canonical.Digester()
		stream := io.TeeReader(limit, diff.Hash())
		readWindowsFiles(t, tar.NewReader(stream), files, reconstructed)
		_, err = io.Copy(io.Discard, stream)
		require.NoError(t, err)
		require.Positive(t, limit.N)
		require.Equal(t, cfg.RootFS.DiffIDs[i].String(), diff.Digest().String())
	}
	return files
}

func readWindowsFiles(t *testing.T, tr *tar.Reader, files map[string]digest.Digest, reconstructed bool) {
	t.Helper()
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return
		}
		require.NoError(t, err)
		// Original COPY layers contain registry bookkeeping. A reconstructed
		// layer must not carry any of those hives or change Windows itself.
		if !reconstructed && strings.HasPrefix(h.Name, "Hives/") {
			continue
		}
		if h.Typeflag == tar.TypeDir {
			switch strings.TrimSuffix(h.Name, "/") {
			case "Files", "Hives", "Files/Program Files", "Files/Program Files/dotnet", "Files/app":
				continue
			}
		}
		allowed := h.Name == "Files/nats-server.exe" || h.Name == "Files/nats-server.conf" || strings.HasPrefix(h.Name, "Files/app/") || strings.HasPrefix(h.Name, "Files/Program Files/dotnet/")
		require.True(t, allowed, "unexpected path %q", h.Name)
		if h.Typeflag == tar.TypeDir {
			continue
		}
		require.Equal(t, byte(tar.TypeReg), h.Typeflag, h.Name)
		if reconstructed {
			require.NotEmpty(t, h.PAXRecords["MSWINDOWS.rawsd"], h.Name)
		}
		require.NotContains(t, files, h.Name)
		files[h.Name], err = digest.FromReader(tr)
		require.NoError(t, err)
	}
}
