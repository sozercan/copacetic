package gateway

import (
	"archive/tar"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/docker/cli/cli/config"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/session"
	"github.com/moby/buildkit/session/auth/authprovider"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

// These are single-platform manifests, not floating tags. Only the two inspected
// samples are in scope: their application payloads live entirely under C:\app.
const (
	nanoServer = "mcr.microsoft.com/windows/nanoserver@sha256:e3e07564b77bd69b634da6d3995d9292d7ac83daa082ae6e6db0bc52ce3a93d8"
	unzipTool  = "docker.io/library/busybox@sha256:aa0fa572d0630601cc88d8f42cd617c4703cef2448bef4a1dbfdcd7c64c39e8a"
)

// The checksums pin the official win-x64 ZIPs verified against Microsoft's
// .NET 10.0.12 release metadata. Only the OS revision changes.
type windowsSample struct {
	app      string
	source   string
	archive  string
	checksum digest.Digest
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

	for _, sample := range []windowsSample{
		{
			app:           "dotnetapp",
			source:        "mcr.microsoft.com/dotnet/samples@sha256:2ebd95e625767387aa1daa3360a59f4411ee6d0e77c7c9abc8d1c351a834362a",
			archive:       "https://builds.dotnet.microsoft.com/dotnet/Runtime/10.0.12/dotnet-runtime-10.0.12-win-x64.zip",
			checksum:      "sha256:da3947e6acbb5228e4e987c7585aa40ce2d7000856e3da0804e6ee3771e806dc",
			payloadLayers: []int{5, 7},
		},
		{
			app:           "aspnetapp",
			source:        "mcr.microsoft.com/dotnet/samples@sha256:9256187d94f845c0b6b2cd482528b6bcd3bd384bbcb3d6f5b7ea332d6df52234",
			archive:       "https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/10.0.12/aspnetcore-runtime-10.0.12-win-x64.zip",
			checksum:      "sha256:79935405bea37fe6229c498b43ff9c638b8517b1523a0e4dcc2b494e454d4f9c",
			payloadLayers: []int{5, 7, 10},
		},
	} {
		t.Run(sample.app, func(t *testing.T) {
			tag := repo.Tag(fmt.Sprintf("%s-ltsc2022-%d", sample.app, time.Now().UnixNano()))
			sample.reconstruct(ctx, t, bk, tag)
		})
	}
}

func (s *windowsSample) state() llb.State {
	linux := llb.Platform(specs.Platform{OS: "linux", Architecture: "amd64"})
	archive := llb.HTTP(s.archive, llb.Checksum(s.checksum), llb.Filename("runtime.zip"))
	unpack := llb.Image(unzipTool, linux).Run(
		llb.Args([]string{"/bin/unzip", "/in/runtime.zip", "-d", "/out"}),
		llb.AddMount("/in", archive, llb.Readonly), llb.Network(llb.NetModeNone), linux,
	)
	runtimeFiles := unpack.AddMount("/out", llb.Scratch())

	// Never replay the old setx layer, which also modified Windows system files
	// and registry hives. The only Windows operation is a filesystem copy.
	windows := llb.Platform(specs.Platform{OS: "windows", Architecture: "amd64"})
	source := llb.Image(s.source, windows)
	copyDir := &llb.CopyInfo{CopyDirContentsOnly: true, CreateDestPath: true}
	payload := llb.Copy(runtimeFiles, "/", "/Program Files/dotnet", copyDir).
		Copy(source, "/app", "/app", copyDir)
	return llb.Image(nanoServer, windows).File(payload, windows)
}

func (s *windowsSample) reconstruct(ctx context.Context, t *testing.T, bk *client.Client, tag name.Tag) {
	t.Helper()
	read := func(ref string) (v1.Image, *v1.ConfigFile) {
		t.Helper()
		d, err := name.NewDigest(ref)
		require.NoError(t, err)
		img, err := remote.Image(d, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
		require.NoError(t, err)
		cfg, err := img.ConfigFile()
		require.NoError(t, err)
		return img, cfg
	}
	source, original := read(s.source)
	base, target := read(nanoServer)
	require.Equal(t, "10.0.20348.5622", original.OSVersion)
	require.Equal(t, "10.0.20348.6019", target.OSVersion)
	// Preserve the app's command, user, workdir, ports and healthcheck, not the
	// old build's parent ID. Use process environment instead of a Windows RUN.
	target.Created = v1.Time{Time: time.Now().UTC()}
	target.Config = original.Config
	target.Config.Image = ""
	target.Config.Env = append(target.Config.Env, `DOTNET_ROOT=C:\Program Files\dotnet`, `PATH=C:\Windows\system32;C:\Windows;C:\Program Files\dotnet`)
	cfg, err := json.Marshal(target)
	require.NoError(t, err)
	def, err := s.state().Marshal(ctx)
	require.NoError(t, err)
	auth := authprovider.DockerAuthProviderConfig{AuthConfigProvider: authprovider.LoadAuthConfig(config.LoadDefaultConfigFile(os.Stderr))}
	opt := client.SolveOpt{
		Session: []session.Attachable{authprovider.NewDockerAuthProvider(auth)},
		Exports: []client.ExportEntry{{Type: client.ExporterImage, Attrs: map[string]string{"name": tag.Name(), "push": "true", "store": "false"}}},
	}
	resp, err := bk.Build(ctx, opt, "copa-windows-test", func(ctx context.Context, c gwclient.Client) (*gwclient.Result, error) {
		res, err := c.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB()})
		if err != nil {
			return nil, err
		}
		res.AddMeta(exptypes.ExporterImageConfigKey, cfg)
		return res, nil
	}, nil)
	require.NoError(t, err)
	out := tag.Context().Digest(resp.ExporterResponse[exptypes.ExporterImageDigestKey])
	t.Logf("pushed %s (%s)", tag.Name(), out.Name())
	image, actual := read(out.Name())
	require.Equal(t, &v1.Platform{OS: "windows", Architecture: "amd64", OSVersion: target.OSVersion}, actual.Platform())
	require.Equal(t, target.Config, actual.Config)
	before, err := base.Manifest()
	require.NoError(t, err)
	after, err := image.Manifest()
	require.NoError(t, err)
	require.Len(t, before.Layers, 1)
	require.Len(t, after.Layers, 2)
	require.Equal(t, before.Layers[0].Digest, after.Layers[0].Digest)
	require.Len(t, actual.RootFS.DiffIDs, 2)
	require.Equal(t, target.RootFS.DiffIDs[0], actual.RootFS.DiffIDs[0])
	want := windowsPayload(t, source, s.payloadLayers, false)
	got := windowsPayload(t, image, []int{1}, true)
	require.Contains(t, want, "Files/app/"+s.app+".exe")
	require.Contains(t, want, "Files/Program Files/dotnet/dotnet.exe")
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
		limit := &io.LimitedReader{R: r, N: 256 << 20}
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
		require.True(t, strings.HasPrefix(h.Name, "Files/app/") || strings.HasPrefix(h.Name, "Files/Program Files/dotnet/"), "unexpected path %q", h.Name)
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
