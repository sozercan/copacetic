package patch

import (
	"archive/tar"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/moby/buildkit/solver/pb"
	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	"github.com/project-copacetic/copacetic/pkg/types"
)

func TestWindowsRegistryDispatch(t *testing.T) {
	t.Setenv("DOCKER_HOST", "unix:///nonexistent/docker.sock")
	t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", "")
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	repo, err := name.NewRepository(strings.TrimPrefix(srv.URL, "http://") + "/example/app")
	require.NoError(t, err)
	src := windowsTestImage(t, 999, static.NewLayer([]byte("base"), v1types.OCIUncompressedLayer))
	tag := repo.Tag("windows")
	require.NoError(t, remote.Write(tag, src.image))
	opts := &types.Options{Image: tag.Name(), PkgTypes: "os"}
	t.Setenv("COPA_EXPERIMENTAL", "")
	require.ErrorContains(t, patchWithContext(t.Context(), opts), "COPA_EXPERIMENTAL=1")
	t.Setenv("COPA_EXPERIMENTAL", "1")
	require.ErrorContains(t, patchWithContext(t.Context(), opts), "requires --push")
	opts.Push = true
	opts.Platforms = []string{"linux/amd64"}
	require.ErrorContains(t, patchWithContext(t.Context(), opts), "only --platform windows/amd64")

	// A one-child index looks like a single platform but is not a standalone
	// manifest. It must never be replaced by its child.
	index := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: src.image, Descriptor: v1.Descriptor{Platform: src.config.Platform()}})
	require.NoError(t, remote.WriteIndex(repo.Tag("index"), index))
	opts.Image = repo.Tag("index").Name()
	opts.Platforms = nil
	require.ErrorContains(t, patchWithContext(t.Context(), opts), "child digest")
}

func TestWindowsHostProcessBase(t *testing.T) {
	src := windowsTestImage(t, 999, static.NewLayer([]byte("not a Microsoft base"), v1types.OCIUncompressedLayer), windowsTestAppLayer(t))
	cfg := src.config.DeepCopy()
	cfg.OSVersion = ""
	cfg.Config.Entrypoint = []string{"windows_exporter.exe"}
	cfg.Config.Labels = map[string]string{"org.opencontainers.image.base.name": "mcr.microsoft.com/oss/kubernetes/windows-host-process-containers-base-image:v1.0.0"}
	require.False(t, isHostProcessCandidate(cfg), "neither missing os.version, image labels nor the executable identify a base")
	unknown, err := mutate.ConfigFile(src.image, cfg)
	require.NoError(t, err)
	_, err = windowsImageFromManifest(src.ref, unknown)
	require.ErrorContains(t, err, "expected windows/amd64 LTSC")

	for _, pin := range []string{
		"sha256:cbc4a3699674b610fab016be86692d5538ea23f18436375ec6cb9f5fa9a621a4",
		"sha256:f2784c8bc8525977aef9b6cd74e9a899274db7d82cd4b028e0ae049270927585",
		"sha256:e84a318b09341d5dc05147720cf05a3b511c884e319180c3202e0a2234a62388",
	} {
		base, err := v1.NewHash(pin)
		require.NoError(t, err)
		candidate := cfg.DeepCopy()
		candidate.RootFS.DiffIDs[1] = base
		require.False(t, isHostProcessCandidate(candidate), "only the first layer can be the base")
		candidate.RootFS.DiffIDs[0] = base
		require.True(t, isHostProcessCandidate(candidate))
		forged, err := mutate.ConfigFile(src.image, candidate)
		require.NoError(t, err)
		_, err = windowsImageFromManifest(src.ref, forged)
		require.ErrorContains(t, err, "unexpected Windows layer DiffID")
		require.NotErrorIs(t, err, errWindowsHostProcess)
		candidate.OSVersion = src.config.OSVersion
		require.True(t, isHostProcessCandidate(candidate), "version metadata cannot override the verified base")
		candidate.OS = "linux"
		require.False(t, isHostProcessCandidate(candidate))
	}
}

func TestWindowsDestination(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*types.Options)
		want string
	}{
		{"push required", func(o *types.Options) { o.Push = false }, "requires --push"},
		{"index selection", func(o *types.Options) { o.Platforms = []string{"windows/amd64", "linux/amd64"} }, "only --platform"},
		{"linux", func(o *types.Options) { o.Platforms = []string{"linux/amd64"} }, "only --platform"},
		{"no VEX", func(o *types.Options) { o.Output = "output.vex" }, "VEX"},
		{"no report", func(o *types.Options) { o.Report = "report.json" }, "reports"},
		{"no ignored errors", func(o *types.Options) { o.IgnoreError = true }, "ignore-errors"},
		{"no OCI", func(o *types.Options) { o.InputOCILayout = "input" }, "registry"},
		{"no libraries", func(o *types.Options) { o.PkgTypes = "os,library" }, "only OS"},
		{"scanner override", func(o *types.Options) { o.Scanner = "custom" }, "scanner"},
		{"compression", func(o *types.Options) { o.Compression = "gzip" }, "compression"},
		{"same tag", func(o *types.Options) { o.PatchedTag = "v1" }, "different output"},
		{"digest destination", func(o *types.Options) { o.PatchedTag = "registry.example/app@sha256:123" }, "tagged destination"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := &types.Options{Image: "registry.example/app:v1", Push: true}
			tc.set(opts)
			_, err := windowsDestination(opts)
			require.ErrorContains(t, err, tc.want)
		})
	}
	opts := &types.Options{Image: "registry.example/app:v1", Push: true, Suffix: "serviced"}
	tag, err := windowsDestination(opts)
	require.NoError(t, err)
	require.Equal(t, "registry.example/app:v1-serviced", tag.Name())
	t.Setenv("EXPERIMENTAL_BUILDKIT_SOURCE_POLICY", t.TempDir()+"/missing")
	require.ErrorContains(t, patchWithContext(t.Context(), opts), "source policy")
}

func TestWindowsRevision(t *testing.T) {
	cfg := &v1.ConfigFile{OS: "windows", Architecture: "amd64", OSVersion: "10.0.20348.999"}
	rev, err := parseWindowsVersion(cfg)
	require.NoError(t, err)
	require.Equal(t, windowsVersion{ltsc: "ltsc2022", revision: 999}, rev)
	cfg.OSVersion = "10.0.26100.33438"
	rev, err = parseWindowsVersion(cfg)
	require.NoError(t, err)
	require.Equal(t, windowsVersion{ltsc: "ltsc2025", revision: 33438}, rev)
	for _, v := range []string{"10.0.20348", "10.0.17763.1234", "10.0.20348.-1", "10.0.20348.01", "10.0.20348.1/2", "10.0.20348.10000000000"} {
		cfg.OSVersion = v
		_, err = parseWindowsVersion(cfg)
		require.Error(t, err)
	}
	cfg.OSVersion = "10.0.20348.1000"
	cfg.OSFeatures = []string{"win32k"}
	_, err = parseWindowsVersion(cfg)
	require.NoError(t, err)
	cfg.OSFeatures = []string{"win32k", "other"}
	_, err = parseWindowsVersion(cfg)
	require.Error(t, err)
	cfg.OSFeatures = nil
	cfg.Architecture = "arm64"
	_, err = parseWindowsVersion(cfg)
	require.Error(t, err)
	cfg.Architecture = "amd64"
	cfg.OS = "linux"
	_, err = parseWindowsVersion(cfg)
	require.Error(t, err)
}

func TestWindowsParent(t *testing.T) {
	cfg := &v1.ConfigFile{OSVersion: "10.0.20348.1234", Config: v1.Config{WorkingDir: `C:\app`}}
	rt, err := windowsRuntimeFromConfig(cfg)
	require.NoError(t, err)
	require.Nil(t, rt)
	src := &windowsImage{config: cfg, version: windowsVersion{ltsc: "ltsc2022", revision: 1234}}
	require.Equal(t, "mcr.microsoft.com/windows/nanoserver:10.0.20348.1234-amd64", windowsFamilies[0].parentRef(src, rt))
	cfg.Config.WorkingDir = `\app`
	cfg.Config.Env = []string{"DOTNET_VERSION=10.0.12"}
	rt, err = windowsRuntimeFromConfig(cfg)
	require.NoError(t, err)
	require.False(t, rt.aspnet)
	require.Equal(t, "mcr.microsoft.com/dotnet/runtime:10.0.12-nanoserver-ltsc2022", windowsFamilies[0].parentRef(src, rt))
	cfg.Config.Env = append(cfg.Config.Env, "ASPNET_VERSION=10.0.12")
	rt, err = windowsRuntimeFromConfig(cfg)
	require.NoError(t, err)
	require.True(t, rt.aspnet)
	require.Equal(t, "mcr.microsoft.com/dotnet/aspnet:10.0.12-windowsservercore-ltsc2022", windowsFamilies[1].parentRef(src, rt))
	for _, env := range [][]string{
		{"DOTNET_VERSION=10.0.12", "ASPNET_VERSION=10.0.11"},
		{"ASPNET_VERSION=10.0.1"},
		{"DOTNET_VERSION=10.0.12", "Path=C:"},
		{"DOTNET_VERSION=10.0.3", "dotnet_version=10.0.3"},
		{"DOTNET_VERSION=9.0.1"},
		{"DOTNET_VERSION=10.0.12/x"},
	} {
		cfg.Config.Env = env
		_, err := windowsRuntimeFromConfig(cfg)
		require.Error(t, err)
	}
	cfg.Config = v1.Config{WorkingDir: `C:\Windows`}
	_, err = windowsLayout(&cfg.Config, false)
	require.ErrorContains(t, err, "WORKDIR")
}

func TestWindowsReleaseSelection(t *testing.T) {
	const url = "https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/10.0.12/aspnetcore-runtime-10.0.12-win-x64.zip"
	hash := strings.Repeat("ab", 64)
	feed := fmt.Sprintf(`{"releases":[{"aspnetcore-runtime":{"version":"10.0.12","files":[{"name":"aspnetcore-runtime-win-x64.zip","rid":"win-x64","url":%q,"hash":%q}]}}]}`, url, hash)
	r := &windowsRuntime{version: "10.0.12", aspnet: true}
	require.NoError(t, r.selectArchive(strings.NewReader(feed)))
	require.Equal(t, url, r.archive)
	require.Equal(t, hash, r.checksum)
	for _, bad := range []string{
		strings.ReplaceAll(feed, hash, "oops"),
		strings.ReplaceAll(feed, url, "https://example.org/other.zip"),
		strings.ReplaceAll(feed, "10.0.12", "10.0.13"),
		strings.ReplaceAll(feed, "win-x64", "win-arm64"),
	} {
		require.Error(t, r.selectArchive(strings.NewReader(bad)))
	}
}

// Default file security descriptor emitted by BuildKit's Windows differ.
const windowsDefaultFileSD = `AQAEgBQAAAAkAAAAAAAAADAAAAABAgAAAAAABSAAAAAgAgAAAQEAAAAAAAUSAAAAAgBMAAMAAAAAABgA/wEfAAECAAAAAAAFIAAAACACAAAAABQA/wEfAAEBAAAAAAAFEgAAAAAAGACpABIAAQIAAAAAAAUgAAAAIQIAAA==`

func windowsTestHeader(name string) *tar.Header {
	return &tar.Header{Name: name, Typeflag: tar.TypeReg, Size: 3, PAXRecords: map[string]string{"MSWINDOWS.rawsd": windowsDefaultFileSD, "MSWINDOWS.fileattr": "32"}}
}

func TestWindowsAppFiles(t *testing.T) {
	layout := windowsAppLayout{dir: "Files/app"}
	files := &windowsFiles{}
	h := windowsTestHeader("Files/app/foo.exe")
	require.NoError(t, files.add(h, strings.NewReader("app"), appLayer, layout))
	require.Equal(t, digest.FromString("app"), files.entries["FILES/APP/FOO.EXE"].hash)
	for _, p := range []string{
		"Files/app/FOO.EXE", "Files/app/../Windows/foo", "Files/app/x:stream", "Files/app/.wh.config",
		`Files/app/dir\file`, "Files/app/trailing.", "Files/Program Files/dotnet/dotnet.exe", "Files/Windows/System32/file", "Hives/System_Delta", "UtilityVM/x",
	} {
		require.Error(t, files.add(windowsTestHeader(p), strings.NewReader("app"), appLayer, layout), p)
	}
	require.Error(t, files.add(windowsTestHeader("Files/app/"+strings.Repeat("a", maxWindowsPath)), strings.NewReader("app"), appLayer, layout))
	require.Contains(t, files.entries, "FILES/APP")
	h = windowsTestHeader("Files/app/sparse.dat")
	h.PAXRecords["GNU.sparse.map"] = "0,1"
	require.ErrorContains(t, files.add(h, nil, appLayer, layout), "sparse")
	h = windowsTestHeader("Files/app/new.exe")
	h.PAXRecords["MSWINDOWS.rawsd"] = "custom"
	require.ErrorContains(t, files.add(h, strings.NewReader("app"), appLayer, layout), "ACL")
	h.Typeflag = tar.TypeSymlink
	require.ErrorContains(t, files.add(h, nil, appLayer, layout), "links")
	h = windowsTestHeader("Hives/System_Delta")
	h.Size = 8192
	require.ErrorContains(t, files.add(h, bytes.NewReader(make([]byte, 8192)), appLayer, layout), "registry")
	require.Error(t, files.add(h, nil, outputLayer, layout))
}

// The fixture records only nonzero 32-byte blocks (offset: hex) of the two
// COPY hive layouts from Microsoft's .NET 10.0.12 Server Core 2025 runtime,
// layer sha256:a8d8dbd29dadce5d8285b6f3586b7574e9cff84216892752c2c2957ec54e5cb4.
func TestWindowsCopyHiveLayouts(t *testing.T) {
	data, err := os.ReadFile("testdata/windows-copy-hives.json")
	require.NoError(t, err)
	var fixture map[string]map[int]string
	require.NoError(t, json.Unmarshal(data, &fixture))
	for _, tc := range []struct {
		name           string
		times, content []int
	}{
		{"Hives/Software_Delta", []int{512, 4136}, []int{4208}},
		{"Hives/System_Delta", []int{512, 4136, 4408, 4520, 4624}, []int{4480, 4740, 4752}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hive := make([]byte, 8192)
			for off, s := range fixture[tc.name] {
				b, err := hex.DecodeString(s)
				require.NoError(t, err)
				copy(hive[off:], b)
			}
			check := func() error { return checkWindowsHive(tc.name, int64(len(hive)), bytes.NewReader(hive)) }
			require.NoError(t, check())
			for _, off := range tc.times {
				for i := off; i < off+8; i++ {
					hive[i] ^= 0xff
				}
				require.NoError(t, check(), "timestamp at %d", off)
				for _, idx := range []int{off - 1, off + 8} {
					hive[idx] ^= 1
					require.Error(t, check(), "timestamp boundary %d", idx)
					hive[idx] ^= 1
				}
			}
			for _, idx := range tc.content {
				hive[idx] ^= 1
				require.Error(t, check(), "key or value byte %d", idx)
				hive[idx] ^= 1
			}
		})
	}
}

func windowsTestImage(t *testing.T, rev int, layers ...v1.Layer) *windowsImage {
	t.Helper()
	return windowsTestRelease(t, 20348, rev, layers...)
}

func windowsTestRelease(t *testing.T, build, rev int, layers ...v1.Layer) *windowsImage {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, layers...)
	require.NoError(t, err)
	cfg, err := img.ConfigFile()
	require.NoError(t, err)
	cfg.OS, cfg.Architecture, cfg.OSVersion = "windows", "amd64", fmt.Sprintf("10.0.%d.%d", build, rev)
	cfg.Config = v1.Config{WorkingDir: `C:\app`, Entrypoint: []string{"foo.exe"}, User: "ContainerUser"}
	img, err = mutate.ConfigFile(img, cfg)
	require.NoError(t, err)
	m, err := img.Manifest()
	require.NoError(t, err)
	d, err := img.Digest()
	require.NoError(t, err)
	ref, err := name.NewDigest("registry.example/app@" + d.String())
	require.NoError(t, err)
	version, err := parseWindowsVersion(cfg)
	require.NoError(t, err)
	return &windowsImage{ref: ref, config: cfg, image: img, manifest: m, version: version}
}

func windowsTestAppLayer(t *testing.T) v1.Layer {
	t.Helper()
	return windowsTestFileLayer(t, "Files/app/foo.exe")
}

func windowsTestFileLayer(t *testing.T, name string) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	require.NoError(t, tw.WriteHeader(windowsTestHeader(name)))
	_, err := tw.Write([]byte("app"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	return static.NewLayer(buf.Bytes(), v1types.OCIUncompressedLayer)
}

func TestWindowsNativeReconstruction(t *testing.T) {
	family := windowsFamilies[0]
	old := static.NewLayer([]byte("old"), v1types.OCIUncompressedLayer)
	newBase := static.NewLayer([]byte("new"), v1types.OCIUncompressedLayer)
	app := windowsTestAppLayer(t)
	parent := windowsTestImage(t, 999, old)
	src := windowsTestImage(t, 999, old, app)
	base := windowsTestImage(t, 1000, newBase)
	_, err := prepareWindows(t.Context(), src, parent, parent, family, nil)
	require.ErrorIs(t, err, types.ErrNoUpdatesFound)
	_, err = prepareWindows(t.Context(), src, windowsTestImage(t, 998, old), parent, family, nil)
	require.ErrorContains(t, err, "cannot service")
	forged := windowsTestImage(t, 999, newBase, app)
	forged.config.RootFS.DiffIDs[0] = parent.config.RootFS.DiffIDs[0]
	require.ErrorContains(t, verifyWindowsParent(forged, parent, family), "DiffID")
	p, err := prepareWindows(t.Context(), src, base, parent, family, nil)
	require.NoError(t, err)
	config, err := p.exportConfig()
	require.NoError(t, err)
	var parsed v1.ConfigFile
	require.NoError(t, json.Unmarshal(config, &parsed))
	require.Equal(t, src.config.Config.Entrypoint, parsed.Config.Entrypoint)
	require.Equal(t, base.config.OSVersion, parsed.OSVersion)
	require.Equal(t, src.ref.DigestStr(), parsed.Config.Labels[types.AnnotationPatchOriginDigest])
	require.Empty(t, src.config.Config.Labels)
	result := windowsTestImage(t, 1000, newBase, app)
	result.config.Config = parsed.Config
	result.image, err = mutate.ConfigFile(result.image, result.config)
	require.NoError(t, err)
	result.manifest.Annotations = p.origin
	require.NoError(t, p.verify(result))
	require.NoError(t, p.payload.record("Files/app/empty", ""))
	require.ErrorContains(t, p.verify(result), "files changed")
	result.config.RootFS.DiffIDs[1] = parent.config.RootFS.DiffIDs[0]
	require.ErrorContains(t, p.verify(result), "DiffID")
	for _, withRuntime := range []bool{false, true} {
		if withRuntime {
			p.runtime = &windowsRuntime{archive: "https://example.com/file.zip", checksum: strings.Repeat("a", 128)}
		}
		def, err := p.state().Marshal(t.Context())
		require.NoError(t, err)
		execs := 0
		for _, raw := range def.Def {
			var op pb.Op
			require.NoError(t, op.UnmarshalVT(raw))
			if exec := op.GetExec(); exec != nil {
				execs++
				require.Equal(t, "linux", op.Platform.OS)
				require.Equal(t, pb.NetMode_NONE, exec.Network)
				require.Contains(t, exec.Meta.Args[2], "sha512sum -c")
			}
		}
		if withRuntime {
			require.Equal(t, 1, execs)
		} else {
			require.Zero(t, execs)
		}
	}
}

func TestWindowsSettings(t *testing.T) {
	expected := []byte(`{"config":{"Healthcheck":{"StartInterval":42},"User":"ContainerUser"}}`)
	require.NoError(t, verifyWindowsSettings(expected, []byte(`{"config":{"User":"ContainerUser","Healthcheck":{"StartInterval":42}}}`)))
	require.Error(t, verifyWindowsSettings(expected, []byte(`{"config":{"User":"ContainerUser","Healthcheck":{}}}`)))
}

func TestWindowsTagRejectsIndex(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			return
		}
		if strings.HasSuffix(r.URL.Path, "/missing") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", string(v1types.OCIImageIndex))
		_, _ = w.Write([]byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`))
	}))
	defer srv.Close()
	repo, err := name.NewRepository(strings.TrimPrefix(srv.URL, "http://") + "/example/app")
	require.NoError(t, err)
	require.ErrorContains(t, checkWindowsTag(t.Context(), repo.Tag("release")), "refusing to replace")
	require.NoError(t, checkWindowsTag(t.Context(), repo.Tag("missing")))
}
