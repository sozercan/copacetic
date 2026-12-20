package patch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/moby/buildkit/client"
	"github.com/moby/buildkit/client/llb"
	"github.com/moby/buildkit/exporter/containerimage/exptypes"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/errgroup"

	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

const (
	windowsOS       = "windows"
	windowsArch     = "amd64"
	windowsPlatform = windowsOS + "/" + windowsArch
)

var (
	errWindowsSingleManifest = errors.New("expected a single Windows registry manifest, not a local image or index; use the windows/amd64 child digest")
	errWindowsHostProcess    = errors.New("dedicated Windows HostProcess base detected: no container OS to patch; apply Windows updates to the host instead")
)

// Windows has no in-container OS package update operation. This path is
// deliberately separate from Linux discovery and never flattens an index.
func windowsDestination(opts *types.Options) (name.Tag, error) {
	switch {
	case opts.Image == "" || opts.ConfigFile != "" || opts.ChartName != "" || opts.InputOCILayout != "" || opts.OCISource != nil:
		return name.Tag{}, errors.New("experimental Windows reconstruction requires a single registry --image")
	case !opts.Push || opts.Loader != "" || opts.OCIDir != "":
		return name.Tag{}, errors.New("experimental Windows reconstruction requires --push and does not support --loader or --oci-dir")
	case len(opts.Platforms) > 0 && (len(opts.Platforms) != 1 || opts.Platforms[0] != windowsPlatform):
		return name.Tag{}, errors.New("experimental Windows reconstruction supports only --platform windows/amd64")
	case opts.Report != "" || opts.Output != "" || opts.IgnoreError || opts.ExitOnEOL || opts.ChiselRelease != "":
		return name.Tag{}, errors.New("experimental Windows reconstruction does not support reports, VEX, --ignore-errors, --exit-on-eol or --chisel-release")
	case (opts.PkgTypes != "" && opts.PkgTypes != utils.PkgTypeOS) || opts.LibraryPatchLevel != "" || opts.ToolchainPatchLevel != "" || opts.GoVCSURL != "":
		return name.Tag{}, errors.New("experimental Windows reconstruction supports only OS servicing; library and toolchain updates are not supported")
	case opts.WorkingFolder != "" || opts.EOLAPIBaseURL != "" || opts.ForceCompression || (opts.Compression != "" && opts.Compression != DefaultLocalExportCompression):
		return name.Tag{}, errors.New("experimental Windows reconstruction does not support working folders, EOL overrides or export compression options")
	case (opts.Scanner != "" && opts.Scanner != "trivy") || (opts.Format != "" && opts.Format != "openvex"):
		return name.Tag{}, errors.New("experimental Windows reconstruction does not support scanner or VEX format overrides")
	case strings.Contains(opts.PatchedTag, "@"):
		return name.Tag{}, errors.New("experimental Windows reconstruction requires a tagged destination, not a digest")
	}
	input, repo, tag, err := resolvePatchNames(opts)
	if err != nil {
		return name.Tag{}, err
	}
	out, err := name.NewTag(repo+":"+tag, name.StrictValidation)
	if err != nil {
		return name.Tag{}, fmt.Errorf("invalid Windows output tag: %w", err)
	}
	ref, err := name.ParseReference(reference.TagNameOnly(input).String())
	if err != nil {
		return name.Tag{}, err
	}
	if ref.Name() == out.Name() || strings.SplitN(input.String(), "@", 2)[0] == repo+":"+tag {
		return name.Tag{}, errors.New("use a different output tag for Windows reconstruction")
	}
	return out, nil
}

type windowsImage struct {
	ref      name.Digest
	image    v1.Image
	manifest *v1.Manifest
	config   *v1.ConfigFile
	version  windowsVersion
}

type windowsVersion struct {
	ltsc     string
	revision uint32
}

func parseWindowsVersion(cfg *v1.ConfigFile) (windowsVersion, error) {
	build, revision, _ := strings.Cut(strings.TrimPrefix(cfg.OSVersion, "10.0."), ".")
	var ltsc string
	switch build {
	case "20348":
		ltsc = "ltsc2022"
	case "26100":
		ltsc = "ltsc2025"
	}
	rev, err := strconv.ParseUint(revision, 10, 32)
	if ltsc == "" || err != nil || cfg.OSVersion != "10.0."+build+"."+strconv.FormatUint(rev, 10) ||
		cfg.Architecture != windowsArch || cfg.OS != windowsOS || cfg.Variant != "" || (len(cfg.OSFeatures) != 0 && !slices.Equal(cfg.OSFeatures, []string{"win32k"})) {
		return windowsVersion{}, fmt.Errorf("expected windows/amd64 LTSC 2022 or 2025, got %s/%s %q features %v", cfg.OS, cfg.Architecture, cfg.OSVersion, cfg.OSFeatures)
	}
	return windowsVersion{ltsc: ltsc, revision: uint32(rev)}, nil
}

func readWindowsImage(ctx context.Context, locator string) (*windowsImage, error) {
	ref, err := name.ParseReference(locator)
	if err != nil {
		return nil, err
	}
	desc, err := remote.Get(ref, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err != nil {
		return nil, fmt.Errorf("resolve registry image %s: %w", ref, err)
	}
	if !desc.MediaType.IsImage() {
		return nil, fmt.Errorf("%s is not a single image manifest; select the windows/amd64 child by digest", ref)
	}
	img, err := desc.Image()
	if err != nil {
		return nil, err
	}
	return windowsImageFromManifest(ref, img)
}

func windowsImageFromManifest(ref name.Reference, img v1.Image) (*windowsImage, error) {
	dgst, err := img.Digest()
	if err != nil {
		return nil, err
	}
	m, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	if m.Subject != nil || m.ArtifactType != "" || !m.Config.MediaType.IsConfig() || m.Config.Size <= 0 || m.Config.Size > 4<<20 || len(m.Layers) == 0 || len(m.Layers) > 128 {
		return nil, fmt.Errorf("unsupported Windows manifest for %s", ref)
	}
	for _, layer := range m.Layers {
		if !layer.MediaType.IsLayer() || !layer.MediaType.IsDistributable() || len(layer.URLs) > 0 || layer.Size <= 0 {
			return nil, fmt.Errorf("unsupported or foreign Windows layer %s", layer.Digest)
		}
	}
	raw, err := img.RawConfigFile()
	if err != nil {
		return nil, err
	}
	if err := validateWindowsConfigKeys(raw, true); err != nil {
		return nil, fmt.Errorf("validate Windows configuration for %s: %w", ref, err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return nil, err
	}
	if cfg.RootFS.Type != "layers" || len(cfg.RootFS.DiffIDs) != len(m.Layers) {
		return nil, fmt.Errorf("inconsistent rootfs for %s", ref)
	}
	win := &windowsImage{ref: ref.Context().Digest(dgst.String()), image: img, manifest: m, config: cfg}
	if isHostProcessCandidate(cfg) {
		// Verify the actual uncompressed base, including when a builder
		// recompressed it. A config's claimed DiffID alone is not evidence.
		const limit = 1 << 20 // Cap both the transport and uncompressed base sizes.
		if m.Layers[0].Size > limit {
			return nil, errors.New("claimed Windows base layer exceeds the 1 MiB verification limit")
		}
		if err := checkWindowsLayer(win, 0, limit, nil); err != nil {
			return nil, fmt.Errorf("verify Windows base layer: %w", err)
		}
		return nil, errWindowsHostProcess
	}
	win.version, err = parseWindowsVersion(cfg)
	if err != nil {
		return nil, err
	}
	return win, nil
}

// First-layer DiffIDs of Microsoft's windows-host-process-containers-base-image
// under mcr.microsoft.com/oss/kubernetes and mcr.microsoft.com/oss/v2/kubernetes.
// Neither os.version nor a pod's isolation mode identifies the image's base.
func isHostProcessCandidate(cfg *v1.ConfigFile) bool {
	if cfg.OS != windowsOS || cfg.Architecture != windowsArch || len(cfg.RootFS.DiffIDs) == 0 {
		return false
	}
	switch cfg.RootFS.DiffIDs[0].String() {
	case "sha256:cbc4a3699674b610fab016be86692d5538ea23f18436375ec6cb9f5fa9a621a4", // v0.1.0
		"sha256:f2784c8bc8525977aef9b6cd74e9a899274db7d82cd4b028e0ae049270927585", // v1.0.0
		"sha256:e84a318b09341d5dc05147720cf05a3b511c884e319180c3202e0a2234a62388": // 2.0.0
		return true
	}
	return false
}

// A single Windows platform may be accompanied by attestations. Inspect its
// pinned child only to diagnose a HostProcess base, never to flatten the index.
func windowsIndexError(ctx context.Context, ref name.Reference, index *v1.IndexManifest) error {
	for _, child := range index.Manifests {
		p := child.Platform
		if p == nil || p.OS != windowsOS || p.Architecture != windowsArch || !child.MediaType.IsImage() {
			continue
		}
		_, err := readWindowsImage(ctx, ref.Context().Digest(child.Digest.String()).Name())
		if errors.Is(err, errWindowsHostProcess) {
			return err
		}
		if err != nil {
			return fmt.Errorf("%w: %w", errWindowsSingleManifest, err)
		}
		break
	}
	return errWindowsSingleManifest
}

func reconstructWindows(ctx context.Context, opts *types.Options, source *buildkit.RegistrySnapshot) error {
	// A conversion of an already checked image or runtime would invalidate
	// the inspection. Don't bypass policy on registry reads outside BuildKit.
	policy, err := readSourcePolicy()
	if err != nil {
		return err
	}
	if policy != nil {
		return errors.New("experimental Windows reconstruction does not support BuildKit source policies")
	}
	ref, err := name.ParseReference(opts.Image)
	if err != nil {
		return err
	}
	if source.Index != nil {
		return windowsIndexError(ctx, ref, source.Index)
	}
	src, err := windowsImageFromManifest(ref, source.Image)
	if err != nil {
		return err
	}
	out, err := windowsDestination(opts)
	if err != nil {
		return err
	}
	if _, patched := src.manifest.Annotations[copaPatchedAnnotation]; patched {
		return errors.New("reconstruct from the original Windows image, not a previous Copa output")
	}
	plan, err := planWindows(ctx, src)
	if err != nil {
		return err
	}
	annotations := maps.Clone(src.manifest.Annotations)
	delete(annotations, specs.AnnotationBaseImageName)
	delete(annotations, specs.AnnotationBaseImageDigest)
	build, err := createBuildConfig(out.Name(), true, true, nil, annotations, out.TagStr(), "", false)
	if err != nil {
		return err
	}
	if build.SolveOpt.SourcePolicy != nil {
		return errors.New("source policy changed during Windows inspection")
	}
	// Publish by digest first. Do not move the requested tag until the actual
	// exported Windows layer and runtime configuration have passed verification.
	build.SolveOpt.FrontendAttrs = map[string]string{"platform": windowsPlatform}
	attrs := build.SolveOpt.Exports[0].Attrs
	attrs["name"], attrs["push-by-digest"], attrs["store"] = out.Context().Name(), attrValueTrue, "false"
	bk, err := bkNewClient(ctx, buildkit.Opts{Addr: opts.BkAddr, CACertPath: opts.BkCACertPath, CertPath: opts.BkCertPath, KeyPath: opts.BkKeyPath})
	if err != nil {
		return err
	}
	defer bk.Close()
	ch := make(chan *client.SolveStatus, 128)
	group, buildCtx := errgroup.WithContext(ctx)
	common.DisplayProgress(buildCtx, group, ch, opts.Progress)
	var resp *client.SolveResponse
	group.Go(func() error {
		var buildErr error
		resp, buildErr = bk.Build(buildCtx, build.SolveOpt, copaProduct, plan.solve, ch)
		return buildErr
	})
	if err := group.Wait(); err != nil {
		return fmt.Errorf("reconstruct Windows image: %w", err)
	}
	dgst, err := digest.Parse(resp.ExporterResponse[exptypes.ExporterImageDigestKey])
	if err != nil {
		return fmt.Errorf("invalid BuildKit Windows result digest: %w", err)
	}
	result, err := readWindowsImage(ctx, out.Context().Digest(dgst.String()).Name())
	if err != nil {
		return err
	}
	if err := plan.verify(result); err != nil {
		return fmt.Errorf("refusing to tag reconstructed Windows image: %w", err)
	}
	if err := checkWindowsTag(ctx, out); err != nil {
		return err
	}
	if err := remote.Tag(out, result.image, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain)); err != nil {
		return fmt.Errorf("tag verified Windows image: %w", err)
	}
	log.Infof("Reconstructed Windows image: %s (%s). Validate application behavior on a Windows host.", out, dgst)
	return nil
}

// A source child digest may belong to an index at the requested tag. Check
// immediately before publishing so we do not replace that index and its siblings.
func checkWindowsTag(ctx context.Context, out name.Tag) error {
	desc, err := remote.Get(out, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err != nil {
		var registryErr *transport.Error
		if errors.As(err, &registryErr) && registryErr.StatusCode == http.StatusNotFound {
			return nil
		}
		return fmt.Errorf("check Windows destination %s: %w", out, err)
	}
	if !desc.MediaType.IsImage() {
		return fmt.Errorf("refusing to replace an index or artifact at %s with a single Windows image", out)
	}
	return nil
}

type windowsPlan struct {
	layout       windowsAppLayout
	appPaths     []string
	parentLayers int
	base         *windowsImage
	source       *windowsImage
	config       *v1.ConfigFile
	payload      *windowsFiles
	runtime      *windowsRuntime
	origin       map[string]string
}

// Nano Server and Server Core have the same build and revision numbers.
// Identify the family from the entire historical parent, never from a label,
// Windows feature flag or the number of layers in the application image.
type windowsFamily struct {
	repository   string
	dotnetFlavor string
	osLayers     int
	runtimeCopy  int
	dotnetPath   string
}

var windowsFamilies = [...]windowsFamily{
	{
		repository:   "mcr.microsoft.com/windows/nanoserver",
		dotnetFlavor: "nanoserver",
		osLayers:     1,
		runtimeCopy:  5,
		dotnetPath:   `C:\Windows\system32;C:\Windows;C:\Program Files\dotnet`,
	},
	{
		repository:   "mcr.microsoft.com/windows/servercore",
		dotnetFlavor: "windowsservercore",
		osLayers:     2,
		runtimeCopy:  4,
		dotnetPath:   `C:\Windows\system32;C:\Windows;C:\Windows\System32\Wbem;C:\Windows\System32\WindowsPowerShell\v1.0\;C:\Windows\System32\OpenSSH\;C:\Program Files\dotnet`,
	},
}

func (f windowsFamily) target(ltsc string) string { return f.repository + ":" + ltsc + "-amd64" }

func (f windowsFamily) parentRef(src *windowsImage, runtime *windowsRuntime) string {
	if runtime == nil {
		return f.repository + ":" + src.config.OSVersion + "-amd64"
	}
	product := "runtime"
	if runtime.aspnet {
		product = "aspnet"
	}
	return "mcr.microsoft.com/dotnet/" + product + ":" + runtime.version + "-" + f.dotnetFlavor + "-" + src.version.ltsc
}

func planWindows(ctx context.Context, src *windowsImage) (*windowsPlan, error) {
	runtime, err := windowsRuntimeFromConfig(src.config)
	if err != nil {
		return nil, err
	}
	family, parent, err := matchWindowsParent(ctx, src, runtime, readWindowsImage)
	if err != nil {
		return nil, err
	}
	base, err := readWindowsImage(ctx, family.target(src.version.ltsc))
	if err != nil {
		return nil, err
	}
	log.Infof("Inspecting %s for %s reconstruction: %s -> %s", src.ref, family.repository, src.config.OSVersion, base.config.OSVersion)
	return prepareWindows(ctx, src, base, parent, family, runtime)
}

func matchWindowsParent(
	ctx context.Context, src *windowsImage, runtime *windowsRuntime, read func(context.Context, string) (*windowsImage, error),
) (windowsFamily, *windowsImage, error) {
	var family windowsFamily
	var parent *windowsImage
	var lookupErr error
	for _, candidate := range windowsFamilies {
		ref := candidate.parentRef(src, runtime)
		img, err := read(ctx, ref)
		if err != nil {
			if ctx.Err() != nil {
				return windowsFamily{}, nil, ctx.Err()
			}
			// Access to the other family is not required. If we find no
			// match, report lookup failures rather than claiming a mismatch.
			var registryErr *transport.Error
			if !errors.As(err, &registryErr) || registryErr.StatusCode != http.StatusNotFound {
				lookupErr = errors.Join(lookupErr, fmt.Errorf("resolve installed Microsoft parent %s: %w", ref, err))
			}
			continue
		}
		n := len(img.config.RootFS.DiffIDs)
		if src.version != img.version || n >= len(src.config.RootFS.DiffIDs) || !slices.Equal(img.config.RootFS.DiffIDs, src.config.RootFS.DiffIDs[:n]) {
			continue
		}
		if parent != nil {
			return windowsFamily{}, nil, errors.New("ambiguous Microsoft Windows parent layers")
		}
		family, parent = candidate, img
	}
	if parent == nil {
		if lookupErr != nil {
			return windowsFamily{}, nil, lookupErr
		}
		return windowsFamily{}, nil, fmt.Errorf("no matching Nano Server or Server Core parent for %s at %s", src.ref, src.config.OSVersion)
	}
	return family, parent, nil
}

func prepareWindows(ctx context.Context, src, base, parent *windowsImage, family windowsFamily, runtime *windowsRuntime) (*windowsPlan, error) {
	if base.version.ltsc != src.version.ltsc || base.version.revision < src.version.revision || len(base.manifest.Layers) != family.osLayers ||
		(runtime == nil && len(parent.manifest.Layers) != family.osLayers) {
		return nil, fmt.Errorf("cannot service %s using %s %s", src.config.OSVersion, family.repository, base.config.OSVersion)
	}
	if family.dotnetFlavor == "nanoserver" && (len(src.config.OSFeatures) != 0 || len(parent.config.OSFeatures) != 0 || len(base.config.OSFeatures) != 0) {
		return nil, errors.New("unexpected win32k feature on Nano Server")
	}
	layout, err := windowsLayout(&src.config.Config, runtime != nil)
	if err != nil {
		return nil, err
	}
	if err := verifyWindowsParent(src, parent, family); err != nil {
		return nil, err
	}
	payload, err := inspectWindowsApp(src, len(parent.manifest.Layers), layout)
	if err != nil {
		return nil, err
	}
	appPaths, err := layout.copyPaths(payload)
	if err != nil {
		return nil, err
	}
	if base.version == src.version {
		return nil, types.ErrNoUpdatesFound
	}
	if runtime != nil {
		if err := runtime.inspect(parent, payload, family.runtimeCopy); err != nil {
			return nil, err
		}
		if err := runtime.resolve(ctx); err != nil {
			return nil, err
		}
	}
	origin := (&types.SourceLineage{Kind: types.PatchOriginImage, Name: src.ref.Name(), Digest: digest.Digest(src.ref.DigestStr())}).Annotations()
	if len(origin) == 0 {
		return nil, errors.New("invalid source for Windows reconstruction")
	}
	origin[specs.AnnotationBaseImageName] = family.target(src.version.ltsc)
	origin[specs.AnnotationBaseImageDigest] = base.ref.DigestStr()
	cfg := base.config.DeepCopy()
	if len(src.config.OSFeatures) > 0 {
		cfg.OSFeatures = slices.Clone(src.config.OSFeatures)
	}
	cfg.Created = v1.Time{Time: time.Now().UTC()}
	cfg.Config = *src.config.Config.DeepCopy()
	cfg.Config.Image = ""
	if cfg.Config.Labels == nil {
		cfg.Config.Labels = map[string]string{}
	}
	delete(cfg.Config.Labels, types.LabelPatchOriginalChainID)
	delete(cfg.Config.Labels, "BaseImage")
	maps.Copy(cfg.Config.Labels, origin)
	if runtime != nil {
		cfg.Config.Env = append(cfg.Config.Env, `DOTNET_ROOT=C:\Program Files\dotnet`, "PATH="+family.dotnetPath)
	}
	return &windowsPlan{
		base: base, source: src, config: cfg, runtime: runtime, origin: origin, payload: payload,
		layout: layout, appPaths: appPaths, parentLayers: len(parent.manifest.Layers),
	}, nil
}

func (p *windowsPlan) state() llb.State {
	platform := llb.Platform(specs.Platform{OS: windowsOS, Architecture: windowsArch})
	app := llb.Image(p.source.ref.Name(), platform)
	var files *llb.FileAction
	for _, src := range p.appPaths {
		files = files.Copy(app, src, src, &llb.CopyInfo{CopyDirContentsOnly: p.layout.dir != "", CreateDestPath: true})
	}
	if p.runtime != nil {
		files = files.Copy(p.runtime.unpack(), "/", "/Program Files/dotnet", &llb.CopyInfo{CopyDirContentsOnly: true, CreateDestPath: true})
	}
	return llb.Image(p.base.ref.Name(), platform).File(files, platform)
}

// Go's typed JSON decoder folds key case. Re-encoding the raw runtime map
// sorts keys, so aliases could otherwise change which setting takes effect.
// Only inspect the image and config objects, not case-sensitive label names.
func validateWindowsConfigKeys(raw []byte, image bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("expected JSON object")
	}
	seen := make(map[string]struct{})
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return errors.New("invalid JSON key")
		}
		folded := strings.ToUpper(strings.ToLower(key))
		if _, exists := seen[folded]; exists {
			return fmt.Errorf("duplicate Windows configuration key %q", key)
		}
		seen[folded] = struct{}{}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
		if image && strings.EqualFold(key, "config") {
			if err := validateWindowsConfigKeys(value, false); err != nil {
				return err
			}
		}
	}
	_, err := dec.Token()
	return err
}

// Preserve Docker-specific runtime fields that v1.Config cannot represent
// (for example Healthcheck.StartInterval). Do not copy source history or rootfs.
func (p *windowsPlan) exportConfig() ([]byte, error) {
	raw, err := p.source.image.RawConfigFile()
	if err != nil {
		return nil, err
	}
	var src struct {
		Config map[string]json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(raw, &src); err != nil {
		return nil, err
	}
	if src.Config == nil {
		return nil, errors.New("missing Windows application configuration")
	}
	for key := range src.Config {
		if strings.EqualFold(key, "Image") || strings.EqualFold(key, "Labels") || strings.EqualFold(key, "Env") {
			delete(src.Config, key)
		}
	}
	if src.Config["Labels"], err = json.Marshal(p.config.Config.Labels); err != nil {
		return nil, err
	}
	if p.config.Config.Env != nil {
		if src.Config["Env"], err = json.Marshal(p.config.Config.Env); err != nil {
			return nil, err
		}
	}
	return json.Marshal(struct {
		*v1.ConfigFile
		Config map[string]json.RawMessage `json:"config"`
	}{p.config, src.Config})
}

func (p *windowsPlan) solve(ctx context.Context, c gwclient.Client) (*gwclient.Result, error) {
	if err := p.checkCopyDestinations(ctx, c); err != nil {
		return nil, fmt.Errorf("verify Windows copy paths: %w", err)
	}
	def, err := p.state().Marshal(ctx)
	if err != nil {
		return nil, err
	}
	res, err := c.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB(), Evaluate: true})
	if err != nil {
		return nil, err
	}
	config, err := p.exportConfig()
	if err != nil {
		return nil, err
	}
	res.AddMeta(exptypes.ExporterImageConfigKey, config)
	addResultAnnotations(res, p.origin)
	return res, nil
}

func (p *windowsPlan) verify(result *windowsImage) error {
	n := len(p.base.manifest.Layers)
	if result.version != p.base.version || !slices.Equal(result.config.OSFeatures, p.config.OSFeatures) || len(result.manifest.Layers) != n+1 {
		return errors.New("unexpected Windows platform or layer count")
	}
	for i, layer := range p.base.manifest.Layers {
		if result.manifest.Layers[i].Digest != layer.Digest || result.config.RootFS.DiffIDs[i] != p.base.config.RootFS.DiffIDs[i] {
			return fmt.Errorf("unexpected Windows base layer %d", i)
		}
	}
	expected, err := p.exportConfig()
	if err != nil {
		return err
	}
	actual, err := result.image.RawConfigFile()
	if err != nil {
		return err
	}
	if err := verifyWindowsSettings(expected, actual); err != nil {
		return err
	}
	for k, v := range p.origin {
		if result.manifest.Annotations[k] != v {
			return fmt.Errorf("missing or incorrect source annotation %s", k)
		}
	}
	got := &windowsFiles{}
	if err := readWindowsLayer(result, n, got, outputLayer, p.layout); err != nil {
		return err
	}
	if !maps.Equal(got.entries, p.payload.entries) {
		return errors.New("application or runtime files changed during reconstruction")
	}
	return nil
}

// Compare the full runtime object, including settings unknown to v1.Config.
func verifyWindowsSettings(expected, actual []byte) error {
	var docs [2]struct {
		Config map[string]any `json:"config"`
	}
	for i, data := range [][]byte{expected, actual} {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&docs[i]); err != nil {
			return err
		}
	}
	if docs[0].Config == nil || !reflect.DeepEqual(docs[0].Config, docs[1].Config) {
		return errors.New("application configuration changed during reconstruction")
	}
	return nil
}
