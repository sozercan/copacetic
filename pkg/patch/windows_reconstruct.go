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
	nanoRepository  = "mcr.microsoft.com/windows/nanoserver"
	nanoTarget      = nanoRepository + ":ltsc2022-amd64"
	windowsOS       = "windows"
	windowsArch     = "amd64"
	windowsPlatform = windowsOS + "/" + windowsArch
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
	revision int
}

func windowsRevision(cfg *v1.ConfigFile) (int, error) {
	const prefix = "10.0.20348."
	rev, err := strconv.ParseUint(strings.TrimPrefix(cfg.OSVersion, prefix), 10, 32)
	if err != nil || cfg.OSVersion != prefix+strconv.FormatUint(rev, 10) || cfg.Architecture != windowsArch || cfg.OS != windowsOS || cfg.Variant != "" || len(cfg.OSFeatures) != 0 {
		return 0, fmt.Errorf("expected windows/amd64 Nano Server LTSC 2022 (10.0.20348.x), got %s/%s %q features %v", cfg.OS, cfg.Architecture, cfg.OSVersion, cfg.OSFeatures)
	}
	return int(rev), nil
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
	cfg, err := img.ConfigFile()
	if err != nil {
		return nil, err
	}
	if cfg.RootFS.Type != "layers" || len(cfg.RootFS.DiffIDs) != len(m.Layers) {
		return nil, fmt.Errorf("inconsistent rootfs for %s", ref)
	}
	revision, err := windowsRevision(cfg)
	if err != nil {
		return nil, err
	}
	return &windowsImage{ref: ref.Context().Digest(dgst.String()), image: img, manifest: m, config: cfg, revision: revision}, nil
}

func reconstructWindows(ctx context.Context, opts *types.Options, img v1.Image) error {
	out, err := windowsDestination(opts)
	if err != nil {
		return err
	}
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
	src, err := windowsImageFromManifest(ref, img)
	if err != nil {
		return err
	}
	if _, patched := src.manifest.Annotations[copaPatchedAnnotation]; patched {
		return errors.New("reconstruct from the original Windows image, not a previous Copa output")
	}
	base, err := readWindowsImage(ctx, nanoTarget)
	if err != nil {
		return err
	}
	log.Infof("Inspecting %s for Nano Server reconstruction: %s -> %s", src.ref, src.config.OSVersion, base.config.OSVersion)
	plan, err := planWindows(ctx, src, base)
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
	base    *windowsImage
	source  *windowsImage
	config  *v1.ConfigFile
	payload windowsFiles
	runtime *windowsRuntime
	origin  map[string]string
}

func planWindows(ctx context.Context, src, base *windowsImage) (*windowsPlan, error) {
	parentRef, runtime, err := windowsParent(src.config)
	if err != nil {
		return nil, err
	}
	parent, err := readWindowsImage(ctx, parentRef)
	if err != nil {
		return nil, fmt.Errorf("resolve installed Microsoft parent: %w", err)
	}
	return prepareWindows(ctx, src, base, parent, runtime)
}

func prepareWindows(ctx context.Context, src, base, parent *windowsImage, runtime *windowsRuntime) (*windowsPlan, error) {
	if len(base.manifest.Layers) != 1 || base.revision < src.revision {
		return nil, fmt.Errorf("cannot service %s using Nano Server %s", src.config.OSVersion, base.config.OSVersion)
	}
	if err := verifyWindowsParent(src, parent); err != nil {
		return nil, err
	}
	payload, err := inspectWindowsApp(src, len(parent.manifest.Layers))
	if err != nil {
		return nil, err
	}
	if base.revision == src.revision {
		return nil, types.ErrNoUpdatesFound
	}
	if runtime != nil {
		if err := runtime.resolve(ctx); err != nil {
			return nil, err
		}
		if err := runtime.inspect(parent, payload); err != nil {
			return nil, err
		}
	}
	origin := (&types.SourceLineage{Kind: types.PatchOriginImage, Name: src.ref.Name(), Digest: digest.Digest(src.ref.DigestStr())}).Annotations()
	if len(origin) == 0 {
		return nil, errors.New("invalid source for Windows reconstruction")
	}
	origin[specs.AnnotationBaseImageName] = nanoTarget
	origin[specs.AnnotationBaseImageDigest] = base.ref.DigestStr()
	cfg := base.config.DeepCopy()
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
		cfg.Config.Env = append(cfg.Config.Env, `DOTNET_ROOT=C:\Program Files\dotnet`, `PATH=C:\Windows\system32;C:\Windows;C:\Program Files\dotnet`)
	}
	return &windowsPlan{base: base, source: src, config: cfg, runtime: runtime, origin: origin, payload: payload}, nil
}

func (p *windowsPlan) state() llb.State {
	platform := llb.Platform(specs.Platform{OS: windowsOS, Architecture: windowsArch})
	app := llb.Image(p.source.ref.Name(), platform)
	copyDir := &llb.CopyInfo{CopyDirContentsOnly: true, CreateDestPath: true}
	files := llb.Copy(app, "/app", "/app", copyDir)
	if p.runtime != nil {
		files = files.Copy(p.runtime.unpack(), "/", "/Program Files/dotnet", copyDir)
	}
	return llb.Image(p.base.ref.Name(), platform).File(files, platform)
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
	if result.revision != p.base.revision || len(result.manifest.Layers) != 2 ||
		result.manifest.Layers[0].Digest != p.base.manifest.Layers[0].Digest || result.config.RootFS.DiffIDs[0] != p.base.config.RootFS.DiffIDs[0] {
		return errors.New("unexpected Nano Server base, layer count or application configuration")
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
	got := windowsFiles{}
	if err := readWindowsLayer(result, 1, got, outputLayer); err != nil {
		return err
	}
	if !maps.Equal(got, p.payload) {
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
