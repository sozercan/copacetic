package patch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/containerd/platforms"
	gw "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/opencontainers/go-digest"
	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/buildkit"
	"github.com/project-copacetic/copacetic/pkg/common"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/project-copacetic/copacetic/pkg/lifecycle/discovery"
	"github.com/project-copacetic/copacetic/pkg/types"
	"github.com/project-copacetic/copacetic/pkg/types/unversioned"
	"github.com/project-copacetic/copacetic/pkg/utils"
)

type lifecycleTarget struct {
	platform     *types.PatchPlatform
	image        string
	updates      *unversioned.UpdateManifest
	run          *lifecycle.Run
	result       *lifecycle.Result
	checked      bool
	unavailable  error
	configDigest digest.Digest
	config       *buildkit.Config
	ref          gw.Reference
	nativeChisel bool
}

type lifecycleTargets []*lifecycleTarget

func (ts lifecycleTargets) each(fn func(*lifecycleTarget)) {
	var wg sync.WaitGroup
	for _, t := range ts {
		wg.Go(func() { fn(t) })
	}
	wg.Wait()
}

func (t *lifecycleTarget) needsInput() bool { return !t.updates.Empty() }

func lifecycleEndpoint(opts *types.Options) string {
	return cmp.Or(opts.EOLAPIBaseURL, utils.GetEOLAPIBaseURL())
}

func lifecycleTimeout(timeout time.Duration) time.Duration { return min(timeout/10, 30*time.Second) }

func preflightPlatformLifecycle(ctx context.Context, opts *types.Options, platforms []types.PatchPlatform, inputs map[string]platformPatchInput) error {
	if opts.Lifecycle == nil && !opts.ExitOnEOL {
		return nil
	}
	var targets lifecycleTargets
	for i := range platforms {
		p := &platforms[i]
		in := inputs[buildkit.PlatformKey(p.Platform)]
		if !p.ShouldPreserve {
			targets = append(targets, &lifecycleTarget{platform: p, image: in.image, updates: in.updates})
		}
	}
	if err := lifecyclePreflight(ctx, opts, nil, targets); err != nil {
		return err
	}
	// Targeted Chisel rejection belongs to its worker, not the image-wide gate.
	for _, t := range targets {
		if t.nativeChisel {
			key := buildkit.PlatformKey(t.platform.Platform)
			in := inputs[key]
			in.reportErr = errNativeChiselTargetedPatch
			inputs[key] = in
		}
	}
	return nil
}

// An empty-report-only run budgets even the builder connection. Otherwise
// required pulls use the patch deadline. Checks overlap; none may outlive the patch.
func lifecyclePreflight(parent context.Context, opts *types.Options, bk buildkitBuildClient, targets lifecycleTargets) error {
	run := opts.Lifecycle
	if run == nil {
		if !opts.ExitOnEOL {
			return nil
		}
		// An OS policy is not an inventory request. Do not enable report ingestion,
		// filesystem discovery or package lookups in the caller's options.
		var err error
		run, err = lifecycle.NewRun(nil, lifecycleEndpoint(opts), true)
		if err != nil {
			return err
		}
	}
	var eligible lifecycleTargets
	for _, t := range targets {
		t.run = run
		t.result = lifecycle.NewResult(sourceDisplayName(opts), buildkit.FormatPlatform(t.platform.Platform))
		switch {
		case run.Disabled():
			t.result.Inspection = lifecycle.Disabled
		case !isSupportedPatchPlatform(&t.platform.Platform):
			t.result.Gap(fmt.Errorf("unsupported patch platform %s", t.result.Platform))
		default:
			eligible = append(eligible, t)
			continue
		}
		run.Record(t.result)
	}
	if len(eligible) == 0 {
		return nil
	}
	targets = eligible
	budget := lifecycleTimeout(opts.Timeout)
	ctx := parent
	if !slices.ContainsFunc(targets, (*lifecycleTarget).needsInput) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, budget)
		defer cancel()
	}
	if err := targets.inspect(ctx, bk, opts); err != nil {
		fallback, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		targets.each(func(t *lifecycleTarget) {
			if !t.checked {
				t.result.Gap(err)
				t.reportOnly(fallback, opts)
				if opts.InventoryEnabled() {
					t.result.Assess(fallback, t.run, t.withReportInventory(nil))
				}
			}
		})
	}
	var policy error
	for _, t := range targets {
		r := t.result
		run.Record(r)
		if opts.ExitOnEOL && r.OSStatus() == lifecycle.EOL {
			os := r.Components[0]
			policy = errors.Join(policy, fmt.Errorf("%w: %s %s (%s)", types.ErrLifecyclePolicy, os.Name, os.Version, r.Platform))
		}
	}
	// A deadline on a sibling must not turn a confirmed rejection into
	// an ordinary timeout that bulk or chart mode can ignore.
	return errors.Join(policy, parent.Err())
}

func (ts lifecycleTargets) inspect(ctx context.Context, bk buildkitBuildClient, opts *types.Options) error {
	if len(ts) == 1 && ts[0].unavailable != nil {
		return ts[0].unavailable
	}
	// Empty reports share a short budget. If any child actually needs its
	// layers, allow cold startup until the patch deadline, reserving only
	// the last half-check for verified reports if BuildKit is unavailable.
	var startup *time.Timer
	if deadline, ok := ctx.Deadline(); ok && slices.ContainsFunc(ts, (*lifecycleTarget).canVerifyReport) {
		remaining := time.Until(deadline)
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		startup = time.AfterFunc(remaining-min(remaining, lifecycleTimeout(opts.Timeout))/2, cancel)
		defer startup.Stop()
	}
	if bk == nil {
		client, err := bkNewClient(ctx, buildkit.Opts{Addr: opts.BkAddr, CACertPath: opts.BkCACertPath, CertPath: opts.BkCertPath, KeyPath: opts.BkKeyPath})
		if err != nil {
			return err
		}
		defer client.Close()
		bk = client
	}
	var images []string
	for _, t := range ts {
		images = append(images, t.image)
	}
	solve, err := preflightSolve(ctx, opts, images)
	if err != nil {
		return err
	}
	var workers discovery.Workers
	if opts.InventoryEnabled() {
		workers = discovery.AttachWorkers(&solve)
	}
	_, err = bk.Build(ctx, solve, copaProduct, func(ctx context.Context, c gw.Client) (*gw.Result, error) {
		if startup != nil && !startup.Stop() {
			return nil, context.DeadlineExceeded
		}
		ts.each(func(t *lifecycleTarget) {
			if t.needsInput() {
				pull, release := t.reserveReportTime(ctx, opts)
				t.resolve(pull, c, opts)
				release()
			}
			// Start as soon as this child is ready. A stalled sibling must
			// not consume the time reserved for a verified report.
			checks, cancel := context.WithTimeout(ctx, lifecycleTimeout(opts.Timeout))
			defer cancel()
			t.resolveOS(checks, c, opts)
			if opts.InventoryEnabled() {
				t.scan(checks, c, workers)
			}
		})
		return gw.NewResult(), nil
	}, nil)
	return err
}

func (t *lifecycleTarget) scan(ctx context.Context, c gw.Client, workers discovery.Workers) {
	if t.config == nil || t.nativeChisel {
		t.result.Assess(ctx, t.run, t.withReportInventory(nil))
		return
	}
	inv, err := discovery.Scan(ctx, c, &t.config.ImageState, &t.platform.Platform, workers, t.ref)
	t.result.Gap(err)
	if err == nil {
		t.result.Inspection = lifecycle.Complete
	}
	t.result.Gaps = append(t.result.Gaps, inv.Gaps...)
	t.result.Assess(ctx, t.run, t.withReportInventory(inv.Components))
}

func (t *lifecycleTarget) canVerifyReport() bool {
	return t.updates != nil && t.updates.ImageID != "" && ((t.updates.Metadata.OS.Type != "" && t.updates.Metadata.OS.Version != "") || len(t.updates.Packages) > 0)
}

// A required pull or connection can use the patch deadline, except for
// the final slice needed to verify report evidence if that operation stalls.
func (t *lifecycleTarget) reserveReportTime(ctx context.Context, opts *types.Options) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || !opts.ExitOnEOL || !t.canVerifyReport() {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, deadline.Add(-min(time.Until(deadline), lifecycleTimeout(opts.Timeout))/2))
}

func (t *lifecycleTarget) reportOnly(ctx context.Context, opts *types.Options) {
	if t.configDigest == "" && t.canVerifyReport() {
		if opts.OCISource != nil {
			t.configDigest, _ = opts.OCISource.PlatformConfigDigest(ctx, &t.platform.Platform)
		} else {
			t.verifyRegistryReport(ctx, opts.Image)
		}
	}
	t.assessOS(ctx, nil, "")
}

// A builder outage need not hide an EOL decision for a registry
// report. Never substitute a remote image for a daemon-local input.
func (t *lifecycleTarget) verifyRegistryReport(ctx context.Context, image string) {
	if _, local, _ := localPlatformDescriptor(ctx, image, &t.platform.Platform); local {
		return
	}
	source, err := resolveImageSource(ctx, t.image)
	if err != nil || !source.Registry {
		return
	}
	if _, pinned, ok := strings.Cut(t.image, "@"); ok && pinned != source.Descriptor.Digest.String() {
		return
	}
	child, err := platformSourceReference(source, &t.platform.Platform)
	if err != nil {
		return
	}
	desc, err := sourcePlatformDescriptor(source, &t.platform.Platform)
	if err != nil {
		return
	}
	manifest, err := readCapturedManifest(ctx, child, desc)
	if err == nil && manifest.Config.Digest.Validate() == nil {
		t.configDigest = manifest.Config.Digest
		t.result.Digest = desc.Digest.String()
	}
}

// A tag or architecture alone cannot bind observations to the input.
func (t *lifecycleTarget) matchesReport() bool {
	if t.updates == nil || t.configDigest == "" || t.updates.ImageID != t.configDigest.String() {
		return false
	}
	cfg := t.updates.Metadata.Config
	reported := ispec.Platform{OS: cfg.OS, Architecture: cfg.Arch, Variant: cfg.Variant}
	return cfg.OS != "" && cfg.Arch != "" && platforms.Format(platforms.Normalize(reported)) == platforms.Format(platforms.Normalize(t.platform.Platform))
}

func suppliedConfig(ctx context.Context, c gw.Client, t *lifecycleTarget, opts *types.Options) (*buildkit.Config, error) {
	p := &t.platform.Platform
	source := opts.OCISource
	if source == nil {
		return buildkit.ReadSuppliedImage(ctx, c, t.image, p)
	}
	data, err := source.ResolveImageConfig(ctx, c, p)
	if err != nil {
		return nil, err
	}
	if desc, err := source.PlatformDescriptor(ctx, p); err == nil {
		t.result.Digest = desc.Digest.String()
	}
	state, err := source.State(ctx, p, data)
	return &buildkit.Config{Client: c, Platform: p, ConfigData: data, ImageState: state}, err
}

// Inspect the supplied child, never a prior patch's recorded base. The original
// config bytes (before adding labels) identify the supplied scanner report.
func (t *lifecycleTarget) resolve(ctx context.Context, c gw.Client, opts *types.Options) {
	p := &t.platform.Platform
	cfg, err := suppliedConfig(ctx, c, t, opts)
	if err != nil {
		t.result.Gap(err)
		return
	}
	if opts.OCISource == nil {
		_, actual, _ := strings.Cut(cfg.SuppliedImage, "@")
		if _, selected, pinned := strings.Cut(t.image, "@"); pinned && selected != actual {
			t.result.Gap(errors.New("resolved image digest differs from selected input"))
			return
		}
		t.result.Digest = actual
	}
	t.config, t.configDigest = cfg, digest.FromBytes(cfg.ConfigData)
	if t.needsInput() {
		t.ref, _ = discovery.Resolve(ctx, c, &cfg.ImageState, p)
	}
}

func (t *lifecycleTarget) resolveOS(ctx context.Context, c gw.Client, opts *types.Options) {
	read := ctx
	// Leave time to verify report evidence independent of the gateway.
	if t.canVerifyReport() {
		deadline, _ := ctx.Deadline()
		var cancel context.CancelFunc
		read, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		defer cancel()
	}
	if !t.needsInput() {
		t.resolve(read, c, opts)
	}
	if t.config == nil {
		t.reportOnly(ctx, opts)
		return
	}
	if !t.needsInput() {
		// Only positive evidence rejects a targeted patch. Do not retry an
		// inconclusive check outside the shared image budget.
		t.nativeChisel, _ = hasNativeChiselManifest(read, c, t.config, &t.platform.Platform)
	}
	// --chisel-release selects patch inputs, not the installed OS.
	data, exists, err := common.TryExtractOSReleaseFromState(read, c, &t.config.ImageState)
	var os *common.OSInfo
	if err == nil && exists {
		os, err = common.GetOSInfo(read, data)
	}
	t.result.Gap(err)
	t.assessOS(ctx, os, "/etc/os-release")
}

func (t *lifecycleTarget) assessOS(ctx context.Context, os *common.OSInfo, evidence string) {
	t.checked = true
	if os == nil || os.Version == "" {
		if !t.matchesReport() {
			return
		}
		report := t.updates.Metadata.OS
		os = &common.OSInfo{Type: report.Type, Version: report.Version}
		evidence = "scan report OS metadata"
	}
	name := strings.ToLower(strings.TrimSpace(os.Type))
	if name != "rhel" {
		name = utils.CanonicalOSType(name)
	}
	if name == "" || os.Version == "" {
		return
	}
	component := lifecycle.Component{Type: lifecycle.OS, Name: name, Version: os.Version, Evidence: evidence}
	if evidence == "/etc/os-release" {
		component.Paths = []string{evidence}
	}
	t.result.Assess(ctx, t.run, []lifecycle.Component{component})
}
