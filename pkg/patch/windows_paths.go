package patch

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/buildkit/client/llb"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
)

// Application layers must either populate a single private directory or
// install the native entrypoint and its named configuration in the drive root.
// The config limits which paths we may accept; it never authorizes a copy on
// its own. All copies use the actual paths from the inspected layers.
type windowsAppLayout struct {
	dir  string
	exe  string
	conf string
}

var windowsTopName = regexp.MustCompile(`^[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)*$`)

func safeWindowsTopName(name string) bool {
	if len(name) > maxWindowsPath || !windowsTopName.MatchString(name) {
		return false
	}
	stem, _, _ := strings.Cut(strings.ToUpper(name), ".")
	switch stem {
	case "WINDOWS", "USERS", "PROGRAMDATA", "RECOVERY", "PERFLOGS", "BOOT", "SYSTEM32", "CON", "PRN", "AUX", "NUL":
		return false
	}
	if len(stem) == 4 && (stem[:3] == "COM" || stem[:3] == "LPT") {
		return stem[3] < '0' || stem[3] > '9'
	}
	return true
}

// The Linux Dockerfile frontend stores WORKDIR C:/app as \app. Do not
// clean paths here: traversal, other drives and UNC names must not qualify.
func windowsDrivePath(s string) string {
	s = strings.ReplaceAll(s, `\`, "/")
	if len(s) >= 3 && (s[0] == 'c' || s[0] == 'C') && s[1:3] == ":/" {
		return s[2:]
	}
	return s
}

// At the drive root, a single leading ./ also refers to a root file.
// Leave every other path component intact for validation.
func windowsRootName(s string) string {
	p := windowsDrivePath(s)
	if name, ok := strings.CutPrefix(p, "./"); ok {
		return name
	}
	return strings.TrimPrefix(p, "/")
}

func windowsLayout(cfg *v1.Config, hasRuntime bool) (windowsAppLayout, error) {
	if len(cfg.Volumes) != 0 || len(cfg.OnBuild) != 0 {
		return windowsAppLayout{}, errors.New("experimental Windows reconstruction does not support VOLUME or ONBUILD instructions")
	}
	wd := windowsDrivePath(cfg.WorkingDir)
	if wd != "" && wd != "/" {
		dir, ok := strings.CutPrefix(wd, "/")
		dir = strings.TrimSuffix(dir, "/")
		if !ok || !safeWindowsTopName(dir) {
			return windowsAppLayout{}, fmt.Errorf("expected a private top-level Windows WORKDIR, got %q", cfg.WorkingDir)
		}
		return windowsAppLayout{dir: "Files/" + dir}, nil
	}
	args := append(append([]string(nil), cfg.Entrypoint...), cfg.Cmd...)
	// Never split a pre-escaped command line. A single literal executable
	// can go through the same strict filename validation as an argv entry.
	if hasRuntime || len(args) == 0 || (cfg.ArgsEscaped && len(args) != 1) {
		return windowsAppLayout{}, errors.New("a drive-root application requires a direct native executable entrypoint")
	}
	exe := windowsRootName(args[0])
	if path.Ext(exe) == "" {
		exe += ".exe"
	}
	if !safeWindowsTopName(exe) || !strings.EqualFold(path.Ext(exe), ".exe") {
		return windowsAppLayout{}, fmt.Errorf("unsupported Windows drive-root entrypoint %q", args[0])
	}
	layout := windowsAppLayout{exe: "Files/" + exe}
	conf := strings.TrimSuffix(exe, path.Ext(exe)) + ".conf"
	for _, arg := range args[1:] {
		if flag, value, ok := strings.Cut(arg, "="); ok && strings.HasPrefix(flag, "-") {
			arg = value
		}
		if strings.EqualFold(windowsRootName(arg), conf) {
			layout.conf = "Files/" + conf
			break
		}
	}
	return layout, nil
}

func (l windowsAppLayout) allows(name string, dir bool) bool {
	relative, ok := strings.CutPrefix(name, "Files/")
	root, _, child := strings.Cut(relative, "/")
	if !ok || !safeWindowsTopName(root) {
		return false
	}
	if l.dir != "" {
		return (child || dir) && strings.EqualFold("Files/"+root, l.dir)
	}
	return !dir && !child && (strings.EqualFold(name, l.exe) || strings.EqualFold(name, l.conf))
}

func (l windowsAppLayout) paths() [3]string {
	return [3]string{l.dir, l.exe, l.conf}
}

// Bind the case-preserving copy paths to files that actually exist. In
// particular, never copy the source drive wholesale for a root entrypoint.
func (l windowsAppLayout) copyPaths(files *windowsFiles) ([]string, error) {
	var paths []string
	for _, name := range l.paths() {
		if name == "" {
			continue
		}
		entry, ok := files.entries[strings.ToUpper(name)]
		if !ok && name == l.conf {
			// A deployment may supply the configuration at runtime.
			continue
		}
		if !ok || (entry.hash == "") != (name == l.dir) {
			return nil, fmt.Errorf("required application path %q is missing from the application layers", name)
		}
		paths = append(paths, strings.TrimPrefix(entry.path, "Files"))
	}
	return paths, nil
}

// Linux filesystems are case-sensitive. Check both pinned Windows roots
// case-insensitively so no application copy can mask a base entry. Include
// named but absent configuration files: they must stay absent across updates.
func (p *windowsPlan) checkCopyDestinations(ctx context.Context, c gwclient.Client) error {
	platform := llb.Platform(specs.Platform{OS: windowsOS, Architecture: windowsArch})
	for _, state := range []llb.State{
		llb.Image(p.source.ref.Name(), platform, llb.WithLayerLimit(p.parentLayers)),
		llb.Image(p.base.ref.Name(), platform),
	} {
		def, err := state.Marshal(ctx)
		if err != nil {
			return err
		}
		res, err := c.Solve(ctx, gwclient.SolveRequest{Definition: def.ToPB(), Evaluate: true})
		if err != nil {
			return err
		}
		ref, err := res.SingleRef()
		if err != nil {
			return err
		}
		if ref == nil {
			return errors.New("missing Windows base filesystem")
		}
		entries, err := ref.ReadDir(ctx, gwclient.ReadDirRequest{Path: "/"})
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return errors.New("empty Windows base filesystem")
		}
		for _, entry := range entries {
			for _, dest := range p.layout.paths() {
				if dest != "" && strings.EqualFold(path.Base(entry.Path), path.Base(dest)) {
					return fmt.Errorf("application path %q overlaps a Windows base entry", dest)
				}
			}
		}
	}
	return nil
}
