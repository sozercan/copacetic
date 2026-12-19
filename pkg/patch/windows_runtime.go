package patch

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/moby/buildkit/client/llb"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	dotnetFeed = "https://builds.dotnet.microsoft.com/dotnet/"
	unzipTool  = "docker.io/library/busybox@sha256:aa0fa572d0630601cc88d8f42cd617c4703cef2448bef4a1dbfdcd7c64c39e8a"
)

var dotnet10Version = regexp.MustCompile(`^10\.0\.(0|[1-9][0-9]{0,5})$`)

type windowsRuntime struct {
	version  string
	aspnet   bool
	archive  string
	checksum string
}

// Environment variables are only hints. The entire installed parent prefix is
// verified independently against MCR before any of its layers are discarded.
func windowsParent(cfg *v1.ConfigFile) (string, *windowsRuntime, error) {
	// The Linux Dockerfile frontend stores WORKDIR C:/app without a drive.
	wd := strings.ReplaceAll(cfg.Config.WorkingDir, "/", `\`)
	if (!strings.EqualFold(wd, `C:\app`) && !strings.EqualFold(wd, `\app`)) || len(cfg.Config.Volumes) > 0 || len(cfg.Config.OnBuild) > 0 {
		return "", nil, errors.New(`experimental Windows reconstruction requires WORKDIR C:\app and no VOLUME or ONBUILD instructions`)
	}
	env := map[string]string{}
	for _, e := range cfg.Config.Env {
		k, v, ok := strings.Cut(e, "=")
		k = strings.ToUpper(k)
		if _, duplicate := env[k]; !ok || k == "" || duplicate {
			return "", nil, errors.New("invalid or duplicate Windows environment variable")
		}
		env[k] = v
	}
	version, dotnet := env["DOTNET_VERSION"]
	aspVersion, aspnet := env["ASPNET_VERSION"]
	if !dotnet && !aspnet {
		return nanoRepository + ":" + cfg.OSVersion + "-amd64", nil, nil
	}
	if !dotnet10Version.MatchString(version) || (aspnet && aspVersion != version) {
		return "", nil, errors.New("expected matching stable .NET 10.0.x runtime versions")
	}
	for _, key := range []string{"PATH", "DOTNET_ROOT", "DOTNET_ROOT_X64"} {
		if _, ok := env[key]; ok {
			return "", nil, fmt.Errorf("cannot reconstruct a .NET image with a custom %s", key)
		}
	}
	family := "runtime"
	if aspnet {
		family = "aspnet"
	}
	return "mcr.microsoft.com/dotnet/" + family + ":" + version + "-nanoserver-ltsc2022", &windowsRuntime{version: version, aspnet: aspnet}, nil
}

// In the Microsoft Nano Server .NET 10 images, the runtime COPY ends the
// runtime parent. ASP.NET adds its version ENV and a second framework COPY.
// Reject other layouts; the result must match every file in both COPYs.
func (r *windowsRuntime) inspect(parent *windowsImage, files windowsFiles) error {
	n := len(parent.manifest.Layers)
	if !r.aspnet && n != 6 || r.aspnet && n != 8 {
		return errors.New("unrecognized Microsoft .NET parent layer layout")
	}
	for i := 5; i < n; i += 2 {
		if err := readWindowsLayer(parent, i, files, runtimeLayer); err != nil {
			return fmt.Errorf("verify installed .NET payload: %w", err)
		}
	}
	return nil
}

func (r *windowsRuntime) resolve(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dotnetFeed+"release-metadata/10.0/releases.json", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch .NET release metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch .NET release metadata: %s", resp.Status)
	}
	return r.selectArchive(io.LimitReader(resp.Body, 8<<20))
}

func (r *windowsRuntime) selectArchive(reader io.Reader) error {
	type release struct {
		Version string                                  `json:"version"`
		Files   []struct{ Name, RID, URL, Hash string } `json:"files"`
	}
	var data struct {
		Releases []struct {
			Runtime release `json:"runtime"`
			ASPNet  release `json:"aspnetcore-runtime"`
		} `json:"releases"`
	}
	if err := json.NewDecoder(reader).Decode(&data); err != nil {
		return fmt.Errorf("decode .NET releases: %w", err)
	}
	prefix, product := "Runtime/", "dotnet-runtime"
	if r.aspnet {
		prefix, product = "aspnetcore/Runtime/", "aspnetcore-runtime"
	}
	// Construct the URL from the supported version and product. Never fetch a
	// locator supplied by the input image or follow a different feed entry.
	archive := dotnetFeed + prefix + r.version + "/" + product + "-" + r.version + "-win-x64.zip"
	for _, entry := range data.Releases {
		selected := entry.Runtime
		if r.aspnet {
			selected = entry.ASPNet
		}
		if selected.Version != r.version {
			continue
		}
		for _, file := range selected.Files {
			if file.RID != "win-x64" || file.Name != product+"-win-x64.zip" || file.URL != archive {
				continue
			}
			if _, err := hex.DecodeString(file.Hash); err != nil || len(file.Hash) != 128 {
				return errors.New("invalid .NET release SHA-512 checksum")
			}
			r.archive, r.checksum = archive, strings.ToLower(file.Hash)
			return nil
		}
	}
	return fmt.Errorf("official %s %s win-x64 ZIP not found", product, r.version)
}

func (r *windowsRuntime) unpack() llb.State {
	linux := llb.Platform(specs.Platform{OS: LINUX, Architecture: windowsArch})
	archive := llb.HTTP(r.archive, llb.Filename("runtime.zip"))
	// llb.HTTP checks SHA-256, but Microsoft publishes SHA-512. Verify the
	// mounted ZIP in the pinned Linux tool before allowing unzip to read it.
	unpack := llb.Image(unzipTool, linux).Run(
		llb.Args([]string{"/bin/sh", "-ec", `printf '%s  /in/runtime.zip\n' "$1" | sha512sum -c - && unzip /in/runtime.zip -d /out`, "verify-runtime", r.checksum}),
		llb.AddMount("/in", archive, llb.Readonly), llb.Network(llb.NetModeNone), linux,
	)
	return unpack.AddMount("/out", llb.Scratch())
}
