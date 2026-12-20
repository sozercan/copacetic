package patch

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	ispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/project-copacetic/copacetic/pkg/lifecycle"
	"github.com/stretchr/testify/require"
)

// TestLifecycleCLI runs a real CLI and BuildKit against a tiny shell-free OCI
// input. The policy must stop enforced invocations without publishing any output.
func TestLifecycleCLI(t *testing.T) {
	t.Run("worker", testInventoryCLI)
	cli := os.Getenv("COPA_LIFECYCLE_TEST_CLI")
	if cli == "" {
		t.Skip("set COPA_LIFECYCLE_TEST_CLI to a built Copa binary to exercise BuildKit")
	}
	dir := t.TempDir()
	root := t.TempDir()
	var layer bytes.Buffer
	w := tar.NewWriter(&layer)
	add := func(name string, body []byte) {
		require.NoError(t, w.WriteHeader(&tar.Header{Name: name, Size: int64(len(body)), Mode: 0o644}))
		_, err := w.Write(body)
		require.NoError(t, err)
	}
	add("etc/os-release", []byte("ID=ubuntu\nVERSION_ID=20.04\n"))
	require.NoError(t, w.Close())
	blob := writeSolveTestBlob(t, root, ispec.MediaTypeImageLayer, layer.Bytes())
	cfg := writeSolveTestBlob(t, root, ispec.MediaTypeImageConfig, []byte(fmt.Sprintf(`{"os":"linux","architecture":"amd64","config":{},"rootfs":{"type":"layers","diff_ids":["%s"]}}`, blob.Digest)))
	body, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": ispec.MediaTypeImageManifest, "config": cfg, "layers": []ispec.Descriptor{blob}})
	require.NoError(t, err)
	desc := writeSolveTestBlob(t, root, ispec.MediaTypeImageManifest, body)
	writeRepatchLayout(t, root, &desc)
	var requests, catalog atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/full" {
			catalog.Add(1)
			fmt.Fprint(w, `{"result":[]}`)
			return
		}
		requests.Add(1)
		if r.URL.Path != "/ubuntu/releases/20.04" {
			t.Errorf("unexpected lookup %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"result":{"isEol":true}}`)
	}))
	defer server.Close()
	for _, mode := range []string{"plain-report", "no-report", "empty-report", "fixable-report", "inventory", "disabled", "plugin"} {
		t.Run(mode, func(t *testing.T) {
			requests.Store(0)
			catalog.Store(0)
			out := t.TempDir()
			layout := filepath.Join(out, "layout")
			vex := filepath.Join(out, "vex.json")
			args := []string{
				"--debug", "patch", "-w", filepath.Join(out, "work"),
				"--input-oci-layout", root, "--oci-dir", layout, "--tag", "example.org/sample:patched", "--eol-api-url", server.URL, "-o", vex,
			}
			if addr := os.Getenv("COPA_BUILDKIT_ADDR"); addr != "" {
				args = append(args, "--addr", addr)
			}
			if mode != "no-report" {
				report := filepath.Join(dir, mode+".json")
				results := `[{"Class":"lang-pkgs","Packages":[{"Identifier":{"PURL":"pkg:maven/org.example/app@1.0"}}]}]`
				if mode == "fixable-report" {
					results = `[{"Class":"os-pkgs","Type":"ubuntu","Vulnerabilities":[{"PkgName":"libc6","InstalledVersion":"1","FixedVersion":"2","VulnerabilityID":"CVE-2099-1"}]}]`
				}
				// Deliberately disagree with the supplied filesystem.
				reportBody := fmt.Sprintf(`{"SchemaVersion":2,"Metadata":{"ImageID":"%s",
"OS":{"Family":"ubuntu","Name":"24.04"},"ImageConfig":{"architecture":"amd64","os":"linux"}},"Results":%s}`, cfg.Digest, results)
				require.NoError(t, os.WriteFile(report, []byte(reportBody), 0o600))
				args = append(args, "-r", report)
			}
			if mode == "plugin" {
				bin := t.TempDir()
				plugin := filepath.Join(bin, "copa-lifecycle-internal")
				require.NoError(t, os.WriteFile(plugin, []byte(`#!/bin/sh
cat >/dev/null
echo '{"apiVersion":"v1alpha1","findings":[{"id":"c1","scope":"vendor","status":"eol"}]}'
`), 0o600))
				require.NoError(t, os.Chmod(plugin, 0o700))
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				args = append(args, "--lifecycle-providers", "internal")
			}
			if mode == "disabled" {
				args = append(args, "--lifecycle-providers", "none")
			} else if mode != "plain-report" {
				args = append(args, "--exit-on-eol", "--ignore-errors")
			}
			file := filepath.Join(out, "inventory.json")
			if mode == "inventory" {
				args = append(args, "--lifecycle-output", file)
			}
			start := time.Now()
			text, err := exec.CommandContext(t.Context(), cli, args...).CombinedOutput()
			t.Logf("%s in %s: %s", mode, time.Since(start), text)
			if mode == "inventory" {
				require.EqualValues(t, 1, catalog.Load())
				doc, err := os.ReadFile(file)
				require.NoError(t, err)
				require.Contains(t, string(doc), "pkg:maven/org.example/app@1.0")
			} else if mode != "plugin" {
				require.Zero(t, catalog.Load())
				require.NotContains(t, string(text), "Read lifecycle inventory from BuildKit worker")
				require.NotContains(t, string(text), "Lifecycle worker unavailable")
			}
			if mode == "plain-report" || mode == "disabled" {
				require.NoError(t, err)
				require.Zero(t, requests.Load())
				return
			}
			require.Error(t, err)
			require.Contains(t, string(text), "EOL operating system: ubuntu 20.04")
			if mode == "plugin" {
				require.Zero(t, requests.Load())
				require.Zero(t, catalog.Load())
			} else {
				require.EqualValues(t, 1, requests.Load())
			}
			require.NoDirExists(t, layout)
			require.NoFileExists(t, vex)
		})
	}
}

func testInventoryCLI(t *testing.T) {
	run := lifecycleCLIFixture(t, 0)
	for _, mode := range []string{"no-report", "empty-report"} {
		t.Run(mode, func(t *testing.T) { run(t, mode) })
	}
}

// BenchmarkLifecycleCLI measures the full preflight, not fixture generation or
// image patching. Use -benchtime=1x and COPA_LIFECYCLE_TEST_CLI for a real builder.
func BenchmarkLifecycleCLI(b *testing.B) {
	run := lifecycleCLIFixture(b, 50_000)
	for b.Loop() {
		run(b, "no-report")
	}
}

func lifecycleCLIFixture(t testing.TB, files int) func(testing.TB, string) {
	t.Helper()
	cli := os.Getenv("COPA_LIFECYCLE_TEST_CLI")
	if cli == "" {
		t.Skip("set COPA_LIFECYCLE_TEST_CLI to a built Copa binary to exercise BuildKit")
	}
	dir := t.TempDir()
	main := filepath.Join(dir, "tool.go")
	require.NoError(t, os.WriteFile(main, []byte(`package main; func main(){panic("never run the target")}`), 0o600))
	build := exec.CommandContext(t.Context(), "go", "build", "-ldflags=-s -w", "-o", "tool", "tool.go")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))
	data, err := os.ReadFile(filepath.Join(dir, "tool"))
	require.NoError(t, err)
	root := t.TempDir()
	var layer bytes.Buffer
	w := tar.NewWriter(&layer)
	add := func(name string, body []byte) {
		require.NoError(t, w.WriteHeader(&tar.Header{Name: name, Size: int64(len(body)), Mode: 0o644}))
		_, err := w.Write(body)
		require.NoError(t, err)
	}
	add("etc/os-release", []byte("ID=ubuntu\nVERSION_ID=20.04\n"))
	add("srv/.hidden/abc123", data)
	add("data/copy", data)
	add("app/node_modules/sample/package.json", []byte(`{"name":"sample","version":"4.2.1","private":true}`))
	for i := range files {
		add(fmt.Sprintf("data/%03d/%05d", i/100, i), []byte("plain text\n"))
	}
	require.NoError(t, w.Close())
	blob := writeSolveTestBlob(t, root, ispec.MediaTypeImageLayer, layer.Bytes())
	cfg := writeSolveTestBlob(t, root, ispec.MediaTypeImageConfig, []byte(fmt.Sprintf(`{"os":"linux","architecture":"amd64","config":{},"rootfs":{"type":"layers","diff_ids":["%s"]}}`, blob.Digest)))
	body, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": ispec.MediaTypeImageManifest, "config": cfg, "layers": []ispec.Descriptor{blob}})
	require.NoError(t, err)
	desc := writeSolveTestBlob(t, root, ispec.MediaTypeImageManifest, body)
	writeRepatchLayout(t, root, &desc)
	report := filepath.Join(dir, "trivy.json")
	require.NoError(t, os.WriteFile(report, []byte(fmt.Sprintf(`{"SchemaVersion":2,"Metadata":{"ImageID":"%s","ImageConfig":{"architecture":"amd64","os":"linux"}},
 "Results":[{"Class":"lang-pkgs","Packages":[{"Identifier":{"PURL":"pkg:maven/org.example/app@1.0"}}]}]}`, cfg.Digest)), 0o600))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ubuntu/releases/20.04":
			fmt.Fprint(w, `{"result":{"isEol":true,"eolFrom":"2025-05-31"}}`)
		case "/full":
			fmt.Fprint(w, `{"result":[]}`)
		default:
			fmt.Fprint(w, `{"result":{"isEol":false}}`)
		}
	}))
	t.Cleanup(server.Close)
	return func(t testing.TB, mode string) {
		t.Helper()
		dir := t.TempDir()
		file := filepath.Join(dir, mode+".json")
		layout := filepath.Join(dir, "out")
		vex := filepath.Join(dir, "vex.json")
		args := []string{
			"--debug", "patch", "-w", filepath.Join(dir, "work"), "--input-oci-layout", root, "--oci-dir", layout, "--tag", "example.org/sample:patched",
			"--eol-api-url", server.URL, "--exit-on-eol", "--lifecycle-output", file, "-o", vex,
		}
		addr := os.Getenv("COPA_BUILDKIT_ADDR")
		if addr != "" {
			args = append(args, "--addr", addr)
		}
		if mode == "empty-report" {
			args = append(args, "-r", report)
		}
		start := time.Now()
		text, err := exec.CommandContext(t.Context(), cli, args...).CombinedOutput()
		t.Logf("%s in %s: %s", mode, time.Since(start), text)
		require.Error(t, err)
		require.Contains(t, string(text), "EOL operating system: ubuntu 20.04")
		if addr != "" {
			require.Contains(t, string(text), "Read lifecycle inventory from BuildKit worker")
		}
		require.NoDirExists(t, layout)
		require.NoFileExists(t, vex)
		encoded, err := os.ReadFile(file)
		require.NoError(t, err)
		var doc struct{ Results []lifecycle.Result }
		require.NoError(t, json.Unmarshal(encoded, &doc))
		require.Len(t, doc.Results, 1)
		r := doc.Results[0]
		require.Equal(t, lifecycle.Complete, r.Inspection, string(encoded))
		require.Equal(t, desc.Digest.String(), r.Digest)
		require.Equal(t, lifecycle.EOL, r.OSStatus())
		require.Contains(t, string(encoded), "/srv/.hidden/abc123")
		require.Contains(t, string(encoded), "/data/copy")
		require.Contains(t, string(encoded), `"name": "go"`)
		require.Contains(t, string(encoded), `"name": "sample"`)
		if mode == "empty-report" {
			require.Contains(t, string(encoded), "pkg:maven/org.example/app@1.0")
		}
	}
}
