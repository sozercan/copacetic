package patch

import (
	"archive/tar"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/static"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	specs "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

func TestWindowsFamilySelection(t *testing.T) {
	layer := func(label string) v1.Layer { return static.NewLayer([]byte(label), v1types.OCIUncompressedLayer) }
	app := windowsTestAppLayer(t)
	for _, release := range []struct {
		build int
		tag   string
	}{{20348, "ltsc2022"}, {26100, "ltsc2025"}} {
		t.Run(release.tag, func(t *testing.T) {
			// Deliberately omit os.features. Neither OSVersion nor architecture
			// distinguishes these two Microsoft parents.
			nano, core, update := layer("Nano Server"), layer("Server Core"), layer("update")
			parents := map[string]*windowsImage{
				"nanoserver": windowsTestRelease(t, release.build, 100, nano),
				"servercore": windowsTestRelease(t, release.build, 100, core, update),
			}
			read := func(_ context.Context, ref string) (*windowsImage, error) {
				for repo, img := range parents {
					if ref == "mcr.microsoft.com/windows/"+repo+":"+img.config.OSVersion+"-amd64" {
						return img, nil
					}
				}
				return nil, errors.New("unexpected parent " + ref)
			}
			for repo, parent := range parents {
				t.Run(repo, func(t *testing.T) {
					layers, err := parent.image.Layers()
					require.NoError(t, err)
					src := windowsTestRelease(t, release.build, 100, append(layers, app)...)
					family, matched, err := matchWindowsParent(t.Context(), src, nil, read)
					require.NoError(t, err)
					require.Same(t, parent, matched)
					wantTarget := "mcr.microsoft.com/windows/" + repo + ":" + release.tag + "-amd64"
					require.Equal(t, wantTarget, family.target(src.version.ltsc))
					newLayers := append([]v1.Layer(nil), layers...)
					newLayers[len(newLayers)-1] = layer("serviced layer")
					base := windowsTestRelease(t, release.build, 101, newLayers...)
					src.config.OSFeatures = []string{"win32k"}
					if repo == "nanoserver" {
						_, err := prepareWindows(t.Context(), src, base, parent, family, nil)
						require.ErrorContains(t, err, "win32k")
						src.config.OSFeatures = nil
					}
					plan, err := prepareWindows(t.Context(), src, base, parent, family, nil)
					require.NoError(t, err)
					require.Equal(t, wantTarget, plan.origin[specs.AnnotationBaseImageName])
					require.Equal(t, src.config.OSFeatures, plan.config.OSFeatures)
					result := windowsTestRelease(t, release.build, 101, append(newLayers, app)...)
					result.config.Config = plan.config.Config
					result.config.OSFeatures = plan.config.OSFeatures
					result.manifest.Annotations = plan.origin
					result.image, err = mutate.ConfigFile(result.image, result.config)
					require.NoError(t, err)
					require.NoError(t, plan.verify(result))
					last := len(newLayers) - 1
					result.manifest.Layers[last] = parent.manifest.Layers[last]
					require.ErrorContains(t, plan.verify(result), "base layer")
					result.manifest.Layers[last] = base.manifest.Layers[last]
					result.config.RootFS.DiffIDs[last] = parent.config.RootFS.DiffIDs[last]
					require.ErrorContains(t, plan.verify(result), "base layer")
					base.version.ltsc = "different"
					_, err = prepareWindows(t.Context(), src, base, parent, family, nil)
					require.ErrorContains(t, err, "cannot service")
				})
			}
			wrong := windowsTestRelease(t, release.build, 100, core, layer("other update"), app)
			_, _, err := matchWindowsParent(t.Context(), wrong, nil, read)
			require.ErrorContains(t, err, "no matching")
		})
	}
}

func TestWindowsParentLookupFailures(t *testing.T) {
	os := static.NewLayer([]byte("os"), v1types.OCIUncompressedLayer)
	parent := windowsTestImage(t, 3, os)
	src := windowsTestImage(t, 3, os, windowsTestAppLayer(t))
	read := func(context.Context, string) (*windowsImage, error) { return parent, nil }
	_, _, err := matchWindowsParent(t.Context(), src, nil, read)
	require.ErrorContains(t, err, "ambiguous")
	denied := &transport.Error{StatusCode: http.StatusForbidden}
	for _, blocked := range []string{"/nanoserver:", "/servercore:"} {
		read = func(_ context.Context, ref string) (*windowsImage, error) {
			if strings.Contains(ref, blocked) {
				return nil, denied
			}
			return parent, nil
		}
		_, got, err := matchWindowsParent(t.Context(), src, nil, read)
		require.NoError(t, err)
		require.Same(t, parent, got)
		_, _, err = matchWindowsParent(t.Context(), windowsTestImage(t, 4, os, windowsTestAppLayer(t)), nil, read)
		require.ErrorIs(t, err, denied)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = matchWindowsParent(ctx, src, nil, read)
	require.ErrorIs(t, err, context.Canceled)
}

func TestWindowsRuntimeLayouts(t *testing.T) {
	for _, tc := range []struct {
		flavor    string
		firstCopy int
	}{{"nanoserver", 5}, {"windowsservercore", 4}} {
		t.Run(tc.flavor, func(t *testing.T) {
			for _, web := range []bool{false, true} {
				rt := &windowsRuntime{version: "10.0.12", aspnet: web}
				layers := make([]v1.Layer, tc.firstCopy)
				for i := range layers {
					layers[i] = static.NewLayer([]byte{byte(i)}, v1types.OCIUncompressedLayer)
				}
				layers = append(layers, windowsTestFileLayer(t, dotnetDir+"/dotnet.exe"))
				product := "runtime"
				if web {
					product = "aspnet"
					layers = append(layers, static.NewLayer([]byte("env"), v1types.OCIUncompressedLayer), windowsTestFileLayer(t, dotnetDir+"/web.dll"))
				}
				parent := windowsTestRelease(t, 26100, 7, layers...)
				src := windowsTestRelease(t, 26100, 7, append(layers, windowsTestAppLayer(t))...)
				read := func(_ context.Context, ref string) (*windowsImage, error) {
					if ref == "mcr.microsoft.com/dotnet/"+product+":10.0.12-"+tc.flavor+"-ltsc2025" {
						return parent, nil
					}
					return nil, &transport.Error{StatusCode: 404}
				}
				family, _, err := matchWindowsParent(t.Context(), src, rt, read)
				require.NoError(t, err)
				require.Equal(t, tc.flavor == "windowsservercore", strings.Contains(family.dotnetPath, "WindowsPowerShell"))
				files := &windowsFiles{}
				require.NoError(t, rt.inspect(parent, files, family.runtimeCopy))
				require.Contains(t, files.entries, strings.ToUpper(dotnetDir+"/dotnet.exe"))
				_, hasWeb := files.entries[strings.ToUpper(dotnetDir+"/web.dll")]
				require.Equal(t, web, hasWeb)
				require.ErrorContains(t, rt.inspect(src, files, family.runtimeCopy), "unrecognized")
			}
		})
	}
}

func TestWindowsRuntimeJunction(t *testing.T) {
	h := &tar.Header{Name: "Files/Documents and Settings", Linkname: `C:\Users`, Typeflag: tar.TypeSymlink, PAXRecords: map[string]string{"MSWINDOWS.fileattr": "1046"}}
	files := &windowsFiles{}
	require.NoError(t, files.add(h, nil, runtimeLayer, windowsAppLayout{}))
	require.Empty(t, files.entries)
	for _, kind := range []windowsLayerKind{appLayer, outputLayer} {
		require.ErrorContains(t, files.add(h, nil, kind, windowsAppLayout{}), "links")
	}
	h.Linkname = `C:\Windows`
	require.ErrorContains(t, files.add(h, nil, runtimeLayer, windowsAppLayout{}), "links")
}
