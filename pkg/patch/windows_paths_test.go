package patch

import (
	"archive/tar"
	"bytes"
	"io"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/static"
	v1types "github.com/google/go-containerregistry/pkg/v1/types"
	gwclient "github.com/moby/buildkit/frontend/gateway/client"
	"github.com/moby/buildkit/solver/pb"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	fstypes "github.com/tonistiigi/fsutil/types"

	"github.com/project-copacetic/copacetic/mocks"
)

func TestWindowsAppCopyPaths(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cfg    v1.Config
		layers []string
		copies []string
	}{
		{
			"NATS",
			v1.Config{Entrypoint: []string{`C:\nats-server.exe`}, Cmd: []string{"--config", "nats-server.conf"}},
			[]string{"nats-server.conf", "nats-server.exe"},
			[]string{"/nats-server.exe", "/nats-server.conf"},
		},
		{"Traefik", v1.Config{Entrypoint: []string{"/traefik"}}, []string{"traefik.exe"}, []string{"/traefik.exe"}},
		{"Windows Exporter", v1.Config{Entrypoint: []string{"windows_exporter.exe"}}, []string{"windows_exporter.exe"}, []string{"/windows_exporter.exe"}},
		{"literal escaped CMD", v1.Config{ArgsEscaped: true, Cmd: []string{`C:\server.exe`}}, []string{"server.exe"}, []string{"/server.exe"}},
		{"external config", v1.Config{Entrypoint: []string{"server.exe"}, Cmd: []string{"--config", "server.conf"}}, []string{"server.exe"}, []string{"/server.exe"}},
		{"root CMD", v1.Config{WorkingDir: `C:\`, Cmd: []string{"C:/server.exe"}}, []string{"Server.EXE"}, []string{"/Server.EXE"}},
		{"private directory", v1.Config{WorkingDir: `C:\service`}, []string{"Service/bin/app.exe", "Service/resources/logo.png"}, []string{"/Service"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os := static.NewLayer([]byte("old"), v1types.OCIUncompressedLayer)
			layers := []v1.Layer{os}
			for _, file := range tc.layers {
				layers = append(layers, windowsTestFileLayer(t, "Files/"+file))
			}
			src := windowsTestImage(t, 999, layers...)
			src.config.Config = tc.cfg
			parent := windowsTestImage(t, 999, os)
			base := windowsTestImage(t, 1000, static.NewLayer([]byte("new"), v1types.OCIUncompressedLayer))
			plan, err := prepareWindows(t.Context(), src, base, parent, windowsFamilies[0], nil)
			require.NoError(t, err)
			require.Equal(t, tc.cfg.WorkingDir, plan.config.Config.WorkingDir)
			def, err := plan.state().Marshal(t.Context())
			require.NoError(t, err)
			var copies []string
			for _, raw := range def.Def {
				var op pb.Op
				require.NoError(t, op.UnmarshalVT(raw))
				for _, a := range op.GetFile().GetActions() {
					cp := a.GetCopy()
					require.NotNil(t, cp)
					require.Equal(t, cp.Src, cp.Dest)
					require.False(t, cp.FollowSymlink)
					require.False(t, cp.AllowWildcard)
					copies = append(copies, cp.Src)
				}
			}
			require.Equal(t, tc.copies, copies)
		})
	}
}

func TestWindowsRootConfigArgument(t *testing.T) {
	cfg := v1.Config{Entrypoint: []string{`.\server.exe`}}
	for _, arg := range []string{`--config=server.conf`, `.\server.conf`, `--config=.\server.conf`, `-c=C:\Server.CONF`} {
		cfg.Cmd = []string{arg}
		layout, err := windowsLayout(&cfg, false)
		require.NoError(t, err)
		require.Equal(t, "Files/server.conf", layout.conf, arg)
	}
	for _, arg := range []string{`--config=other.conf`, `--config=..\server.conf`, `--config=\\server.conf`, `D:\server.conf`, `.//server.conf`, `--config=bin/server.conf`} {
		cfg.Cmd = []string{arg}
		layout, err := windowsLayout(&cfg, false)
		require.NoError(t, err)
		require.Empty(t, layout.conf, arg)
	}
}

func TestWindowsAppLayoutRestrictions(t *testing.T) {
	for _, wd := range []string{`D:\app`, `C:app`, `C:\Windows`, `C:\Users`, `C:\App\subdir`, `\ProgramData`, `C:\Program Files`, `\\server\share`, `/../app`, `/AUX`, `/COM1.log`, `/app.`} {
		_, err := windowsLayout(&v1.Config{WorkingDir: wd}, false)
		require.Error(t, err, wd)
	}
	for _, exe := range []string{`C:\Windows\system32\cmd.exe`, `\\server\app.exe`, `app.exe:stream`, `app.exe `, `*.exe`, `C:app.exe`, `../app.exe`, `app.cmd`, `NUL.exe`, `LPT1.exe`, ""} {
		_, err := windowsLayout(&v1.Config{Entrypoint: []string{exe}}, false)
		require.Error(t, err, exe)
	}
	for _, cfg := range []v1.Config{
		{},
		{WorkingDir: "/app", Volumes: map[string]struct{}{"/data": {}}},
		{WorkingDir: "/app", OnBuild: []string{"COPY . ."}},
		{ArgsEscaped: true, Entrypoint: []string{"app.exe --config server.conf"}},
		{ArgsEscaped: true, Entrypoint: []string{"app.exe"}, Cmd: []string{"--config server.conf"}},
	} {
		_, err := windowsLayout(&cfg, false)
		require.Error(t, err)
	}
	cfg := &v1.Config{Entrypoint: []string{"server.exe"}}
	_, err := windowsLayout(cfg, true)
	require.Error(t, err, ".NET must have a private application directory")
	layout, err := windowsLayout(cfg, false)
	require.NoError(t, err)
	for _, name := range []string{"Files/server.conf", "Files/unrelated.exe", "Files/app/other.dll", "Files/Windows/server.exe", "files/server.exe", "Files/.wh.server.exe", "Files/server.exe:stream"} {
		for _, kind := range []windowsLayerKind{appLayer, outputLayer} {
			require.Error(t, new(windowsFiles).add(windowsTestHeader(name), strings.NewReader("app"), kind, layout), name)
		}
	}
	cfg.Cmd = []string{"--config", "server.conf"}
	layout, err = windowsLayout(cfg, false)
	require.NoError(t, err)
	files := &windowsFiles{}
	require.NoError(t, files.add(windowsTestHeader("Files/server.conf"), strings.NewReader("app"), appLayer, layout))
	_, err = layout.copyPaths(files)
	require.ErrorContains(t, err, "missing")
}

func TestWindowsBaseOverlap(t *testing.T) {
	for _, tc := range []struct {
		name, old, new string
		wantErr        bool
	}{
		{"clear", "Windows", "Users", false},
		{"historical", "APP.EXE", "Users", true},
		{"serviced", "Windows", "/App.Conf", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &mocks.MockGWClient{}
			for _, entry := range []string{tc.old, tc.new} {
				ref := &mocks.MockReference{}
				ref.On("ReadDir", mock.Anything, gwclient.ReadDirRequest{Path: "/"}).Return([]*fstypes.Stat{{Path: entry}}, nil).Once()
				res := gwclient.NewResult()
				res.SetRef(ref)
				client.On("Solve", mock.Anything, mock.Anything).Return(res, nil).Once()
			}
			src := windowsTestImage(t, 999, windowsTestAppLayer(t))
			base := windowsTestImage(t, 1000, windowsTestAppLayer(t))
			// The named config is not in the app layer; neither base may supply it.
			layout := windowsAppLayout{exe: "Files/app.exe", conf: "Files/app.conf"}
			p := windowsPlan{source: src, base: base, parentLayers: 1, layout: layout, appPaths: []string{"/app.exe"}}
			err := p.checkCopyDestinations(t.Context(), client)
			if tc.wantErr {
				require.ErrorContains(t, err, "overlaps")
			} else {
				require.NoError(t, err)
				client.AssertExpectations(t)
			}
		})
	}
}

func TestWindowsLayerLimit(t *testing.T) {
	const capBytes = 1 << 20
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "Files/app/data", Size: capBytes}))
	_, err := tw.Write(make([]byte, capBytes))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	check := func(data []byte, limit int64) error {
		img := windowsTestImage(t, 999, static.NewLayer(data, v1types.OCIUncompressedLayer))
		return checkWindowsLayer(img, 0, limit, func(tr *tar.Reader) error {
			if _, err := tr.Next(); err != nil {
				return err
			}
			_, err := io.CopyN(io.Discard, tr, capBytes)
			return err
		})
	}
	require.NoError(t, check(buf.Bytes(), int64(buf.Len())))
	require.ErrorContains(t, check(buf.Bytes(), capBytes), "1 MiB inspection limit")
	require.ErrorContains(t, check(buf.Bytes(), int64(buf.Len()-1)), "inspection limit")
	require.ErrorIs(t, check(buf.Bytes()[:capBytes-1], capBytes), io.ErrUnexpectedEOF)
}

func TestWindowsCombinedLayerLimit(t *testing.T) {
	// Each small file needs at least one tar header and one padded data block.
	// Seed the budget near the limit instead of allocating a 512 MiB fixture.
	files := &windowsFiles{minLayerSize: maxWindowsLayer - 2048}
	layout := windowsAppLayout{dir: "Files/app"}
	img := windowsTestImage(t, 999,
		windowsTestFileLayer(t, "Files/app/a"),
		windowsTestFileLayer(t, "Files/app/b"),
		windowsTestFileLayer(t, "Files/app/c"),
		windowsTestFileLayer(t, dotnetDir+"/dotnet.exe"),
	)
	require.NoError(t, readWindowsLayer(img, 0, files, appLayer, layout))
	require.NoError(t, readWindowsLayer(img, 1, files, appLayer, layout))
	require.Equal(t, int64(maxWindowsLayer), files.minLayerSize)
	require.ErrorContains(t, readWindowsLayer(img, 2, files, appLayer, layout), "512 MiB output layer limit")
	require.ErrorContains(t, readWindowsLayer(img, 3, files, runtimeLayer, windowsAppLayout{}), "512 MiB output layer limit")
}

func TestWindowsConfigKeyValidation(t *testing.T) {
	for _, input := range []string{
		`{"config":{"workingdir":"C:\\Windows","WorkingDir":"C:\\app"}}`,
		`{"Config":{"Entrypoint":["other.exe"],"EntryPoint":["app.exe"]}}`,
		`{"config":{"Env":[],"Env":null}}`,
		`{"config":{"\u004cabels":{},"labels":{}}}`,
		`{"config":{},"CONFIG":{}}`,
	} {
		require.ErrorContains(t, validateWindowsConfigKeys([]byte(input), true), "duplicate Windows configuration key")
	}
	require.NoError(t, validateWindowsConfigKeys([]byte(`{"config":{"Labels":{"Key":"A","key":"B"}}}`), true))
}
