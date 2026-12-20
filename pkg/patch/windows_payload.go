package patch

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/opencontainers/go-digest"
)

// A COPY-only application is identified from the actual layer contents, not
// from image history (which can be incomplete or arbitrary text).
type windowsFiles struct {
	entries      map[string]windowsFile
	minLayerSize int64
}

type windowsFile struct {
	path string
	hash digest.Digest
}

type windowsLayerKind int

const (
	appLayer windowsLayerKind = iota
	runtimeLayer
	outputLayer
	maxWindowsLayer = 512 << 20
	// Limit both path length and entry count across all layers. This bounds
	// retained path bytes even for compressed tar archives with long PAX names.
	maxWindowsPath    = 260
	maxWindowsEntries = 65536
	dotnetDir         = "Files/Program Files/dotnet"
)

func verifyWindowsParent(src, parent *windowsImage, family windowsFamily) error {
	prefix := parent.manifest.Layers
	if parent.version != src.version || len(prefix) >= len(src.manifest.Layers) {
		return fmt.Errorf("image does not extend Microsoft parent %s at the same OS revision", parent.ref)
	}
	for i, layer := range prefix {
		if parent.config.RootFS.DiffIDs[i] != src.config.RootFS.DiffIDs[i] {
			return fmt.Errorf("layer %d does not match Microsoft parent %s", i, parent.ref)
		}
		if layer.Digest == src.manifest.Layers[i].Digest {
			continue
		}
		// Some builders recompress Windows layers. Do not trust the input
		// config's claimed DiffID without hashing the actual uncompressed tar.
		limit := int64(1 << 30)
		// The two Server Core OS layers can each expand to several GiB.
		// Keep the smaller caps for Nano Server, runtimes and app files.
		if family.dotnetFlavor == "windowsservercore" && i < family.osLayers {
			limit = 8 << 30
		}
		if err := checkWindowsLayer(src, i, limit, nil); err != nil {
			return fmt.Errorf("verify recompressed parent layer %d: %w", i, err)
		}
	}
	return nil
}

func inspectWindowsApp(src *windowsImage, start int, layout windowsAppLayout) (*windowsFiles, error) {
	files := &windowsFiles{}
	for i := start; i < len(src.manifest.Layers); i++ {
		if err := readWindowsLayer(src, i, files, appLayer, layout); err != nil {
			return nil, fmt.Errorf("unsupported Windows app layer %d: %w", i, err)
		}
	}
	for _, entry := range files.entries {
		if entry.hash != "" {
			return files, nil
		}
	}
	return nil, errors.New("no application files found in the Windows payload")
}

func checkWindowsLayer(img *windowsImage, i int, maxBytes int64, inspect func(*tar.Reader) error) error {
	layer, err := img.image.LayerByDigest(img.manifest.Layers[i].Digest)
	if err != nil {
		return err
	}
	r, err := layer.Uncompressed()
	if err != nil {
		return err
	}
	defer r.Close()
	limit := &io.LimitedReader{R: r, N: maxBytes + 1}
	diff := digest.Canonical.Digester()
	stream := io.TeeReader(limit, diff.Hash())
	if inspect != nil {
		err = inspect(tar.NewReader(stream))
	}
	// Include tar end markers and padding in the DiffID. Read one byte
	// beyond the cap so a limit reached mid-file is not reported as a
	// truncated archive, while a genuinely short stream keeps its error.
	if err == nil {
		_, err = io.Copy(io.Discard, stream)
	}
	if limit.N == 0 {
		return fmt.Errorf("uncompressed Windows layer exceeds the %d MiB inspection limit", maxBytes>>20)
	}
	if err != nil {
		return err
	}
	if diff.Digest().String() != img.config.RootFS.DiffIDs[i].String() {
		return errors.New("unexpected Windows layer DiffID")
	}
	return nil
}

func readWindowsLayer(img *windowsImage, i int, files *windowsFiles, kind windowsLayerKind, layout windowsAppLayout) error {
	return checkWindowsLayer(img, i, maxWindowsLayer, func(tr *tar.Reader) error {
		for {
			h, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			if err := files.add(h, tr, kind, layout); err != nil {
				return fmt.Errorf("%q: %w", h.Name, err)
			}
		}
	})
}

func (files *windowsFiles) add(h *tar.Header, r io.Reader, kind windowsLayerKind, layout windowsAppLayout) error {
	// A sparse file can expand beyond the enclosing tar stream limit.
	for key := range h.PAXRecords {
		if strings.HasPrefix(key, "GNU.sparse.") {
			return errors.New("sparse Windows files are not supported")
		}
	}
	// Microsoft's Server Core runtime COPY layers repeat this OS junction.
	// It is not part of the runtime ZIP. Never allow it in app or output layers.
	if kind == runtimeLayer && h.Typeflag == tar.TypeSymlink && h.Name == "Files/Documents and Settings" &&
		h.Linkname == `C:\Users` && h.Size == 0 && h.PAXRecords["MSWINDOWS.fileattr"] == "1046" {
		return nil
	}
	dir := h.Typeflag == tar.TypeDir
	if (!dir && h.Typeflag != tar.TypeReg) || h.Linkname != "" {
		return errors.New("links and special files are not supported")
	}
	name := strings.TrimSuffix(h.Name, "/")
	if name == "" || len(name) > maxWindowsPath || !dir && h.Name != name || path.Clean(name) != name || strings.ContainsAny(name, `\:`) {
		return errors.New("invalid Windows layer path")
	}
	if dir && (name == "Hives" || name == "Files" || (kind != appLayer && name == "Files/Program Files")) {
		return nil
	}
	if strings.HasPrefix(name, "Hives/") && !dir && kind != outputLayer {
		return checkWindowsHive(name, h.Size, r)
	}
	isApp := kind != runtimeLayer && layout.allows(name, dir)
	isRuntime := kind != appLayer && (name == dotnetDir && dir || strings.HasPrefix(name, dotnetDir+"/"))
	if !isApp && !isRuntime {
		return errors.New("unexpected file outside the allowed Windows payload")
	}
	for part := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(strings.ToLower(part), ".wh.") || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return errors.New("whiteout or ambiguous Windows path")
		}
	}
	if kind == appLayer || kind == outputLayer {
		// The Linux Windows differ generates default ACLs. Refuse custom
		// permissions, reparse points and alternate data streams rather than
		// silently stripping them. These are the default Windows COPY ACLs.
		acl := digest.FromString(h.PAXRecords["MSWINDOWS.rawsd"]).Encoded()
		attr := h.PAXRecords["MSWINDOWS.fileattr"]
		if dir {
			if acl != "854e2b6410a659e4d60ef61a8a5af30cc428a3993da95863d114cf73f3de7fd9" || (attr != "16" && attr != "5136") {
				return errors.New("unsupported directory attributes or ACL")
			}
		} else if acl != "ec531f963417bec9a10cb4d4a2ee42db12f83787852ff58bdc3bc1e75b9ceb9d" || attr != "32" {
			return errors.New("unsupported file attributes or ACL")
		}
	}
	// BuildKit may materialize an implicit parent directory. Account for
	// those as well as explicit directories, including empty ones.
	for parent := path.Dir(name); parent != "Files"; parent = path.Dir(parent) {
		if err := files.record(parent, ""); err != nil {
			return err
		}
	}
	if dir {
		return files.record(name, "")
	}
	if h.Size < 0 || h.Size > maxWindowsLayer {
		return fmt.Errorf("file exceeds the %d MiB inspection limit", maxWindowsLayer>>20)
	}
	// BuildKit combines the app and runtime into one tar. Count each file's
	// header and padded body across all COPY layers before building. The
	// exported layer check also covers directories, PAX records and padding.
	const block = 512
	entrySize := block + (h.Size+block-1)/block*block
	if files.minLayerSize+entrySize > maxWindowsLayer {
		return fmt.Errorf("combined Windows application and runtime exceed the %d MiB output layer limit", maxWindowsLayer>>20)
	}
	d, err := digest.FromReader(r)
	if err != nil {
		return err
	}
	if err := files.record(name, d); err != nil {
		return err
	}
	files.minLayerSize += entrySize
	return nil
}

func (files *windowsFiles) record(name string, hash digest.Digest) error {
	key := strings.ToUpper(name)
	if prev, exists := files.entries[key]; exists {
		if prev.path == name && prev.hash == "" && hash == "" {
			return nil
		}
		return errors.New("overlapping Windows payload paths")
	}
	if len(files.entries) >= maxWindowsEntries {
		return errors.New("too many Windows payload entries")
	}
	if files.entries == nil {
		files.entries = make(map[string]windowsFile)
	}
	files.entries[key] = windowsFile{strings.Clone(name), hash}
	return nil
}

// Native Windows builders emit five small registry deltas even for COPY and
// metadata-only layers. Allow only the two known LTSC 2022 byte layouts: empty
// or SYSTEM with just ControlSet001/Control/Windows Containers/CryptoSpecializeNeeded=1.
// Ignore only the header timestamp and the last-write FILETIMEs of the known
// key nodes. A different layout or any other registry state must fail closed.
func checkWindowsHive(name string, size int64, r io.Reader) error {
	if size != 8192 {
		return errors.New("unsupported Windows registry changes")
	}
	data := make([]byte, 8192)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	clear(data[512:520])
	clear(data[4136:4144])
	var expected string
	switch name {
	case "Hives/DefaultUser_Delta", "Hives/Sam_Delta", "Hives/Security_Delta", "Hives/Software_Delta":
		expected = "f77528c15db688a3a0dd43dba82905056a7899a658f27278796184609af35b4b"
	case "Hives/System_Delta":
		clear(data[4408:4416])
		clear(data[4520:4528])
		clear(data[4624:4632])
		expected = "949509ab6de38c1518c2d57f5e23a06147ba5bee4ecbcf6e3537c10e34cdc7f0"
	default:
		return errors.New("unknown Windows registry hive")
	}
	if digest.FromBytes(data).Encoded() != expected {
		return errors.New("custom Windows registry changes are not supported")
	}
	return nil
}
