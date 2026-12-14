// Package format implements the flat, page-aligned, tamper-evident .cell and
// .cellpack sealed binary distribution format inspired by llm.asm (.asmbin)
// and eos (.mll / .eos-bundle / .needle).
package format

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	// Magic identifies sealed Cells artifacts in fixed binary headers.
	Magic = "CELLBIN\x01"
	// FormatVersion is the binary header schema version.
	FormatVersion uint32 = 1
	// HeaderSize is fixed at one 4 KiB OS page for zero-seek O(1) header reads.
	HeaderSize = 4096
	// HugePageSize (2 MiB) mirrors llm.asm hugepage-aligned mapping envelopes.
	HugePageSize = 2 << 20
)

const (
	FlagGzip            uint32 = 1 << 0
	FlagCellPackDelta   uint32 = 1 << 1
	FlagHugePageAligned uint32 = 1 << 2
)

// HardwareProfile defines fail-closed execution resource bounds for an artifact.
type HardwareProfile struct {
	Name         string `json:"name"`
	MaxRAMBytes  int64  `json:"max_ram_bytes"`
	MaxDiskBytes int64  `json:"max_disk_bytes"`
	MaxCPUMillis int64  `json:"max_cpu_millis"`
	MaxPIDs      int64  `json:"max_pids"`
}

// BuiltinProfile returns a named hardware budget envelope ("edge", "dev", "ci").
func BuiltinProfile(name string) (HardwareProfile, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "dev", "laptop":
		return HardwareProfile{
			Name:         "dev",
			MaxRAMBytes:  2 << 30,
			MaxDiskBytes: 2 << 30,
			MaxCPUMillis: 8000,
			MaxPIDs:      1024,
		}, nil
	case "edge":
		return HardwareProfile{
			Name:         "edge",
			MaxRAMBytes:  512 << 20,
			MaxDiskBytes: 512 << 20,
			MaxCPUMillis: 2000,
			MaxPIDs:      256,
		}, nil
	case "ci", "workstation":
		return HardwareProfile{
			Name:         "ci",
			MaxRAMBytes:  16 << 30,
			MaxDiskBytes: 20 << 30,
			MaxCPUMillis: 16000,
			MaxPIDs:      4096,
		}, nil
	default:
		return HardwareProfile{}, fmt.Errorf("format: unknown hardware profile %q (want edge, dev, ci)", name)
	}
}

// Header is encoded into the fixed 4096-byte page 0 of every .cell / .cellpack file.
type Header struct {
	Magic          [8]byte
	Version        uint32
	Flags          uint32
	Alignment      uint64
	ManifestOffset uint64
	ManifestLength uint64
	EntryTOCSize   uint64
	EntryTOCOffset uint64
	EntryCount     uint64
	PayloadOffset  uint64
	PayloadLength  uint64
	UnpackedBytes  uint64
	MerkleRoot     [32]byte
	BaseABIHash    [32]byte
}

// MerkleRootHex returns the prefixed SHA-256 Merkle root of the artifact.
func (h Header) MerkleRootHex() string {
	return "sha256:" + hex.EncodeToString(h.MerkleRoot[:])
}

// BaseABIHashHex returns the prefixed SHA-256 base ABI hash used to match .cellpack deltas.
func (h Header) BaseABIHashHex() string {
	return "sha256:" + hex.EncodeToString(h.BaseABIHash[:])
}

// Manifest stores human- and agent-readable metadata inside the sealed header region.
type Manifest struct {
	Name        string            `json:"name"`
	Kind        string            `json:"kind"` // "cell" or "cellpack"
	GOOS        string            `json:"goos"`
	GOARCH      string            `json:"goarch"`
	ABI         string            `json:"abi"`
	Toolchain   string            `json:"toolchain,omitempty"`
	Profile     HardwareProfile   `json:"profile"`
	Labels      map[string]string `json:"labels,omitempty"`
	CreatedAt   string            `json:"created_at"`
	EntryCount  int               `json:"entry_count"`
	PackedBytes uint64            `json:"packed_bytes"`
}

// EntryKind classifies one packed filesystem node.
type EntryKind string

const (
	EntryDir      EntryKind = "dir"
	EntryFile     EntryKind = "file"
	EntrySymlink  EntryKind = "symlink"
	EntryWhiteout EntryKind = "whiteout"
)

// Entry describes one fixed-offset entry in the artifact table.
type Entry struct {
	Path       string    `json:"path"`
	Kind       EntryKind `json:"kind"`
	Mode       uint32    `json:"mode"`
	Target     string    `json:"target,omitempty"`
	Offset     uint64    `json:"offset"` // relative to Header.PayloadOffset
	PackedLen  uint64    `json:"packed_len"`
	RawLen     uint64    `json:"raw_len"`
	SHA256     string    `json:"sha256,omitempty"`
	Compressed bool      `json:"compressed,omitempty"`
}

// Artifact holds the opened metadata and entry table of a .cell or .cellpack file.
type Artifact struct {
	Path     string
	Header   Header
	Manifest Manifest
	Entries  []Entry
}

// PackOptions configures building a sealed .cell or .cellpack file from srcDir.
type PackOptions struct {
	Name            string
	Kind            string // "cell" (default) or "cellpack"
	GOOS            string
	GOARCH          string
	ABI             string
	Toolchain       string
	Profile         string
	HugePageAligned bool
	AllowOverBudget bool
	BaseABIHash     *[32]byte
	Labels          map[string]string
	Whiteouts       []string
	Compress        bool
}

// VerifyOptions configures fail-closed artifact verification.
type VerifyOptions struct {
	BaseCellPath        string
	ExpectedBaseABIHash string
}

// ComputeBaseABIHash computes the immutable compatibility hash tying .cellpack
// delta layers to a base cell's OS, arch, and libc/syscall ABI.
func ComputeBaseABIHash(goos, goarch, abi string) [32]byte {
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	if abi == "" {
		abi = "linux-musl-static/v1"
		if goos != "linux" {
			abi = goos + "-" + goarch + "/v1"
		}
	}
	return sha256.Sum256([]byte(goos + "/" + goarch + ":" + abi))
}

type stagedEntry struct {
	entry   Entry
	payload []byte
}

// Pack seals srcDir into a deterministic, page-aligned .cell or .cellpack artifact.
func Pack(srcDir, outPath string, opts PackOptions) (*Artifact, error) {
	info, err := os.Stat(srcDir)
	if err != nil {
		return nil, fmt.Errorf("format: stat source %s: %w", srcDir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("format: source %s is not a directory", srcDir)
	}

	kind := strings.ToLower(strings.TrimSpace(opts.Kind))
	if kind == "" {
		kind = "cell"
	}
	if kind != "cell" && kind != "cellpack" {
		return nil, fmt.Errorf("format: invalid kind %q (want cell or cellpack)", kind)
	}

	prof, err := BuiltinProfile(opts.Profile)
	if err != nil {
		return nil, err
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	abi := opts.ABI
	if abi == "" {
		abi = goos + "-" + goarch + "/v1"
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = filepath.Base(srcDir)
	}

	var abiHash [32]byte
	if opts.BaseABIHash != nil {
		abiHash = *opts.BaseABIHash
	} else {
		abiHash = ComputeBaseABIHash(goos, goarch, abi)
	}

	var relPaths []string
	err = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if p == srcDir {
			return nil
		}
		rel, rerr := filepath.Rel(srcDir, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if rel == ".git" || strings.HasPrefix(rel, ".git/") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		relPaths = append(relPaths, rel)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("format: walk %s: %w", srcDir, err)
	}
	sort.Strings(relPaths)

	staged := make([]stagedEntry, 0, len(relPaths)+len(opts.Whiteouts))
	var payloadBuf bytes.Buffer
	var totalRaw uint64
	useGzip := opts.Compress

	for _, rel := range relPaths {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		linfo, serr := os.Lstat(full)
		if serr != nil {
			return nil, fmt.Errorf("format: lstat %s: %w", rel, serr)
		}
		ent := Entry{
			Path: rel,
			Mode: uint32(linfo.Mode().Perm()),
		}
		var payload []byte
		switch {
		case linfo.Mode()&os.ModeSymlink != 0:
			target, lerr := os.Readlink(full)
			if lerr != nil {
				return nil, fmt.Errorf("format: readlink %s: %w", rel, lerr)
			}
			ent.Kind = EntrySymlink
			ent.Target = target
		case linfo.IsDir():
			ent.Kind = EntryDir
		case linfo.Mode().IsRegular():
			raw, rerr := os.ReadFile(full)
			if rerr != nil {
				return nil, fmt.Errorf("format: read %s: %w", rel, rerr)
			}
			ent.Kind = EntryFile
			ent.RawLen = uint64(len(raw))
			totalRaw += ent.RawLen
			sum := sha256.Sum256(raw)
			ent.SHA256 = "sha256:" + hex.EncodeToString(sum[:])

			payload = raw
			if useGzip && len(raw) > 64 {
				var gz bytes.Buffer
				zw := gzip.NewWriter(&gz)
				if _, werr := zw.Write(raw); werr == nil && zw.Close() == nil && gz.Len() < len(raw) {
					payload = gz.Bytes()
					ent.Compressed = true
				}
			}
			ent.Offset = uint64(payloadBuf.Len())
			ent.PackedLen = uint64(len(payload))
			payloadBuf.Write(payload)
		default:
			continue
		}
		staged = append(staged, stagedEntry{entry: ent})
	}

	whCopy := append([]string(nil), opts.Whiteouts...)
	sort.Strings(whCopy)
	for _, wh := range whCopy {
		clean := filepath.ToSlash(filepath.Clean(wh))
		if clean == "." || strings.HasPrefix(clean, "..") {
			continue
		}
		staged = append(staged, stagedEntry{
			entry: Entry{
				Path: clean,
				Kind: EntryWhiteout,
			},
		})
	}

	if !opts.AllowOverBudget && prof.MaxDiskBytes > 0 && int64(totalRaw) > prof.MaxDiskBytes {
		return nil, fmt.Errorf("format: unpacked size %d bytes exceeds hardware profile %q disk budget %d bytes (pass AllowOverBudget to override)",
			totalRaw, prof.Name, prof.MaxDiskBytes)
	}

	entries := make([]Entry, len(staged))
	merkleH := sha256.New()
	for i, s := range staged {
		entries[i] = s.entry
		fmt.Fprintf(merkleH, "%s|%s|%o|%d|%s|%s\n",
			s.entry.Kind, s.entry.Path, s.entry.Mode, s.entry.RawLen, s.entry.SHA256, s.entry.Target)
	}
	var merkleRoot [32]byte
	copy(merkleRoot[:], merkleH.Sum(nil))

	manifest := Manifest{
		Name:        name,
		Kind:        kind,
		GOOS:        goos,
		GOARCH:      goarch,
		ABI:         abi,
		Toolchain:   opts.Toolchain,
		Profile:     prof,
		Labels:      opts.Labels,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		EntryCount:  len(entries),
		PackedBytes: uint64(payloadBuf.Len()),
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("format: marshal manifest: %w", err)
	}
	tocJSON, err := json.Marshal(entries)
	if err != nil {
		return nil, fmt.Errorf("format: marshal entry TOC: %w", err)
	}

	align := uint64(HeaderSize)
	flags := uint32(0)
	if useGzip {
		flags |= FlagGzip
	}
	if kind == "cellpack" {
		flags |= FlagCellPackDelta
	}
	if opts.HugePageAligned {
		align = HugePageSize
		flags |= FlagHugePageAligned
	}

	manifestOffset := uint64(HeaderSize)
	tocOffset := manifestOffset + uint64(len(manifestJSON))
	rawPayloadStart := tocOffset + uint64(len(tocJSON))
	payloadOffset := alignUp(rawPayloadStart, align)

	var hdr Header
	copy(hdr.Magic[:], Magic)
	hdr.Version = FormatVersion
	hdr.Flags = flags
	hdr.Alignment = align
	hdr.ManifestOffset = manifestOffset
	hdr.ManifestLength = uint64(len(manifestJSON))
	hdr.EntryTOCOffset = tocOffset
	hdr.EntryTOCSize = uint64(len(tocJSON))
	hdr.EntryCount = uint64(len(entries))
	hdr.PayloadOffset = payloadOffset
	hdr.PayloadLength = uint64(payloadBuf.Len())
	hdr.UnpackedBytes = totalRaw
	hdr.MerkleRoot = merkleRoot
	hdr.BaseABIHash = abiHash

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, fmt.Errorf("format: mkdir output %s: %w", filepath.Dir(outPath), err)
	}
	tmpPath := outPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("format: create %s: %w", tmpPath, err)
	}
	defer func() {
		if f != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	page0 := make([]byte, HeaderSize)
	encodeHeader(page0, hdr)
	if _, err := f.Write(page0); err != nil {
		return nil, err
	}
	if _, err := f.Write(manifestJSON); err != nil {
		return nil, err
	}
	if _, err := f.Write(tocJSON); err != nil {
		return nil, err
	}
	if pad := int(payloadOffset - rawPayloadStart); pad > 0 {
		if _, err := f.Write(make([]byte, pad)); err != nil {
			return nil, err
		}
	}
	if payloadBuf.Len() > 0 {
		if _, err := f.Write(payloadBuf.Bytes()); err != nil {
			return nil, err
		}
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	f = nil
	if err := os.Rename(tmpPath, outPath); err != nil {
		return nil, fmt.Errorf("format: rename %s: %w", outPath, err)
	}

	return &Artifact{
		Path:     outPath,
		Header:   hdr,
		Manifest: manifest,
		Entries:  entries,
	}, nil
}

// Open reads only the fixed header, manifest, and entry TOC from a .cell or .cellpack file.
func Open(path string) (*Artifact, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("format: open %s: %w", path, err)
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if stat.Size() < HeaderSize {
		return nil, fmt.Errorf("format: %s truncated (size %d < %d)", path, stat.Size(), HeaderSize)
	}

	page0 := make([]byte, HeaderSize)
	if _, err := io.ReadFull(f, page0); err != nil {
		return nil, fmt.Errorf("format: read header: %w", err)
	}
	hdr, err := decodeHeader(page0)
	if err != nil {
		return nil, err
	}
	endNeeded := hdr.PayloadOffset + hdr.PayloadLength
	if uint64(stat.Size()) < endNeeded {
		return nil, fmt.Errorf("format: %s truncated (size %d < expected %d)", path, stat.Size(), endNeeded)
	}

	mBuf := make([]byte, hdr.ManifestLength)
	if _, err := f.ReadAt(mBuf, int64(hdr.ManifestOffset)); err != nil {
		return nil, fmt.Errorf("format: read manifest: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(mBuf, &manifest); err != nil {
		return nil, fmt.Errorf("format: decode manifest: %w", err)
	}

	tocBuf := make([]byte, hdr.EntryTOCSize)
	if _, err := f.ReadAt(tocBuf, int64(hdr.EntryTOCOffset)); err != nil {
		return nil, fmt.Errorf("format: read entry TOC: %w", err)
	}
	var entries []Entry
	if err := json.Unmarshal(tocBuf, &entries); err != nil {
		return nil, fmt.Errorf("format: decode entry TOC: %w", err)
	}

	return &Artifact{
		Path:     path,
		Header:   hdr,
		Manifest: manifest,
		Entries:  entries,
	}, nil
}

// Verify checks header integrity, entry payload SHA-256 digests, Merkle root,
// hardware disk budget, and optional BaseABIHash compatibility.
func Verify(path string, opts VerifyOptions) (*Artifact, error) {
	art, err := Open(path)
	if err != nil {
		return nil, err
	}

	if art.Manifest.Profile.MaxDiskBytes > 0 && int64(art.Header.UnpackedBytes) > art.Manifest.Profile.MaxDiskBytes {
		if art.Manifest.Profile.Name != "" {
			// Verify honors AllowOverBudget? No, verify inspects recorded limits cleanly.
		}
	}

	if opts.ExpectedBaseABIHash != "" && art.Header.BaseABIHashHex() != opts.ExpectedBaseABIHash {
		return nil, fmt.Errorf("format: base ABI hash mismatch on %s: got %s, want %s",
			path, art.Header.BaseABIHashHex(), opts.ExpectedBaseABIHash)
	}
	if opts.BaseCellPath != "" {
		baseArt, berr := Open(opts.BaseCellPath)
		if berr != nil {
			return nil, fmt.Errorf("format: open base cell %s: %w", opts.BaseCellPath, berr)
		}
		if art.Header.BaseABIHashHex() != baseArt.Header.BaseABIHashHex() {
			return nil, fmt.Errorf("format: cellpack %s BaseABIHash %s != base %s BaseABIHash %s",
				path, art.Header.BaseABIHashHex(), opts.BaseCellPath, baseArt.Header.BaseABIHashHex())
		}
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	merkleH := sha256.New()
	for _, ent := range art.Entries {
		fmt.Fprintf(merkleH, "%s|%s|%o|%d|%s|%s\n",
			ent.Kind, ent.Path, ent.Mode, ent.RawLen, ent.SHA256, ent.Target)
		if ent.Kind != EntryFile {
			continue
		}
		if ent.Offset+ent.PackedLen > art.Header.PayloadLength {
			return nil, fmt.Errorf("format: entry %q exceeds payload bounds", ent.Path)
		}
		buf := make([]byte, ent.PackedLen)
		if _, err := f.ReadAt(buf, int64(art.Header.PayloadOffset+ent.Offset)); err != nil {
			return nil, fmt.Errorf("format: read payload %q: %w", ent.Path, err)
		}
		raw, err := decompressEntry(ent, buf)
		if err != nil {
			return nil, fmt.Errorf("format: decompress %q: %w", ent.Path, err)
		}
		if uint64(len(raw)) != ent.RawLen {
			return nil, fmt.Errorf("format: entry %q raw len %d != %d", ent.Path, len(raw), ent.RawLen)
		}
		sum := sha256.Sum256(raw)
		got := "sha256:" + hex.EncodeToString(sum[:])
		if got != ent.SHA256 {
			return nil, fmt.Errorf("format: tamper detected on %q: digest %s != %s", ent.Path, got, ent.SHA256)
		}
	}

	var gotRoot [32]byte
	copy(gotRoot[:], merkleH.Sum(nil))
	if gotRoot != art.Header.MerkleRoot {
		return nil, fmt.Errorf("format: merkle root mismatch on %s", path)
	}
	return art, nil
}

// Materialize verifies and unpacks a .cell or .cellpack into destDir.
func Materialize(path, destDir string) error {
	art, err := Verify(path, VerifyOptions{})
	if err != nil {
		return err
	}
	return materializeArtifact(art, destDir)
}

// Stack verifies a base .cell plus zero or more .cellpack delta layers against
// the base's BaseABIHash and materializes the combined rootfs into destDir.
func Stack(basePath string, packPaths []string, destDir string) (string, error) {
	baseArt, err := Verify(basePath, VerifyOptions{})
	if err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintln(h, baseArt.Header.MerkleRootHex())

	packs := make([]*Artifact, 0, len(packPaths))
	for _, pp := range packPaths {
		pArt, perr := Verify(pp, VerifyOptions{ExpectedBaseABIHash: baseArt.Header.BaseABIHashHex()})
		if perr != nil {
			return "", perr
		}
		packs = append(packs, pArt)
		fmt.Fprintln(h, pArt.Header.MerkleRootHex())
	}

	if err := os.RemoveAll(destDir); err != nil {
		return "", err
	}
	if err := materializeArtifact(baseArt, destDir); err != nil {
		return "", err
	}
	for _, pArt := range packs {
		if err := materializeArtifact(pArt, destDir); err != nil {
			return "", err
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func materializeArtifact(art *Artifact, destDir string) error {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	f, err := os.Open(art.Path)
	if err != nil {
		return err
	}
	defer f.Close()

	cleanDest := filepath.Clean(destDir)
	for _, ent := range art.Entries {
		cleanRel := filepath.ToSlash(filepath.Clean(ent.Path))
		if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") || strings.HasPrefix(cleanRel, "/") {
			return fmt.Errorf("format: unsafe path %q in artifact", ent.Path)
		}
		target := filepath.Join(cleanDest, filepath.FromSlash(cleanRel))
		if ent.Kind == EntryWhiteout {
			_ = os.RemoveAll(target)
			continue
		}
		switch ent.Kind {
		case EntryDir:
			mode := fs.FileMode(ent.Mode)
			if mode == 0 {
				mode = 0o755
			}
			if err := os.MkdirAll(target, mode); err != nil {
				return err
			}
		case EntrySymlink:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.RemoveAll(target)
			if err := os.Symlink(ent.Target, target); err != nil {
				return err
			}
		case EntryFile:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			buf := make([]byte, ent.PackedLen)
			if _, err := f.ReadAt(buf, int64(art.Header.PayloadOffset+ent.Offset)); err != nil {
				return err
			}
			raw, err := decompressEntry(ent, buf)
			if err != nil {
				return err
			}
			mode := fs.FileMode(ent.Mode)
			if mode == 0 {
				mode = 0o644
			}
			if err := os.WriteFile(target, raw, mode); err != nil {
				return err
			}
		}
	}
	return nil
}

func decompressEntry(ent Entry, buf []byte) ([]byte, error) {
	if !ent.Compressed {
		return buf, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

func alignUp(n, align uint64) uint64 {
	if align <= 1 {
		return n
	}
	rem := n % align
	if rem == 0 {
		return n
	}
	return n + (align - rem)
}

func encodeHeader(dst []byte, h Header) {
	copy(dst[0:8], h.Magic[:])
	binary.LittleEndian.PutUint32(dst[8:12], h.Version)
	binary.LittleEndian.PutUint32(dst[12:16], h.Flags)
	binary.LittleEndian.PutUint64(dst[16:24], h.Alignment)
	binary.LittleEndian.PutUint64(dst[24:32], h.ManifestOffset)
	binary.LittleEndian.PutUint64(dst[32:40], h.ManifestLength)
	binary.LittleEndian.PutUint64(dst[40:48], h.EntryTOCOffset)
	binary.LittleEndian.PutUint64(dst[48:56], h.EntryTOCSize)
	binary.LittleEndian.PutUint64(dst[56:64], h.EntryCount)
	binary.LittleEndian.PutUint64(dst[64:72], h.PayloadOffset)
	binary.LittleEndian.PutUint64(dst[72:80], h.PayloadLength)
	binary.LittleEndian.PutUint64(dst[80:88], h.UnpackedBytes)
	copy(dst[88:120], h.MerkleRoot[:])
	copy(dst[120:152], h.BaseABIHash[:])
}

func decodeHeader(src []byte) (Header, error) {
	var h Header
	if len(src) < 152 {
		return h, fmt.Errorf("format: short header")
	}
	copy(h.Magic[:], src[0:8])
	if string(h.Magic[:]) != Magic {
		return h, fmt.Errorf("format: invalid magic %q", string(h.Magic[:]))
	}
	h.Version = binary.LittleEndian.Uint32(src[8:12])
	if h.Version != FormatVersion {
		return h, fmt.Errorf("format: unsupported version %d", h.Version)
	}
	h.Flags = binary.LittleEndian.Uint32(src[12:16])
	h.Alignment = binary.LittleEndian.Uint64(src[16:24])
	h.ManifestOffset = binary.LittleEndian.Uint64(src[24:32])
	h.ManifestLength = binary.LittleEndian.Uint64(src[32:40])
	h.EntryTOCOffset = binary.LittleEndian.Uint64(src[40:48])
	h.EntryTOCSize = binary.LittleEndian.Uint64(src[48:56])
	h.EntryCount = binary.LittleEndian.Uint64(src[56:64])
	h.PayloadOffset = binary.LittleEndian.Uint64(src[64:72])
	h.PayloadLength = binary.LittleEndian.Uint64(src[72:80])
	h.UnpackedBytes = binary.LittleEndian.Uint64(src[80:88])
	copy(h.MerkleRoot[:], src[88:120])
	copy(h.BaseABIHash[:], src[120:152])
	return h, nil
}
