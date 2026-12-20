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
	"math"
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
	// MaxManifestBytes bounds manifest allocation in Open/Verify (64 MiB).
	MaxManifestBytes uint64 = 64 << 20
	// MaxTOCBytes bounds entry table-of-contents allocation (64 MiB).
	MaxTOCBytes uint64 = 64 << 20
	// MaxEntryBytes bounds a single entry's packed and unpacked size (512 MiB).
	MaxEntryBytes uint64 = 512 << 20
	// MaxEntryCount bounds the number of entries in an artifact.
	MaxEntryCount uint64 = 100000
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

// MerkleRoot is a deterministic SHA-256 digest over sorted entry metadata
// records (kind, path, mode, raw length, content digest, and symlink target).
// It is not a Merkle tree over the entry payload bytes.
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
	var gzBuf bytes.Buffer
	copyBuf := make([]byte, 32*1024)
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
			f, rerr := os.Open(full)
			if rerr != nil {
				return nil, fmt.Errorf("format: read %s: %w", rel, rerr)
			}
			rawLen := uint64(linfo.Size())
			if totalRaw > math.MaxUint64-rawLen {
				_ = f.Close()
				return nil, fmt.Errorf("format: unpacked size overflow")
			}
			h := sha256.New()
			startOff := payloadBuf.Len()
			var (
				n    int64
				cerr error
			)
			if useGzip && rawLen > 64 {
				gzBuf.Reset()
				zw := gzip.NewWriter(&gzBuf)
				n, cerr = io.CopyBuffer(io.MultiWriter(h, zw), f, copyBuf)
				zerr := zw.Close()
				_ = f.Close()
				if cerr != nil {
					return nil, fmt.Errorf("format: read %s: %w", rel, cerr)
				}
				if zerr == nil && uint64(gzBuf.Len()) < uint64(n) {
					ent.Compressed = true
					ent.PackedLen = uint64(gzBuf.Len())
					ent.Offset = uint64(startOff)
					if ent.Offset > math.MaxUint64-ent.PackedLen || ent.Offset+ent.PackedLen > uint64(math.MaxInt-startOff) {
						return nil, fmt.Errorf("format: payload size overflow")
					}
					payloadBuf.Write(gzBuf.Bytes())
				} else {
					f2, oerr := os.Open(full)
					if oerr != nil {
						return nil, fmt.Errorf("format: read %s: %w", rel, oerr)
					}
					ent.Offset = uint64(startOff)
					n, cerr = io.CopyBuffer(&payloadBuf, f2, copyBuf)
					_ = f2.Close()
					if cerr != nil {
						return nil, fmt.Errorf("format: read %s: %w", rel, cerr)
					}
					ent.PackedLen = uint64(n)
				}
			} else {
				ent.Offset = uint64(startOff)
				n, cerr = io.CopyBuffer(io.MultiWriter(h, &payloadBuf), f, copyBuf)
				_ = f.Close()
				if cerr != nil {
					return nil, fmt.Errorf("format: read %s: %w", rel, cerr)
				}
				ent.PackedLen = uint64(n)
			}
			ent.Kind = EntryFile
			ent.RawLen = uint64(n)
			totalRaw += ent.RawLen
			sum := h.Sum(nil)
			ent.SHA256 = "sha256:" + hex.EncodeToString(sum)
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

	if uint64(len(staged)) > MaxEntryCount {
		return nil, fmt.Errorf("format: entry count %d exceeds limit %d", len(staged), MaxEntryCount)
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
	if uint64(len(manifestJSON)) > MaxManifestBytes {
		return nil, fmt.Errorf("format: manifest length %d exceeds limit %d bytes", len(manifestJSON), MaxManifestBytes)
	}
	tocJSON, err := json.Marshal(entries)
	if err != nil {
		return nil, fmt.Errorf("format: marshal entry TOC: %w", err)
	}
	if uint64(len(tocJSON)) > MaxTOCBytes {
		return nil, fmt.Errorf("format: entry TOC length %d exceeds limit %d bytes", len(tocJSON), MaxTOCBytes)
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
	manifestLength := uint64(len(manifestJSON))
	tocLength := uint64(len(tocJSON))
	if manifestOffset > math.MaxUint64-manifestLength {
		return nil, fmt.Errorf("format: manifest offset overflow")
	}
	tocOffset := manifestOffset + manifestLength
	if tocOffset > math.MaxUint64-tocLength {
		return nil, fmt.Errorf("format: entry TOC offset overflow")
	}
	rawPayloadStart := tocOffset + tocLength
	payloadOffset := alignUp(rawPayloadStart, align)
	if payloadOffset < rawPayloadStart || payloadOffset > math.MaxUint64-uint64(payloadBuf.Len()) {
		return nil, fmt.Errorf("format: payload offset/length overflow")
	}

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
	if _, err := io.ReadFull(io.LimitReader(f, HeaderSize), page0); err != nil {
		return nil, fmt.Errorf("format: read header: %w", err)
	}
	hdr, err := decodeHeader(page0)
	if err != nil {
		return nil, err
	}

	// Enforce explicit bounds before allocating/reading manifest, TOC, or payload.
	// All offset+length checks use subtraction against the file size to avoid
	// uint64 overflow from crafted headers.
	fileSize := uint64(stat.Size())
	if hdr.ManifestLength > MaxManifestBytes {
		return nil, fmt.Errorf("format: manifest length %d exceeds limit %d bytes", hdr.ManifestLength, MaxManifestBytes)
	}
	if hdr.EntryTOCSize > MaxTOCBytes {
		return nil, fmt.Errorf("format: entry TOC length %d exceeds limit %d bytes", hdr.EntryTOCSize, MaxTOCBytes)
	}
	if hdr.EntryCount > MaxEntryCount {
		return nil, fmt.Errorf("format: entry count %d exceeds limit %d", hdr.EntryCount, MaxEntryCount)
	}
	if hdr.ManifestOffset > fileSize || hdr.ManifestLength > fileSize-hdr.ManifestOffset {
		return nil, fmt.Errorf("format: %s truncated (manifest at %d+%d beyond size %d)", path, hdr.ManifestOffset, hdr.ManifestLength, fileSize)
	}
	if hdr.EntryTOCOffset > fileSize || hdr.EntryTOCSize > fileSize-hdr.EntryTOCOffset {
		return nil, fmt.Errorf("format: %s truncated (entry TOC at %d+%d beyond size %d)", path, hdr.EntryTOCOffset, hdr.EntryTOCSize, fileSize)
	}
	if hdr.PayloadOffset > fileSize || hdr.PayloadLength > fileSize-hdr.PayloadOffset {
		return nil, fmt.Errorf("format: %s truncated (payload at %d+%d beyond size %d)", path, hdr.PayloadOffset, hdr.PayloadLength, fileSize)
	}

	mBuf, err := readBoundedSection(f, hdr.ManifestOffset, hdr.ManifestLength, MaxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("format: read manifest: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(mBuf, &manifest); err != nil {
		return nil, fmt.Errorf("format: decode manifest: %w", err)
	}

	tocBuf, err := readBoundedSection(f, hdr.EntryTOCOffset, hdr.EntryTOCSize, MaxTOCBytes)
	if err != nil {
		return nil, fmt.Errorf("format: read entry TOC: %w", err)
	}
	var entries []Entry
	if err := json.Unmarshal(tocBuf, &entries); err != nil {
		return nil, fmt.Errorf("format: decode entry TOC: %w", err)
	}
	if uint64(len(entries)) > MaxEntryCount {
		return nil, fmt.Errorf("format: entry count %d exceeds limit %d", len(entries), MaxEntryCount)
	}
	for _, ent := range entries {
		if ent.PackedLen > MaxEntryBytes || ent.RawLen > MaxEntryBytes {
			return nil, fmt.Errorf("format: entry %q exceeds maximum entry size %d bytes (packed %d, raw %d)", ent.Path, MaxEntryBytes, ent.PackedLen, ent.RawLen)
		}
		if ent.Kind == EntryFile && (ent.Offset > hdr.PayloadLength || ent.PackedLen > hdr.PayloadLength-ent.Offset) {
			return nil, fmt.Errorf("format: entry %q exceeds payload bounds", ent.Path)
		}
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

	// Enforce per-entry size limits and the profile disk budget against the
	// total uncompressed entry sizes before reading/decompressing any payload.
	var totalUnpacked uint64
	seenPaths := make(map[string]struct{}, len(art.Entries))
	for _, ent := range art.Entries {
		cleanPath := filepath.ToSlash(filepath.Clean(filepath.FromSlash(ent.Path)))
		if _, exists := seenPaths[cleanPath]; exists {
			return nil, fmt.Errorf("format: duplicate entry path %q", cleanPath)
		}
		seenPaths[cleanPath] = struct{}{}
		if ent.Kind == EntrySymlink {
			resolvedTarget := filepath.Clean(filepath.Join(filepath.Dir(filepath.FromSlash(cleanPath)), filepath.FromSlash(ent.Target)))
			if filepath.IsAbs(ent.Target) || resolvedTarget == ".." || strings.HasPrefix(resolvedTarget, ".."+string(filepath.Separator)) {
				return nil, fmt.Errorf("format: symlink %q target %q escapes artifact root", ent.Path, ent.Target)
			}
		}
		if ent.PackedLen > MaxEntryBytes || ent.RawLen > MaxEntryBytes {
			return nil, fmt.Errorf("format: entry %q exceeds maximum entry size %d bytes", ent.Path, MaxEntryBytes)
		}
		if totalUnpacked > ^uint64(0)-ent.RawLen {
			return nil, fmt.Errorf("format: unpacked size overflow")
		}
		totalUnpacked += ent.RawLen
	}
	if art.Manifest.Profile.MaxDiskBytes > 0 {
		budget := uint64(art.Manifest.Profile.MaxDiskBytes)
		if totalUnpacked > budget {
			return nil, fmt.Errorf("format: unpacked size %d bytes exceeds hardware profile %q disk budget %d bytes", totalUnpacked, art.Manifest.Profile.Name, budget)
		}
		if art.Header.UnpackedBytes > budget {
			return nil, fmt.Errorf("format: unpacked size %d bytes exceeds hardware profile %q disk budget %d bytes", art.Header.UnpackedBytes, art.Manifest.Profile.Name, budget)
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
		if ent.Offset > art.Header.PayloadLength || ent.PackedLen > art.Header.PayloadLength-ent.Offset {
			return nil, fmt.Errorf("format: entry %q exceeds payload bounds", ent.Path)
		}
		buf, err := readBoundedSection(f, art.Header.PayloadOffset+ent.Offset, ent.PackedLen, MaxEntryBytes)
		if err != nil {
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
	_, statErr := os.Lstat(destDir)
	created := os.IsNotExist(statErr)
	if err := materializeArtifact(art, destDir); err != nil {
		if created {
			_ = os.RemoveAll(destDir)
		}
		return err
	}
	return nil
}

// Stack verifies a base .cell plus zero or more .cellpack delta layers against
// the base's BaseABIHash and materializes the combined rootfs into destDir atomically.
func Stack(basePath string, packPaths []string, destDir string) (string, error) {
	if strings.TrimSpace(destDir) == "" {
		return "", fmt.Errorf("format: Stack destDir must not be empty")
	}
	cleanDest := filepath.Clean(destDir)
	if cleanDest == string(filepath.Separator) || cleanDest == "." {
		return "", fmt.Errorf("format: Stack destDir %q is unsafe", destDir)
	}
	if absBase, berr := filepath.Abs(basePath); berr == nil {
		if absDest, derr := filepath.Abs(cleanDest); derr == nil {
			baseDir := filepath.Dir(absBase)
			if rel, rerr := filepath.Rel(baseDir, absDest); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && absDest == absBase {
				return "", fmt.Errorf("format: Stack destDir %q collides with base artifact %q", destDir, basePath)
			}
		}
	}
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
		if err := checkPackManifestABI(baseArt.Manifest, pArt.Manifest, pp); err != nil {
			return "", err
		}
		packs = append(packs, pArt)
		fmt.Fprintln(h, pArt.Header.MerkleRootHex())
	}

	parent := filepath.Dir(cleanDest)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", err
	}
	stageDir, err := os.MkdirTemp(parent, ".cells-stack-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if stageDir != "" {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if err := materializeArtifact(baseArt, stageDir); err != nil {
		return "", err
	}
	for _, pArt := range packs {
		if err := materializeArtifact(pArt, stageDir); err != nil {
			return "", err
		}
	}
	if err := os.RemoveAll(cleanDest); err != nil {
		return "", err
	}
	if err := os.Rename(stageDir, cleanDest); err != nil {
		return "", err
	}
	stageDir = ""
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func checkPackManifestABI(baseM, packM Manifest, packPath string) error {
	if baseM.GOOS != "" && packM.GOOS != "" && baseM.GOOS != packM.GOOS {
		return fmt.Errorf("format: pack %s GOOS %q != base %q", packPath, packM.GOOS, baseM.GOOS)
	}
	if baseM.GOARCH != "" && packM.GOARCH != "" && baseM.GOARCH != packM.GOARCH {
		return fmt.Errorf("format: pack %s GOARCH %q != base %q", packPath, packM.GOARCH, baseM.GOARCH)
	}
	if baseM.ABI != "" && packM.ABI != "" && baseM.ABI != packM.ABI {
		return fmt.Errorf("format: pack %s ABI %q != base %q", packPath, packM.ABI, baseM.ABI)
	}
	return nil
}

// readBoundedSection reads length bytes at offset, refusing to allocate more
// than max bytes. It uses io.LimitReader over a SectionReader so a crafted
// length cannot force an unbounded allocation.
func readBoundedSection(f *os.File, offset, length, max uint64) ([]byte, error) {
	if length > max {
		return nil, fmt.Errorf("format: section length %d exceeds limit %d bytes", length, max)
	}
	if offset > uint64(math.MaxInt64) || length > uint64(math.MaxInt64) {
		return nil, fmt.Errorf("format: section offset/length out of range (offset %d, length %d)", offset, length)
	}
	sr := io.NewSectionReader(f, int64(offset), int64(length))
	buf, err := io.ReadAll(io.LimitReader(sr, int64(length)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(buf)) != length {
		return nil, fmt.Errorf("format: truncated section at offset %d (want %d bytes, got %d)", offset, length, len(buf))
	}
	return buf, nil
}

func isPathWithinDir(dir, candidate string) bool {
	dir = filepath.Clean(dir)
	candidate = filepath.Clean(candidate)
	if candidate == dir {
		return true
	}
	rel, err := filepath.Rel(dir, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ensureParentWithinDest validates the existing ancestors of target's parent
// via EvalSymlinks, creates the parent directories, re-validates the resolved
// parent, and returns the resolved parent directory inside dest.
func ensureParentWithinDest(cleanDest, resolvedDest, target string) (string, error) {
	parent := filepath.Dir(target)
	existing := parent
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		if existing == cleanDest {
			break
		}
		up := filepath.Dir(existing)
		if up == existing {
			break
		}
		existing = up
	}
	resolvedExisting, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return "", fmt.Errorf("format: resolve parent directory %q: %w", existing, err)
	}
	if !isPathWithinDir(resolvedDest, resolvedExisting) {
		return "", fmt.Errorf("format: parent directory %q resolves outside destination %q", existing, resolvedDest)
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", err
	}
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", fmt.Errorf("format: resolve parent directory %q: %w", parent, err)
	}
	if !isPathWithinDir(resolvedDest, resolvedParent) {
		return "", fmt.Errorf("format: parent directory %q resolves outside destination %q", parent, resolvedDest)
	}
	info, err := os.Stat(resolvedParent)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("format: parent %q is not a directory", parent)
	}
	return resolvedParent, nil
}

// existingParentWithinDest validates target's parent without creating it.
// It reports exists=false when the parent does not exist at all.
func existingParentWithinDest(cleanDest, resolvedDest, target string) (string, bool, error) {
	parent := filepath.Dir(target)
	if _, err := os.Lstat(parent); err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", false, fmt.Errorf("format: resolve parent directory %q: %w", parent, err)
	}
	if !isPathWithinDir(resolvedDest, resolvedParent) {
		return "", false, fmt.Errorf("format: parent directory %q resolves outside destination %q", parent, resolvedDest)
	}
	info, err := os.Stat(resolvedParent)
	if err != nil {
		return "", false, err
	}
	if !info.IsDir() {
		return "", false, fmt.Errorf("format: parent %q is not a directory", parent)
	}
	return resolvedParent, true, nil
}

func validateSymlinkTarget(cleanDest, resolvedDest, resolvedParent, linkTarget string) error {
	return validateSymlinkTargetDepth(cleanDest, resolvedDest, resolvedParent, linkTarget, 0)
}

func validateSymlinkTargetDepth(cleanDest, resolvedDest, resolvedParent, linkTarget string, depth int) error {
	if depth > 40 {
		return fmt.Errorf("format: symlink target %q has too many levels of indirection", linkTarget)
	}
	if strings.TrimSpace(linkTarget) == "" {
		return fmt.Errorf("format: symlink with empty target")
	}
	var candidate string
	if filepath.IsAbs(linkTarget) {
		candidate = filepath.Clean(linkTarget)
	} else {
		candidate = filepath.Join(resolvedParent, linkTarget)
	}
	if !isPathWithinDir(resolvedDest, candidate) && !isPathWithinDir(cleanDest, candidate) {
		return fmt.Errorf("format: symlink target %q resolves outside destination %q", linkTarget, resolvedDest)
	}
	// Resolve the longest existing ancestor (candidate itself when it exists)
	// to catch symlink chains that ultimately point outside, including
	// dangling chains EvalSymlinks cannot fully resolve.
	existing := candidate
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		up := filepath.Dir(existing)
		if up == existing {
			break
		}
		existing = up
	}
	if _, err := os.Lstat(existing); err != nil {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(existing); err == nil {
		if !isPathWithinDir(resolvedDest, resolved) {
			return fmt.Errorf("format: symlink target %q resolves outside destination %q", linkTarget, resolvedDest)
		}
		return nil
	}
	// EvalSymlinks failed (e.g. dangling symlink): follow one link manually.
	if info, err := os.Lstat(existing); err == nil && info.Mode()&os.ModeSymlink != 0 {
		next, err := os.Readlink(existing)
		if err != nil {
			return err
		}
		return validateSymlinkTargetDepth(cleanDest, resolvedDest, filepath.Dir(existing), next, depth+1)
	}
	return nil
}

// materializeArtifact unpacks a verified artifact into destDir, refusing
// symlink escapes and masking setuid/setgid/sticky bits on created files.
func materializeArtifact(art *Artifact, destDir string) error {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	cleanDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	cleanDest = filepath.Clean(cleanDest)
	resolvedDest, err := filepath.EvalSymlinks(cleanDest)
	if err != nil {
		return fmt.Errorf("format: resolve dest %q: %w", destDir, err)
	}
	resolvedDest = filepath.Clean(resolvedDest)

	f, err := os.Open(art.Path)
	if err != nil {
		return err
	}
	defer f.Close()

	for _, ent := range art.Entries {
		cleanRel := filepath.ToSlash(filepath.Clean(ent.Path))
		if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") || strings.HasPrefix(cleanRel, "/") {
			return fmt.Errorf("format: unsafe path %q in artifact", ent.Path)
		}
		target := filepath.Join(cleanDest, filepath.FromSlash(cleanRel))

		if ent.Kind == EntryWhiteout {
			resolvedParent, exists, err := existingParentWithinDest(cleanDest, resolvedDest, target)
			if err != nil {
				return err
			}
			if !exists {
				continue
			}
			actual := filepath.Join(resolvedParent, filepath.Base(target))
			info, err := os.Lstat(actual)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return err
			}
			if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				if err := os.RemoveAll(actual); err != nil {
					return err
				}
			} else if err := os.Remove(actual); err != nil {
				// Remove the link/file itself; never follow a symlink.
				return err
			}
			continue
		}

		resolvedParent, err := ensureParentWithinDest(cleanDest, resolvedDest, target)
		if err != nil {
			return err
		}
		actualTarget := filepath.Join(resolvedParent, filepath.Base(target))

		switch ent.Kind {
		case EntryDir:
			mode := fs.FileMode(ent.Mode) & 0o777
			if mode == 0 {
				mode = 0o755
			}
			if info, err := os.Lstat(actualTarget); err == nil {
				if info.Mode()&os.ModeSymlink != 0 {
					// A directory symlink is only acceptable when it resolves
					// to a directory inside dest; regular files below still
					// refuse to write through a final symlink component.
					resolved, err := filepath.EvalSymlinks(actualTarget)
					if err != nil {
						return fmt.Errorf("format: resolve directory %q: %w", ent.Path, err)
					}
					if !isPathWithinDir(resolvedDest, resolved) {
						return fmt.Errorf("format: refusing to materialize directory %q through symlink outside destination", ent.Path)
					}
					rinfo, err := os.Stat(resolved)
					if err != nil {
						return err
					}
					if !rinfo.IsDir() {
						return fmt.Errorf("format: cannot materialize directory %q over non-directory", ent.Path)
					}
					continue
				}
				if !info.IsDir() {
					return fmt.Errorf("format: cannot materialize directory %q over non-directory", ent.Path)
				}
				continue
			} else if err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := os.MkdirAll(actualTarget, mode); err != nil {
				return err
			}
		case EntrySymlink:
			if err := validateSymlinkTarget(cleanDest, resolvedDest, resolvedParent, ent.Target); err != nil {
				return err
			}
			if info, err := os.Lstat(actualTarget); err == nil {
				if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
					if err := os.RemoveAll(actualTarget); err != nil {
						return err
					}
				} else if err := os.Remove(actualTarget); err != nil {
					return err
				}
			} else if err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := os.Symlink(ent.Target, actualTarget); err != nil {
				return err
			}
		case EntryFile:
			if ent.PackedLen > MaxEntryBytes || ent.RawLen > MaxEntryBytes {
				return fmt.Errorf("format: entry %q exceeds maximum entry size %d bytes", ent.Path, MaxEntryBytes)
			}
			if ent.Offset > art.Header.PayloadLength || ent.PackedLen > art.Header.PayloadLength-ent.Offset {
				return fmt.Errorf("format: entry %q exceeds payload bounds", ent.Path)
			}
			buf, err := readBoundedSection(f, art.Header.PayloadOffset+ent.Offset, ent.PackedLen, MaxEntryBytes)
			if err != nil {
				return err
			}
			raw, err := decompressEntry(ent, buf)
			if err != nil {
				return err
			}
			// Mask off setuid/setgid/sticky and any other non-perm bits.
			mode := fs.FileMode(ent.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			if info, err := os.Lstat(actualTarget); err == nil {
				if info.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("format: refusing to write file %q through symlink", ent.Path)
				}
				if info.IsDir() {
					return fmt.Errorf("format: cannot write file %q over directory", ent.Path)
				}
				if err := os.Remove(actualTarget); err != nil {
					return err
				}
			} else if err != nil && !os.IsNotExist(err) {
				return err
			}
			out, err := os.OpenFile(actualTarget, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			if _, err := out.Write(raw); err != nil {
				_ = out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		}
	}
	return nil
}

func decompressEntry(ent Entry, buf []byte) ([]byte, error) {
	if ent.RawLen > MaxEntryBytes || ent.PackedLen > MaxEntryBytes || uint64(len(buf)) > MaxEntryBytes {
		return nil, fmt.Errorf("format: entry %q exceeds maximum entry size %d bytes", ent.Path, MaxEntryBytes)
	}
	if !ent.Compressed {
		return buf, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	// Bound decompression by both the declared raw length (when set) and the
	// absolute entry limit so a gzip bomb cannot force unbounded allocation.
	limit := MaxEntryBytes
	if ent.RawLen > 0 && ent.RawLen < limit {
		limit = ent.RawLen
	}
	raw, err := io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(raw)) > limit {
		return nil, fmt.Errorf("format: decompressed entry %q exceeds declared raw length %d bytes", ent.Path, limit)
	}
	return raw, nil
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
