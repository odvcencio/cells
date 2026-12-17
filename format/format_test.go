package format

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackVerifyStackAndTamperFailClosed(t *testing.T) {
	tmp := t.TempDir()
	baseSrc := filepath.Join(tmp, "base-src")
	if err := os.MkdirAll(filepath.Join(baseSrc, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseSrc, "bin", "tool"), []byte("#!/bin/sh\necho base\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseSrc, "old.txt"), []byte("obsolete"), 0o644); err != nil {
		t.Fatal(err)
	}

	baseCell := filepath.Join(tmp, "base.cell")
	abi := ComputeBaseABIHash("linux", "amd64", "linux-musl-static/v1")
	art, err := Pack(baseSrc, baseCell, PackOptions{
		Name:        "tiny-base",
		GOOS:        "linux",
		GOARCH:      "amd64",
		ABI:         "linux-musl-static/v1",
		Profile:     "dev",
		BaseABIHash: &abi,
		Compress:    true,
	})
	if err != nil {
		t.Fatalf("Pack base: %v", err)
	}
	if art.Header.PayloadOffset%HeaderSize != 0 {
		t.Fatalf("PayloadOffset=%d not aligned to 4KiB page", art.Header.PayloadOffset)
	}

	// Open & Verify succeed cleanly.
	if _, err := Open(baseCell); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := Verify(baseCell, VerifyOptions{}); err != nil {
		t.Fatalf("Verify base: %v", err)
	}

	// Matching .cellpack delta stacks cleanly and honors whiteouts.
	packSrc := filepath.Join(tmp, "pack-src")
	if err := os.MkdirAll(filepath.Join(packSrc, "go", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packSrc, "go", "bin", "go"), []byte("go-toolchain"), 0o755); err != nil {
		t.Fatal(err)
	}
	goPack := filepath.Join(tmp, "go.cellpack")
	if _, err := Pack(packSrc, goPack, PackOptions{
		Name:        "go-1.26",
		Kind:        "cellpack",
		GOOS:        "linux",
		GOARCH:      "amd64",
		ABI:         "linux-musl-static/v1",
		Profile:     "dev",
		BaseABIHash: &abi,
		Whiteouts:   []string{"old.txt"},
	}); err != nil {
		t.Fatalf("Pack cellpack: %v", err)
	}

	stackOut := filepath.Join(tmp, "stacked")
	digest, err := Stack(baseCell, []string{goPack}, stackOut)
	if err != nil || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("Stack: digest=%q err=%v", digest, err)
	}
	if _, err := os.Stat(filepath.Join(stackOut, "old.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected whiteout to remove old.txt")
	}
	if got, err := os.ReadFile(filepath.Join(stackOut, "go", "bin", "go")); err != nil || string(got) != "go-toolchain" {
		t.Fatalf("stacked go binary = %q, %v", string(got), err)
	}

	// Mismatched BaseABIHash fails closed.
	wrongABI := ComputeBaseABIHash("darwin", "arm64", "darwin-arm64/v1")
	badPack := filepath.Join(tmp, "wrong.cellpack")
	if _, err := Pack(packSrc, badPack, PackOptions{
		Name:        "wrong",
		Kind:        "cellpack",
		Profile:     "dev",
		BaseABIHash: &wrongABI,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Stack(baseCell, []string{badPack}, filepath.Join(tmp, "should-fail")); err == nil {
		t.Fatal("expected Stack to reject mismatched BaseABIHash")
	}

	// Single-byte payload tampering fails Verify.
	raw, err := os.ReadFile(baseCell)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xFF
	tampered := filepath.Join(tmp, "tampered.cell")
	if err := os.WriteFile(tampered, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(tampered, VerifyOptions{}); err == nil {
		t.Fatal("expected Verify to reject tampered .cell payload")
	}
}

// rebuildCellWithMutatedManifestAndEntries rewrites a packed artifact after
// mutating its manifest/entries, recomputing the Merkle root and header
// offsets so the result still passes integrity verification.
func rebuildCellWithMutatedManifestAndEntries(t *testing.T, srcPath, outPath string, mutate func(manifest *Manifest, entries []Entry)) string {
	t.Helper()
	art, err := Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, art.Header.PayloadLength)
	if _, err := src.ReadAt(payload, int64(art.Header.PayloadOffset)); err != nil {
		t.Fatal(err)
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}

	manifest := art.Manifest
	entries := append([]Entry(nil), art.Entries...)
	if mutate != nil {
		mutate(&manifest, entries)
	}

	merkleH := sha256.New()
	var unpacked uint64
	for _, ent := range entries {
		fmt.Fprintf(merkleH, "%s|%s|%o|%d|%s|%s\n", ent.Kind, ent.Path, ent.Mode, ent.RawLen, ent.SHA256, ent.Target)
		if ent.Kind == EntryFile {
			unpacked += ent.RawLen
		}
	}
	var merkleRoot [32]byte
	copy(merkleRoot[:], merkleH.Sum(nil))
	manifest.EntryCount = len(entries)

	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	tocJSON, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}

	hdr := art.Header
	hdr.ManifestLength = uint64(len(manifestJSON))
	hdr.EntryTOCOffset = uint64(HeaderSize) + hdr.ManifestLength
	hdr.EntryTOCSize = uint64(len(tocJSON))
	hdr.EntryCount = uint64(len(entries))
	hdr.UnpackedBytes = unpacked
	hdr.MerkleRoot = merkleRoot
	rawStart := hdr.EntryTOCOffset + hdr.EntryTOCSize
	hdr.PayloadOffset = alignUp(rawStart, hdr.Alignment)
	hdr.PayloadLength = uint64(len(payload))

	out, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	page0 := make([]byte, HeaderSize)
	encodeHeader(page0, hdr)
	if _, err := out.Write(page0); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write(manifestJSON); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write(tocJSON); err != nil {
		t.Fatal(err)
	}
	if pad := int(hdr.PayloadOffset - rawStart); pad > 0 {
		if _, err := out.Write(make([]byte, pad)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := out.Write(payload); err != nil {
		t.Fatal(err)
	}
	return outPath
}

func TestVerifyRejectsDuplicatePathsAndEscapingSymlinks(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "file"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	cell := filepath.Join(tmp, "duplicate.cell")
	if _, err := Pack(src, cell, PackOptions{Name: "duplicate", Profile: "dev", Whiteouts: []string{"file"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(cell, VerifyOptions{}); err == nil || !strings.Contains(err.Error(), `format: duplicate entry path "file"`) {
		t.Fatalf("Verify duplicate path error = %v", err)
	}

	linkSrc := filepath.Join(tmp, "link-src")
	if err := os.MkdirAll(linkSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("safe", filepath.Join(linkSrc, "link")); err != nil {
		t.Fatal(err)
	}
	linkCell := filepath.Join(tmp, "link.cell")
	if _, err := Pack(linkSrc, linkCell, PackOptions{Name: "link", Profile: "dev"}); err != nil {
		t.Fatal(err)
	}
	crafted := rebuildCellWithMutatedManifestAndEntries(t, linkCell, filepath.Join(tmp, "escape.cell"), func(_ *Manifest, entries []Entry) {
		entries[0].Target = "../outside"
	})
	if _, err := Verify(crafted, VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "escapes artifact root") {
		t.Fatalf("Verify escaping symlink error = %v", err)
	}
}

func TestVerifyEnforcesMaxDiskBytesBudget(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "data.txt"), []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	cell := filepath.Join(tmp, "small.cell")
	if _, err := Pack(src, cell, PackOptions{Name: "small", Profile: "dev"}); err != nil {
		t.Fatal(err)
	}
	overBudget := rebuildCellWithMutatedManifestAndEntries(t, cell, filepath.Join(tmp, "over.cell"), func(m *Manifest, _ []Entry) {
		m.Profile.MaxDiskBytes = 1
	})
	if _, err := Verify(overBudget, VerifyOptions{}); err == nil {
		t.Fatal("expected Verify to enforce Profile.MaxDiskBytes")
	} else if !strings.Contains(err.Error(), "disk budget") {
		t.Fatalf("expected disk budget error, got: %v", err)
	}
}

func TestMaterializeStripsSetuidSetgidBits(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "tool"), []byte("tool-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	cell := filepath.Join(tmp, "setuid.cell")
	if _, err := Pack(src, cell, PackOptions{Name: "setuid", Profile: "dev"}); err != nil {
		t.Fatal(err)
	}
	// Craft an entry carrying setuid/setgid/sticky bits; materialization must mask them.
	crafted := rebuildCellWithMutatedManifestAndEntries(t, cell, filepath.Join(tmp, "crafted-setuid.cell"), func(_ *Manifest, entries []Entry) {
		for i := range entries {
			if entries[i].Path == "tool" {
				entries[i].Mode = uint32(fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky | 0o755)
			}
		}
	})
	dest := filepath.Join(tmp, "dest")
	if err := Materialize(crafted, dest); err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	info, err := os.Stat(filepath.Join(dest, "tool"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode(); mode&fs.ModeSetuid != 0 || mode&fs.ModeSetgid != 0 || mode&fs.ModeSticky != 0 {
		t.Fatalf("setuid/setgid/sticky bits were materialized: mode %v (%o)", mode, mode)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("expected perm 0755 (setuid bits stripped), got %o", got)
	}
}

func TestMaterializeRejectsSymlinkEscapeToOutsideDest(t *testing.T) {
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside-secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Absolute symlink pointing outside destDir.
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "real.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(src, "escape")); err != nil {
		t.Fatal(err)
	}
	cell := filepath.Join(tmp, "escape.cell")
	if _, err := Pack(src, cell, PackOptions{Name: "escape", Profile: "dev"}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(tmp, "dest")
	if err := Materialize(cell, dest); err == nil {
		t.Fatal("expected Materialize to reject absolute symlink escaping destDir")
	}
	if _, err := os.Lstat(filepath.Join(dest, "escape")); !os.IsNotExist(err) {
		t.Fatalf("escaping symlink must not be created, Lstat err=%v", err)
	}

	// Relative symlink escaping destDir via "..".
	src2 := filepath.Join(tmp, "src2")
	if err := os.MkdirAll(src2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src2, "real.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.txt", filepath.Join(src2, "link")); err != nil {
		t.Fatal(err)
	}
	cell2 := filepath.Join(tmp, "relative-escape.cell")
	if _, err := Pack(src2, cell2, PackOptions{Name: "relative-escape", Profile: "dev"}); err != nil {
		t.Fatal(err)
	}
	crafted := rebuildCellWithMutatedManifestAndEntries(t, cell2, filepath.Join(tmp, "crafted-relative-escape.cell"), func(_ *Manifest, entries []Entry) {
		for i := range entries {
			if entries[i].Path == "link" {
				entries[i].Target = "../outside-secret.txt"
			}
		}
	})
	dest2 := filepath.Join(tmp, "dest2")
	if err := Materialize(crafted, dest2); err == nil {
		t.Fatal("expected Materialize to reject relative symlink escaping destDir")
	}
	if _, err := os.Lstat(filepath.Join(dest2, "link")); !os.IsNotExist(err) {
		t.Fatalf("escaping symlink must not be created, Lstat err=%v", err)
	}
}

func TestMaterializeRefusesWriteThroughExistingSymlinks(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "pwned.txt"), []byte("pwned"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "tool"), []byte("replacement"), 0o755); err != nil {
		t.Fatal(err)
	}
	cell := filepath.Join(tmp, "cell.cell")
	if _, err := Pack(src, cell, PackOptions{Name: "links", Profile: "dev"}); err != nil {
		t.Fatal(err)
	}

	outsideDir := filepath.Join(tmp, "outside-dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("victim"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Parent directory is a pre-existing symlink to outside destDir.
	destParent := filepath.Join(tmp, "dest-parent")
	if err := os.MkdirAll(destParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(destParent, "sub")); err != nil {
		t.Fatal(err)
	}
	if err := Materialize(cell, destParent); err == nil {
		t.Fatal("expected Materialize to reject writing through symlinked parent outside destDir")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "pwned.txt")); !os.IsNotExist(err) {
		t.Fatalf("outside file must not be created, Stat err=%v", err)
	}

	// Regular file target is a pre-existing symlink to an outside victim file.
	destFile := filepath.Join(tmp, "dest-file")
	if err := os.MkdirAll(destFile, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(destFile, "tool")); err != nil {
		t.Fatal(err)
	}
	if err := Materialize(cell, destFile); err == nil {
		t.Fatal("expected Materialize to refuse writing a regular file through an existing symlink")
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "victim" {
		t.Fatalf("victim file must be unchanged, got %q, %v", got, err)
	}
}

func TestStackRejectsUnsafeDestDirHardened(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "file.txt"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	cell := filepath.Join(tmp, "base.cell")
	if _, err := Pack(src, cell, PackOptions{Name: "base", Profile: "dev"}); err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{"", "/", "."} {
		if _, err := Stack(cell, nil, dest); err == nil {
			t.Fatalf("expected Stack to reject unsafe destDir %q", dest)
		}
	}

	// Stack fails closed if manifest GOOS/GOARCH/ABI disagrees even with matching header BaseABIHash,
	// and preserves pre-existing destDir on pack failure.
	destDir := filepath.Join(tmp, "existing-dest")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(destDir, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseArt, err := Open(cell)
	if err != nil {
		t.Fatal(err)
	}
	forgedPack := filepath.Join(tmp, "forged-abi.cellpack")
	if _, err := Pack(src, forgedPack, PackOptions{
		Name:        "forged",
		Kind:        "cellpack",
		GOOS:        "plan9",
		GOARCH:      "mips",
		ABI:         "plan9/v1",
		BaseABIHash: &baseArt.Header.BaseABIHash,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Stack(cell, []string{forgedPack}, destDir); err == nil {
		t.Fatal("expected Stack to reject mismatched pack manifest GOOS/GOARCH/ABI")
	}
	if got, err := os.ReadFile(filepath.Join(destDir, "keep.txt")); err != nil || string(got) != "keep" {
		t.Fatalf("Stack corrupted existing destDir on failure: %q, %v", string(got), err)
	}
}

func TestPack_StreamingCompressedAndIncompressibleRoundtrip(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	compressible := []byte(strings.Repeat("cells-streaming-pack-", 256))
	tiny := []byte("ok")
	if err := os.WriteFile(filepath.Join(src, "big.txt"), compressible, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "tiny.txt"), tiny, 0o644); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(tmp, "stream.cell")
	if _, err := Pack(src, out, PackOptions{Name: "stream", Compress: true}); err != nil {
		t.Fatalf("Pack: %v", err)
	}
	dest := filepath.Join(tmp, "out")
	if err := Materialize(out, dest); err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "big.txt")); err != nil || string(got) != string(compressible) {
		t.Fatalf("big.txt mismatch len=%d err=%v", len(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "tiny.txt")); err != nil || string(got) != "ok" {
		t.Fatalf("tiny.txt = %q, err=%v", string(got), err)
	}
}
