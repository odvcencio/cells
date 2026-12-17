package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/odvcencio/cells/format"
)

func TestExportAndImportNativeCellAndTarLayer(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("hello oci"), 0o644); err != nil {
		t.Fatal(err)
	}

	cellPath := filepath.Join(tmp, "demo.cell")
	orig, err := format.Pack(srcDir, cellPath, format.PackOptions{Name: "demo", Profile: "dev"})
	if err != nil {
		t.Fatal(err)
	}

	layoutDir := filepath.Join(tmp, "layout")
	digest, err := ExportLayout(cellPath, layoutDir)
	if err != nil || digest == "" {
		t.Fatalf("ExportLayout: digest=%q err=%v", digest, err)
	}

	reimported := filepath.Join(tmp, "reimported.cell")
	art, err := ImportLayout(layoutDir, reimported)
	if err != nil {
		t.Fatalf("ImportLayout native: %v", err)
	}
	if art.Header.MerkleRootHex() != orig.Header.MerkleRootHex() {
		t.Fatalf("MerkleRoot mismatch: %s vs %s", art.Header.MerkleRootHex(), orig.Header.MerkleRootHex())
	}

	// Build a standard OCI tar+gzip layout manually and import it to .cell.
	tarLayout := filepath.Join(tmp, "tar-layout")
	blobDir := filepath.Join(tarLayout, "blobs", "sha256")
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var tb bytes.Buffer
	zw := gzip.NewWriter(&tb)
	tw := tar.NewWriter(zw)
	body := []byte("from-tar-layer")
	_ = tw.WriteHeader(&tar.Header{Name: "app.txt", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = zw.Close()

	layerSum := sha256.Sum256(tb.Bytes())
	layerHex := hex.EncodeToString(layerSum[:])
	_ = os.WriteFile(filepath.Join(blobDir, layerHex), tb.Bytes(), 0o644)

	cfgBytes := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgHex := hex.EncodeToString(cfgSum[:])
	_ = os.WriteFile(filepath.Join(blobDir, cfgHex), cfgBytes, 0o644)

	manBytes, _ := json.Marshal(ociImageManifest{
		SchemaVersion: 2,
		MediaType:     MediaTypeOCIManifest,
		Config:        descriptor{MediaType: MediaTypeOCIConfig, Digest: "sha256:" + cfgHex, Size: int64(len(cfgBytes))},
		Layers:        []descriptor{{MediaType: MediaTypeOCILayerTarGz, Digest: "sha256:" + layerHex, Size: int64(tb.Len())}},
	})
	manSum := sha256.Sum256(manBytes)
	manHex := hex.EncodeToString(manSum[:])
	_ = os.WriteFile(filepath.Join(blobDir, manHex), manBytes, 0o644)

	idxBytes, _ := json.Marshal(ociIndex{
		SchemaVersion: 2,
		Manifests:     []descriptor{{MediaType: MediaTypeOCIManifest, Digest: "sha256:" + manHex, Size: int64(len(manBytes))}},
	})
	_ = os.WriteFile(filepath.Join(tarLayout, "index.json"), idxBytes, 0o644)

	tarCell := filepath.Join(tmp, "from-tar.cell")
	if _, err := ImportLayout(tarLayout, tarCell); err != nil {
		t.Fatalf("ImportLayout tar+gz: %v", err)
	}
	matDir := filepath.Join(tmp, "mat")
	if err := format.Materialize(tarCell, matDir); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(matDir, "app.txt"))
	if err != nil || string(got) != "from-tar-layer" {
		t.Fatalf("materialized = %q, %v", string(got), err)
	}
}

type tarEntryFixture struct {
	header tar.Header
	body   []byte
}

func writeTarFixture(t *testing.T, entries []tarEntryFixture) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := e.header
		if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatalf("WriteHeader %q: %v", hdr.Name, err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("Write %q: %v", hdr.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func TestUntarSafeRejectsSymlinkEscape(t *testing.T) {
	t.Run("relative symlink escaping dest", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "dest")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		archive := writeTarFixture(t, []tarEntryFixture{
			{header: tar.Header{Name: "escape", Typeflag: tar.TypeSymlink, Linkname: "../outside", Mode: 0o777}},
		})
		if err := untarSafe(bytes.NewReader(archive), dest); err == nil {
			t.Fatal("untarSafe accepted symlink escaping destDir via ../outside")
		}
		if _, err := os.Lstat(filepath.Join(dest, "escape")); !os.IsNotExist(err) {
			t.Fatalf("escaping symlink was created: Lstat err=%v", err)
		}
	})

	t.Run("absolute symlink escaping dest", func(t *testing.T) {
		outside := t.TempDir()
		dest := filepath.Join(t.TempDir(), "dest")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		archive := writeTarFixture(t, []tarEntryFixture{
			{header: tar.Header{Name: "abs-escape", Typeflag: tar.TypeSymlink, Linkname: outside, Mode: 0o777}},
		})
		if err := untarSafe(bytes.NewReader(archive), dest); err == nil {
			t.Fatal("untarSafe accepted absolute symlink escaping destDir")
		}
		if _, err := os.Lstat(filepath.Join(dest, "abs-escape")); !os.IsNotExist(err) {
			t.Fatalf("escaping symlink was created: Lstat err=%v", err)
		}
	})

	t.Run("internal symlink allowed", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "dest")
		archive := writeTarFixture(t, []tarEntryFixture{
			{header: tar.Header{Name: "real.txt", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("real")},
			{header: tar.Header{Name: "ok-link", Typeflag: tar.TypeSymlink, Linkname: "real.txt", Mode: 0o777}},
		})
		if err := untarSafe(bytes.NewReader(archive), dest); err != nil {
			t.Fatalf("untarSafe rejected internal symlink: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dest, "ok-link"))
		if err != nil || string(got) != "real" {
			t.Fatalf("ok-link = %q, %v", string(got), err)
		}
	})

	t.Run("write through symlinked parent rejected", func(t *testing.T) {
		outside := t.TempDir()
		dest := filepath.Join(t.TempDir(), "dest")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dest, "dirlink")); err != nil {
			t.Fatal(err)
		}
		archive := writeTarFixture(t, []tarEntryFixture{
			{header: tar.Header{Name: "dirlink/pwned.txt", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("pwned")},
		})
		if err := untarSafe(bytes.NewReader(archive), dest); err == nil {
			t.Fatal("untarSafe wrote through symlinked parent escaping destDir")
		}
		if _, err := os.Stat(filepath.Join(outside, "pwned.txt")); !os.IsNotExist(err) {
			t.Fatalf("file escaped destDir through parent symlink: %v", err)
		}
	})

	t.Run("write through symlinked destination rejected", func(t *testing.T) {
		outside := t.TempDir()
		outsideFile := filepath.Join(outside, "target.txt")
		if err := os.WriteFile(outsideFile, []byte("orig"), 0o644); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(t.TempDir(), "dest")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(dest, "link")); err != nil {
			t.Fatal(err)
		}
		archive := writeTarFixture(t, []tarEntryFixture{
			{header: tar.Header{Name: "link", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("pwned")},
		})
		if err := untarSafe(bytes.NewReader(archive), dest); err == nil {
			t.Fatal("untarSafe wrote through existing symlink destination")
		}
		got, err := os.ReadFile(outsideFile)
		if err != nil || string(got) != "orig" {
			t.Fatalf("outside file mutated via symlink: %q, %v", string(got), err)
		}
	})
}

func TestUntarSafeMasksSetuidBits(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "dest")
	archive := writeTarFixture(t, []tarEntryFixture{
		{header: tar.Header{Name: "sub", Typeflag: tar.TypeDir, Mode: 0o2755}},
		{header: tar.Header{Name: "sub/tool", Typeflag: tar.TypeReg, Mode: 0o4755}, body: []byte("tool")},
		{header: tar.Header{Name: "sgid-file", Typeflag: tar.TypeReg, Mode: 0o2755}, body: []byte("sgid")},
		{header: tar.Header{Name: "sticky-file", Typeflag: tar.TypeReg, Mode: 0o1755}, body: []byte("sticky")},
	})
	if err := untarSafe(bytes.NewReader(archive), dest); err != nil {
		t.Fatalf("untarSafe: %v", err)
	}
	for _, tc := range []struct {
		path string
		perm os.FileMode
	}{
		{"sub/tool", 0o755},
		{"sgid-file", 0o755},
		{"sticky-file", 0o755},
		{"sub", 0o755},
	} {
		fi, err := os.Stat(filepath.Join(dest, tc.path))
		if err != nil {
			t.Fatalf("stat %s: %v", tc.path, err)
		}
		if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			t.Fatalf("%s retained special bits: mode=%v", tc.path, fi.Mode())
		}
		if fi.Mode().Perm() != tc.perm {
			t.Fatalf("%s perm = %#o, want %#o (mode=%v)", tc.path, fi.Mode().Perm(), tc.perm, fi.Mode())
		}
	}
}

func TestUntarSafeBoundsTotalExtractedBytes(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "dest")
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: "big.bin", Typeflag: tar.TypeReg, Mode: 0o644, Size: maxExtractedBytes + 1}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	// Only a token body is written: untarSafe must reject on the declared
	// size exceeding the bound without needing the full payload.
	_, _ = tw.Write([]byte("x"))
	if err := untarSafe(bytes.NewReader(buf.Bytes()), dest); err == nil {
		t.Fatal("untarSafe accepted entry exceeding maxExtractedBytes")
	}
	if _, err := os.Stat(filepath.Join(dest, "big.bin")); err == nil {
		t.Fatal("oversized entry was written to dest")
	}
}

func TestOCIHardeningEdgeCases(t *testing.T) {
	layout := t.TempDir()

	// 1. Traversal / malformed digest is rejected before reading.
	if _, err := readBlob(layout, "sha256:../../etc/passwd"); err == nil {
		t.Fatal("expected readBlob to reject traversal digest")
	}
	if _, err := readBlob(layout, "sha256:short"); err == nil {
		t.Fatal("expected readBlob to reject short digest")
	}

	// 2. Empty whiteout (.wh.) is rejected rather than deleting its parent dir.
	dest := filepath.Join(t.TempDir(), "dest")
	if err := os.MkdirAll(filepath.Join(dest, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "sub", "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	badWh := writeTarFixture(t, []tarEntryFixture{
		{header: tar.Header{Name: "sub/.wh.", Typeflag: tar.TypeReg, Mode: 0o644}},
	})
	if err := untarSafe(bytes.NewReader(badWh), dest); err == nil {
		t.Fatal("expected untarSafe to reject malformed sub/.wh. entry")
	}
	if _, err := os.Stat(filepath.Join(dest, "sub", "keep.txt")); err != nil {
		t.Fatalf("sub/keep.txt should remain untouched, got %v", err)
	}

	// 3. Cumulative budget across multiple calls to untarSafeWithBudget is enforced.
	var budgetUsed int64 = maxExtractedBytes - 4
	layerOver := writeTarFixture(t, []tarEntryFixture{
		{header: tar.Header{Name: "five.bin", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("12345")},
	})
	if err := untarSafeWithBudget(bytes.NewReader(layerOver), t.TempDir(), &budgetUsed); err == nil {
		t.Fatal("expected untarSafeWithBudget to reject cumulative overflow across layers")
	}

	// 4. Safe hardlinks succeed while escaping hardlinks fail.
	linkDest := filepath.Join(t.TempDir(), "hardlink")
	goodLinks := writeTarFixture(t, []tarEntryFixture{
		{header: tar.Header{Name: "orig.txt", Typeflag: tar.TypeReg, Mode: 0o644}, body: []byte("hello")},
		{header: tar.Header{Name: "alias.txt", Typeflag: tar.TypeLink, Linkname: "orig.txt"}},
	})
	if err := untarSafe(bytes.NewReader(goodLinks), linkDest); err != nil {
		t.Fatalf("expected valid hardlink to extract cleanly, got %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(linkDest, "alias.txt")); err != nil || string(got) != "hello" {
		t.Fatalf("alias.txt = (%q, %v), want hello", string(got), err)
	}
	badLinks := writeTarFixture(t, []tarEntryFixture{
		{header: tar.Header{Name: "escape.txt", Typeflag: tar.TypeLink, Linkname: "../../etc/passwd"}},
	})
	if err := untarSafe(bytes.NewReader(badLinks), t.TempDir()); err == nil {
		t.Fatal("expected untarSafe to reject escaping hardlink")
	}
}

func TestImportLayoutRejectsTamperedConfigAndOversizedIndex(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "file"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	cell := filepath.Join(tmp, "image.cell")
	if _, err := format.Pack(src, cell, format.PackOptions{Name: "image", Profile: "dev"}); err != nil {
		t.Fatal(err)
	}
	layout := filepath.Join(tmp, "layout")
	if _, err := ExportLayout(cell, layout); err != nil {
		t.Fatal(err)
	}

	indexPath := filepath.Join(layout, "index.json")
	indexBytes, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	var index ociIndex
	if err := json.Unmarshal(indexBytes, &index); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := readBlob(layout, index.Manifests[0].Digest)
	if err != nil {
		t.Fatal(err)
	}
	var manifest ociImageManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(manifest.Config.Digest, "sha256:"))
	if err := os.WriteFile(configPath, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportLayoutForPlatform(layout, filepath.Join(tmp, "tampered.cell"), runtime.GOOS, runtime.GOARCH); err == nil {
		t.Fatal("ImportLayoutForPlatform accepted tampered config blob")
	}

	if err := os.WriteFile(indexPath, bytes.Repeat([]byte("x"), int(maxIndexBytes+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportLayoutForPlatform(layout, filepath.Join(tmp, "oversized.cell"), runtime.GOOS, runtime.GOARCH); err == nil {
		t.Fatal("ImportLayoutForPlatform accepted oversized index.json")
	}
}

func TestImportLayoutForPlatform_MultiArchSelection(t *testing.T) {
	tmp := t.TempDir()
	srcArm := filepath.Join(tmp, "arm-src")
	srcAmd := filepath.Join(tmp, "amd-src")
	for _, pair := range []struct {
		dir, msg string
	}{
		{srcArm, "from-arm64"},
		{srcAmd, "from-amd64"},
	} {
		if err := os.MkdirAll(pair.dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pair.dir, "arch.txt"), []byte(pair.msg), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	armCell := filepath.Join(tmp, "arm.cell")
	amdCell := filepath.Join(tmp, "amd.cell")
	if _, err := format.Pack(srcArm, armCell, format.PackOptions{Name: "multi", GOOS: "linux", GOARCH: "arm64"}); err != nil {
		t.Fatal(err)
	}
	if _, err := format.Pack(srcAmd, amdCell, format.PackOptions{Name: "multi", GOOS: "linux", GOARCH: "amd64"}); err != nil {
		t.Fatal(err)
	}

	layoutArm := filepath.Join(tmp, "layout-arm")
	layoutAmd := filepath.Join(tmp, "layout-amd")
	if _, err := ExportLayout(armCell, layoutArm); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportLayout(amdCell, layoutAmd); err != nil {
		t.Fatal(err)
	}

	// Copy amd64 blobs and manifest into layoutArm's multi-arch index.
	var armIdx, amdIdx ociIndex
	armIdxBytes, _ := os.ReadFile(filepath.Join(layoutArm, "index.json"))
	amdIdxBytes, _ := os.ReadFile(filepath.Join(layoutAmd, "index.json"))
	_ = json.Unmarshal(armIdxBytes, &armIdx)
	_ = json.Unmarshal(amdIdxBytes, &amdIdx)
	_ = filepath.Walk(filepath.Join(layoutAmd, "blobs"), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(layoutAmd, p)
		dst := filepath.Join(layoutArm, rel)
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		b, _ := os.ReadFile(p)
		return os.WriteFile(dst, b, 0o644)
	})
	armIdx.Manifests = append(armIdx.Manifests, amdIdx.Manifests...)
	merged, _ := json.MarshalIndent(armIdx, "", "  ")
	if err := os.WriteFile(filepath.Join(layoutArm, "index.json"), merged, 0o644); err != nil {
		t.Fatal(err)
	}

	outAmd := filepath.Join(tmp, "out-amd.cell")
	if _, err := ImportLayoutForPlatform(layoutArm, outAmd, "linux", "amd64"); err != nil {
		t.Fatalf("ImportLayoutForPlatform(linux/amd64): %v", err)
	}
	mat := filepath.Join(tmp, "mat-amd")
	if err := format.Materialize(outAmd, mat); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(mat, "arch.txt")); err != nil || string(got) != "from-amd64" {
		t.Fatalf("got %q, err=%v, want from-amd64", string(got), err)
	}

	if _, err := ImportLayoutForPlatform(layoutArm, filepath.Join(tmp, "missing.cell"), "linux", "riscv64"); err == nil {
		t.Fatal("expected ImportLayoutForPlatform to reject missing platform linux/riscv64")
	}
}
