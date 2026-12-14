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
