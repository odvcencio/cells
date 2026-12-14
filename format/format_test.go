package format

import (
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
