package oci

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestUntarSafeEntryCountBudget(t *testing.T) {
	oldLimit := maxExtractedEntries
	maxExtractedEntries = 2
	defer func() { maxExtractedEntries = oldLimit }()

	archive := writeTarFixture(t, []tarEntryFixture{
		{header: tar.Header{Name: "one", Typeflag: tar.TypeReg, Mode: 0o644}},
		{header: tar.Header{Name: "two", Typeflag: tar.TypeReg, Mode: 0o644}},
		{header: tar.Header{Name: "three", Typeflag: tar.TypeReg, Mode: 0o644}},
	})
	var totalBytes int64
	var totalEntries int
	if err := untarSafeWithEntryBudget(bytes.NewReader(archive), t.TempDir(), &totalBytes, &totalEntries); err == nil {
		t.Fatal("accepted tar with more entries than configured limit")
	}
}

func TestUntarSafeRootOpaqueWhiteoutPreservesRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "remove-me"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	archive := writeTarFixture(t, []tarEntryFixture{
		{header: tar.Header{Name: ".wh..wh..opq", Typeflag: tar.TypeReg, Mode: 0o644}},
	})
	if err := untarSafe(bytes.NewReader(archive), root); err != nil {
		t.Fatalf("untar opaque whiteout: %v", err)
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		t.Fatalf("root was not preserved: stat=%v err=%v", info, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("root children remain: entries=%v err=%v", entries, err)
	}
}

func TestUntarSafeRejectsDanglingEscapeSymlink(t *testing.T) {
	root := t.TempDir()
	outsideMissing := filepath.Join(t.TempDir(), "missing-outside")
	if err := os.Symlink(outsideMissing, filepath.Join(root, "escape-link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	archive := writeTarFixture(t, []tarEntryFixture{
		{header: tar.Header{Name: "dangling", Typeflag: tar.TypeSymlink, Linkname: "escape-link/child", Mode: 0o777}},
	})
	if err := untarSafe(bytes.NewReader(archive), root); err == nil {
		t.Fatal("accepted symlink traversing dangling outside symlink")
	}

	dest := t.TempDir()
	forward := writeTarFixture(t, []tarEntryFixture{
		{header: tar.Header{Name: "ash", Typeflag: tar.TypeSymlink, Linkname: "busybox", Mode: 0o777}},
		{header: tar.Header{Name: "busybox", Typeflag: tar.TypeReg, Mode: 0o755}, body: []byte("ok")},
	})
	if err := untarSafe(bytes.NewReader(forward), dest); err != nil {
		t.Fatalf("forward in-root symlink rejected: %v", err)
	}
}

func TestEntryCountBudgetAcrossLayers(t *testing.T) {
	oldLimit := maxExtractedEntries
	maxExtractedEntries = 1
	defer func() { maxExtractedEntries = oldLimit }()

	root := t.TempDir()
	var bytesUsed int64
	var entriesUsed int
	for _, name := range []string{"first", "second"} {
		archive := writeTarFixture(t, []tarEntryFixture{{header: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644}}})
		if err := untarSafeWithEntryBudget(bytes.NewReader(archive), root, &bytesUsed, &entriesUsed); name == "second" && err == nil {
			t.Fatal("entry budget was not enforced cumulatively across layers")
		}
	}
}
