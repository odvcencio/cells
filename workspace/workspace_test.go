package workspace

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotDiffAndApplyPatch(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "base")
	snap := filepath.Join(tmp, "snap")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "keep.txt"), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "drop.txt"), []byte("bye"), 0o644); err != nil {
		t.Fatal(err)
	}

	baseTree, err := TreeDigest(base)
	if err != nil {
		t.Fatal(err)
	}
	stamps, err := CopySnapshot(base, snap)
	if err != nil {
		t.Fatal(err)
	}

	// Mutate only snap.
	if err := os.WriteFile(filepath.Join(snap, "keep.txt"), []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "added.txt"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(snap, "drop.txt")); err != nil {
		t.Fatal(err)
	}

	patch, err := SnapshotDiff(base, snap, stamps, baseTree)
	if err != nil {
		t.Fatal(err)
	}
	if len(patch.Changes) != 3 {
		t.Fatalf("Changes = %+v, want 3 (added/drop/keep)", patch.Changes)
	}

	// Base is still unmodified.
	if got, _ := os.ReadFile(filepath.Join(base, "keep.txt")); string(got) != "v1" {
		t.Fatalf("base mutated before ApplyPatch: %q", string(got))
	}

	// ApplyPatch promotes atomically.
	if err := ApplyPatch(base, patch, snap); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(base, "keep.txt")); string(got) != "v2" {
		t.Fatalf("keep.txt = %q, want v2", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(base, "added.txt")); string(got) != "new" {
		t.Fatalf("added.txt = %q, want new", string(got))
	}
	if _, err := os.Stat(filepath.Join(base, "drop.txt")); !os.IsNotExist(err) {
		t.Fatalf("drop.txt still exists after ApplyPatch")
	}
}
