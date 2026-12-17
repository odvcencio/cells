//go:build linux

package cells

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsurePathInsideRootFSRejectsSymlinksAndTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "workspace"), 0o755); err != nil { t.Fatal(err) }
	if err := os.Symlink("/outside", filepath.Join(root, "tmp")); err != nil { t.Fatal(err) }
	if err := os.MkdirAll(filepath.Join(root, "cache"), 0o755); err != nil { t.Fatal(err) }
	if err := os.Symlink("/outside", filepath.Join(root, "cache", "target")); err != nil { t.Fatal(err) }
	for _, target := range []string{"tmp", "cache/target/child", "../escape", "workspace/../../escape"} {
		if got, err := ensurePathInsideRootFS(root, target); err == nil { t.Errorf("ensurePathInsideRootFS(%q) = %q, want error", target, got) }
	}
	got, err := ensurePathInsideRootFS(root, "workspace/nested/path")
	if err != nil { t.Fatal(err) }
	if want := filepath.Join(root, "workspace/nested/path"); got != want { t.Fatalf("got %q, want %q", got, want) }
}
