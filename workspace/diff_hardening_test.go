package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"syscall"
)

func TestOverlayDiffOpaqueDirectoryDelete(t *testing.T) {
	base := filepath.Join(t.TempDir(), "base")
	upper := filepath.Join(filepath.Dir(base), "upper")
	if err := os.MkdirAll(filepath.Join(base, "opaque", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "opaque", "nested", "file"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(upper, "opaque"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setxattr(filepath.Join(upper, "opaque"), "user.overlay.opaque", []byte("y"), 0); err != nil {
		t.Skipf("user xattrs unavailable: %v", err)
	}

	patch, err := OverlayDiff(base, upper, "base-tree")
	if err != nil {
		t.Fatal(err)
	}
	kinds := patchKinds(patch)
	for _, path := range []string{"opaque/nested/file", "opaque/nested"} {
		if kinds[path] != ChangeDelete {
			t.Errorf("change for %q = %q, want delete (all: %+v)", path, kinds[path], patch.Changes)
		}
	}
	if err := ApplyPatch(base, patch, upper); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(base, "opaque", "nested")); !os.IsNotExist(err) {
		t.Fatalf("opaque subtree remains after patch, err=%v", err)
	}
}

func TestOverlayDiffDirectoryToFileReplacement(t *testing.T) {
	base := filepath.Join(t.TempDir(), "base")
	upper := filepath.Join(filepath.Dir(base), "upper")
	if err := os.MkdirAll(filepath.Join(base, "replace", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "replace", "nested", "old"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(upper, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(upper, "replace"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}

	patch, err := OverlayDiff(base, upper, "base-tree")
	if err != nil {
		t.Fatal(err)
	}
	kinds := patchKinds(patch)
	for _, path := range []string{"replace/nested/old", "replace/nested"} {
		if kinds[path] != ChangeDelete {
			t.Errorf("change for %q = %q, want delete (all: %+v)", path, kinds[path], patch.Changes)
		}
	}
	if kinds["replace"] != ChangeCreate {
		t.Fatalf("replacement change = %q, want create (all: %+v)", kinds["replace"], patch.Changes)
	}
	if err := ApplyPatch(base, patch, upper); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(base, "replace")); err != nil || string(got) != "new" {
		t.Fatalf("replacement content = %q, %v; want new", got, err)
	}
}

func TestTreeDigestMatchesSortedReference(t *testing.T) {
	root := t.TempDir()
	for path, content := range map[string]string{
		"z/file":       "z",
		"a/file":       "a",
		".cells/hidden": "ignored",
	} {
		full := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("a/file", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}

	var paths []string
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if shouldIgnoreRel(rel) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		paths = append(paths, rel)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, rel := range paths {
		full := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(full)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(h, "L|%s|%s\n", rel, target)
		case info.IsDir():
			fmt.Fprintf(h, "D|%s|%o\n", rel, info.Mode().Perm())
		case info.Mode().IsRegular():
			digest, err := FileSHA256(full)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(h, "F|%s|%o|%s\n", rel, info.Mode().Perm(), digest)
		}
	}
	want := "sha256:" + hex.EncodeToString(h.Sum(nil))
	got, err := TreeDigest(root)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("TreeDigest = %s, want %s", got, want)
	}
}
