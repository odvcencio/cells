package workspace

import (
	"os"
	"path/filepath"
	"runtime"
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

func patchKinds(patch Patch) map[string]ChangeKind {
	out := make(map[string]ChangeKind, len(patch.Changes))
	for _, ch := range patch.Changes {
		out[ch.Path] = ch.Kind
	}
	return out
}

func TestSnapshotDiffSymlinksAndTypeTransitions(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "base")
	snap := filepath.Join(tmp, "snap")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(base, "orig_dir"), 0o755))
	must(os.WriteFile(filepath.Join(base, "keep.txt"), []byte("keep"), 0o644))
	must(os.Symlink("target-a", filepath.Join(base, "link_old")))
	must(os.WriteFile(filepath.Join(base, "file_to_link"), []byte("was-file"), 0o644))
	must(os.Symlink("keep.txt", filepath.Join(base, "link_to_file")))
	must(os.Symlink("keep.txt", filepath.Join(base, "drop_link")))
	must(os.WriteFile(filepath.Join(base, "orig_file"), []byte("was-file"), 0o644))
	must(os.WriteFile(filepath.Join(base, "orig_dir", "inner.txt"), []byte("inner"), 0o644))

	baseTree, err := TreeDigest(base)
	must(err)
	stamps, err := CopySnapshot(base, snap)
	must(err)
	// CopySnapshot must stamp symlinks, not skip them.
	st, ok := stamps["link_old"]
	if !ok || !st.IsSymlink || st.Digest == "" {
		t.Fatalf("link_old stamp = %+v (ok=%v), want symlink stamp with digest", st, ok)
	}

	replaceWithSymlink := func(path, target string) {
		must(os.RemoveAll(path))
		must(os.Symlink(target, path))
	}
	// Mutations in snap only.
	replaceWithSymlink(filepath.Join(snap, "link_old"), "target-b")
	replaceWithSymlink(filepath.Join(snap, "file_to_link"), "keep.txt")
	replaceWithSymlink(filepath.Join(snap, "link_to_file"), "keep.txt") // placeholder, replaced below
	must(os.Remove(filepath.Join(snap, "link_to_file")))
	must(os.WriteFile(filepath.Join(snap, "link_to_file"), []byte("now-file"), 0o644))
	must(os.Remove(filepath.Join(snap, "drop_link")))
	must(os.Symlink("keep.txt", filepath.Join(snap, "new_link")))
	// file -> directory
	must(os.Remove(filepath.Join(snap, "orig_file")))
	must(os.MkdirAll(filepath.Join(snap, "orig_file"), 0o755))
	must(os.WriteFile(filepath.Join(snap, "orig_file", "child.txt"), []byte("child"), 0o644))
	// directory -> file
	must(os.RemoveAll(filepath.Join(snap, "orig_dir")))
	must(os.WriteFile(filepath.Join(snap, "orig_dir"), []byte("now-file-dir"), 0o644))

	patch, err := SnapshotDiff(base, snap, stamps, baseTree)
	must(err)
	kinds := patchKinds(patch)
	want := map[string]ChangeKind{
		"link_old":            ChangeModify,
		"file_to_link":        ChangeModify,
		"link_to_file":        ChangeModify,
		"drop_link":           ChangeDelete,
		"new_link":            ChangeCreate,
		"orig_file":           ChangeDelete,
		"orig_file/child.txt": ChangeCreate,
		"orig_dir":            ChangeCreate,
		"orig_dir/inner.txt":  ChangeDelete,
	}
	for path, kind := range want {
		if kinds[path] != kind {
			t.Errorf("change for %q = %q, want %q (all: %+v)", path, kinds[path], kind, patch.Changes)
		}
	}
	if len(patch.Changes) != len(want) {
		t.Fatalf("Changes = %+v, want exactly %d entries %v", patch.Changes, len(want), want)
	}

	must(ApplyPatch(base, patch, snap))

	if got, err := os.Readlink(filepath.Join(base, "link_old")); err != nil || got != "target-b" {
		t.Fatalf("link_old = %q, %v; want target-b", got, err)
	}
	if got, err := os.Readlink(filepath.Join(base, "file_to_link")); err != nil || got != "keep.txt" {
		t.Fatalf("file_to_link = %q, %v; want symlink to keep.txt", got, err)
	}
	if info, err := os.Lstat(filepath.Join(base, "link_to_file")); err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("link_to_file should be a regular file, info=%v err=%v", info, err)
	}
	if got, _ := os.ReadFile(filepath.Join(base, "link_to_file")); string(got) != "now-file" {
		t.Fatalf("link_to_file content = %q, want now-file", got)
	}
	if _, err := os.Lstat(filepath.Join(base, "drop_link")); !os.IsNotExist(err) {
		t.Fatalf("drop_link still exists, err=%v", err)
	}
	if got, err := os.Readlink(filepath.Join(base, "new_link")); err != nil || got != "keep.txt" {
		t.Fatalf("new_link = %q, %v; want keep.txt", got, err)
	}
	if got, _ := os.ReadFile(filepath.Join(base, "orig_file", "child.txt")); string(got) != "child" {
		t.Fatalf("orig_file/child.txt = %q, want child", got)
	}
	if got, _ := os.ReadFile(filepath.Join(base, "orig_dir")); string(got) != "now-file-dir" {
		t.Fatalf("orig_dir = %q, want now-file-dir", got)
	}
	if got, _ := os.ReadFile(filepath.Join(base, "keep.txt")); string(got) != "keep" {
		t.Fatalf("keep.txt = %q, want keep", got)
	}
	// No staged temp files should remain.
	_ = filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err == nil && d != nil {
			if filepath.Base(p) != p {
				if matched, _ := filepath.Match(".cells-tmp-*", filepath.Base(p)); matched {
					t.Errorf("leftover temp file %s", p)
				}
			}
		}
		return nil
	})
}

func TestSnapshotDiffNoopAndDelete(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "base")
	snap := filepath.Join(tmp, "snap")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(base, 0o755))
	must(os.WriteFile(filepath.Join(base, "a.txt"), []byte("a"), 0o644))
	must(os.WriteFile(filepath.Join(base, "b.txt"), []byte("b"), 0o644))
	must(os.Symlink("a.txt", filepath.Join(base, "link")))

	baseTree, err := TreeDigest(base)
	must(err)
	stamps, err := CopySnapshot(base, snap)
	must(err)

	patch, err := SnapshotDiff(base, snap, stamps, baseTree)
	must(err)
	if len(patch.Changes) != 0 {
		t.Fatalf("no-op diff = %+v, want no changes", patch.Changes)
	}

	must(os.Remove(filepath.Join(snap, "a.txt")))
	must(os.Remove(filepath.Join(snap, "link")))
	patch, err = SnapshotDiff(base, snap, stamps, baseTree)
	must(err)
	kinds := patchKinds(patch)
	if kinds["a.txt"] != ChangeDelete || kinds["link"] != ChangeDelete {
		t.Fatalf("delete diff = %+v, want deletes for a.txt and link", patch.Changes)
	}
	if len(patch.Changes) != 2 {
		t.Fatalf("delete diff = %+v, want exactly 2 changes", patch.Changes)
	}

	must(ApplyPatch(base, patch, snap))
	if _, err := os.Lstat(filepath.Join(base, "a.txt")); !os.IsNotExist(err) {
		t.Fatalf("a.txt still exists after delete patch, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "link")); !os.IsNotExist(err) {
		t.Fatalf("link still exists after delete patch, err=%v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(base, "b.txt")); string(got) != "b" {
		t.Fatalf("b.txt = %q, want b", got)
	}
}

func TestApplyPatchRejectsSymlinkEscape(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target")
	outside := filepath.Join(tmp, "outside")
	source := filepath.Join(tmp, "source")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(target, 0o755))
	must(os.MkdirAll(outside, 0o755))
	must(os.WriteFile(filepath.Join(outside, "victim.txt"), []byte("victim"), 0o644))
	// target/escape is a planted symlink to the outside directory.
	must(os.Symlink(outside, filepath.Join(target, "escape")))
	// target/direct is a planted symlink to an outside file.
	must(os.Symlink(filepath.Join(outside, "victim.txt"), filepath.Join(target, "direct")))

	must(os.MkdirAll(filepath.Join(source, "escape"), 0o755))
	must(os.WriteFile(filepath.Join(source, "escape", "evil.txt"), []byte("pwned"), 0o644))
	must(os.WriteFile(filepath.Join(source, "direct"), []byte("pwned"), 0o644))

	// Through a symlinked parent directory.
	escapePatch := Patch{Changes: []Change{
		{Path: "escape/evil.txt", Kind: ChangeCreate, AfterMode: 0o644},
	}}
	if err := ApplyPatch(target, escapePatch, source); err == nil {
		t.Fatalf("ApplyPatch through symlinked parent succeeded, want escape rejection")
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.txt")); !os.IsNotExist(err) {
		t.Fatalf("outside/evil.txt was created via symlink escape, err=%v", err)
	}

	// Replacing a destination symlink with a regular file would write through it.
	directPatch := Patch{Changes: []Change{
		{Path: "direct", Kind: ChangeModify, AfterMode: 0o644},
	}}
	if err := ApplyPatch(target, directPatch, source); err == nil {
		t.Fatalf("ApplyPatch replacing through destination symlink succeeded, want rejection")
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "victim.txt")); string(got) != "victim" {
		t.Fatalf("outside victim.txt = %q, want victim (untouched)", got)
	}
	if got, err := os.Readlink(filepath.Join(target, "direct")); err != nil || got != filepath.Join(outside, "victim.txt") {
		t.Fatalf("target/direct link = %q, %v; want untouched symlink", got, err)
	}
}

func TestRemoveTreeDoesNotChmodSymlinkTarget(t *testing.T) {
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside")
	victim := filepath.Join(outside, "victim.txt")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(outside, 0o755))
	must(os.WriteFile(victim, []byte("victim"), 0o644))
	must(os.Chmod(victim, 0o644))

	root := filepath.Join(tmp, "tree")
	must(os.MkdirAll(filepath.Join(root, "locked"), 0o755))
	must(os.WriteFile(filepath.Join(root, "locked", "inner.txt"), []byte("inner"), 0o644))
	must(os.WriteFile(filepath.Join(root, "top.txt"), []byte("top"), 0o644))
	must(os.Symlink(victim, filepath.Join(root, "link")))
	// Force the RemoveAll fallback chmod walk on non-root users.
	must(os.Chmod(filepath.Join(root, "locked"), 0o000))
	defer func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o755) }()

	if err := RemoveTree(root); err != nil {
		t.Fatalf("RemoveTree: %v", err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("tree still exists after RemoveTree, err=%v", err)
	}
	info, err := os.Stat(victim)
	must(err)
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("external symlink target mode = %o, want 0644 (unchanged)", info.Mode().Perm())
	}
	if got, _ := os.ReadFile(victim); string(got) != "victim" {
		t.Fatalf("victim content = %q, want victim", got)
	}
}

func TestSnapshotDiffDirDeleteAndModeAndApplyModeZero(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "base")
	snap := filepath.Join(tmp, "snap")
	if err := os.MkdirAll(filepath.Join(base, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "mode"), 0o755); err != nil {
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
	if err := os.Remove(filepath.Join(snap, "empty")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(snap, "mode"), 0o711); err != nil {
		t.Fatal(err)
	}

	patch, err := SnapshotDiff(base, snap, stamps, baseTree)
	if err != nil {
		t.Fatal(err)
	}
	kinds := patchKinds(patch)
	if kinds["empty"] != ChangeDelete {
		t.Fatalf("empty directory change = %q, want %q (all: %+v)", kinds["empty"], ChangeDelete, patch.Changes)
	}
	if kinds["mode"] != ChangeMode {
		t.Fatalf("directory mode change = %q, want %q (all: %+v)", kinds["mode"], ChangeMode, patch.Changes)
	}
	if err := ApplyPatch(base, patch, snap); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(base, "empty")); !os.IsNotExist(err) {
		t.Fatalf("empty directory still exists after delete patch, err=%v", err)
	}
	info, err := os.Stat(filepath.Join(base, "mode"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o711 {
		t.Fatalf("directory mode after patch = %o, want 0711", got)
	}

	zeroModePatch := Patch{Changes: []Change{{Path: "mode", Kind: ChangeMode, AfterMode: 0}}}
	if err := ApplyPatch(base, zeroModePatch, snap); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(filepath.Join(base, "mode"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0 {
		t.Fatalf("directory mode after zero-mode patch = %o, want 0000", got)
	}
}

func TestCopySnapshotCleansUpCreatedDestOnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("unreadable-file permission checks are ineffective as root")
	}
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	dst := filepath.Join(tmp, "dst")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(src, "unreadable")
	if err := os.WriteFile(unreadable, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(unreadable, 0o600) }()

	if _, err := CopySnapshot(src, dst); err == nil {
		t.Fatal("CopySnapshot succeeded with unreadable source file, want error")
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Fatalf("new destination still exists after CopySnapshot error, err=%v", err)
	}
}

func TestHasOpaqueAncestorNonEscape(t *testing.T) {
	tmp := t.TempDir()
	upper := filepath.Join(tmp, "upper")
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(upper, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	// An opaque marker outside upper must not be considered for escaping paths.
	if err := os.WriteFile(filepath.Join(outside, ".wh..wh..opq"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	paths := []string{"", "..", filepath.Join("..", "outside", "child"), filepath.Join(string(filepath.Separator), "absolute", "child")}
	for _, rel := range paths {
		t.Run(rel, func(t *testing.T) {
			if got := HasOpaqueAncestor(upper, rel); got {
				t.Fatalf("HasOpaqueAncestor(%q) = true, want false", rel)
			}
		})
	}
}

func TestOverlayDiffSymlinks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("OverlayDiff upper-layer semantics are linux-specific")
	}
	tmp := t.TempDir()
	base := filepath.Join(tmp, "base")
	upper := filepath.Join(tmp, "upper")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(base, 0o755))
	must(os.MkdirAll(upper, 0o755))
	must(os.WriteFile(filepath.Join(base, "reg.txt"), []byte("v1"), 0o644))
	must(os.Symlink("reg.txt", filepath.Join(base, "link")))
	must(os.WriteFile(filepath.Join(base, "thing"), []byte("was-file"), 0o644))

	must(os.WriteFile(filepath.Join(upper, "reg.txt"), []byte("v2"), 0o644))
	must(os.Symlink("other.txt", filepath.Join(upper, "link")))
	must(os.Symlink("reg.txt", filepath.Join(upper, "newlink")))
	must(os.MkdirAll(filepath.Join(upper, "thing"), 0o755))
	must(os.WriteFile(filepath.Join(upper, "thing", "child.txt"), []byte("child"), 0o644))

	patch, err := OverlayDiff(base, upper, "base-tree")
	must(err)
	kinds := patchKinds(patch)
	want := map[string]ChangeKind{
		"reg.txt":         ChangeModify,
		"link":            ChangeModify,
		"newlink":         ChangeCreate,
		"thing":           ChangeDelete,
		"thing/child.txt": ChangeCreate,
	}
	for path, kind := range want {
		if kinds[path] != kind {
			t.Errorf("overlay change for %q = %q, want %q (all: %+v)", path, kinds[path], kind, patch.Changes)
		}
	}
}
