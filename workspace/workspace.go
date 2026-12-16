// Package workspace implements deterministic CoW workspace trees,
// overlayfs/snapshot diffing, patch promotion, and cleanup.
package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ChangeKind classifies one workspace delta operation.
type ChangeKind string

const (
	ChangeCreate ChangeKind = "create"
	ChangeModify ChangeKind = "modify"
	ChangeDelete ChangeKind = "delete"
	ChangeMode   ChangeKind = "mode"
)

// Change describes one file delta inside a Cell workspace.
type Change struct {
	Path       string     `json:"path"`
	Before     string     `json:"before,omitempty"`
	After      string     `json:"after,omitempty"`
	BeforeMode uint32     `json:"before_mode,omitempty"`
	AfterMode  uint32     `json:"after_mode,omitempty"`
	Kind       ChangeKind `json:"kind"`
}

// Patch holds canonical workspace changes relative to BaseTree.
type Patch struct {
	BaseTree   string   `json:"base_tree"`
	ResultTree string   `json:"result_tree"`
	Changes    []Change `json:"changes,omitempty"`
	Digest     string   `json:"digest,omitempty"`
}

// FileStamp captures initial file metadata for non-overlay snapshot diffing.
// For symlinks IsSymlink is set and Digest is symlinkDigest(target), so a
// symlink is distinguishable from a regular file with the same bytes.
type FileStamp struct {
	Mode      uint32
	Digest    string
	IsDir     bool
	IsSymlink bool
}

func symlinkDigest(target string) string {
	sum := sha256.Sum256([]byte("symlink\x00" + target))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// digestForPath returns a type-appropriate digest (symlink target hash for
// symlinks, content hash for regular files) and permission mode for path.
func digestForPath(path string) (string, uint32, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	mode := uint32(info.Mode().Perm())
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		target, rerr := os.Readlink(path)
		if rerr != nil {
			return "", mode, rerr
		}
		return symlinkDigest(target), mode, nil
	case info.Mode().IsRegular():
		sum, herr := FileSHA256(path)
		return sum, mode, herr
	default:
		return "", mode, nil
	}
}

func shouldIgnoreRel(rel string) bool {
	if rel == "" || rel == "." {
		return false
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == ".git" || p == ".cells" || p == ".eusocia" {
			return true
		}
	}
	return false
}

// RemoveTree removes root recursively, fixing 0000 permissions left inside
// kernel overlayfs workdir/work directories before retrying removal.
func RemoveTree(root string) error {
	if strings.TrimSpace(root) == "" {
		return nil
	}
	// If root itself is a symlink, RemoveAll removes only the link; never
	// chmod it (which would follow to the target).
	if info, err := os.Lstat(root); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return os.RemoveAll(root)
	}
	err := os.RemoveAll(root)
	if err == nil {
		return nil
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, _ error) error {
		info, lerr := os.Lstat(p)
		if lerr != nil {
			return nil
		}
		// NEVER follow or chmod a symlink: doing so would mutate the
		// mode of a file outside this tree.
		if info.Mode()&fs.ModeSymlink != 0 {
			return nil
		}
		if d != nil && d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	return os.RemoveAll(root)
}

// TreeDigest computes a deterministic content+mode digest for root.
func TreeDigest(root string) (string, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return "", fmt.Errorf("workspace: stat %s: %w", root, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("workspace: %s is not a directory", root)
	}
	var paths []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if p == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if shouldIgnoreRel(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		paths = append(paths, rel)
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(paths)

	h := sha256.New()
	for _, rel := range paths {
		full := filepath.Join(root, filepath.FromSlash(rel))
		linfo, lerr := os.Lstat(full)
		if lerr != nil {
			return "", fmt.Errorf("workspace: lstat %s: %w", rel, lerr)
		}
		switch {
		case linfo.Mode()&os.ModeSymlink != 0:
			t, rerr := os.Readlink(full)
			if rerr != nil {
				return "", fmt.Errorf("workspace: readlink %s: %w", rel, rerr)
			}
			fmt.Fprintf(h, "L|%s|%s\n", rel, t)
		case linfo.IsDir():
			fmt.Fprintf(h, "D|%s|%o\n", rel, linfo.Mode().Perm())
		case linfo.Mode().IsRegular():
			d, herr := FileSHA256(full)
			if herr != nil {
				return "", fmt.Errorf("workspace: hash %s: %w", rel, herr)
			}
			fmt.Fprintf(h, "F|%s|%o|%s\n", rel, linfo.Mode().Perm(), d)
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// FileSHA256 hashes one file's bytes.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// OverlayDiff inspects only upperDir (O(changed files)) against baseDir.
func OverlayDiff(baseDir, upperDir, baseTree string) (Patch, error) {
	changes, err := diffOverlayOS(baseDir, upperDir)
	if err != nil {
		return Patch{}, err
	}
	return finalizePatch(baseTree, changes), nil
}

// CopySnapshot copies srcDir into dstDir (using APFS clonefile on macOS when available)
// and returns initial FileStamps for fast diffing.
func CopySnapshot(srcDir, dstDir string) (map[string]FileStamp, error) {
	_, statErr := os.Lstat(dstDir)
	dstCreated := os.IsNotExist(statErr)
	if statErr != nil && !dstCreated {
		return nil, statErr
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, err
	}
	cleanup := func() {
		if dstCreated {
			_ = RemoveTree(dstDir)
		}
	}
	stamps := make(map[string]FileStamp)
	if cloneDirCoW(srcDir, dstDir) {
		err := filepath.WalkDir(dstDir, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || p == dstDir {
				return werr
			}
			rel, rerr := filepath.Rel(dstDir, p)
			if rerr != nil {
				return rerr
			}
			rel = filepath.ToSlash(rel)
			if shouldIgnoreRel(rel) {
				if err := os.RemoveAll(p); err != nil {
					return err
				}
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := os.Lstat(p)
			if err != nil {
				return err
			}
			if info.IsDir() {
				stamps[rel] = FileStamp{Mode: uint32(info.Mode().Perm()), IsDir: true}
			} else if info.Mode()&fs.ModeSymlink != 0 {
				target, err := os.Readlink(p)
				if err != nil {
					return err
				}
				stamps[rel] = FileStamp{Mode: uint32(info.Mode().Perm()), Digest: symlinkDigest(target), IsSymlink: true}
			} else if info.Mode().IsRegular() {
				sum, err := FileSHA256(p)
				if err != nil {
					return err
				}
				stamps[rel] = FileStamp{Mode: uint32(info.Mode().Perm()), Digest: sum}
			}
			return nil
		})
		if err != nil {
			cleanup()
			return nil, err
		}
		return stamps, nil
	}

	err := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || p == srcDir {
			return werr
		}
		rel, rerr := filepath.Rel(srcDir, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if shouldIgnoreRel(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dstDir, filepath.FromSlash(rel))
		info, lerr := os.Lstat(p)
		if lerr != nil {
			return lerr
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			stamps[rel] = FileStamp{Mode: uint32(info.Mode().Perm()), Digest: symlinkDigest(t), IsSymlink: true}
			if err := os.RemoveAll(target); err != nil {
				return err
			}
			return os.Symlink(t, target)
		case info.IsDir():
			stamps[rel] = FileStamp{Mode: uint32(info.Mode().Perm()), IsDir: true}
			return os.MkdirAll(target, info.Mode().Perm())
		case info.Mode().IsRegular():
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			stamps[rel] = FileStamp{Mode: uint32(info.Mode().Perm()), Digest: "sha256:" + hex.EncodeToString(sum[:])}
			return os.WriteFile(target, raw, info.Mode().Perm())
		}
		return nil
	})
	if err != nil {
		cleanup()
		return nil, err
	}
	return stamps, nil
}

// SnapshotDiff compares snapDir against initial stamps and baseDir.
// SnapshotDiff compares snapDir against initial stamps and baseDir.
// Symlinks are tracked by target digest (see FileStamp) and file<->directory
// transitions emit a delete for the replaced path plus creates for any new
// children (or a create for the replacing file/symlink).
func SnapshotDiff(baseDir, snapDir string, stamps map[string]FileStamp, baseTree string) (Patch, error) {
	seen := make(map[string]bool)
	var changes []Change

	err := filepath.WalkDir(snapDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || p == snapDir {
			return werr
		}
		rel, rerr := filepath.Rel(snapDir, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if shouldIgnoreRel(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		seen[rel] = true
		info, lerr := os.Lstat(p)
		if lerr != nil {
			return lerr
		}
		prev, existed := stamps[rel]
		if info.IsDir() {
			if existed && !prev.IsDir {
				changes = append(changes, Change{Path: rel, Before: prev.Digest, BeforeMode: prev.Mode, Kind: ChangeDelete})
			} else if existed && prev.IsDir && prev.Mode != uint32(info.Mode().Perm()) {
				changes = append(changes, Change{Path: rel, BeforeMode: prev.Mode, AfterMode: uint32(info.Mode().Perm()), Kind: ChangeMode})
			}
			return nil
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			target, terr := os.Readlink(p)
			if terr != nil {
				return terr
			}
			afterSum := symlinkDigest(target)
			afterMode := uint32(info.Mode().Perm())
			switch {
			case !existed || prev.IsDir:
				changes = append(changes, Change{Path: rel, After: afterSum, AfterMode: afterMode, Kind: ChangeCreate})
			case !prev.IsSymlink || prev.Digest != afterSum:
				changes = append(changes, Change{Path: rel, Before: prev.Digest, After: afterSum, BeforeMode: prev.Mode, AfterMode: afterMode, Kind: ChangeModify})
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			if existed && !prev.IsDir {
				changes = append(changes, Change{Path: rel, Before: prev.Digest, BeforeMode: prev.Mode, Kind: ChangeDelete})
			}
			return nil
		}
		afterSum, herr := FileSHA256(p)
		if herr != nil {
			return herr
		}
		afterMode := uint32(info.Mode().Perm())
		switch {
		case !existed || prev.IsDir:
			changes = append(changes, Change{Path: rel, After: afterSum, AfterMode: afterMode, Kind: ChangeCreate})
		case prev.IsSymlink || prev.Digest != afterSum:
			changes = append(changes, Change{Path: rel, Before: prev.Digest, After: afterSum, BeforeMode: prev.Mode, AfterMode: afterMode, Kind: ChangeModify})
		case prev.Mode != afterMode:
			changes = append(changes, Change{Path: rel, Before: prev.Digest, After: afterSum, BeforeMode: prev.Mode, AfterMode: afterMode, Kind: ChangeMode})
		}
		return nil
	})
	if err != nil {
		return Patch{}, err
	}

	for rel, prev := range stamps {
		if seen[rel] {
			continue
		}
		if prev.IsDir {
			changes = append(changes, Change{Path: rel, BeforeMode: prev.Mode, Kind: ChangeDelete})
			continue
		}
		changes = append(changes, Change{Path: rel, Before: prev.Digest, BeforeMode: prev.Mode, Kind: ChangeDelete})
	}
	return finalizePatch(baseTree, changes), nil
}

// ApplyPatch applies patch changes atomically to targetDir using content from sourceDir.
// resolvedRootDir returns dir made absolute and symlink-resolved when it exists.
func resolvedRootDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	return abs, nil
}

func pathWithinRoot(root, p string) bool {
	if p == root {
		return true
	}
	return strings.HasPrefix(p, root+string(filepath.Separator))
}

// checkParentComponents walks the existing parent components of dst relative
// to root (without following them) and refuses any symlink component.
func checkParentComponents(root, dst, rel string) error {
	parent := filepath.Dir(dst)
	relParent, err := filepath.Rel(root, parent)
	if err != nil {
		return fmt.Errorf("workspace: path %q escapes target dir", rel)
	}
	if relParent == ".." || strings.HasPrefix(relParent, ".."+string(filepath.Separator)) {
		return fmt.Errorf("workspace: path %q escapes target dir", rel)
	}
	if relParent == "." {
		return nil
	}
	cur := root
	for _, part := range strings.Split(relParent, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				break
			}
			return fmt.Errorf("workspace: inspect parent of %q: %w", rel, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("workspace: refusing path %q through symlink %q", rel, cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("workspace: parent %q of %q is not a directory", cur, rel)
		}
	}
	return nil
}

// verifyResolvedParent requires the EvalSymlinks-resolved parent (when it
// exists) to remain inside root.
func verifyResolvedParent(root, dst, rel string) error {
	resolved, err := filepath.EvalSymlinks(filepath.Dir(dst))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("workspace: resolve parent of %q: %w", rel, err)
	}
	if !pathWithinRoot(root, resolved) {
		return fmt.Errorf("workspace: resolved parent of %q escapes target dir", rel)
	}
	return nil
}

func ensureParentDir(root, dst, rel string) (string, error) {
	if err := checkParentComponents(root, dst, rel); err != nil {
		return "", err
	}
	if err := verifyResolvedParent(root, dst, rel); err != nil {
		return "", err
	}
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", err
	}
	if err := checkParentComponents(root, dst, rel); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", fmt.Errorf("workspace: resolve parent of %q: %w", rel, err)
	}
	if !pathWithinRoot(root, resolved) {
		return "", fmt.Errorf("workspace: resolved parent of %q escapes target dir", rel)
	}
	return parent, nil
}

// ApplyPatch applies patch changes to targetDir using content from sourceDir.
//
// Safety: resolved parent directories must remain inside targetDir, no
// existing parent component or destination regular-file path may be a symlink
// (writing/replacing through a symlink is refused), and regular files are
// staged with os.CreateTemp in the target parent directory before rename.
// Deletes are applied first (deepest paths first) so file<->directory and
// file<->symlink transitions replace the old path cleanly.
func ApplyPatch(targetDir string, patch Patch, sourceDir string) error {
	cleanTarget, err := resolvedRootDir(targetDir)
	if err != nil {
		return err
	}
	var sourceRoot string
	if strings.TrimSpace(sourceDir) != "" {
		if r, rerr := resolvedRootDir(sourceDir); rerr == nil {
			sourceRoot = r
		} else {
			sourceRoot = sourceDir
		}
	}

	changes := append([]Change(nil), patch.Changes...)
	sort.SliceStable(changes, func(i, j int) bool {
		di, dj := changes[i].Kind == ChangeDelete, changes[j].Kind == ChangeDelete
		if di != dj {
			return di
		}
		if di && dj {
			if len(changes[i].Path) != len(changes[j].Path) {
				return len(changes[i].Path) > len(changes[j].Path)
			}
			return changes[i].Path > changes[j].Path
		}
		return false
	})

	for _, ch := range changes {
		cleanRel := filepath.ToSlash(filepath.Clean(ch.Path))
		if cleanRel == "." || cleanRel == "" || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.HasPrefix(cleanRel, "/") || filepath.IsAbs(ch.Path) {
			return fmt.Errorf("workspace: unsafe patch path %q", ch.Path)
		}
		dst := filepath.Join(cleanTarget, filepath.FromSlash(cleanRel))
		if dst == cleanTarget || !pathWithinRoot(cleanTarget, dst) {
			return fmt.Errorf("workspace: path %q escapes target dir", ch.Path)
		}

		if ch.Kind == ChangeDelete {
			if err := checkParentComponents(cleanTarget, dst, cleanRel); err != nil {
				return err
			}
			if err := verifyResolvedParent(cleanTarget, dst, cleanRel); err != nil {
				return err
			}
			info, err := os.Lstat(dst)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return fmt.Errorf("workspace: delete %s: %w", cleanRel, err)
			}
			if info.IsDir() {
				if err := os.RemoveAll(dst); err != nil {
					return fmt.Errorf("workspace: delete %s: %w", cleanRel, err)
				}
			} else if err := os.Remove(dst); err != nil {
				return fmt.Errorf("workspace: delete %s: %w", cleanRel, err)
			}
			continue
		}

		var src string
		var srcInfo fs.FileInfo
		var srcErr error
		if sourceRoot != "" {
			src = filepath.Join(sourceRoot, filepath.FromSlash(cleanRel))
			srcInfo, srcErr = os.Lstat(src)
			if srcErr == nil {
				if err := checkParentComponents(sourceRoot, src, cleanRel); err != nil {
					return err
				}
				if err := verifyResolvedParent(sourceRoot, src, cleanRel); err != nil {
					return err
				}
			}
		} else {
			srcErr = os.ErrNotExist
		}
		if srcErr != nil && ch.Kind != ChangeMode {
			return fmt.Errorf("workspace: read patch source %s: %w", cleanRel, srcErr)
		}
		if err := checkParentComponents(cleanTarget, dst, cleanRel); err != nil {
			return err
		}
		if err := verifyResolvedParent(cleanTarget, dst, cleanRel); err != nil {
			return err
		}
		dstInfo, dstErr := os.Lstat(dst)
		dstExists := dstErr == nil
		if dstErr != nil && !os.IsNotExist(dstErr) {
			return fmt.Errorf("workspace: inspect %s: %w", cleanRel, dstErr)
		}

		mode := fs.FileMode(ch.AfterMode).Perm()
		if ch.Kind == ChangeMode {
			if !dstExists {
				continue
			}
			if dstInfo.Mode()&fs.ModeSymlink != 0 {
				return fmt.Errorf("workspace: refusing to chmod symlink %q", cleanRel)
			}
			if !dstInfo.Mode().IsRegular() && !dstInfo.IsDir() {
				return fmt.Errorf("workspace: cannot change mode of %s", cleanRel)
			}
			if err := os.Chmod(dst, mode); err != nil {
				return fmt.Errorf("workspace: chmod %s: %w", cleanRel, err)
			}
			continue
		}
		if mode == 0 {
			mode = 0o644
		}
		parentDir, err := ensureParentDir(cleanTarget, dst, cleanRel)
		if err != nil {
			return err
		}
		isSrcSymlink := srcErr == nil && srcInfo != nil && srcInfo.Mode()&fs.ModeSymlink != 0

		if isSrcSymlink {
			target, terr := os.Readlink(src)
			if terr != nil {
				return fmt.Errorf("workspace: read patch source %s: %w", cleanRel, terr)
			}
			if dstExists {
				if dstInfo.IsDir() {
					if err := os.RemoveAll(dst); err != nil {
						return fmt.Errorf("workspace: replace %s: %w", cleanRel, err)
					}
				} else if err := os.Remove(dst); err != nil {
					return fmt.Errorf("workspace: replace %s: %w", cleanRel, err)
				}
			}
			if err := os.Symlink(target, dst); err != nil {
				return fmt.Errorf("workspace: symlink %s: %w", cleanRel, err)
			}
			continue
		}
		if srcErr != nil {
			return fmt.Errorf("workspace: read patch source %s: %w", cleanRel, srcErr)
		}
		if srcInfo == nil || !srcInfo.Mode().IsRegular() {
			return fmt.Errorf("workspace: patch source %s is not a regular file or symlink", cleanRel)
		}
		if dstExists {
			if dstInfo.Mode()&fs.ModeSymlink != 0 {
				dstTarget, rerr := os.Readlink(dst)
				if rerr != nil || ch.Before == "" || ch.Before != symlinkDigest(dstTarget) {
					return fmt.Errorf("workspace: refusing to replace through symlink %q", cleanRel)
				}
			} else if dstInfo.IsDir() {
				if err := os.RemoveAll(dst); err != nil {
					return fmt.Errorf("workspace: replace %s: %w", cleanRel, err)
				}
			} else if !dstInfo.Mode().IsRegular() {
				if err := os.Remove(dst); err != nil {
					return fmt.Errorf("workspace: replace %s: %w", cleanRel, err)
				}
			}
		}
		raw, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("workspace: read patch source %s: %w", cleanRel, err)
		}
		tmpFile, err := os.CreateTemp(parentDir, ".cells-tmp-*")
		if err != nil {
			return fmt.Errorf("workspace: stage %s: %w", cleanRel, err)
		}
		tmp := tmpFile.Name()
		if _, err := tmpFile.Write(raw); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmp)
			return fmt.Errorf("workspace: stage %s: %w", cleanRel, err)
		}
		if err := tmpFile.Chmod(mode); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmp)
			return fmt.Errorf("workspace: stage %s: %w", cleanRel, err)
		}
		if err := tmpFile.Close(); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("workspace: stage %s: %w", cleanRel, err)
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("workspace: promote %s: %w", cleanRel, err)
		}
	}
	return nil
}

func finalizePatch(baseTree string, changes []Change) Patch {
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Path != changes[j].Path {
			return changes[i].Path < changes[j].Path
		}
		return changes[i].Kind < changes[j].Kind
	})
	h := sha256.New()
	fmt.Fprintf(h, "base:%s\n", baseTree)
	for _, ch := range changes {
		fmt.Fprintf(h, "%s|%s|%s|%s|%o|%o\n", ch.Kind, ch.Path, ch.Before, ch.After, ch.BeforeMode, ch.AfterMode)
	}
	digest := "sha256:" + hex.EncodeToString(h.Sum(nil))
	return Patch{
		BaseTree:   baseTree,
		ResultTree: digest,
		Changes:    changes,
		Digest:     digest,
	}
}
