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

// FileStamp captures initial regular file metadata for non-overlay snapshot diffing.
type FileStamp struct {
	Mode   uint32
	Digest string
	IsDir  bool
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
	err := os.RemoveAll(root)
	if err == nil {
		return nil
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, _ error) error {
		if d != nil && d.IsDir() {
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
	info, err := os.Stat(root)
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
			continue
		}
		switch {
		case linfo.Mode()&os.ModeSymlink != 0:
			t, _ := os.Readlink(full)
			fmt.Fprintf(h, "L|%s|%s\n", rel, t)
		case linfo.IsDir():
			fmt.Fprintf(h, "D|%s|%o\n", rel, linfo.Mode().Perm())
		case linfo.Mode().IsRegular():
			d, _ := FileSHA256(full)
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
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, err
	}
	stamps := make(map[string]FileStamp)
	if cloneDirCoW(srcDir, dstDir) {
		err := filepath.WalkDir(dstDir, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || p == dstDir {
				return werr
			}
			rel, _ := filepath.Rel(dstDir, p)
			rel = filepath.ToSlash(rel)
			if shouldIgnoreRel(rel) {
				_ = os.RemoveAll(p)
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
			} else if info.Mode().IsRegular() {
				sum, _ := FileSHA256(p)
				stamps[rel] = FileStamp{Mode: uint32(info.Mode().Perm()), Digest: sum}
			}
			return nil
		})
		if err == nil {
			return stamps, nil
		}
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
			_ = os.RemoveAll(target)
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
			stamps[rel] = FileStamp{
				Mode:   uint32(info.Mode().Perm()),
				Digest: "sha256:" + hex.EncodeToString(sum[:]),
			}
			return os.WriteFile(target, raw, info.Mode().Perm())
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return stamps, nil
}

// SnapshotDiff compares snapDir against initial stamps and baseDir.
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
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		afterSum, herr := FileSHA256(p)
		if herr != nil {
			return herr
		}
		afterMode := uint32(info.Mode().Perm())
		prev, existed := stamps[rel]
		if !existed || prev.IsDir {
			changes = append(changes, Change{
				Path:      rel,
				After:     afterSum,
				AfterMode: afterMode,
				Kind:      ChangeCreate,
			})
			return nil
		}
		if prev.Digest != afterSum {
			changes = append(changes, Change{
				Path:       rel,
				Before:     prev.Digest,
				After:      afterSum,
				BeforeMode: prev.Mode,
				AfterMode:  afterMode,
				Kind:       ChangeModify,
			})
		} else if prev.Mode != afterMode {
			changes = append(changes, Change{
				Path:       rel,
				Before:     prev.Digest,
				After:      afterSum,
				BeforeMode: prev.Mode,
				AfterMode:  afterMode,
				Kind:       ChangeMode,
			})
		}
		return nil
	})
	if err != nil {
		return Patch{}, err
	}

	for rel, prev := range stamps {
		if prev.IsDir || seen[rel] {
			continue
		}
		changes = append(changes, Change{
			Path:       rel,
			Before:     prev.Digest,
			BeforeMode: prev.Mode,
			Kind:       ChangeDelete,
		})
	}
	return finalizePatch(baseTree, changes), nil
}

// ApplyPatch applies patch changes atomically to targetDir using content from sourceDir.
func ApplyPatch(targetDir string, patch Patch, sourceDir string) error {
	cleanTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	for _, ch := range patch.Changes {
		cleanRel := filepath.ToSlash(filepath.Clean(ch.Path))
		if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") || strings.HasPrefix(cleanRel, "/") {
			return fmt.Errorf("workspace: unsafe patch path %q", ch.Path)
		}
		dst := filepath.Join(cleanTarget, filepath.FromSlash(cleanRel))
		if dst != cleanTarget && !strings.HasPrefix(dst, cleanTarget+string(filepath.Separator)) {
			return fmt.Errorf("workspace: path %q escapes target dir", ch.Path)
		}

		if ch.Kind == ChangeDelete {
			if err := os.RemoveAll(dst); err != nil {
				return fmt.Errorf("workspace: delete %s: %w", cleanRel, err)
			}
			continue
		}
		src := filepath.Join(sourceDir, filepath.FromSlash(cleanRel))
		raw, err := os.ReadFile(src)
		if err != nil {
			return fmt.Errorf("workspace: read patch source %s: %w", cleanRel, err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		mode := fs.FileMode(ch.AfterMode)
		if mode == 0 {
			mode = 0o644
		}
		if ch.Kind == ChangeMode {
			if err := os.Chmod(dst, mode); err == nil {
				continue
			}
		}
		tmp := dst + ".cells.tmp"
		if err := os.WriteFile(tmp, raw, mode); err != nil {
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
