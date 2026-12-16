//go:build linux

package workspace

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// CopyUpperDir copies an overlay/snapshot upperdir into dstDir, preserving modes,
// symlinks, opaque overlay directories, and character 0:0 whiteouts when possible.
// Whiteouts that cannot be recreated via unprivileged mknod are returned in pendingDeletes
// relative to workspace root so the caller can remove them inside the child mount.
func CopyUpperDir(srcDir, dstDir string) (pendingDeletes []string, err error) {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(srcDir); os.IsNotExist(statErr) {
		return nil, nil
	}
	err = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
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
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			return err
		}
		target := filepath.Join(dstDir, filepath.FromSlash(rel))

		if (st.Mode&syscall.S_IFMT) == syscall.S_IFCHR && st.Rdev == 0 {
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if merr := syscall.Mknod(target, syscall.S_IFCHR|0o000, 0); merr != nil {
				pendingDeletes = append(pendingDeletes, rel)
			}
			return nil
		}
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
			if err := os.MkdirAll(target, fs.FileMode(st.Mode&0o777)); err != nil {
				return err
			}
			if isOpaqueOverlayDir(p) {
				if err := syscall.Setxattr(target, "user.overlay.opaque", []byte("y"), 0); err != nil {
					return fmt.Errorf("workspace: copy opaque directory %s: %w", rel, err)
				}
			}
			return nil
		}
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFLNK {
			linkTarget, lerr := os.Readlink(p)
			if lerr != nil {
				return lerr
			}
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = os.RemoveAll(target)
			return os.Symlink(linkTarget, target)
		}
		if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(target, raw, fs.FileMode(st.Mode&0o777))
	})
	return pendingDeletes, err
}

// HasOpaqueAncestor reports whether an existing parent directory of rel is opaque.
func HasOpaqueAncestor(upperDir, rel string) bool {
	cleanRel := filepath.ToSlash(filepath.Clean(rel))
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.HasPrefix(cleanRel, "/") || filepath.IsAbs(rel) {
		return false
	}
	parts := strings.Split(cleanRel, "/")
	parent := upperDir
	for _, part := range parts[:len(parts)-1] {
		parent = filepath.Join(parent, filepath.FromSlash(part))
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() {
			continue
		}
		if isOpaqueOverlayDir(parent) {
			return true
		}
	}
	return false
}

// IsWhiteout reports whether upperPath represents a Linux overlayfs whiteout (char 0:0).
func IsWhiteout(upperPath string) bool {
	var st syscall.Stat_t
	if err := syscall.Lstat(upperPath, &st); err != nil {
		return false
	}
	return (st.Mode&syscall.S_IFMT) == syscall.S_IFCHR && st.Rdev == 0
}

// ClearWhiteout removes any overlayfs whiteout at upperPath when restoring/writing
// a file inside UpperDir. Opaque markers on ancestor directories are preserved
// so other deleted base-layer siblings stay hidden.
func ClearWhiteout(upperDir, rel string) error {
	cleanRel := filepath.ToSlash(filepath.Clean(rel))
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.HasPrefix(cleanRel, "/") || filepath.IsAbs(rel) {
		return fmt.Errorf("workspace: unsafe relative path %q", rel)
	}
	target := filepath.Join(upperDir, filepath.FromSlash(cleanRel))
	if IsWhiteout(target) {
		if err := os.Remove(target); err != nil {
			return err
		}
	}
	return nil
}
