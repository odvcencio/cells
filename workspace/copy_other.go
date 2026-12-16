//go:build !linux

package workspace

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// CopyUpperDir copies a snapshot workspace delta directory into dstDir.
func CopyUpperDir(srcDir, dstDir string) ([]string, error) {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(srcDir); os.IsNotExist(statErr) {
		return nil, nil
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
		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(p)
			if err != nil {
				return err
			}
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = os.RemoveAll(target)
			return os.Symlink(linkTarget, target)
		}
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, info.Mode().Perm())
	})
	return nil, err
}

// HasOpaqueAncestor is unavailable on non-Linux hosts using snapshot CoW.
func HasOpaqueAncestor(string, string) bool { return false }

// IsWhiteout always returns false on non-Linux hosts using snapshot CoW.
func IsWhiteout(string) bool { return false }

// ClearWhiteout validates rel and returns nil on non-Linux hosts.
func ClearWhiteout(_ string, rel string) error {
	cleanRel := filepath.ToSlash(filepath.Clean(rel))
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.HasPrefix(cleanRel, "/") || filepath.IsAbs(rel) {
		return fmt.Errorf("workspace: unsafe relative path %q", rel)
	}
	return nil
}
