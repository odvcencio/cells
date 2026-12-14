//go:build linux

package workspace

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func diffOverlayOS(baseDir, upperDir string) ([]Change, error) {
	if _, err := os.Stat(upperDir); os.IsNotExist(err) {
		return nil, nil
	}
	var changes []Change
	err := filepath.WalkDir(upperDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || p == upperDir {
			return werr
		}
		rel, rerr := filepath.Rel(upperDir, p)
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
		basePath := filepath.Join(baseDir, filepath.FromSlash(rel))

		// Kernel overlayfs represents deleted lower files as character device 0:0 whiteouts.
		if (st.Mode&syscall.S_IFMT) == syscall.S_IFCHR && st.Rdev == 0 {
			beforeSum, _ := FileSHA256(basePath)
			var beforeMode uint32
			if bi, berr := os.Lstat(basePath); berr == nil {
				beforeMode = uint32(bi.Mode().Perm())
			}
			changes = append(changes, Change{
				Path:       rel,
				Before:     beforeSum,
				BeforeMode: beforeMode,
				Kind:       ChangeDelete,
			})
			return nil
		}

		if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
			// Check userxattr opaque directory marker (user.overlay.opaque == "y")
			if isOpaqueOverlayDir(p) {
				if bi, berr := os.Stat(basePath); berr == nil && bi.IsDir() {
					_ = filepath.WalkDir(basePath, func(bp string, bd fs.DirEntry, berr2 error) error {
						if berr2 != nil || bp == basePath || bd.IsDir() {
							return berr2
						}
						brel, _ := filepath.Rel(baseDir, bp)
						brel = filepath.ToSlash(brel)
						if _, uerr := os.Lstat(filepath.Join(upperDir, filepath.FromSlash(brel))); os.IsNotExist(uerr) {
							beforeSum, _ := FileSHA256(bp)
							changes = append(changes, Change{
								Path:   brel,
								Before: beforeSum,
								Kind:   ChangeDelete,
							})
						}
						return nil
					})
				}
			}
			return nil
		}

		if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
			return nil
		}

		afterSum, herr := FileSHA256(p)
		if herr != nil {
			return herr
		}
		afterMode := uint32(st.Mode & 0o777)

		baseInfo, berr := os.Lstat(basePath)
		if os.IsNotExist(berr) || (berr == nil && baseInfo.IsDir()) {
			changes = append(changes, Change{
				Path:      rel,
				After:     afterSum,
				AfterMode: afterMode,
				Kind:      ChangeCreate,
			})
			return nil
		}
		if berr != nil {
			return berr
		}
		beforeSum, _ := FileSHA256(basePath)
		beforeMode := uint32(baseInfo.Mode().Perm())
		if beforeSum != afterSum {
			changes = append(changes, Change{
				Path:       rel,
				Before:     beforeSum,
				After:      afterSum,
				BeforeMode: beforeMode,
				AfterMode:  afterMode,
				Kind:       ChangeModify,
			})
		} else if beforeMode != afterMode {
			changes = append(changes, Change{
				Path:       rel,
				Before:     beforeSum,
				After:      afterSum,
				BeforeMode: beforeMode,
				AfterMode:  afterMode,
				Kind:       ChangeMode,
			})
		}
		return nil
	})
	return changes, err
}

func isOpaqueOverlayDir(path string) bool {
	var buf [8]byte
	for _, attr := range []string{"user.overlay.opaque", "trusted.overlay.opaque"} {
		sz, err := syscall.Getxattr(path, attr, buf[:])
		if err == nil && sz > 0 && string(buf[:sz]) == "y" {
			return true
		}
	}
	return false
}
