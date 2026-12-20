//go:build linux

package workspace

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// appendBaseChildDeletes appends Delete changes for every entry under basePath
// (a directory in base) that has no counterpart in upperDir.
// Used for opaque-dir deletions and directory -> file/symlink transitions.
func appendBaseChildDeletes(baseDir, upperDir, basePath string, changes *[]Change, force bool) {
	var deletes []Change
	_ = filepath.WalkDir(basePath, func(bp string, bd fs.DirEntry, berr error) error {
		if berr != nil || bp == basePath {
			return berr
		}
		brel, rerr := filepath.Rel(baseDir, bp)
		if rerr != nil {
			return rerr
		}
		brel = filepath.ToSlash(brel)
		if shouldIgnoreRel(brel) {
			if bd.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !force {
			if _, uerr := os.Lstat(filepath.Join(upperDir, filepath.FromSlash(brel))); uerr == nil {
				return nil
			}
		}
		beforeSum, beforeMode, _ := digestForPath(bp)
		deletes = append(deletes, Change{
			Path:       brel,
			Before:     beforeSum,
			BeforeMode: beforeMode,
			Kind:       ChangeDelete,
		})
		return nil
	})
	for i := len(deletes) - 1; i >= 0; i-- {
		*changes = append(*changes, deletes[i])
	}
}

// isNotExistOrNotDir reports that a base counterpart does not exist as an
// entry, including when an ancestor in base is a file/symlink that the upper
// layer replaced with a directory (Lstat then fails with ENOTDIR).
func isNotExistOrNotDir(err error) bool {
	return err != nil && (os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR))
}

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
			beforeSum, beforeMode, _ := digestForPath(basePath)
			changes = append(changes, Change{
				Path:       rel,
				Before:     beforeSum,
				BeforeMode: beforeMode,
				Kind:       ChangeDelete,
			})
			return nil
		}

		// Symlinks in the upper layer: track by target digest so created,
		// modified, and type-transitioned links are not skipped.
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFLNK {
			target, terr := os.Readlink(p)
			if terr != nil {
				return terr
			}
			afterSum := symlinkDigest(target)
			afterMode := uint32(st.Mode & 0o777)
			baseInfo, berr := os.Lstat(basePath)
			switch {
			case isNotExistOrNotDir(berr):
				changes = append(changes, Change{
					Path:      rel,
					After:     afterSum,
					AfterMode: afterMode,
					Kind:      ChangeCreate,
				})
			case berr != nil:
				return berr
			case baseInfo.IsDir():
				// Directory in base replaced by a symlink in upper.
				appendBaseChildDeletes(baseDir, upperDir, basePath, &changes, true)
				changes = append(changes, Change{
					Path:      rel,
					After:     afterSum,
					AfterMode: afterMode,
					Kind:      ChangeCreate,
				})
			case baseInfo.Mode()&fs.ModeSymlink != 0:
				beforeSum, beforeMode, _ := digestForPath(basePath)
				if beforeSum != afterSum {
					changes = append(changes, Change{
						Path:       rel,
						Before:     beforeSum,
						After:      afterSum,
						BeforeMode: beforeMode,
						AfterMode:  afterMode,
						Kind:       ChangeModify,
					})
				}
			default:
				beforeSum, beforeMode, _ := digestForPath(basePath)
				changes = append(changes, Change{
					Path:       rel,
					Before:     beforeSum,
					After:      afterSum,
					BeforeMode: beforeMode,
					AfterMode:  afterMode,
					Kind:       ChangeModify,
				})
			}
			return nil
		}

		if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
			baseInfo, berr := os.Lstat(basePath)
			if berr == nil && !baseInfo.IsDir() {
				// Regular file or symlink in base replaced by a directory.
				beforeSum, beforeMode, _ := digestForPath(basePath)
				changes = append(changes, Change{
					Path:       rel,
					Before:     beforeSum,
					BeforeMode: beforeMode,
					Kind:       ChangeDelete,
				})
				return nil
			}
			if berr != nil && !isNotExistOrNotDir(berr) {
				return berr
			}
			// Check userxattr opaque directory marker (user.overlay.opaque == "y")
			if berr == nil && baseInfo.IsDir() && isOpaqueOverlayDir(p) {
				appendBaseChildDeletes(baseDir, upperDir, basePath, &changes, false)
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
		switch {
		case isNotExistOrNotDir(berr):
			changes = append(changes, Change{
				Path:      rel,
				After:     afterSum,
				AfterMode: afterMode,
				Kind:      ChangeCreate,
			})
			return nil
		case berr != nil:
			return berr
		case baseInfo.IsDir():
			// Directory in base replaced by a regular file in upper.
			appendBaseChildDeletes(baseDir, upperDir, basePath, &changes, true)
			changes = append(changes, Change{
				Path:      rel,
				After:     afterSum,
				AfterMode: afterMode,
				Kind:      ChangeCreate,
			})
			return nil
		case baseInfo.Mode()&fs.ModeSymlink != 0:
			beforeSum, beforeMode, _ := digestForPath(basePath)
			changes = append(changes, Change{
				Path:       rel,
				Before:     beforeSum,
				After:      afterSum,
				BeforeMode: beforeMode,
				AfterMode:  afterMode,
				Kind:       ChangeModify,
			})
			return nil
		}
		beforeSum, beforeMode, _ := digestForPath(basePath)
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
