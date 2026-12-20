//go:build linux

package cells

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockRulePathBeneath = 1

	landlockFSExecute    uint64 = 1 << 0
	landlockFSWriteFile  uint64 = 1 << 1
	landlockFSReadFile   uint64 = 1 << 2
	landlockFSReadDir    uint64 = 1 << 3
	landlockFSRemoveDir  uint64 = 1 << 4
	landlockFSRemoveFile uint64 = 1 << 5
	landlockFSMakeChar   uint64 = 1 << 6
	landlockFSMakeDir    uint64 = 1 << 7
	landlockFSMakeReg    uint64 = 1 << 8
	landlockFSMakeSock   uint64 = 1 << 9
	landlockFSMakeFIFO   uint64 = 1 << 10
	landlockFSMakeBlock  uint64 = 1 << 11
	landlockFSMakeSym    uint64 = 1 << 12
	landlockFSRefer      uint64 = 1 << 13
	landlockFSTruncate   uint64 = 1 << 14
	landlockFSIOCTLDev   uint64 = 1 << 15

	landlockNetBindTCP    uint64 = 1 << 0
	landlockNetConnectTCP uint64 = 1 << 1

	landlockAllABIv1 uint64 = 0x1FFF
)

type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

func probeLandlockABI() int {
	// LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
	r1, _, errno := syscall.Syscall(sysLandlockSet, 0, 0, 1)
	if errno == 0 && int(r1) > 0 {
		return int(r1)
	}
	return 0
}

func landlockHandledRights(abi int) (handled, fileMask, roDir, roFile uint64) {
	handled = landlockAllABIv1
	fileMask = landlockFSExecute | landlockFSWriteFile | landlockFSReadFile
	if abi >= 2 {
		handled |= landlockFSRefer
	}
	if abi >= 3 {
		handled |= landlockFSTruncate
		fileMask |= landlockFSTruncate
	}
	if abi >= 5 {
		handled |= landlockFSIOCTLDev
	}
	roDir = landlockFSExecute | landlockFSReadFile | landlockFSReadDir
	roFile = landlockFSExecute | landlockFSReadFile
	return handled, fileMask, roDir, roFile
}

// applyLandlock restricts filesystem access for the current process and its
// descendants. Calling PR_SET_NO_NEW_PRIVS is mandatory prior to invoking this.
func applyLandlock(abi int, roPaths, rwPaths []string) error {
	if abi < 1 {
		return nil
	}
	handled, fileMask, roDir, roFile := landlockHandledRights(abi)

	attr := landlockRulesetAttr{HandledAccessFS: handled}
	r1, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	rulesetFD := int(r1)
	defer syscall.Close(rulesetFD)

	seenRO := make(map[string]bool, len(roPaths))
	for _, raw := range roPaths {
		if raw == "" {
			continue
		}
		p := filepath.Clean(raw)
		if seenRO[p] {
			continue
		}
		seenRO[p] = true
		if err := addLandlockPathRule(rulesetFD, p, roDir, roFile, false, false); err != nil {
			return fmt.Errorf("landlock ro rule %q: %w", p, err)
		}
	}

	seenRW := make(map[string]bool, len(rwPaths))
	for _, raw := range rwPaths {
		if raw == "" {
			continue
		}
		p := filepath.Clean(raw)
		if seenRW[p] {
			continue
		}
		seenRW[p] = true
		if err := addLandlockPathRule(rulesetFD, p, handled, fileMask, true, true); err != nil {
			return fmt.Errorf("landlock rw rule %q: %w", p, err)
		}
	}

	_, _, errno = syscall.Syscall(sysLandlockRestrictSelf, uintptr(rulesetFD), 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

func addLandlockPathRule(rulesetFD int, path string, dirAccess, fileAccess uint64, optionalMissing bool, forbidSymlinkArg ...bool) error {
	// Preserve the original call shape for package callers: optional paths were
	// RW paths and therefore also prohibited symlinks.
	forbidSymlink := optionalMissing
	if len(forbidSymlinkArg) > 0 {
		forbidSymlink = forbidSymlinkArg[0]
	}
	if forbidSymlink {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			if isOptionalPathErr(err) {
				return nil
			}
			return err
		}
		if filepath.Clean(resolved) != filepath.Clean(path) {
			return fmt.Errorf("refusing symlink RW path %q resolves to %q", path, resolved)
		}
	}
	openFlags := syscall.O_RDONLY | syscall.O_CLOEXEC
	if forbidSymlink {
		openFlags |= syscall.O_NOFOLLOW
	}
	fd, err := syscall.Open(path, openFlags, 0)
	if err != nil {
		if optionalMissing && isOptionalPathErr(err) {
			return nil
		}
		return err
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	access := fileAccess
	if (st.Mode & syscall.S_IFMT) == syscall.S_IFDIR {
		access = dirAccess
	} else {
		// Device nodes under /dev only need read/write (plus truncate on ABI>=3).
		access &^= landlockFSExecute
	}
	if access == 0 {
		return nil
	}

	// struct landlock_path_beneath_attr { __u64 allowed_access; __s32 parent_fd; } __attribute__((packed));
	var packed [12]byte
	binary.LittleEndian.PutUint64(packed[0:8], access)
	binary.LittleEndian.PutUint32(packed[8:12], uint32(fd))

	_, _, errno := syscall.Syscall6(
		sysLandlockAddRule,
		uintptr(rulesetFD),
		landlockRulePathBeneath,
		uintptr(unsafe.Pointer(&packed[0])),
		0,
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func isOptionalPathErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOENT) ||
		errors.Is(err, syscall.ENXIO) ||
		errors.Is(err, syscall.EACCES)
}
