//go:build linux && amd64

package seccomp

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	prSetNoNewPrivs         uintptr = 38
	sysSeccompX86_64        uintptr = 317
	seccompSetModeFilter    uintptr = 1
	seccompFilterFlagTSYNC  uintptr = 1 << 0
)

type sockFprog struct {
	Len    uint16
	_      [6]byte
	Filter *SockFilter
}

// Supported reports whether native seccomp-BPF filter installation is supported on this host.
func Supported() bool { return true }

// Install sets PR_SET_NO_NEW_PRIVS and installs the compiled Policy filter across all
// OS threads in the calling process via SECCOMP_FILTER_FLAG_TSYNC.
func Install(pol Policy) error {
	insns, err := BuildFilterX86_64(pol)
	if err != nil {
		return err
	}
	if len(insns) == 0 {
		return fmt.Errorf("cells/seccomp: empty BPF program")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("cells/seccomp: prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}

	prog := sockFprog{
		Len:    uint16(len(insns)),
		Filter: &insns[0],
	}
	_, _, errno := syscall.Syscall(
		sysSeccompX86_64,
		seccompSetModeFilter,
		seccompFilterFlagTSYNC,
		uintptr(unsafe.Pointer(&prog)),
	)
	runtime.KeepAlive(insns)
	if errno != 0 {
		return fmt.Errorf("cells/seccomp: seccomp(SECCOMP_SET_MODE_FILTER): %w", errno)
	}
	return nil
}
