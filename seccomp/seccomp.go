// Package seccomp builds and installs Classic/cBPF seccomp(SECCOMP_SET_MODE_FILTER)
// syscall capability filters matching Cells TierHardened and NetworkPolicy semantics,
// alongside embedded zero-allocation C23 sources compilable via ftlc.
package seccomp

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed c23/*
var embeddedC23 embed.FS

// ErrUnsupported indicates that kernel seccomp-BPF installation is unavailable on this OS/arch.
var ErrUnsupported = errors.New("cells/seccomp: seccomp-BPF filter unsupported on this platform")

// NetworkMode mirrors cells.NetworkPolicy.Mode for SYS_socket argument filtering.
type NetworkMode uint8

const (
	// NetNone blocks all non-AF_UNIX sockets (including AF_INET, AF_INET6, AF_PACKET, AF_NETLINK) and all SOCK_RAW sockets.
	NetNone NetworkMode = 0
	// NetGateway restricts socket creation to AF_UNIX (for cells EgressGateway / Plan 9 cap9p sockets) and blocks SOCK_RAW.
	NetGateway NetworkMode = 1
	// NetHost allows AF_INET/AF_INET6 stream/dgram sockets while blocking SOCK_RAW, AF_PACKET, AF_ALG, and AF_XDP.
	NetHost NetworkMode = 2
)

// ParseNetworkMode maps a cells.NetworkPolicy.Mode string ("", "none", "gateway", "host")
// to a fail-closed seccomp NetworkMode.
func ParseNetworkMode(mode string) (NetworkMode, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "none":
		return NetNone, nil
	case "gateway":
		return NetGateway, nil
	case "host":
		return NetHost, nil
	default:
		return NetNone, fmt.Errorf("cells/seccomp: unsupported network mode %q (fail closed)", mode)
	}
}

// Policy configures the TierHardened seccomp-BPF filter builder.
type Policy struct {
	NetworkMode  NetworkMode
	PostPivot    bool // blocks mount, umount2, pivot_root, chroot, unshare, setns, open_tree, move_mount, fsopen/fsconfig/fsmount/fspick, mount_setattr
	BlockIOUring bool // blocks io_uring_setup/enter/register with ENOSYS so runtimes fall back to epoll
}

// DefaultHardenedPolicy returns the standard post-pivot TierHardened policy for the given network mode.
func DefaultHardenedPolicy(netMode NetworkMode) Policy {
	return Policy{
		NetworkMode:  netMode,
		PostPivot:    true,
		BlockIOUring: true,
	}
}

// SockFilter matches Linux UAPI struct sock_filter (8 bytes).
type SockFilter struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// Linux UAPI cBPF & x86-64 seccomp constants (byte-identical to c23/cells_seccomp_bpf.h).
const (
	bpfLD  uint16 = 0x00
	bpfALU uint16 = 0x04
	bpfJMP uint16 = 0x05
	bpfRET uint16 = 0x06
	bpfW   uint16 = 0x00
	bpfABS uint16 = 0x20
	bpfAND uint16 = 0x50
	bpfJEQ uint16 = 0x10
	bpfJGE uint16 = 0x30
	bpfK   uint16 = 0x00

	auditArchX86_64   uint32 = 0xC000003E
	x32SyscallBit     uint32 = 0x40000000
	seccompRetKill    uint32 = 0x80000000
	seccompRetErrno   uint32 = 0x00050000
	seccompRetAllow   uint32 = 0x7FFF0000
	seccompRetData    uint32 = 0x0000FFFF
	linuxEPERM        uint32 = 1
	linuxENOSYS       uint32 = 38
	linuxAFUnix       uint32 = 1
	linuxAFPacket     uint32 = 17
	linuxAFAlg        uint32 = 38
	linuxAFXDP        uint32 = 44
	linuxSockRaw      uint32 = 3

	seccompOffNR   uint32 = 0
	seccompOffArch uint32 = 4
	seccompOffArg0 uint32 = 16
	seccompOffArg1 uint32 = 24
)

// Linux x86-64 syscall numbers blocked in TierHardened.
var alwaysDenyX86_64 = []uint32{
	246, // kexec_load
	320, // kexec_file_load
	321, // bpf
	323, // userfaultfd
	298, // perf_event_open
	101, // ptrace
	310, // process_vm_readv
	311, // process_vm_writev
	175, // init_module
	313, // finit_module
	176, // delete_module
	304, // open_by_handle_at
	248, // add_key
	249, // request_key
	250, // keyctl
	163, // acct
	167, // swapon
	168, // swapoff
	169, // reboot
	172, // iopl
	173, // ioperm
}

var postPivotDenyX86_64 = []uint32{
	165, // mount
	166, // umount2
	155, // pivot_root
	161, // chroot
	272, // unshare
	308, // setns
	428, // open_tree
	429, // move_mount
	430, // fsopen
	431, // fsconfig
	432, // fsmount
	433, // fspick
	442, // mount_setattr
}

var ioUringDenyX86_64 = []uint32{
	425, // io_uring_setup
	426, // io_uring_enter
	427, // io_uring_register
}

type bpfLabel uint8

const (
	lblNext bpfLabel = iota
	lblAllow
	lblDenyEPERM
	lblDenyENOSYS
	lblKillArch
	lblCheckSock
	lblCount
)

type bpfIR struct {
	code  uint16
	jtLbl bpfLabel
	jfLbl bpfLabel
	k     uint32
	isJmp bool
}

// BuildFilterX86_64 compiles a Policy into an x86-64 Linux cBPF filter program
// matching c23/cells_seccomp_bpf.h instruction-for-instruction.
func BuildFilterX86_64(pol Policy) ([]SockFilter, error) {
	ir := make([]bpfIR, 0, 64)
	var labelPC [lblCount]int

	emitStmt := func(code uint16, k uint32) {
		ir = append(ir, bpfIR{code: code, k: k})
	}
	emitJmp := func(code uint16, k uint32, jt, jf bpfLabel) {
		ir = append(ir, bpfIR{code: code, jtLbl: jt, jfLbl: jf, k: k, isJmp: true})
	}

	// 1. Validate AUDIT_ARCH_X86_64.
	emitStmt(bpfLD|bpfW|bpfABS, seccompOffArch)
	emitJmp(bpfJMP|bpfJEQ|bpfK, auditArchX86_64, lblNext, lblKillArch)

	// 2. Reject x32 ABI syscall bit (>= 0x40000000).
	emitStmt(bpfLD|bpfW|bpfABS, seccompOffNR)
	emitJmp(bpfJMP|bpfJGE|bpfK, x32SyscallBit, lblDenyEPERM, lblNext)

	// 3. Route SYS_socket (41) to argument capability inspector.
	emitJmp(bpfJMP|bpfJEQ|bpfK, 41, lblCheckSock, lblNext)

	// 4. Always-blocked TierHardened escape/kernel-surface syscalls -> EPERM.
	for _, nr := range alwaysDenyX86_64 {
		emitJmp(bpfJMP|bpfJEQ|bpfK, nr, lblDenyEPERM, lblNext)
	}

	// 5. Post-pivot mount/namespace lockdown -> EPERM.
	if pol.PostPivot {
		for _, nr := range postPivotDenyX86_64 {
			emitJmp(bpfJMP|bpfJEQ|bpfK, nr, lblDenyEPERM, lblNext)
		}
	}

	// 6. Optional io_uring disablement -> ENOSYS.
	if pol.BlockIOUring {
		for _, nr := range ioUringDenyX86_64 {
			emitJmp(bpfJMP|bpfJEQ|bpfK, nr, lblDenyENOSYS, lblNext)
		}
	}

	labelPC[lblAllow] = len(ir)
	emitStmt(bpfRET|bpfK, seccompRetAllow)

	// 7. SYS_socket(domain, type, protocol) inspection.
	labelPC[lblCheckSock] = len(ir)
	emitStmt(bpfLD|bpfW|bpfABS, seccompOffArg1)
	emitStmt(bpfALU|bpfAND|bpfK, 0x0F)
	emitJmp(bpfJMP|bpfJEQ|bpfK, linuxSockRaw, lblDenyEPERM, lblNext)

	emitStmt(bpfLD|bpfW|bpfABS, seccompOffArg0)
	if pol.NetworkMode == NetNone || pol.NetworkMode == NetGateway {
		emitJmp(bpfJMP|bpfJEQ|bpfK, linuxAFUnix, lblNext, lblDenyEPERM)
	} else {
		emitJmp(bpfJMP|bpfJEQ|bpfK, linuxAFPacket, lblDenyEPERM, lblNext)
		emitJmp(bpfJMP|bpfJEQ|bpfK, linuxAFAlg, lblDenyEPERM, lblNext)
		emitJmp(bpfJMP|bpfJEQ|bpfK, linuxAFXDP, lblDenyEPERM, lblNext)
	}
	emitStmt(bpfRET|bpfK, seccompRetAllow)

	labelPC[lblDenyEPERM] = len(ir)
	emitStmt(bpfRET|bpfK, seccompRetErrno|(linuxEPERM&seccompRetData))

	labelPC[lblDenyENOSYS] = len(ir)
	emitStmt(bpfRET|bpfK, seccompRetErrno|(linuxENOSYS&seccompRetData))

	labelPC[lblKillArch] = len(ir)
	emitStmt(bpfRET|bpfK, seccompRetKill)

	out := make([]SockFilter, len(ir))
	for pc, ins := range ir {
		var jt, jf uint8
		if ins.isJmp {
			if ins.jtLbl != lblNext {
				target := labelPC[ins.jtLbl]
				if target < pc+1 || target-(pc+1) > 255 {
					return nil, fmt.Errorf("cells/seccomp: jt jump out of range at pc=%d", pc)
				}
				jt = uint8(target - (pc + 1))
			}
			if ins.jfLbl != lblNext {
				target := labelPC[ins.jfLbl]
				if target < pc+1 || target-(pc+1) > 255 {
					return nil, fmt.Errorf("cells/seccomp: jf jump out of range at pc=%d", pc)
				}
				jf = uint8(target - (pc + 1))
			}
		}
		out[pc] = SockFilter{Code: ins.code, Jt: jt, Jf: jf, K: ins.k}
	}
	return out, nil
}

// FTLCBuildReceipt summarizes an ftlc compilation and --facts zero-allocation audit.
type FTLCBuildReceipt struct {
	BinaryPath          string
	FactsPath           string
	BinaryBytes         int64
	TotalFunctions      int
	UserFunctions       int
	AllocatingFunctions []string
}

type ftlcFactsDoc struct {
	Functions []struct {
		Name      string          `json:"name"`
		Runtime   bool            `json:"runtime"`
		Allocates json.RawMessage `json:"allocates"`
	} `json:"functions"`
}

// FindFTLC locates the ftlc C23 compiler via $FTLC, PATH, ~/.ftlc/bin/ftlc,
// or ~/.local/bin/ftlc.
func FindFTLC() (string, error) {
	if env := strings.TrimSpace(os.Getenv("FTLC")); env != "" {
		if env == "none" || env == "off" {
			return "", errors.New("ftlc disabled via FTLC=" + env)
		}
		if st, err := os.Stat(env); err == nil && !st.IsDir() {
			return env, nil
		}
		return "", fmt.Errorf("FTLC=%q not found", env)
	}
	if p, err := exec.LookPath("ftlc"); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, cand := range []string{
			filepath.Join(home, ".ftlc", "bin", "ftlc"),
			filepath.Join(home, ".local", "bin", "ftlc"),
		} {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand, nil
			}
		}
	}
	return "", errors.New("ftlc compiler not found in $FTLC, PATH, ~/.ftlc/bin/ftlc, or ~/.local/bin/ftlc")
}

// WriteEmbeddedC23 materializes the embedded C23 seccomp sources into dir.
func WriteEmbeddedC23(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{"cells_seccomp_bpf.h", "cells_seccomp.c"} {
		data, err := embeddedC23.ReadFile("c23/" + name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// BuildFTLCVerifier compiles the embedded C23 cells_seccomp verifier binary via ftlc -O3 --facts
// and audits facts.json to ensure zero heap allocations across all functions.
func BuildFTLCVerifier(outDir string) (FTLCBuildReceipt, error) {
	ftlcPath, err := FindFTLC()
	if err != nil {
		return FTLCBuildReceipt{}, err
	}
	srcDir := filepath.Join(outDir, "src")
	if err := WriteEmbeddedC23(srcDir); err != nil {
		return FTLCBuildReceipt{}, err
	}
	binPath := filepath.Join(outDir, "cells_seccomp")
	factsPath := filepath.Join(outDir, "cells_seccomp_facts.json")

	cmd := exec.Command(
		ftlcPath,
		"-std=gnu23", "-O3", "-march=native",
		"-Wall", "-Wextra", "-Werror",
		"--facts="+factsPath,
		"-o", binPath,
		filepath.Join(srcDir, "cells_seccomp.c"),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return FTLCBuildReceipt{}, fmt.Errorf("ftlc compile cells_seccomp: %w: %s", err, strings.TrimSpace(string(out)))
	}

	info, err := os.Stat(binPath)
	if err != nil {
		return FTLCBuildReceipt{}, err
	}
	rawFacts, err := os.ReadFile(factsPath)
	if err != nil {
		return FTLCBuildReceipt{}, err
	}
	var doc ftlcFactsDoc
	if err := json.Unmarshal(rawFacts, &doc); err != nil {
		return FTLCBuildReceipt{}, fmt.Errorf("parse ftlc facts: %w", err)
	}

	rec := FTLCBuildReceipt{
		BinaryPath:     binPath,
		FactsPath:      factsPath,
		BinaryBytes:    info.Size(),
		TotalFunctions: len(doc.Functions),
	}
	for _, fn := range doc.Functions {
		if !fn.Runtime {
			rec.UserFunctions++
		}
		trimmed := strings.TrimSpace(string(fn.Allocates))
		if trimmed != "" && trimmed != "null" {
			rec.AllocatingFunctions = append(rec.AllocatingFunctions, fn.Name)
		}
	}
	return rec, nil
}
