// Package dataplane bridges Cells' Go control plane to the freestanding C23
// speed-of-light execution data plane (`cells-zygote`, `cells-shim`,
// `cells-cellmount`, and `cells-guest-init`) compiled by `ftlc -std=gnu23 -O3`.
//
// All OS-specific execution lives in Linux x86-64 build-tagged files with
// zero CGo (`CGO_ENABLED=0` across all platforms); when `ftlc` or prebuilt
// binaries are absent, callers transparently fall back to Go self-reexec.
package dataplane

import (
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed c23/*
var embeddedC23 embed.FS

// Wire layout constants matching dataplane/c23/cells_isolation.h.
const (
	ReqMagic  uint64 = 0x315145524C4C4543 // "CELLREQ1" LE
	RespMagic uint64 = 0x315053524C4C4543 // "CELLRSP1" LE

	FlagNetworkIsolate uint32 = 1 << 0
	FlagNoNewPrivs     uint32 = 1 << 1
	FlagLandlock       uint32 = 1 << 2
	FlagStdioDevNull   uint32 = 1 << 3
	FlagCancelReq      uint32 = 1 << 31

	MaxArgs      = 32
	MaxEnvs      = 32
	MaxMounts    = 8
	StrtabCap    = 3584
	ReqHeaderLen = 256
	ReqMaxLen    = ReqHeaderLen + StrtabCap // 3840 bytes
	RespWireLen  = 64
)

// ErrUnsupportedFallback signals that a request uses an option outside the
// fixed binary envelope (such as >32 args or >3.5 KiB string table) so the
// caller should transparently fall back to Go self-reexec.
var ErrUnsupportedFallback = errors.New("dataplane: request exceeds fixed binary envelope; fallback to Go init")

// Binaries holds paths to compiled static C23 data-plane executables.
type Binaries struct {
	Dir       string
	Shim      string
	Zygote    string
	CellMount string
	GuestInit string
}

// ExecRequest mirrors struct cell_exec_req in c23/cells_isolation.h.
type ExecRequest struct {
	ReqID            uint64
	NetworkIsolate   bool
	NoNewPrivs       bool
	StdioDevNull     bool
	LandlockABI      int
	LimitMemoryBytes int64
	LimitCPUMillis   int64
	LimitMaxPIDs     int64

	BaseDir          string
	UpperDir         string
	WorkDir          string
	MergedDir        string
	TempDir          string
	InstanceDir      string
	RootFS           string
	RootWorkDir      string
	WorkspaceRel     string
	GoModCacheLower  string
	GoModCacheUpper  string
	GoModCacheWork   string
	GoModCacheMerged string

	Argv    []string
	Env     []string
	ExtraRO []string
	ExtraRW []string

	// StdioMask encodes passed SCM_RIGHTS fds (bit 0=stdin, bit 1=stdout, bit 2=stderr).
	StdioMask uint16
}

// ExecResponse mirrors struct cell_exec_resp in c23/cells_isolation.h.
type ExecResponse struct {
	ReqID        uint64
	ExitCode     int
	TermSignal   int
	InitStep     int
	InitErrno    int
	Duration     time.Duration
	CPUTime      time.Duration
	PeakRSSBytes int64
}

// FTLCFacts represents the optimizer receipt emitted by `ftlc --facts=<file>`.
type FTLCFacts struct {
	FTLCFacts int            `json:"ftlc_facts"`
	Opt       int            `json:"opt"`
	Functions []FTLCFunction `json:"functions"`
}

// FTLCFunction describes per-function allocation, frame, and inlining facts.
type FTLCFunction struct {
	Name       string `json:"name"`
	Runtime    bool   `json:"runtime"`
	CodeBytes  int    `json:"code_bytes"`
	FrameBytes int    `json:"frame_bytes"`
	SpillSlots int    `json:"spill_slots"`
	Allocates  any    `json:"allocates"`
}

// FindFTLC locates an executable `ftlc` binary via $FTLC, PATH, ~/.ftlc/bin/ftlc,
// or ~/.local/bin/ftlc without mutating global environment state.
func FindFTLC() (string, bool) {
	if env := strings.TrimSpace(os.Getenv("FTLC")); env != "" {
		if env == "none" || env == "off" {
			return "", false
		}
		if isExecFile(env) {
			return env, true
		}
		return "", false
	}
	if p, err := exec.LookPath("ftlc"); err == nil && isExecFile(p) {
		return p, true
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, cand := range []string{
			filepath.Join(home, ".ftlc", "bin", "ftlc"),
			filepath.Join(home, ".local", "bin", "ftlc"),
		} {
			if isExecFile(cand) {
				return cand, true
			}
		}
	}
	return "", false
}

func isExecFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir() && (info.Mode().Perm()&0o111 != 0)
}

var (
	digestOnce sync.Once
	digestVal  string
)

// SourceDigest returns a deterministic SHA-256 prefix over all embedded C23 sources.
func SourceDigest() string {
	digestOnce.Do(func() {
		entries, err := fs.ReadDir(embeddedC23, "c23")
		if err != nil {
			digestVal = "unknown"
			return
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		h := sha256.New()
		for _, n := range names {
			data, _ := embeddedC23.ReadFile("c23/" + n)
			fmt.Fprintf(h, "%s:%d\n", n, len(data))
			h.Write(data)
		}
		digestVal = hex.EncodeToString(h.Sum(nil))[:16]
	})
	return digestVal
}

// CompileAll writes the embedded C23 sources to a staging dir, compiles all 4
// static data-plane binaries into outDir with `ftlc -std=gnu23 -O3 -Wall -Wextra -Werror --facts`,
// and verifies zero heap allocations across every function in `facts.json`.
func CompileAll(ftlcPath, outDir string) (Binaries, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return Binaries{}, err
	}
	srcStage, err := os.MkdirTemp(outDir, ".c23-src-*")
	if err != nil {
		return Binaries{}, err
	}
	defer os.RemoveAll(srcStage)

	entries, err := fs.ReadDir(embeddedC23, "c23")
	if err != nil {
		return Binaries{}, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, rerr := embeddedC23.ReadFile("c23/" + e.Name())
		if rerr != nil {
			return Binaries{}, rerr
		}
		if werr := os.WriteFile(filepath.Join(srcStage, e.Name()), raw, 0o644); werr != nil {
			return Binaries{}, werr
		}
	}

	targets := []struct {
		src string
		bin string
	}{
		{"cells_shim.c", "cells-shim"},
		{"cells_zygote.c", "cells-zygote"},
		{"cells_cellmount.c", "cells-cellmount"},
		{"cells_guest_init.c", "cells-guest-init"},
	}

	for _, t := range targets {
		factsPath := filepath.Join(outDir, t.bin+".facts.json")
		binTmp := filepath.Join(outDir, "."+t.bin+".tmp."+fmt.Sprintf("%d", os.Getpid()))
		binFinal := filepath.Join(outDir, t.bin)
		cmd := exec.Command(
			ftlcPath,
			"-std=gnu23", "-O3", "-Wall", "-Wextra", "-Werror",
			"--facts="+factsPath,
			filepath.Join(srcStage, t.src),
			"-o", binTmp,
		)
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			_ = os.Remove(binTmp)
			return Binaries{}, fmt.Errorf("dataplane: ftlc compile %s: %w (%s)", t.src, cerr, strings.TrimSpace(string(out)))
		}
		if err := AuditFactsZeroAlloc(factsPath); err != nil {
			_ = os.Remove(binTmp)
			return Binaries{}, fmt.Errorf("dataplane: %s facts audit: %w", t.bin, err)
		}
		if err := os.Rename(binTmp, binFinal); err != nil {
			_ = os.Remove(binTmp)
			return Binaries{}, err
		}
	}

	return Binaries{
		Dir:       outDir,
		Shim:      filepath.Join(outDir, "cells-shim"),
		Zygote:    filepath.Join(outDir, "cells-zygote"),
		CellMount: filepath.Join(outDir, "cells-cellmount"),
		GuestInit: filepath.Join(outDir, "cells-guest-init"),
	}, nil
}

// AuditFactsZeroAlloc parses an `ftlc --facts` JSON file and verifies that no
// function in the binary performs heap allocation (`"allocates": null`).
func AuditFactsZeroAlloc(factsPath string) error {
	raw, err := os.ReadFile(factsPath)
	if err != nil {
		return err
	}
	var facts FTLCFacts
	if err := json.Unmarshal(raw, &facts); err != nil {
		return err
	}
	if len(facts.Functions) == 0 {
		return fmt.Errorf("empty functions list in %s", factsPath)
	}
	for _, fn := range facts.Functions {
		if fn.Allocates != nil {
			return fmt.Errorf("function %q allocates on heap: %v", fn.Name, fn.Allocates)
		}
	}
	return nil
}

// EncodeExecRequest serializes req into the exact little-endian wire layout of
// struct cell_exec_req (header 256 bytes + active strtab slice).
func EncodeExecRequest(req ExecRequest) ([]byte, error) {
	if len(req.Argv) == 0 || len(req.Argv) > MaxArgs {
		return nil, ErrUnsupportedFallback
	}
	if len(req.Env) > MaxEnvs || len(req.ExtraRO) > MaxMounts || len(req.ExtraRW) > MaxMounts {
		return nil, ErrUnsupportedFallback
	}

	var buf [ReqMaxLen]byte
	strtabLen := uint16(1) // strtab[0] == '\x00'

	intern := func(s string) (uint16, error) {
		if s == "" {
			return 0, nil
		}
		if strings.IndexByte(s, 0) >= 0 {
			return 0, ErrUnsupportedFallback
		}
		need := len(s) + 1
		if int(strtabLen)+need > StrtabCap {
			return 0, ErrUnsupportedFallback
		}
		off := strtabLen
		copy(buf[ReqHeaderLen+int(off):], s)
		buf[ReqHeaderLen+int(off)+len(s)] = 0
		strtabLen += uint16(need)
		return off, nil
	}

	flags := uint32(0)
	if req.NetworkIsolate {
		flags |= FlagNetworkIsolate
	}
	if req.NoNewPrivs {
		flags |= FlagNoNewPrivs
	}
	if req.LandlockABI >= 1 {
		flags |= FlagLandlock
	}
	if req.StdioDevNull {
		flags |= FlagStdioDevNull
	}

	binary.LittleEndian.PutUint64(buf[0:8], ReqMagic)
	binary.LittleEndian.PutUint64(buf[8:16], req.ReqID)
	binary.LittleEndian.PutUint32(buf[16:20], flags)
	binary.LittleEndian.PutUint32(buf[20:24], uint32(int32(req.LandlockABI)))
	binary.LittleEndian.PutUint64(buf[24:32], uint64(req.LimitMemoryBytes))
	binary.LittleEndian.PutUint64(buf[32:40], uint64(req.LimitCPUMillis))
	binary.LittleEndian.PutUint64(buf[40:48], uint64(req.LimitMaxPIDs))

	putPath := func(byteOff int, val string) error {
		off, err := intern(val)
		if err != nil {
			return err
		}
		binary.LittleEndian.PutUint16(buf[byteOff:byteOff+2], off)
		return nil
	}

	for _, field := range []struct {
		off int
		val string
	}{
		{48, req.BaseDir},
		{50, req.UpperDir},
		{52, req.WorkDir},
		{54, req.MergedDir},
		{56, req.TempDir},
		{58, req.InstanceDir},
		{60, req.RootFS},
		{62, req.RootWorkDir},
		{64, req.WorkspaceRel},
		{66, req.GoModCacheLower},
		{68, req.GoModCacheUpper},
		{70, req.GoModCacheWork},
		{72, req.GoModCacheMerged},
	} {
		if err := putPath(field.off, field.val); err != nil {
			return nil, err
		}
	}

	binary.LittleEndian.PutUint16(buf[74:76], uint16(len(req.Argv)))
	binary.LittleEndian.PutUint16(buf[76:78], uint16(len(req.Env)))
	binary.LittleEndian.PutUint16(buf[78:80], uint16(len(req.ExtraRO)))
	binary.LittleEndian.PutUint16(buf[80:82], uint16(len(req.ExtraRW)))
	binary.LittleEndian.PutUint16(buf[84:86], req.StdioMask)
	// bytes 86..96 are _reserved[5] == 0

	for i, a := range req.Argv {
		if err := putPath(96+i*2, a); err != nil {
			return nil, err
		}
	}
	for i, kv := range req.Env {
		if err := putPath(160+i*2, kv); err != nil {
			return nil, err
		}
	}
	for i, p := range req.ExtraRO {
		if err := putPath(224+i*2, p); err != nil {
			return nil, err
		}
	}
	for i, p := range req.ExtraRW {
		if err := putPath(240+i*2, p); err != nil {
			return nil, err
		}
	}

	binary.LittleEndian.PutUint16(buf[82:84], strtabLen)
	total := ReqHeaderLen + int(strtabLen)
	out := make([]byte, total)
	copy(out, buf[:total])
	return out, nil
}

// EncodeCancelPacket builds a 24-byte cancel packet instructing cells-zygote to
// SIGKILL the in-flight cell namespace matching reqID.
func EncodeCancelPacket(reqID uint64) []byte {
	var pkt [24]byte
	binary.LittleEndian.PutUint64(pkt[0:8], ReqMagic)
	binary.LittleEndian.PutUint64(pkt[8:16], reqID)
	binary.LittleEndian.PutUint32(pkt[16:20], FlagCancelReq)
	return pkt[:]
}

// DecodeExecResponse parses a 64-byte struct cell_exec_resp wire message.
func DecodeExecResponse(raw []byte) (ExecResponse, error) {
	if len(raw) < RespWireLen {
		return ExecResponse{}, fmt.Errorf("dataplane: short response (%d < %d)", len(raw), RespWireLen)
	}
	magic := binary.LittleEndian.Uint64(raw[0:8])
	if magic != RespMagic {
		return ExecResponse{}, fmt.Errorf("dataplane: invalid response magic 0x%x", magic)
	}
	userUS := binary.LittleEndian.Uint64(raw[48:56])
	sysUS := binary.LittleEndian.Uint64(raw[56:64])
	return ExecResponse{
		ReqID:        binary.LittleEndian.Uint64(raw[8:16]),
		ExitCode:     int(int32(binary.LittleEndian.Uint32(raw[16:20]))),
		TermSignal:   int(int32(binary.LittleEndian.Uint32(raw[20:24]))),
		InitStep:     int(int32(binary.LittleEndian.Uint32(raw[24:28]))),
		InitErrno:    int(int32(binary.LittleEndian.Uint32(raw[28:32]))),
		Duration:     time.Duration(binary.LittleEndian.Uint64(raw[32:40])),
		PeakRSSBytes: int64(binary.LittleEndian.Uint64(raw[40:48])),
		CPUTime:      time.Duration(userUS+sysUS) * time.Microsecond,
	}, nil
}
