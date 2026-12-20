package cells

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultVZVCPUs     = 2
	defaultVZMemoryMiB = 1024
	defaultVZBootWait  = 10 * time.Second
)

// VZExecEnvelope carries a single command invocation to a macOS Virtualization.framework Linux guest helper.
type VZExecEnvelope struct {
	Argv         []string `json:"argv,omitempty"`
	Command      string   `json:"command,omitempty"`
	Dir          string   `json:"dir,omitempty"`
	Env          []string `json:"env,omitempty"`
	TimeoutMS    int64    `json:"timeout_ms,omitempty"`
	WorkspaceTag string   `json:"workspace_tag,omitempty"`
	NetworkMode  string   `json:"network_mode,omitempty"`
}

// VZExecResult carries the structured termination record returned by a VZ Linux guest helper.
type VZExecResult struct {
	ExitCode   int    `json:"exit_code"`
	Signal     string `json:"signal,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Stdout     string `json:"stdout,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	PeakMemory int64  `json:"peak_memory,omitempty"`
}

// VZRunSpec describes a single Virtualization.framework Linux guest execution request.
type VZRunSpec struct {
	HelperKind   string
	HelperPath   string
	KernelPath   string
	InitrdPath   string
	RootFSPath   string
	WorkspaceDir string
	TempDir      string
	VsockSocket  string
	VCPUs        int
	CPUMillis    int64
	MemoryMiB    int
	MaxPIDs      int64
	BootTimeout  time.Duration
	NetworkMode  string
	Command      Command
	Env          []string
	Streams      Streams
}

// VZDriver launches and executes commands inside a Virtualization.framework Linux guest.
type VZDriver interface {
	Name() string
	Run(ctx context.Context, spec VZRunSpec) (Exit, error)
}

// ResolveVZConfig applies CELLS_VZ_* environment defaults to VZConfig.
func ResolveVZConfig(cfg VZConfig) VZConfig {
	out := cfg
	if strings.TrimSpace(out.HelperKind) == "" {
		out.HelperKind = os.Getenv("CELLS_VZ_HELPER_KIND")
	}
	out.HelperKind = strings.ToLower(strings.TrimSpace(out.HelperKind))
	if out.HelperKind == "" {
		out.HelperKind = "auto"
	}
	if strings.TrimSpace(out.HelperPath) == "" {
		out.HelperPath = strings.TrimSpace(os.Getenv("CELLS_VZ_HELPER"))
	}
	if strings.TrimSpace(out.KernelPath) == "" {
		out.KernelPath = strings.TrimSpace(os.Getenv("CELLS_VZ_KERNEL"))
	}
	if strings.TrimSpace(out.InitrdPath) == "" {
		out.InitrdPath = strings.TrimSpace(os.Getenv("CELLS_VZ_INITRD"))
	}
	if strings.TrimSpace(out.RootFSPath) == "" {
		out.RootFSPath = strings.TrimSpace(os.Getenv("CELLS_VZ_ROOTFS"))
	}
	if out.VCPUs <= 0 {
		if raw := strings.TrimSpace(os.Getenv("CELLS_VZ_VCPUS")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				out.VCPUs = n
			}
		}
	}
	if out.VCPUs <= 0 {
		out.VCPUs = defaultVZVCPUs
	}
	if out.MemoryMiB <= 0 {
		if raw := strings.TrimSpace(os.Getenv("CELLS_VZ_MEM_MIB")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				out.MemoryMiB = n
			}
		}
	}
	if out.MemoryMiB <= 0 {
		out.MemoryMiB = defaultVZMemoryMiB
	}
	if out.BootTimeout <= 0 {
		out.BootTimeout = defaultVZBootWait
	}
	return out
}

// BuildVFKitArgs constructs CLI arguments for vfkit (Apple Virtualization.framework CLI).
// virtio-net is attached ONLY when spec.NetworkMode == "host".
func BuildVFKitArgs(spec VZRunSpec) ([]string, error) {
	if strings.TrimSpace(spec.KernelPath) == "" {
		return nil, fmt.Errorf("cells: vfkit kernel_path is required")
	}
	if strings.TrimSpace(spec.RootFSPath) == "" {
		return nil, fmt.Errorf("cells: vfkit rootfs_path is required")
	}
	vcpus := spec.VCPUs
	if vcpus <= 0 {
		vcpus = defaultVZVCPUs
	}
	memMiB := spec.MemoryMiB
	if memMiB <= 0 {
		memMiB = defaultVZMemoryMiB
	}
	netMode := strings.ToLower(strings.TrimSpace(spec.NetworkMode))
	if netMode != "" && netMode != "none" && netMode != "host" {
		return nil, fmt.Errorf("cells: vfkit unsupported network mode %q", spec.NetworkMode)
	}

	boot := fmt.Sprintf("linux,kernel=%s", spec.KernelPath)
	if strings.TrimSpace(spec.InitrdPath) != "" {
		boot += ",initrd=" + spec.InitrdPath
	}
	boot += ",cmdline=console=hvc0 root=/dev/vda ro"

	args := []string{
		"--cpus", strconv.Itoa(vcpus),
		"--memory", strconv.Itoa(memMiB),
		"--bootloader", boot,
		"--device", fmt.Sprintf("virtio-blk,path=%s", spec.RootFSPath),
	}
	if strings.TrimSpace(spec.WorkspaceDir) != "" {
		args = append(args, "--device", fmt.Sprintf("virtio-fs,sharedDir=%s,mountTag=workspace", spec.WorkspaceDir))
	}
	if netMode == "host" {
		args = append(args, "--device", "virtio-net,nat")
	}
	return args, nil
}

// BuildVZHelperArgs constructs CLI arguments for cells-vz-helper using a serialized JSON request spec.
func BuildVZHelperArgs(specPath string) ([]string, error) {
	if strings.TrimSpace(specPath) == "" {
		return nil, fmt.Errorf("cells: cells-vz-helper spec path is required")
	}
	return []string{"--spec", specPath}, nil
}

type darwinVZBackend struct {
	cfg        VZConfig
	hostOS     string
	hasHVFn    func() bool
	lookPathFn func(string) (string, error)
	statFileFn func(string) error
	driver     VZDriver
}

// NewDarwinVZBackendForTest constructs an injectable darwin-vz backend for cross-platform testing.
func NewDarwinVZBackendForTest(cfg VZConfig, hostOS string, hasHV func() bool, lookPath func(string) (string, error), statFile func(string) error, driver VZDriver) Backend {
	return &darwinVZBackend{
		cfg:        ResolveVZConfig(cfg),
		hostOS:     hostOS,
		hasHVFn:    hasHV,
		lookPathFn: lookPath,
		statFileFn: statFile,
		driver:     driver,
	}
}

func (b *darwinVZBackend) Name() string { return "darwin-vz" }

func (b *darwinVZBackend) Probe(_ context.Context) (Capabilities, error) {
	cfg := ResolveVZConfig(b.cfg)
	hostOS := b.hostOS
	if hostOS == "" {
		hostOS = runtime.GOOS
	}
	caps := Capabilities{
		HostOS:        hostOS,
		ExecutionOS:   "linux",
		ExecutionArch: runtime.GOARCH,
		Backend:       "darwin-vz",
		TrustBoundary: TrustHardwareVM,
	}

	if hostOS != "darwin" {
		caps.UnavailableReason = fmt.Sprintf("darwin-vz requires macOS host OS (current host %s)", hostOS)
		return caps, nil
	}
	hasHV := b.hasHVFn != nil && b.hasHVFn()
	caps.VirtualizationFramework = hasHV
	if !hasHV {
		caps.UnavailableReason = "Virtualization.framework unavailable (kern.hv_support != 1)"
		return caps, nil
	}

	kind, _, err := b.resolveHelper(cfg)
	if err != nil {
		caps.UnavailableReason = err.Error()
		return caps, nil
	}
	caps.Hypervisor = "vz/" + kind

	if strings.TrimSpace(cfg.KernelPath) == "" {
		caps.UnavailableReason = "VZ kernel_path not configured (set CELLS_VZ_KERNEL)"
		return caps, nil
	}
	if err := b.checkRegularFile(cfg.KernelPath); err != nil {
		caps.UnavailableReason = fmt.Sprintf("invalid kernel_path %q: %v", cfg.KernelPath, err)
		return caps, nil
	}
	if strings.TrimSpace(cfg.RootFSPath) == "" {
		caps.UnavailableReason = "VZ rootfs_path not configured (set CELLS_VZ_ROOTFS)"
		return caps, nil
	}
	if err := b.checkRegularFile(cfg.RootFSPath); err != nil {
		caps.UnavailableReason = fmt.Sprintf("invalid rootfs_path %q: %v", cfg.RootFSPath, err)
		return caps, nil
	}

	caps.MaxTier = uint8(TierDedicatedVM)
	caps.MultiTenantSafe = true
	caps.GuestKernel = true
	caps.DedicatedGuest = true
	caps.PrivateWorkspace = true
	caps.CopyOnWrite = true
	caps.ReadOnlyRoot = true
	caps.ProcessIsolation = true
	caps.NetworkIsolation = true
	caps.MemoryLimit = true
	caps.CPUQuota = true
	caps.PIDLimit = true
	return caps, nil
}

func (b *darwinVZBackend) resolveHelper(cfg VZConfig) (string, string, error) {
	lookPath := b.lookPathFn
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if cfg.HelperPath != "" {
		if err := b.checkExecutableFile(cfg.HelperPath); err != nil {
			return "", "", fmt.Errorf("VZ helper binary %q invalid: %w", cfg.HelperPath, err)
		}
		kind := cfg.HelperKind
		switch kind {
		case "", "auto":
			if strings.Contains(strings.ToLower(filepath.Base(cfg.HelperPath)), "vfkit") {
				kind = "vfkit"
			} else {
				kind = "cells-vz-helper"
			}
		case "vfkit", "cells-vz-helper":
		default:
			return "", "", fmt.Errorf("unsupported VZ helper kind %q (want auto, vfkit, or cells-vz-helper)", cfg.HelperKind)
		}
		return kind, cfg.HelperPath, nil
	}

	candidates := []string{"vfkit", "cells-vz-helper"}
	switch cfg.HelperKind {
	case "", "auto":
	case "vfkit", "cells-vz-helper":
		candidates = []string{cfg.HelperKind}
	default:
		return "", "", fmt.Errorf("unsupported VZ helper kind %q (want auto, vfkit, or cells-vz-helper)", cfg.HelperKind)
	}
	for _, name := range candidates {
		if bin, err := lookPath(name); err == nil && bin != "" {
			return name, bin, nil
		}
	}
	return "", "", fmt.Errorf("no Virtualization.framework helper (%s) found in PATH", strings.Join(candidates, ", "))
}

func (b *darwinVZBackend) checkRegularFile(path string) error {
	if b.statFileFn != nil {
		return b.statFileFn(path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("path is a directory")
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("path is not a regular file")
	}
	return nil
}

func (b *darwinVZBackend) checkExecutableFile(path string) error {
	if b.statFileFn != nil {
		return b.statFileFn(path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("path is a directory")
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("path is not a regular file")
	}
	if info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("file is not executable")
	}
	return nil
}

func (b *darwinVZBackend) PrepareInstance(ctx context.Context, _ string, _ string, reqTier Tier) (bool, error) {
	caps, err := b.Probe(ctx)
	if err != nil {
		return false, err
	}
	if uint8(reqTier) > caps.MaxTier || !caps.MultiTenantSafe {
		if caps.UnavailableReason != "" {
			return false, fmt.Errorf("cells: darwin-vz unavailable for tier %d: %s (fail closed)", reqTier, caps.UnavailableReason)
		}
		return false, fmt.Errorf("cells: darwin-vz supports max tier %d (multi_tenant_safe=%t), requested tier %d", caps.MaxTier, caps.MultiTenantSafe, reqTier)
	}
	return false, nil
}

func (b *darwinVZBackend) Execute(ctx context.Context, req backendExecRequest) (Exit, error) {
	if req.Tier > TierDedicatedVM {
		err := fmt.Errorf("cells: darwin-vz supports max tier %d, requested tier %d", TierDedicatedVM, req.Tier)
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	if !validNetworkMode(strings.ToLower(strings.TrimSpace(req.Network.Mode))) {
		err := fmt.Errorf("cells: darwin-vz does not support network mode %q", req.Network.Mode)
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	caps, err := b.Probe(ctx)
	if err != nil {
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	if uint8(req.Tier) > caps.MaxTier || !caps.MultiTenantSafe {
		reason := caps.UnavailableReason
		if reason == "" {
			reason = "Virtualization.framework prerequisites unavailable"
		}
		err := fmt.Errorf("cells: darwin-vz unavailable for tier %d: %s (fail closed)", req.Tier, reason)
		return Exit{Code: 1, Reason: reason}, err
	}
	if b.driver == nil {
		err := fmt.Errorf("cells: darwin-vz driver is nil")
		return Exit{Code: 1, Reason: err.Error()}, err
	}

	cfg := ResolveVZConfig(b.cfg)
	kind, binPath, err := b.resolveHelper(cfg)
	if err != nil {
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	vcpus := cfg.VCPUs
	if req.Limits.CPUMillis > 0 {
		if want := int((req.Limits.CPUMillis + 999) / 1000); want > 0 {
			vcpus = want
		}
	}
	memMiB := cfg.MemoryMiB
	if req.Limits.MemoryBytes > 0 {
		if want := int((req.Limits.MemoryBytes + (1 << 20) - 1) >> 20); want > 0 {
			memMiB = want
		}
	}

	vzRunDir, err := os.MkdirTemp(req.InstanceDir, "vz-run-*")
	if err != nil {
		return Exit{Code: 1, Reason: err.Error()}, fmt.Errorf("cells: create vz run dir: %w", err)
	}
	defer os.RemoveAll(vzRunDir)

	spec := VZRunSpec{
		HelperKind:   kind,
		HelperPath:   binPath,
		KernelPath:   cfg.KernelPath,
		InitrdPath:   cfg.InitrdPath,
		RootFSPath:   cfg.RootFSPath,
		WorkspaceDir: effectiveWorkDir(req.UpperDir, req.WorkspaceRel),
		TempDir:      req.TempDir,
		VsockSocket:  filepath.Join(vzRunDir, "vz-vsock.sock"),
		VCPUs:        vcpus,
		CPUMillis:    req.Limits.CPUMillis,
		MemoryMiB:    memMiB,
		MaxPIDs:      req.Limits.MaxPIDs,
		BootTimeout:  cfg.BootTimeout,
		NetworkMode:  strings.ToLower(strings.TrimSpace(req.Network.Mode)),
		Command:      req.Command,
		Env:          sanitizeCellEnv(req.Command.Env, req.TempDir, req.CacheMounts),
		Streams:      req.Streams,
	}
	return b.driver.Run(ctx, spec)
}

func marshalVZSpecJSON(spec VZRunSpec) ([]byte, error) {
	payload := struct {
		KernelPath    string         `json:"kernel_path"`
		InitrdPath    string         `json:"initrd_path,omitempty"`
		RootFSPath    string         `json:"rootfs_path"`
		WorkspaceDir  string         `json:"workspace_dir"`
		TempDir       string         `json:"temp_dir,omitempty"`
		VsockSocket   string         `json:"vsock_socket,omitempty"`
		VCPUs         int            `json:"vcpus"`
		CPUMillis     int64          `json:"cpu_millis,omitempty"`
		MemoryMiB     int            `json:"memory_mib"`
		MaxPIDs       int64          `json:"max_pids,omitempty"`
		BootTimeoutMS int64          `json:"boot_timeout_ms,omitempty"`
		NetworkMode   string         `json:"network_mode"`
		Envelope      VZExecEnvelope `json:"envelope"`
	}{
		KernelPath:    spec.KernelPath,
		InitrdPath:    spec.InitrdPath,
		RootFSPath:    spec.RootFSPath,
		WorkspaceDir:  spec.WorkspaceDir,
		TempDir:       spec.TempDir,
		VsockSocket:   spec.VsockSocket,
		VCPUs:         spec.VCPUs,
		CPUMillis:     spec.CPUMillis,
		MemoryMiB:     spec.MemoryMiB,
		MaxPIDs:       spec.MaxPIDs,
		BootTimeoutMS: spec.BootTimeout.Milliseconds(),
		NetworkMode:   spec.NetworkMode,
		Envelope: VZExecEnvelope{
			Argv:         spec.Command.Argv,
			Command:      spec.Command.Command,
			Dir:          spec.Command.Dir,
			Env:          spec.Env,
			TimeoutMS:    spec.Command.Timeout.Milliseconds(),
			WorkspaceTag: "workspace",
			NetworkMode:  spec.NetworkMode,
		},
	}
	return json.MarshalIndent(payload, "", "  ")
}
