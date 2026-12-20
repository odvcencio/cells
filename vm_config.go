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
	defaultVMVCPUs     = 2
	defaultVMMemoryMiB = 1024
	defaultVMBootWait  = 10 * time.Second
)

// VMExecEnvelope carries a single command invocation over a Tier-2 guest boundary.
type VMExecEnvelope struct {
	Argv         []string `json:"argv,omitempty"`
	Command      string   `json:"command,omitempty"`
	Dir          string   `json:"dir,omitempty"`
	Env          []string `json:"env,omitempty"`
	TimeoutMS    int64    `json:"timeout_ms,omitempty"`
	WorkspaceTag string   `json:"workspace_tag,omitempty"`
	NetworkMode  string   `json:"network_mode,omitempty"`
}

// VMExecResult carries the structured termination record returned by a Tier-2 guest runner.
type VMExecResult struct {
	ExitCode   int    `json:"exit_code"`
	Signal     string `json:"signal,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Stdout     string `json:"stdout,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	PeakMemory int64  `json:"peak_memory,omitempty"`
}

// VMRunSpec describes a single isolated hardware-VM execution request built by linux-kvm.
type VMRunSpec struct {
	Hypervisor     string
	BinaryPath     string
	KernelPath     string
	RootFSPath     string
	VirtiofsdPath  string
	WorkspaceDir   string
	TempDir        string
	RootFS         string
	VsockSocket    string
	VirtioFSSocket string
	VCPUs          int
	MemoryMiB      int
	BootTimeout    time.Duration
	NetworkMode    string
	Command        Command
	Env            []string
	Streams        Streams
}

// VMDriver executes a prepared Tier-2 hardware VM specification (Firecracker or Cloud Hypervisor).
type VMDriver interface {
	Name() string
	Run(ctx context.Context, spec VMRunSpec) (Exit, error)
}

// ResolveVMConfig applies environment fallbacks (CELLS_VM_*) and sensible defaults.
func ResolveVMConfig(cfg VMConfig) VMConfig {
	out := cfg
	if strings.TrimSpace(out.Hypervisor) == "" {
		out.Hypervisor = os.Getenv("CELLS_VM_HYPERVISOR")
	}
	out.Hypervisor = strings.ToLower(strings.TrimSpace(out.Hypervisor))
	if out.Hypervisor == "" {
		out.Hypervisor = "auto"
	}
	if strings.TrimSpace(out.BinaryPath) == "" {
		out.BinaryPath = strings.TrimSpace(os.Getenv("CELLS_VM_BINARY"))
	}
	if strings.TrimSpace(out.KernelPath) == "" {
		out.KernelPath = strings.TrimSpace(os.Getenv("CELLS_VM_KERNEL"))
	}
	if strings.TrimSpace(out.RootFSPath) == "" {
		out.RootFSPath = strings.TrimSpace(os.Getenv("CELLS_VM_ROOTFS"))
	}
	if strings.TrimSpace(out.VirtiofsdPath) == "" {
		out.VirtiofsdPath = strings.TrimSpace(os.Getenv("CELLS_VM_VIRTIOFSD"))
	}
	if out.VCPUs <= 0 {
		if raw := strings.TrimSpace(os.Getenv("CELLS_VM_VCPUS")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				out.VCPUs = n
			}
		}
	}
	if out.VCPUs <= 0 {
		out.VCPUs = defaultVMVCPUs
	}
	if out.MemoryMiB <= 0 {
		if raw := strings.TrimSpace(os.Getenv("CELLS_VM_MEM_MIB")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				out.MemoryMiB = n
			}
		}
	}
	if out.MemoryMiB <= 0 {
		out.MemoryMiB = defaultVMMemoryMiB
	}
	if out.BootTimeout <= 0 {
		out.BootTimeout = defaultVMBootWait
	}
	return out
}

// BuildFirecrackerConfig constructs a deterministic Firecracker microVM machine configuration map.
// Network interfaces are intentionally omitted unless spec.NetworkMode == "host".
func BuildFirecrackerConfig(spec VMRunSpec) (map[string]any, error) {
	if strings.TrimSpace(spec.KernelPath) == "" {
		return nil, fmt.Errorf("cells: firecracker kernel_path is required")
	}
	if strings.TrimSpace(spec.RootFSPath) == "" {
		return nil, fmt.Errorf("cells: firecracker rootfs_path is required")
	}
	vcpus := spec.VCPUs
	if vcpus <= 0 {
		vcpus = defaultVMVCPUs
	}
	memMiB := spec.MemoryMiB
	if memMiB <= 0 {
		memMiB = defaultVMMemoryMiB
	}
	netMode := strings.ToLower(strings.TrimSpace(spec.NetworkMode))
	if netMode != "" && netMode != "none" && netMode != "gateway" && netMode != "host" {
		return nil, fmt.Errorf("cells: firecracker unsupported network mode %q", spec.NetworkMode)
	}

	cfg := map[string]any{
		"boot-source": map[string]any{
			"kernel_image_path": spec.KernelPath,
			"boot_args":         "console=ttyS0 reboot=k panic=1 pci=off",
		},
		"drives": []map[string]any{
			{
				"drive_id":       "rootfs",
				"path_on_host":   spec.RootFSPath,
				"is_root_device": true,
				"is_read_only":   true,
			},
		},
		"machine-config": map[string]any{
			"vcpu_count":   vcpus,
			"mem_size_mib": memMiB,
			"smt":          false,
		},
	}
	if strings.TrimSpace(spec.VsockSocket) != "" {
		cfg["vsock"] = map[string]any{
			"guest_cid": 3,
			"uds_path":  spec.VsockSocket,
		}
	}
	return cfg, nil
}

// BuildCloudHypervisorArgs constructs Cloud Hypervisor CLI flags for a hardware-isolated microVM.
// NICs remain disabled unless spec.NetworkMode == "host".
func BuildCloudHypervisorArgs(spec VMRunSpec) ([]string, error) {
	if strings.TrimSpace(spec.KernelPath) == "" {
		return nil, fmt.Errorf("cells: cloud-hypervisor kernel_path is required")
	}
	if strings.TrimSpace(spec.RootFSPath) == "" {
		return nil, fmt.Errorf("cells: cloud-hypervisor rootfs_path is required")
	}
	vcpus := spec.VCPUs
	if vcpus <= 0 {
		vcpus = defaultVMVCPUs
	}
	memMiB := spec.MemoryMiB
	if memMiB <= 0 {
		memMiB = defaultVMMemoryMiB
	}
	netMode := strings.ToLower(strings.TrimSpace(spec.NetworkMode))
	if netMode != "" && netMode != "none" && netMode != "gateway" && netMode != "host" {
		return nil, fmt.Errorf("cells: cloud-hypervisor unsupported network mode %q", spec.NetworkMode)
	}

	args := []string{
		"--kernel", spec.KernelPath,
		"--cmdline", "console=ttyS0 root=/dev/vda ro",
		"--disk", fmt.Sprintf("path=%s,readonly=on", spec.RootFSPath),
		"--cpus", fmt.Sprintf("boot=%d", vcpus),
		"--memory", fmt.Sprintf("size=%dM,shared=on", memMiB),
	}
	if strings.TrimSpace(spec.VsockSocket) != "" {
		args = append(args, "--vsock", fmt.Sprintf("cid=3,socket=%s", spec.VsockSocket))
	}
	if strings.TrimSpace(spec.VirtioFSSocket) != "" {
		args = append(args, "--fs", fmt.Sprintf("tag=workspace,socket=%s", spec.VirtioFSSocket))
	}
	if netMode == "host" {
		args = append(args, "--net", "tap=")
	}
	return args, nil
}

func qemuBinaryForArch() string {
	if runtime.GOARCH == "arm64" {
		return "qemu-system-aarch64"
	}
	return "qemu-system-x86_64"
}

// BuildQEMUArgs constructs QEMU/KVM CLI arguments for a hardware-isolated guest.
// Network interfaces are omitted (-nic none) unless spec.NetworkMode == "host".
func BuildQEMUArgs(spec VMRunSpec) ([]string, error) {
	if strings.TrimSpace(spec.KernelPath) == "" {
		return nil, fmt.Errorf("cells: qemu kernel_path is required")
	}
	if strings.TrimSpace(spec.RootFSPath) == "" {
		return nil, fmt.Errorf("cells: qemu rootfs_path is required")
	}
	vcpus := spec.VCPUs
	if vcpus <= 0 {
		vcpus = defaultVMVCPUs
	}
	memMiB := spec.MemoryMiB
	if memMiB <= 0 {
		memMiB = defaultVMMemoryMiB
	}
	netMode := strings.ToLower(strings.TrimSpace(spec.NetworkMode))
	if netMode != "" && netMode != "none" && netMode != "gateway" && netMode != "host" {
		return nil, fmt.Errorf("cells: qemu unsupported network mode %q", spec.NetworkMode)
	}

	args := []string{
		"-enable-kvm",
		"-cpu", "host",
		"-m", strconv.Itoa(memMiB),
		"-smp", strconv.Itoa(vcpus),
		"-nographic",
		"-no-reboot",
		"-nodefaults",
		"-kernel", spec.KernelPath,
		"-append", "console=ttyS0 root=/dev/vda ro panic=1",
		"-drive", fmt.Sprintf("file=%s,format=raw,if=virtio,readonly=on", spec.RootFSPath),
	}
	if strings.TrimSpace(spec.VsockSocket) != "" {
		args = append(args,
			"-device", "virtio-serial-pci",
			"-chardev", fmt.Sprintf("socket,id=cells_rpc,path=%s,server=on,wait=off", spec.VsockSocket),
			"-device", "virtserialport,chardev=cells_rpc,name=cells.rpc",
		)
	}
	if strings.TrimSpace(spec.WorkspaceDir) != "" {
		args = append(args,
			"-fsdev", fmt.Sprintf("local,id=ws,path=%s,security_model=none", spec.WorkspaceDir),
			"-device", "virtio-9p-pci,fsdev=ws,mount_tag=workspace",
		)
	}
	if netMode == "host" {
		args = append(args, "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0")
	} else {
		args = append(args, "-nic", "none")
	}
	return args, nil
}

type linuxKVMBackend struct {
	cfg        VMConfig
	hostOS     string
	hasKVMFn   func() bool
	lookPathFn func(string) (string, error)
	statFileFn func(string) error
	driver     VMDriver
}

// NewKVMBackendForTest constructs an injectable linux-kvm backend for host-independent testing.
func NewKVMBackendForTest(cfg VMConfig, hostOS string, hasKVM func() bool, lookPath func(string) (string, error), statFile func(string) error, driver VMDriver) Backend {
	return &linuxKVMBackend{
		cfg:        ResolveVMConfig(cfg),
		hostOS:     hostOS,
		hasKVMFn:   hasKVM,
		lookPathFn: lookPath,
		statFileFn: statFile,
		driver:     driver,
	}
}

func (b *linuxKVMBackend) Name() string { return "linux-kvm" }

func (b *linuxKVMBackend) Probe(_ context.Context) (Capabilities, error) {
	cfg := ResolveVMConfig(b.cfg)
	hostOS := b.hostOS
	if hostOS == "" {
		hostOS = runtime.GOOS
	}
	caps := Capabilities{
		HostOS:        hostOS,
		ExecutionOS:   "linux",
		ExecutionArch: runtime.GOARCH,
		Backend:       "linux-kvm",
		TrustBoundary: TrustHardwareVM,
	}

	if hostOS != "linux" {
		caps.UnavailableReason = fmt.Sprintf("linux-kvm requires Linux host OS (current host %s)", hostOS)
		return caps, nil
	}
	hasKVM := b.hasKVMFn != nil && b.hasKVMFn()
	caps.KVM = hasKVM
	if !hasKVM {
		caps.UnavailableReason = "/dev/kvm unavailable (need R/W KVM device access)"
		return caps, nil
	}

	hv, _, err := b.resolveHypervisorBinary(cfg)
	if err != nil {
		caps.UnavailableReason = err.Error()
		return caps, nil
	}
	caps.Hypervisor = hv

	if strings.TrimSpace(cfg.KernelPath) == "" {
		caps.UnavailableReason = "VM kernel_path not configured (set CELLS_VM_KERNEL)"
		return caps, nil
	}
	if err := b.checkRegularFile(cfg.KernelPath); err != nil {
		caps.UnavailableReason = fmt.Sprintf("invalid kernel_path %q: %v", cfg.KernelPath, err)
		return caps, nil
	}
	if strings.TrimSpace(cfg.RootFSPath) == "" {
		caps.UnavailableReason = "VM rootfs_path not configured (set CELLS_VM_ROOTFS)"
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

func (b *linuxKVMBackend) resolveHypervisorBinary(cfg VMConfig) (string, string, error) {
	lookPath := b.lookPathFn
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if cfg.BinaryPath != "" {
		if err := b.checkExecutableFile(cfg.BinaryPath); err != nil {
			return "", "", fmt.Errorf("hypervisor binary %q invalid: %w", cfg.BinaryPath, err)
		}
		hv := cfg.Hypervisor
		if hv == "" || hv == "auto" {
			base := strings.ToLower(filepath.Base(cfg.BinaryPath))
			switch {
			case strings.Contains(base, "firecracker"):
				hv = "firecracker"
			case strings.Contains(base, "qemu"):
				hv = "qemu"
			default:
				hv = "cloud-hypervisor"
			}
		}
		return hv, cfg.BinaryPath, nil
	}

	qemuBin := qemuBinaryForArch()
	candidates := []string{"cloud-hypervisor", "firecracker", qemuBin}
	switch cfg.Hypervisor {
	case "", "auto":
	case "firecracker", "cloud-hypervisor":
		candidates = []string{cfg.Hypervisor}
	case "qemu":
		candidates = []string{qemuBin}
	default:
		return "", "", fmt.Errorf("unsupported hypervisor %q (want auto, cloud-hypervisor, firecracker, or qemu)", cfg.Hypervisor)
	}
	for _, name := range candidates {
		if bin, err := lookPath(name); err == nil && bin != "" {
			hv := name
			if strings.HasPrefix(name, "qemu-system-") {
				hv = "qemu"
			}
			return hv, bin, nil
		}
	}
	return "", "", fmt.Errorf("no hypervisor binary (%s) found in PATH", strings.Join(candidates, ", "))
}

func (b *linuxKVMBackend) checkRegularFile(path string) error {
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

func (b *linuxKVMBackend) checkExecutableFile(path string) error {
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

func (b *linuxKVMBackend) PrepareInstance(ctx context.Context, _ string, _ string, reqTier Tier) (bool, error) {
	caps, err := b.Probe(ctx)
	if err != nil {
		return false, err
	}
	if uint8(reqTier) > caps.MaxTier || !caps.MultiTenantSafe {
		if caps.UnavailableReason != "" {
			return false, fmt.Errorf("cells: linux-kvm unavailable for tier %d: %s (fail closed)", reqTier, caps.UnavailableReason)
		}
		return false, fmt.Errorf("cells: linux-kvm supports max tier %d (multi_tenant_safe=%t), requested tier %d", caps.MaxTier, caps.MultiTenantSafe, reqTier)
	}
	return false, nil
}

func (b *linuxKVMBackend) Execute(ctx context.Context, req backendExecRequest) (Exit, error) {
	if req.Tier > TierDedicatedVM {
		err := fmt.Errorf("cells: linux-kvm supports max tier %d, requested tier %d", TierDedicatedVM, req.Tier)
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	if !validNetworkMode(strings.ToLower(strings.TrimSpace(req.Network.Mode))) {
		err := fmt.Errorf("cells: linux-kvm does not support network mode %q", req.Network.Mode)
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	caps, err := b.Probe(ctx)
	if err != nil {
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	if uint8(req.Tier) > caps.MaxTier || !caps.MultiTenantSafe {
		reason := caps.UnavailableReason
		if reason == "" {
			reason = "hardware VM prerequisites unavailable"
		}
		err := fmt.Errorf("cells: linux-kvm unavailable for tier %d: %s (fail closed)", req.Tier, reason)
		return Exit{Code: 1, Reason: reason}, err
	}
	if b.driver == nil {
		err := fmt.Errorf("cells: linux-kvm driver is nil")
		return Exit{Code: 1, Reason: err.Error()}, err
	}

	cfg := ResolveVMConfig(b.cfg)
	hv, binPath, err := b.resolveHypervisorBinary(cfg)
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

	vmRunDir, err := os.MkdirTemp(req.InstanceDir, "kvm-run-*")
	if err != nil {
		return Exit{Code: 1, Reason: err.Error()}, fmt.Errorf("cells: create kvm run dir: %w", err)
	}
	defer os.RemoveAll(vmRunDir)

	spec := VMRunSpec{
		Hypervisor:     hv,
		BinaryPath:     binPath,
		KernelPath:     cfg.KernelPath,
		RootFSPath:     cfg.RootFSPath,
		VirtiofsdPath:  cfg.VirtiofsdPath,
		WorkspaceDir:   effectiveWorkDir(req.UpperDir, req.WorkspaceRel),
		TempDir:        req.TempDir,
		RootFS:         req.RootFS,
		VsockSocket:    filepath.Join(vmRunDir, "vsock.sock"),
		VirtioFSSocket: filepath.Join(vmRunDir, "virtiofs.sock"),
		VCPUs:          vcpus,
		MemoryMiB:      memMiB,
		BootTimeout:    cfg.BootTimeout,
		NetworkMode:    strings.ToLower(strings.TrimSpace(req.Network.Mode)),
		Command:        req.Command,
		Env:            sanitizeCellEnv(req.Command.Env, req.TempDir, req.CacheMounts),
		Streams:        req.Streams,
	}
	return b.driver.Run(ctx, spec)
}

func marshalVMConfigJSON(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}
