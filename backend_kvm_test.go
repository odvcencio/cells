package cells

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type stubVMDriver struct {
	lastSpec VMRunSpec
	exit     Exit
	err      error
}

func (d *stubVMDriver) Name() string { return "stub-vm" }

func (d *stubVMDriver) Run(_ context.Context, spec VMRunSpec) (Exit, error) {
	d.lastSpec = spec
	return d.exit, d.err
}

func TestResolveVMConfigEnvAndDefaults(t *testing.T) {
	t.Setenv("CELLS_VM_HYPERVISOR", "Firecracker")
	t.Setenv("CELLS_VM_BINARY", "/usr/bin/firecracker")
	t.Setenv("CELLS_VM_KERNEL", "/boot/vmlinux")
	t.Setenv("CELLS_VM_ROOTFS", "/var/lib/cells/rootfs.ext4")
	t.Setenv("CELLS_VM_VCPUS", "4")
	t.Setenv("CELLS_VM_MEM_MIB", "2048")

	cfg := ResolveVMConfig(VMConfig{})
	if cfg.Hypervisor != "firecracker" || cfg.BinaryPath != "/usr/bin/firecracker" || cfg.KernelPath != "/boot/vmlinux" || cfg.RootFSPath != "/var/lib/cells/rootfs.ext4" {
		t.Fatalf("unexpected resolved VMConfig: %+v", cfg)
	}
	if cfg.VCPUs != 4 || cfg.MemoryMiB != 2048 || cfg.BootTimeout != 10*time.Second {
		t.Fatalf("unexpected VM resources: %+v", cfg)
	}
}

func TestBuildHypervisorConfigsOmitNetworkWhenNone(t *testing.T) {
	spec := VMRunSpec{
		KernelPath:     "/boot/vmlinux",
		RootFSPath:     "/images/rootfs.ext4",
		VsockSocket:    "/tmp/vsock.sock",
		VirtioFSSocket: "/tmp/virtiofs.sock",
		VCPUs:          2,
		MemoryMiB:      1024,
		NetworkMode:    "none",
	}

	fc, err := BuildFirecrackerConfig(spec)
	if err != nil {
		t.Fatalf("BuildFirecrackerConfig: %v", err)
	}
	if _, hasNet := fc["network-interfaces"]; hasNet {
		t.Fatalf("firecracker network=none must omit network-interfaces: %+v", fc)
	}
	if _, hasVsock := fc["vsock"]; !hasVsock {
		t.Fatalf("expected vsock stanza in firecracker config: %+v", fc)
	}

	chArgs, err := BuildCloudHypervisorArgs(spec)
	if err != nil {
		t.Fatalf("BuildCloudHypervisorArgs: %v", err)
	}
	joined := strings.Join(chArgs, " ")
	if strings.Contains(joined, "--net") {
		t.Fatalf("cloud-hypervisor network=none must not configure --net: %q", joined)
	}
	if !strings.Contains(joined, "--fs tag=workspace,socket=/tmp/virtiofs.sock") {
		t.Fatalf("cloud-hypervisor missing virtiofs flag: %q", joined)
	}

	spec.NetworkMode = "host"
	chHostArgs, err := BuildCloudHypervisorArgs(spec)
	if err != nil {
		t.Fatalf("BuildCloudHypervisorArgs(host): %v", err)
	}
	if !strings.Contains(strings.Join(chHostArgs, " "), "--net") {
		t.Fatalf("cloud-hypervisor network=host should configure --net: %v", chHostArgs)
	}
}

func TestBuildQEMUArgsNetworkAndWorkspace(t *testing.T) {
	spec := VMRunSpec{
		KernelPath:   "/boot/vmlinux",
		RootFSPath:   "/images/rootfs.ext4",
		VsockSocket:  "/tmp/rpc.sock",
		WorkspaceDir: "/tmp/ws",
		VCPUs:        2,
		MemoryMiB:    1024,
		NetworkMode:  "none",
	}
	args, err := BuildQEMUArgs(spec)
	if err != nil {
		t.Fatalf("BuildQEMUArgs(none): %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-enable-kvm",
		"-nic none",
		"virtserialport,chardev=cells_rpc,name=cells.rpc",
		"virtio-9p-pci,fsdev=ws,mount_tag=workspace",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("QEMU args missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "-netdev user") {
		t.Fatalf("network=none must omit user netdev: %s", joined)
	}

	spec.NetworkMode = "gateway"
	gwArgs, err := BuildQEMUArgs(spec)
	if err != nil {
		t.Fatalf("BuildQEMUArgs(gateway): %v", err)
	}
	if !strings.Contains(strings.Join(gwArgs, " "), "-nic none") {
		t.Fatalf("network=gateway must keep -nic none: %v", gwArgs)
	}

	spec.NetworkMode = "host"
	hostArgs, err := BuildQEMUArgs(spec)
	if err != nil {
		t.Fatalf("BuildQEMUArgs(host): %v", err)
	}
	if !strings.Contains(strings.Join(hostArgs, " "), "-netdev user,id=net0") {
		t.Fatalf("network=host must attach user netdev: %v", hostArgs)
	}
}

func TestLinuxKVMBackendAutoDetectsQEMU(t *testing.T) {
	statOK := func(string) error { return nil }
	b := NewKVMBackendForTest(
		VMConfig{Hypervisor: "auto", KernelPath: "/boot/vmlinux", RootFSPath: "/img/rootfs.ext4"},
		"linux",
		func() bool { return true },
		func(name string) (string, error) {
			if strings.HasPrefix(name, "qemu-system-") {
				return "/usr/bin/" + name, nil
			}
			return "", os.ErrNotExist
		},
		statOK,
		nil,
	)
	caps, err := b.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if caps.Hypervisor != "qemu" || !caps.MultiTenantSafe || caps.MaxTier != uint8(TierDedicatedVM) {
		t.Fatalf("unexpected QEMU caps: %+v", caps)
	}
}

func TestLinuxKVMBackendProbeAndFailClosed(t *testing.T) {
	tmp := t.TempDir()
	kernel := filepath.Join(tmp, "vmlinux")
	rootfs := filepath.Join(tmp, "rootfs.ext4")
	bin := filepath.Join(tmp, "cloud-hypervisor")
	for _, p := range []string{kernel, rootfs, bin} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	statReal := func(p string) error {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return os.ErrInvalid
		}
		return nil
	}

	cases := []struct {
		name      string
		hostOS    string
		hasKVM    bool
		cfg       VMConfig
		lookPath  func(string) (string, error)
		wantReady bool
		wantSub   string
	}{
		{
			name:      "non-linux fails closed",
			hostOS:    "darwin",
			hasKVM:    true,
			cfg:       VMConfig{KernelPath: kernel, RootFSPath: rootfs},
			lookPath:  func(name string) (string, error) { return bin, nil },
			wantReady: false,
			wantSub:   "Linux host OS",
		},
		{
			name:      "missing /dev/kvm",
			hostOS:    "linux",
			hasKVM:    false,
			cfg:       VMConfig{KernelPath: kernel, RootFSPath: rootfs},
			lookPath:  func(name string) (string, error) { return bin, nil },
			wantReady: false,
			wantSub:   "/dev/kvm",
		},
		{
			name:      "missing hypervisor binary",
			hostOS:    "linux",
			hasKVM:    true,
			cfg:       VMConfig{KernelPath: kernel, RootFSPath: rootfs},
			lookPath:  func(name string) (string, error) { return "", os.ErrNotExist },
			wantReady: false,
			wantSub:   "no hypervisor binary",
		},
		{
			name:      "missing kernel",
			hostOS:    "linux",
			hasKVM:    true,
			cfg:       VMConfig{RootFSPath: rootfs},
			lookPath:  func(name string) (string, error) { return bin, nil },
			wantReady: false,
			wantSub:   "kernel_path",
		},
		{
			name:      "missing rootfs",
			hostOS:    "linux",
			hasKVM:    true,
			cfg:       VMConfig{KernelPath: kernel},
			lookPath:  func(name string) (string, error) { return bin, nil },
			wantReady: false,
			wantSub:   "rootfs_path",
		},
		{
			name:      "ready cloud-hypervisor",
			hostOS:    "linux",
			hasKVM:    true,
			cfg:       VMConfig{Hypervisor: "auto", KernelPath: kernel, RootFSPath: rootfs},
			lookPath:  func(name string) (string, error) { return bin, nil },
			wantReady: true,
		},
		{
			name:   "ready firecracker",
			hostOS: "linux",
			hasKVM: true,
			cfg:    VMConfig{Hypervisor: "firecracker", KernelPath: kernel, RootFSPath: rootfs},
			lookPath: func(name string) (string, error) {
				if name == "firecracker" {
					return bin, nil
				}
				return "", os.ErrNotExist
			},
			wantReady: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewKVMBackendForTest(tc.cfg, tc.hostOS, func() bool { return tc.hasKVM }, tc.lookPath, statReal, &stubVMDriver{})
			caps, err := b.Probe(context.Background())
			if err != nil {
				t.Fatalf("Probe: %v", err)
			}
			if tc.wantReady {
				if caps.MaxTier != uint8(TierDedicatedVM) || !caps.MultiTenantSafe || caps.TrustBoundary != TrustHardwareVM || !caps.GuestKernel || !caps.DedicatedGuest {
					t.Fatalf("expected ready Tier-2 caps, got %+v", caps)
				}
			} else {
				if caps.MaxTier != 0 || caps.MultiTenantSafe || !strings.Contains(caps.UnavailableReason, tc.wantSub) {
					t.Fatalf("expected fail-closed caps with reason containing %q, got %+v", tc.wantSub, caps)
				}
				if _, perr := b.PrepareInstance(context.Background(), t.TempDir(), tmp, TierDedicatedVM); perr == nil {
					t.Fatal("expected PrepareInstance to fail closed when KVM backend unavailable")
				}
			}
		})
	}
}

func TestLinuxKVMBackendExecuteWithMockDriver(t *testing.T) {
	tmp := t.TempDir()
	kernel := filepath.Join(tmp, "vmlinux")
	rootfs := filepath.Join(tmp, "rootfs.ext4")
	bin := filepath.Join(tmp, "firecracker")
	for _, p := range []string{kernel, rootfs, bin} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	drv := &stubVMDriver{exit: Exit{Code: 0, Duration: 5 * time.Millisecond}}
	b := NewKVMBackendForTest(
		VMConfig{Hypervisor: "firecracker", BinaryPath: bin, KernelPath: kernel, RootFSPath: rootfs},
		"linux",
		func() bool { return true },
		func(string) (string, error) { return bin, nil },
		nil,
		drv,
	)

	ws := filepath.Join(tmp, "ws")
	instDir := filepath.Join(tmp, "inst")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(instDir, 0o755); err != nil {
		t.Fatal(err)
	}

	exit, err := b.Execute(context.Background(), backendExecRequest{
		InstanceID:  "cell-vm-1",
		InstanceDir: instDir,
		UpperDir:    ws,
		TempDir:     filepath.Join(instDir, "tmp"),
		Tier:        TierDedicatedVM,
		Network:     NetworkPolicy{Mode: "none"},
		Limits:      Limits{CPUMillis: 1500, MemoryBytes: 1536 << 20},
		Command:     Command{Command: "echo vm-ok"},
	})
	if err != nil || exit.Code != 0 {
		t.Fatalf("Execute failed: exit=%+v err=%v", exit, err)
	}
	if drv.lastSpec.Hypervisor != "firecracker" || drv.lastSpec.VCPUs != 2 || drv.lastSpec.MemoryMiB != 1536 {
		t.Fatalf("unexpected VMRunSpec passed to driver: %+v", drv.lastSpec)
	}
	if _, err := os.Stat(filepath.Dir(drv.lastSpec.VsockSocket)); !os.IsNotExist(err) {
		t.Fatalf("expected kvm-run temp dir cleaned up after Execute, got err=%v", err)
	}
}

func TestLinuxKVMBackendRejectsNonExecutableHypervisorBinary(t *testing.T) {
	tmp := t.TempDir()
	kernel := filepath.Join(tmp, "vmlinux")
	rootfs := filepath.Join(tmp, "rootfs.ext4")
	bin := filepath.Join(tmp, "cloud-hypervisor")
	if err := os.WriteFile(kernel, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootfs, []byte("r"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	b := NewKVMBackendForTest(
		VMConfig{Hypervisor: "cloud-hypervisor", BinaryPath: bin, KernelPath: kernel, RootFSPath: rootfs},
		"linux",
		func() bool { return true },
		nil,
		nil,
		&stubVMDriver{},
	)
	caps, err := b.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if caps.MaxTier != 0 || !strings.Contains(caps.UnavailableReason, "not executable") {
		t.Fatalf("expected non-executable hypervisor rejection, got %+v", caps)
	}
}
