package cells

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type stubVZDriver struct {
	lastSpec VZRunSpec
	exit     Exit
	err      error
}

func (d *stubVZDriver) Name() string { return "stub-vz" }

func (d *stubVZDriver) Run(_ context.Context, spec VZRunSpec) (Exit, error) {
	d.lastSpec = spec
	return d.exit, d.err
}

func TestResolveVZConfigEnvAndDefaults(t *testing.T) {
	t.Setenv("CELLS_VZ_HELPER_KIND", "vfkit")
	t.Setenv("CELLS_VZ_HELPER", "/opt/homebrew/bin/vfkit")
	t.Setenv("CELLS_VZ_KERNEL", "/opt/cells/Image")
	t.Setenv("CELLS_VZ_INITRD", "/opt/cells/initrd.cpio.gz")
	t.Setenv("CELLS_VZ_ROOTFS", "/opt/cells/linux-arm64.img")
	t.Setenv("CELLS_VZ_VCPUS", "4")
	t.Setenv("CELLS_VZ_MEM_MIB", "4096")

	cfg := ResolveVZConfig(VZConfig{})
	if cfg.HelperKind != "vfkit" || cfg.HelperPath != "/opt/homebrew/bin/vfkit" || cfg.KernelPath != "/opt/cells/Image" || cfg.InitrdPath != "/opt/cells/initrd.cpio.gz" || cfg.RootFSPath != "/opt/cells/linux-arm64.img" {
		t.Fatalf("unexpected resolved VZConfig: %+v", cfg)
	}
	if cfg.VCPUs != 4 || cfg.MemoryMiB != 4096 || cfg.BootTimeout != 10*time.Second {
		t.Fatalf("unexpected VZ resources: %+v", cfg)
	}
}

func TestBuildVFKitArgsVirtioFSAndNetworkPolicy(t *testing.T) {
	spec := VZRunSpec{
		KernelPath:   "/opt/cells/Image",
		InitrdPath:   "/opt/cells/initrd",
		RootFSPath:   "/opt/cells/rootfs.img",
		WorkspaceDir: "/Users/dev/repo",
		VCPUs:        2,
		MemoryMiB:    2048,
		NetworkMode:  "none",
	}
	args, err := BuildVFKitArgs(spec)
	if err != nil {
		t.Fatalf("BuildVFKitArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "virtio-fs,sharedDir=/Users/dev/repo,mountTag=workspace") {
		t.Fatalf("expected virtio-fs mount in vfkit args: %q", joined)
	}
	if strings.Contains(joined, "virtio-net") {
		t.Fatalf("network=none must omit virtio-net in vfkit args: %q", joined)
	}

	spec.NetworkMode = "host"
	hostArgs, err := BuildVFKitArgs(spec)
	if err != nil {
		t.Fatalf("BuildVFKitArgs(host): %v", err)
	}
	if !strings.Contains(strings.Join(hostArgs, " "), "virtio-net,nat") {
		t.Fatalf("network=host expected virtio-net,nat: %v", hostArgs)
	}

	hArgs, err := BuildVZHelperArgs("/tmp/vz-spec.json")
	if err != nil || len(hArgs) != 2 || hArgs[0] != "--spec" {
		t.Fatalf("BuildVZHelperArgs = (%v, %v)", hArgs, err)
	}
}

func TestDarwinVZBackendProbeAndFailClosed(t *testing.T) {
	tmp := t.TempDir()
	kernel := filepath.Join(tmp, "Image")
	rootfs := filepath.Join(tmp, "rootfs.img")
	helper := filepath.Join(tmp, "vfkit")
	for _, p := range []string{kernel, rootfs, helper} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name      string
		hostOS    string
		hasHV     bool
		cfg       VZConfig
		lookPath  func(string) (string, error)
		wantReady bool
		wantSub   string
	}{
		{
			name:      "non-darwin fails closed",
			hostOS:    "linux",
			hasHV:     true,
			cfg:       VZConfig{KernelPath: kernel, RootFSPath: rootfs},
			lookPath:  func(string) (string, error) { return helper, nil },
			wantReady: false,
			wantSub:   "macOS host OS",
		},
		{
			name:      "kern.hv_support 0 fails closed",
			hostOS:    "darwin",
			hasHV:     false,
			cfg:       VZConfig{KernelPath: kernel, RootFSPath: rootfs},
			lookPath:  func(string) (string, error) { return helper, nil },
			wantReady: false,
			wantSub:   "kern.hv_support",
		},
		{
			name:      "missing helper fails closed",
			hostOS:    "darwin",
			hasHV:     true,
			cfg:       VZConfig{KernelPath: kernel, RootFSPath: rootfs},
			lookPath:  func(string) (string, error) { return "", os.ErrNotExist },
			wantReady: false,
			wantSub:   "no Virtualization.framework helper",
		},
		{
			name:      "missing kernel fails closed",
			hostOS:    "darwin",
			hasHV:     true,
			cfg:       VZConfig{RootFSPath: rootfs},
			lookPath:  func(string) (string, error) { return helper, nil },
			wantReady: false,
			wantSub:   "kernel_path",
		},
		{
			name:      "missing rootfs fails closed",
			hostOS:    "darwin",
			hasHV:     true,
			cfg:       VZConfig{KernelPath: kernel},
			lookPath:  func(string) (string, error) { return helper, nil },
			wantReady: false,
			wantSub:   "rootfs_path",
		},
		{
			name:      "ready vfkit",
			hostOS:    "darwin",
			hasHV:     true,
			cfg:       VZConfig{HelperKind: "auto", KernelPath: kernel, RootFSPath: rootfs},
			lookPath:  func(string) (string, error) { return helper, nil },
			wantReady: true,
		},
		{
			name:      "ready cells-vz-helper",
			hostOS:    "darwin",
			hasHV:     true,
			cfg:       VZConfig{HelperKind: "cells-vz-helper", HelperPath: helper, KernelPath: kernel, RootFSPath: rootfs},
			lookPath:  func(string) (string, error) { return "", os.ErrNotExist },
			wantReady: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewDarwinVZBackendForTest(tc.cfg, tc.hostOS, func() bool { return tc.hasHV }, tc.lookPath, nil, &stubVZDriver{})
			caps, err := b.Probe(context.Background())
			if err != nil {
				t.Fatalf("Probe: %v", err)
			}
			if caps.ExecutionOS != "linux" || caps.TrustBoundary != TrustHardwareVM {
				t.Fatalf("unexpected VZ caps identity: %+v", caps)
			}
			if tc.wantReady {
				if caps.MaxTier != uint8(TierDedicatedVM) || !caps.MultiTenantSafe || !caps.VirtualizationFramework || !caps.GuestKernel || !caps.DedicatedGuest {
					t.Fatalf("expected ready Tier-2 darwin-vz caps, got %+v", caps)
				}
			} else {
				if caps.MaxTier != 0 || caps.MultiTenantSafe || !strings.Contains(caps.UnavailableReason, tc.wantSub) {
					t.Fatalf("expected fail-closed VZ caps containing %q, got %+v", tc.wantSub, caps)
				}
				if _, perr := b.PrepareInstance(context.Background(), t.TempDir(), tmp, TierDedicatedVM); perr == nil {
					t.Fatal("expected PrepareInstance to fail closed when VZ backend unavailable")
				}
			}
		})
	}
}

func TestDarwinVZBackendExecuteWithMockDriver(t *testing.T) {
	tmp := t.TempDir()
	kernel := filepath.Join(tmp, "Image")
	rootfs := filepath.Join(tmp, "rootfs.img")
	helper := filepath.Join(tmp, "vfkit")
	for _, p := range []string{kernel, rootfs, helper} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	drv := &stubVZDriver{exit: Exit{Code: 0, Duration: 4 * time.Millisecond}}
	b := NewDarwinVZBackendForTest(
		VZConfig{HelperKind: "vfkit", HelperPath: helper, KernelPath: kernel, RootFSPath: rootfs},
		"darwin",
		func() bool { return true },
		func(string) (string, error) { return helper, nil },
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
		InstanceID:  "cell-vz-1",
		InstanceDir: instDir,
		UpperDir:    ws,
		TempDir:     filepath.Join(instDir, "tmp"),
		Tier:        TierDedicatedVM,
		Network:     NetworkPolicy{Mode: "none"},
		Limits:      Limits{CPUMillis: 3000, MemoryBytes: 2048 << 20},
		Command:     Command{Command: "uname -s"},
	})
	if err != nil || exit.Code != 0 {
		t.Fatalf("Execute failed: exit=%+v err=%v", exit, err)
	}
	if drv.lastSpec.HelperKind != "vfkit" || drv.lastSpec.VCPUs != 3 || drv.lastSpec.MemoryMiB != 2048 {
		t.Fatalf("unexpected VZRunSpec passed to driver: %+v", drv.lastSpec)
	}
	if _, err := os.Stat(filepath.Dir(drv.lastSpec.VsockSocket)); !os.IsNotExist(err) {
		t.Fatalf("expected vz-run temp dir cleaned up after Execute, got err=%v", err)
	}
}

func TestDarwinVZHardening_NonExecHelperInvalidKindAndBootTimeout(t *testing.T) {
	tmp := t.TempDir()
	kernel := filepath.Join(tmp, "Image")
	rootfs := filepath.Join(tmp, "rootfs.img")
	helper := filepath.Join(tmp, "cells-vz-helper")
	if err := os.WriteFile(kernel, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootfs, []byte("r"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, []byte("h"), 0o644); err != nil {
		t.Fatal(err)
	}

	b := NewDarwinVZBackendForTest(
		VZConfig{HelperKind: "cells-vz-helper", HelperPath: helper, KernelPath: kernel, RootFSPath: rootfs},
		"darwin",
		func() bool { return true },
		nil,
		nil,
		&stubVZDriver{},
	)
	caps, err := b.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if caps.MaxTier != 0 || !strings.Contains(caps.UnavailableReason, "not executable") {
		t.Fatalf("expected non-executable VZ helper rejection, got %+v", caps)
	}

	if err := os.Chmod(helper, 0o755); err != nil {
		t.Fatal(err)
	}
	badKind := NewDarwinVZBackendForTest(
		VZConfig{HelperKind: "unknown-helper", HelperPath: helper, KernelPath: kernel, RootFSPath: rootfs},
		"darwin",
		func() bool { return true },
		nil,
		nil,
		&stubVZDriver{},
	)
	caps2, err := badKind.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe badKind: %v", err)
	}
	if caps2.MaxTier != 0 || !strings.Contains(caps2.UnavailableReason, "unsupported VZ helper kind") {
		t.Fatalf("expected explicit unsupported helper kind error, got %+v", caps2)
	}

	raw, err := marshalVZSpecJSON(VZRunSpec{
		KernelPath:  kernel,
		RootFSPath:  rootfs,
		VCPUs:       2,
		MemoryMiB:   1024,
		BootTimeout: 7 * time.Second,
		NetworkMode: "none",
	})
	if err != nil {
		t.Fatalf("marshalVZSpecJSON: %v", err)
	}
	if !strings.Contains(string(raw), `"boot_timeout_ms": 7000`) {
		t.Fatalf("expected boot_timeout_ms in helper JSON: %s", raw)
	}
}
