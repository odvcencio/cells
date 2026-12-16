//go:build linux

package cells

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func newLinuxKVMBackend(cfg VMConfig) Backend {
	return &linuxKVMBackend{
		cfg:        ResolveVMConfig(cfg),
		hostOS:     "linux",
		hasKVMFn:   probeKVMDevice,
		lookPathFn: exec.LookPath,
		driver:     execVMDriver{},
	}
}

func probeKVMDevice() bool {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

type execVMDriver struct{}

func (execVMDriver) Name() string { return "kvm-exec" }

func (execVMDriver) Run(ctx context.Context, spec VMRunSpec) (Exit, error) {
	runDir := filepath.Dir(spec.VsockSocket)
	if runDir == "" || runDir == "." {
		var err error
		runDir, err = os.MkdirTemp("", "cells-kvm-*")
		if err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
		defer os.RemoveAll(runDir)
	}

	var args []string
	switch spec.Hypervisor {
	case "firecracker":
		cfgMap, err := BuildFirecrackerConfig(spec)
		if err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
		raw, err := marshalVMConfigJSON(cfgMap)
		if err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
		cfgPath := filepath.Join(runDir, "firecracker.json")
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
		args = []string{"--no-api", "--config-file", cfgPath}
	case "cloud-hypervisor":
		var err error
		args, err = BuildCloudHypervisorArgs(spec)
		if err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
	default:
		err := fmt.Errorf("cells: unsupported hypervisor %q", spec.Hypervisor)
		return Exit{Code: 1, Reason: err.Error()}, err
	}

	cmd := exec.CommandContext(ctx, spec.BinaryPath, args...)
	cmd.Dir = spec.WorkspaceDir
	cmd.Env = spec.Env
	cmd.Stdin = spec.Streams.Stdin
	cmd.Stdout = spec.Streams.Stdout
	cmd.Stderr = spec.Streams.Stderr
	configureHostProcessGroup(cmd)

	start := time.Now()
	runErr := cmd.Run()
	return exitFromRunErr(cmd, runErr, time.Since(start), ctx)
}
