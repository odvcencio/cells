//go:build linux

package cells

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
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
	case "qemu":
		var err error
		args, err = BuildQEMUArgs(spec)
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
	if err := cmd.Start(); err != nil {
		return Exit{Code: 1, Reason: err.Error(), Duration: time.Since(start)}, err
	}
	vmDone := make(chan error, 1)
	go func() { vmDone <- cmd.Wait() }()

	if spec.VsockSocket == "" {
		_ = cmd.Process.Kill()
		<-vmDone
		err := fmt.Errorf("cells: linux-kvm requires vsock socket to run guest command (fail closed)")
		return Exit{Code: 1, Reason: err.Error(), Duration: time.Since(start)}, err
	}

	guestExit, guestErr := execOverVsock(ctx, spec, vmDone)
	if guestErr != nil {
		_ = cmd.Process.Kill()
		<-vmDone
		guestExit.Duration = time.Since(start)
		return guestExit, guestErr
	}
	_ = cmd.Process.Kill()
	<-vmDone
	guestExit.Duration = time.Since(start)
	return guestExit, nil
}

func execOverVsock(ctx context.Context, spec VMRunSpec, vmDone <-chan error) (Exit, error) {
	timeout := spec.BootTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var conn net.Conn
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for conn == nil {
		var derr error
		conn, derr = (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(dialCtx, "unix", spec.VsockSocket)
		if derr == nil {
			break
		}
		select {
		case vmErr := <-vmDone:
			err := fmt.Errorf("cells: linux-kvm hypervisor exited before guest runner connected: %v", vmErr)
			return Exit{Code: 1, Reason: err.Error()}, err
		case <-dialCtx.Done():
			err := fmt.Errorf("cells: linux-kvm guest runner did not respond on vsock %q: %w", spec.VsockSocket, dialCtx.Err())
			return Exit{Code: 1, Reason: err.Error()}, err
		case <-ticker.C:
		}
	}
	defer conn.Close()

	env := VMExecEnvelope{
		Argv:         spec.Command.Argv,
		Command:      spec.Command.Command,
		Dir:          spec.Command.Dir,
		Env:          spec.Env,
		TimeoutMS:    spec.Command.Timeout.Milliseconds(),
		WorkspaceTag: "workspace",
		NetworkMode:  spec.NetworkMode,
	}
	if err := json.NewEncoder(conn).Encode(env); err != nil {
		return Exit{Code: 1, Reason: err.Error()}, fmt.Errorf("cells: send guest command over vsock: %w", err)
	}
	var res VMExecResult
	if err := json.NewDecoder(conn).Decode(&res); err != nil {
		return Exit{Code: 1, Reason: err.Error()}, fmt.Errorf("cells: read guest result over vsock: %w", err)
	}
	if spec.Streams.Stdout != nil && res.Stdout != "" {
		_, _ = io.WriteString(spec.Streams.Stdout, res.Stdout)
	}
	if spec.Streams.Stderr != nil && res.Stderr != "" {
		_, _ = io.WriteString(spec.Streams.Stderr, res.Stderr)
	}
	return Exit{
		Code:       res.ExitCode,
		Signal:     res.Signal,
		Reason:     res.Reason,
		Duration:   time.Duration(res.DurationMS) * time.Millisecond,
		PeakMemory: res.PeakMemory,
	}, nil
}
