//go:build darwin

package cells

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func newDarwinVZBackend(cfg VZConfig) Backend {
	return &darwinVZBackend{
		cfg:        ResolveVZConfig(cfg),
		hostOS:     "darwin",
		hasHVFn:    probeDarwinHV,
		lookPathFn: exec.LookPath,
		driver:     execVZDriver{},
	}
}

func probeDarwinHV() bool {
	out, err := exec.Command("sysctl", "-n", "kern.hv_support").Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "1"
}

type execVZDriver struct{}

func (execVZDriver) Name() string { return "darwin-vz-exec" }

func (execVZDriver) Run(ctx context.Context, spec VZRunSpec) (Exit, error) {
	runDir := filepath.Dir(spec.VsockSocket)
	if runDir == "" || runDir == "." {
		var err error
		runDir, err = os.MkdirTemp("", "cells-vz-*")
		if err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
		defer os.RemoveAll(runDir)
	}

	var args []string
	switch spec.HelperKind {
	case "vfkit":
		if len(spec.Command.Argv) > 0 || strings.TrimSpace(spec.Command.Command) != "" {
			err := fmt.Errorf("cells: vfkit helper does not provide a guest command transport")
			return Exit{Code: 1, Reason: err.Error()}, err
		}
		var err error
		args, err = BuildVFKitArgs(spec)
		if err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
	case "cells-vz-helper":
		raw, err := marshalVZSpecJSON(spec)
		if err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
		specPath := filepath.Join(runDir, "vz-spec.json")
		if err := os.WriteFile(specPath, raw, 0o600); err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
		args, err = BuildVZHelperArgs(specPath)
		if err != nil {
			return Exit{Code: 1, Reason: err.Error()}, err
		}
	default:
		err := fmt.Errorf("cells: unsupported VZ helper kind %q", spec.HelperKind)
		return Exit{Code: 1, Reason: err.Error()}, err
	}

	cmd := exec.CommandContext(ctx, spec.HelperPath, args...)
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
