//go:build darwin

package cells

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func availablePlatformBackends() []Backend {
	return []Backend{darwinSandboxBackend{}, hostCoWBackend{}}
}

type darwinSandboxBackend struct{}

func (darwinSandboxBackend) Name() string { return "darwin-sandbox" }

func (darwinSandboxBackend) Probe(_ context.Context) (Capabilities, error) {
	caps := Capabilities{
		HostOS:           "darwin",
		ExecutionOS:      "darwin",
		ExecutionArch:    runtime.GOARCH,
		PrivateWorkspace: true,
		CopyOnWrite:      true,
		Backend:          "darwin-sandbox",
		MaxTier:          uint8(TierWorkspace),
	}
	if _, err := exec.LookPath("sandbox-exec"); err == nil {
		caps.NetworkIsolation = true
		// Seatbelt profile starts from (allow default) and only
		// restricts writes/network; it does not provide the kernel
		// isolation promised by TierHardened.
		caps.MaxTier = uint8(TierWorkspace)
	}
	if out, err := exec.Command("sysctl", "-n", "kern.hv_support").Output(); err == nil {
		if strings.TrimSpace(string(out)) == "1" {
			caps.VirtualizationFramework = true
		}
	}
	return caps, nil
}

func (b darwinSandboxBackend) PrepareInstance(ctx context.Context, _ string, _ string, reqTier Tier) (bool, error) {
	caps, err := b.Probe(ctx)
	if err != nil {
		return false, err
	}
	if uint8(reqTier) > caps.MaxTier {
		return false, fmt.Errorf("cells: darwin-sandbox supports max tier %d, requested tier %d", caps.MaxTier, reqTier)
	}
	return false, nil
}

func (b darwinSandboxBackend) Execute(ctx context.Context, req backendExecRequest) (Exit, error) {
	if req.Tier >= TierHardened {
		return Exit{Code: 1, Reason: "tier exceeds darwin-sandbox max tier"}, fmt.Errorf("cells: darwin-sandbox supports max tier %d, requested tier %d", TierWorkspace, req.Tier)
	}
	workDir := effectiveWorkDir(req.UpperDir, req.WorkspaceRel)
	env := sanitizeCellEnv(req.Command.Env, req.TempDir, req.CacheMounts)
	argv, err := commandArgv(req.Command)
	if err != nil {
		return Exit{Code: 1, Reason: "invalid command"}, err
	}

	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		return runHostCommand(ctx, workDir, env, req.Command, req.Streams)
	}

	profile := buildSeatbeltProfile(req.UpperDir, req.TempDir, req.CacheMounts, req.Network.Mode)
	sbArgv := append([]string{"sandbox-exec", "-p", profile}, argv...)
	cmd := exec.CommandContext(ctx, sbArgv[0], sbArgv[1:]...)
	cmd.Dir = workDir
	cmd.Env = env
	cmd.Stdin = req.Streams.Stdin
	cmd.Stdout = req.Streams.Stdout
	cmd.Stderr = req.Streams.Stderr

	start := time.Now()
	runErr := cmd.Run()
	return exitFromRunErr(cmd, runErr, time.Since(start), ctx)
}

func buildSeatbeltProfile(upperDir, tempDir string, caches []resolvedCacheMount, netMode string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n")
	if strings.ToLower(strings.TrimSpace(netMode)) != "host" {
		b.WriteString("(deny network*)\n")
	}
	b.WriteString("(deny file-write*)\n")
	writeSubpaths := []string{upperDir, tempDir, "/private/tmp", "/tmp"}
	for _, cm := range caches {
		if cm.HostDir != "" {
			writeSubpaths = append(writeSubpaths, cm.HostDir)
		}
	}
	for _, p := range writeSubpaths {
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		fmt.Fprintf(&b, "(allow file-write* (subpath %q))\n", clean)
	}
	return b.String()
}
