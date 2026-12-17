package cells

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type hostCoWBackend struct{}

func (hostCoWBackend) Name() string { return "host-cow" }

func (hostCoWBackend) Probe(_ context.Context) (Capabilities, error) {
	return Capabilities{
		HostOS:           runtime.GOOS,
		ExecutionOS:      runtime.GOOS,
		ExecutionArch:    runtime.GOARCH,
		PrivateWorkspace: true,
		CopyOnWrite:      true,
		NetworkIsolation: false,
		Backend:          "host-cow",
		MaxTier:          uint8(TierWorkspace),
		TrustBoundary:    TrustWorkspace,
		MultiTenantSafe:  false,
	}, nil
}

func (hostCoWBackend) PrepareInstance(_ context.Context, _ string, _ string, reqTier Tier) (bool, error) {
	if reqTier > TierWorkspace {
		return false, fmt.Errorf("cells: host-cow backend supports max tier %d, requested tier %d", TierWorkspace, reqTier)
	}
	return false, nil
}

func (hostCoWBackend) Execute(ctx context.Context, req backendExecRequest) (Exit, error) {
	if req.Tier > TierWorkspace {
		err := fmt.Errorf("cells: host-cow backend supports max tier %d, requested tier %d", TierWorkspace, req.Tier)
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	if !validNetworkMode(req.Network.Mode) {
		err := fmt.Errorf("cells: host-cow does not support network mode %q", req.Network.Mode)
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	workDir := effectiveWorkDir(req.UpperDir, req.WorkspaceRel)
	env := sanitizeCellEnv(req.Command.Env, req.TempDir, req.CacheMounts)
	return runHostCommand(ctx, workDir, env, req.Command, req.Streams)
}

func validNetworkMode(mode string) bool {
	return mode == "" || mode == "none" || mode == "host"
}

func effectiveWorkDir(root, rel string) string {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return root
	}
	resolvedRoot, err = filepath.Abs(filepath.Clean(resolvedRoot))
	if err != nil {
		return root
	}
	cleanRel := filepath.Clean(rel)
	if cleanRel == "." || cleanRel == "" {
		return resolvedRoot
	}
	if filepath.IsAbs(rel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return resolvedRoot
	}
	candidate := filepath.Join(resolvedRoot, cleanRel)
	resolvedCandidate, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return resolvedRoot
	}
	resolvedCandidate, err = filepath.Abs(filepath.Clean(resolvedCandidate))
	if err != nil {
		return resolvedRoot
	}
	relToRoot, err := filepath.Rel(resolvedRoot, resolvedCandidate)
	if err != nil || relToRoot == ".." || filepath.IsAbs(relToRoot) || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) {
		return resolvedRoot
	}
	if info, err := os.Stat(resolvedCandidate); err == nil && info.IsDir() {
		return resolvedCandidate
	}
	return resolvedRoot
}

func sanitizeCellEnv(extra map[string]string, tmpDir string, caches []resolvedCacheMount) []string {
	allow := []string{"PATH", "HOME", "LANG", "LC_ALL", "TERM", "GOPATH", "GOCACHE", "GOMODCACHE", "CARGO_HOME", "RUSTUP_HOME", "USER", "LOGNAME", "SystemRoot", "COMSPEC", "PATHEXT", "WINDIR"}
	outMap := make(map[string]string, len(allow)+len(extra)+4)
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok && v != "" {
			outMap[k] = v
		}
	}
	if tmpDir != "" {
		_ = os.MkdirAll(tmpDir, 0o755)
		outMap["TMPDIR"] = tmpDir
		outMap["TEMP"] = tmpDir
		outMap["TMP"] = tmpDir
		outMap["GOTMPDIR"] = tmpDir
	}
	for _, cm := range caches {
		switch strings.ToLower(cm.Name) {
		case "gocache":
			outMap["GOCACHE"] = cm.HostDir
		case "gomodcache":
			outMap["GOMODCACHE"] = cm.HostDir
		}
	}
	for k, v := range extra {
		upperKey := strings.ToUpper(k)
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.HasPrefix(upperKey, "_CELLS_") {
			continue
		}
		if tmpDir != "" && (upperKey == "GOTMPDIR" || upperKey == "TMPDIR" || upperKey == "TEMP" || upperKey == "TMP") {
			continue
		}
		outMap[k] = v
	}
	out := make([]string, 0, len(outMap))
	for k, v := range outMap {
		out = append(out, k+"="+v)
	}
	return out
}

func commandArgv(cmd Command) ([]string, error) {
	if len(cmd.Argv) > 0 {
		return cmd.Argv, nil
	}
	if strings.TrimSpace(cmd.Command) != "" {
		if runtime.GOOS == "windows" {
			return []string{"cmd", "/C", cmd.Command}, nil
		}
		return []string{"/bin/sh", "-c", cmd.Command}, nil
	}
	return nil, fmt.Errorf("cells: command or argv is required")
}

func runHostCommand(ctx context.Context, dir string, env []string, command Command, streams Streams) (Exit, error) {
	argv, err := commandArgv(command)
	if err != nil {
		return Exit{Code: 1, Reason: "invalid command"}, err
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = streams.Stdin
	cmd.Stdout = streams.Stdout
	cmd.Stderr = streams.Stderr
	configureHostProcessGroup(cmd)

	start := time.Now()
	runErr := cmd.Run()
	dur := time.Since(start)
	return exitFromRunErr(cmd, runErr, dur, ctx)
}

func exitFromRunErr(cmd *exec.Cmd, runErr error, dur time.Duration, ctx context.Context) (Exit, error) {
	out := Exit{
		Code:     0,
		Duration: dur,
	}
	if cmd != nil && cmd.ProcessState != nil {
		out.CPUTime = cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()
	}
	if runErr == nil {
		return out, nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		out.Code = exitErr.ExitCode()
		if ctx.Err() != nil {
			out.Reason = ctx.Err().Error()
			return out, ctx.Err()
		}
		out.Reason = runErr.Error()
		return out, nil
	}
	out.Code = 1
	out.Reason = runErr.Error()
	return out, runErr
}
