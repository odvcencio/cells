//go:build linux

package cells

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/odvcencio/cells/dataplane"
	"github.com/odvcencio/cells/workspace"
)

const (
	envInitStage   = "_CELLS_INIT_STAGE"
	envInitConfig  = "_CELLS_INIT_CONFIG"
	envProbeStage  = "_CELLS_PROBE_STAGE"
	envProbeDir    = "_CELLS_PROBE_DIR"
	sysLandlockSet = 444
)

func init() {
	if os.Getenv(envProbeStage) == "1" {
		os.Exit(runLinuxProbeChild())
	}
	if os.Getenv(envInitStage) == "1" {
		os.Exit(runLinuxCellInit())
	}
}

func availablePlatformBackends(vmCfg VMConfig, _ VZConfig) []Backend {
	return []Backend{&linuxNSBackend{}, newLinuxKVMBackend(vmCfg), hostCoWBackend{}}
}

type linuxInitConfig struct {
	BaseDir      string               `json:"base_dir"`
	UpperDir     string               `json:"upper_dir"`
	WorkDir      string               `json:"work_dir"`
	MergedDir    string               `json:"merged_dir"`
	TempDir      string               `json:"temp_dir,omitempty"`
	InstanceDir  string               `json:"instance_dir"`
	RootFS       string               `json:"rootfs,omitempty"`
	RootWorkDir  string               `json:"root_work_dir,omitempty"`
	WorkspaceRel string               `json:"workspace_rel,omitempty"`
	CacheMounts    []resolvedCacheMount    `json:"cache_mounts,omitempty"`
	ArtifactMounts []resolvedArtifactMount `json:"artifact_mounts,omitempty"`
	GatewaySocket    string                  `json:"gateway_socket,omitempty"`
	NetworkIsolate   bool                    `json:"network_isolate,omitempty"`
	GoModCacheLower  string                  `json:"gomod_cache_lower,omitempty"`
	GoModCacheUpper  string                  `json:"gomod_cache_upper,omitempty"`
	GoModCacheWork   string                  `json:"gomod_cache_work,omitempty"`
	GoModCacheMerged string                  `json:"gomod_cache_merged,omitempty"`
	Limits           Limits                  `json:"limits,omitempty"`
	Argv           []string                `json:"argv"`
	Env          []string             `json:"env"`
	NoNewPrivs   bool                 `json:"no_new_privs"`
	LandlockABI  int                  `json:"landlock_abi,omitempty"`
}

type linuxNSBackend struct {
	probeOnce sync.Once
	caps      Capabilities
	probeErr  error
	workSeq   atomic.Uint64

	zyMu   sync.Mutex
	zy     *dataplane.Zygote
	closed bool
}

func (b *linuxNSBackend) Close() error {
	b.zyMu.Lock()
	b.closed = true
	zy := b.zy
	b.zy = nil
	b.zyMu.Unlock()
	if zy != nil {
		return zy.Close()
	}
	return nil
}

func (b *linuxNSBackend) acquireZygote(zygoteBin string) (*dataplane.Zygote, error) {
	b.zyMu.Lock()
	defer b.zyMu.Unlock()
	if b.closed {
		return nil, fmt.Errorf("cells: linux-ns backend is closed")
	}
	if b.zy != nil && b.zy.Alive() {
		return b.zy, nil
	}
	if b.zy != nil {
		_ = b.zy.Close()
		b.zy = nil
	}
	z, err := dataplane.StartZygote(zygoteBin)
	if err != nil {
		return nil, err
	}
	b.zy = z
	return z, nil
}

func (b *linuxNSBackend) Name() string { return "linux-ns" }

func (b *linuxNSBackend) Probe(_ context.Context) (Capabilities, error) {
	b.probeOnce.Do(func() {
		caps := Capabilities{
			HostOS:        "linux",
			ExecutionOS:   "linux",
			ExecutionArch: runtime.GOARCH,
			Backend:       "linux-ns",
			PIDLimit:      false,
			TrustBoundary: TrustWorkspace,
		}
		if kvm, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
			caps.KVM = true
			_ = kvm.Close()
		}
		if abi := probeLandlockABI(); abi > 0 {
			caps.Landlock = true
			caps.LandlockABI = abi
		}
		if nsOK, ovOK := b.runSelfProbe(); nsOK {
			caps.PrivateWorkspace = true
			caps.ProcessIsolation = true
			caps.NetworkIsolation = true
			caps.MemoryLimit = true
			caps.CPUQuota = true
			caps.PIDLimit = true
			caps.CopyOnWrite = ovOK
			caps.OverlayFS = ovOK
			if caps.LandlockABI >= 1 {
				caps.MaxTier = uint8(TierHardened)
				caps.TrustBoundary = TrustSharedKernel
			} else {
				caps.MaxTier = uint8(TierWorkspace)
			}
		} else {
			caps.MaxTier = uint8(TierWorkspace)
		}
		b.caps = caps
	})
	return b.caps, b.probeErr
}

func (b *linuxNSBackend) runSelfProbe() (nsOK, overlayOK bool) {
	exe, err := os.Executable()
	if err != nil {
		return false, false
	}
	probeDir, err := os.MkdirTemp("", "cells-probe-*")
	if err != nil {
		return false, false
	}
	defer workspace.RemoveTree(probeDir)

	for _, sub := range []string{"lo", "up", "wk", "mg"} {
		if err := os.MkdirAll(filepath.Join(probeDir, sub), 0o755); err != nil {
			return false, false
		}
	}

	probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, exe)
	cmd.Env = []string{
		envProbeStage + "=1",
		envProbeDir + "=" + probeDir,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false, false
	}
	s := strings.TrimSpace(string(out))
	return strings.Contains(s, "NS_OK"), strings.Contains(s, "OVERLAY_OK")
}

func runLinuxProbeChild() int {
	probeDir := os.Getenv(envProbeDir)
	if probeDir == "" {
		return 2
	}
	_ = syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, "")
	fmt.Print("NS_OK ")
	lo := filepath.Join(probeDir, "lo")
	up := filepath.Join(probeDir, "up")
	wk := filepath.Join(probeDir, "wk")
	mg := filepath.Join(probeDir, "mg")
	if err := mountOverlay(lo, up, wk, mg); err == nil {
		_ = syscall.Unmount(mg, syscall.MNT_DETACH)
		fmt.Println("OVERLAY_OK")
	} else {
		fmt.Printf("OVERLAY_ERR=%v\n", err)
	}
	return 0
}

func (b *linuxNSBackend) PrepareInstance(ctx context.Context, _ string, _ string, reqTier Tier) (bool, error) {
	caps, err := b.Probe(ctx)
	if err != nil {
		return false, err
	}
	if uint8(reqTier) > caps.MaxTier {
		return false, fmt.Errorf("cells: linux-ns supports max tier %d, requested tier %d", caps.MaxTier, reqTier)
	}
	return caps.OverlayFS, nil
}

func (b *linuxNSBackend) Execute(ctx context.Context, req backendExecRequest) (Exit, error) {
	exe, err := os.Executable()
	if err != nil {
		return Exit{Code: 1, Reason: err.Error()}, fmt.Errorf("cells: locate self executable: %w", err)
	}
	argv, err := commandArgv(req.Command)
	if err != nil {
		return Exit{Code: 1, Reason: "invalid command"}, err
	}

	// Each overlay mount uses a fresh workdir cleaned on exit so sequential
	// invocations share UpperDir persistently without workdir EBUSY/inuse issues.
	workDir := filepath.Join(req.InstanceDir, fmt.Sprintf("work-%d", b.workSeq.Add(1)))
	rootWork := filepath.Join(req.InstanceDir, fmt.Sprintf("root-work-%d", b.workSeq.Add(1)))
	defer workspace.RemoveTree(rootWork)
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	defer workspace.RemoveTree(workDir)

	if err := os.MkdirAll(req.UpperDir, 0o755); err != nil {
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	if err := os.MkdirAll(req.MergedDir, 0o755); err != nil {
		return Exit{Code: 1, Reason: err.Error()}, err
	}

	env := sanitizeCellEnv(req.Command.Env, req.TempDir, req.CacheMounts)
	caps, _ := b.Probe(ctx)
	if uint8(req.Tier) > caps.MaxTier {
		return Exit{Code: 1, Reason: "requested tier exceeds backend max tier"}, fmt.Errorf("cells: TierHardened-or-above requested but backend max tier is %d (fail closed)", caps.MaxTier)
	}
	var landlockABI int
	var gomodLower, gomodUpper, gomodWork, gomodMerged string
	if req.Tier >= TierHardened {
		if caps.LandlockABI < 1 {
			return Exit{Code: 1, Reason: "landlock unavailable for TierHardened"}, fmt.Errorf("cells: TierHardened requested but Landlock ABI %d unavailable (fail closed)", caps.LandlockABI)
		}
		landlockABI = caps.LandlockABI
		if !hasCacheMountName(req.CacheMounts, "gocache") && req.TempDir != "" {
			goCacheDir := filepath.Join(req.TempDir, "gocache")
			_ = os.MkdirAll(goCacheDir, 0o755)
			env = setEnvValue(env, "GOCACHE", goCacheDir)
		}
		if req.RootFS == "" && !hasCacheMountName(req.CacheMounts, "gomodcache") && req.InstanceDir != "" {
			if lower := resolveHostGoModCache(env); lower != "" {
				u := filepath.Join(req.InstanceDir, "gomod-upper")
				w := filepath.Join(req.InstanceDir, fmt.Sprintf("gomod-work-%d", b.workSeq.Add(1)))
				m := filepath.Join(req.InstanceDir, "gomod-merged")
				if os.MkdirAll(u, 0o755) == nil && os.MkdirAll(w, 0o755) == nil && os.MkdirAll(m, 0o755) == nil {
					defer workspace.RemoveTree(w)
					gomodLower, gomodUpper, gomodWork, gomodMerged = lower, u, w, m
				}
			}
		}
	}
	networkMode := strings.ToLower(strings.TrimSpace(req.Network.Mode))
	switch networkMode {
	case "", "none", "host":
		if len(req.Network.Allowlist) > 0 {
			return Exit{Code: 1, Reason: "allowlist requires gateway mode"}, fmt.Errorf("cells: network allowlist requires mode \"gateway\" (fail closed)")
		}
	case "gateway":
		if sock := strings.TrimSpace(req.Network.GatewaySocket); sock != "" {
			if _, serr := os.Stat(sock); serr != nil {
				return Exit{Code: 1, Reason: "gateway socket unavailable"}, fmt.Errorf("cells: gateway socket %q: %w", sock, serr)
			}
			env = setEnvValue(env, "CELLS_GATEWAY_SOCKET", sock)
		}
	default:
		return Exit{Code: 1, Reason: "invalid network mode"}, fmt.Errorf("cells: unsupported network mode %q (fail closed)", req.Network.Mode)
	}
	cfg := linuxInitConfig{
		BaseDir:        req.BaseDir,
		UpperDir:       req.UpperDir,
		WorkDir:        workDir,
		MergedDir:      req.MergedDir,
		TempDir:        req.TempDir,
		InstanceDir:    req.InstanceDir,
		RootFS:         req.RootFS,
		RootWorkDir:    rootWork,
		WorkspaceRel:   req.WorkspaceRel,
		CacheMounts:    req.CacheMounts,
		ArtifactMounts: req.ArtifactMounts,
		GatewaySocket:    strings.TrimSpace(req.Network.GatewaySocket),
		NetworkIsolate:   networkMode != "host",
		GoModCacheLower:  gomodLower,
		GoModCacheUpper:  gomodUpper,
		GoModCacheWork:   gomodWork,
		GoModCacheMerged: gomodMerged,
		Limits:           req.Limits,
		Argv:           argv,
		Env:            env,
		NoNewPrivs:     true,
		LandlockABI:    landlockABI,
	}
	if exit, handled, derr := b.tryExecuteDataplane(ctx, cfg, req.Streams); handled {
		return exit, derr
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return Exit{Code: 1, Reason: err.Error()}, err
	}
	cloneFlags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC)
	if networkMode != "host" {
		cloneFlags |= syscall.CLONE_NEWNET
	}

	cmd := exec.CommandContext(ctx, exe)
	cmd.Args = []string{"cells-init"}
	cmd.Env = []string{
		envInitStage + "=1",
		envInitConfig + "=" + string(cfgBytes),
	}
	cmd.Stdin = req.Streams.Stdin
	cmd.Stdout = req.Streams.Stdout
	cmd.Stderr = req.Streams.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: cloneFlags,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  syscall.SIGKILL,
	}

	start := time.Now()
	runErr := cmd.Run()
	dur := time.Since(start)
	exit, retErr := exitFromRunErr(cmd, runErr, dur, ctx)
	if cmd.ProcessState != nil {
		if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok && ru != nil && ru.Maxrss > 0 {
			exit.PeakMemory = ru.Maxrss * 1024
		}
	}
	return exit, retErr
}

func runLinuxCellInit() int {
	rawCfg := os.Getenv(envInitConfig)
	if rawCfg == "" {
		fmt.Fprintln(os.Stderr, "cells-init: missing config")
		return 125
	}
	var cfg linuxInitConfig
	if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "cells-init: decode config: %v\n", err)
		return 125
	}
	_ = os.Unsetenv(envInitStage)
	_ = os.Unsetenv(envInitConfig)

	_ = syscall.Sethostname([]byte("cell"))
	if cfg.NetworkIsolate {
		if err := bringUpLoopback(); err != nil {
			fmt.Fprintf(os.Stderr, "cells-init: loopback up: %v\n", err)
			return 125
		}
	}
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		fmt.Fprintf(os.Stderr, "cells-init: make mounts private: %v\n", err)
		return 125
	}

	if err := mountOverlay(cfg.BaseDir, cfg.UpperDir, cfg.WorkDir, cfg.MergedDir); err != nil {
		fmt.Fprintf(os.Stderr, "cells-init: mount workspace overlay: %v\n", err)
		return 125
	}

	workDir := effectiveWorkDir(cfg.MergedDir, cfg.WorkspaceRel)
	if cfg.RootFS != "" {
		rootUpper := filepath.Join(cfg.InstanceDir, "root-upper")
		rootWork := cfg.RootWorkDir
		if rootWork == "" {
			fmt.Fprintln(os.Stderr, "cells-init: missing rootfs overlay work directory")
			return 125
		}
		rootMerged := filepath.Join(cfg.InstanceDir, "root-merged")
		for _, d := range []string{rootUpper, rootWork, rootMerged} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "cells-init: mkdir %s: %v\n", d, err)
				return 125
			}
		}
		if err := mountOverlay(cfg.RootFS, rootUpper, rootWork, rootMerged); err != nil {
			fmt.Fprintf(os.Stderr, "cells-init: mount rootfs overlay: %v\n", err)
			return 125
		}
		wsTarget, err := ensurePathInsideRootFS(rootMerged, "workspace")
		if err != nil { return 125 }
		if err := os.MkdirAll(wsTarget, 0o755); err != nil { return 125 }
		if err := syscall.Mount(cfg.MergedDir, wsTarget, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			fmt.Fprintf(os.Stderr, "cells-init: bind workspace into rootfs: %v\n", err)
			return 125
		}
		for _, cm := range cfg.CacheMounts {
			target, ok := validLandlockCacheTarget(cm.Target)
			if !ok {
				fmt.Fprintf(os.Stderr, "cells-init: invalid cache mount target %q\n", cm.Target)
				return 125
			}
			mountTarget, err := ensurePathInsideRootFS(rootMerged, strings.TrimPrefix(target, "/"))
			if err != nil { return 125 }
			if err := os.MkdirAll(mountTarget, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "cells-init: mkdir cache mount target %s: %v\n", target, err)
				return 125
			}
			if err := syscall.Mount(cm.HostDir, mountTarget, "", syscall.MS_BIND, ""); err != nil {
				fmt.Fprintf(os.Stderr, "cells-init: bind cache mount %s: %v\n", target, err)
				return 125
			}
			if cm.Mode == CacheReadOnly {
				if err := syscall.Mount("", mountTarget, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
					fmt.Fprintf(os.Stderr, "cells-init: make cache mount %s read-only: %v\n", target, err)
					return 125
				}
			}
		}
		if cfg.TempDir != "" {
			tmpTarget, err := ensurePathInsideRootFS(rootMerged, "tmp")
			if err != nil { return 125 }
			if err := os.MkdirAll(tmpTarget, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "cells-init: mkdir temp mount target: %v\n", err)
				return 125
			}
			if err := syscall.Mount(cfg.TempDir, tmpTarget, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
				fmt.Fprintf(os.Stderr, "cells-init: bind temp directory: %v\n", err)
				return 125
			}
			cfg.Env = setEnvValue(cfg.Env, "TMPDIR", "/tmp")
			cfg.Env = setEnvValue(cfg.Env, "TEMP", "/tmp")
			cfg.Env = setEnvValue(cfg.Env, "TMP", "/tmp")
		}
		devDir, err := ensurePathInsideRootFS(rootMerged, "dev")
		if err != nil { return 125 }
		if err := os.MkdirAll(devDir, 0o755); err != nil { return 125 }
		for _, devName := range []string{"null", "zero", "urandom", "random"} {
			srcDev := filepath.Join("/dev", devName)
			dstDev, derr := ensurePathInsideRootFS(rootMerged, filepath.Join("dev", devName))
			if derr != nil { return 125 }
			if _, serr := os.Stat(srcDev); serr == nil {
				if f, ferr := os.OpenFile(dstDev, os.O_CREATE|os.O_RDWR, 0o666); ferr == nil {
					_ = f.Close()
					_ = syscall.Mount(srcDev, dstDev, "", syscall.MS_BIND, "")
				}
			}
		}
		procDir, err := ensurePathInsideRootFS(rootMerged, "proc")
		if err != nil { return 125 }
		if err := os.MkdirAll(procDir, 0o555); err != nil {
			fmt.Fprintf(os.Stderr, "cells-init: mkdir proc mount target: %v\n", err)
			return 125
		}
		if err := syscall.Mount("proc", procDir, "proc", syscall.MS_NOSUID|syscall.MS_NOEXEC|syscall.MS_NODEV, ""); err != nil {
			fmt.Fprintf(os.Stderr, "cells-init: mount proc: %v\n", err)
			return 125
		}

		oldRoot, err := ensurePathInsideRootFS(rootMerged, ".oldroot")
		if err != nil { return 125 }
		if err := os.MkdirAll(oldRoot, 0o755); err != nil { return 125 }
		if err := syscall.PivotRoot(rootMerged, oldRoot); err != nil {
			fmt.Fprintf(os.Stderr, "cells-init: pivot_root: %v\n", err)
			return 125
		}
		if err := os.Chdir("/"); err != nil {
			fmt.Fprintf(os.Stderr, "cells-init: chdir after pivot_root: %v\n", err)
			return 125
		}
		if err := syscall.Unmount("/.oldroot", syscall.MNT_DETACH); err != nil {
			fmt.Fprintf(os.Stderr, "cells-init: unmount old root: %v\n", err)
			return 125
		}
		_ = os.Remove("/.oldroot")

		if cfg.WorkspaceRel != "" && cfg.WorkspaceRel != "." {
			sub := filepath.Join("/workspace", cfg.WorkspaceRel)
			if _, err := os.Stat(sub); err == nil {
				workDir = sub
			} else {
				workDir = "/workspace"
			}
		} else {
			workDir = "/workspace"
		}
	}

	if cfg.RootFS == "" && cfg.GoModCacheLower != "" && cfg.GoModCacheMerged != "" {
		if err := mountOverlay(cfg.GoModCacheLower, cfg.GoModCacheUpper, cfg.GoModCacheWork, cfg.GoModCacheMerged); err == nil {
			cfg.Env = setEnvValue(cfg.Env, "GOMODCACHE", cfg.GoModCacheMerged)
		} else {
			cfg.GoModCacheMerged = ""
		}
	}

	if err := os.Chdir(workDir); err != nil {
		fmt.Fprintf(os.Stderr, "cells-init: chdir %s: %v\n", workDir, err)
		return 125
	}

	env := setEnvValue(cfg.Env, "PWD", workDir)
	if err := applyLinuxRlimits(cfg.Limits); err != nil {
		fmt.Fprintf(os.Stderr, "cells-init: limits: %v\n", err)
		return 125
	}
	if cfg.NoNewPrivs {
		_, _, _ = syscall.RawSyscall6(syscall.SYS_PRCTL, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0)
	}
	if cfg.LandlockABI >= 1 {
		roPaths, rwPaths := linuxLandlockPaths(cfg)
		if lerr := applyLandlock(cfg.LandlockABI, roPaths, rwPaths); lerr != nil {
			fmt.Fprintf(os.Stderr, "cells-init: landlock: %v\n", lerr)
			return 125
		}
	}

	pathEnv := envLookup(env, "PATH")
	binPath, err := lookPathInEnv(cfg.Argv[0], pathEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cells-init: resolve %q: %v\n", cfg.Argv[0], err)
		return 127
	}
	if err := syscall.Exec(binPath, cfg.Argv, env); err != nil {
		fmt.Fprintf(os.Stderr, "cells-init: exec %s: %v\n", binPath, err)
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == syscall.ENOENT {
			return 127
		}
		return 126
	}
	return 0
}

func ensurePathInsideRootFS(rootMerged, relTarget string) (string, error) {
	if rootMerged == "" || relTarget == "" || filepath.IsAbs(relTarget) { return "", fmt.Errorf("target must be relative") }
	for _, segment := range strings.Split(filepath.ToSlash(relTarget), "/") {
		if segment == ".." { return "", fmt.Errorf("parent traversal is not allowed") }
	}
	clean := filepath.Clean(relTarget)
	if clean == "." || clean == ".." { return "", fmt.Errorf("invalid target") }
	root := filepath.Clean(rootMerged)
	full := filepath.Join(root, clean)
	for current := full; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err == nil && info.Mode()&os.ModeSymlink != 0 { return "", fmt.Errorf("symlink component %q", current) }
		if err != nil && !os.IsNotExist(err) { return "", err }
		if current == root { break }
		parent := filepath.Dir(current)
		if parent == current || !strings.HasPrefix(parent, root+string(filepath.Separator)) && parent != root { return "", fmt.Errorf("target escapes root") }
	}
	return full, nil
}

func linuxLandlockPaths(cfg linuxInitConfig) (roPaths, rwPaths []string) {
	roPaths = []string{"/"}
	rwPaths = []string{
		"/dev/null",
		"/dev/zero",
		"/dev/full",
		"/dev/urandom",
		"/dev/random",
		"/dev/tty",
	}
	if cfg.RootFS != "" {
		rwPaths = append(rwPaths, "/workspace", "/tmp")
		for _, cm := range cfg.CacheMounts {
			if cm.Mode == CacheReadOnly || cm.Target == "" {
				continue
			}
			// Only grant RW to cache Targets under an allowed subdir.
			// Dangerous or overlapping targets (/, /dev, /proc, /sys, ..,
			// system dirs, relative paths) are rejected outright rather
			// than granted, so a hostile Target cannot widen the sandbox.
			if clean, ok := validLandlockCacheTarget(cm.Target); ok {
				rwPaths = append(rwPaths, clean)
			}
		}
		return roPaths, dedupeLandlockPaths(rwPaths)
	}
	if clean, ok := safeLandlockRWPath(cfg.MergedDir); ok {
		rwPaths = append(rwPaths, clean)
	}
	if cfg.TempDir != "" {
		if clean, ok := safeLandlockRWPath(cfg.TempDir); ok {
			rwPaths = append(rwPaths, clean)
		}
	}
	if cfg.GoModCacheMerged != "" {
		if clean, ok := safeLandlockRWPath(cfg.GoModCacheMerged); ok {
			rwPaths = append(rwPaths, clean)
		}
	}
	for _, cm := range cfg.CacheMounts {
		if cm.Mode == CacheReadOnly {
			if cm.HostDir != "" {
				roPaths = append(roPaths, cm.HostDir)
			}
			continue
		}
		if clean, ok := safeLandlockRWPath(cm.HostDir); ok {
			rwPaths = append(rwPaths, clean)
		}
	}
	for _, am := range cfg.ArtifactMounts {
		if am.HostPath != "" {
			roPaths = append(roPaths, am.HostPath)
		}
	}
	if cfg.GatewaySocket != "" {
		if clean, ok := safeLandlockRWPath(cfg.GatewaySocket); ok {
			rwPaths = append(rwPaths, clean)
		}
	}
	return roPaths, dedupeLandlockPaths(rwPaths)
}

func applyLinuxRlimits(limits Limits) error {
	if limits.MemoryBytes > 0 {
		v := uint64(limits.MemoryBytes)
		if err := syscall.Setrlimit(syscall.RLIMIT_AS, &syscall.Rlimit{Cur: v, Max: v}); err != nil {
			return fmt.Errorf("RLIMIT_AS: %w", err)
		}
	}
	if limits.CPUMillis > 0 {
		secs := uint64((limits.CPUMillis + 999) / 1000)
		if secs == 0 {
			secs = 1
		}
		if err := syscall.Setrlimit(syscall.RLIMIT_CPU, &syscall.Rlimit{Cur: secs, Max: secs}); err != nil {
			return fmt.Errorf("RLIMIT_CPU: %w", err)
		}
	}
	if limits.MaxPIDs > 0 {
		const rlimitNproc = 6
		v := uint64(limits.MaxPIDs)
		if err := syscall.Setrlimit(rlimitNproc, &syscall.Rlimit{Cur: v, Max: v}); err != nil {
			return fmt.Errorf("RLIMIT_NPROC: %w", err)
		}
	}
	return nil
}

// safeLandlockRWPath cleans p and reports whether it may be granted RW
// access under Landlock. It rejects relative paths, ".." segments, "/"
// itself, and any path at or under /dev, /proc or /sys (so no cache path
// can become a prefix overlapping those trees or the read-only "/").
func safeLandlockRWPath(p string) (string, bool) {
	if p == "" {
		return "", false
	}
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return "", false
		}
	}
	clean := filepath.Clean(p)
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil || filepath.Clean(resolved) != clean {
		return "", false
	}
	if !filepath.IsAbs(clean) || clean == "/" || clean == "." {
		return "", false
	}
	for _, bad := range []string{"/dev", "/proc", "/sys"} {
		if clean == bad || strings.HasPrefix(clean, bad+"/") {
			return "", false
		}
	}
	return clean, true
}

// validLandlockCacheTarget validates a cache mount Target for use as a
// Landlock RW path inside a rootfs. The target must be a cleaned absolute
// path under an allowed subdir (/workspace, /tmp, /cache, /var/cache,
// /root/.cache or /home); "/", "/dev", "/proc", "/sys", system-wide dirs,
// any ".." segment and relative paths are rejected.
func validLandlockCacheTarget(p string) (string, bool) {
	clean, ok := safeLandlockRWPath(p)
	if !ok {
		return "", false
	}
	for _, bad := range []string{"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/run"} {
		if clean == bad || strings.HasPrefix(clean, bad+"/") {
			return "", false
		}
	}
	for _, allow := range []string{"/workspace", "/tmp", "/var/tmp", "/cache", "/var/cache", "/root/.cache", "/home"} {
		if clean == allow || strings.HasPrefix(clean, allow+"/") {
			return clean, true
		}
	}
	return "", false
}

func dedupeLandlockPaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func hasCacheMountName(mounts []resolvedCacheMount, name string) bool {
	for _, m := range mounts {
		if strings.EqualFold(m.Name, name) {
			return true
		}
	}
	return false
}

func bringUpLoopback() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	// struct ifreq: ifr_name[16] followed by ifr_flags (int16) at offset 16.
	var ifr [40]byte
	copy(ifr[:], "lo")
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		return errno
	}
	flags := binary.NativeEndian.Uint16(ifr[16:18]) | syscall.IFF_UP | syscall.IFF_RUNNING
	binary.NativeEndian.PutUint16(ifr[16:18], flags)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		return errno
	}
	return nil
}

func resolveHostGoModCache(env []string) string {
	dir := strings.TrimSpace(envLookup(env, "GOMODCACHE"))
	if dir == "" {
		if gopath := strings.TrimSpace(envLookup(env, "GOPATH")); gopath != "" {
			if first := filepath.SplitList(gopath); len(first) > 0 && strings.TrimSpace(first[0]) != "" {
				dir = filepath.Join(strings.TrimSpace(first[0]), "pkg", "mod")
			}
		}
	}
	if dir == "" {
		if home := strings.TrimSpace(envLookup(env, "HOME")); home != "" {
			dir = filepath.Join(home, "go", "pkg", "mod")
		}
	}
	if dir == "" {
		return ""
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return ""
	}
	return filepath.Clean(resolved)
}

func (b *linuxNSBackend) tryExecuteDataplane(ctx context.Context, cfg linuxInitConfig, streams Streams) (Exit, bool, error) {
	// RootFS cache bind-mounts use Go's ensurePathInsideRootFS mount loop; fall back cleanly.
	if cfg.RootFS != "" && len(cfg.CacheMounts) > 0 {
		return Exit{}, false, nil
	}
	bins, ok := dataplane.EnsureBinaries()
	if !ok {
		return Exit{}, false, nil
	}

	var extraRO, extraRW []string
	if cfg.RootFS == "" {
		for _, cm := range cfg.CacheMounts {
			if cm.Mode == CacheReadOnly {
				if cm.HostDir != "" {
					extraRO = append(extraRO, cm.HostDir)
				}
				continue
			}
			if clean, ok := safeLandlockRWPath(cm.HostDir); ok {
				extraRW = append(extraRW, clean)
			}
		}
		for _, am := range cfg.ArtifactMounts {
			if am.HostPath != "" {
				extraRO = append(extraRO, am.HostPath)
			}
		}
		if cfg.GatewaySocket != "" {
			if clean, ok := safeLandlockRWPath(cfg.GatewaySocket); ok {
				extraRW = append(extraRW, clean)
			}
		}
	}

	dpReq := dataplane.ExecRequest{
		NetworkIsolate:   cfg.NetworkIsolate,
		NoNewPrivs:       cfg.NoNewPrivs,
		LandlockABI:      cfg.LandlockABI,
		LimitMemoryBytes: cfg.Limits.MemoryBytes,
		LimitCPUMillis:   cfg.Limits.CPUMillis,
		LimitMaxPIDs:     cfg.Limits.MaxPIDs,
		BaseDir:          cfg.BaseDir,
		UpperDir:         cfg.UpperDir,
		WorkDir:          cfg.WorkDir,
		MergedDir:        cfg.MergedDir,
		TempDir:          cfg.TempDir,
		InstanceDir:      cfg.InstanceDir,
		RootFS:           cfg.RootFS,
		RootWorkDir:      cfg.RootWorkDir,
		WorkspaceRel:     cfg.WorkspaceRel,
		GoModCacheLower:  cfg.GoModCacheLower,
		GoModCacheUpper:  cfg.GoModCacheUpper,
		GoModCacheWork:   cfg.GoModCacheWork,
		GoModCacheMerged: cfg.GoModCacheMerged,
		Argv:             cfg.Argv,
		Env:              cfg.Env,
		ExtraRO:          extraRO,
		ExtraRW:          extraRW,
	}

	start := time.Now()
	var (
		resp dataplane.ExecResponse
		err  error
	)
	if strings.EqualFold(strings.TrimSpace(os.Getenv("CELLS_DATAPLANE_MODE")), "shim") {
		resp, err = dataplane.RunShim(ctx, bins.Shim, dpReq, streams.Stdin, streams.Stdout, streams.Stderr)
	} else {
		zy, zerr := b.acquireZygote(bins.Zygote)
		if zerr != nil {
			return Exit{}, false, nil
		}
		resp, err = zy.Exec(ctx, dpReq, streams.Stdin, streams.Stdout, streams.Stderr)
	}
	if errors.Is(err, dataplane.ErrUnsupportedFallback) {
		return Exit{}, false, nil
	}
	dur := time.Since(start)

	if err != nil {
		if ctx.Err() != nil {
			out := Exit{
				Code:       resp.ExitCode,
				Duration:   dur,
				CPUTime:    resp.CPUTime,
				PeakMemory: resp.PeakRSSBytes,
				Reason:     ctx.Err().Error(),
			}
			if out.Code == 0 {
				out.Code = -1
			}
			if resp.TermSignal != 0 {
				out.Signal = syscall.Signal(resp.TermSignal).String()
			}
			return out, true, ctx.Err()
		}
		// Transport failure before execution: fall back seamlessly to Go self-reexec.
		return Exit{}, false, nil
	}

	out := Exit{
		Code:       resp.ExitCode,
		Duration:   dur,
		CPUTime:    resp.CPUTime,
		PeakMemory: resp.PeakRSSBytes,
	}
	if resp.TermSignal != 0 {
		out.Signal = syscall.Signal(resp.TermSignal).String()
	}
	if out.Code != 0 {
		out.Reason = fmt.Sprintf("exit status %d", out.Code)
	}
	return out, true, nil
}

func escapeOverlayPath(p string) string {
	var b strings.Builder
	b.Grow(len(p) + 4)
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '\\' || c == ':' || c == ',' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

func mountOverlay(lower, upper, work, merged string) error {
	lo, up, wk := escapeOverlayPath(lower), escapeOverlayPath(upper), escapeOverlayPath(work)
	opts := fmt.Sprintf("userxattr,lowerdir=%s,upperdir=%s,workdir=%s", lo, up, wk)
	if err := syscall.Mount("overlay", merged, "overlay", 0, opts); err == nil {
		return nil
	}
	optsNoXattr := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lo, up, wk)
	return syscall.Mount("overlay", merged, "overlay", 0, optsNoXattr)
}

func setEnvValue(env []string, key, val string) []string {
	prefix := key + "="
	updated := prefix + val
	out := make([]string, len(env), len(env)+1)
	copy(out, env)
	replaced := false
	for i, kv := range out {
		if strings.HasPrefix(kv, prefix) {
			out[i] = updated
			replaced = true
		}
	}
	if !replaced {
		out = append(out, updated)
	}
	return out
}

func envLookup(env []string, key string) string {
	prefix := key + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return strings.TrimPrefix(kv, prefix)
		}
	}
	return os.Getenv(key)
}

func lookPathInEnv(file, pathEnv string) (string, error) {
	if strings.ContainsRune(file, '/') {
		if _, err := os.Stat(file); err != nil {
			return "", err
		}
		return file, nil
	}
	if pathEnv == "" {
		pathEnv = "/usr/local/bin:/usr/bin:/bin"
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			dir = "."
		}
		p := filepath.Join(dir, file)
		if info, err := os.Stat(p); err == nil && !info.IsDir() && (info.Mode().Perm()&0o111 != 0) {
			return p, nil
		}
	}
	return "", fmt.Errorf("executable file %q not found in PATH", file)
}
