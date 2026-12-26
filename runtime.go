package cells

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/odvcencio/cells/format"
	"github.com/odvcencio/cells/oci"
	"github.com/odvcencio/cells/workspace"
)

// Option configures a Runtime.
type Option func(*Runtime)

// WithWorkDir sets the default host workspace root used when Spec.Workspace is empty.
func WithWorkDir(dir string) Option {
	return func(r *Runtime) { r.workDir = dir }
}

// WithStateDir sets the directory for ephemeral Cell instances and CoW sandboxes.
func WithStateDir(dir string) Option {
	return func(r *Runtime) { r.stateDir = dir }
}

// WithCacheDir sets the persistent directory for named CacheMounts and materialized rootfs images.
func WithCacheDir(dir string) Option {
	return func(r *Runtime) { r.cacheDir = dir }
}

// WithBackend forces a specific named backend (e.g., "linux-ns", "darwin-sandbox", "windows-job", "host-cow").
func WithBackend(name string) Option {
	return func(r *Runtime) { r.backendName = strings.TrimSpace(name) }
}

// WithZygoteWarmup configures how many staging slots the internal ZygotePool keeps warm.
func WithZygoteWarmup(n int) Option {
	return func(r *Runtime) { r.zygoteWarm = n }
}

// WithVMConfig configures the optional Linux Tier-2 KVM backend ("linux-kvm").
func WithVMConfig(cfg VMConfig) Option {
	return func(r *Runtime) { r.vmConfig = cfg }
}

// WithVZConfig configures the optional macOS Tier-2 Virtualization.framework backend ("darwin-vz").
func WithVZConfig(cfg VZConfig) Option {
	return func(r *Runtime) { r.vzConfig = cfg }
}

// WithExtraBackend registers an additional execution backend (e.g. a custom or test Tier-2 VM driver).
func WithExtraBackend(b Backend) Option {
	return func(r *Runtime) {
		if b != nil {
			r.extraBackends = append(r.extraBackends, b)
		}
	}
}

// Runtime manages backend probing, .cell/.cellpack resolution, and isolated Cell lifecycle.
type Runtime struct {
	workDir       string
	stateDir      string
	cacheDir      string
	backendName   string
	zygoteWarm    int
	vmConfig      VMConfig
	vzConfig      VZConfig
	extraBackends []Backend

	initOnce  sync.Once
	initErr   error
	backend   Backend
	allBack   []Backend
	zygote    *ZygotePool
	resolveMu sync.Mutex
	closeMu   sync.RWMutex
	closed    bool
}

// New constructs a Runtime with the provided options.
func New(opts ...Option) (*Runtime, error) {
	r := &Runtime{zygoteWarm: 2}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	if err := r.ensureInit(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Runtime) ensureInit() error {
	r.initOnce.Do(func() {
		if strings.TrimSpace(r.workDir) == "" {
			wd, err := os.Getwd()
			if err != nil {
				r.initErr = fmt.Errorf("cells: getwd: %w", err)
				return
			}
			r.workDir = wd
		}
		absWD, err := filepath.Abs(r.workDir)
		if err != nil {
			r.initErr = fmt.Errorf("cells: abs workdir: %w", err)
			return
		}
		r.workDir = absWD

		if strings.TrimSpace(r.stateDir) == "" {
			if envDir := strings.TrimSpace(os.Getenv("CELLS_STATE_DIR")); envDir != "" {
				r.stateDir = envDir
			} else {
				r.stateDir, _ = defaultRuntimeDirs(r.workDir)
			}
		}
		if strings.TrimSpace(r.cacheDir) == "" {
			if envDir := strings.TrimSpace(os.Getenv("CELLS_CACHE_DIR")); envDir != "" {
				r.cacheDir = envDir
			} else {
				_, r.cacheDir = defaultRuntimeDirs(r.workDir)
			}
		}
		for _, dir := range []string{r.stateDir, r.cacheDir, filepath.Join(r.cacheDir, "rootfs"), filepath.Join(r.cacheDir, "mounts")} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				r.initErr = fmt.Errorf("cells: create dir %s: %w", dir, err)
				return
			}
		}
		if resolved, err := filepath.EvalSymlinks(r.stateDir); err == nil {
			r.stateDir = resolved
		}
		if resolved, err := filepath.EvalSymlinks(r.cacheDir); err == nil {
			r.cacheDir = resolved
		}

		r.allBack = availablePlatformBackends(r.vmConfig, r.vzConfig)
		for _, extra := range r.extraBackends {
			replaced := false
			for i, existing := range r.allBack {
				if strings.EqualFold(existing.Name(), extra.Name()) {
					r.allBack[i] = extra
					replaced = true
					break
				}
			}
			if !replaced {
				r.allBack = append(r.allBack, extra)
			}
		}
		r.backend, r.initErr = selectBackend(r.allBack, r.backendName)
		if r.initErr != nil {
			return
		}

		r.zygote, r.initErr = NewZygotePool(filepath.Join(r.stateDir, "instances"), r.zygoteWarm)
		if r.initErr != nil {
			return
		}
		if r.zygoteWarm > 0 {
			_ = r.zygote.Warmup(r.zygoteWarm)
		}
	})
	return r.initErr
}

// Close releases pre-warmed unused staging directories and any ephemeral backend helpers.
func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	r.closeMu.Lock()
	r.closed = true
	zygote := r.zygote
	backs := r.allBack
	r.closeMu.Unlock()
	var firstErr error
	if zygote != nil {
		if err := zygote.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, b := range backs {
		if c, ok := b.(io.Closer); ok {
			if err := c.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Probe returns the active backend's verified host Capabilities.
func (r *Runtime) Probe(ctx context.Context) (Capabilities, error) {
	if err := r.ensureInit(); err != nil {
		return Capabilities{}, err
	}
	return r.backend.Probe(ctx)
}

// Backends returns Capabilities for every backend compiled onto this OS.
func (r *Runtime) Backends(ctx context.Context) ([]Capabilities, error) {
	if err := r.ensureInit(); err != nil {
		return nil, err
	}
	out := make([]Capabilities, 0, len(r.allBack))
	for _, b := range r.allBack {
		caps, err := b.Probe(ctx)
		if err != nil {
			caps = Capabilities{
				HostOS:            runtime.GOOS,
				Backend:           b.Name(),
				UnavailableReason: err.Error(),
			}
		}
		out = append(out, caps)
	}
	return out, nil
}

func (r *Runtime) backendForSpec(ctx context.Context, spec Spec, explicitBackend string) (Backend, Capabilities, error) {
	if explicitBackend != "" {
		b, err := selectBackend(r.allBack, explicitBackend)
		if err != nil {
			return nil, Capabilities{}, err
		}
		caps, err := b.Probe(ctx)
		if err != nil {
			return nil, Capabilities{}, fmt.Errorf("cells: probe backend %q: %w", b.Name(), err)
		}
		if uint8(spec.MinimumTier) > caps.MaxTier {
			if caps.UnavailableReason != "" {
				return nil, Capabilities{}, fmt.Errorf("cells: requested isolation tier %d exceeds max available tier %d on backend %q (%s)",
					spec.MinimumTier, caps.MaxTier, caps.Backend, caps.UnavailableReason)
			}
			return nil, Capabilities{}, fmt.Errorf("cells: requested isolation tier %d exceeds max available tier %d on backend %q",
				spec.MinimumTier, caps.MaxTier, caps.Backend)
		}
		if spec.MinimumTier >= TierDedicatedVM && (!caps.GuestKernel || !caps.DedicatedGuest || !caps.MultiTenantSafe) {
			return nil, Capabilities{}, fmt.Errorf("cells: requested isolation tier %d requires a multi-tenant hardware VM boundary on backend %q", spec.MinimumTier, caps.Backend)
		}
		return b, caps, nil
	}

	if r.backendName != "" {
		return r.backendForSpec(ctx, spec, r.backendName)
	}

	wantLinuxGuestOnDarwin := runtime.GOOS == "darwin" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(spec.Platform)), "linux/")
	if spec.MinimumTier >= TierDedicatedVM || wantLinuxGuestOnDarwin {
		var reasons []string
		for _, b := range r.allBack {
			caps, err := b.Probe(ctx)
			if err != nil {
				reasons = append(reasons, fmt.Sprintf("%s: %v", b.Name(), err))
				continue
			}
			if uint8(spec.MinimumTier) > caps.MaxTier {
				if caps.UnavailableReason != "" {
					reasons = append(reasons, fmt.Sprintf("%s: %s", caps.Backend, caps.UnavailableReason))
				}
				continue
			}
			if spec.MinimumTier >= TierDedicatedVM && (!caps.GuestKernel || !caps.DedicatedGuest || !caps.MultiTenantSafe) {
				continue
			}
			if wantLinuxGuestOnDarwin && !strings.EqualFold(caps.ExecutionOS, "linux") {
				continue
			}
			return b, caps, nil
		}
		if len(reasons) > 0 {
			return nil, Capabilities{}, fmt.Errorf("cells: no backend satisfies requested isolation tier %d / platform %q (fail closed: %s)",
				spec.MinimumTier, spec.Platform, strings.Join(reasons, "; "))
		}
		return nil, Capabilities{}, fmt.Errorf("cells: no backend satisfies requested isolation tier %d / platform %q (fail closed)",
			spec.MinimumTier, spec.Platform)
	}

	caps, err := r.backend.Probe(ctx)
	if err != nil {
		return nil, Capabilities{}, fmt.Errorf("cells: probe backend: %w", err)
	}
	if uint8(spec.MinimumTier) > caps.MaxTier {
		return nil, Capabilities{}, fmt.Errorf("cells: requested isolation tier %d exceeds max available tier %d on backend %q",
			spec.MinimumTier, caps.MaxTier, caps.Backend)
	}
	return r.backend, caps, nil
}

// Resolve validates and pins a CellSpec into an immutable Resolved descriptor.
func (r *Runtime) Resolve(ctx context.Context, spec Spec) (Resolved, error) {
	if err := r.ensureInit(); err != nil {
		return Resolved{}, err
	}
	_, caps, err := r.backendForSpec(ctx, spec, "")
	if err != nil {
		return Resolved{}, err
	}
	if spec.Platform == "" {
		if caps.ExecutionOS != "" && caps.ExecutionArch != "" {
			spec.Platform = caps.ExecutionOS + "/" + caps.ExecutionArch
		} else {
			spec.Platform = runtime.GOOS + "/" + runtime.GOARCH
		}
	}
	spec.Network.Mode = strings.ToLower(strings.TrimSpace(spec.Network.Mode))
	if spec.Network.Mode == "" {
		spec.Network.Mode = "none"
	}
	switch spec.Network.Mode {
	case "none", "host":
		if len(spec.Network.Allowlist) > 0 {
			return Resolved{}, fmt.Errorf("cells: network allowlist requires mode \"gateway\" (got %q)", spec.Network.Mode)
		}
	case "gateway":
		if len(spec.Network.Allowlist) == 0 && strings.TrimSpace(spec.Network.GatewaySocket) == "" {
			return Resolved{}, fmt.Errorf("cells: network mode \"gateway\" requires allowlist or gateway_socket")
		}
	default:
		return Resolved{}, fmt.Errorf("cells: unsupported network mode %q (want none, gateway, or host)", spec.Network.Mode)
	}
	for _, am := range spec.Artifacts {
		if strings.TrimSpace(am.Source) == "" {
			return Resolved{}, fmt.Errorf("cells: artifact mount %q requires source path", am.Name)
		}
		if t := strings.TrimSpace(am.Target); t != "" {
			for _, seg := range strings.Split(filepath.ToSlash(t), "/") {
				if seg == ".." {
					return Resolved{}, fmt.Errorf("cells: artifact mount %q target %q contains path traversal", am.Name, am.Target)
				}
			}
		}
	}
	if len(spec.Secrets) > 0 {
		return Resolved{}, fmt.Errorf("cells: secrets injection is not supported (%d secrets requested)", len(spec.Secrets))
	}

	resolved := Resolved{
		RuntimeIdentity: fmt.Sprintf("%s:%s/%s", caps.Backend, caps.HostOS, caps.ExecutionArch),
		BackendName:     caps.Backend,
		Platform:        spec.Platform,
		Spec:            spec,
	}

	img := strings.TrimSpace(spec.Image)
	switch {
	case img == "", img == "host", img == "local":
		resolved.ImageDigest = sha256String("host-toolchain:" + spec.Toolchain + ":" + spec.Platform)
	case strings.HasPrefix(img, "oci://"):
		layoutDir := strings.TrimPrefix(img, "oci://")
		if !filepath.IsAbs(layoutDir) {
			layoutDir = filepath.Join(r.workDir, layoutDir)
		}
		r.resolveMu.Lock()
		outCell := filepath.Join(r.cacheDir, "rootfs", sha256String(layoutDir)[:16]+".cell")
		art, ierr := oci.ImportLayout(layoutDir, outCell)
		if ierr != nil {
			r.resolveMu.Unlock()
			return Resolved{}, fmt.Errorf("cells: import oci image %q: %w", img, ierr)
		}
		resolved.ImageDigest = art.Header.MerkleRootHex()
		rootfsDir := filepath.Join(r.cacheDir, "rootfs", rootfsCacheDirName(resolved.ImageDigest))
		if _, serr := os.Stat(rootfsDir); os.IsNotExist(serr) {
			if merr := materializeAtomic(rootfsDir, func(stage string) error {
				return format.Materialize(outCell, stage)
			}); merr != nil {
				r.resolveMu.Unlock()
				return Resolved{}, fmt.Errorf("cells: materialize imported cell: %w", merr)
			}
		}
		r.resolveMu.Unlock()
		resolved.RootFSPath = rootfsDir
	default:
		// Support single .cell path or plus-separated "base.cell+pack1.cellpack+pack2.cellpack"
		parts := strings.Split(img, "+")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
			if !filepath.IsAbs(parts[i]) {
				parts[i] = filepath.Join(r.workDir, parts[i])
			}
		}
		basePath := parts[0]
		art, verr := format.Verify(basePath, format.VerifyOptions{})
		if verr != nil {
			return Resolved{}, fmt.Errorf("cells: verify image %q: %w", basePath, verr)
		}
		if len(parts) == 1 {
			resolved.ImageDigest = art.Header.MerkleRootHex()
			rootfsDir := filepath.Join(r.cacheDir, "rootfs", rootfsCacheDirName(resolved.ImageDigest))
			r.resolveMu.Lock()
			if _, serr := os.Stat(rootfsDir); os.IsNotExist(serr) {
				if merr := materializeAtomic(rootfsDir, func(stage string) error {
					return format.Materialize(basePath, stage)
				}); merr != nil {
					r.resolveMu.Unlock()
					return Resolved{}, fmt.Errorf("cells: materialize cell: %w", merr)
				}
			}
			r.resolveMu.Unlock()
			resolved.RootFSPath = rootfsDir
		} else {
			stackDir := filepath.Join(r.cacheDir, "rootfs", "stack-"+sha256String(strings.Join(parts, "|"))[:20])
			r.resolveMu.Lock()
			digest, serr := format.Stack(basePath, parts[1:], stackDir)
			r.resolveMu.Unlock()
			if serr != nil {
				return Resolved{}, fmt.Errorf("cells: stack cellpacks: %w", serr)
			}
			resolved.ImageDigest = digest
			resolved.RootFSPath = stackDir
		}
	}

	wsRoot := r.resolveWorkspacePath(spec.Workspace)
	if wsRoot != "" && !spec.SkipTreeDigest {
		if rootTree, derr := workspace.TreeDigest(wsRoot); derr == nil {
			resolved.RootTree = rootTree
		}
	}

	policyBytes, _ := json.Marshal(struct {
		ImageDigest string
		RootTree    string
		Tier        Tier
		Network     NetworkPolicy
		Limits      Limits
		Caches      []CacheMount
		Artifacts   []ArtifactMount
		Secrets     []SecretRef
	}{resolved.ImageDigest, resolved.RootTree, spec.MinimumTier, spec.Network, spec.Limits, spec.Caches, spec.Artifacts, spec.Secrets})
	resolved.PolicyDigest = sha256String(string(policyBytes))
	return resolved, nil
}

func (r *Runtime) resolveWorkspacePath(ws string) string {
	ws = strings.TrimSpace(ws)
	if ws == "" || ws == "." {
		return r.workDir
	}
	if filepath.IsAbs(ws) {
		return ws
	}
	return filepath.Join(r.workDir, ws)
}

// Instantiate creates a live disposable Instance backed by a CoW workspace.
func (r *Runtime) Instantiate(ctx context.Context, resolved Resolved, workspaceTree string) (*Instance, error) {
	if err := r.ensureInit(); err != nil {
		return nil, err
	}
	if len(resolved.Spec.Secrets) > 0 {
		return nil, fmt.Errorf("cells: secrets injection is not supported (%d secrets requested)", len(resolved.Spec.Secrets))
	}
	backend, caps, err := r.backendForSpec(ctx, resolved.Spec, resolved.BackendName)
	if err != nil {
		return nil, err
	}

	r.closeMu.RLock()
	if r.closed {
		r.closeMu.RUnlock()
		return nil, fmt.Errorf("cells: runtime is closed")
	}
	slot, err := r.zygote.Acquire()
	r.closeMu.RUnlock()
	if err != nil {
		return nil, err
	}

	baseDir := r.resolveWorkspacePath(resolved.Spec.Workspace)
	baseTree := workspaceTree
	if baseTree == "" {
		baseTree = resolved.RootTree
	}
	if baseTree == "" && !resolved.Spec.SkipTreeDigest {
		if td, derr := workspace.TreeDigest(baseDir); derr == nil {
			baseTree = td
		}
	}

	usesOverlay, err := backend.PrepareInstance(ctx, slot.RootDir, baseDir, resolved.Spec.MinimumTier)
	if err != nil {
		_ = workspace.RemoveTree(slot.RootDir)
		return nil, err
	}

	var stamps map[string]workspace.FileStamp
	if !usesOverlay {
		stamps, err = workspace.CopySnapshot(baseDir, slot.UpperDir)
		if err != nil {
			_ = workspace.RemoveTree(slot.RootDir)
			return nil, fmt.Errorf("cells: prepare CoW snapshot: %w", err)
		}
	}

	mounts := make([]resolvedCacheMount, 0, len(resolved.Spec.Caches))
	for _, cm := range resolved.Spec.Caches {
		ns := cm.Namespace
		if ns == "" {
			ns = "default"
		}
		hostCache := filepath.Join(r.cacheDir, "mounts", safeSeg(ns), safeSeg(cm.Name))
		absMountsRoot, aerr := filepath.Abs(filepath.Join(r.cacheDir, "mounts"))
		absHostCache, herr := filepath.Abs(hostCache)
		relToMounts, rerr := filepath.Rel(absMountsRoot, absHostCache)
		if aerr != nil || herr != nil || rerr != nil || relToMounts == "." || relToMounts == ".." || strings.HasPrefix(relToMounts, ".."+string(filepath.Separator)) {
			_ = workspace.RemoveTree(slot.RootDir)
			return nil, fmt.Errorf("cells: cache mount %q path %q escapes mounts dir %q", cm.Name, hostCache, filepath.Join(r.cacheDir, "mounts"))
		}
		if err := os.MkdirAll(hostCache, 0o755); err != nil {
			_ = workspace.RemoveTree(slot.RootDir)
			return nil, fmt.Errorf("cells: create cache mount %s: %w", cm.Name, err)
		}
		mounts = append(mounts, resolvedCacheMount{
			Name:    cm.Name,
			HostDir: hostCache,
			Target:  cm.Target,
			Mode:    cm.Mode,
		})
	}

	artifacts := make([]resolvedArtifactMount, 0, len(resolved.Spec.Artifacts))
	for _, am := range resolved.Spec.Artifacts {
		src := strings.TrimSpace(am.Source)
		if !filepath.IsAbs(src) {
			src = filepath.Join(baseDir, src)
		}
		absSrc, aerr := filepath.Abs(src)
		if aerr != nil {
			_ = workspace.RemoveTree(slot.RootDir)
			return nil, fmt.Errorf("cells: resolve artifact %q: %w", am.Name, aerr)
		}
		if _, serr := os.Stat(absSrc); serr != nil {
			_ = workspace.RemoveTree(slot.RootDir)
			return nil, fmt.Errorf("cells: artifact %q source %q: %w", am.Name, absSrc, serr)
		}
		target := strings.TrimSpace(am.Target)
		if target == "" {
			target = absSrc
		}
		artifacts = append(artifacts, resolvedArtifactMount{
			Name:     am.Name,
			HostPath: absSrc,
			Target:   target,
			ReadOnly: true,
		})
	}

	return &Instance{
		id:             slot.ID,
		rt:             r,
		backend:        backend,
		caps:           caps,
		resolved:       resolved,
		slot:           slot,
		baseDir:        baseDir,
		baseTree:       baseTree,
		usesOverlay:    usesOverlay,
		stamps:         stamps,
		cacheMounts:    mounts,
		artifactMounts: artifacts,
	}, nil
}

// Instance is a live disposable Cell workspace supporting Exec, Snapshot, Diff, Branch, ApplyPatch, and Destroy.
type Instance struct {
	id             string
	rt             *Runtime
	backend        Backend
	caps           Capabilities
	resolved       Resolved
	slot           ZygoteSlot
	baseDir        string
	baseTree       string
	usesOverlay    bool
	stamps         map[string]workspace.FileStamp
	cacheMounts    []resolvedCacheMount
	artifactMounts []resolvedArtifactMount

	mu        sync.Mutex
	destroyed bool
}

// ID returns the unique Cell instance identifier.
func (i *Instance) ID() string { return i.id }

// Effective returns the Capabilities enforced by the active backend for this instance.
func (i *Instance) Effective() Capabilities { return i.caps }

// UpperDir returns the host CoW upper/snapshot directory backing this instance.
func (i *Instance) UpperDir() string { return i.slot.UpperDir }

// BaseDir returns the host base workspace directory backing this instance.
func (i *Instance) BaseDir() string { return i.baseDir }

// UsesOverlay reports whether this instance uses a kernel/user overlay mount over BaseDir.
func (i *Instance) UsesOverlay() bool { return i.usesOverlay }

// ReadFile reads rel from the Cell's live workspace view (checking UpperDir,
// whiteouts, and falling back to BaseDir when using overlayfs) without touching the host.
func (i *Instance) ReadFile(rel string) ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.destroyed {
		return nil, fmt.Errorf("cells: instance %s is destroyed", i.id)
	}
	cleanRel, err := cleanCellRelPath(rel)
	if err != nil {
		return nil, err
	}
	upperPath := filepath.Join(i.slot.UpperDir, filepath.FromSlash(cleanRel))
	if err := ensurePathWithinRoot(i.slot.UpperDir, cleanRel, false); err != nil {
		return nil, err
	}
	if i.usesOverlay && workspace.IsWhiteout(upperPath) {
		return nil, os.ErrNotExist
	}
	if data, rerr := os.ReadFile(upperPath); rerr == nil {
		return data, nil
	} else if !os.IsNotExist(rerr) || !i.usesOverlay {
		return nil, rerr
	}
	if workspace.HasOpaqueAncestor(i.slot.UpperDir, cleanRel) {
		return nil, os.ErrNotExist
	}
	basePath := filepath.Join(i.baseDir, filepath.FromSlash(cleanRel))
	if err := ensurePathWithinRoot(i.baseDir, cleanRel, false); err != nil {
		return nil, err
	}
	return os.ReadFile(basePath)
}

// WriteFile writes data to rel inside the Cell's CoW delta without modifying BaseDir.
func (i *Instance) WriteFile(rel string, data []byte, perm os.FileMode) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.destroyed {
		return fmt.Errorf("cells: instance %s is destroyed", i.id)
	}
	cleanRel, err := cleanCellRelPath(rel)
	if err != nil {
		return err
	}
	if err := workspace.ClearWhiteout(i.slot.UpperDir, cleanRel); err != nil {
		return err
	}
	upperPath := filepath.Join(i.slot.UpperDir, filepath.FromSlash(cleanRel))
	if err := ensurePathWithinRoot(i.slot.UpperDir, cleanRel, true); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(upperPath), 0o755); err != nil {
		return fmt.Errorf("cells: mkdir for %s: %w", cleanRel, err)
	}
	if perm.Perm() == 0 {
		perm = 0o644
	}
	if err := os.WriteFile(upperPath, data, perm.Perm()); err != nil {
		return fmt.Errorf("cells: write %s: %w", cleanRel, err)
	}
	return os.Chmod(upperPath, perm.Perm())
}

// ensurePathWithinRoot rejects any symlink in rel whose target resolves outside root.
// The final component may be allowed to be a symlink for read operations.
func ensurePathWithinRoot(root, rel string, rejectFinalSymlink bool) error {
	absRoot, err := filepath.Abs(root)
	if err != nil { return err }
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil { return err }
	rootPath := filepath.Clean(resolvedRoot)
	current := rootPath
	parts := strings.Split(filepath.Clean(filepath.FromSlash(rel)), string(filepath.Separator))
	for index, part := range parts {
		if part == "" || part == "." { continue }
		current = filepath.Join(current, part)
		info, lerr := os.Lstat(current)
		if lerr != nil {
			if os.IsNotExist(lerr) { continue }
			return lerr
		}
		if info.Mode()&os.ModeSymlink == 0 { continue }
		if rejectFinalSymlink && index == len(parts)-1 {
			return fmt.Errorf("cells: refusing symlink path %q", rel)
		}
		target, err := os.Readlink(current)
		if err != nil { return err }
		for hops := 0; ; hops++ {
			if hops >= 40 { return fmt.Errorf("cells: too many symlinks in path %q", rel) }
			if !filepath.IsAbs(target) { target = filepath.Join(filepath.Dir(current), target) }
			resolved, evalErr := filepath.EvalSymlinks(target)
			if evalErr == nil { target = resolved; break }
			if !os.IsNotExist(evalErr) { return evalErr }
			// For dangling links, resolve the nearest existing parent and keep the missing suffix lexical.
			parent, base := filepath.Dir(target), filepath.Base(target)
			resolvedParent, parentErr := filepath.EvalSymlinks(parent)
			if parentErr != nil { return parentErr }
			target = filepath.Join(resolvedParent, base)
			break
		}
		relTarget, err := filepath.Rel(rootPath, target)
		if err != nil || relTarget == ".." || strings.HasPrefix(relTarget, ".."+string(filepath.Separator)) {
			return fmt.Errorf("cells: symlink path %q escapes workspace root", rel)
		}
		current = target
	}
	return nil
}

// Branch clones this Cell's current CoW workspace delta in O(changed files)
// into a new independent Instance sharing the same BaseDir and policy.
func (i *Instance) Branch(ctx context.Context) (*Instance, error) {
	// Hold i.mu across the state check, CopyUpperDir and child
	// construction so a concurrent Exec/WriteFile/Destroy (all of which
	// take i.mu) cannot mutate or delete srcUpper mid-copy, and so the
	// child is built from a consistent snapshot.
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.destroyed {
		return nil, fmt.Errorf("cells: instance %s is destroyed", i.id)
	}
	if i.rt == nil {
		return nil, fmt.Errorf("cells: instance %s has no runtime", i.id)
	}
	rt := i.rt
	srcUpper := i.slot.UpperDir
	baseDir := i.baseDir
	baseTree := i.baseTree
	resolved := i.resolved
	backend := i.backend
	caps := i.caps
	usesOverlay := i.usesOverlay
	var clonedStamps map[string]workspace.FileStamp
	if !usesOverlay && len(i.stamps) > 0 {
		clonedStamps = make(map[string]workspace.FileStamp, len(i.stamps))
		for k, v := range i.stamps {
			clonedStamps[k] = v
		}
	}
	caches := append([]resolvedCacheMount(nil), i.cacheMounts...)

	slot, err := rt.zygote.Acquire()
	if err != nil {
		return nil, fmt.Errorf("cells: branch acquire slot: %w", err)
	}
	childUsesOverlay, err := backend.PrepareInstance(ctx, slot.RootDir, baseDir, resolved.Spec.MinimumTier)
	if err != nil {
		_ = workspace.RemoveTree(slot.RootDir)
		return nil, fmt.Errorf("cells: branch prepare: %w", err)
	}
	pendingDeletes, err := workspace.CopyUpperDir(srcUpper, slot.UpperDir)
	if err != nil {
		_ = workspace.RemoveTree(slot.RootDir)
		return nil, fmt.Errorf("cells: branch copy upperdir: %w", err)
	}

	child := &Instance{
		id:          slot.ID,
		rt:          rt,
		backend:     backend,
		caps:        caps,
		resolved:    resolved,
		slot:        slot,
		baseDir:     baseDir,
		baseTree:    baseTree,
		usesOverlay: childUsesOverlay,
		stamps:      clonedStamps,
		cacheMounts: caches,
	}
	if len(pendingDeletes) > 0 && childUsesOverlay {
		exit, err := child.Exec(ctx, Command{
			Argv: append([]string{"rm", "-f", "--"}, pendingDeletes...),
		}, Streams{})
		if err != nil {
			_ = child.Destroy(context.Background())
			return nil, fmt.Errorf("cells: branch replay deletes: %w", err)
		}
		if exit.Code != 0 {
			_ = child.Destroy(context.Background())
			return nil, fmt.Errorf("cells: branch replay deletes: rm exited with code %d (reason %q)", exit.Code, exit.Reason)
		}
	}
	return child, nil
}

func cleanCellRelPath(rel string) (string, error) {
	trimmed := strings.TrimSpace(filepath.ToSlash(rel))
	clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(trimmed)), "./")
	if clean == "" || clean == "." || strings.HasPrefix(clean, "../") || clean == ".." || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("cells: invalid relative path %q", rel)
	}
	return clean, nil
}

// Exec runs cmd inside the isolated Cell instance. Sequential calls share the
// same persistent CoW workspace delta (upperdir or snapshot dir).
func (i *Instance) Exec(ctx context.Context, cmd Command, streams Streams) (Exit, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.destroyed {
		return Exit{Code: 1, Reason: "destroyed"}, fmt.Errorf("cells: instance %s is destroyed", i.id)
	}
	if cmd.Timeout <= 0 && i.resolved.Spec.Limits.Timeout > 0 {
		cmd.Timeout = i.resolved.Spec.Limits.Timeout
	}
	execCtx := ctx
	var cancel context.CancelFunc
	if cmd.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}

	rel := "."
	if rawDir := strings.TrimSpace(cmd.Dir); rawDir != "" && rawDir != "." {
		if filepath.IsAbs(rawDir) {
			if i.resolved.RootFSPath != "" {
				cleanAbs := filepath.ToSlash(filepath.Clean(rawDir))
				if cleanAbs == "/workspace" || strings.HasPrefix(cleanAbs, "/workspace/") {
					sub := strings.TrimPrefix(cleanAbs, "/workspace")
					sub = strings.TrimPrefix(sub, "/")
					if sub == "" {
						rel = "."
					} else {
						rel = sub
					}
					cmd.Dir = rel
				} else {
					return Exit{Code: 1, Reason: "invalid working directory"}, fmt.Errorf("cells: working directory %q escapes workspace", cmd.Dir)
				}
			} else {
				relPath, rerr := filepath.Rel(i.baseDir, rawDir)
				if rerr != nil || relPath == ".." || strings.HasPrefix(relPath, ".."+string(filepath.Separator)) {
					return Exit{Code: 1, Reason: "invalid working directory"}, fmt.Errorf("cells: working directory %q escapes base workspace %q", cmd.Dir, i.baseDir)
				}
				rel = filepath.ToSlash(filepath.Clean(relPath))
				cmd.Dir = rel
			}
		} else {
			cleanRel := filepath.ToSlash(filepath.Clean(rawDir))
			if cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.HasPrefix(cleanRel, "/") {
				return Exit{Code: 1, Reason: "invalid working directory"}, fmt.Errorf("cells: invalid working directory %q", cmd.Dir)
			}
			rel = cleanRel
			cmd.Dir = rel
		}
	}

	return i.backend.Execute(execCtx, backendExecRequest{
		InstanceID:   i.id,
		InstanceDir:  i.slot.RootDir,
		BaseDir:      i.baseDir,
		UpperDir:     i.slot.UpperDir,
		MergedDir:    i.slot.MergedDir,
		TempDir:      i.slot.TempDir,
		RootFS:         i.resolved.RootFSPath,
		CacheMounts:    i.cacheMounts,
		ArtifactMounts: i.artifactMounts,
		Tier:           i.resolved.Spec.MinimumTier,
		Network:      i.resolved.Spec.Network,
		Limits:       i.resolved.Spec.Limits,
		Command:      cmd,
		Streams:      streams,
		WorkspaceRel: rel,
	})
}

// Snapshot returns the current tree digest of the Cell workspace.
func (i *Instance) Snapshot(_ context.Context) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.destroyed {
		return "", fmt.Errorf("cells: instance %s is destroyed", i.id)
	}
	patch, err := i.diffLocked(i.baseTree)
	if err != nil {
		return "", err
	}
	return patch.ResultTree, nil
}

// Diff returns the canonical Patch relative to baseTree without mutating the host workspace.
func (i *Instance) Diff(_ context.Context, baseTree string) (Patch, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.destroyed {
		return Patch{}, fmt.Errorf("cells: instance %s is destroyed", i.id)
	}
	if baseTree == "" {
		baseTree = i.baseTree
	}
	return i.diffLocked(baseTree)
}

func (i *Instance) diffLocked(baseTree string) (Patch, error) {
	var wp workspace.Patch
	var err error
	if i.usesOverlay {
		wp, err = workspace.OverlayDiff(i.baseDir, i.slot.UpperDir, baseTree)
	} else {
		wp, err = workspace.SnapshotDiff(i.baseDir, i.slot.UpperDir, i.stamps, baseTree)
	}
	if err != nil {
		return Patch{}, err
	}
	out := Patch{
		BaseTree:   wp.BaseTree,
		ResultTree: wp.ResultTree,
		Digest:     wp.Digest,
		Changes:    make([]Change, len(wp.Changes)),
	}
	for idx, ch := range wp.Changes {
		out.Changes[idx] = Change{
			Path:       ch.Path,
			Before:     ch.Before,
			After:      ch.After,
			BeforeMode: ch.BeforeMode,
			AfterMode:  ch.AfterMode,
			Kind:       ChangeKind(ch.Kind),
		}
	}
	return out, nil
}

// ApplyPatch promotes this instance's verified CoW changes to targetDir (defaults to host BaseDir).
func (i *Instance) ApplyPatch(ctx context.Context, targetDir string) (Patch, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.destroyed {
		return Patch{}, fmt.Errorf("cells: instance %s is destroyed", i.id)
	}
	if strings.TrimSpace(targetDir) == "" {
		targetDir = i.baseDir
	}
	p, err := i.diffLocked(i.baseTree)
	if err != nil {
		return Patch{}, err
	}
	wp := workspace.Patch{
		BaseTree:   p.BaseTree,
		ResultTree: p.ResultTree,
		Digest:     p.Digest,
		Changes:    make([]workspace.Change, len(p.Changes)),
	}
	for idx, ch := range p.Changes {
		wp.Changes[idx] = workspace.Change{
			Path:       ch.Path,
			Before:     ch.Before,
			After:      ch.After,
			BeforeMode: ch.BeforeMode,
			AfterMode:  ch.AfterMode,
			Kind:       workspace.ChangeKind(ch.Kind),
		}
	}
	if err := workspace.ApplyPatch(targetDir, wp, i.slot.UpperDir); err != nil {
		return Patch{}, err
	}
	return p, nil
}

// Destroy performs O(1) rollback by tearing down the ephemeral CoW workspace directory.
func (i *Instance) Destroy(_ context.Context) error {
	i.mu.Lock()
	if i.destroyed {
		i.mu.Unlock()
		return nil
	}
	i.destroyed = true
	root := i.slot.RootDir
	i.mu.Unlock()
	return workspace.RemoveTree(root)
}

func selectBackend(all []Backend, preferred string) (Backend, error) {
	if preferred != "" {
		for _, b := range all {
			if strings.EqualFold(b.Name(), preferred) {
				return b, nil
			}
		}
		return nil, fmt.Errorf("cells: unknown backend %q", preferred)
	}
	for _, b := range all {
		caps, err := b.Probe(context.Background())
		if err == nil && caps.MaxTier > 0 {
			return b, nil
		}
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("cells: no backends available")
	}
	return all[0], nil
}

func materializeAtomic(targetDir string, fn func(stage string) error) error {
	parent := filepath.Dir(targetDir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(parent, ".cells-stage-*")
	if err != nil {
		return err
	}
	if err := fn(stage); err != nil {
		_ = workspace.RemoveTree(stage)
		return err
	}
	if err := os.Rename(stage, targetDir); err != nil {
		_ = workspace.RemoveTree(stage)
		if _, serr := os.Stat(targetDir); serr == nil {
			return nil
		}
		return err
	}
	return nil
}

func defaultRuntimeDirs(workDir string) (stateDir, cacheDir string) {
	base, err := os.UserCacheDir()
	if err != nil || strings.TrimSpace(base) == "" {
		base = os.TempDir()
	}
	wsKey := strings.TrimPrefix(sha256String(workDir), "sha256:")[:16]
	stateDir = filepath.Join(base, "cells", "state", wsKey)
	cacheDir = filepath.Join(base, "cells", "cache", wsKey)
	if isPathWithin(stateDir, workDir) {
		stateDir = filepath.Join(os.TempDir(), "cells-state-"+wsKey)
	}
	if isPathWithin(cacheDir, workDir) {
		cacheDir = filepath.Join(os.TempDir(), "cells-cache-"+wsKey)
	}
	return stateDir, cacheDir
}

func isPathWithin(candidate, root string) bool {
	if candidate == "" || root == "" {
		return false
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}
	if resolved, err := filepath.EvalSymlinks(filepath.Dir(absCand)); err == nil {
		absCand = filepath.Join(resolved, filepath.Base(absCand))
	}
	rel, err := filepath.Rel(absRoot, absCand)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func sha256String(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// rootfsCacheDirName derives a colon-free directory name from a MerkleRootHex
// digest ("sha256:<hex>") so Linux overlayfs lowerdir= options never split on ':'.
func rootfsCacheDirName(digest string) string {
	hexPart := strings.TrimPrefix(strings.TrimSpace(digest), "sha256:")
	if len(hexPart) > 24 {
		hexPart = hexPart[:24]
	}
	return "sha256-" + safeSeg(hexPart)
}

func safeSeg(s string) string {
	trimmed := strings.TrimSpace(s)
	altered := trimmed != s
	var b strings.Builder
	for _, r := range trimmed {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			altered = true
			b.WriteByte('_')
		}
	}
	res := b.String()
	if res == "" {
		res = "default"
		altered = true
	}
	if strings.Trim(res, ".") == "" {
		// ".", "..", "..." are current/parent-dir segments (or resemble
		// them); never emit them as a path segment.
		res = "dot"
		altered = true
	}
	if len(res) > 96 {
		res = res[:96]
		altered = true
	}
	if altered {
		// Characters were replaced/trimmed/collapsed, so distinct inputs
		// (e.g. "a/b", "a:b" and "a_b") could otherwise collide. A short
		// SHA-256 suffix of the original input keeps them distinct.
		sum := sha256.Sum256([]byte(s))
		res += "-" + hex.EncodeToString(sum[:6])
	}
	return res
}
