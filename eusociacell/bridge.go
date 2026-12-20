// Package eusociacell adapts a *cells.Runtime to github.com/odvcencio/eusocia.CellRuntime.
package eusociacell

import (
	"context"

	"github.com/odvcencio/cells"
	eusocia "github.com/odvcencio/eusocia"
)

// Adapter bridges *cells.Runtime into Eusocia's CellRuntime SPI.
type Adapter struct {
	rt *cells.Runtime
}

// New constructs an Eusocia CellRuntime backed by a configured Cells Runtime.
func New(opts ...cells.Option) (*Adapter, error) {
	rt, err := cells.New(opts...)
	if err != nil {
		return nil, err
	}
	return &Adapter{rt: rt}, nil
}

// Wrap wraps an existing *cells.Runtime as an eusocia.CellRuntime.
func Wrap(rt *cells.Runtime) *Adapter {
	return &Adapter{rt: rt}
}

// Close releases pooled staging resources on the underlying Cells Runtime.
func (a *Adapter) Close() error {
	if a == nil || a.rt == nil {
		return nil
	}
	return a.rt.Close()
}

// Probe delegates capability probing to Cells.
func (a *Adapter) Probe(ctx context.Context) (eusocia.CellCapabilities, error) {
	c, err := a.rt.Probe(ctx)
	if err != nil {
		return eusocia.CellCapabilities{}, err
	}
	return toEusCaps(c), nil
}

// toCellsSpec translates an eusocia.CellSpec into a cells.Spec, forwarding
// caches and secrets so they survive both Resolve and Instantiate.
func toCellsSpec(spec eusocia.CellSpec) cells.Spec {
	cs := cells.Spec{
		Image:       spec.Image,
		Toolchain:   spec.Toolchain,
		Platform:    spec.Platform,
		Workspace:   spec.Workspace,
		MinimumTier: cells.Tier(spec.MinimumTier),
		Network: cells.NetworkPolicy{
			Mode:          spec.Network.Mode,
			Allowlist:     append([]string(nil), spec.Network.Allowlist...),
			GatewaySocket: spec.Network.GatewaySocket,
		},
		Limits: cells.Limits{
			MemoryBytes: spec.Limits.MemoryBytes,
			CPUMillis:   spec.Limits.CPUMillis,
			MaxPIDs:     spec.Limits.MaxPIDs,
			Timeout:     spec.Limits.Timeout,
		},
	}
	for _, cm := range spec.Caches {
		cs.Caches = append(cs.Caches, cells.CacheMount{
			Name:      cm.Name,
			Target:    cm.Target,
			Namespace: cm.Namespace,
			Mode:      cells.CacheMode(cm.Mode),
		})
	}
	for _, am := range spec.Artifacts {
		cs.Artifacts = append(cs.Artifacts, cells.ArtifactMount{
			Name:     am.Name,
			Source:   am.Source,
			Target:   am.Target,
			ReadOnly: am.ReadOnly,
		})
	}
	for _, sr := range spec.Secrets {
		cs.Secrets = append(cs.Secrets, cells.SecretRef{
			Provider: sr.Provider,
			Name:     sr.Name,
			Target:   sr.Target,
		})
	}
	return cs
}

// toEusociaSpec translates a (possibly normalized) cells.Spec back into an
// eusocia.CellSpec, forwarding resolved caches and secrets.
func toEusociaSpec(spec cells.Spec) eusocia.CellSpec {
	out := eusocia.CellSpec{
		Image:       spec.Image,
		Toolchain:   spec.Toolchain,
		Platform:    spec.Platform,
		Workspace:   spec.Workspace,
		MinimumTier: eusocia.CellTier(spec.MinimumTier),
		Network: eusocia.CellNetworkPolicy{
			Mode:          spec.Network.Mode,
			Allowlist:     append([]string(nil), spec.Network.Allowlist...),
			GatewaySocket: spec.Network.GatewaySocket,
		},
		Limits: eusocia.CellLimits{
			MemoryBytes: spec.Limits.MemoryBytes,
			CPUMillis:   spec.Limits.CPUMillis,
			MaxPIDs:     spec.Limits.MaxPIDs,
			Timeout:     spec.Limits.Timeout,
		},
	}
	for _, cm := range spec.Caches {
		out.Caches = append(out.Caches, eusocia.CellCacheMount{
			Name:      cm.Name,
			Target:    cm.Target,
			Namespace: cm.Namespace,
			Mode:      eusocia.CellCacheMode(cm.Mode),
		})
	}
	for _, am := range spec.Artifacts {
		out.Artifacts = append(out.Artifacts, eusocia.CellArtifactMount{
			Name:     am.Name,
			Source:   am.Source,
			Target:   am.Target,
			ReadOnly: am.ReadOnly,
		})
	}
	for _, sr := range spec.Secrets {
		out.Secrets = append(out.Secrets, eusocia.CellSecretRef{
			Provider: sr.Provider,
			Name:     sr.Name,
			Target:   sr.Target,
		})
	}
	return out
}

// Resolve translates eusocia.CellSpec to cells.Spec and resolves an immutable environment.
func (a *Adapter) Resolve(ctx context.Context, spec eusocia.CellSpec) (eusocia.CellResolved, error) {
	res, err := a.rt.Resolve(ctx, toCellsSpec(spec))
	if err != nil {
		return eusocia.CellResolved{}, err
	}
	return eusocia.CellResolved{
		ImageDigest:     res.ImageDigest,
		RootTree:        res.RootTree,
		PolicyDigest:    res.PolicyDigest,
		RuntimeIdentity: res.RuntimeIdentity,
		Platform:        res.Platform,
		// Forward the resolved spec (including res.Spec.Caches) rather than
		// the raw input, so caches/secrets survive into Instantiate.
		Spec: toEusociaSpec(res.Spec),
	}, nil
}

// Instantiate launches one disposable Cell workspace instance.
func (a *Adapter) Instantiate(ctx context.Context, resolved eusocia.CellResolved, workspaceTree string) (eusocia.CellInstance, error) {
	// Forward the full resolved spec -- in particular resolved.Spec.Caches
	// (and Secrets) into cells.Spec.Caches -- instead of dropping cache
	// mounts on re-resolve. cells.Runtime.Instantiate builds its cache
	// mounts from Resolved.Spec.Caches, so omitting them silently lost them.
	cr, err := a.rt.Resolve(ctx, toCellsSpec(resolved.Spec))
	if err != nil {
		return nil, err
	}
	cr.ImageDigest = resolved.ImageDigest
	cr.RootTree = resolved.RootTree
	cr.PolicyDigest = resolved.PolicyDigest
	cr.RuntimeIdentity = resolved.RuntimeIdentity

	inst, err := a.rt.Instantiate(ctx, cr, workspaceTree)
	if err != nil {
		return nil, err
	}
	return &instanceAdapter{inst: inst}, nil
}

type instanceAdapter struct {
	inst *cells.Instance
}

func (i *instanceAdapter) ID() string { return i.inst.ID() }

func (i *instanceAdapter) Effective() eusocia.CellCapabilities {
	return toEusCaps(i.inst.Effective())
}

func (i *instanceAdapter) Exec(ctx context.Context, cmd eusocia.CellCommand, streams eusocia.CellStreams) (eusocia.CellExit, error) {
	ex, err := i.inst.Exec(ctx, cells.Command{
		Argv:    cmd.Argv,
		Command: cmd.Command,
		Dir:     cmd.Dir,
		Env:     cmd.Env,
		Timeout: cmd.Timeout,
	}, cells.Streams{
		Stdin:  streams.Stdin,
		Stdout: streams.Stdout,
		Stderr: streams.Stderr,
	})
	return eusocia.CellExit{
		Code:       ex.Code,
		Signal:     ex.Signal,
		Reason:     ex.Reason,
		Duration:   ex.Duration,
		CPUTime:    ex.CPUTime,
		PeakMemory: ex.PeakMemory,
	}, err
}

func (i *instanceAdapter) Snapshot(ctx context.Context) (string, error) {
	return i.inst.Snapshot(ctx)
}

func (i *instanceAdapter) Diff(ctx context.Context, baseTree string) (eusocia.CellPatch, error) {
	p, err := i.inst.Diff(ctx, baseTree)
	if err != nil {
		return eusocia.CellPatch{}, err
	}
	out := eusocia.CellPatch{
		BaseTree:   p.BaseTree,
		ResultTree: p.ResultTree,
		Digest:     p.Digest,
		Changes:    make([]eusocia.CellChange, len(p.Changes)),
	}
	for idx, ch := range p.Changes {
		out.Changes[idx] = eusocia.CellChange{
			Path:       ch.Path,
			Before:     ch.Before,
			After:      ch.After,
			BeforeMode: ch.BeforeMode,
			AfterMode:  ch.AfterMode,
			Kind:       eusocia.CellChangeKind(ch.Kind),
		}
	}
	return out, nil
}

func (i *instanceAdapter) Destroy(ctx context.Context) error {
	return i.inst.Destroy(ctx)
}

func (i *instanceAdapter) Branch(ctx context.Context) (eusocia.CellInstance, error) {
	child, err := i.inst.Branch(ctx)
	if err != nil {
		return nil, err
	}
	return &instanceAdapter{inst: child}, nil
}

func toEusCaps(c cells.Capabilities) eusocia.CellCapabilities {
	return eusocia.CellCapabilities{
		HostOS:            c.HostOS,
		ExecutionOS:       c.ExecutionOS,
		ExecutionArch:     c.ExecutionArch,
		PrivateWorkspace:  c.PrivateWorkspace,
		CopyOnWrite:       c.CopyOnWrite,
		ReadOnlyRoot:      c.ReadOnlyRoot,
		ProcessIsolation:  c.ProcessIsolation,
		NetworkIsolation:  c.NetworkIsolation,
		Seccomp:           c.Seccomp,
		Landlock:          c.Landlock,
		MemoryLimit:       c.MemoryLimit,
		CPUQuota:          c.CPUQuota,
		PIDLimit:          c.PIDLimit,
		GuestKernel:       c.GuestKernel,
		DedicatedGuest:    c.DedicatedGuest,
		Backend:           c.Backend,
		MaxTier:           c.MaxTier,
		TrustBoundary:     c.TrustBoundary,
		MultiTenantSafe:   c.MultiTenantSafe,
		Hypervisor:        c.Hypervisor,
		UnavailableReason: c.UnavailableReason,
	}
}
