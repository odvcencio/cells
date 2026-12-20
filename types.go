// Package cells implements a lightweight cross-platform micro-runtime and
// sealed artifact execution substrate inspired by llm.asm and eos.
package cells

import (
	"context"
	"io"
	"time"
)

// Tier identifies the requested or achieved isolation boundary for a Cell.
type Tier uint8

const (
	// TierWorkspace provides an isolated copy-on-write workspace and controlled environment (Tier 0).
	TierWorkspace Tier = iota
	// TierHardened enforces OS kernel namespaces / sandbox policy / network isolation (Tier 1).
	TierHardened
	// TierDedicatedVM allocates a dedicated guest VM boundary (Tier 2).
	TierDedicatedVM
)

// Canonical security boundary labels reported honestly in Capabilities.TrustBoundary.
const (
	TrustWorkspace    = "workspace"
	TrustSharedKernel = "shared-kernel"
	TrustHardwareVM   = "hardware-vm"
)

// CacheMode selects how build/package caches attach to a Cell.
type CacheMode string

const (
	CachePrivate   CacheMode = "private"
	CacheShared    CacheMode = "shared"
	CacheSnapshot  CacheMode = "snapshot"
	CacheExclusive CacheMode = "exclusive"
	CacheReadOnly  CacheMode = "readonly"
)

// Capabilities describes what a Cells backend honestly enforces on the current host.
type Capabilities struct {
	HostOS                  string `json:"host_os"`
	ExecutionOS             string `json:"execution_os"`
	ExecutionArch           string `json:"execution_arch"`
	PrivateWorkspace        bool   `json:"private_workspace"`
	CopyOnWrite             bool   `json:"copy_on_write"`
	ReadOnlyRoot            bool   `json:"read_only_root"`
	ProcessIsolation        bool   `json:"process_isolation"`
	NetworkIsolation        bool   `json:"network_isolation"`
	Seccomp                 bool   `json:"seccomp"`
	Landlock                bool   `json:"landlock"`
	LandlockABI             int    `json:"landlock_abi,omitempty"`
	MemoryLimit             bool   `json:"memory_limit"`
	CPUQuota                bool   `json:"cpu_quota"`
	PIDLimit                bool   `json:"pid_limit"`
	GuestKernel             bool   `json:"guest_kernel"`
	DedicatedGuest          bool   `json:"dedicated_guest"`
	KVM                     bool   `json:"kvm"`
	OverlayFS               bool   `json:"overlayfs"`
	VirtualizationFramework bool   `json:"virtualization_framework"`
	WSL2                    bool   `json:"wsl2"`
	Backend                 string `json:"backend"`
	MaxTier                 uint8  `json:"max_tier"`
	TrustBoundary           string `json:"trust_boundary,omitempty"`
	MultiTenantSafe         bool   `json:"multi_tenant_safe"`
	Hypervisor              string `json:"hypervisor,omitempty"`
	UnavailableReason       string `json:"unavailable_reason,omitempty"`
}

// VMConfig configures the optional Linux Tier-2 KVM hardware VM backend ("linux-kvm").
type VMConfig struct {
	Hypervisor    string        `json:"hypervisor,omitempty"` // "auto", "firecracker", or "cloud-hypervisor"
	BinaryPath    string        `json:"binary_path,omitempty"`
	KernelPath    string        `json:"kernel_path,omitempty"`
	RootFSPath    string        `json:"rootfs_path,omitempty"`
	VirtiofsdPath string        `json:"virtiofsd_path,omitempty"`
	VCPUs         int           `json:"vcpus,omitempty"`
	MemoryMiB     int           `json:"memory_mib,omitempty"`
	BootTimeout   time.Duration `json:"boot_timeout,omitempty"`
}

// VZConfig configures the optional macOS Tier-2 Virtualization.framework Linux guest backend ("darwin-vz").
type VZConfig struct {
	HelperPath  string        `json:"helper_path,omitempty"`
	HelperKind  string        `json:"helper_kind,omitempty"` // "auto", "vfkit", or "cells-vz-helper"
	KernelPath  string        `json:"kernel_path,omitempty"`
	InitrdPath  string        `json:"initrd_path,omitempty"`
	RootFSPath  string        `json:"rootfs_path,omitempty"`
	VCPUs       int           `json:"vcpus,omitempty"`
	MemoryMiB   int           `json:"memory_mib,omitempty"`
	BootTimeout time.Duration `json:"boot_timeout,omitempty"`
}

// Limits bounds Cell CPU, memory, process count, and wall clock.
type Limits struct {
	MemoryBytes int64         `json:"memory_bytes,omitempty"`
	CPUMillis   int64         `json:"cpu_millis,omitempty"`
	MaxPIDs     int64         `json:"max_pids,omitempty"`
	Timeout     time.Duration `json:"timeout,omitempty"`
}

// NetworkPolicy controls outbound connectivity inside a Cell.
type NetworkPolicy struct {
	Mode          string   `json:"mode,omitempty"`
	Allowlist     []string `json:"allowlist,omitempty"`
	GatewaySocket string   `json:"gateway_socket,omitempty"`
}

// ArtifactMount exposes a host artifact inside a Cell.
type ArtifactMount struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// CacheMount attaches a named build/package cache into a Cell.
type CacheMount struct {
	Name      string    `json:"name"`
	Target    string    `json:"target"`
	Namespace string    `json:"namespace,omitempty"`
	Mode      CacheMode `json:"mode,omitempty"`
}

// SecretRef declares an authorized secret reference passed to a Cell.
type SecretRef struct {
	Provider string `json:"provider,omitempty"`
	Name     string `json:"name"`
	Target   string `json:"target,omitempty"`
}

// Spec describes a requested Cell execution environment.
type Spec struct {
	Image          string          `json:"image,omitempty"`
	Toolchain      string          `json:"toolchain,omitempty"`
	Platform       string          `json:"platform,omitempty"`
	Workspace      string          `json:"workspace,omitempty"`
	MinimumTier    Tier            `json:"minimum_tier"`
	Network        NetworkPolicy   `json:"network,omitempty"`
	Limits         Limits          `json:"limits,omitempty"`
	Caches         []CacheMount    `json:"caches,omitempty"`
	Secrets        []SecretRef     `json:"secrets,omitempty"`
	Artifacts      []ArtifactMount `json:"artifacts,omitempty"`
	SkipTreeDigest bool            `json:"skip_tree_digest,omitempty"`
}

// Resolved holds a pinned toolchain and policy resolution produced by Resolve.
type Resolved struct {
	ImageDigest     string `json:"image_digest"`
	RootTree        string `json:"root_tree,omitempty"`
	RootFSPath      string `json:"rootfs_path,omitempty"`
	PolicyDigest    string `json:"policy_digest,omitempty"`
	RuntimeIdentity string `json:"runtime_identity,omitempty"`
	BackendName     string `json:"backend_name,omitempty"`
	Platform        string `json:"platform,omitempty"`
	Spec            Spec   `json:"spec"`
}

// Command describes one process invocation inside an instantiated Cell.
type Command struct {
	Argv    []string          `json:"argv,omitempty"`
	Command string            `json:"command,omitempty"`
	Dir     string            `json:"dir,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Timeout time.Duration     `json:"timeout,omitempty"`
}

// Streams attaches stdio streams to Instance.Exec.
type Streams struct {
	Stdin  io.Reader `json:"-"`
	Stdout io.Writer `json:"-"`
	Stderr io.Writer `json:"-"`
}

// Exit captures workload termination and resource telemetry.
type Exit struct {
	Code       int           `json:"code"`
	Signal     string        `json:"signal,omitempty"`
	Reason     string        `json:"reason,omitempty"`
	Duration   time.Duration `json:"duration,omitempty"`
	CPUTime    time.Duration `json:"cpu_time,omitempty"`
	PeakMemory int64         `json:"peak_memory,omitempty"`
}

// ChangeKind identifies one workspace delta operation.
type ChangeKind string

const (
	ChangeCreate ChangeKind = "create"
	ChangeModify ChangeKind = "modify"
	ChangeDelete ChangeKind = "delete"
	ChangeMode   ChangeKind = "mode"
)

// Change records one file modification inside a Cell workspace.
type Change struct {
	Path       string     `json:"path"`
	Before     string     `json:"before,omitempty"`
	After      string     `json:"after,omitempty"`
	BeforeMode uint32     `json:"before_mode,omitempty"`
	AfterMode  uint32     `json:"after_mode,omitempty"`
	Kind       ChangeKind `json:"kind"`
}

// Patch is a canonical workspace delta relative to BaseTree.
type Patch struct {
	BaseTree   string   `json:"base_tree"`
	ResultTree string   `json:"result_tree"`
	Changes    []Change `json:"changes,omitempty"`
	Digest     string   `json:"digest,omitempty"`
}

// backendExecRequest carries resolved workspace paths and limits to a backend.
type backendExecRequest struct {
	InstanceID   string
	InstanceDir  string
	BaseDir      string
	UpperDir     string
	MergedDir    string
	TempDir      string
	RootFS       string
	CacheMounts    []resolvedCacheMount
	ArtifactMounts []resolvedArtifactMount
	Tier         Tier
	Network      NetworkPolicy
	Limits       Limits
	Command      Command
	Streams      Streams
	WorkspaceRel string
}

type resolvedArtifactMount struct {
	Name     string
	HostPath string
	Target   string
	ReadOnly bool
}

type resolvedCacheMount struct {
	Name    string
	HostDir string
	Target  string
	Mode    CacheMode
}

// Backend is an OS-specific execution substrate compiled conditionally by platform.
type Backend interface {
	Name() string
	Probe(ctx context.Context) (Capabilities, error)
	PrepareInstance(ctx context.Context, instDir, baseDir string, reqTier Tier) (usesOverlay bool, err error)
	Execute(ctx context.Context, req backendExecRequest) (Exit, error)
}
