# Cells (`github.com/odvcencio/cells`)

**Cells** is a lightweight, zero-daemon, cross-platform micro-runtime and sealed artifact toolchain for autonomous code editing and verification — directly inspired by **`llm.asm`** (direct Linux syscalls, static no-libc child init, fixed-offset page/hugepage-aligned binary layouts) and M31's **`eos`** runtime (single static `CGO_ENABLED=0` Go binary, late multi-backend lowering, sealed `.cell` / `.cellpack` bundles checked by `BaseABIHash`, fail-closed hardware envelopes, warm zygote staging, O(1) CoW rollback, and tiered local-first escalation).

## Cross-Platform Backends (`cells doctor` / `cells backends`)

| Platform | Backend | Max Tier | Trust Boundary | Isolation Primitives |
|---|---|---|---|---|
| **Linux** (`amd64`/`arm64`) | `linux-ns` | `1` (`Hardened`) | `shared-kernel` | Direct Go syscalls (`CLONE_NEWUSER \| CLONE_NEWNS \| CLONE_NEWPID \| CLONE_NEWUTS \| CLONE_NEWIPC \| CLONE_NEWNET`), minimal child init (`PR_SET_NO_NEW_PRIVS`, rootfs `pivot_root`), unprivileged kernel `overlay` (`O(changed)` diff + O(1) rollback), Landlock ABI 1-3 write/refer/truncate confinement |
| **Linux Tier-2 VM** (`amd64`/`arm64`) | `linux-kvm` | `2` (`DedicatedVM`) | `hardware-vm` (`multi_tenant_safe=true`) | Dedicated KVM microVM via Firecracker or Cloud Hypervisor (`--no-api` / `virtio-fs` / `vsock`, NICs omitted on `--network none`) |
| **macOS** (`darwin/arm64`/`amd64`) | `darwin-sandbox` | `0` (`Workspace`) | `workspace` | APFS CoW clones (`cp -cR` + fallback) + Seatbelt SBPL network & write confinement (`sandbox-exec`, fails closed if absent) |
| **macOS Tier-2 VM** (`darwin/arm64`) | `darwin-vz` | `2` (`DedicatedVM`) | `hardware-vm` (`multi_tenant_safe=true`) | Apple `Virtualization.framework` Linux guest via `vfkit` or `cells-vz-helper` (`virtio-fs` workspace share, `virtio-net` omitted on `none`) |
| **Windows** (`amd64`/`arm64`) | `windows-job` | `0` (`Workspace`) | `workspace` | CoW workspace + Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) + `wsl.exe` Linux bridge probe |
| **Any OS Fallback** | `host-cow` | `0` (`Workspace`) | `workspace` | Portable CoW workspace snapshot + deterministic `Diff()` / `ApplyPatch()` / O(1) rollback |

## Honest Isolation Limits & Multi-Tenant Cloud Path

- **Trusted / semi-trusted local agents (`Tier 0` / `Tier 1`, `trust_boundary: workspace` or `shared-kernel`)**: `linux-ns` (user namespaces + network namespaces + overlayfs + Landlock) prevents swarm workers or build scripts from mutating your host tree or exfiltrating over the network, while keeping sub-10ms cold start. Because all workers still share the host OS kernel, `Capabilities.MultiTenantSafe` is honestly reported as `false`.
- **Untrusted / hosted multi-tenant burst cells (`Tier 2`, `--multi-tenant`, `trust_boundary: hardware-vm`)**: Pass `--multi-tenant` (or `Spec{MinimumTier: TierDedicatedVM}`) whenever untrusted tenant code runs (for example `eusocia run --cloud`). `cells` refuses to downgrade and fails closed with the exact missing prerequisite (`UnavailableReason`) unless `linux-kvm` or `darwin-vz` is ready.
- **macOS long-term path**: `darwin-sandbox` uses Seatbelt (`sandbox-exec`, treated as legacy by Apple) and stays honestly at `Tier 0` (`Workspace`). Configuring `darwin-vz` provides an optional `Virtualization.framework` Linux guest VM with Linux toolchains and hardware VM isolation (`MaxTier: 2`).

### Tier-2 Hardware VM Environment Configuration

- **Linux (`linux-kvm`)**:
  - `CELLS_VM_HYPERVISOR`: `auto` (prefers `cloud-hypervisor`, then `firecracker`), `cloud-hypervisor`, or `firecracker`
  - `CELLS_VM_BINARY`: explicit path to hypervisor binary (optional if in `PATH`)
  - `CELLS_VM_KERNEL`: path to uncompressed guest Linux kernel (`vmlinux`)
  - `CELLS_VM_ROOTFS`: path to guest ext4 root filesystem image
  - `CELLS_VM_VIRTIOFSD`, `CELLS_VM_VCPUS` (default `2`), `CELLS_VM_MEM_MIB` (default `1024`)
- **macOS (`darwin-vz`)**:
  - `CELLS_VZ_HELPER_KIND`: `auto` (prefers `vfkit`, then `cells-vz-helper`), `vfkit`, or `cells-vz-helper`
  - `CELLS_VZ_HELPER`: explicit path to helper binary (optional if in `PATH`)
  - `CELLS_VZ_KERNEL`: path to guest Linux kernel `Image`
  - `CELLS_VZ_INITRD`: optional path to initramfs
  - `CELLS_VZ_ROOTFS`: path to guest disk image
  - `CELLS_VZ_VCPUS` (default `2`), `CELLS_VZ_MEM_MIB` (default `1024`)

## Quick Start

```bash
go install github.com/odvcencio/cells/cmd/cells@latest

cells doctor --json
cells backends
cells pack --profile dev ./my-toolchain ./toolchain.cell
cells inspect ./toolchain.cell
cells verify ./toolchain.cell
cells oci export ./toolchain.cell ./oci-layout
cells run --dir ./repo --network none -- "go test ./..."
cells run --dir ./repo --multi-tenant -- "go test ./..."
cells bench --dir ./repo --iterations 5
```

## What's New in `v0.5.0`

All new packages stay `CGO_ENABLED=0` across `linux`, `darwin`, and `windows`, embed pure C23 sources compiled on demand when `ftlc` is present (resolved via `$FTLC`, `PATH`, `~/.ftlc/bin/ftlc`, or `~/.local/bin/ftlc`), and fall back cleanly when `ftlc` is absent or `CELLS_DATAPLANE_OFF=1`.

- **`dataplane/` — Zero-Alloc C23 `ftlc` Data Plane**: Optional Linux x86-64 accelerator embedding `cells-zygote`, `cells-shim`, `cells-cellmount`, and `cells-guest-init` (`dataplane/c23/`), verified with `ftlc -std=gnu23 -O3 -Wall -Wextra -Werror --facts` (`0 / 66` heap-allocating functions, `59.9 KiB` combined static ELFs vs `13.55 MiB` Go self-reexec binaries). `linux-ns` and `ZygotePool` automatically route spawns over an ephemeral `PR_SET_PDEATHSIG(SIGKILL)`-bound `AF_UNIX` `SOCK_SEQPACKET` zygote with 3-fd `SCM_RIGHTS` stdio and `CELL_FLAG_CANCEL_REQ` cancellation (`6.34 ms` Tier-1 spawn `p50`, `716 cells/s` 8-way parallel burst, `1.22 MiB` child RSS + `36 KiB` zygote RSS; `58.6 µs` zero-copy 32 MiB `CELLBIN\x01` `mmap` attach with `0 B` unpacked disk writes).
- **`cap9p/` — Plan 9 `9P2000.L` Synthetic Capability Server & Zero-Copy `CELLBIN\x01` `mmap` VFS**: `CGO_ENABLED=0` Go `9P2000.L` wire client plus zero-alloc C23 `cap9p` / `cellbin_mmap` daemons serving `/ctl`, `/clock` (freeze/advance), `/env`, `/net/allowlist` (egress policy matching `gateway.go`), and `/pkg/*` (vectored zero-copy `writev` directly from page-aligned `CELLBIN\x01` `mmap` pages, `36.35 KiB` server state, bidirectional wire parity with `format.Verify`).
- **`seccomp/` — 52-Instruction cBPF Syscall Capability Filter**: Pure-Go and C23 `seccomp(SECCOMP_SET_MODE_FILTER | TSYNC)` builder with 52/52 exact instruction-level bytecode parity, blocking 20 dangerous, post-pivot, and raw-network syscalls (`EPERM`/`ENOSYS`) in a confined child while allowing `AF_UNIX`, `getpid`, and `clock_gettime` (`0 / 52` heap allocations).
- **`overlayfs` Colon-Path Lowerdir Fix**: Fixes `runtime.go` rootfs cache directory naming (`sha256-<hex>` instead of `sha256:<hex>`) and adds `escapeOverlayPath` (`\:`, `\,`, `\\`) in both Go and C23 `mount_overlay` so sealed `.cell` `pivot_root` mounts and workspaces containing `:` work reliably (`runtime_rootfs_colon_test.go`).

## Eusocia Integration

`github.com/odvcencio/cells/eusociacell` implements `eusocia.CellRuntime` (`github.com/odvcencio/eusocia`) so `.eus` pipelines and Buckley swarms execute `cell` nodes directly on the host without Docker or external container daemons.
