# Cells (`github.com/odvcencio/cells`)

**Cells** is a lightweight, zero-daemon, cross-platform micro-runtime and sealed artifact toolchain for autonomous code editing and verification — directly inspired by **`llm.asm`** (direct Linux syscalls, static no-libc child init, fixed-offset page/hugepage-aligned binary layouts) and M31's **`eos`** runtime (single static `CGO_ENABLED=0` Go binary, late multi-backend lowering, sealed `.cell` / `.cellpack` bundles checked by `BaseABIHash`, fail-closed hardware envelopes, warm zygote staging, O(1) CoW rollback, and tiered local-first escalation).

## Cross-Platform Backends (`cells doctor` / `cells backends`)

| Platform | Default Backend | Max Tier | Isolation Primitives |
|---|---|---|---|
| **Linux** (`amd64`/`arm64`) | `linux-ns` | `1` (`Hardened`) | Direct Go syscalls (`CLONE_NEWUSER \| CLONE_NEWNS \| CLONE_NEWPID \| CLONE_NEWUTS \| CLONE_NEWIPC \| CLONE_NEWNET`), self-reexec minimal init (`PR_SET_NO_NEW_PRIVS`, `RLIMIT_FSIZE`/`NPROC`), unprivileged kernel `overlay` (`O(changed)` diff + O(1) rollback), `pivot_root` for `.cell` rootfs, plus Landlock / `/dev/kvm` / cgroup v2 probes |
| **macOS** (`darwin/arm64`/`amd64`) | `darwin-sandbox` | `1` (`Hardened` when `sandbox-exec` present) | APFS CoW clones (`cp -c` / fallback) + generated Seatbelt SBPL network/write confinement + `Virtualization.framework` (`kern.hv_support`) probe |
| **Windows** (`amd64`/`arm64`) | `windows-job` | `0` (`Workspace`) | CoW workspace + Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) + `wsl.exe` Linux bridge probe |
| **Any OS Fallback** | `host-cow` | `0` (`Workspace`) | Portable CoW workspace snapshot + deterministic `Diff()` / `ApplyPatch()` / O(1) rollback |

## Quick Start

```bash
go install github.com/odvcencio/cells/cmd/cells@latest

cells doctor --json
cells pack --profile dev ./my-toolchain ./toolchain.cell
cells inspect ./toolchain.cell
cells verify ./toolchain.cell
cells oci export ./toolchain.cell ./oci-layout
cells run --dir ./repo --network none -- "go test ./..."
cells bench --dir ./repo --iterations 5
```

## Eusocia Integration

`github.com/odvcencio/cells/eusociacell` implements `eusocia.CellRuntime` (`github.com/odvcencio/eusocia v0.3.0`) so `.eus` pipelines and Buckley swarms execute `cell` nodes directly on the host without Docker or external container daemons.
