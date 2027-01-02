# Changelog

All notable changes to Cells are documented in this file.

## [0.11.0] - 2027-01-02

### Added

- **Compiler-Derived Least-Privilege Sandbox (`cells.policy/v1`)** (`runtime/policy.kd`, `cmd/cells/policy.kd`, `wire/protocol.kd`, `cells-shim`/`cells-zygote`/`cells-guest-init`/`cells-vm-zygote`, `allocs=0`):
  - `cells policy derive <pkg-or-caps-json> [-o FILE] [--json]` parses `kuda explain --caps --json` (invoking `kuda` directly or reading pre-generated JSON) into a deterministic `cells.policy/v1` policy deriving `allow_net`, `allow_write`, `allow_exec`, `allow_env`, `cap_flags`, sorted `declared_uses[]`, `syscalls[]`, and `policy_sha256`.
  - `cells policy diff <before.json> <after.json> [--max-delta none|allow-ro|any] [--json]` detects capability creep and exits non-zero (`1`) on unauthorized escalation (accepting both `cells.policy/v1` and raw `kuda explain --caps --json`).
  - `--cap-policy <file>` on `cells run` and `cells ws run` (Tier-1 and Tier-2) validates non-symlink regular files and `policy_sha256` fail-closed, passing fixed-width `cap_flags: u32` over `CELLREQ1`/`CELLRPC1`/`CRPC_POOL_EXEC` to enforce read-only Landlock (`!allow_write`), subprocess exec restriction (`!allow_exec`), env scrubbing (`!allow_env`), and strict `NET_NONE`/socket denial (`!allow_net`).
- **Plan 9 Synthetic Control Filesystem in `cap9p` (`cap9p/synth.kd`, `allocs=0`)**:
  - Extended zero-alloc `cap9p` and `cells-cellmount serve9p --synth` with virtual `.cells/` (`aname="ctl"`) control files: read-only `policy`, read-only `budget` (`--budget-micros` / live file snapshot), bounded 64 KiB NUL/control-sanitized write-only `events` (persisted on host even on read-only attachments), and keyless `factotum` challenge/signature exchange over `--factotum-sock` supporting direct `std.factotum` 9P2000.L AF_UNIX interop (`k8d/.k8d/factotum.sock`) with fail-closed auto-detection, newline-delimited fallback, `--factotum-proto auto|factotum|line`, and full `.bss` zero-wiping on `Tclunk`/error.
  - Wired `--synth-ctl <dir>` and `--budget-micros <N>` into `cells run` and `cells ws run` across both Tier-1 (Landlock-confined RO `policy`/`budget` + WO `events` sink) and Tier-2 KVM (`mount -t 9p synthctl /cells-ctl` with `MS_RDONLY` bind mounts on `policy`/`budget`).
- **Atomic CoW Workspace Checkpoint & Fork (`cmd/cells/ws.kd`)**:
  - Added `cells ws checkpoint <ws> <name> [--snapshot <vm-snap>] [--json]`, `cells ws checkpoints <ws> [--json]`, and `cells ws fork <ws> <new-ws> [--from <checkpoint>] [--json]` with atomic `.tmp` -> `rename` staging, `TreeDigest` hashing, OverlayFS whiteout preservation, and VM snapshot metadata propagation.

## [0.10.1] - 2027-01-02

### Fixed

- **Warm KVM pool cold-boot timeout under heavy host CPU load (`cmd/cells-vm-zygote/main.kd`, `runtime/vm_runner.kd`)**: raised cold-boot `CRPC_HELLO_READY` wait from 10 s to 35 s (`vmzWaitHelloReady` / `vmWaitHelloReady`) while polling `proc.wait_nb(qpid)` every 250 ms so slow loaded boots succeed cleanly and crashed QEMU processes fail immediately; widened QEMU socket dial windows cleanly (`15 s` RPC/QMP, `5 s` cap/egress).
- **`VmPoolEnsureStarted` fast-fail + diagnostics (`runtime/vm_runner.kd`, `cmd/cells/main.kd`, `cmd/cells/ws.kd`)**: readiness loop now checks `proc.wait_nb(vmz_pid)` on every tick so an early daemon exit fails immediately (instead of hanging 15 s+ returning opaque `errno 110`) and surfaces the `<sock>.log` error excerpt via `runtime.VmPoolLastError()`.
- **Workspace warm-pool startup efficiency & concurrency (`runtime/vm_runner.kd`, `cmd/cells-vm-zygote/main.kd`)**:
  - `ExecKVMWarm` now sets `init_prewarm = 0` when bootstrapping a pool for a workspace (`abs_ws.len > 0`), eliminating the wasted 2 GiB empty-workspace slot-0 boot on `cells ws run --tier=2 --warm --kuda`.
  - Serialized concurrent `VmPoolEnsureStarted` callers on shared sockets (including default `~/.cache/cells/vm/vm-pool.sock`) via atomic `O_CREAT|O_EXCL` `<sock>.lock` with dead-PID stale recovery, symlink fail-closed refusal, and live `<sock>.pid` daemon ownership verification so parallel callers never unlink each other's live socket or spawn duplicate daemons.
  - Added zero-alloc `vmzPruneStaleRunDirs()` on `cells-vm-zygote` startup to safely clean up leftover `/tmp/cells-vmpool-<deadpid>-*` directories from previously killed daemons (`kill(pid, 0) == ESRCH`, real non-symlink dir checks).

## [0.10.0] - 2027-01-01

### Added

- **QEMU QMP VM Memory-Snapshots & Fast Restore (`cells-vm-zygote`, `runtime/vm_runner.kd`, `allocs=0`)**:
  - `cells vm-pool snapshot <name> [--sock <path>] [--mem-mb N] [--json]` saves a QEMU memory snapshot via zero-shell QMP (`stop` -> `migrate` to `file:<tmp>` at 10 GiB/s -> atomic `rename` -> `cont`) into a private `0700` directory (`CELLS_VM_SNAPSHOT_DIR` or `$XDG_CACHE_HOME/cells/vm/snapshots`) with `0600` `.snap`/`.meta` files.
  - **Zero-secret-carryover guarantee**: `cells-vm-zygote` tracks `dirty_execs` per slot and strictly refuses to snapshot any slot that has ever executed untrusted user code; if all active slots are tainted, a fresh virgin microVM is booted in a dedicated staging slot, snapshotted, and immediately destroyed (verified 0 secret bytes on disk).
  - `cells vm-pool snapshots [--json]` and `cells vm-pool snapshot-rm <name>` for snapshot lifecycle management.
  - `cells run --tier=2 --snapshot <name>` and `cells ws run --tier=2 --snapshot <name>` restore virgin microVMs via `-incoming file:<snap>` with fail-closed `initrd_sha256` / `kernel` / `kernel_size` / `arch` / `mem_mb` / `net_mode` + non-symlink `S_IFREG` verification and lazy guest 9p workspace mounting (`CRPC_FLAG_MOUNT_WS|TC|KM`), restoring in ~314 ms vs ~1000 ms cold boot (and ~16–18 ms warm pool reuse).
- **Multi-Arch `linux/arm64` KVM Support**:
  - Enabled `linux/arm64` in `DetectTier2Live`, `ExecKVMCell`, `BuildQEMUArgs`, and `cells-vm-zygote` (`qemu-system-aarch64`, `-M virt,gic-version=max -enable-kvm -cpu host`, ARM64 kernel paths `/usr/share/cells/vmlinux-arm64`, `/usr/share/cells/Image`, `/boot/Image`, `/boot/vmlinuz`, and `console=ttyAMA0`).
  - Added `seccomp.BuildGuestFilterArm64`, `seccomp.BuildGuestFilterForArch`, and host-arch dispatch in `seccomp.Install` / `seccomp.InstallGuest` (blocking `mknodat`, `sethostname`, `setdomainname`, `syslog`, clock/adjtimex, SysV IPC, POSIX mqueue, `ptrace`, `bpf`, `keyctl`, `reboot`, `mount`/`unshare`, `io_uring`, and non-`AF_UNIX`/raw sockets on `aarch64`).
  - Added `kuda run build.kd -- arm64` cross-build + zero-alloc `--facts` audit verifying all 5/5 dataplane binaries compile statically with `allocs=0` on both `linux/amd64` and `linux/arm64` (wired into CI).

## [0.9.0] - 2027-01-01

### Added

- **Warm KVM MicroVM Pool (`cells-vm-zygote`, `allocs=0`)**: persistent warm pool daemon holding pre-booted QEMU/KVM guests idling at `CRPC_HELLO_READY` and reusing them across `CELLRPC1` execs (`cells vm-pool up|status|evict|down`, `--warm`, `--vm-pool-sock`, `CELLS_VM_WARM=1`, `CELLS_VM_POOL_SOCK`), dropping Tier-2 KVM exec latency from ~923 ms cold boot to ~15–20 ms warm reuse while keeping cold single-shot `ExecKVMCell` intact.
- **Airgapped `virtio-serial` capability bridge**: `--factotum-sock <path>` (`org.cells.cap.0` -> `/dev/vport0p2`, `CELLS_FACTOTUM_DEV`) and `--egress-sock <path>` (`org.cells.egress.0` -> `/dev/vport0p3`, `CELLS_EGRESS_DEV`) on `cells run` and `cells ws run` with host lazy-dial Unix socket proxying, clean EOF signaling, strict `S_IFSOCK` validation, and zero NIC (`-nic none`).
- **Guest per-exec Landlock & atomic warm reset (`cells-guest-init`, `allocs=0`)**: single-threaded `@budget(threads = 1)` PID-1 guest init confining workloads with Landlock (RO `/`, unmounted `/workspace` RO, `/dev/vport0p1` denied, `/dev/vport0p2`/`p3` strictly gated by per-exec capability flags), `SIGKILL` + `/proc` reap of orphan processes, and atomic `umount /tmp && mount -t tmpfs` reset between warm runs (failing closed with `CRPC_EXIT_FLAG_DIRTY` on reset failure).
- **Bidirectional Tier-1 <-> Tier-2 `ws` sync**: `cells ws sync [--to=overlay|stage] <name>` folding `vmstage` edits and file deletions (via real kernel OverlayFS whiteouts) back into `upper/` so Tier-1 runs resume cleanly; `ws branch` also preserves OverlayFS whiteouts.

### Fixed

- Upgraded full build, `--facts` buffer (`512 KiB`), and all 5 test suites cleanly to Kuda `0.25.0`.
- `workspace/diff.kd` (`scanBaseDeletes`) now emits `CHANGE_DEL` for deleted directories and `workspace/patch.kd` (`ApplyPatch`) prunes deletions deepest-first with symlink-parent escape checks and safe `RemoveTree` fallback on OverlayFS directory whiteouts.
- `cmd/cells/ws.kd` (`cmdWsCreate`) verifies `S_IFREG` regular-file mode before unpacking `*.cell` artifacts so directories ending in `.cell` are handled cleanly.
- `tests/test_runtime_cli.kd` isolates `CELLS_STATE_DIR` to temporary per-test directories so test runs never touch `~/.cells/workspaces`.

## [0.8.0] - 2026-12-30

### Added

- Persistent CoW Kuda worktrees (`cells ws create|list|branch|run|diff|apply|rm`) across Tier-1 OverlayFS and Tier-2 KVM `virtio-9p` with `--kuda` toolchain/cache mounting.

## [0.7.1] - 2026-12-30

### Changed

- Aligned `kuda.toml`, CLI `cells version`, docs, and tests to `0.7.1` (preventing `KD5014` version mismatch for downstream Kuda consumers).
- Includes live Tier-2 QEMU/KVM microVM runner (`runtime/vm_runner.kd`), pure-Kuda SVR4 `newc` CPIO initramfs builder, zero-alloc PID-1 `cells-guest-init` (`24,722` B, `allocs=0`) over `/dev/vport0p1`, and 64-slot concurrent `net.poll` `cells-zygote` (`37,266` B, `allocs=0`).

## [0.6.0] - 2026-12-30

### Changed

- Rewrote the entire repository in **100% pure Kuda (`0.21.0`, `edition = "2026"`)** — zero Go, zero C23, zero `ftlc`, zero Makefiles, and zero shell scripts (`#1`).
- Unified control plane, `CELLBIN\x01` v1 sealed artifact toolchain (`format/`), zero-alloc cBPF seccomp builder (`seccomp/`), CoW workspace diff/patch engine (`workspace/`), `CELLREQ1`/`CELLRSP1`/`CELLRPC1` codecs (`wire/`), root-jailed `9P2000.L` VFS (`cap9p/`), honest tier/capability probing & egress gateway (`runtime/`), and all four dataplane binaries (`cells-shim`, `cells-zygote`, `cells-guest-init`, `cells-cellmount`).

### Verification

- `kuda run build.kd -- build && kuda run build.kd -- facts`: `allocs=0` across all 4 dataplane binaries (`cells-shim` 27 KB, `cells-zygote` 26 KB, `cells-guest-init` 17 KB, `cells-cellmount` 114 KB).
- `kuda run build.kd -- test`: all 5/5 pure-Kuda suites PASS (`test_format`, `test_seccomp`, `test_workspace`, `test_wire_cap9p`, `test_runtime_cli`).
