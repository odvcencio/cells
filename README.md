# Cells (`github.com/odvcencio/cells` `v0.11.0`)

**Cells** is a 100% pure-Kuda, zero-allocation micro-runtime and sealed artifact toolchain for autonomous code editing and hardware-isolated sandboxed verification.

Version `0.11.0` builds cleanly on pure Kuda (`0.25.0`/`0.26.0`, `edition = "2026"`) across both `linux/amd64` and `linux/arm64` (with all 5 dataplane binaries strictly `allocs=0` on both architectures) and adds compiler-derived least-privilege sandboxing (`cells policy derive`/`diff`, `cells.policy/v1`, `--cap-policy` enforced at the kernel Landlock/seccomp/env boundary on both Tier-1 and Tier-2), a strictly zero-alloc Plan 9 synthetic control filesystem in `cap9p` (`.cells/{policy,budget,events,factotum}` + `--synth-ctl`/`--budget-micros`), and atomic CoW workspace checkpoint/fork ergonomics (`cells ws checkpoint`/`checkpoints`/`fork`), building on `v0.10.1` warm KVM pool hardening, `v0.10.0` QEMU QMP memory-snapshots, and multi-arch `linux/arm64` KVM support.

## Honest Support Matrix (`cells doctor` / `cells backends`)

| Platform | Backend | Max Tier | Trust Boundary | Status & Isolation Primitives |
|---|---|---|---|---|
| **Linux** (`amd64`/`arm64`) | `linux-ns` | `1` (`Hardened`) | `shared-kernel` | **Real**: namespaces, overlayfs (escaped lowerdir/upperdir/workdir), Landlock ABI confinement, installed cBPF seccomp (`52` insns `NET_NONE`/`NET_GATEWAY`, `54` insns `NET_HOST`), `multi_tenant_safe = false` |
| **Linux Tier-2 VM** (`amd64`/`arm64`) | `linux-kvm` | `2` (`DedicatedVM`) | `hardware-vm` | **Live when verified**: requires `/dev/kvm` RW, QEMU (`qemu-system-x86_64` `-M q35` or `qemu-system-aarch64` `-M virt,gic-version=max`), readable guest kernel, `cells-guest-init`, and static `busybox`; supports cold single-shot (~925–1025 ms), virgin QMP memory-snapshot fast restore (~314 ms), warm `cells-vm-zygote` pool (~16–18 ms), guest Landlock + cBPF seccomp (`x86_64`/`aarch64`), and airgapped `virtio-serial` capability bridges. `/dev/kvm` alone never promotes `max_tier` or `multi_tenant_safe` |
| **macOS** (`darwin/arm64`/`amd64`) | `darwin-sandbox` | `0` (`Workspace`) | `workspace` | **Tier-0**: APFS/CoW workspace + Seatbelt (`sandbox-exec`); `darwin-vz` Tier-2 honestly marked experimental |
| **Windows** (`amd64`/`arm64`) | `windows-job` | `0` (`Workspace`) | `workspace` | **Tier-0**: CoW workspace + Job Objects; Tier-2 dedicated VM unavailable |

Requesting `--min-tier=2` (or `TIER_DEDICATED_VM`) fails closed with `EOPNOTSUPP` when no verified live guest runner is ready. Cells never silently downgrades isolation tiers.

## Wire Protocols & Format ABI Compatibility

### `CELLBIN\x01` v1 Sealed Artifacts (`format/`)
Fixed `4096`-byte page-0 header (`152` populated bytes, little-endian) with 4 KiB page alignment (or 2 MiB `FLAG_HUGEPAGE_ALIGNED`), per-entry SHA-256 verification, deterministic Merkle root, domain-separated `BaseContentHash`, and `BaseABIHash` delta matching:

- `[0..8)` magic `"CELLBIN\x01"`
- `[8..12)` `version` (`1`), `[12..16)` `flags` (`FLAG_GZIP=1`, `FLAG_CELLPACK_DELTA=2`, `FLAG_HUGEPAGE_ALIGNED=4`)
- `[16..24)` `alignment`, `[24..32)` `manifest_offset`, `[32..40)` `manifest_length`
- `[40..48)` `entry_toc_offset`, `[48..56)` `entry_toc_size` *(matches `v0.5.0` wire encoder/decoder and `cellbin_vfs` ABI byte-for-byte)*
- `[56..64)` `entry_count`, `[64..72)` `payload_offset`, `[72..80)` `payload_length`, `[80..88)` `unpacked_bytes`
- `[88..120)` `merkle_root` (`[32]u8`), `[120..152)` `base_abi_hash` (`[32]u8`)

### `CELLREQ1` / `CELLRSP1` (`wire/`)
- `CELLREQ1`: flat `3840`-byte request (`magic = 0x315145524C4C4543`) with NUL-safe string table interning (`strtab` at offset `256`, capacity `3584`).
- `CELLRSP1`: flat `64`-byte response (`magic = 0x315053524C4C4543`) carrying exit status, init step/errno diagnostics, timing, and RSS/CPU usage.

### Unified Streaming `CELLRPC1` (`wire/`)
- Magic `0x43505243` (`"CRPC"` LE), version `1`, `16`-byte `CrpcFrameHdr`, `24`-byte `CrpcExecExit`.
- Five frame types: `CRPC_HELLO_READY` (`1`), `CRPC_EXEC_REQ` (`2`), `CRPC_STDOUT_CHUNK` (`3`), `CRPC_STDERR_CHUNK` (`4`), `CRPC_EXEC_EXIT` (`5`).

### `9P2000.L` Capability VFS & Synthetic Control FS (`cap9p/`)
- Stateless zero-alloc dispatcher over a bounded 64-fid table supporting `Tversion`, `Tattach`, `Twalk`, `Tlopen`, `Tgetattr`, `Tread`, `Twrite` (`EROFS` on read-only base), and `Tclunk` with strict root-jailed path and symlink-escape rejection.
- Optional Plan 9 synthetic control directory (`cap9p/synth.kd`, `.cells/` or `aname="ctl"`, `cells-cellmount serve9p --synth [--factotum-proto auto|factotum|line]`) exposing read-only `policy` & `budget`, bounded 64 KiB NUL/control-sanitized write-only `events`, and keyless host-backed `factotum` challenge/signature exchange speaking both native `std.factotum` 9P2000.L AF_UNIX (`k8d/.k8d/factotum.sock`) and newline-delimited fallback (zero-wiped on `Tclunk`).

## Build, Facts Audit, and Test

```text
kuda run build.kd -- build
kuda run build.kd -- facts
kuda run build.kd -- arm64
kuda test tests/test_format.kd
kuda run tests/test_seccomp.kd
kuda test tests/test_workspace.kd
kuda test tests/test_wire_cap9p.kd
kuda test tests/test_runtime_cli.kd
```

`tests/test_seccomp.kd` uses `pkg main` with `@budget(threads = 1)` for its live kernel `proc.fork()` + `proc.cell_seccomp` tests.

## CLI Quick Start

```text
dist/cells version
dist/cells doctor --json
dist/cells backends --json
dist/cells policy derive ./my-pkg -o policy.json
dist/cells policy diff before.json after.json --max-delta none --json
dist/cells run --tier=1 --cap-policy policy.json --synth-ctl ./ctl --budget-micros 50000 -- /bin/sh -c 'cat "$CELLS_SYNTH_CTL/policy"'
dist/cells run --tier=2 --min-tier=2 --network=none --cap-policy policy.json --factotum-sock /run/k8d/factotum.sock --egress-sock /run/k8d/egress.sock -- /bin/sh -c 'echo $CELLS_FACTOTUM_DEV $CELLS_EGRESS_DEV'
dist/cells vm-pool up --slots 2 --prewarm 1
dist/cells vm-pool snapshot base-clean
dist/cells vm-pool snapshots --json
dist/cells run --tier=2 --snapshot base-clean -- /bin/echo fast-snapshot-kvm
dist/cells run --tier=2 --warm -- /bin/echo fast-warm-kvm
dist/cells vm-pool status --json
dist/cells vm-pool snapshot-rm base-clean
dist/cells vm-pool down
dist/cells ws create dev ./my-repo
dist/cells ws checkpoint dev step1 --snapshot base-clean --json
dist/cells ws fork dev branch-a --from step1 --json
dist/cells ws run --tier=2 --warm --kuda --cap-policy policy.json dev -- kuda test main.kd
dist/cells ws sync dev
dist/cells ws diff dev
dist/cells ws apply dev
dist/cells pack --profile dev ./my-toolchain ./toolchain.cell
dist/cells inspect --json ./toolchain.cell
dist/cells verify ./toolchain.cell
dist/cells unpack ./toolchain.cell ./out-dir
dist/cells diff ./base-dir ./upper-dir
dist/cells apply ./target-dir ./base-dir ./upper-dir
dist/cells oci-import ./oci-layout ./image.cell
```

All five dataplane binaries (`cells-shim`, `cells-zygote`, `cells-guest-init`, `cells-cellmount`, `cells-vm-zygote`) support `--check` for self-verification and are audited for zero heap allocations via `kuda run build.kd -- facts`.
