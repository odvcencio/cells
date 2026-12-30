# Cells (`github.com/odvcencio/cells` `v0.7.1`)

**Cells** is a 100% pure-Kuda, zero-daemon, zero-allocation micro-runtime and sealed artifact toolchain for autonomous code editing and sandboxed verification.

Version `0.7.1` unifies the control plane, sealed binary format, seccomp-BPF builder, CoW workspace diff/patch engine, `9P2000.L` capability server, egress allowlist gateway, OCI layout verifier, and all four dataplane binaries into pure Kuda (`0.21.0`, `edition = "2026"`).

## Honest Support Matrix (`cells doctor` / `cells backends`)

| Platform | Backend | Max Tier | Trust Boundary | Status & Isolation Primitives |
|---|---|---|---|---|
| **Linux** (`amd64`/`arm64`) | `linux-ns` | `1` (`Hardened`) | `shared-kernel` | **Real**: namespaces, overlayfs (escaped lowerdir/upperdir/workdir), Landlock ABI confinement, installed cBPF seccomp (`52` insns `NET_NONE`/`NET_GATEWAY`, `54` insns `NET_HOST`), `multi_tenant_safe = false` |
| **Linux Tier-2 VM** (`amd64`/`arm64`) | `linux-kvm` | `2` (`DedicatedVM`) | `hardware-vm` | **Experimental**: honestly unavailable until a verified live guest runner is enabled; `/dev/kvm` presence alone never promotes `max_tier` or `multi_tenant_safe` |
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

### `9P2000.L` Capability VFS (`cap9p/`)
- Stateless dispatcher over a bounded 64-fid table supporting `Tversion`, `Tattach`, `Twalk`, `Tlopen`, `Tgetattr`, `Tread`, `Twrite` (`EROFS` on read-only base), and `Tclunk` with strict root-jailed path and symlink-escape rejection.

## Build, Facts Audit, and Test

```text
kuda run build.kd -- build
kuda run build.kd -- facts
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
dist/cells run --tier=0 -- /bin/echo hi
dist/cells run --tier=1 -- /bin/echo hi
dist/cells pack --profile dev ./my-toolchain ./toolchain.cell
dist/cells inspect --json ./toolchain.cell
dist/cells verify ./toolchain.cell
dist/cells unpack ./toolchain.cell ./out-dir
dist/cells diff ./base-dir ./upper-dir
dist/cells apply ./target-dir ./base-dir ./upper-dir
dist/cells oci-import ./oci-layout ./image.cell
```

All four dataplane binaries (`cells-shim`, `cells-zygote`, `cells-guest-init`, `cells-cellmount`) support `--check` for self-verification and are audited for zero heap allocations via `kuda run build.kd -- facts`.
