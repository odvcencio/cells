# AGENTS.md — Contributing to Cells (`v0.11.0`, pure Kuda `0.25.0`/`0.26.0`)

Work incrementally: understand, implement, verify, report. Check `git status` before and after every change.

## Architecture Rules

- **100% pure Kuda (`edition = "2026"`)**: Keep the entire repository free of foreign toolchains, C bindings, shell scripts, and build Makefiles. Build and test strictly via `kuda`.
- **Zero-allocation dataplane**: Keep `seccomp/`, `wire/`, `cap9p/`, and all five dataplane binaries (`cmd/cells-shim`, `cmd/cells-zygote`, `cmd/cells-guest-init`, `cmd/cells-cellmount`, `cmd/cells-vm-zygote`) zero-heap-allocating and audited by `kuda run build.kd -- facts`.
- **Honest isolation & fail-closed tiers**: Never silently downgrade isolation tiers (`TIER_WORKSPACE`, `TIER_HARDENED`, `TIER_DEDICATED_VM`). Never report `multi_tenant_safe = true` or `max_tier = 2` solely because `/dev/kvm` exists; Tier-2 remains honestly marked experimental until a verified live guest runner is enabled.
- **No path or symlink escapes**: Reject `..`, leading `/`, NUL bytes, backslashes, and escaping symlink targets in `format/`, `workspace/`, `cap9p/`, and `runtime/oci.kd`. Always remove `0000`-permission overlayfs `work` directories with `workspace.RemoveTree` without following or chmodding symlinks.
- **`CELLBIN\x01` v1 wire ABI compatibility**: Preserve the exact 152-byte little-endian header layout inside page 0 (`4096` bytes):
  - `[0..8)` magic `"CELLBIN\x01"`
  - `[8..12)` `version` (`u32le`, value `1`)
  - `[12..16)` `flags` (`u32le`)
  - `[16..24)` `alignment` (`u64le`)
  - `[24..32)` `manifest_offset` (`u64le`)
  - `[32..40)` `manifest_length` (`u64le`)
  - `[40..48)` `entry_toc_offset` (`u64le`)
  - `[48..56)` `entry_toc_size` (`u64le`)
  - `[56..64)` `entry_count` (`u64le`)
  - `[64..72)` `payload_offset` (`u64le`)
  - `[72..80)` `payload_length` (`u64le`)
  - `[80..88)` `unpacked_bytes` (`u64le`)
  - `[88..120)` `merkle_root` (`[32]u8`)
  - `[120..152)` `base_abi_hash` (`[32]u8`)
- **Minimal capabilities in `kuda.toml`**: Declare only the capability paths actually needed in `[capabilities] allow` (`KD4202`).
- **No host-specific paths**: Never commit developer home-directory paths, local machine names, or temporary artifacts (`dist/` binaries, `.cell` bundles).

## Repository Layout

| Path | Role |
|---|---|
| `kuda.toml` | Package manifest (`cells v0.11.0`) and `[capabilities]` allowlist |
| `build.kd` | Pure-Kuda build, `--facts` zero-alloc audit (`amd64` + `arm64`), and test driver |
| `format/` | `CELLBIN\x01` v1 header, profiles (`edge`/`dev`/`ci`), packer, verifier, unpacker |
| `seccomp/` | Zero-alloc cBPF filter builder (`x86_64` + `arm64` host and guest filters) and `proc.cell_seccomp` installer |
| `workspace/` | CoW workspace creation, branching, `EscapeOverlayOpt`, `DiffDirs`, `DiffOverlayUpper`, deepest-first safe `ApplyPatch`, `TreeDigest`, `RemoveTree` |
| `wire/` | `CELLREQ1` (3840 B) / `CELLRSP1` (64 B) and unified streaming `CELLRPC1` (magic `0x43505243`, incl. warm pool `CRPC_POOL_*` & `CRPC_POOL_SNAPSHOT`) codecs |
| `cap9p/` | Bounded-fid `9P2000.L` VFS, stateless request server, and zero-alloc Plan 9 synthetic control FS (`cap9p/synth.kd`: `.cells/{policy,budget,events,factotum}`) |
| `runtime/` | Honest capability probing (`amd64`/`arm64`), fail-closed tier enforcement, compiler-derived `cells.policy/v1` engine (`runtime/policy.kd`), egress gateway allowlist, OCI layout verifier, Linux runner, live Tier-2 KVM cold, QMP snapshot-restore & warm runner + airgapped `virtio-serial` capability bridge |
| `cmd/cells/` | Unified `cells` CLI (`version`, `doctor`, `backends`, `policy`, `run`, `ws`, `vm-pool`, `pack`, `verify`, `inspect`, `unpack`, `diff`, `apply`, `oci-import`) |
| `cmd/cells-shim/` | Zero-alloc execution shim dataplane binary (`--check`) |
| `cmd/cells-zygote/` | Zero-alloc warm fork zygote dataplane binary (`--check`) |
| `cmd/cells-guest-init/` | Zero-alloc PID-1 `CELLRPC1` guest init with lazy 9p mount, per-exec Landlock + cBPF seccomp (`x86_64`/`aarch64`), capability-port gating, and atomic warm state reset (`--check`) |
| `cmd/cells-cellmount/` | Zero-alloc `CELLBIN\x01` & `9P2000.L` mounter/verifier binary (`--check`) |
| `cmd/cells-vm-zygote/` | Zero-alloc persistent warm KVM microVM pool & virgin QMP memory-snapshot daemon (`--check`) |
| `tests/` | Pure-Kuda test suites covering format, seccomp (including live kernel tests), workspace, wire/cap9p, runtime/CLI |

## Build & Verification Commands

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

`tests/test_seccomp.kd` runs as `pkg main` with `@budget(threads = 1)` because its live kernel tests call `proc.fork()`.
