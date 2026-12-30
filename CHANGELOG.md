# Changelog

All notable changes to Cells are documented in this file.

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
