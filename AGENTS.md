# Cells contributor guidance

Work incrementally: understand, implement, verify, report. Check `git status` before and after.

- Keep core `github.com/odvcencio/cells`, `format`, `oci`, `workspace`, and `cmd/cells` free of `eusocia` and `corkscrewdb` imports (`CGO_ENABLED=0` across `linux`, `darwin`, `windows`). Only `eusociacell/` imports `github.com/odvcencio/eusocia`.
- Never silently downgrade isolation tiers (`TierWorkspace`, `TierHardened`, `TierDedicatedVM`). Fail closed with contextual wrapped errors when the host cannot guarantee the requested tier.
- Isolate tests with `t.TempDir()` and `t.Cleanup()`. Keep OS-specific syscall code behind `//go:build` files so cross-builds for `linux/amd64`, `linux/arm64`, `darwin/arm64`, and `windows/amd64` stay green.
- Always clean up `0000`-permission kernel `overlayfs` `workdir/work` trees using `workspace.RemoveTree`.
