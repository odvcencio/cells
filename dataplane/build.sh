#!/usr/bin/env bash
# Builds the freestanding C23 Cells data-plane binaries via `ftlc` and verifies
# zero heap allocations across all emitted `--facts` optimizer receipts.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-${CELLS_DATAPLANE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/cells/dataplane/manual}}"

find_ftlc() {
    if [[ -n "${FTLC:-}" && -x "${FTLC}" ]]; then
        printf '%s\n' "$FTLC"
        return 0
    fi
    if command -v ftlc >/dev/null 2>&1; then
        command -v ftlc
        return 0
    fi
    for cand in \
        "$HOME/.ftlc/bin/ftlc" \
        "$HOME/.local/bin/ftlc"; do
        if [[ -x "$cand" ]]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

FTLC_BIN="$(find_ftlc || true)"
if [[ -z "$FTLC_BIN" ]]; then
    echo "cells/dataplane: ftlc not found (set FTLC=/path/to/ftlc)" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"

for pair in \
    "cells_shim.c:cells-shim" \
    "cells_zygote.c:cells-zygote" \
    "cells_cellmount.c:cells-cellmount" \
    "cells_guest_init.c:cells-guest-init"; do
    src="${pair%%:*}"
    bin="${pair##*:}"
    facts="$OUT_DIR/${bin}.facts.json"
    "$FTLC_BIN" -std=gnu23 -O3 -Wall -Wextra -Werror \
        "--facts=$facts" "$DIR/c23/$src" -o "$OUT_DIR/$bin"
done

if command -v python3 >/dev/null 2>&1; then
    python3 - "$OUT_DIR" <<'PY'
import json, os, sys
out = sys.argv[1]
for name in ["cells-shim", "cells-zygote", "cells-cellmount", "cells-guest-init"]:
    fp = os.path.join(out, f"{name}.facts.json")
    data = json.load(open(fp))
    allocs = [fn["name"] for fn in data.get("functions", []) if fn.get("allocates") is not None]
    if allocs:
        raise SystemExit(f"zero-alloc audit failed for {name}: {allocs}")
    sz = os.path.getsize(os.path.join(out, name))
    print(f"{name:18s}: {sz:6d} B | 0/{len(data.get('functions', []))} heap allocations")
PY
fi
