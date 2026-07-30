#!/usr/bin/env bash
# Build the aegis-vault Rust crate to wasm via wasm-pack and drop the output
# in ./pkg/ at the repo root. This is a CONTRIBUTOR / CI build script only — it
# is NOT shipped to consumers (the npm package is prebuilt: dist/ and pkg/ are
# packed, and there is no prepare/install hook). Consumers never run wasm-pack,
# cargo, or capnproto.
#
# Used by:
#   - Local dev / release prep: `npm run build:wasm` (from the repo root)
#   - CI: the publish workflow runs it before `npm pack` to refresh the
#     prebuilt pkg/ that ships in the tarball.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if ! command -v wasm-pack >/dev/null 2>&1; then
    echo "wasm-pack not found. Install via: cargo install wasm-pack" >&2
    exit 1
fi

OUT_DIR="pkg"

echo "Building aegis-vault → $OUT_DIR"
RUSTFLAGS="-C target-feature=+simd128" \
    wasm-pack build crates/aegis-vault \
    --release \
    --target web \
    --out-dir "../../$OUT_DIR"

# wasm-pack generates pkg/.gitignore with `*` which excludes the entire
# pkg/ directory from git — that's fine for git, but `npm pack` also
# honors nested .gitignore files and would drop the whole directory from
# the published tarball. Remove it so the npm pack picks up the contents.
# (The top-level .gitignore still excludes /pkg/ from git, and our
# top-level .npmignore tells npm pack to override .gitignore.)
rm -f "$OUT_DIR/.gitignore"

echo "Done. Wasm size:"
du -h "$OUT_DIR/aegis_vault_bg.wasm"
