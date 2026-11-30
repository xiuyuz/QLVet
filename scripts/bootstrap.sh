#!/usr/bin/env bash
# Rebuild the pinned QLVet environment under $LWT_DATA_ROOT.
#
#   scripts/bootstrap.sh               install or repair, then verify
#   scripts/bootstrap.sh --verify-only verify every pin; write nothing anywhere
#
# Idempotent and fail-closed: every download and every installed tree is
# checked against a pin in this script or upstream/PROVENANCE.json, and an
# existing installation is reused only if it verifies. CPU-only; no model
# calls. Writes only under $LWT_DATA_ROOT and this checkout (all tool caches
# and bin directories are redirected there by scripts/env.sh).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$REPO/scripts/env.sh"
PROV="$REPO/upstream/PROVENANCE.json"

VERIFY_ONLY=0
[ "${1:-}" = "--verify-only" ] && VERIFY_ONLY=1

UV_VERSION=0.13.6
UV_WHEEL_SHA256=22759b8895e1103578de6fb4cd27e94b4399d021023378d29f01333717751fba
PYTHON_VERSION=3.11.18

prov() {  # prov KEY [KEY...]: read a value from PROVENANCE.json
  /usr/bin/python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2:]:
    d = d[k]
print(d)' "$PROV" "$@"
}
sha_ok() { [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]; }
die() { echo "bootstrap: $*" >&2; exit 1; }
tree_digest() {  # tree_digest DIR [reject|record]
  /usr/bin/python3 -I -c 'import sys
sys.path.insert(0, sys.argv[3])
from pathlib import Path
from lwt.provenance import tree_digest
print(tree_digest(Path(sys.argv[1]), symlinks=sys.argv[2]))' "$1" "${2:-reject}" "$REPO/src"
}

if [ "$VERIFY_ONLY" = 1 ]; then
  # Read-only verification of an existing installation (used by tests and by
  # reviewers whose sandbox cannot write the data root).
  for tool in node npm git patch; do command -v "$tool" >/dev/null || die "missing system tool: $tool"; done
  [ "$(node --version)" = "$(prov codeql_lsp_mcp node_version)" ] || die "node version differs from pin"
  [ "$(npm --version)" = "$(prov codeql_lsp_mcp npm_version)" ] || die "npm version differs from pin"
  [ "$("$LWT_DATA_ROOT/tools/bin/uv" --version | cut -d' ' -f2)" = "$UV_VERSION" ] || die "uv version differs from pin"
  CQ_DIR="$LWT_DATA_ROOT/tools/codeql-$(prov codeql cli_version)"
  [ "$(tree_digest "$CQ_DIR" record)" = "$(prov codeql installed_tree_digest)" ] || die "CodeQL tree differs from pin"
  LSP="$LWT_DATA_ROOT/tools/src/codeql-lsp-mcp"
  [ "$(git -C "$LSP" rev-parse HEAD)" = "$(prov codeql_lsp_mcp commit)" ] || die "LSP commit differs from pin"
  sha_ok "$LSP/node_modules/.package-lock.json" "$(prov codeql_lsp_mcp node_modules_lock_sha256)" || die "LSP dependency lock differs"
  [ "$(tree_digest "$LSP/node_modules" record)" = "$(prov codeql_lsp_mcp node_modules_tree_digest)" ] || die "LSP dependencies differ from pin"
  [ "$(tree_digest "$LSP/dist")" = "$(prov codeql_lsp_mcp dist_tree_digest)" ] || die "LSP build differs from pin"
  [ "$(tree_digest "$LSP/dist-lwt")" = "$(prov codeql_lsp_mcp lwt_dist_tree_digest)" ] || die "patched LSP differs from pin"
  bash "$REPO/scripts/provision_cli.sh" --verify-only || die "agent CLIs differ from configs/harness.lock.json"
  LWT_SCRATCH_ROOT="$(mktemp -d)" python -m lwt.mcp_check || die "codeql-lsp-mcp failed its startup check"
  echo "verify OK: data root $LWT_DATA_ROOT"
  exit 0
fi

mkdir -p "$LWT_DATA_ROOT"/{tools/bin,tools/src,cache/downloads,cache/uv,cache/npm,cache/pip,data,runs,reviews}
mkdir -p "$LWT_DATA_ROOT/secrets" && chmod 700 "$LWT_DATA_ROOT/secrets"

# 0. System prerequisites (not provisioned here): fail early if they differ.
for tool in node npm git curl patch; do command -v "$tool" >/dev/null || die "missing system tool: $tool"; done
[ "$(node --version)" = "$(prov codeql_lsp_mcp node_version)" ] || die "node $(node --version) != pinned $(prov codeql_lsp_mcp node_version)"
[ "$(npm --version)" = "$(prov codeql_lsp_mcp npm_version)" ] || die "npm $(npm --version) != pinned $(prov codeql_lsp_mcp npm_version)"

# 1. uv, hash-pinned, in its own venv (no global install, no pip cache).
UVENV="$LWT_DATA_ROOT/tools/uv-$UV_VERSION"
if [ ! -x "$UVENV/bin/uv" ]; then
  /usr/bin/python3 -m venv "$UVENV"
  printf 'uv==%s --hash=sha256:%s\n' "$UV_VERSION" "$UV_WHEEL_SHA256" > "$UVENV/requirements.txt"
  "$UVENV/bin/pip" install --quiet --disable-pip-version-check --no-cache-dir --require-hashes --no-deps \
    -r "$UVENV/requirements.txt"
fi
ln -sfn "../uv-$UV_VERSION/bin/uv" "$LWT_DATA_ROOT/tools/bin/uv"
[ "$(uv --version | cut -d' ' -f2)" = "$UV_VERSION" ] || die "unexpected uv version"

# 2. Managed Python (no executable links outside the data root) and the
#    locked environment: hash-pinned wheels only, nothing built from source.
uv python install --no-bin "$PYTHON_VERSION"
(cd "$REPO" && uv sync --locked --no-build)

# 3. CodeQL bundle: archive verified against the GitHub asset digest; the
#    installed tree verified file-by-file against the archive's manifest.
CQ_TAG="$(prov codeql bundle_tag)"
CQ_VER="$(prov codeql cli_version)"
CQ_SHA="$(prov codeql asset_sha256)"
CQ_TREE="$(prov codeql installed_tree_digest)"
TGZ="$LWT_DATA_ROOT/cache/downloads/$CQ_TAG-linux64.tar.gz"
if ! { [ -f "$TGZ" ] && sha_ok "$TGZ" "$CQ_SHA"; }; then
  curl -fsSL --retry 3 -o "$TGZ.part" \
    "https://github.com/github/codeql-action/releases/download/$CQ_TAG/codeql-bundle-linux64.tar.gz"
  sha_ok "$TGZ.part" "$CQ_SHA" || { rm -f "$TGZ.part"; die "CodeQL bundle hash mismatch"; }
  mv "$TGZ.part" "$TGZ"
fi
CQ_DIR="$LWT_DATA_ROOT/tools/codeql-$CQ_VER"
if [ ! -d "$CQ_DIR" ] || [ "$(tree_digest "$CQ_DIR" record)" != "$CQ_TREE" ]; then
  rm -rf "$CQ_DIR.part" "$CQ_DIR" && mkdir -p "$CQ_DIR.part"
  tar -xzf "$TGZ" -C "$CQ_DIR.part"
  [ "$(tree_digest "$CQ_DIR.part" record)" = "$CQ_TREE" ] || die "extracted CodeQL tree differs from pin"
  mv "$CQ_DIR.part" "$CQ_DIR"
fi
ln -sfn "../codeql-$CQ_VER/codeql/codeql" "$LWT_DATA_ROOT/tools/bin/codeql"
CQ_SHA_ACTUAL="$(codeql version --format=json | /usr/bin/python3 -I -c 'import json, sys; print(json.load(sys.stdin)["sha"])')"
[ "$CQ_SHA_ACTUAL" = "$(prov codeql cli_sha)" ] || die "CodeQL CLI sha differs from pin"

# 4. codeql-lsp-mcp at the pinned commit, from our committed lockfile, with
#    dependency install scripts disabled. Reused only if the lockfile, the
#    installed dependency tree, and the whole dist/ tree all verify.
LSP="$LWT_DATA_ROOT/tools/src/codeql-lsp-mcp"
LSP_COMMIT="$(prov codeql_lsp_mcp commit)"
[ -d "$LSP/.git" ] || git clone --quiet "$(prov codeql_lsp_mcp url)" "$LSP"
git -C "$LSP" cat-file -e "$LSP_COMMIT^{commit}" 2>/dev/null || git -C "$LSP" fetch --quiet origin
git -C "$LSP" checkout --quiet --detach "$LSP_COMMIT"
cp "$REPO/upstream/codeql-lsp-mcp/package-lock.json" "$LSP/package-lock.json"
sha_ok "$LSP/package-lock.json" "$(prov codeql_lsp_mcp package_lock_sha256)" || die "lockfile differs from pin"
lsp_ok() {
  [ -f "$LSP/node_modules/.package-lock.json" ] \
    && sha_ok "$LSP/node_modules/.package-lock.json" "$(prov codeql_lsp_mcp node_modules_lock_sha256)" \
    && [ "$(tree_digest "$LSP/node_modules" record)" = "$(prov codeql_lsp_mcp node_modules_tree_digest)" ] \
    && [ -d "$LSP/dist" ] && [ "$(tree_digest "$LSP/dist")" = "$(prov codeql_lsp_mcp dist_tree_digest)" ]
}
if ! lsp_ok; then
  rm -rf "$LSP/node_modules" "$LSP/dist"
  (cd "$LSP" && npm ci --ignore-scripts --no-audit --no-fund && npm run build)
  lsp_ok || die "codeql-lsp-mcp install/build differs from pin"
fi
# Agents use a patched copy (D-023): the diagnostics tool also returns errors
# published before the request. The pinned build above stays untouched.
PATCH="$REPO/$(prov codeql_lsp_mcp lwt_patch)"
sha_ok "$PATCH" "$(prov codeql_lsp_mcp lwt_patch_sha256)" || die "LSP patch differs from pin"
if ! { [ -d "$LSP/dist-lwt" ] && [ "$(tree_digest "$LSP/dist-lwt")" = "$(prov codeql_lsp_mcp lwt_dist_tree_digest)" ]; }; then
  rm -rf "$LSP/dist-lwt" && cp -r "$LSP/dist" "$LSP/dist-lwt" && patch -s -p1 -d "$LSP/dist-lwt" < "$PATCH"
  [ "$(tree_digest "$LSP/dist-lwt")" = "$(prov codeql_lsp_mcp lwt_dist_tree_digest)" ] || die "patched LSP differs from pin"
fi
python -m lwt.mcp_check || die "codeql-lsp-mcp failed its startup check"

# 5. Agent CLIs, pinned by hash to official release artifacts (configs/harness.lock.json).
bash "$REPO/scripts/provision_cli.sh"

echo "bootstrap OK: data root $LWT_DATA_ROOT"
