#!/usr/bin/env bash
# scripts/release.sh — owner-local, interactive release gate for
# @cyberdione/harelock — the **npm** publish lane.
#
# TRUST MODEL (deliberate operator policy):
#   - Publish authority for **npm** NEVER leaves the owner's machine. Releases
#     are published locally and interactively by a maintainer with an existing
#     `npm login` session (npm itself handles OTP/2FA interactively).
#   - There is deliberately NO OIDC / trusted publishing, NO --provenance, and
#     NO npm token (NPM_TOKEN / NODE_AUTH_TOKEN / automation token) anywhere
#     in this project. Hosted CI runners are not trusted with npm publish
#     authority.
#   - The **GitLab package registry** lane is separate: `publish:gitlab-registry`
#     in `.gitlab-ci.yml` publishes the same scoped package using only the
#     per-job CI_JOB_TOKEN, pinned to an operator-registered self-hosted
#     runner (tag `fleet-publisher`), manual-only on release tags. CI holds no
#     stored credential for either registry.
#   - Verifiability comes instead from: signed git tags (`git tag -v`), the
#     byte-level dist/integrity.json manifest, and reproducible rebuilds from
#     the signed tag (see README "Verifying a release").
#
# This script never reads, stores, or echoes any credential.
#
# Usage (from the repo root):
#   scripts/release.sh [--tag latest|staging] [--dry-run]
#
#   --tag latest   (default) Production release. Requires HEAD to be exactly a
#                  SIGNED `vX.Y.Z` tag (verified with `git tag -v`; unsigned or
#                  missing tags abort) whose version matches package.json
#                  exactly (fail closed).
#   --tag staging  Owner-run staging PRERELEASE for integration only. Version
#                  becomes `<package.json version>-staging.g<12-hex sha of HEAD>`
#                  via `npm version --no-git-tag-version`. No signed-tag
#                  requirement.
#   --dry-run      Stop after `npm publish --dry-run` — build, test, pack, and
#                  show the publish summary, but never prompt and never
#                  publish.
set -euo pipefail

DIST_TAG="latest"
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --tag)
      [ $# -ge 2 ] || { echo "error: --tag requires a value" >&2; exit 2; }
      DIST_TAG="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      sed -n '2,30p' "$0"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

case "$DIST_TAG" in
  latest|staging) ;;
  *)
    echo "error: unsupported dist-tag '$DIST_TAG' (only 'latest' and 'staging' are supported)" >&2
    exit 2
    ;;
esac

fail() { echo "error: $*" >&2; exit 1; }

cd "$(dirname "$0")/.."

# --- 1. Clean working tree ---------------------------------------------------
if [ -n "$(git status --porcelain)" ]; then
  git status --short >&2
  fail "working tree is not clean — commit or stash before releasing"
fi

# --- 2. Signed-tag + version gates (latest only) -----------------------------
PKG_VERSION=$(node -p "require('./package.json').version")

if [ "$DIST_TAG" = "latest" ]; then
  TAG=$(git describe --exact-match --tags HEAD 2>/dev/null) \
    || fail "HEAD is not exactly a tag — production releases publish only from a signed vX.Y.Z tag"
  case "$TAG" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) fail "tag '$TAG' is not a version tag of the form vX.Y.Z" ;;
  esac
  echo "==> Verifying tag signature: git tag -v $TAG"
  git tag -v "$TAG" || fail "tag '$TAG' is unsigned or unverifiable — refusing to release"
  TAG_VERSION="${TAG#v}"
  [ "$TAG_VERSION" = "$PKG_VERSION" ] \
    || fail "tag '$TAG' implies version '$TAG_VERSION' but package.json carries '$PKG_VERSION' — fail closed"
  VERSION="$PKG_VERSION"
else
  SHA12=$(git rev-parse --short=12 HEAD)
  VERSION="${PKG_VERSION}-staging.g${SHA12}"
  echo "==> Staging prerelease version: $VERSION"
  npm version "$VERSION" --no-git-tag-version --allow-same-version
  # Staging bumps the version in-tree only to name the tarball; restore the
  # tree on ANY exit (success, failure, or abort at the prompt) so the repo
  # never carries the prerelease version afterwards.
  restore_staging_version() {
    git checkout -- package.json package-lock.json 2>/dev/null || true
    echo "==> Restored package.json/package-lock.json to $PKG_VERSION."
  }
  trap restore_staging_version EXIT
fi

# --- 3. Toolchain report (warn-only floor) -----------------------------------
NODE_V=$(node -v); NODE_V="${NODE_V#v}"
NPM_V=$(npm -v)
echo "==> Toolchain:"
echo "    node      $NODE_V"
echo "    npm       $NPM_V"
echo "    rustc     $(rustc --version 2>/dev/null || echo 'not found')"
echo "    wasm-pack $(wasm-pack --version 2>/dev/null || echo 'not found')"
echo "    capnp     $(capnp --version 2>/dev/null || echo 'not found')"

version_lt() { # $1 < $2 ?
  [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$1" ]
}
version_lt "$NODE_V" "22"  && echo "warning: node $NODE_V < 22 — releases are validated on node >= 22" >&2
version_lt "$NPM_V" "10.9" && echo "warning: npm $NPM_V < 10.9 — releases are validated on npm >= 10.9" >&2

# --- 4. Full build / test / smoke / pack chain (abort on any failure) --------
echo "==> npm ci --ignore-scripts"
npm ci --ignore-scripts
echo "==> npm run build"
npm run build
echo "==> npm run test:ts"
npm run test:ts
echo "==> npm run smoke"
npm run smoke
echo "==> npm pack"
# Capture the tarball name from npm pack's stdout (last line): scoped packages
# are packed as `<scope>-<name>-<version>.tgz` (@ and / are NOT literal), so
# deriving the filename from the package name by hand is a bug — ask npm.
TARBALL=$(npm pack | tail -n1)

NAME=$(node -p "require('./package.json').name")
[ -f "$TARBALL" ] || fail "expected tarball '$TARBALL' not found after npm pack"
echo "==> Tarball: $TARBALL"
sha256sum "$TARBALL"

# --- 5. Publish dry-run (always) ---------------------------------------------
# --ignore-scripts on BOTH publish invocations: package.json's prepublishOnly
# re-runs `npm run build`, which would make the published tarball a DIFFERENT
# build than the one smoke-tested and hashed above. This script already ran
# the full chain itself; the hook stays as the safety net for anyone who
# publishes by hand outside this script.
echo "==> npm publish --dry-run --ignore-scripts --access public --tag $DIST_TAG"
npm publish --dry-run --ignore-scripts --access public --tag "$DIST_TAG"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "==> --dry-run: stopping before the real publish. Nothing was published."
  exit 0
fi

# --- 6. Interactive confirmation, then the real publish ----------------------
printf 'Publish %s@%s to npm with dist-tag %s? [y/N] ' "$NAME" "$VERSION" "$DIST_TAG"
read -r REPLY </dev/tty || fail "no interactive terminal — refusing to publish"
case "$REPLY" in
  y|Y|yes|YES|Yes) ;;
  *) echo "Aborted — nothing was published."; exit 1 ;;
esac

# Scoped package (@cyberdione/harelock): --access public is required (npm
# defaults scoped packages to restricted). The same access is set in
# package.json `publishConfig`; both are belt-and-braces. No --provenance by
# deliberate policy (see header). npm handles OTP/2FA interactively against
# the owner's existing `npm login` session; this script never touches a
# credential.
echo "==> npm publish --ignore-scripts --access public --tag $DIST_TAG"
npm publish --ignore-scripts --access public --tag "$DIST_TAG"
echo "==> Published $NAME@$VERSION (dist-tag: $DIST_TAG)."
