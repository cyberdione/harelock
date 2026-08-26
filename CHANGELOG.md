# Changelog

All notable changes to harelock will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**API not stable until 1.0.** Minor versions before 1.0 may break API.

## [Unreleased]

## [0.5.0] — 2026-08-26

### Changed — package renamed (BREAKING for consumers)
- **The npm package is renamed `@cyberdione/aegis-vault-web` →
  `@cyberdione/harelock`** and is **dual-published** under that same scoped
  name to both the GitLab package registry (canonical) and npm. The canonical
  repository moved to `gitlab.com/cyberdione/harelock`. Update your dependency
  and every import specifier (`@cyberdione/harelock`,
  `@cyberdione/harelock/widget`, `@cyberdione/harelock/react`,
  `@cyberdione/harelock/types`, `@cyberdione/harelock/webauthn`). Subpath
  exports and the API surface are otherwise unchanged.
- **Deliberate non-renames — on-disk storage identity is unchanged.** The
  Rust crate stays `aegis-vault` (and everything derived from it:
  `crates/aegis-vault/`, `pkg/aegis_vault*.js/wasm`), and the runtime storage
  identities stay put: the IndexedDB database name `'aegis-vault'`, the
  BroadcastChannel name `'aegis-vault'`, and the IDB record key prefixes.
  **Existing vaults open exactly as before — no data migration is needed for
  the rename.** Renaming storage keys would be a data-migration decision,
  not cosmetics, and is intentionally not part of this release.

### Added — owner-local release machinery
- `scripts/release.sh`: **owner-local, interactive release gate** — the only
  supported way to publish. For `latest` it requires HEAD to be exactly a
  maintainer-signed `vX.Y.Z` tag (verified with `git tag -v`, fail closed)
  whose version matches `package.json` exactly, requires a clean tree, prints
  the toolchain (warning below node 22 / npm 10.9), then runs the full chain
  in order — `npm ci --ignore-scripts` → build → `test:ts` → smoke →
  `npm pack` (+ sha256 of the tarball) → `npm publish --dry-run` — and only
  then prompts for interactive confirmation before the real
  `npm publish --ignore-scripts --tag <dist-tag>` (npm handles OTP/2FA
  interactively against the maintainer's existing `npm login` session).
  `--tag staging` supports an owner-run staging prerelease
  (`<version>-staging.g<12-hex-sha>`).
- **OIDC trusted publishing was evaluated and deliberately rejected.** No
  OIDC token exchange, no `--provenance`, and no npm tokens anywhere. The npm
  lane never leaves the maintainer's machine; the GitLab-registry lane
  (below) authenticates with only the per-job `CI_JOB_TOKEN` — no stored CI
  credential exists anywhere. The previously drafted OIDC staging lane
  (`publish.yml`) and tag-driven production lane (`release.yml`) were removed
  before ever running. See README "Release policy" and THREATMODEL "Supply
  chain and distribution".
- `.gitlab-ci.yml`: **GitLab CI — verify (dual-arch) + registry publish
  lanes.** The five verify jobs are ported from `.github/workflows/ci.yml`
  (rust fmt/clippy/test/wasm, MSRV 1.85, cargo-deny supply-chain, typescript,
  anonymous-guard) and run as a `parallel:matrix` across the fleet's
  self-hosted amd64 AND arm64 runners. Two publish lanes, both manual-only
  and amd64-pinned (the payload is arch-independent wasm):
  - `publish:gitlab-registry` — production, tag-only, fail-closed on
    tag ↔ `package.json` version mismatch.
  - `publish:gitlab-registry-staging` — prereleases from `main` pipelines:
    deterministic `<version>-staging.g<12-hex sha>` versions under the
    `staging` dist-tag (never `latest`), so each prerelease maps to one exact
    reviewed commit.
  Both publish to the project-level GitLab npm registry. GitLab CI is
  canonical going forward; `.github/workflows/ci.yml` remains for the
  transition period.

### Changed — page API revision (BREAKING rename + additive features)
- **Renamed: the vestigial `Bytes` suffix is gone.** `pageGetBytes` →
  `pageGet`, `pageSetBytes` → `pageSet`, `pageDeleteBytes` → `pageDelete`,
  `pageEntriesBytes` → `pageEntries` — on both the wasm-bindgen surface and
  the TS `VaultClient` / `AegisVault` / `TypedPage`. Values remain
  `Uint8Array`; only the names changed.
- **`pageDelete` now resolves `boolean`** on `VaultClient` — `true` when an
  entry was actually removed (the wasm core already reported this; the shim
  now plumbs it through). `TypedPage.delete` returns it too.
- **Locked reads throw.** `pageGet`, `pageEntries`, `pages`, and `pageKeys`
  throw `Error('Vault is locked')` when locked, symmetric with writes —
  previously reads silently returned `null` / `{}`.
- **Prototype-safe entry maps.** `pageEntries` (and `TypedPage.entries()`)
  return null-prototype objects, so entry keys can never collide with
  `Object.prototype` members. Declared types are unchanged
  (`Record<string, Uint8Array>` / `Record<string, T>`).

### Added — blind page enumeration + change notification
- `pages(): Promise<string[]>` — names of all pages currently loaded in
  memory. `pageKeys(name): Promise<string[]>` — entry keys of a loaded page
  (empty array for an unknown page). Both are **maximally blind**: sourced
  only from the unlocked in-memory state, no at-rest index is created, and
  they disclose nothing beyond what an unlocked caller could already read
  via `pageGet`/`pageEntries`. New wasm exports: `pageNames()`, `pageKeys(name)`.
- `onPageChanged(listener): () => void` — fires with the page name after a
  successful local `pageSet`/`pageDelete` (ephemeral writes included; they
  still skip IDB and the broadcast) and when another tab reports a change
  to that page. The BroadcastChannel `invalidate` message now carries the
  page name (`{type:'invalidate', page}`); the generic state `notify()`
  behavior is unchanged for backward compat.

### Changed — `exists()` no longer initializes wasm
- `exists()` only needs the IDB `meta-v1` key check, so it no longer awaits
  wasm init — probing for an existing vault skips the wasm startup cost.

### Changed — per-entry page storage (blob format v3, breaking at rest, auto-migrated) (PR #20)
- **Each page entry is now its own AEAD-sealed IDB record.** Previously every
  write re-serialized and re-encrypted the whole page (blob format v2), so a
  single-key write cost O(page) and a session with a stale in-memory page
  could clobber the entire stored page on its first write. Writes are now
  O(entry), and a stale session can damage at most the entries it actually
  wrote.
- Record layout: `page-v3:<pageName>:<hex(entry_id)>` where
  `entry_id = HMAC-SHA256(page_subkey, "aegis-entry-id-v3\0" || entry_key)`.
  Entry keys live **inside the ciphertext** (payload is
  `[key_len][key][value]`); only the blinded id is cleartext, so per-entry
  storage does not leak entry names. The AAD binds (page name, blinded id,
  per-entry counter), and a post-decrypt check verifies the payload key
  hashes to the header's id — records cannot be relocated across entries or
  pages.
- Counters are now **per entry** (were per page). v2 pages migrate on unlock:
  every entry inherits the v2 page counter as its baseline, each entry is
  re-persisted as a v3 record, and the v2 blob is deleted. The migration is
  idempotent and crash-safe (the v2 blob is deleted only after all its v3
  records are written).
- Rollback granularity shrinks from whole-page to per-entry. Counter
  monotonicity across sessions (high-water enforcement) remains a future
  sync-layer concern — unchanged posture, smaller unit.

### Changed — wasm API
- Added `pageEncryptEntry(name, key)`, `pageLoadEntry(name, blob)`, and
  `pageEntryRecordId(name, key)`. `pageEncryptEntry` fails closed if the
  entry is not in memory — persisting an entry the vault never loaded is a
  caller bug.
- `pageDelete` (then `pageDeleteBytes`) now returns whether an in-memory
  entry was actually removed; the shim persists the IDB record deletion
  **only** in that case, so a session cannot delete the record of an entry
  it never loaded (fail-closed, symmetric with `pageEncryptEntry`). Deleting
  a key that was never set remains a silent no-op, so idempotent consumer
  deletes keep working.
- **Removed `pageEncrypt`** (v2 whole-page writer) from the JS-facing
  surface. `pageLoad` remains as the v2 migration reader. `pageGet` /
  `pageSet` / `pageEntries` (renamed from their `*Bytes` forms — see above)
  are otherwise unchanged.
- Entry keys are now validated: non-empty, ≤255 UTF-8 bytes.

### Added — TS test harness
- `src/page-records.ts` extracts the IDB record-key scheme (classification,
  parsing, construction) as pure functions; `tests/page-records.test.mjs`
  covers them with `node:test` against the built output — including page
  names containing `:` and malformed-record rejection. Wired as
  `npm run test:ts` and a CI step in the `typescript` job. This is the
  project's first TS-side test coverage.

### Changed — prebuilt browser package (packaging only, no API change)
- `@cyberdione/aegis-vault-web` now ships **prebuilt** JS + WASM. The `prepare`
  lifecycle hook (which ran the full Rust / `wasm-pack` / capnproto build at
  install time) is removed. Consumers `npm install` from the registry and never
  touch a native toolchain — there is no install-time script of any kind.
- `files` allowlist trimmed to the prebuilt artifacts (`dist/`, `pkg/`) + docs.
  `src/`, `crates/`, and the build scripts no longer ship in the tarball.
- `prepack` now runs `assert-prebuilt.mjs`, which **fails closed** — `npm pack`
  / `npm publish` refuse to produce a tarball unless `dist/`, `pkg/`, and the
  integrity manifest are present.
- `.npmignore` rewritten as a backstop for the new prebuilt model.

### Added — release supply chain
- `dist/integrity.json`: SHA-256 manifest of every shipped file (generated by
  `scripts/integrity.mjs`, verifiable with `scripts/verify-integrity.mjs`),
  exposed via the `./integrity.json` subpath export.
- `scripts/smoke-pack.mjs`: consumer-install smoke test — packs the tarball,
  installs it in a clean project with sentinel `wasm-pack`/`cargo`/`rustc`/
  `capnp`/`tsc` shims on `PATH`, and asserts none fire.
- **Registry staging lane removed.** The earlier draft of this release added a
  manually-triggered CI staging workflow; it (and the tag-driven production
  workflow) were removed before ever running when OIDC trusted publishing was
  rejected — see "Added — owner-local release machinery" above. Production
  (`latest`) remains unpublished; the existing `v0.4.0` tag is not
  moved/reused — a future production release needs a separately reviewed new
  version + signed tag.
- Toolchain reproducibility without pinned CI runners: `scripts/release.sh`
  prints the exact node / npm / rustc / wasm-pack / capnp versions used for
  each release (warning below node 22 / npm 10.9), and consumers verify via
  reproducible rebuild against the signed tag and `dist/integrity.json`.

### Fixed — review r2 (PR #16)
- (Superseded: the OIDC preflight fix for the drafted CI publish workflow is
  moot — the OIDC lanes were removed before first use when trusted publishing
  was rejected; see "Added — owner-local release machinery".)
- `dist/integrity.json` now covers **every shipped file except itself** —
  including `package.json` and `LICENSE` (so exports/lifecycle/identity/license
  changes are detected). The verifier (`scripts/verify-integrity.mjs`) now
  fails on **missing, unexpected, or mismatched** payload files, comparing the
  actual installed/extracted tree (not just the allowlist).
- `repository.url` normalized to `git+https://gitlab.com/cyberdione/harelock.git`
  (the canonical form npm rewrites during packing), so source == packed bytes.
- `scripts/build-wasm.sh` header corrected: it is a contributor/CI build
  script only; consumers never rebuild or invoke an install hook.
- (Superseded: the "docs reconcile the bootstrap reality" fix described the
  OIDC bootstrap plan; that plan was rejected — publishing is now always
  owner-local and interactive, with no provenance concept at any stage. See
  README "Release policy".)

### Changed — release line and lockfile metadata
- Advance the dev/release line to **0.4.1** (`package.json` + root
  `package-lock.json` metadata). The existing `v0.4.0` tag is unchanged and
  not reused; no `v0.4.1` tag is created and no registry prereleases are
  published (pre-release consumption is via `npm pack` tarballs or git refs).
- Reconciled root `package-lock.json` metadata with the package (was stale at
  `0.3.0`). Lockfile v3 preserved; regenerated with `--package-lock-only
  --ignore-scripts` (no install-time scripts run). Only the two root `version`
  fields changed.

### Removed
- `"prepare": "npm run build"` from package.json (replaced by
  `"prepublishOnly"` for publish-time builds).

### Added — ML-DSA-65 hybrid identity slot (#19)
- `PurposeIdentity` now also derives an **ML-DSA-65 (FIPS 204)** keypair per purpose, under its own HKDF info label (`"ml-dsa-65\0" || purpose`), cryptographically independent of the Ed25519 key for the same purpose. `pqPubkey()` returns the 1952-byte encoded verifying key; `pqSign()` returns a fixed 3309-byte deterministic signature (empty context, no prehash). Both are exposed on the identity handle (`identityOpen`) and on the `IdentityHandleClient` interface — as **optional** members so existing external implementers keep compiling.
- Pairwise compile-time injectivity guard: the `ml-dsa-65\0` label is registered in the existing `is_valid_alg_label` assertion plus a new `labels_injective(ED25519, MLDSA65)` const assertion, so a prefix collision between labels is a build error.

### Changed — PQ review fixes (supply-chain / build posture)
- **MSRV bumped to Rust 1.85** (`ml-dsa` is edition 2024). A new `msrv` CI job pinned to 1.85 (native + wasm32 `cargo check`) enforces the floor rather than asserting it. The shipped package is prebuilt (consumers never compile Rust), but the declared MSRV must still be true for source / git-URL builds and the CI build.
- `Cargo.lock` is committed and `ml-dsa` is pinned to `=0.1.1` so the prebuilt WASM is built from a locked, reproducible dependency graph; a `cargo-deny` CI job guards advisories / yanked crates / licenses / sources. (This governs the build that produces the shipped WASM — `Cargo.lock` is not in the npm tarball's `files` allowlist.)
- The PQ signing path now uses the dependency's stable trait surface (`Signer::try_sign`, `AsRef<VerifyingKey>`) rather than its only `#[doc(hidden)]` method; the per-call verifying-key recompute is removed; encoded outputs use compile-time length-checked `Array → [u8; N]` conversions (a wrong length constant is a build error, not a runtime panic).
- `pq_key()` wipes its transient local seed copy, and the `PurposeIdentity` doc states the zeroization guarantee precisely: the long-lived copies wipe on drop; the PQ dependency does not wipe its transient `from_seed` intermediates (same exposure class the classical Ed25519 path already accepts). See THREATMODEL.md.

### Security posture — PQ leg
- The PQ leg rests on `ml-dsa` 0.1.1, which the upstream README states **has never been independently audited**. This is a deliberate posture decision (no audited pure-Rust FIPS-204 ML-DSA implementation exists yet), recorded in THREATMODEL.md rather than inherited silently.

## [0.4.0] — 2026-07-02

### Changed — page API strings → bytes (breaking)
- `pageGet`/`pageSet`/`pageDelete`/`pageEntries` → `pageGetBytes`/`pageSetBytes`/`pageDeleteBytes`/`pageEntriesBytes`; page values are now `Uint8Array` instead of `string`.
- Internal page state moved from JSON to Cap'n Proto (`schema/page_state.capnp`, compiled via `build.rs`). Page blob format version bumped 1 → 2 with a new AAD domain (`aegis-page-v2\0`). **No v1 reader ships in this release** — v1 page blobs are rejected (pre-release: no known persisted v1 vaults exist; v1 handling is tracked as a follow-up issue).
- Arbitrary page names are supported; `WELL_KNOWN_PAGES` are only the eagerly-loaded set.

### Added
- `TypedPage<T>` wrapper + `PageCodec<T>` interface + `JsonCodec<T>()` factory for typed page access.
- **Session capability unlock**: `issueCapability()` / `unlockWithCapability(token)` (also exposed via the React adapter). On unlock the vault wraps the root seed under `HKDF(random 32-byte token, "aegis-capability-v1")` with AAD `aegis-root-seed-capability-v1`, stores the blob in IDB, and returns the token for the caller to hold (e.g. sessionStorage); `lock()` deletes the blob. Note the threat-model tradeoff: both halves are same-origin readable, so this is an opt-in auto-unlock surface (THREATMODEL.md update tracked as a follow-up issue).
- `DEVICE_PURPOSE` constant (`cyberdione-device-v1`) for ephemeral device enrollment.

### Changed — identity derivation and signing (breaking for derived keys/signatures)
- Identity derivation is now vault-independent and algorithm-agile: `HKDF-SHA256(salt = "aegis-identity-hkdf-v1", ikm = root_seed, info = "ed25519\0" || purpose)`. This restores the original-design domain separation that an interim raw-purpose scheme had removed (its interop rationale was mooted when hyprstream adopted its own, different HKDF salt as a security fix), keeps identity keys structurally disjoint from every storage-key derivation, and pre-binds the signature algorithm so a future ML-DSA-65 hybrid slot derives independently under `"ml-dsa-65\0"`.
- Purpose strings are validated at the boundary: non-empty, ≤255 bytes, **no NUL bytes**, and the `aegis-` prefix is reserved for internal derivations.
- `PurposeIdentity::sign()` signs canonical bytes directly with Ed25519 — the custom SHA-512 prehash construction is removed, matching server-side `verify_strict` over raw envelope bytes. Within a purpose, message framing is the caller's responsibility.
- THREATMODEL.md rewritten to match: consumer profiles (Onion Shell high-adversary / key-manager), session-capability tradeoffs stated plainly, corrected signature/derivation claims, and the PQ/T hybrid posture (ML-DSA-65 dual-sign direction; ML-KEM-768 + X25519 for the reserved ECDH slot).
- No persisted-at-rest vault data embeds derived pubkeys, so vault blobs are unaffected; externally-registered pubkeys from interim derivations (e.g. dev device enrollments) must re-enroll.

### Fixed
- Capability hardening: distinct AAD for capability vs meta blobs, 32-byte token length guard, `Zeroizing` token field.
- Stale SHA-512 prehash doc + dead `sha2` imports removed from `identity.rs` (remaining stale doc surfaces are tracked as a follow-up issue).

## [0.3.0] — 2026-04-08

### Changed — repo layout (breaking for anyone pinned to the old paths)
- **Flattened the repo layout** so the npm package lives at the repo root instead of `packages/aegis-vault-web/`. This makes `"github:cyberdione/aegis-vault#v0.3.0"` git-URL installation work natively in npm — npm looks for `package.json` at the clone root and cannot descend into subdirectories without external tooling.
- `packages/aegis-vault-web/src/` → `src/`
- `packages/aegis-vault-web/package.json` → `package.json`
- `packages/aegis-vault-web/tsconfig.json` → `tsconfig.json`
- `packages/aegis-vault-web/dist/` → `dist/` (gitignored, rebuilt)
- `packages/aegis-vault-web/pkg/` → `pkg/` (gitignored, rebuilt)
- The `packages/` directory is removed. The Rust workspace stays at `crates/aegis-vault/`. If future framework adapters (Vue, Svelte, Solid) land as separate packages, they can go back under `packages/` without conflict — the primary `@cyberdione/aegis-vault-web` package just lives at the root.
- **`prepare` script now runs both `build:wasm` and `build:ts`** on install. Consumers that add aegis-vault as a git-URL dep get a fresh wasm + tsc build automatically (requires `cargo` + `wasm-pack` in PATH on the install machine). Runs once per install.
- Updated `scripts/build-wasm.sh` to output to `./pkg/` instead of `./packages/aegis-vault-web/pkg/`.
- Updated `.gitignore` to ignore `/pkg/` and `/dist/` at the root.

### Why
v0.2.0 used a monorepo-style subdirectory layout (`packages/aegis-vault-web/`) to reserve room for future framework-adapter packages. That layout broke npm git-URL installs because npm's git clone flow reads `package.json` from the clone root and has no subdirectory hint syntax. Consumers trying `"github:cyberdione/aegis-vault#v0.2.0"` got `ENOENT: no such file or directory, open '…/package.json'`.

The v0.3.0 reorg flattens the primary package to the root while keeping the Rust workspace at `crates/` and leaving space for future sibling packages. Consumers can now `npm install github:cyberdione/aegis-vault#v0.3.0` successfully.

### Content (unchanged from v0.2.0)
No API changes. The Rust crate, TypeScript sources, widget, React adapter, docs, and examples are byte-identical to v0.2.0 except for paths.

## [0.2.0] — 2026-04-08

### Added
- **Vanilla Web Component widget**: `<aegis-vault-modal>` custom element at `@cyberdione/aegis-vault-web/widget`. Framework-agnostic default UI for the unlock / create / ephemeral flow. Uses open shadow DOM for style encapsulation (not security — see `THREATMODEL.md`). Emits lifecycle custom events (`aegis-vault-unlocked`, `aegis-vault-locked`, `aegis-vault-created`, `aegis-vault-failed`, `aegis-vault-deleted`). Configurable via `hide-ephemeral` / `force-open` attributes and a `client` JS property for injecting alternative backends.
- **Transport-agnostic `VaultClient` interface** exported from `@cyberdione/aegis-vault-web/types`. Defines the contract that the current in-process backend (`AegisVault`) implements and that a future cross-origin iframe-host backend (Phase D) will also implement. Consumer code that types against the interface survives the transport swap unchanged.
- **Four runnable examples** in `docs/examples/`: `vanilla.html`, `vanilla-headless.html`, `react-with-widget.tsx`, `react-custom.tsx`. Documentation-as-code; not shipped in the npm package.
- **Phase D deployment path** documented in README and `THREATMODEL.md`: cross-origin iframe as the architecture that closes the "post-unlock same-origin JS" attack class.

### Changed — API (breaking, no consumers yet affected)
- `AegisVault.pageGet(name, key)` is now `Promise<string | null>` (was `string | null`).
- `AegisVault.pageEntries(name)` is now `Promise<Record<string, string>>` (was `Record<string, string>`).
- `AegisVault.identityOpen(purpose)` is now `Promise<IdentityHandleClient>` (was sync, returned raw wasm `IdentityHandle`).
- `IdentityHandleClient.pubkey` is now a **cached synchronous field** (was `pubkey(): Uint8Array`). Populated at open time.
- `IdentityHandleClient.sign(bytes)` is now `Promise<Uint8Array>` (was `Uint8Array`).
- `IdentityHandleClient.close()` is now `Promise<void>` (was `void`).
- All changes are the forward-compatibility contract for the Phase D cross-origin iframe transport. In-process resolution is still one microtask per call.
- `VaultProvider` in the React subpath now accepts `instance?: VaultClient` (was `instance?: AegisVault`). The narrower type was removed; the interface-typed parameter accepts both in-process and future iframe-host backends.

### Removed
- `@cyberdione/aegis-vault-web/react` no longer exports `VaultModal`. The reference React modal has been moved to `docs/examples/react-custom.tsx` as documentation-as-code. The library's React subpath is now hooks-only (`VaultProvider`, `useVault`, `useVaultState`). UI lives either in the new vanilla widget or in consumer code.

### Internal
- New file `packages/aegis-vault-web/src/types.ts` holds the `VaultClient` and `IdentityHandleClient` interfaces.
- New directory `packages/aegis-vault-web/src/widget/` contains the vanilla widget (`index.ts`, `modal.ts`, `state-machine.ts`, `styles.ts`).
- Rust crate unchanged. All 33 unit tests still pass.

### Naming
- Reminder: the term `anonymous` is deliberately absent from this codebase. See README §"Naming: avoiding `anonymous`".

## [0.1.0] — 2026-04-07

### Added
- Initial Rust crate `aegis-vault`:
  - Argon2id + HKDF + AES-256-GCM + HMAC-SHA256 primitives via RustCrypto
  - Ed25519 per-purpose key derivation via HKDF + domain-separated signing
  - Versioned meta and page blob formats with monotonic counters (sync-forward-compatible)
  - Wasm-bindgen API: `Vault::createNew`, `Vault::unlock`, `Vault::ephemeral`, `Vault::lock`
  - HSM-shaped `IdentityHandle` (no `seed()` accessor)
  - Page API: `pageGet`, `pageSet`, `pageDelete`, `pageEntries`, `pageEncrypt`, `pageLoad`
  - 33 native unit tests covering crypto round-trips, format encoding, identity derivation, page lifecycle, vault unlock, WebAuthn PRF, and purpose isolation
- Initial TS package `@cyberdione/aegis-vault-web`:
  - `AegisVault` wrapper with IDB persistence + locked/persistent state model
  - `loadVaultWasm()` lazy initialization
  - `BroadcastChannel('aegis-vault')` cross-tab coherence (notify-only in v0.1)
  - WebAuthn PRF helpers (`enrollWebAuthnPrf`, `assertWebAuthnPrf`)
- React subpackage `@cyberdione/aegis-vault-web/react`:
  - Headless `VaultProvider` + `useVault()` / `useVaultState()` hooks
  - Reference unstyled `VaultModal` component (consumers should build their own)
- README, THREATMODEL, LICENSE (Apache-2.0)

### Notes
- The term `anonymous` is deliberately absent from this codebase. See README §"Naming: avoiding `anonymous`" for the rationale.
- Phase B (Wanix worker isolation) is reserved behind the `wanix-worker` Cargo feature flag. Not implemented in v0.1.
