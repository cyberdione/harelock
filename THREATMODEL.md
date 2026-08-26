# Aegis-vault threat model (v0.4)

This document describes what aegis-vault is designed to protect against, what it explicitly does not, and the trade-offs we accept. **Read it before deploying.** A vault library that misrepresents its threat model is worse than no vault at all.

## Who this vault protects

The threat model is calibrated to the vault's two primary consumers, which sit at very different points on the risk spectrum:

- **The Onion Shell** — a wasm Tor stack (arti + Snowflake WebRTC transport) for the Wanix plan9 OS. The vault holds keys whose compromise deanonymizes a user. This is the **high-adversary profile**: assume targeted attackers, device seizure, and forensic disk analysis. Deployments in this profile must take the strictest options this document describes — in particular they must **not** use session capabilities (see below) and should treat the Phase B/D isolation work as a prerequisite for production, not an upgrade.
- **The hyprstream web GUI** — a browser-local key manager for PQ/T (post-quantum/traditional) keys used against hyprstream services. This is the **key-manager profile**: long-lived signing identities whose value grows over time, which drives the harvest-now-decrypt-later considerations in the post-quantum section below.

When a protection below is conditional, the Onion Shell profile takes the conservative branch.

## Assumptions

The vault is deployed in a modern browser (Chrome / Firefox / Safari current). We assume:

- The browser's WebCrypto, IndexedDB, and `crypto.getRandomValues` implementations are not actively malicious. (If they are, no browser-side vault can save you.)
- The TLS connection delivering the vault wasm and the host page is not under attacker MitM. SRI on the wasm artifact is the right mitigation against compromised CDN; that lives at the consumer level, not in this package.
- The user's passphrase is reasonably strong. Argon2id at our parameters tolerates moderate entropy but is not a substitute for a passphrase generator.
- The host page is not currently executing attacker JavaScript. Once an attacker has post-unlock JS execution in the same origin, no in-process vault can stop them; see "Not protected against" below.

## Protected against

### Passive disk capture
A device that is later stolen, imaged, or seized: the IndexedDB blobs are AES-256-GCM ciphertext keyed under an Argon2id-derived master key (memory cost m=19 MiB, time cost t=2). An offline brute-force is bottlenecked by Argon2id, which is the entire point of choosing it. Even with a strong adversary GPU farm, weak passphrases will fall first; strong passphrases (24+ random chars) remain infeasible.

**Conditional:** this guarantee holds unconditionally only when no session capability is outstanding. See "Session capabilities" below — an issued capability places a token in sessionStorage, which mainstream browsers persist to disk for session restore, and the paired blob in IDB; a seized device with a restorable session then contains both halves, recoverable offline with no Argon2id cost. Onion Shell-profile deployments must not issue capabilities.

### Plaintext localStorage extraction
The legacy attack surface this vault is designed to replace. Refresh tokens, OAuth client IDs, host configurations, and LLM API keys move from `localStorage` (synchronous, indexable, accessible to any same-origin script) to encrypted IDB blobs that are useless without the passphrase. This is the largest single security improvement v0.1 delivers.

### Content-script extension exfiltration
A malicious browser extension with content-script access to the origin can read `localStorage` directly via `window.localStorage`. After migration to aegis-vault, the same extension can only read encrypted IDB blobs — useless without the passphrase. The extension can still observe vault operations *while the user is unlocked* (see "Not protected against") but cannot recover state from before extension installation, and cannot persist stolen state past a page reload.

### Cross-site scripting that lands in dormant pages
An XSS payload that fires on a page where the user has not unlocked the vault sees no in-memory state. The vault is locked by default at every page load, and — **as long as the consumer has not issued a session capability** — there is no "auto-unlock" surface: the XSS is reduced to a denial-of-service.

An outstanding session capability changes this: the XSS can read the token from sessionStorage and the blob from IDB and reconstitute the root seed. The capability feature is strictly opt-in per unlock; consumers choose per deployment whether the reload-convenience is worth re-opening this class. See "Session capabilities" below.

### Server impersonation by signer pubkey
With a stable per-purpose Ed25519 identity, the server can audit, rate-limit, and assign capabilities by `signerPubkey`. Today's per-session-random keys defeat all of these. After aegis-vault, the same browser produces the same pubkey across reloads, enabling honest server-side identity binding.

### Cross-protocol signature confusion (cross-purpose)
Domain separation lives in **key derivation**, not in the signed message: each purpose derives an independent Ed25519 key via `HKDF-SHA256(salt = "aegis-identity-hkdf-v1", ikm = root_seed, info = "ed25519\0" || purpose)`. Signatures are raw Ed25519 over the caller's canonical bytes (no prehash — matching standard `verify` semantics on the server side). A signing oracle for purpose A cannot produce a signature that verifies under purpose B's pubkey, even with byte-identical input, because the keys are cryptographically independent.

Two boundaries the derivation enforces beyond that:
- **Identity keys are structurally disjoint from storage keys.** The identity salt is used by nothing else in the vault, so no purpose string — however crafted — can derive a key related to a page/meta/capability key. Purposes containing NUL or beginning with the reserved `aegis-` prefix are additionally rejected at the boundary.
- **Within a single purpose**, message-level domain separation is the **caller's responsibility**: if two protocols consume signatures under the same purpose, the caller must frame or tag the signed bytes (and should prefer distinct purposes instead). The vault intentionally does not invent a message framing of its own — that produced the non-standard prehash this document previously described, which broke interop with standard Ed25519 verifiers.

### AEAD tampering
All ciphertext (root seed, every page entry) is AES-256-GCM. Since storage format v3, each entry is an independent record whose AAD binds (page name, blinded entry id, per-entry counter); the entry key itself lives inside the ciphertext, and a post-decrypt check verifies it hashes to the record's blinded id. Any bit flip in a stored record — header byte, entry id, IV, ciphertext, tag — fails decryption, and a record replayed under a different entry id or page fails the same way. There is no plaintext recovery path that bypasses authentication.

Rollback granularity is per entry: an attacker who can write IDB can revert one entry to an older valid record, but cannot use that entry's record to affect any other entry or page. Counters are bound per record as a sync vector; enforcement of counter monotonicity across sessions (high-water tracking) is a future sync-layer concern, not yet implemented.

The enumeration APIs (`pages()`, `pageKeys(name)`) are maximally blind: they serve only the unlocked in-memory state, create no at-rest index or other artifact, and introduce no new at-rest disclosure. An attacker holding only IDB contents learns nothing from their existence; an unlocked in-process caller gains no capability beyond what `pageGet`/`pageEntries` already provide. Page names remain plaintext in IDB record keys, exactly as before — the storage format is unchanged.

### WebAuthn-PRF as a hardware second factor
When enrolled, the vault requires *both* the passphrase *and* the hardware authenticator's PRF output to derive the meta key. Losing the hardware token (or the passphrase) makes the vault unrecoverable. There is no recovery code in v0.1; this is by design and disclosed in the README.

## Session capabilities (opt-in auto-unlock — read before using)

`issueCapability()` / `unlockWithCapability(token)` (v0.4) let a page re-unlock after reload without re-prompting for the passphrase. Mechanics: on an unlocked vault, the caller requests a capability; the vault generates a fresh 32-byte CSPRNG token, wraps the root seed under `HKDF(token, "aegis-capability-v1")` with AAD `aegis-root-seed-capability-v1`, stores the ciphertext blob in IDB, and returns the token for the caller to hold (typically sessionStorage). `lock()` deletes the blob.

What this **costs**, stated plainly:

- **The "no auto-unlock surface" guarantee no longer holds while a capability is outstanding.** Token (sessionStorage) and blob (IDB) are both same-origin readable; an XSS payload firing on a dormant page recovers the full root seed. "Neither half alone recovers the vault" is true but both halves sit behind one origin boundary.
- **The passive-disk-capture guarantee is weakened.** Browsers persist sessionStorage to disk for session restore (Chrome's Session Storage leveldb, Firefox's sessionstore). A seized device with a restorable session contains both halves — recoverable offline with no Argon2id cost.
- Revocation is currently best-effort (`lock()`'s IDB delete is not awaited) and blobs carry no TTL; both are tracked hardening items.

Deployment guidance:

| Profile | Guidance |
|---|---|
| Onion Shell / anonymity-critical keys | **Never issue capabilities.** The convenience is not worth a root-seed recovery path; require the passphrase (+PRF) on every load. |
| Key-manager (hyprstream GUI) | Acceptable per deployment policy for short-lived sessions; prefer WebAuthn-PRF re-unlock where available, keep sessions short, and call `lock()` on sign-out paths. |

The structural mitigation is the Phase D cross-origin iframe: capabilities issued *inside* the vault origin are unreachable from host-page XSS.

## Post-quantum posture (PQ/T hybrid direction)

The vault's at-rest and KDF surfaces are already post-quantum safe: AES-256-GCM, HKDF-SHA256, HMAC-SHA256, and Argon2id are symmetric-strength primitives (Grover-bounded, 256-bit keys). Nothing stored on disk becomes retroactively decryptable by a quantum adversary.

The quantum-exposed surfaces are the asymmetric ones:

- **Per-purpose Ed25519 signing identities.** Signatures made today are forgeable by a future CRQC-holder; long-lived identity bindings (the key-manager profile) are where this matters. Direction: **PQ/T hybrid per-purpose slots** — Ed25519 **and** ML-DSA-65 (FIPS 204) derived independently for the same purpose, dual-signed, with verifier policy deciding enforcement per identity (conservative hybrid: classical floor, PQ enforced where the peer is known-capable — never silent downgrade for an identity that has advertised PQ). The v0.4 derivation is already algorithm-agile for this: the algorithm label is bound into the HKDF info (`"ed25519\0" || purpose` for the classical leg, `"ml-dsa-65\0" || purpose` for the hybrid leg), so adding ML-DSA changes no existing keys. As of v0.5 the ML-DSA-65 leg is implemented and exposed (`pqPubkey`/`pqSign`); the PQ private key is derived from the same vault seed and never leaves Rust, with the same `close()`-driven wipe as the classical key.
- **The reserved X25519 ECDH slot** (capability export / vault transfer, not yet exposed). When it ships it must ship hybrid from day one: ML-KEM-768 + X25519 KEM combination, never bare X25519 — export blobs are exactly the harvest-now-decrypt-later artifact.

The vault deliberately does **not** copy another project's derivation constants or key-management conventions (it interoperates at the signature/pubkey level, not the derivation level); its PQ mechanisms follow the IETF PQUIP-tracked hybrid guidance rather than any single consumer's scheme.

> **PQ leg implementation posture.** The ML-DSA-65 leg uses the `ml-dsa` crate (pure-Rust FIPS 204). That implementation **has never been independently audited** (per its upstream README); no audited pure-Rust FIPS-204 ML-DSA implementation exists at this writing. Shipping it is a deliberate decision to close the hybrid-RPC dependency now rather than wait for an audited implementation, accepting the implementation-risk surface in exchange for the PQ signature being present at all. The crate is pinned (`=0.1.1`) and `Cargo.lock` is committed so the exact dependency graph is reproducible per build of the shipped WASM; a `cargo-deny` CI job guards advisories. This is a known, written-down posture — not a silent inheritance. The classical Ed25519 leg remains the verification floor for any identity that has not advertised PQ capability, so an ML-DSA implementation defect alone cannot forge a signature against a classical-only verifier.

## Not protected against

### Post-unlock in-process JavaScript
**This is the most important caveat.** Once the user has unlocked the vault, an attacker who achieves JavaScript execution in the same origin can:

1. Call `await vault.identityOpen('hyprstream-rpc-envelope-v1').then(h => h.sign(arbitrary_bytes))` and obtain a valid signature for whatever bytes they choose. Domain separation prevents *cross*-purpose forgery, but the attacker can still forge for the same purpose.
2. Read pages via `await vault.pageEntries('auth')` and recover refresh tokens.
3. Hold references to `IdentityHandleClient` objects across `vault.lock()` calls.
4. **Bypass the Web Component widget entirely.** Shadow DOM is encapsulation, not isolation (see next section).

The vault is **not** a hardware security module and cannot stop in-process attackers. **Phase D (cross-origin iframe deployment)** is the architecture that closes this path structurally: when the vault is served from a separate origin (e.g. `vault.cyberdione.io`) and embedded as an iframe, the same-origin policy enforces a real JavaScript isolation boundary. Phase B (Wanix worker isolation) complements that by closing in-origin leakage as well. Both are future work. v0.2 is a substantial improvement over the localStorage status quo but does not claim to defend against compromised same-origin JavaScript when deployed in-process.

### Widget shadow DOM is NOT a security boundary
The `<aegis-vault-modal>` Web Component uses an open shadow root for style encapsulation, event scoping, and framework agnosticism. **Closed shadow DOM is also not a security boundary** and we deliberately use open mode because closed adds no real security and breaks accessibility tooling.

Same-origin JavaScript trivially bypasses shadow DOM in several routine ways:

- Override `Element.prototype.attachShadow` before the widget loads; capture every shadow root the widget creates.
- Override `EventTarget.prototype.addEventListener` to wrap and log every keystroke handler.
- Listen on `document` with `{ capture: true }` for keyboard events that propagate through the shadow boundary during the capture phase.
- Patch `crypto.subtle`, `IndexedDB.open`, or any global the widget calls into.

**Treat the widget as a convenience and trust upgrade, not an isolation primitive.** Its real benefits are: style isolation from the host page's CSS, a framework-agnostic drop-in component, and a single trusted reference UI that consumers don't have to re-implement. If you need isolation against same-origin JavaScript, use the cross-origin iframe deployment (Phase D).

### Memory dumping the WebAssembly linear memory
The seed is held in `Zeroizing<[u8; 32]>` inside the wasm module's linear memory. Anything with `wasm.memory.buffer.subarray(...)` access can read it raw. In the in-process binding, the wasm memory buffer is accessible from any same-origin JS — see the previous point. Phase B's process boundary is the structural fix.

### Side channels (timing, cache, memory access patterns)
The underlying RustCrypto primitives are constant-time-ish on native, but the WebAssembly JIT does not guarantee constant-time execution. Browser-level mitigations (SharedArrayBuffer cross-origin isolation, JIT spraying defenses) help but are not enough for high-value targets. We do not claim defense against motivated side-channel attackers.

### Tampering with the vault wasm itself
A compromised CDN or build pipeline that ships a malicious wasm module can do anything. The mitigation is Subresource Integrity (SRI) on the wasm asset, applied at the consumer level, plus reproducible builds against the signed release tag (see "Supply chain and distribution"). SRI is out of scope for this package.

### Coerced unlock by the user themselves
If the user is under duress and types their passphrase, the vault unlocks. Plausible deniability features (ephemeral mode, hidden vaults) are not in v0.1.

### Cross-device sync
v0.1 is single-browser. Two devices each maintain their own vault. The blob format is forward-compatible (versioned, monotonic counters) for a future sync layer, but no transport ships in v0.1.

### Backups / recovery
None. Lost passphrase = lost vault. Documented in the README; consumers should warn users at create time.

### Multiple vaults per browser (work / personal split)
v0.1 supports one vault per origin. Multi-vault is a v2 feature.

### Per-operation user presence (WebAuthn touch on every signature)
WebAuthn PRF is used at *unlock* time only. Each individual `sign()` call does not require a fresh authenticator touch. A future release may add per-slot policies that gate operations on a fresh assertion.

## Deployment options and the threat model upgrade path

v0.2 ships the in-process wasm-bindgen backend. Two future deployment options give stronger properties without changing the consumer-facing API:

### Phase D — Cross-origin iframe
Serve the aegis-vault wasm + unlock widget at a separate origin (e.g. `vault.cyberdione.io`) and embed it in the host page as an `<iframe>`. The parent page cannot:
- Read keystrokes typed into the vault's passphrase input
- Inspect the DOM of the iframe
- Run JavaScript in the iframe's realm
- Override prototypes or intercept `crypto.subtle` calls inside the iframe
- Access the vault's IndexedDB partition (it's partitioned per origin)

Communication happens over `postMessage`, so every `handle.sign(bytes)` call is an RPC round-trip. The host page sees only `{ signature }` results, never key material. **This is the same architecture Stripe Elements, Plaid Link, Google Sign-In, and PayPal credential prompts use for exactly this reason.**

Phase D requires a deployment change (a new origin) but no API change. Consumer code written against `VaultClient` today will work unchanged — only the import line changes from `@cyberdione/harelock` to `@cyberdione/harelock/iframe-host`.

### Phase B — Wanix worker isolation
Run the vault Rust core as a WASI binary inside a Wanix worker process. Even within a single origin, the main thread and the vault have separate WebAssembly linear memories. `Phase B + Phase D` combined is the strongest deployment: a cross-origin iframe containing a Wanix worker, isolated at both boundaries.

### What each phase closes

| Attack class                                | v0.2 (in-process) | Phase D (iframe) | Phase B (wanix) | B + D |
|---|---|---|---|---|
| Disk capture at rest                        | ✅ protected        | ✅                | ✅              | ✅     |
| localStorage scraping                       | ✅ protected        | ✅                | ✅              | ✅     |
| Cross-protocol forgery                      | ✅ protected        | ✅                | ✅              | ✅     |
| Post-unlock JS in host page                 | ❌ not protected    | ✅ protected       | partial         | ✅     |
| Post-unlock JS in vault origin              | ❌ not protected    | ❌ not protected   | ✅ protected    | ✅     |
| WebAssembly memory dump by same-origin JS   | ❌ not protected    | ✅ protected       | ✅ protected    | ✅     |

The jump from v0.2 to Phase D is the most valuable single upgrade because it closes the entire "post-unlock JS in host page" class. Phase D is a deployment-configuration change with zero Rust changes and zero consumer API changes; Phase B requires Wanix runtime integration and is the harder prerequisite.

## Cryptographic parameters

For audit and external review, here are the locked v0.4 parameters:

| Primitive | Algorithm | Parameters |
|---|---|---|
| KDF | Argon2id (RFC 9106) | m = 19,456 KiB, t = 2, p = 1, output = 32 bytes |
| Master/page key derivation | HKDF-SHA256 (RFC 5869) | salt = none (extract-then-expand from already-uniform IKM); info = `"aegis-page-key-v1\0" \|\| page_name` etc. |
| Identity key derivation | HKDF-SHA256 (RFC 5869) | salt = `"aegis-identity-hkdf-v1"`; info = `"ed25519\0" \|\| purpose`; purpose: non-empty, ≤255 bytes, no NUL, `aegis-` prefix reserved |
| Capability wrap (v0.4) | HKDF-SHA256 → AES-256-GCM | 32-byte CSPRNG token as IKM, info `"aegis-capability-v1"`, AAD `"aegis-root-seed-capability-v1"` |
| Symmetric AEAD | AES-256-GCM | 96-bit IV (random per write), 128-bit tag |
| MAC (passphrase × WebAuthn combine) | HMAC-SHA256 | RFC 2104 |
| Signature | Ed25519 (RFC 8032) | dalek implementation, raw signing over canonical bytes (no prehash) |
| Signature (hybrid PQ leg) | ML-DSA-65 (FIPS 204) + Ed25519 dual-sign | derives under `"ml-dsa-65\0" \|\| purpose`; deterministic signing, empty context; unaudited `ml-dsa` impl — see PQ posture note |
| ECDH (reserved, not exposed) | X25519 — must ship hybrid with ML-KEM-768 (FIPS 203) | dalek implementation |
| RNG | `crypto.getRandomValues` via `getrandom` crate | platform browser RNG |

KDF parameters are deliberately tuned to take ~500ms-1s on a midrange laptop in browser WASM, matching the Onion Shell vault tuning. Faster parameters reduce per-guess cost; slower parameters annoy users. v0.2 may make this user-configurable at create time.

## Audit status

**Unaudited.** v0.1 is a clean-room implementation against well-known primitives from the RustCrypto and dalek-cryptography ecosystems. It has no third-party security audit. Production deployment in adversarial environments should commission an audit first.

## Supply chain and distribution

The npm package `@cyberdione/harelock` is **prebuilt**: compiled JS
(`dist/`) and wasm-bindgen output (`pkg/`) are included in the published
tarball, so a consumer's `npm install` never compiles Rust or runs `wasm-pack`,
`capnproto`, or `tsc`. There is no `prepare`/install lifecycle hook. This
shrinks the install-time attack surface to npm itself and the bytes in the
tarball, rather than the consumer's native toolchain.

**Publishing is an owner-local, interactive act.** Releases are published by a
maintainer from their own machine via `scripts/release.sh` — a release gate
that requires a clean tree, requires (for `latest`) a maintainer-signed
`vX.Y.Z` tag whose version matches `package.json` exactly (verified with
`git tag -v`, fail closed), runs the full build → test → smoke → pack →
publish-dry-run chain, and only then asks for interactive confirmation. npm
itself handles OTP/2FA interactively against the maintainer's existing
`npm login` session.

> **CI-vendor OIDC / trusted publishing was evaluated and deliberately
> rejected.** There is no OIDC token exchange, no `--provenance`, and no npm
> token (`NPM_TOKEN`/`NODE_AUTH_TOKEN`) anywhere in this project. Hosted CI
> runners are not trusted with npm publish authority: a CI compromise must
> never be able to mutate the npm registry. The trade-off accepted: no
> Sigstore provenance attestations; verifiability instead comes from signed
> tags + reproducible rebuilds compared against the byte-level manifest below.

The **GitLab package registry lane** is the one deliberate CI publish path
(`publish:gitlab-registry` in `.gitlab-ci.yml`): it authenticates with the
per-job, short-lived `CI_JOB_TOKEN` only — no stored credential exists — and
is fail-closed pinned to an operator-registered trusted self-hosted runner
(tag `fleet-publisher`), manual-only, tag-only. Until the operator registers
such a runner the job can never start; it must never land on a shared runner.
All other CI jobs are **verify-only** and may run anywhere.

Integrity and distribution controls (defense in depth):

- **`dist/integrity.json`** — a SHA-256 manifest of **every shipped file except
  the manifest itself** (including `package.json` and `LICENSE`), shipped in the
  tarball and verifiable out-of-band. The verifier (`scripts/verify-integrity.mjs`)
  fails on any missing, unexpected, or mismatched payload file.
- **Signed tags + reproducible rebuild** — production releases are published
  only from a signed `vX.Y.Z` tag; anyone can check out the tag, rebuild, and
  confirm `dist/integrity.json`'s `summary.rootSha256` matches the published
  tarball's (see README "Verifying a release").
- **`prepack` fail-closed** — publish refuses to produce a tarball unless the
  prebuilt artifacts and integrity manifest are present.
- **No `latest` yet.** There is no production release. A future `latest` will
  carry immutable semver from a separately reviewed, signed `vX.Y.Z` tag (npm
  forbids republishing a version); until then, pre-release consumption is via
  `npm pack` tarballs or git refs, for integration only.

This is a distribution-policy control, not a cryptographic guarantee of the
wasm itself — consumers still ultimately trust the registry, the maintainer's
machine, and the published bytes (see [Audit status](#audit-status)).

## Reporting vulnerabilities

Email security@cyberdione.io (or open a private security advisory on the GitHub repository). Do not file public issues for security bugs.
