/**
 * Transport-agnostic client interfaces.
 *
 * Defines the contract that both the in-process backend (v0.1+, this package)
 * and the future cross-origin iframe-host backend (v1.0, Phase D) implement.
 *
 * **All cross-boundary operations are async from day one**, even when the
 * in-process backend resolves synchronously underneath. This is the design
 * contract that lets us swap the transport to a postMessage RPC layer later
 * without breaking any consumer code. See README §"Async API contract".
 *
 * Consumer code should import `VaultClient` from here rather than referring
 * to the concrete `AegisVault` class — staying interface-typed keeps the
 * upgrade to the iframe transport a one-line import change.
 */

/**
 * Observable state. Two independent booleans, no enum.
 *
 * - `locked: true`  — no in-memory vault. UI should show an unlock modal.
 * - `locked: false, persistent: true`  — persistent vault, writes survive reload.
 * - `locked: false, persistent: false` — ephemeral vault, writes lost on reload.
 *
 * The fourth combination is impossible. See README §"Persistence model".
 */
export interface VaultState {
  locked: boolean;
  persistent: boolean;
}

/** Listener type for `subscribe`. */
export type VaultStateListener = (state: VaultState) => void;

/**
 * The top-level vault client interface. Implemented by:
 *   - `AegisVault` (in-process wasm-bindgen backend, v0.1+)
 *   - `IframeHostVaultClient` (cross-origin iframe backend, Phase D, future)
 *
 * All cross-boundary methods are async. Consumer code should `await` them
 * regardless of which backend is in use.
 */
export interface VaultClient {
  // ── Observable state (sync — local mirror of the backend state) ───────────
  readonly state: VaultState;
  readonly locked: boolean;
  readonly persistent: boolean;
  subscribe(listener: VaultStateListener): () => void;

  // ── Lifecycle (async — may cross a transport boundary) ────────────────────
  exists(): Promise<boolean>;
  create(passphrase: string, prfOutput?: Uint8Array): Promise<void>;
  unlock(passphrase: string, prfOutput?: Uint8Array): Promise<void>;
  /**
   * Unlock from a session capability token previously returned by `issueCapability`.
   * Does not require the passphrase. Throws if no capability blob is stored in IDB.
   */
  unlockWithCapability(token: Uint8Array): Promise<void>;
  /**
   * Issue a session capability token. The vault must be unlocked. Stores the
   * encrypted blob in IDB and returns the 32-byte token — store it in
   * sessionStorage. On `lock()`, the IDB blob is deleted automatically.
   */
  issueCapability(): Promise<Uint8Array>;
  startEphemeral(): Promise<void>;
  /** Lock is synchronous — local zeroize, fire-and-forget in iframe mode. */
  lock(): void;
  delete(): Promise<void>;

  // ── Pages (async — RTT in iframe mode, microtask in process mode) ────────
  /**
   * Look up a key in a page. Returns `null` for absent keys or unloaded
   * pages. Throws `Error('Vault is locked')` when locked.
   */
  pageGet(name: string, key: string): Promise<Uint8Array | null>;
  /** Set a key in a page. Throws `Error('Vault is locked')` when locked. */
  pageSet(name: string, key: string, value: Uint8Array): Promise<void>;
  /**
   * Delete a key from a page. Resolves `true` if an entry was actually
   * removed, `false` for a no-op delete. Throws `Error('Vault is locked')`
   * when locked.
   */
  pageDelete(name: string, key: string): Promise<boolean>;
  /**
   * All entries in a page as a null-prototype map (prototype-pollution safe).
   * Empty for absent / unloaded pages. Throws `Error('Vault is locked')`
   * when locked.
   */
  pageEntries(name: string): Promise<Record<string, Uint8Array>>;
  /**
   * Names of all pages currently loaded in memory. Maximally blind
   * enumeration: sourced ONLY from the unlocked in-memory state — there is
   * no at-rest page index, and this discloses nothing beyond what an
   * unlocked caller could already read via `pageGet`/`pageEntries`.
   * Throws `Error('Vault is locked')` when locked.
   */
  pages(): Promise<string[]>;
  /**
   * Entry keys of a loaded page; empty array for an unknown page. Same
   * blinding rationale as `pages()` — in-memory only, no new at-rest
   * disclosure. Throws `Error('Vault is locked')` when locked.
   */
  pageKeys(name: string): Promise<string[]>;
  /**
   * Subscribe to page changes. The listener fires with the page name after
   * a successful local `pageSet`/`pageDelete` (including ephemeral writes)
   * and when another tab reports a change to that page. Returns an
   * unsubscribe function.
   */
  onPageChanged(listener: (name: string) => void): () => void;

  // ── Identity ──────────────────────────────────────────────────────────────
  identityOpen(purpose: string): Promise<IdentityHandleClient>;
}

/**
 * Opaque handle to a per-purpose identity: a classical Ed25519 key plus an
 * ML-DSA-65 post-quantum key, both derived from the same vault seed.
 *
 * `pubkey` is cached at open time (returned as part of the open response in
 * the iframe case) so it's synchronously available — no per-call RTT for
 * reading the public key. `sign` and `close` are async to accommodate the
 * iframe transport.
 *
 * The post-quantum accessors (`pqPubkey`, `pqSign`) surface the ML-DSA-65
 * half of the hybrid pair so a consumer can supply hyprstream's `pq_pubkey`
 * and `pq_sign_fn`. They are optional: a consumer that never calls them is
 * entirely unaffected (the ML-DSA keygen never runs).
 */
export interface IdentityHandleClient {
  /** 32-byte Ed25519 public key for this purpose. Cached, always present. */
  readonly pubkey: Uint8Array;

  /**
   * Sign canonical bytes with the derived per-purpose Ed25519 key.
   *
   * The signature is raw Ed25519 over `canonicalBytes` — no prehash;
   * verifiers check `Ed25519(pubkey, canonicalBytes)` directly. A signature
   * produced for purpose A does not verify under purpose B's pubkey
   * (different derived keys). Within a purpose, message-level domain
   * separation is the caller's responsibility: frame or tag the bytes
   * before signing.
   *
   * Ed25519 signatures are malleable under non-strict verification; never
   * use signature bytes as a unique identifier or dedup key — key off the
   * signed message (and signer pubkey) instead.
   */
  sign(canonicalBytes: Uint8Array): Promise<Uint8Array>;

  /**
   * 1952-byte ML-DSA-65 (FIPS 204) public key for this purpose, derived
   * under its own algorithm label and cryptographically independent of the
   * Ed25519 `pubkey`. Supply this as the post-quantum half of a hybrid
   * signer pair (e.g. hyprstream's `pq_pubkey`). Materialized on first call.
   *
   * Optional on the interface so external implementers (custom transports,
   * test doubles, the future iframe-host shim) that do not carry the PQ leg
   * still satisfy it; the in-process backend always provides it.
   */
  pqPubkey?(): Promise<Uint8Array>;

  /**
   * Sign canonical bytes with the derived per-purpose ML-DSA-65 key.
   *
   * Returns a fixed 3309-byte FIPS 204 signature (deterministic, empty
   * context, no prehash); verifiers check `ML-DSA-65(pqPubkey,
   * canonicalBytes)` directly. Within a purpose, message-level domain
   * separation is the caller's responsibility: frame or tag the bytes
   * before signing.
   *
   * Optional for the same reason as `pqPubkey` — see that accessor's note.
   */
  pqSign?(canonicalBytes: Uint8Array): Promise<Uint8Array>;

  /** Release the handle. After close, further sign()/pubkey access is undefined. */
  close(): Promise<void>;
}
