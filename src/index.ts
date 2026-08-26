/**
 * @cyberdione/aegis-vault-web — encrypted browser identity vault.
 *
 * Vanilla TypeScript core. Runs in any browser context — framework-free.
 * This is the canonical entry point; React / Vue / other framework adapters
 * live in sub-paths (`./react`, future `./vue`, etc.) and are built *on top*
 * of this module, not alongside it.
 *
 * Wraps the wasm-bindgen `Vault` core with IndexedDB persistence, locked /
 * persistent state tracking, BroadcastChannel tab-coherence, and async
 * wrapping per the forward-compatible cross-boundary contract (see
 * README §"Async API contract").
 *
 * The Rust core has no notion of "mode" or persistence. This shim is
 * responsible for:
 *   - reading/writing the meta blob and per-entry page records to IDB
 *     (v3 storage: one AEAD-sealed record per entry, addressed by blinded
 *     record id — see crates/aegis-vault/src/page.rs)
 *   - migrating legacy v2 whole-page blobs to v3 records on unlock
 *   - tracking `locked` and `persistent` boolean state
 *   - notifying other tabs when the vault state changes
 *   - wrapping synchronous wasm methods in async contracts so the iframe
 *     transport (Phase D) can be dropped in later without consumer churn
 *
 * The Rust core is responsible for all crypto and identity derivation.
 *
 * See README.md and THREATMODEL.md at the repo root for design rationale.
 */

import initWasm, {
  Vault as WasmVault,
  CapabilityBundle as WasmCapabilityBundle,
  IdentityHandle as WasmIdentityHandle,
} from '../pkg/aegis_vault.js';

import type {
  VaultClient,
  VaultState,
  VaultStateListener,
  IdentityHandleClient,
} from './types.js';

import {
  LEGACY_PAGE_KEY_PREFIX,
  entryRecordKey,
  entryRecordPageName,
  isEntryRecord,
  isLegacyPageRecord,
  legacyPageName,
} from './page-records.js';

export type {
  VaultClient,
  VaultState,
  VaultStateListener,
  IdentityHandleClient,
} from './types.js';

export { TypedPage, JsonCodec } from './typed-page.js';
export type { PageCodec } from './typed-page.js';

// ────────────────────────────────────────────────────────────────────────────
// IDB layer
// ────────────────────────────────────────────────────────────────────────────

const VAULT_DB = 'aegis-vault';
const VAULT_STORE = 'vault';
const META_KEY = 'meta-v1';
const CAPABILITY_KEY = 'capability-v1';

let _db: IDBDatabase | null = null;

function openDb(): Promise<IDBDatabase> {
  if (_db) return Promise.resolve(_db);
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(VAULT_DB, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(VAULT_STORE)) {
        db.createObjectStore(VAULT_STORE, { keyPath: 'key' });
      }
    };
    req.onsuccess = () => {
      _db = req.result;
      resolve(_db);
    };
    req.onerror = () => reject(new Error('Failed to open vault database'));
  });
}

interface IdbRecord {
  key: string;
  blob: Uint8Array;
}

async function idbGet(key: string): Promise<Uint8Array | null> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(VAULT_STORE, 'readonly');
    const req = tx.objectStore(VAULT_STORE).get(key);
    req.onsuccess = () => {
      const r = req.result as IdbRecord | undefined;
      resolve(r ? r.blob : null);
    };
    req.onerror = () => reject(req.error);
  });
}

async function idbPut(key: string, blob: Uint8Array): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(VAULT_STORE, 'readwrite');
    tx.objectStore(VAULT_STORE).put({ key, blob });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function idbGetAllRecords(): Promise<IdbRecord[]> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(VAULT_STORE, 'readonly');
    const req = tx.objectStore(VAULT_STORE).getAll();
    req.onsuccess = () => resolve(req.result as IdbRecord[]);
    req.onerror = () => reject(req.error);
  });
}

/**
 * Load every persisted page into the freshly unlocked wasm vault, migrating
 * legacy v2 whole-page blobs to v3 per-entry records.
 *
 * Order matters: v2 blobs load first, then v3 records override (a v3 record
 * is always at least as recent as the v2 baseline it migrated from). After a
 * v2 page loads, each entry is re-persisted as a `page-v3:` record and the
 * v2 blob is deleted — so the migration completes exactly once and is safe to
 * re-run after a crash (a half-migrated page simply migrates again; the v2
 * blob is deleted only after all its v3 records are written).
 *
 * Corrupted blobs/records are skipped silently so one bad record can never
 * block unlock.
 */
async function loadPagesAndMigrate(v: WasmVault): Promise<void> {
  const records = await idbGetAllRecords();
  const v2Pages: string[] = [];

  for (const r of records) {
    if (isLegacyPageRecord(r.key)) {
      const name = legacyPageName(r.key);
      try {
        v.pageLoad(name, r.blob);
        v2Pages.push(name);
      } catch (_e) {
        // corrupted v2 page blob — skip
      }
    }
  }
  for (const r of records) {
    if (isEntryRecord(r.key)) {
      const name = entryRecordPageName(r.key);
      if (name === null) continue; // malformed record key — skip
      try {
        v.pageLoadEntry(name, r.blob);
      } catch (_e) {
        // corrupted / inconsistent v3 record — skip
      }
    }
  }

  for (const name of v2Pages) {
    const entries = v.pageEntries(name) as Record<string, Uint8Array>;
    for (const key of Object.keys(entries)) {
      const id = v.pageEntryRecordId(name, key);
      const blob = v.pageEncryptEntry(name, key);
      await idbPut(entryRecordKey(name, id), blob);
    }
    await idbDelete(LEGACY_PAGE_KEY_PREFIX + name);
  }
}

async function idbDelete(key: string): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(VAULT_STORE, 'readwrite');
    tx.objectStore(VAULT_STORE).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function idbClear(): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(VAULT_STORE, 'readwrite');
    tx.objectStore(VAULT_STORE).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

// ────────────────────────────────────────────────────────────────────────────
// WASM init (idempotent, lazy)
// ────────────────────────────────────────────────────────────────────────────

let _wasmReady: Promise<void> | null = null;

/**
 * Initialize the wasm module. Idempotent — safe to call multiple times.
 * Consumers normally don't call this directly; `unlock` / `create` /
 * `startEphemeral` will trigger init on first use. (`exists()` only checks
 * IDB and intentionally does not init wasm.)
 *
 * @param wasmUrl Optional explicit URL for the `.wasm` binary. Pass this
 *   when the module is loaded as a bundled IIFE (where `import.meta.url`
 *   is unavailable) so wasm-bindgen can fetch the binary from the right path.
 */
export function loadVaultWasm(wasmUrl?: string | URL): Promise<void> {
  if (_wasmReady) return _wasmReady;
  _wasmReady = (async () => {
    await initWasm(wasmUrl);
  })();
  return _wasmReady;
}

// ────────────────────────────────────────────────────────────────────────────
// InProcessIdentityHandle — wraps the raw wasm IdentityHandle
// ────────────────────────────────────────────────────────────────────────────

/**
 * In-process implementation of `IdentityHandleClient`.
 *
 * Wraps the raw wasm-bindgen `IdentityHandle` with async method signatures
 * (for forward-compat with the iframe-host transport in Phase D) and caches
 * the 32-byte pubkey at construction so reading it is synchronous.
 */
class InProcessIdentityHandle implements IdentityHandleClient {
  readonly pubkey: Uint8Array;
  private inner: WasmIdentityHandle | null;

  constructor(inner: WasmIdentityHandle) {
    // Snapshot the pubkey synchronously at open time. The underlying wasm
    // handle owns the derived signing key; pubkey is derived deterministically
    // from the purpose + root seed and is stable for the lifetime of the key.
    this.pubkey = inner.pubkey();
    this.inner = inner;
  }

  /**
   * Sign canonical bytes under domain separation. Async per the forward-compat
   * contract; in-process resolution is one microtask.
   */
  async sign(canonicalBytes: Uint8Array): Promise<Uint8Array> {
    if (!this.inner) {
      throw new Error('IdentityHandle is closed');
    }
    return this.inner.sign(canonicalBytes);
  }

  /**
   * 1952-byte ML-DSA-65 (FIPS 204) public key for this purpose — the
   * post-quantum half of the hybrid pair, independent of the Ed25519
   * `pubkey`. The underlying ML-DSA keypair is materialized on first PQ use.
   */
  async pqPubkey(): Promise<Uint8Array> {
    if (!this.inner) {
      throw new Error('IdentityHandle is closed');
    }
    return this.inner.pqPubkey();
  }

  /**
   * Sign canonical bytes with the derived ML-DSA-65 key, returning a fixed
   * 3309-byte FIPS 204 signature (deterministic, no prehash). Async per the
   * forward-compat contract.
   */
  async pqSign(canonicalBytes: Uint8Array): Promise<Uint8Array> {
    if (!this.inner) {
      throw new Error('IdentityHandle is closed');
    }
    return this.inner.pqSign(canonicalBytes);
  }

  /**
   * Drop the handle, zeroizing the derived key. After close, the handle is
   * no longer usable. Async per the forward-compat contract.
   */
  async close(): Promise<void> {
    if (this.inner) {
      this.inner.close();
      this.inner = null;
    }
  }
}

// ────────────────────────────────────────────────────────────────────────────
// AegisVault — TS-side wrapper holding state + IDB glue
// ────────────────────────────────────────────────────────────────────────────

const TAB_SYNC_CHANNEL = 'aegis-vault';

/**
 * In-process implementation of `VaultClient`. Holds the wasm `Vault`
 * instance, manages IDB persistence, and broadcasts state changes to other
 * tabs via `BroadcastChannel`.
 *
 * Consumers normally use the `vault` singleton exported at the bottom of
 * this module. Apps that need multiple isolated vault instances (rare;
 * multi-vault is a v2 feature) can construct their own `AegisVault`.
 *
 * This class implements `VaultClient`, the transport-agnostic interface
 * that also has a cross-origin iframe backend in Phase D. Consumer code
 * should prefer the interface type for forward compatibility.
 */
export class AegisVault implements VaultClient {
  private inner: WasmVault | null = null;
  private _state: VaultState = { locked: true, persistent: false };
  private listeners = new Set<VaultStateListener>();
  private pageListeners = new Set<(name: string) => void>();
  private channel: BroadcastChannel | null = null;

  constructor() {
    if (typeof BroadcastChannel !== 'undefined') {
      this.channel = new BroadcastChannel(TAB_SYNC_CHANNEL);
      this.channel.addEventListener('message', (ev) => {
        // Cross-tab notification: another tab unlocked, locked, or wrote.
        // The generic state notify() is kept for backward compat; when the
        // message carries a page name, page listeners fire too.
        if (ev.data?.type === 'invalidate') {
          this.notify();
          if (typeof ev.data.page === 'string') {
            this.notifyPage(ev.data.page);
          }
        }
      });
    }
  }

  // ── State ─────────────────────────────────────────────────────────────────

  get state(): VaultState {
    return this._state;
  }

  get locked(): boolean {
    return this._state.locked;
  }

  get persistent(): boolean {
    return this._state.persistent;
  }

  /** Subscribe to state changes. Returns an unsubscribe function. */
  subscribe(listener: VaultStateListener): () => void {
    this.listeners.add(listener);
    listener(this._state);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private setState(next: VaultState): void {
    this._state = next;
    this.notify();
    this.broadcast();
  }

  private notify(): void {
    for (const l of this.listeners) {
      l(this._state);
    }
  }

  private notifyPage(name: string): void {
    for (const l of this.pageListeners) {
      l(name);
    }
  }

  private broadcast(page?: string): void {
    this.channel?.postMessage(page === undefined ? { type: 'invalidate' } : { type: 'invalidate', page });
  }

  /**
   * Subscribe to page changes. The listener fires with the page name after
   * a successful local `pageSet`/`pageDelete` — including ephemeral writes,
   * which skip IDB and the cross-tab broadcast — and when another tab
   * reports a change to that page. Returns an unsubscribe function.
   */
  onPageChanged(listener: (name: string) => void): () => void {
    this.pageListeners.add(listener);
    return () => {
      this.pageListeners.delete(listener);
    };
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────

  /**
   * True if a persistent vault exists in IDB. Checks only the IDB `meta-v1`
   * key — deliberately does NOT initialize the wasm module, so callers can
   * probe for an existing vault without paying the wasm startup cost.
   */
  async exists(): Promise<boolean> {
    const meta = await idbGet(META_KEY);
    return meta !== null;
  }

  /**
   * Create a new persistent vault. Generates a fresh root identity seed,
   * derives the meta key from passphrase + optional WebAuthn PRF, encrypts
   * the seed, and writes the meta blob to IDB.
   */
  async create(passphrase: string, prfOutput?: Uint8Array): Promise<void> {
    await loadVaultWasm();
    if (this.inner) {
      throw new Error('Vault is already unlocked; call lock() first');
    }
    const v = WasmVault.createNew(passphrase, prfOutput ?? null);
    const meta = v.metaBlob();
    await idbPut(META_KEY, meta);
    this.inner = v;
    this.setState({ locked: false, persistent: true });
  }

  async unlockWithCapability(token: Uint8Array): Promise<void> {
    await loadVaultWasm();
    if (this.inner) {
      throw new Error('Vault is already unlocked; call lock() first');
    }
    const meta = await idbGet(META_KEY);
    if (!meta) {
      throw new Error('No vault exists');
    }
    const blob = await idbGet(CAPABILITY_KEY);
    if (!blob) {
      throw new Error('No capability token stored');
    }
    const v = WasmVault.unlockWithCapability(token, blob, meta);
    this.inner = v;
    await loadPagesAndMigrate(v);
    this.setState({ locked: false, persistent: true });
  }

  async issueCapability(): Promise<Uint8Array> {
    if (!this.inner) {
      throw new Error('Vault is locked');
    }
    const bundle: WasmCapabilityBundle = this.inner.issueCapability();
    const token = new Uint8Array(bundle.token);
    const blob = new Uint8Array(bundle.blob);
    bundle.free();
    await idbPut(CAPABILITY_KEY, blob);
    return token;
  }

  /**
   * Unlock an existing persistent vault from its IDB-stored meta blob.
   * Throws if no vault exists, if the passphrase is wrong, or if WebAuthn
   * PRF mismatch. Errors are deliberately ambiguous to prevent oracles.
   */
  async unlock(passphrase: string, prfOutput?: Uint8Array): Promise<void> {
    await loadVaultWasm();
    if (this.inner) {
      throw new Error('Vault is already unlocked; call lock() first');
    }
    const meta = await idbGet(META_KEY);
    if (!meta) {
      throw new Error('No vault exists');
    }
    const v = WasmVault.unlock(meta, passphrase, prfOutput ?? null);
    this.inner = v;
    // Load all pages found in IDB — not just well-known ones. This supports
    // arbitrary page names (e.g. 'keys', 'cache') added by consumers.
    // Legacy v2 whole-page blobs are migrated to v3 per-entry records here;
    // corrupted records are skipped silently so one bad record can't block
    // unlock.
    await loadPagesAndMigrate(v);
    this.setState({ locked: false, persistent: true });
  }

  /**
   * Start an ephemeral session — fresh in-memory root seed, no IDB writes.
   * The Rust crate generates the seed; the TS shim records `persistent: false`
   * so subsequent `pageSet` writes don't touch IDB.
   *
   * **Deliberately not named `startAnonymous` to avoid the hyprstream
   * `Subject: anonymous` collision.** See README §"Naming: avoiding `anonymous`".
   */
  async startEphemeral(): Promise<void> {
    await loadVaultWasm();
    if (this.inner) {
      throw new Error('Vault is already unlocked; call lock() first');
    }
    this.inner = WasmVault.ephemeral();
    this.setState({ locked: false, persistent: false });
  }

  /**
   * Lock the vault: drop the wasm `Vault` (which zeroizes its secrets),
   * clear in-memory state, and return to the locked state.
   *
   * Synchronous — local zeroize only, no transport boundary crossing.
   * In the future iframe-host backend, lock will be a fire-and-forget
   * postMessage; callers that want to wait for the iframe to confirm
   * can listen for the subsequent `subscribe` callback.
   *
   * Does NOT delete the IDB-persisted vault. Call `delete()` for that.
   */
  lock(): void {
    if (this.inner) {
      this.inner.lock();
      this.inner = null;
    }
    idbDelete(CAPABILITY_KEY).catch(() => {});
    this.setState({ locked: true, persistent: false });
  }

  /**
   * Permanently delete the persistent vault from IDB. The user will need
   * to create a new vault on next unlock. Use `lock()` if you only want to
   * forget the in-memory state.
   */
  async delete(): Promise<void> {
    if (this.inner) {
      this.inner.lock();
      this.inner = null;
    }
    await idbClear();
    this.setState({ locked: true, persistent: false });
  }

  // ── Pages (async per the forward-compat contract) ────────────────────────

  /**
   * Look up a key in a page. Returns `null` for absent keys or unloaded
   * pages. Throws `Error('Vault is locked')` when locked — reads are
   * fail-closed, symmetric with writes. Async per the forward-compat
   * contract; in-process resolution is one microtask.
   */
  async pageGet(name: string, key: string): Promise<Uint8Array | null> {
    if (!this.inner) {
      throw new Error('Vault is locked');
    }
    return this.inner.pageGet(name, key) ?? null;
  }

  /**
   * All entries in a page as a null-prototype map (prototype-pollution
   * safe). Empty for absent / unloaded pages. Throws
   * `Error('Vault is locked')` when locked.
   */
  async pageEntries(name: string): Promise<Record<string, Uint8Array>> {
    if (!this.inner) {
      throw new Error('Vault is locked');
    }
    const raw = (this.inner.pageEntries(name) as Record<string, Uint8Array>) ?? {};
    // The wasm method returns a plain JS object; re-home it on a null
    // prototype so entry keys like '__proto__' can never collide with
    // Object.prototype members.
    return Object.assign(Object.create(null), raw);
  }

  /**
   * Names of all pages currently loaded in memory. Maximally blind
   * enumeration: sourced ONLY from the unlocked in-memory state — there is
   * no at-rest page index, and this discloses nothing beyond what an
   * unlocked caller could already read via `pageGet`/`pageEntries`.
   * Throws `Error('Vault is locked')` when locked.
   */
  async pages(): Promise<string[]> {
    if (!this.inner) {
      throw new Error('Vault is locked');
    }
    return this.inner.pageNames();
  }

  /**
   * Entry keys of a loaded page; empty array for an unknown page. Same
   * blinding rationale as `pages()`. Throws `Error('Vault is locked')`
   * when locked.
   */
  async pageKeys(name: string): Promise<string[]> {
    if (!this.inner) {
      throw new Error('Vault is locked');
    }
    return this.inner.pageKeys(name);
  }

  async pageSet(name: string, key: string, value: Uint8Array): Promise<void> {
    if (!this.inner) {
      throw new Error('Vault is locked');
    }
    this.inner.pageSet(name, key, value);
    if (this._state.persistent) {
      // Per-entry persistence (v3): only this entry is re-encrypted and only
      // its own IDB record is written — the rest of the page is untouched, so
      // a stale session can clobber at most the entries it actually wrote.
      const id = this.inner.pageEntryRecordId(name, key);
      const blob = this.inner.pageEncryptEntry(name, key);
      await idbPut(entryRecordKey(name, id), blob);
      this.broadcast(name);
    }
    // Ephemeral writes skip IDB and the cross-tab broadcast, but local
    // listeners still fire — the in-memory page did change.
    this.notifyPage(name);
  }

  /**
   * Delete a key from a page. Resolves `true` if an entry was actually
   * removed, `false` for a no-op delete. Throws `Error('Vault is locked')`
   * when locked.
   */
  async pageDelete(name: string, key: string): Promise<boolean> {
    if (!this.inner) {
      throw new Error('Vault is locked');
    }
    // Fail-closed symmetry with pageSet: the core reports whether an
    // in-memory entry was actually removed, and only then do we delete the
    // persisted record — a session can never delete the record of an entry
    // it never loaded. Deleting a key that was never set is a silent no-op.
    const removed = this.inner.pageDelete(name, key);
    if (removed) {
      if (this._state.persistent) {
        const id = this.inner.pageEntryRecordId(name, key);
        await idbDelete(entryRecordKey(name, id));
        this.broadcast(name);
      }
      this.notifyPage(name);
    }
    return removed;
  }

  // ── Identity ──────────────────────────────────────────────────────────────

  /**
   * Open an identity for a stable purpose label. Returns an opaque
   * `IdentityHandleClient` whose `sign()` and `pubkey` proxy to a derived
   * per-purpose Ed25519 key inside wasm linear memory.
   *
   * The seed never crosses into JS. The handle holds a reference to its
   * own derived signing key (a 32-byte HKDF expansion of the root seed
   * with a purpose-specific info string).
   *
   * Async per the forward-compat contract; in-process resolution is one
   * microtask. In the future iframe-host backend, this call round-trips a
   * postMessage so the iframe can derive + register the handle.
   */
  async identityOpen(purpose: string): Promise<IdentityHandleClient> {
    if (!this.inner) {
      throw new Error('Vault is locked');
    }
    return new InProcessIdentityHandle(this.inner.identityOpen(purpose));
  }
}

/**
 * Pages this vault pre-loads automatically on unlock. Consumers can store
 * data in any page name the Rust crate accepts (non-empty, ≤255 UTF-8 bytes).
 * In practice the shim loads EVERY persisted page at unlock time (see
 * `loadPagesAndMigrate`), so the well-known list is documentation of the
 * conventional names, not a load allowlist.
 */
export const WELL_KNOWN_PAGES = ['hosts', 'auth', 'llm', 'prefs'] as const;

export type WellKnownPage = (typeof WELL_KNOWN_PAGES)[number];

/** Purpose label for the device identity key used in ephemeral device enrollment. */
export const DEVICE_PURPOSE = 'cyberdione-device-v1';

/**
 * Singleton instance for apps that want one global vault. The default vault
 * used by `@cyberdione/aegis-vault-web/widget` and `@cyberdione/aegis-vault-web/react`.
 *
 * Apps that need multiple isolated vault instances (rare; multi-vault is a
 * v2 feature) can construct their own `AegisVault` directly.
 */
export const vault: VaultClient = new AegisVault();

// Re-export for convenience
export { WELL_KNOWN_PAGES as PAGES };
