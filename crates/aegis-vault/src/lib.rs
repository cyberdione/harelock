//! aegis-vault — encrypted browser identity vault.
//!
//! Browser-side secret store with passphrase + optional WebAuthn-PRF unlock,
//! AES-256-GCM at rest, HKDF-derived per-page subkeys, and an HSM-shaped
//! per-purpose Ed25519 signing surface. The root identity seed never leaves
//! the vault as raw bytes — consumers obtain `IdentityHandle`s and ask the
//! vault to sign on their behalf.
//!
//! See README.md and THREATMODEL.md at the repo root for design rationale.

#![deny(unsafe_code)]

mod crypto;
mod error;
mod format;
mod identity;
mod page;

// capnpc-generated code; exempt from the workspace panic-prevention lints
// (the generated setters use unwrap() internally).
#[allow(clippy::unwrap_used, clippy::expect_used, warnings)]
pub mod page_state_capnp {
    include!(concat!(env!("OUT_DIR"), "/page_state_capnp.rs"));
}

use crate::crypto::{
    aead_decrypt, aead_encrypt_with_iv, argon2id_derive, decrypt_root_seed, encrypt_root_seed,
    hkdf_expand_32, hmac_sha256,
};
use crate::error::VaultError;
use crate::format::{
    MetaHeader, AEAD_AES256GCM, AEAD_NONCE_LEN, ARGON2_M_KIB, ARGON2_P, ARGON2_T, KDF_ARGON2ID,
    KDF_SALT_LEN, META_VERSION, ROOT_SEED_CT_LEN, ROOT_SEED_LEN,
};
use crate::identity::PurposeIdentity;
use crate::page::{
    decrypt_entry, decrypt_page, derive_page_key, encrypt_entry, encrypt_page, entry_record_id,
    PageState,
};
use std::collections::BTreeMap;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

// ────────────────────────────────────────────────────────────────────────────
// Vault
// ────────────────────────────────────────────────────────────────────────────

/// The encrypted vault. Holds the unlocked root seed in WASM linear memory
/// and provides accessors for pages and identity slots.
///
/// **The Rust crate has no notion of "mode."** A `Vault` is just an object
/// that exists once unlocked. Whether its page output is persisted to IDB
/// is a TS-shim concern; this crate produces blobs that the shim can either
/// store or discard.
///
/// **The vault never exposes raw seed bytes to JS.** All operations on the
/// identity go through `IdentityHandle::sign(...)`. There is intentionally
/// no `seed()`, `export_seed()`, or `raw_bytes()` accessor.
#[wasm_bindgen]
pub struct Vault {
    root_seed: Zeroizing<[u8; ROOT_SEED_LEN]>,
    /// Cached meta blob for callers that need to re-persist after no-op
    /// changes (e.g. after a slot is opened — slots don't actually mutate
    /// the meta blob, but consumers may want it returned anyway).
    meta_blob: Vec<u8>,
    /// Decrypted in-memory page state, indexed by page name.
    pages: BTreeMap<String, PageState>,
}

#[wasm_bindgen]
impl Vault {
    // ── Lifecycle ────────────────────────────────────────────────────────────

    /// Create a new vault from a passphrase plus optional WebAuthn PRF output.
    ///
    /// Generates a fresh 32-byte root identity seed via the platform RNG,
    /// runs Argon2id over the passphrase, derives a meta key, and encrypts
    /// the root seed under the meta key into the meta blob. The returned
    /// vault is ready to use.
    ///
    /// `prf_output` is the 32 bytes from a WebAuthn PRF assertion if the
    /// caller chose to enroll a hardware second factor. Pass `None` for
    /// passphrase-only.
    #[wasm_bindgen(js_name = createNew)]
    pub fn create_new(passphrase: &str, prf_output: Option<Vec<u8>>) -> Result<Vault, JsError> {
        Self::create_new_impl(passphrase, prf_output.as_deref()).map_err(JsError::from)
    }

    /// Internal create — returns the rich error type so unit tests on native
    /// targets don't trigger wasm-bindgen's `JsError::new` panic path.
    pub(crate) fn create_new_impl(
        passphrase: &str,
        prf_output: Option<&[u8]>,
    ) -> Result<Vault, VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::InvalidArgument("passphrase must be non-empty"));
        }
        let mut salt = [0u8; KDF_SALT_LEN];
        getrandom::getrandom(&mut salt).map_err(|_| VaultError::Internal("getrandom"))?;

        // Generate the root seed.
        let mut root_seed = Zeroizing::new([0u8; ROOT_SEED_LEN]);
        getrandom::getrandom(root_seed.as_mut_slice())
            .map_err(|_| VaultError::Internal("getrandom"))?;

        let meta_key = derive_meta_key(passphrase.as_bytes(), &salt, prf_output)?;

        // Encrypt the root seed for storage.
        let mut root_seed_iv = [0u8; AEAD_NONCE_LEN];
        getrandom::getrandom(&mut root_seed_iv).map_err(|_| VaultError::Internal("getrandom"))?;
        let root_seed_ct = encrypt_root_seed(&meta_key, &root_seed_iv, &root_seed)?;

        // Build the meta blob. WebAuthn cred storage is currently TS-side
        // (passed into create on each unlock), so meta_webauthn_blob is empty
        // unless a future v0.2 stores credential metadata for autofill.
        let header = MetaHeader {
            version: META_VERSION,
            kdf_id: KDF_ARGON2ID,
            argon2_m: ARGON2_M_KIB,
            argon2_t: ARGON2_T,
            argon2_p: ARGON2_P,
            aead_id: AEAD_AES256GCM,
            kdf_salt: salt,
            root_seed_iv,
            root_seed_ct,
            webauthn_blob: Vec::new(),
        };
        let meta_blob = header.encode()?;

        Ok(Vault {
            root_seed,
            meta_blob,
            pages: BTreeMap::new(),
        })
    }

    /// Unlock an existing vault from its meta blob (read from IDB by caller).
    #[wasm_bindgen]
    pub fn unlock(
        meta_blob: &[u8],
        passphrase: &str,
        prf_output: Option<Vec<u8>>,
    ) -> Result<Vault, JsError> {
        Self::unlock_impl(meta_blob, passphrase, prf_output.as_deref()).map_err(JsError::from)
    }

    /// Internal unlock — returns the rich error type for native unit tests.
    pub(crate) fn unlock_impl(
        meta_blob: &[u8],
        passphrase: &str,
        prf_output: Option<&[u8]>,
    ) -> Result<Vault, VaultError> {
        let header = MetaHeader::decode(meta_blob)?;
        let meta_key = derive_meta_key(passphrase.as_bytes(), &header.kdf_salt, prf_output)?;
        let root_seed = decrypt_root_seed(&meta_key, &header.root_seed_iv, &header.root_seed_ct)?;
        Ok(Vault {
            root_seed,
            meta_blob: meta_blob.to_vec(),
            pages: BTreeMap::new(),
        })
    }

    /// Create an in-memory ephemeral vault. No IDB persistence — the TS shim
    /// is expected to track this state and skip writing `pageEncryptEntry()`
    /// output to disk. The Rust crate itself does not distinguish ephemeral from
    /// persistent vaults; this is just a convenience constructor that
    /// generates a fresh root seed without any KDF round.
    ///
    /// **Deliberately not named `anonymous` to avoid confusion with hyprstream's
    /// `Subject: anonymous` concept.** See README §"Naming: avoiding `anonymous`".
    #[wasm_bindgen]
    pub fn ephemeral() -> Result<Vault, JsError> {
        let mut root_seed = Zeroizing::new([0u8; ROOT_SEED_LEN]);
        getrandom::getrandom(root_seed.as_mut_slice())
            .map_err(|_| VaultError::Internal("getrandom"))?;
        Ok(Vault {
            root_seed,
            meta_blob: Vec::new(),
            pages: BTreeMap::new(),
        })
    }

    /// Self-describing meta blob suitable for persisting to IDB. Returns an
    /// empty Vec for ephemeral vaults (those have no meta blob).
    #[wasm_bindgen(js_name = metaBlob)]
    pub fn meta_blob(&self) -> Vec<u8> {
        self.meta_blob.clone()
    }

    /// Explicit lock: drop the vault, zeroizing all in-memory secrets.
    /// After this call the JS-side handle is invalid; any subsequent method
    /// call will throw because wasm-bindgen drops the inner struct.
    #[wasm_bindgen]
    pub fn lock(self) {
        // Drop runs Zeroizing on root_seed and clears pages. Nothing else
        // to do — `self` is consumed by value.
    }

    // ── Pages ───────────────────────────────────────────────────────────────

    /// Decrypt a legacy v2 whole-page blob and load it into memory.
    ///
    /// v2 blobs are a READ-ONLY migration source: the shim loads them on
    /// unlock, immediately re-persists every entry as a v3 record, and
    /// deletes the v2 record. Every entry inherits the v2 page counter as
    /// its per-entry counter baseline.
    #[wasm_bindgen(js_name = pageLoad)]
    pub fn page_load(&mut self, name: &str, ciphertext: &[u8]) -> Result<(), JsError> {
        let state = decrypt_page(name, ciphertext, &self.root_seed)?;
        self.pages.insert(name.to_owned(), state);
        Ok(())
    }

    /// Decrypt a v3 per-entry record and merge it into the in-memory page.
    ///
    /// The record self-describes its entry key (inside the ciphertext). A
    /// record whose page name, blinded entry id, or payload key is
    /// inconsistent fails closed; the shim skips failed records so one bad
    /// record cannot block unlock.
    #[wasm_bindgen(js_name = pageLoadEntry)]
    pub fn page_load_entry(&mut self, name: &str, ciphertext: &[u8]) -> Result<(), JsError> {
        self.page_load_entry_impl(name, ciphertext)
            .map_err(JsError::from)
    }

    /// Blinded IDB record id for an entry, hex-encoded.
    /// `HMAC-SHA256(page_subkey, "aegis-entry-id-v3" || entry_key)` — the shim
    /// addresses `page-v3:<name>:<id>` records with it. Deterministic, and
    /// unlinkable to the entry key for anyone holding only IDB contents.
    #[wasm_bindgen(js_name = pageEntryRecordId)]
    pub fn page_entry_record_id(&self, name: &str, key: &str) -> Result<String, JsError> {
        self.page_entry_record_id_impl(name, key)
            .map_err(JsError::from)
    }

    /// Look up a key in a page. Returns `null` for absent keys or unloaded pages.
    #[wasm_bindgen(js_name = pageGet)]
    pub fn page_get(&self, name: &str, key: &str) -> Option<Vec<u8>> {
        self.pages
            .get(name)
            .and_then(|p| p.get(key).map(<[u8]>::to_vec))
    }

    /// Set a key in a page. Auto-creates the in-memory page if it doesn't
    /// exist yet. The change is not persisted until the caller invokes
    /// `pageEncryptEntry(name, key)` and stores the resulting record.
    #[wasm_bindgen(js_name = pageSet)]
    pub fn page_set(&mut self, name: &str, key: &str, value: &[u8]) {
        self.pages
            .entry(name.to_owned())
            .or_default()
            .set(key, value.to_vec());
    }

    /// Delete a key from a page. Returns `true` if an in-memory entry was
    /// actually removed — the shim persists the IDB record deletion ONLY in
    /// that case, so a session can never blindly delete the record of an
    /// entry it never loaded (symmetric with `pageEncryptEntry` failing
    /// closed). Deleting a key that was never set is a silent no-op, so
    /// idempotent consumer deletes keep working.
    #[wasm_bindgen(js_name = pageDelete)]
    pub fn page_delete(&mut self, name: &str, key: &str) -> bool {
        match self.pages.get_mut(name) {
            Some(p) => p.delete(key),
            None => false,
        }
    }

    /// Return all entries in a page as a JS object `{ key: Uint8Array, ... }`.
    /// Empty object for absent / unloaded pages.
    #[wasm_bindgen(js_name = pageEntries)]
    pub fn page_entries(&self, name: &str) -> Result<JsValue, JsError> {
        use js_sys::{Object, Uint8Array};
        let obj = Object::new();
        if let Some(page) = self.pages.get(name) {
            for (k, e) in &page.entries {
                let arr = Uint8Array::from(e.value.as_slice());
                js_sys::Reflect::set(&obj, &k.into(), &arr.into())
                    .map_err(|_| VaultError::Internal("pageEntries reflect set failed"))?;
            }
        }
        Ok(obj.into())
    }

    /// Names of all pages currently loaded in memory.
    ///
    /// Maximally blind enumeration: sourced ONLY from the unlocked in-memory
    /// state. There is no at-rest page index (the shim discovers pages by
    /// scanning IDB record keys itself), and this discloses nothing beyond
    /// what an unlocked caller could already read via `pageGet`/`pageEntries`.
    #[wasm_bindgen(js_name = pageNames)]
    pub fn page_names(&self) -> Vec<String> {
        self.pages.keys().cloned().collect()
    }

    /// Entry keys of a loaded page. Empty for an unknown / unloaded page.
    ///
    /// Same blinding rationale as `pageNames`: in-memory only, no at-rest
    /// index, and no capability beyond what an unlocked caller already has
    /// via `pageEntries`.
    #[wasm_bindgen(js_name = pageKeys)]
    pub fn page_keys(&self, name: &str) -> Vec<String> {
        match self.pages.get(name) {
            Some(p) => p.entries.keys().cloned().collect(),
            None => Vec::new(),
        }
    }

    /// Encrypt one entry as a self-contained v3 record for IDB write. Bumps
    /// the entry's monotonic counter. Errors if the entry is not in memory —
    /// persisting an entry the vault has not loaded/created is a bug in the
    /// caller, and failing closed prevents blind whole-record overwrites.
    #[wasm_bindgen(js_name = pageEncryptEntry)]
    pub fn page_encrypt_entry(&mut self, name: &str, key: &str) -> Result<Vec<u8>, JsError> {
        self.page_encrypt_entry_impl(name, key)
            .map_err(JsError::from)
    }

    // ── Identity slots ──────────────────────────────────────────────────────

    /// Open (or derive on first call) an identity for a stable purpose label.
    /// Different purposes derive cryptographically independent keypairs.
    /// Returns an opaque handle. The seed is never returned.
    #[wasm_bindgen(js_name = identityOpen)]
    pub fn identity_open(&self, purpose: &str) -> Result<IdentityHandle, JsError> {
        let id = PurposeIdentity::derive(&self.root_seed, purpose)?;
        Ok(IdentityHandle { inner: id })
    }

    // ── Capability tokens ────────────────────────────────────────────────────

    /// Issue a session capability token.
    ///
    /// Generates a random 32-byte token and uses it to wrap the vault's root
    /// seed under `HKDF(token, "aegis-capability-v1")`. The caller stores the
    /// returned `blob` in IDB and the `token` in sessionStorage.
    ///
    /// On reload, pass both back to `Vault::unlock_with_capability` to
    /// reconstitute the vault without re-entering the passphrase. On explicit
    /// lock, the IDB blob must be deleted so the token becomes useless.
    #[wasm_bindgen(js_name = "issueCapability")]
    pub fn issue_capability(&self) -> Result<CapabilityBundle, JsError> {
        self.issue_capability_impl().map_err(JsError::from)
    }

    pub(crate) fn issue_capability_impl(&self) -> Result<CapabilityBundle, VaultError> {
        let mut token = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(token.as_mut()).map_err(|_| VaultError::Internal("getrandom"))?;

        let mut iv = [0u8; AEAD_NONCE_LEN];
        getrandom::getrandom(&mut iv).map_err(|_| VaultError::Internal("getrandom"))?;

        // Distinct AAD from the meta-blob path ("aegis-root-seed-v1") so a
        // capability blob cannot be replayed as a meta record and vice versa.
        let wrapping_key = hkdf_expand_32(token.as_ref(), b"aegis-capability-v1");
        let ct = aead_encrypt_with_iv(
            &wrapping_key,
            &iv,
            self.root_seed.as_ref(),
            b"aegis-root-seed-capability-v1",
        )?;
        if ct.len() != ROOT_SEED_CT_LEN {
            return Err(VaultError::Internal(
                "unexpected capability ciphertext length",
            ));
        }

        let mut blob = Vec::with_capacity(AEAD_NONCE_LEN + ROOT_SEED_CT_LEN);
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&ct);

        Ok(CapabilityBundle {
            token: Zeroizing::new(token.to_vec()),
            blob,
        })
    }

    /// Unlock a vault from a capability token + blob without the passphrase.
    ///
    /// `token` is the value previously returned by `issue_capability` and
    /// stored in sessionStorage. `blob` is the companion value stored in IDB.
    /// `meta_blob` is the vault's meta record (IDB key `meta-v1`) — needed to
    /// reconstruct the `Vault` struct's cached header.
    #[wasm_bindgen(js_name = "unlockWithCapability")]
    pub fn unlock_with_capability(
        token: &[u8],
        blob: &[u8],
        meta_blob: &[u8],
    ) -> Result<Vault, JsError> {
        Self::unlock_with_capability_impl(token, blob, meta_blob).map_err(JsError::from)
    }

    pub(crate) fn unlock_with_capability_impl(
        token: &[u8],
        blob: &[u8],
        meta_blob: &[u8],
    ) -> Result<Vault, VaultError> {
        if token.len() != 32 {
            return Err(VaultError::Format("capability token wrong length"));
        }
        let expected_len = AEAD_NONCE_LEN + ROOT_SEED_CT_LEN;
        if blob.len() != expected_len {
            return Err(VaultError::Format("capability blob wrong length"));
        }
        let iv: [u8; AEAD_NONCE_LEN] = blob[..AEAD_NONCE_LEN]
            .try_into()
            .map_err(|_| VaultError::Format("capability blob iv"))?;
        let ct = &blob[AEAD_NONCE_LEN..];
        // Must mirror the AAD used in issue_capability_impl.
        let wrapping_key = hkdf_expand_32(token, b"aegis-capability-v1");
        let pt = aead_decrypt(&wrapping_key, &iv, ct, b"aegis-root-seed-capability-v1")
            .map_err(|_| VaultError::Aead)?;
        if pt.len() != ROOT_SEED_LEN {
            return Err(VaultError::Internal(
                "unexpected capability plaintext length",
            ));
        }
        let mut root_seed = Zeroizing::new([0u8; ROOT_SEED_LEN]);
        root_seed.copy_from_slice(&pt);
        Ok(Vault {
            root_seed,
            meta_blob: meta_blob.to_vec(),
            pages: BTreeMap::new(),
        })
    }
}

/// Native-only helpers — NOT exposed to JS. `page_encrypt` produces legacy v2
/// whole-page blobs and exists only so tests can build migration fixtures;
/// the wasm surface offers no v2 write path. The `*_impl` variants are the
/// testable cores of the wasm wrappers (a `JsError` cannot be constructed on
/// non-wasm targets, so error paths must return `VaultError` to be testable).
impl Vault {
    pub fn page_encrypt(&mut self, name: &str) -> Result<Vec<u8>, JsError> {
        let state = self.pages.entry(name.to_owned()).or_default();
        Ok(encrypt_page(name, state, &self.root_seed)?)
    }

    pub fn page_load_entry_impl(
        &mut self,
        name: &str,
        ciphertext: &[u8],
    ) -> Result<(), VaultError> {
        let (key, entry) = decrypt_entry(name, ciphertext, &self.root_seed)?;
        self.pages
            .entry(name.to_owned())
            .or_default()
            .entries
            .insert(key, entry);
        Ok(())
    }

    pub fn page_entry_record_id_impl(&self, name: &str, key: &str) -> Result<String, VaultError> {
        crate::page::validate_page_name(name)?;
        crate::page::validate_entry_key(key)?;
        let page_key = derive_page_key(&self.root_seed, name);
        Ok(hex_encode(&entry_record_id(&page_key, key)))
    }

    pub fn page_encrypt_entry_impl(
        &mut self,
        name: &str,
        key: &str,
    ) -> Result<Vec<u8>, VaultError> {
        let entry = self
            .pages
            .get_mut(name)
            .and_then(|p| p.entry_mut(key))
            .ok_or(VaultError::InvalidArgument("entry not loaded"))?;
        encrypt_entry(name, key, entry, &self.root_seed)
    }
}

// ────────────────────────────────────────────────────────────────────────────
// CapabilityBundle
// ────────────────────────────────────────────────────────────────────────────

/// Returned by `Vault::issue_capability`. Contains the two halves of a
/// session capability: the `token` (stored in sessionStorage by the caller)
/// and the `blob` (stored in IDB). Neither half is useful without the other.
#[wasm_bindgen]
pub struct CapabilityBundle {
    token: Zeroizing<Vec<u8>>,
    blob: Vec<u8>,
}

#[wasm_bindgen]
impl CapabilityBundle {
    /// 32-byte random session token. Store in sessionStorage.
    #[wasm_bindgen(getter)]
    pub fn token(&self) -> Vec<u8> {
        self.token.to_vec()
    }

    /// Encrypted root seed blob. Store in IDB alongside `meta-v1`.
    #[wasm_bindgen(getter)]
    pub fn blob(&self) -> Vec<u8> {
        self.blob.clone()
    }
}

// ────────────────────────────────────────────────────────────────────────────
// IdentityHandle
// ────────────────────────────────────────────────────────────────────────────

/// Opaque handle to a per-purpose identity: a classical Ed25519 signing key
/// plus an ML-DSA-65 post-quantum signing key, both derived from the same
/// vault root seed under their own algorithm labels.
///
/// The handle owns its own derived keys (zeroized on drop). It does
/// **not** hold a reference to the parent `Vault`, so JS can keep a handle
/// alive across multiple sign operations without re-deriving each time.
/// Locking the parent vault does not invalidate outstanding handles —
/// callers should drop their handles explicitly when finished. The ML-DSA-65
/// key is materialized lazily on first PQ use, so handles that only sign
/// classically never pay the PQ keygen cost.
#[wasm_bindgen]
pub struct IdentityHandle {
    inner: PurposeIdentity,
}

#[wasm_bindgen]
impl IdentityHandle {
    /// 32-byte Ed25519 public key for this purpose.
    /// Stable across vault unlock cycles for the same passphrase + purpose.
    #[wasm_bindgen]
    pub fn pubkey(&self) -> Vec<u8> {
        self.inner.pubkey().to_vec()
    }

    /// Sign canonical bytes with the derived per-purpose Ed25519 key.
    ///
    /// The signature is raw Ed25519 over `canonical_bytes` — no prehash;
    /// verifiers check `Ed25519(pubkey, canonical_bytes)` directly. A
    /// signature produced for purpose A will NOT verify against purpose B's
    /// pubkey (different derived keys), even for identical canonical bytes.
    /// Within a purpose, message-level domain separation is the caller's
    /// responsibility: frame or tag the bytes before signing.
    ///
    /// Ed25519 signatures are malleable under non-strict verification; do
    /// not use signature bytes as a unique identifier or dedup key.
    #[wasm_bindgen]
    pub fn sign(&self, canonical_bytes: &[u8]) -> Vec<u8> {
        self.inner.sign(canonical_bytes).to_vec()
    }

    /// 1952-byte ML-DSA-65 (FIPS 204) public key for this purpose, derived
    /// from the same seed under its own algorithm label — cryptographically
    /// independent of the Ed25519 `pubkey`. Intended to be supplied as the
    /// post-quantum half of a hybrid signer pair.
    #[wasm_bindgen(js_name = pqPubkey)]
    pub fn pq_pubkey(&self) -> Vec<u8> {
        self.inner.pq_pubkey().to_vec()
    }

    /// Sign canonical bytes with the derived per-purpose ML-DSA-65 key.
    ///
    /// Uses deterministic ML-DSA signing (empty context, no prehash) and
    /// returns a fixed 3309-byte FIPS 204 signature. Verifiers check
    /// `ML-DSA-65(pqPubkey, canonical_bytes)` directly. As with `sign`,
    /// message-level domain separation is the caller's responsibility.
    ///
    /// The ML-DSA-65 keypair is materialized on first PQ use (here or
    /// `pqPubkey`); consumers that only call the classical `sign`/`pubkey`
    /// never pay the ML-DSA keygen cost.
    #[wasm_bindgen(js_name = pqSign)]
    pub fn pq_sign(&self, canonical_bytes: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .pq_sign(canonical_bytes)
            .map(|sig| sig.to_vec())
            .map_err(JsError::from)
    }

    /// Drop the handle, zeroizing the derived key. Equivalent to letting
    /// JS garbage-collect it, but explicit close gives the caller control
    /// over wipe timing.
    #[wasm_bindgen]
    pub fn close(self) {}
}

// ────────────────────────────────────────────────────────────────────────────
// Helpers
// ────────────────────────────────────────────────────────────────────────────

/// Derive the meta key from passphrase + salt + optional WebAuthn PRF output.
///
/// Two paths:
/// - **Passphrase only:** `meta_key = HKDF(Argon2id(passphrase, salt), "aegis-meta-v1")`
/// - **With WebAuthn PRF:** `meta_key = HKDF(HMAC(Argon2id(passphrase, salt), HKDF(prf_output, "aegis-webauthn-v1")), "aegis-meta-v1")`
///
/// The HMAC combine ensures *both* the passphrase AND the hardware token
/// are required — losing either makes the vault unrecoverable.
fn derive_meta_key(
    passphrase: &[u8],
    salt: &[u8],
    prf_output: Option<&[u8]>,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let passphrase_raw = argon2id_derive(passphrase, salt)?;

    let combined: Zeroizing<[u8; 32]> = if let Some(prf) = prf_output {
        if prf.len() < 16 {
            return Err(VaultError::InvalidArgument("PRF output too short"));
        }
        let webauthn_raw = hkdf_expand_32(prf, b"aegis-webauthn-v1");
        hmac_sha256(&*webauthn_raw, &*passphrase_raw)
    } else {
        let mut c = Zeroizing::new([0u8; 32]);
        c.copy_from_slice(&*passphrase_raw);
        c
    };

    Ok(hkdf_expand_32(&*combined, b"aegis-meta-v1"))
}

/// Lowercase hex encoding for blinded entry record ids (no external dep).
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::str_to_string)]
mod tests {
    use super::*;

    #[test]
    fn create_unlock_roundtrip() {
        let v1 = Vault::create_new("correct horse battery staple", None).unwrap();
        let meta = v1.meta_blob();
        // Simulate JS storing meta and a service later asking for the
        // hyprstream identity pubkey.
        let id1 = v1.identity_open("hyprstream-rpc-envelope-v1").unwrap();
        let pk1 = id1.pubkey();
        drop(v1);

        let v2 = Vault::unlock(&meta, "correct horse battery staple", None).unwrap();
        let id2 = v2.identity_open("hyprstream-rpc-envelope-v1").unwrap();
        let pk2 = id2.pubkey();
        assert_eq!(pk1, pk2);
    }

    #[test]
    fn unlock_with_wrong_passphrase_fails() {
        let v1 = Vault::create_new_impl("right", None).unwrap();
        let meta = v1.meta_blob();
        assert!(Vault::unlock_impl(&meta, "wrong", None).is_err());
    }

    #[test]
    fn ephemeral_each_call_produces_different_identity() {
        let v1 = Vault::ephemeral().unwrap();
        let v2 = Vault::ephemeral().unwrap();
        let pk1 = v1.identity_open("test-v1").unwrap().pubkey();
        let pk2 = v2.identity_open("test-v1").unwrap().pubkey();
        assert_ne!(pk1, pk2);
    }

    #[test]
    fn ephemeral_meta_blob_is_empty() {
        let v = Vault::ephemeral().unwrap();
        assert!(v.meta_blob().is_empty());
    }

    #[test]
    fn pages_roundtrip_within_session() {
        let mut v = Vault::create_new("pw", None).unwrap();
        v.page_set("auth", "refresh_token", b"abc123");
        v.page_set("auth", "client_id", b"client-xyz");
        let blob = v.page_encrypt("auth").unwrap();

        let mut v2 = Vault::unlock(&v.meta_blob(), "pw", None).unwrap();
        v2.page_load("auth", &blob).unwrap();
        assert_eq!(
            v2.page_get("auth", "refresh_token"),
            Some(b"abc123".to_vec())
        );
        assert_eq!(
            v2.page_get("auth", "client_id"),
            Some(b"client-xyz".to_vec())
        );
    }

    #[test]
    fn entry_v3_roundtrip_across_sessions() {
        let mut v1 = Vault::create_new("pw", None).unwrap();
        v1.page_set("auth", "refresh_token", b"abc123");
        let id = v1.page_entry_record_id("auth", "refresh_token").unwrap();
        assert_eq!(id.len(), 64); // 32 bytes hex-encoded
        let blob = v1.page_encrypt_entry("auth", "refresh_token").unwrap();

        let mut v2 = Vault::unlock(&v1.meta_blob(), "pw", None).unwrap();
        v2.page_load_entry("auth", &blob).unwrap();
        assert_eq!(
            v2.page_get("auth", "refresh_token"),
            Some(b"abc123".to_vec())
        );
        // Record ids are deterministic for the same (page, key, root seed).
        assert_eq!(
            v2.page_entry_record_id("auth", "refresh_token").unwrap(),
            id
        );
    }

    #[test]
    fn encrypt_entry_requires_loaded_entry() {
        // Failing closed here is what stops a stale session from blindly
        // persisting a record it never loaded.
        let mut v = Vault::create_new("pw", None).unwrap();
        assert!(v.page_encrypt_entry_impl("auth", "missing").is_err());
        v.page_set("auth", "k", b"v");
        assert!(v.page_encrypt_entry_impl("other-page", "k").is_err());
    }

    #[test]
    fn v2_to_v3_migration_roundtrip() {
        let mut v1 = Vault::create_new("pw", None).unwrap();
        v1.page_set("auth", "refresh_token", b"abc123");
        v1.page_set("auth", "client_id", b"client-xyz");
        let v2_blob = v1.page_encrypt("auth").unwrap();

        // New session loads the legacy v2 blob (as the shim does on unlock).
        let mut v2 = Vault::unlock(&v1.meta_blob(), "pw", None).unwrap();
        v2.page_load("auth", &v2_blob).unwrap();

        // Shim migration: re-persist every entry as a v3 record.
        let keys: Vec<String> = v2.pages["auth"].entries.keys().cloned().collect();
        let mut records = Vec::new();
        for k in &keys {
            let id = v2.page_entry_record_id("auth", k).unwrap();
            let blob = v2.page_encrypt_entry("auth", k).unwrap();
            records.push((id, blob));
        }
        assert_eq!(records.len(), 2);

        // A later session loads ONLY v3 records and sees identical state.
        let mut v3 = Vault::unlock(&v1.meta_blob(), "pw", None).unwrap();
        for (_id, blob) in &records {
            v3.page_load_entry("auth", blob).unwrap();
        }
        assert_eq!(
            v3.page_get("auth", "refresh_token"),
            Some(b"abc123".to_vec())
        );
        assert_eq!(
            v3.page_get("auth", "client_id"),
            Some(b"client-xyz".to_vec())
        );
        // Counters continue from the v2 page-counter baseline (1), bumped by
        // the migration encrypt (2).
        let e = v3.pages["auth"].entry("refresh_token").unwrap();
        assert_eq!(e.counter, 2);
    }

    #[test]
    fn delete_reports_actual_removal() {
        let mut v = Vault::create_new("pw", None).unwrap();
        // Missing page and missing key both report no removal.
        assert!(!v.page_delete("auth", "k"));
        v.page_set("auth", "k", b"v");
        assert!(!v.page_delete("auth", "missing"));
        assert!(v.page_delete("auth", "k"));
        assert!(!v.page_delete("auth", "k")); // already gone
    }

    #[test]
    fn v3_records_do_not_cross_pages() {
        let mut v = Vault::create_new("pw", None).unwrap();
        v.page_set("auth", "k", b"v");
        let blob = v.page_encrypt_entry_impl("auth", "k").unwrap();
        // Loading an auth record as another page fails closed (AAD + name).
        assert!(v.page_load_entry_impl("hosts", &blob).is_err());
    }

    #[test]
    fn enumeration_reflects_in_memory_state_only() {
        let mut v = Vault::create_new("pw", None).unwrap();
        // Fresh vault: nothing loaded.
        assert!(v.page_names().is_empty());
        assert!(v.page_keys("auth").is_empty());

        v.page_set("auth", "refresh_token", b"abc123");
        v.page_set("auth", "client_id", b"client-xyz");
        v.page_set("hosts", "host:host_42", b"v");

        // BTreeMap-backed, so names/keys come out sorted.
        assert_eq!(
            v.page_names(),
            vec!["auth".to_string(), "hosts".to_string()]
        );
        assert_eq!(
            v.page_keys("auth"),
            vec!["client_id".to_string(), "refresh_token".to_string()]
        );
        // Unknown page enumerates as empty.
        assert!(v.page_keys("nope").is_empty());

        // Deletion shrinks the enumeration; an empty page still exists.
        assert!(v.page_delete("hosts", "host:host_42"));
        assert_eq!(
            v.page_names(),
            vec!["auth".to_string(), "hosts".to_string()]
        );
        assert!(v.page_keys("hosts").is_empty());
    }

    #[test]
    fn webauthn_prf_changes_unlock_requirement() {
        let prf_a = vec![0xAA; 32];
        let prf_b = vec![0xBB; 32];
        let v1 = Vault::create_new_impl("pw", Some(&prf_a)).unwrap();
        let meta = v1.meta_blob();
        // Same passphrase, different PRF — fails.
        assert!(Vault::unlock_impl(&meta, "pw", Some(&prf_b)).is_err());
        // No PRF at all — fails.
        assert!(Vault::unlock_impl(&meta, "pw", None).is_err());
        // Same PRF — succeeds.
        assert!(Vault::unlock_impl(&meta, "pw", Some(&prf_a)).is_ok());
    }

    #[test]
    fn purpose_isolation_holds_across_vault_unlock() {
        let v1 = Vault::create_new("pw", None).unwrap();
        let meta = v1.meta_blob();
        let pk_a_v1 = v1.identity_open("purpose-a").unwrap().pubkey();
        let pk_b_v1 = v1.identity_open("purpose-b").unwrap().pubkey();
        drop(v1);

        let v2 = Vault::unlock(&meta, "pw", None).unwrap();
        let pk_a_v2 = v2.identity_open("purpose-a").unwrap().pubkey();
        let pk_b_v2 = v2.identity_open("purpose-b").unwrap().pubkey();

        assert_eq!(pk_a_v1, pk_a_v2);
        assert_eq!(pk_b_v1, pk_b_v2);
        assert_ne!(pk_a_v1, pk_b_v1);
    }

    #[test]
    fn capability_roundtrip_preserves_identity() {
        let v1 = Vault::create_new_impl("pw", None).unwrap();
        let meta = v1.meta_blob();
        let pk1 = v1
            .identity_open("hyprstream-rpc-envelope-v1")
            .unwrap()
            .pubkey();

        let bundle = v1.issue_capability_impl().unwrap();
        assert_eq!(bundle.token.len(), 32);
        assert_eq!(bundle.blob.len(), AEAD_NONCE_LEN + ROOT_SEED_CT_LEN);

        let v2 = Vault::unlock_with_capability_impl(&bundle.token, &bundle.blob, &meta).unwrap();
        let pk2 = v2
            .identity_open("hyprstream-rpc-envelope-v1")
            .unwrap()
            .pubkey();
        assert_eq!(pk1, pk2);
    }

    #[test]
    fn capability_wrong_token_fails() {
        let v = Vault::create_new_impl("pw", None).unwrap();
        let meta = v.meta_blob();
        let bundle = v.issue_capability_impl().unwrap();
        let bad_token = vec![0u8; 32];
        assert!(Vault::unlock_with_capability_impl(&bad_token, &bundle.blob, &meta).is_err());
    }

    #[test]
    fn capability_short_token_fails() {
        let v = Vault::create_new_impl("pw", None).unwrap();
        let meta = v.meta_blob();
        let bundle = v.issue_capability_impl().unwrap();
        let short_token = &bundle.token[..16];
        assert!(Vault::unlock_with_capability_impl(short_token, &bundle.blob, &meta).is_err());
    }

    #[test]
    fn capability_truncated_blob_fails() {
        let v = Vault::create_new_impl("pw", None).unwrap();
        let meta = v.meta_blob();
        let bundle = v.issue_capability_impl().unwrap();
        let short_blob = &bundle.blob[..10];
        assert!(Vault::unlock_with_capability_impl(&bundle.token, short_blob, &meta).is_err());
    }

    #[test]
    fn capability_tampered_blob_fails() {
        let v = Vault::create_new_impl("pw", None).unwrap();
        let meta = v.meta_blob();
        let bundle = v.issue_capability_impl().unwrap();
        let mut bad_blob = bundle.blob.clone();
        bad_blob[20] ^= 0xFF;
        assert!(Vault::unlock_with_capability_impl(&bundle.token, &bad_blob, &meta).is_err());
    }

    #[test]
    fn each_capability_issue_produces_unique_token() {
        let v = Vault::create_new_impl("pw", None).unwrap();
        let b1 = v.issue_capability_impl().unwrap();
        let b2 = v.issue_capability_impl().unwrap();
        assert_ne!(b1.token, b2.token);
        assert_ne!(b1.blob, b2.blob);
    }
}
