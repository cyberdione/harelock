//! VaultPage — encrypted-at-rest key/value namespace within the vault.
//!
//! Each page has its own AES-256-GCM subkey derived from the root seed via
//! HKDF with a per-page info string. Since blob format v3, **each entry is a
//! self-contained AEAD record**: the entry value (and key) is sealed under the
//! page subkey with a fresh IV and an AAD binding (page name, blinded entry
//! id, per-entry counter). The TS shim stores one IDB record per entry, so a
//! write touches O(entry) — never re-encrypting the whole page — and a stale
//! session can clobber only the entries it actually wrote, not the page.
//!
//! The blinded entry id (`HMAC-SHA256(page_subkey, "aegis-entry-id-v3" ||
//! entry_key)`) is the IDB record address and the only cleartext entry
//! identifier: entry keys live inside the ciphertext, so per-entry storage
//! does not leak entry names. The AAD binds the blinded id, so a ciphertext
//! cannot be relocated to another entry or page; a post-decrypt consistency
//! check binds the payload key to the same id.
//!
//! Page names are arbitrary UTF-8 strings (1–255 bytes). Well-known names
//! (`hosts`, `auth`, `llm`, `prefs`) are pre-loaded by the TS shim on unlock;
//! all other names are valid but must be loaded explicitly by the caller.
//!
//! Page values are opaque bytes. Encoding (capnp, JSON, etc.) is the
//! consumer's concern — the vault stores and retrieves bytes unchanged.
//!
//! Format v2 (whole-page capnp blob) is retained as a READ-ONLY migration
//! source: the shim loads v2 blobs on unlock and immediately re-persists each
//! entry as a v3 record. No new v2 blobs are ever written.

use crate::crypto::{aead_decrypt, aead_encrypt_with_iv, hkdf_expand_32, hmac_sha256};
use crate::error::VaultError;
use crate::format::{EntryHeader, PageHeader, AEAD_NONCE_LEN, ENTRY_ID_LEN};
use crate::page_state_capnp;
use std::collections::BTreeMap;

/// In-memory state of a single entry: its value plus a per-entry monotonic
/// counter (sync vector). The counter is bumped on every encrypt of THIS
/// entry and is bound into the entry blob's AAD.
#[derive(Debug, Clone)]
pub struct EntryState {
    pub counter: u64,
    pub value: Vec<u8>,
}

/// In-memory page state. BTreeMap for deterministic iteration order.
#[derive(Debug, Clone, Default)]
pub struct PageState {
    pub entries: BTreeMap<String, EntryState>,
}

impl PageState {
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(|e| e.value.as_slice())
    }

    #[cfg(test)]
    pub fn entry(&self, key: &str) -> Option<&EntryState> {
        self.entries.get(key)
    }

    pub fn entry_mut(&mut self, key: &str) -> Option<&mut EntryState> {
        self.entries.get_mut(key)
    }

    /// Set an entry's value. A new entry starts at counter 0 (first encrypt
    /// bumps it to 1); overwriting an existing value keeps its counter, which
    /// the next encrypt bumps.
    pub fn set(&mut self, key: &str, value: Vec<u8>) {
        match self.entries.get_mut(key) {
            Some(e) => e.value = value,
            None => {
                self.entries
                    .insert(key.to_owned(), EntryState { counter: 0, value });
            }
        }
    }

    /// Delete an entry. Returns `true` if the entry existed in memory.
    pub fn delete(&mut self, key: &str) -> bool {
        self.entries.remove(key).is_some()
    }
}

/// Validate a page name: non-empty, at most 255 UTF-8 bytes.
pub(crate) fn validate_page_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty() {
        return Err(VaultError::InvalidArgument("page name must not be empty"));
    }
    if name.len() > 255 {
        return Err(VaultError::InvalidArgument("page name exceeds 255 bytes"));
    }
    Ok(())
}

/// Validate an entry key: non-empty, at most 255 UTF-8 bytes (the v3 payload
/// length-prefixes the key with a single byte).
pub(crate) fn validate_entry_key(key: &str) -> Result<(), VaultError> {
    if key.is_empty() {
        return Err(VaultError::InvalidArgument("entry key must not be empty"));
    }
    if key.len() > 255 {
        return Err(VaultError::InvalidArgument("entry key exceeds 255 bytes"));
    }
    Ok(())
}

/// Derive the AES-GCM subkey for a named page.
/// info = "aegis-page-key-v1\0" || page_name
pub fn derive_page_key(root_seed: &[u8; 32], page_name: &str) -> zeroize::Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(20 + page_name.len());
    info.extend_from_slice(b"aegis-page-key-v1\0");
    info.extend_from_slice(page_name.as_bytes());
    hkdf_expand_32(root_seed, &info)
}

/// Blinded IDB record id for an entry:
/// `HMAC-SHA256(page_subkey, "aegis-entry-id-v3\0" || entry_key)`.
///
/// Deterministic, so the TS shim can address records without holding key
/// material; unlinkable to the entry key for anyone holding only the IDB
/// contents (same posture as fingerprint-keyed record ids).
pub fn entry_record_id(page_key: &[u8; 32], entry_key: &str) -> [u8; ENTRY_ID_LEN] {
    let mut data = Vec::with_capacity(18 + entry_key.len());
    data.extend_from_slice(b"aegis-entry-id-v3\0");
    data.extend_from_slice(entry_key.as_bytes());
    let mac = hmac_sha256(page_key, &data);
    let mut out = [0u8; ENTRY_ID_LEN];
    out.copy_from_slice(mac.as_slice());
    out
}

/// Entry plaintext payload: `[key_len: u8][key: UTF-8][value: bytes]`.
/// The entry key is inside the ciphertext so records never leak entry names.
fn encode_entry_payload(entry_key: &str, value: &[u8]) -> Vec<u8> {
    let key_bytes = entry_key.as_bytes();
    let mut out = Vec::with_capacity(1 + key_bytes.len() + value.len());
    // Length is validated ≤255 by validate_entry_key at the encrypt boundary.
    out.push(key_bytes.len() as u8);
    out.extend_from_slice(key_bytes);
    out.extend_from_slice(value);
    out
}

fn decode_entry_payload(bytes: &[u8]) -> Result<(String, Vec<u8>), VaultError> {
    if bytes.is_empty() {
        return Err(VaultError::Format("entry payload truncated"));
    }
    let key_len = bytes[0] as usize;
    if key_len == 0 || bytes.len() < 1 + key_len {
        return Err(VaultError::Format("entry payload truncated"));
    }
    let key = std::str::from_utf8(&bytes[1..1 + key_len])
        .map_err(|_| VaultError::Format("entry key not valid UTF-8"))?
        .to_owned();
    let value = bytes[1 + key_len..].to_vec();
    Ok((key, value))
}

/// AAD for entry blobs:
/// "aegis-entry-v3\0" || name_len(1) || name || entry_id(32) || counter(8 LE)
fn build_entry_aad(page_name: &str, entry_id: &[u8; ENTRY_ID_LEN], counter: u64) -> Vec<u8> {
    let name_bytes = page_name.as_bytes();
    let name_len = name_bytes.len().min(255) as u8;
    let mut aad = Vec::with_capacity(15 + 1 + name_len as usize + ENTRY_ID_LEN + 8);
    aad.extend_from_slice(b"aegis-entry-v3\0");
    aad.push(name_len);
    aad.extend_from_slice(&name_bytes[..name_len as usize]);
    aad.extend_from_slice(entry_id);
    aad.extend_from_slice(&counter.to_le_bytes());
    aad
}

/// Encrypt a single entry as a self-contained v3 record. Bumps the entry's
/// counter, generates a fresh IV, and returns the full versioned blob ready
/// for the shim to write under `page-v3:<name>:<hex(entry_id)>`.
pub fn encrypt_entry(
    page_name: &str,
    entry_key: &str,
    entry: &mut EntryState,
    root_seed: &[u8; 32],
) -> Result<Vec<u8>, VaultError> {
    validate_page_name(page_name)?;
    validate_entry_key(entry_key)?;
    entry.counter = entry.counter.saturating_add(1);

    let payload = encode_entry_payload(entry_key, &entry.value);

    let key = derive_page_key(root_seed, page_name);
    let entry_id = entry_record_id(&key, entry_key);
    let mut iv = [0u8; AEAD_NONCE_LEN];
    getrandom::getrandom(&mut iv).map_err(|_| VaultError::Internal("getrandom failed"))?;

    let aad = build_entry_aad(page_name, &entry_id, entry.counter);
    let ct = aead_encrypt_with_iv(&key, &iv, &payload, &aad)?;

    let header = EntryHeader {
        name: page_name.to_owned(),
        entry_id,
        counter: entry.counter,
        iv,
    };
    Ok(header.encode_with_body(&ct))
}

/// Decrypt a v3 entry blob into its key and in-memory state.
///
/// Fails on: wrong version, page-name mismatch, AEAD failure (wrong root,
/// tampering, or a record replayed under a different entry id — the id is in
/// the AAD), or a payload whose key does not hash to the header's blinded id.
pub fn decrypt_entry(
    page_name: &str,
    blob: &[u8],
    root_seed: &[u8; 32],
) -> Result<(String, EntryState), VaultError> {
    validate_page_name(page_name)?;
    let (header, ct) = EntryHeader::decode(blob)?;

    if header.name != page_name {
        return Err(VaultError::Format("page name mismatch"));
    }

    let key = derive_page_key(root_seed, page_name);
    let aad = build_entry_aad(page_name, &header.entry_id, header.counter);
    let plaintext = aead_decrypt(&key, &header.iv, ct, &aad)?;
    let (entry_key, value) = decode_entry_payload(&plaintext)?;

    // Consistency: the decrypted key must hash to the header's blinded id.
    // The AAD binds the id; this binds the payload key to the same id, so the
    // two can never disagree without detection.
    if entry_record_id(&key, &entry_key) != header.entry_id {
        return Err(VaultError::Format("entry id mismatch"));
    }

    Ok((
        entry_key,
        EntryState {
            counter: header.counter,
            value,
        },
    ))
}

// ────────────────────────────────────────────────────────────────────────────
// Format v2 (whole-page capnp blob) — READ for migration; writes are legacy
// and used only by tests to construct migration fixtures.
// ────────────────────────────────────────────────────────────────────────────

/// Serialize a `PageState` to v2 capnp bytes. The page-level counter is the
/// max entry counter (v2 had a single page counter; v3 tracks per-entry).
fn serialize_page_state(state: &PageState) -> Result<Vec<u8>, VaultError> {
    let page_counter = state.entries.values().map(|e| e.counter).max().unwrap_or(0);
    let mut message = capnp::message::Builder::new_default();
    {
        let mut root = message.init_root::<page_state_capnp::page_state::Builder<'_>>();
        root.set_counter(page_counter);
        let mut entries = root.init_entries(
            u32::try_from(state.entries.len())
                .map_err(|_| VaultError::Internal("too many page entries"))?,
        );
        for (i, (k, v)) in state.entries.iter().enumerate() {
            let mut entry = entries.reborrow().get(i as u32);
            entry.set_key(k);
            entry.set_value(&v.value);
        }
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &message)
        .map_err(|_| VaultError::Internal("capnp serialize failed"))?;
    Ok(bytes)
}

/// Deserialize a v2 capnp `PageState`. Every entry inherits the page counter
/// as its initial per-entry counter (migration baseline).
fn deserialize_page_state(bytes: &[u8]) -> Result<PageState, VaultError> {
    let reader = capnp::serialize::read_message(
        &mut std::io::Cursor::new(bytes),
        capnp::message::ReaderOptions::default(),
    )
    .map_err(|_| VaultError::Format("capnp deserialize failed"))?;

    let root = reader
        .get_root::<page_state_capnp::page_state::Reader<'_>>()
        .map_err(|_| VaultError::Format("capnp root failed"))?;

    let counter = root.get_counter();
    let entries_reader = root
        .get_entries()
        .map_err(|_| VaultError::Format("capnp entries failed"))?;

    let mut entries = BTreeMap::new();
    for entry in entries_reader {
        let key = entry
            .get_key()
            .map_err(|_| VaultError::Format("capnp entry key failed"))?
            .to_str()
            .map_err(|_| VaultError::Format("page entry key not valid UTF-8"))?
            .to_owned();
        let value: Vec<u8> = entry
            .get_value()
            .map_err(|_| VaultError::Format("capnp entry value failed"))?
            .to_vec();
        entries.insert(key, EntryState { counter, value });
    }

    Ok(PageState { entries })
}

/// Encrypt a whole page as a legacy v2 blob. Sets every entry's counter to
/// the bumped page counter. **Legacy**: used by tests to build migration
/// fixtures; production writes are always per-entry v3 (`encrypt_entry`).
pub fn encrypt_page(
    page_name: &str,
    state: &mut PageState,
    root_seed: &[u8; 32],
) -> Result<Vec<u8>, VaultError> {
    validate_page_name(page_name)?;
    let next = state
        .entries
        .values()
        .map(|e| e.counter)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    for e in state.entries.values_mut() {
        e.counter = next;
    }

    let plaintext = serialize_page_state(state)?;

    let key = derive_page_key(root_seed, page_name);
    let mut iv = [0u8; AEAD_NONCE_LEN];
    getrandom::getrandom(&mut iv).map_err(|_| VaultError::Internal("getrandom failed"))?;

    let aad = build_page_aad(page_name, next);
    let ct = aead_encrypt_with_iv(&key, &iv, &plaintext, &aad)?;

    let header = PageHeader {
        name: page_name.to_owned(),
        counter: next,
        iv,
    };
    Ok(header.encode_with_body(&ct))
}

/// Decrypt a v2 page blob into its in-memory state (migration reader).
pub fn decrypt_page(
    page_name: &str,
    blob: &[u8],
    root_seed: &[u8; 32],
) -> Result<PageState, VaultError> {
    validate_page_name(page_name)?;
    let (header, ct) = PageHeader::decode(blob)?;

    if header.name != page_name {
        return Err(VaultError::Format("page name mismatch"));
    }

    let key = derive_page_key(root_seed, page_name);
    let aad = build_page_aad(page_name, header.counter);
    let plaintext = aead_decrypt(&key, &header.iv, ct, &aad)?;
    deserialize_page_state(&plaintext)
}

/// AAD for v2 page blobs: "aegis-page-v2\0" || name_len(1) || name || counter(8 LE)
fn build_page_aad(page_name: &str, counter: u64) -> Vec<u8> {
    let name_bytes = page_name.as_bytes();
    let name_len = name_bytes.len().min(255) as u8;
    let mut aad = Vec::with_capacity(15 + 1 + name_len as usize + 8);
    aad.extend_from_slice(b"aegis-page-v2\0");
    aad.push(name_len);
    aad.extend_from_slice(&name_bytes[..name_len as usize]);
    aad.extend_from_slice(&counter.to_le_bytes());
    aad
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // ── v3 per-entry records ────────────────────────────────────────────────

    #[test]
    fn entry_roundtrip() {
        let root = [0x44; 32];
        let mut e = EntryState {
            counter: 0,
            value: b"value1".to_vec(),
        };

        let blob = encrypt_entry("auth", "key1", &mut e, &root).unwrap();
        assert_eq!(e.counter, 1);

        let (key, decoded) = decrypt_entry("auth", &blob, &root).unwrap();
        assert_eq!(key, "key1");
        assert_eq!(decoded.counter, 1);
        assert_eq!(decoded.value, b"value1");
    }

    #[test]
    fn entry_counters_are_independent() {
        let root = [0x55; 32];
        let mut a = EntryState {
            counter: 0,
            value: b"a".to_vec(),
        };
        let mut b = EntryState {
            counter: 0,
            value: b"b".to_vec(),
        };
        encrypt_entry("auth", "ka", &mut a, &root).unwrap();
        encrypt_entry("auth", "ka", &mut a, &root).unwrap();
        encrypt_entry("auth", "ka", &mut a, &root).unwrap();
        encrypt_entry("auth", "kb", &mut b, &root).unwrap();
        assert_eq!(a.counter, 3);
        assert_eq!(b.counter, 1);
    }

    #[test]
    fn entry_binary_value_roundtrip() {
        let root = [0x46; 32];
        let mut e = EntryState {
            counter: 0,
            value: vec![0x00, 0x01, 0x02, 0xFF],
        };
        let blob = encrypt_entry("ssh-keys", "id1", &mut e, &root).unwrap();
        let (key, decoded) = decrypt_entry("ssh-keys", &blob, &root).unwrap();
        assert_eq!(key, "id1");
        assert_eq!(decoded.value, vec![0x00, 0x01, 0x02, 0xFF]);
    }

    #[test]
    fn entry_wrong_page_name_rejected() {
        let root = [0x66; 32];
        let mut e = EntryState {
            counter: 0,
            value: b"v".to_vec(),
        };
        let blob = encrypt_entry("auth", "k", &mut e, &root).unwrap();
        assert!(decrypt_entry("hosts", &blob, &root).is_err());
    }

    #[test]
    fn entry_tampered_blob_fails() {
        let root = [0x88; 32];
        let mut e = EntryState {
            counter: 0,
            value: b"v".to_vec(),
        };
        let mut blob = encrypt_entry("prefs", "k", &mut e, &root).unwrap();
        let n = blob.len();
        blob[n - 1] ^= 0x01;
        assert!(decrypt_entry("prefs", &blob, &root).is_err());
    }

    #[test]
    fn entry_wrong_root_fails() {
        let mut e = EntryState {
            counter: 0,
            value: b"v".to_vec(),
        };
        let blob = encrypt_entry("llm", "k", &mut e, &[0xAA; 32]).unwrap();
        assert!(decrypt_entry("llm", &blob, &[0xBB; 32]).is_err());
    }

    #[test]
    fn entry_relocated_record_id_fails() {
        // Replaying a ciphertext under a different blinded id must fail: the
        // id is bound into the AAD.
        let root = [0x99; 32];
        let mut e = EntryState {
            counter: 0,
            value: b"v".to_vec(),
        };
        let mut blob = encrypt_entry("auth", "k", &mut e, &root).unwrap();
        // Overwrite the entry_id field (after version, name_len, name).
        let id_off = 2 + "auth".len();
        blob[id_off] ^= 0x01;
        assert!(decrypt_entry("auth", &blob, &root).is_err());
    }

    #[test]
    fn entry_empty_key_rejected() {
        let root = [0x11; 32];
        let mut e = EntryState {
            counter: 0,
            value: b"v".to_vec(),
        };
        assert!(encrypt_entry("auth", "", &mut e, &root).is_err());
    }

    #[test]
    fn entry_overlong_key_rejected() {
        let root = [0x12; 32];
        let mut e = EntryState {
            counter: 0,
            value: b"v".to_vec(),
        };
        let long_key = "k".repeat(256);
        assert!(encrypt_entry("auth", &long_key, &mut e, &root).is_err());
    }

    #[test]
    fn v2_page_blob_rejected_by_entry_decoder() {
        let root = [0x13; 32];
        let mut state = PageState::default();
        state.set("k", b"v".to_vec());
        let blob = encrypt_page("auth", &mut state, &root).unwrap();
        assert!(decrypt_entry("auth", &blob, &root).is_err());
    }

    #[test]
    fn record_id_is_deterministic_and_blinded() {
        let root = [0x14; 32];
        let key = derive_page_key(&root, "auth");
        let a = entry_record_id(&key, "host-1");
        let b = entry_record_id(&key, "host-1");
        let c = entry_record_id(&key, "host-2");
        assert_eq!(a, b);
        assert_ne!(a, c);
        // Different page → different subkey → different id for the same key.
        let other = derive_page_key(&root, "hosts");
        assert_ne!(a, entry_record_id(&other, "host-1"));
    }

    // ── v2 legacy whole-page format (migration source) ──────────────────────

    #[test]
    fn page_v2_roundtrip() {
        let root = [0x44; 32];
        let mut state = PageState::default();
        state.set("key1", b"value1".to_vec());
        state.set("key2", b"value2".to_vec());

        let blob = encrypt_page("auth", &mut state, &root).unwrap();
        let decoded = decrypt_page("auth", &blob, &root).unwrap();
        assert_eq!(decoded.get("key1"), Some(b"value1".as_slice()));
        assert_eq!(decoded.get("key2"), Some(b"value2".as_slice()));
        // v2 migration baseline: every entry inherits the page counter.
        assert_eq!(decoded.entry("key1").unwrap().counter, 1);
        assert_eq!(decoded.entry("key2").unwrap().counter, 1);
    }

    #[test]
    fn page_v2_wrong_page_name_rejected_on_decrypt() {
        let root = [0x66; 32];
        let mut state = PageState::default();
        state.set("k", b"v".to_vec());
        let blob = encrypt_page("auth", &mut state, &root).unwrap();
        assert!(decrypt_page("hosts", &blob, &root).is_err());
    }

    #[test]
    fn page_v2_tampered_blob_fails_decrypt() {
        let root = [0x88; 32];
        let mut state = PageState::default();
        state.set("k", b"v".to_vec());
        let mut blob = encrypt_page("prefs", &mut state, &root).unwrap();
        let n = blob.len();
        blob[n - 1] ^= 0x01;
        assert!(decrypt_page("prefs", &blob, &root).is_err());
    }

    #[test]
    fn page_v2_wrong_root_fails_decrypt() {
        let mut state = PageState::default();
        state.set("k", b"v".to_vec());
        let blob = encrypt_page("llm", &mut state, &[0xAA; 32]).unwrap();
        assert!(decrypt_page("llm", &blob, &[0xBB; 32]).is_err());
    }

    #[test]
    fn empty_name_rejected() {
        let root = [0x11; 32];
        let mut state = PageState::default();
        assert!(encrypt_page("", &mut state, &root).is_err());
        let mut e = EntryState {
            counter: 0,
            value: b"v".to_vec(),
        };
        assert!(encrypt_entry("", "k", &mut e, &root).is_err());
    }
}
