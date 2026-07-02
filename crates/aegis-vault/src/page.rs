//! VaultPage — encrypted-at-rest key/value namespace within the vault.
//!
//! Each page has its own AES-256-GCM subkey derived from the root seed via
//! HKDF with a per-page info string. Page contents are capnp-encoded then
//! AEAD-sealed; the resulting ciphertext is stored verbatim in IDB by the
//! TS shim. The vault crate has no IDB knowledge — it only produces and
//! consumes opaque blobs.
//!
//! Page names are arbitrary UTF-8 strings (1–255 bytes). Well-known names
//! (`hosts`, `auth`, `llm`, `prefs`) are pre-loaded by the TS shim on unlock;
//! all other names are valid but must be loaded explicitly by the caller.
//!
//! Page values are opaque bytes. Encoding (capnp, JSON, etc.) is the
//! consumer's concern — the vault stores and retrieves bytes unchanged.

use crate::crypto::{aead_decrypt, aead_encrypt_with_iv, hkdf_expand_32};
use crate::error::VaultError;
use crate::format::{PageHeader, AEAD_NONCE_LEN};
use crate::page_state_capnp;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// In-memory page state. BTreeMap for deterministic serialization order.
#[derive(Debug, Clone, Default)]
pub struct PageState {
    /// Monotonic counter for sync vector. Bumped on every encrypt.
    pub counter: u64,
    pub entries: BTreeMap<String, Vec<u8>>,
}

impl PageState {
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    pub fn set(&mut self, key: &str, value: Vec<u8>) {
        self.entries.insert(key.to_owned(), value);
    }

    pub fn delete(&mut self, key: &str) {
        self.entries.remove(key);
    }
}

/// Validate a page name: non-empty, at most 255 UTF-8 bytes.
fn validate_page_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty() {
        return Err(VaultError::InvalidArgument("page name must not be empty"));
    }
    if name.len() > 255 {
        return Err(VaultError::InvalidArgument("page name exceeds 255 bytes"));
    }
    Ok(())
}

/// Derive the AES-GCM subkey for a named page.
/// info = "aegis-page-key-v1\0" || page_name
pub fn derive_page_key(root_seed: &[u8; 32], page_name: &str) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(20 + page_name.len());
    info.extend_from_slice(b"aegis-page-key-v1\0");
    info.extend_from_slice(page_name.as_bytes());
    hkdf_expand_32(root_seed, &info)
}

/// Serialize a `PageState` to bytes using capnp.
fn serialize_page_state(state: &PageState) -> Result<Vec<u8>, VaultError> {
    let mut message = capnp::message::Builder::new_default();
    {
        let mut root = message.init_root::<page_state_capnp::page_state::Builder<'_>>();
        root.set_counter(state.counter);
        let mut entries = root.init_entries(
            u32::try_from(state.entries.len())
                .map_err(|_| VaultError::Internal("too many page entries"))?,
        );
        for (i, (k, v)) in state.entries.iter().enumerate() {
            let mut entry = entries.reborrow().get(i as u32);
            entry.set_key(k);
            entry.set_value(v);
        }
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &message)
        .map_err(|_| VaultError::Internal("capnp serialize failed"))?;
    Ok(bytes)
}

/// Deserialize a `PageState` from capnp bytes.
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
        entries.insert(key, value);
    }

    Ok(PageState { counter, entries })
}

/// Encrypt a page state for IDB persistence. Bumps the counter, generates a
/// fresh IV, and returns the full versioned blob ready to write.
pub fn encrypt_page(
    page_name: &str,
    state: &mut PageState,
    root_seed: &[u8; 32],
) -> Result<Vec<u8>, VaultError> {
    validate_page_name(page_name)?;
    state.counter = state.counter.saturating_add(1);

    let plaintext = serialize_page_state(state)?;

    let key = derive_page_key(root_seed, page_name);
    let mut iv = [0u8; AEAD_NONCE_LEN];
    getrandom::getrandom(&mut iv).map_err(|_| VaultError::Internal("getrandom failed"))?;

    let aad = build_page_aad(page_name, state.counter);
    let ct = aead_encrypt_with_iv(&key, &iv, &plaintext, &aad)?;

    let header = PageHeader {
        name: page_name.to_owned(),
        counter: state.counter,
        iv,
    };
    Ok(header.encode_with_body(&ct))
}

/// Decrypt a page blob into its in-memory state.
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

/// AAD for page blobs: "aegis-page-v2\0" || name_len(1) || name || counter(8 LE)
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

    #[test]
    fn page_roundtrip_well_known() {
        let root = [0x44; 32];
        let mut state = PageState::default();
        state.set("key1", b"value1".to_vec());
        state.set("key2", b"value2".to_vec());

        let blob = encrypt_page("auth", &mut state, &root).unwrap();
        assert_eq!(state.counter, 1);

        let decoded = decrypt_page("auth", &blob, &root).unwrap();
        assert_eq!(decoded.counter, 1);
        assert_eq!(decoded.get("key1"), Some(b"value1".as_slice()));
        assert_eq!(decoded.get("key2"), Some(b"value2".as_slice()));
    }

    #[test]
    fn page_roundtrip_arbitrary_name() {
        let root = [0x44; 32];
        let mut state = PageState::default();
        state.set("id1", b"some binary data \x00\x01\x02".to_vec());

        let blob = encrypt_page("ssh-keys", &mut state, &root).unwrap();
        let decoded = decrypt_page("ssh-keys", &blob, &root).unwrap();
        assert_eq!(
            decoded.get("id1"),
            Some(b"some binary data \x00\x01\x02".as_slice())
        );
    }

    #[test]
    fn counter_increments_per_encrypt() {
        let root = [0x55; 32];
        let mut state = PageState::default();
        state.set("k", b"v".to_vec());
        encrypt_page("hosts", &mut state, &root).unwrap();
        encrypt_page("hosts", &mut state, &root).unwrap();
        encrypt_page("hosts", &mut state, &root).unwrap();
        assert_eq!(state.counter, 3);
    }

    #[test]
    fn wrong_page_name_rejected_on_decrypt() {
        let root = [0x66; 32];
        let mut state = PageState::default();
        state.set("k", b"v".to_vec());
        let blob = encrypt_page("auth", &mut state, &root).unwrap();
        assert!(decrypt_page("hosts", &blob, &root).is_err());
    }

    #[test]
    fn tampered_blob_fails_decrypt() {
        let root = [0x88; 32];
        let mut state = PageState::default();
        state.set("k", b"v".to_vec());
        let mut blob = encrypt_page("prefs", &mut state, &root).unwrap();
        let n = blob.len();
        blob[n - 1] ^= 0x01;
        assert!(decrypt_page("prefs", &blob, &root).is_err());
    }

    #[test]
    fn wrong_root_fails_decrypt() {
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
    }
}
