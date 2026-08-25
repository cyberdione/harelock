//! On-disk blob layout for the meta record and per-page records.
//!
//! Wire formats:
//!
//! ```text
//! META blob (IDB key "meta-v1"):
//!   [0]      version: u8 = 1
//!   [1]      kdf_id:  u8 = 1   // Argon2id
//!   [2..6]   argon2_m: u32 LE  // memory cost (KiB)
//!   [6..8]   argon2_t: u16 LE  // time cost
//!   [8]      argon2_p: u8      // parallelism
//!   [9]      aead_id: u8 = 1   // AES-256-GCM
//!   [10..42] kdf_salt: [u8; 32]
//!   [42..54] root_seed_iv:  [u8; 12]
//!   [54..102] root_seed_ct: [u8; 48]   // 32 plaintext + 16 GCM tag
//!   [102..104] webauthn_blob_len: u16 LE
//!   [104..104+N] webauthn_blob (optional, AES-GCM payload)
//! ```
//!
//! ```text
//! PAGE blob v2 (IDB key "page:<name>") — legacy, read-only (migration source):
//!   [0]        version: u8 = 2
//!   [1]        name_len: u8    // UTF-8 byte length of page name (1..=255)
//!   [2..2+N]   name: [u8; N]  // UTF-8 page name
//!   [2+N..2+N+8]   counter: u64 LE
//!   [2+N+8..2+N+20] iv: [u8; 12]
//!   [2+N+20..] ciphertext + 16-byte tag
//! ```
//!
//! ```text
//! ENTRY blob v3 (IDB key "page-v3:<name>:<hex(entry_id)>") — current write format:
//!   [0]        version: u8 = 3
//!   [1]        name_len: u8    // UTF-8 byte length of page name (1..=255)
//!   [2..2+N]   name: [u8; N]  // UTF-8 page name
//!   [2+N..2+N+32]  entry_id: [u8; 32]  // blinded id, see page::entry_record_id
//!   [2+N+32..2+N+40]  counter: u64 LE  // per-entry monotonic counter
//!   [2+N+40..2+N+52]  iv: [u8; 12]
//!   [2+N+52..] ciphertext + 16-byte tag
//!
//!   The plaintext payload is `[key_len: u8][key: UTF-8][value: bytes]` — the
//!   entry key lives INSIDE the ciphertext so per-entry records do not leak
//!   entry names; the IDB record key and the header carry only the blinded
//!   entry_id. The AAD binds (page name, entry_id, counter), so a ciphertext
//!   cannot be relocated to another entry or page.
//! ```

use crate::error::VaultError;

pub const META_VERSION: u8 = 1;
/// Legacy whole-page blob format. v2 blobs are READ for migration only;
/// new writes are always per-entry v3 records.
pub const PAGE_VERSION: u8 = 2;
/// Current per-entry record write format.
pub const ENTRY_VERSION: u8 = 3;

pub const KDF_ARGON2ID: u8 = 1;
pub const AEAD_AES256GCM: u8 = 1;
pub const ARGON2_M_KIB: u32 = 19 * 1024;
pub const ARGON2_T: u16 = 2;
pub const ARGON2_P: u8 = 1;
pub const KDF_SALT_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;

pub const ROOT_SEED_LEN: usize = 32;
pub const ROOT_SEED_CT_LEN: usize = ROOT_SEED_LEN + AEAD_TAG_LEN;

/// Length of the blinded per-entry record id (HMAC-SHA256 output).
pub const ENTRY_ID_LEN: usize = 32;

const META_HEADER_LEN: usize = 1 // version
    + 1 // kdf_id
    + 4 // argon2_m
    + 2 // argon2_t
    + 1 // argon2_p
    + 1 // aead_id
    + KDF_SALT_LEN
    + AEAD_NONCE_LEN
    + ROOT_SEED_CT_LEN
    + 2; // webauthn_blob_len

/// Decoded meta blob header. Owned, no borrows from the input.
#[derive(Debug, Clone)]
pub struct MetaHeader {
    pub version: u8,
    pub kdf_id: u8,
    pub argon2_m: u32,
    pub argon2_t: u16,
    pub argon2_p: u8,
    pub aead_id: u8,
    pub kdf_salt: [u8; KDF_SALT_LEN],
    pub root_seed_iv: [u8; AEAD_NONCE_LEN],
    pub root_seed_ct: [u8; ROOT_SEED_CT_LEN],
    /// Empty if no WebAuthn enrollment present.
    pub webauthn_blob: Vec<u8>,
}

impl MetaHeader {
    pub fn encode(&self) -> Result<Vec<u8>, VaultError> {
        let wa_len: u16 = u16::try_from(self.webauthn_blob.len())
            .map_err(|_| VaultError::Format("webauthn blob exceeds u16::MAX"))?;
        let mut out = Vec::with_capacity(META_HEADER_LEN + self.webauthn_blob.len());
        out.push(self.version);
        out.push(self.kdf_id);
        out.extend_from_slice(&self.argon2_m.to_le_bytes());
        out.extend_from_slice(&self.argon2_t.to_le_bytes());
        out.push(self.argon2_p);
        out.push(self.aead_id);
        out.extend_from_slice(&self.kdf_salt);
        out.extend_from_slice(&self.root_seed_iv);
        out.extend_from_slice(&self.root_seed_ct);
        out.extend_from_slice(&wa_len.to_le_bytes());
        out.extend_from_slice(&self.webauthn_blob);
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, VaultError> {
        if buf.len() < META_HEADER_LEN {
            return Err(VaultError::Format("meta blob truncated"));
        }
        let version = buf[0];
        if version != META_VERSION {
            return Err(VaultError::Format("unsupported meta blob version"));
        }
        let kdf_id = buf[1];
        if kdf_id != KDF_ARGON2ID {
            return Err(VaultError::Format("unsupported KDF"));
        }
        // Direct byte indexing: buf length ≥ META_HEADER_LEN was checked above.
        let argon2_m = u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let argon2_t = u16::from_le_bytes([buf[6], buf[7]]);
        let argon2_p = buf[8];
        let aead_id = buf[9];
        if aead_id != AEAD_AES256GCM {
            return Err(VaultError::Format("unsupported AEAD"));
        }
        let mut kdf_salt = [0u8; KDF_SALT_LEN];
        kdf_salt.copy_from_slice(&buf[10..10 + KDF_SALT_LEN]);
        let mut root_seed_iv = [0u8; AEAD_NONCE_LEN];
        root_seed_iv.copy_from_slice(&buf[42..42 + AEAD_NONCE_LEN]);
        let mut root_seed_ct = [0u8; ROOT_SEED_CT_LEN];
        root_seed_ct.copy_from_slice(&buf[54..54 + ROOT_SEED_CT_LEN]);

        let wa_len_off = 54 + ROOT_SEED_CT_LEN;
        let wa_len = u16::from_le_bytes([buf[wa_len_off], buf[wa_len_off + 1]]) as usize;
        let wa_start = wa_len_off + 2;
        if buf.len() < wa_start + wa_len {
            return Err(VaultError::Format("meta blob webauthn payload truncated"));
        }
        let webauthn_blob = buf[wa_start..wa_start + wa_len].to_vec();

        Ok(Self {
            version,
            kdf_id,
            argon2_m,
            argon2_t,
            argon2_p,
            aead_id,
            kdf_salt,
            root_seed_iv,
            root_seed_ct,
            webauthn_blob,
        })
    }
}

/// Decoded page blob header (the encrypted body is held alongside).
#[derive(Debug, Clone)]
pub struct PageHeader {
    pub name: String,
    pub counter: u64,
    pub iv: [u8; AEAD_NONCE_LEN],
}

impl PageHeader {
    /// Encode as a v2 blob: `[2, name_len, name..., counter(8 LE), iv(12), body...]`.
    pub fn encode_with_body(&self, body: &[u8]) -> Vec<u8> {
        let name_bytes = self.name.as_bytes();
        let name_len = name_bytes.len().min(255) as u8;
        let header_len = 1 + 1 + name_len as usize + 8 + AEAD_NONCE_LEN;
        let mut out = Vec::with_capacity(header_len + body.len());
        out.push(PAGE_VERSION);
        out.push(name_len);
        out.extend_from_slice(&name_bytes[..name_len as usize]);
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.iv);
        out.extend_from_slice(body);
        out
    }

    /// Decode a v2 page blob. Returns the parsed header and a slice into `buf`
    /// pointing at the ciphertext (with trailing AEAD tag).
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), VaultError> {
        if buf.len() < 2 {
            return Err(VaultError::Format("page blob truncated"));
        }
        if buf[0] != PAGE_VERSION {
            return Err(VaultError::Format("unsupported page blob version"));
        }
        let name_len = buf[1] as usize;
        if name_len == 0 {
            return Err(VaultError::Format("page name must not be empty"));
        }
        let name_end = 2 + name_len;
        let counter_end = name_end + 8;
        let iv_end = counter_end + AEAD_NONCE_LEN;
        if buf.len() < iv_end {
            return Err(VaultError::Format("page blob truncated"));
        }
        let name = std::str::from_utf8(&buf[2..name_end])
            .map_err(|_| VaultError::Format("page name not valid UTF-8"))?
            .to_owned();
        let counter = u64::from_le_bytes([
            buf[name_end],
            buf[name_end + 1],
            buf[name_end + 2],
            buf[name_end + 3],
            buf[name_end + 4],
            buf[name_end + 5],
            buf[name_end + 6],
            buf[name_end + 7],
        ]);
        let mut iv = [0u8; AEAD_NONCE_LEN];
        iv.copy_from_slice(&buf[counter_end..iv_end]);
        Ok((Self { name, counter, iv }, &buf[iv_end..]))
    }
}

/// Decoded v3 per-entry record header (the encrypted body is held alongside).
///
/// The header carries the blinded `entry_id`, never the entry key — the key
/// is inside the ciphertext payload. `entry_id` is bound into the AAD, so a
/// record cannot be replayed under a different IDB key.
#[derive(Debug, Clone)]
pub struct EntryHeader {
    pub name: String,
    pub entry_id: [u8; ENTRY_ID_LEN],
    pub counter: u64,
    pub iv: [u8; AEAD_NONCE_LEN],
}

impl EntryHeader {
    /// Encode as a v3 blob:
    /// `[3, name_len, name..., entry_id(32), counter(8 LE), iv(12), body...]`.
    pub fn encode_with_body(&self, body: &[u8]) -> Vec<u8> {
        let name_bytes = self.name.as_bytes();
        let name_len = name_bytes.len().min(255) as u8;
        let header_len = 1 + 1 + name_len as usize + ENTRY_ID_LEN + 8 + AEAD_NONCE_LEN;
        let mut out = Vec::with_capacity(header_len + body.len());
        out.push(ENTRY_VERSION);
        out.push(name_len);
        out.extend_from_slice(&name_bytes[..name_len as usize]);
        out.extend_from_slice(&self.entry_id);
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.iv);
        out.extend_from_slice(body);
        out
    }

    /// Decode a v3 entry blob. Returns the parsed header and a slice into
    /// `buf` pointing at the ciphertext (with trailing AEAD tag).
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), VaultError> {
        if buf.len() < 2 {
            return Err(VaultError::Format("entry blob truncated"));
        }
        if buf[0] != ENTRY_VERSION {
            return Err(VaultError::Format("unsupported entry blob version"));
        }
        let name_len = buf[1] as usize;
        if name_len == 0 {
            return Err(VaultError::Format("page name must not be empty"));
        }
        let name_end = 2 + name_len;
        let id_end = name_end + ENTRY_ID_LEN;
        let counter_end = id_end + 8;
        let iv_end = counter_end + AEAD_NONCE_LEN;
        if buf.len() < iv_end {
            return Err(VaultError::Format("entry blob truncated"));
        }
        let name = std::str::from_utf8(&buf[2..name_end])
            .map_err(|_| VaultError::Format("page name not valid UTF-8"))?
            .to_owned();
        let mut entry_id = [0u8; ENTRY_ID_LEN];
        entry_id.copy_from_slice(&buf[name_end..id_end]);
        let counter = u64::from_le_bytes([
            buf[id_end],
            buf[id_end + 1],
            buf[id_end + 2],
            buf[id_end + 3],
            buf[id_end + 4],
            buf[id_end + 5],
            buf[id_end + 6],
            buf[id_end + 7],
        ]);
        let mut iv = [0u8; AEAD_NONCE_LEN];
        iv.copy_from_slice(&buf[counter_end..iv_end]);
        Ok((
            Self {
                name,
                entry_id,
                counter,
                iv,
            },
            &buf[iv_end..],
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::str_to_string)]
mod tests {
    use super::*;

    #[test]
    fn meta_roundtrip_no_webauthn() {
        let h = MetaHeader {
            version: META_VERSION,
            kdf_id: KDF_ARGON2ID,
            argon2_m: ARGON2_M_KIB,
            argon2_t: ARGON2_T,
            argon2_p: ARGON2_P,
            aead_id: AEAD_AES256GCM,
            kdf_salt: [0x42; KDF_SALT_LEN],
            root_seed_iv: [0xAB; AEAD_NONCE_LEN],
            root_seed_ct: [0xCD; ROOT_SEED_CT_LEN],
            webauthn_blob: Vec::new(),
        };
        let encoded = h.encode().unwrap();
        let decoded = MetaHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.version, META_VERSION);
        assert_eq!(decoded.argon2_m, ARGON2_M_KIB);
        assert_eq!(decoded.kdf_salt, [0x42; KDF_SALT_LEN]);
        assert_eq!(decoded.root_seed_ct, [0xCD; ROOT_SEED_CT_LEN]);
        assert!(decoded.webauthn_blob.is_empty());
    }

    #[test]
    fn meta_roundtrip_with_webauthn() {
        let wa = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34];
        let h = MetaHeader {
            version: META_VERSION,
            kdf_id: KDF_ARGON2ID,
            argon2_m: ARGON2_M_KIB,
            argon2_t: ARGON2_T,
            argon2_p: ARGON2_P,
            aead_id: AEAD_AES256GCM,
            kdf_salt: [0x01; KDF_SALT_LEN],
            root_seed_iv: [0x02; AEAD_NONCE_LEN],
            root_seed_ct: [0x03; ROOT_SEED_CT_LEN],
            webauthn_blob: wa.clone(),
        };
        let encoded = h.encode().unwrap();
        let decoded = MetaHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.webauthn_blob, wa);
    }

    #[test]
    fn page_roundtrip() {
        let body = vec![0xAA; 64];
        let h = PageHeader {
            name: "auth".to_owned(),
            counter: 42,
            iv: [0x09; AEAD_NONCE_LEN],
        };
        let encoded = h.encode_with_body(&body);
        let (decoded, ct) = PageHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.name, "auth");
        assert_eq!(decoded.counter, 42);
        assert_eq!(decoded.iv, [0x09; AEAD_NONCE_LEN]);
        assert_eq!(ct, &body[..]);
    }

    #[test]
    fn page_arbitrary_name_roundtrip() {
        let body = vec![0xBB; 32];
        let h = PageHeader {
            name: "ssh-keys".to_owned(),
            counter: 7,
            iv: [0x11; AEAD_NONCE_LEN],
        };
        let encoded = h.encode_with_body(&body);
        let (decoded, ct) = PageHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.name, "ssh-keys");
        assert_eq!(decoded.counter, 7);
        assert_eq!(ct, &body[..]);
    }

    #[test]
    fn page_rejects_truncated() {
        let buf = vec![2u8; 4];
        assert!(PageHeader::decode(&buf).is_err());
    }

    #[test]
    fn page_rejects_empty_name() {
        let mut blob = vec![0u8; 30];
        blob[0] = 2;
        blob[1] = 0; // name_len = 0
        assert!(PageHeader::decode(&blob).is_err());
    }

    #[test]
    fn page_rejects_unknown_version() {
        let mut blob = vec![0u8; 30];
        blob[0] = 99;
        assert!(PageHeader::decode(&blob).is_err());
    }

    #[test]
    fn entry_roundtrip() {
        let body = vec![0xCC; 48];
        let h = EntryHeader {
            name: "auth".to_owned(),
            entry_id: [0x77; ENTRY_ID_LEN],
            counter: 9,
            iv: [0x21; AEAD_NONCE_LEN],
        };
        let encoded = h.encode_with_body(&body);
        let (decoded, ct) = EntryHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.name, "auth");
        assert_eq!(decoded.entry_id, [0x77; ENTRY_ID_LEN]);
        assert_eq!(decoded.counter, 9);
        assert_eq!(decoded.iv, [0x21; AEAD_NONCE_LEN]);
        assert_eq!(ct, &body[..]);
    }

    #[test]
    fn entry_rejects_truncated() {
        let blob = vec![3u8; 10];
        assert!(EntryHeader::decode(&blob).is_err());
    }

    #[test]
    fn entry_rejects_v2_blob() {
        let body = vec![0xAA; 16];
        let h = PageHeader {
            name: "auth".to_owned(),
            counter: 1,
            iv: [0x09; AEAD_NONCE_LEN],
        };
        let v2 = h.encode_with_body(&body);
        assert!(EntryHeader::decode(&v2).is_err());
        // ...and the v2 reader rejects a v3 blob.
        let e = EntryHeader {
            name: "auth".to_owned(),
            entry_id: [0x77; ENTRY_ID_LEN],
            counter: 1,
            iv: [0x21; AEAD_NONCE_LEN],
        };
        let v3 = e.encode_with_body(&body);
        assert!(PageHeader::decode(&v3).is_err());
    }
}
