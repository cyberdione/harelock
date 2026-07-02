//! Per-purpose identity derivation and signing.
//!
//! Each "purpose" string deterministically derives its own Ed25519 keypair
//! from the vault's root seed via HKDF-SHA256. Different purposes produce
//! cryptographically independent keys with no observable relationship even
//! if a single per-purpose private key is later compromised.
//!
//! HKDF derivation (vault-independent, algorithm-agile):
//! `HKDF-SHA256(salt = "aegis-identity-hkdf-v1", ikm = root_seed,
//! info = "ed25519\0" || purpose)`.
//!
//! - The **salt** domain-separates identity keys at the HKDF-Extract stage,
//!   so they are structurally disjoint from every other derivation off the
//!   root seed (page keys, meta, capability wraps) and from any other
//!   application that ever touches the same seed material. It is an
//!   aegis-vault-owned string on purpose: the vault does not import another
//!   project's derivation constants, and consumers must treat vault pubkeys
//!   as opaque rather than re-deriving them.
//! - The **algorithm label** in the info binds the signature algorithm into
//!   the derivation, keeping the scheme algorithm-agile: a future ML-DSA-65
//!   hybrid slot derives under `"ml-dsa-65\0" || purpose` and is
//!   cryptographically independent of the Ed25519 key for the same purpose.
//! - Purposes are validated at the boundary: non-empty, ≤255 bytes, no NUL
//!   bytes, and the `aegis-` prefix is reserved for internal derivations.
//!
//! Signing uses raw Ed25519 over the caller-supplied canonical bytes.
//! Cross-protocol protection comes from the per-purpose key derivation:
//! a signature made under purpose A cannot verify under purpose B's pubkey.
//! Within a purpose, message-level domain separation is the caller's
//! responsibility (frame or tag the bytes you sign).

use crate::crypto::hkdf_salted_expand_32;
use crate::error::VaultError;
#[cfg(test)]
use ed25519_dalek::VerifyingKey;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroize;

/// Length of the Ed25519 public key.
pub const ED25519_PK_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const ED25519_SIG_LEN: usize = 64;

/// HKDF-Extract salt for identity derivation, owned by aegis-vault.
///
/// Restores the original-design domain separation removed in 1f9081c
/// (which chased a cross-backend pubkey-interop goal that was mooted a day
/// later when hyprstream added its own, different salt as a security fix).
/// Identity keys extract under this salt; nothing else in the vault does.
const IDENTITY_HKDF_SALT: &[u8] = b"aegis-identity-hkdf-v1";

/// Per-algorithm HKDF info prefix for Ed25519 purpose keys.
const ED25519_INFO_PREFIX: &[u8] = b"ed25519\0";

/// Contract for algorithm-label constants: exactly one NUL, as the final
/// byte. This — together with the NUL ban on purposes — is what makes
/// `label || purpose` injective. Every new label (e.g. a future
/// `b"ml-dsa-65\0"`) must be registered in the compile-time assertion below;
/// a label with an interior NUL or a missing terminator would silently
/// break injectivity.
const fn is_valid_alg_label(label: &[u8]) -> bool {
    if label.is_empty() {
        return false;
    }
    let mut i = 0;
    let mut nuls = 0;
    while i < label.len() {
        if label[i] == 0 {
            nuls += 1;
        }
        i += 1;
    }
    nuls == 1 && label[label.len() - 1] == 0
}
const _: () = assert!(is_valid_alg_label(ED25519_INFO_PREFIX));

/// Purpose prefix reserved for the vault's internal derivations.
/// Matched case-insensitively after stripping leading ASCII whitespace —
/// the salt (not this check) is the real cross-namespace separation, but
/// the reservation should not be trivially skirted by `"AEGIS-"` or
/// `" aegis-"` variants.
const RESERVED_PURPOSE_PREFIX: &[u8] = b"aegis-";

/// True if `purpose` starts with the reserved prefix, ignoring ASCII case
/// and leading ASCII whitespace.
fn is_reserved_purpose(purpose: &str) -> bool {
    let trimmed = purpose.trim_start().as_bytes();
    trimmed.len() >= RESERVED_PURPOSE_PREFIX.len()
        && trimmed[..RESERVED_PURPOSE_PREFIX.len()].eq_ignore_ascii_case(RESERVED_PURPOSE_PREFIX)
}

/// A derived per-purpose Ed25519 signing key. Owned, zeroizing on drop.
pub struct PurposeIdentity {
    purpose: String,
    signing_key: SigningKey,
}

impl PurposeIdentity {
    /// Derive a purpose identity from the vault root seed.
    /// `purpose` is a stable string label like "hyprstream-rpc-envelope-v1".
    pub fn derive(root_seed: &[u8; 32], purpose: &str) -> Result<Self, VaultError> {
        if purpose.is_empty() {
            return Err(VaultError::InvalidArgument("purpose must be non-empty"));
        }
        if purpose.len() > 255 {
            return Err(VaultError::InvalidArgument(
                "purpose must be at most 255 bytes",
            ));
        }
        // Boundary hardening (defense-in-depth on top of the salt): NUL is
        // the internal info-field separator, and `aegis-` purposes are
        // reserved so a caller can never alias an internal derivation label.
        if purpose.contains('\0') {
            return Err(VaultError::InvalidArgument(
                "purpose must not contain NUL bytes",
            ));
        }
        if is_reserved_purpose(purpose) {
            return Err(VaultError::InvalidArgument(
                "the 'aegis-' purpose prefix is reserved for internal use",
            ));
        }
        // info = algorithm label || purpose. The trailing NUL on the label
        // plus the NUL ban above make the encoding injective.
        let mut info = Vec::with_capacity(ED25519_INFO_PREFIX.len() + purpose.len());
        info.extend_from_slice(ED25519_INFO_PREFIX);
        info.extend_from_slice(purpose.as_bytes());
        let derived = hkdf_salted_expand_32(IDENTITY_HKDF_SALT, root_seed, &info);
        info.zeroize();
        // ed25519-dalek SigningKey takes a 32-byte seed. Auto-deref turns
        // &Zeroizing<[u8; 32]> into &[u8; 32].
        let signing_key = SigningKey::from_bytes(&derived);
        // `derived` (Zeroizing) wipes itself on drop.
        Ok(Self {
            purpose: purpose.to_owned(),
            signing_key,
        })
    }

    /// 32-byte Ed25519 public key for this purpose.
    pub fn pubkey(&self) -> [u8; ED25519_PK_LEN] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Sign canonical bytes with the derived Ed25519 key.
    ///
    /// Signs `canonical_bytes` directly — domain separation is the caller's
    /// responsibility (e.g., Cap'n Proto canonical envelope serialization).
    /// This matches the native server verification path which verifies
    /// `Ed25519(pubkey, canonical_bytes)` without prehashing.
    ///
    /// Note: Ed25519 signatures are malleable under non-strict verification
    /// (RFC 8032 `verify` accepts non-canonical encodings that
    /// `verify_strict` rejects). Consumers must never use signature bytes
    /// as a unique identifier, dedup key, or hash-table key — key off the
    /// signed message (and signer pubkey) instead.
    pub fn sign(&self, canonical_bytes: &[u8]) -> [u8; ED25519_SIG_LEN] {
        let sig = self.signing_key.sign(canonical_bytes);
        sig.to_bytes()
    }
}

impl Drop for PurposeIdentity {
    fn drop(&mut self) {
        // ed25519-dalek SigningKey already implements zeroize internally
        // when the `zeroize` feature is enabled, so this is belt-and-braces:
        // explicitly wipe our purpose string copy too. The string itself
        // is not secret but we wipe to keep heap hygiene predictable.
        self.purpose.zeroize();
    }
}

/// Verify a signature produced by `PurposeIdentity::sign`.
/// Signs raw canonical_bytes with Ed25519 — no prehash.
#[cfg(test)]
pub fn verify_purpose(
    pubkey: &[u8; ED25519_PK_LEN],
    _purpose: &str,
    canonical_bytes: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> bool {
    use ed25519_dalek::{Signature, Verifier};
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    vk.verify(canonical_bytes, &sig).is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::str_to_string)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_deterministic() {
        let seed = [0x11; 32];
        let a = PurposeIdentity::derive(&seed, "hyprstream-rpc-envelope-v1").unwrap();
        let b = PurposeIdentity::derive(&seed, "hyprstream-rpc-envelope-v1").unwrap();
        assert_eq!(a.pubkey(), b.pubkey());
    }

    #[test]
    fn different_purposes_yield_different_keys() {
        let seed = [0x11; 32];
        let a = PurposeIdentity::derive(&seed, "hyprstream-rpc-envelope-v1").unwrap();
        let b = PurposeIdentity::derive(&seed, "ssh-user-cert-v1").unwrap();
        assert_ne!(a.pubkey(), b.pubkey());
    }

    #[test]
    fn different_seeds_yield_different_keys() {
        let s1 = [0x11; 32];
        let s2 = [0x22; 32];
        let a = PurposeIdentity::derive(&s1, "p").unwrap();
        let b = PurposeIdentity::derive(&s2, "p").unwrap();
        assert_ne!(a.pubkey(), b.pubkey());
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let seed = [0x99; 32];
        let id = PurposeIdentity::derive(&seed, "test-purpose-v1").unwrap();
        let msg = b"hello, world";
        let sig = id.sign(msg);
        assert!(verify_purpose(&id.pubkey(), "test-purpose-v1", msg, &sig));
    }

    #[test]
    fn cross_purpose_signature_does_not_verify() {
        let seed = [0x99; 32];
        let id_a = PurposeIdentity::derive(&seed, "purpose-a").unwrap();
        let id_b = PurposeIdentity::derive(&seed, "purpose-b").unwrap();
        let msg = b"identical bytes";
        let sig_a = id_a.sign(msg);
        // Cross-purpose protection: purpose-a's signature does NOT verify
        // under purpose-b's pubkey because HKDF derives different keys.
        assert!(!verify_purpose(&id_b.pubkey(), "purpose-b", msg, &sig_a));
    }

    #[test]
    fn empty_purpose_rejected() {
        let seed = [0x11; 32];
        assert!(PurposeIdentity::derive(&seed, "").is_err());
    }

    #[test]
    fn long_purpose_rejected() {
        let seed = [0x11; 32];
        let long = "x".repeat(256);
        assert!(PurposeIdentity::derive(&seed, &long).is_err());
    }

    #[test]
    fn nul_purpose_rejected() {
        let seed = [0x11; 32];
        // A NUL could otherwise alias internal info-field separators,
        // e.g. the page-key derivation label "aegis-page-key-v1\0<name>".
        assert!(PurposeIdentity::derive(&seed, "aegis-page-key-v1\0auth").is_err());
        assert!(PurposeIdentity::derive(&seed, "p\0q").is_err());
    }

    #[test]
    fn reserved_aegis_purpose_rejected() {
        let seed = [0x11; 32];
        assert!(PurposeIdentity::derive(&seed, "aegis-capability-v1").is_err());
        assert!(PurposeIdentity::derive(&seed, "aegis-anything").is_err());
        // Case and leading-whitespace variants are also rejected.
        assert!(PurposeIdentity::derive(&seed, "AEGIS-capability-v1").is_err());
        assert!(PurposeIdentity::derive(&seed, "Aegis-Anything").is_err());
        assert!(PurposeIdentity::derive(&seed, " aegis-padded").is_err());
        assert!(PurposeIdentity::derive(&seed, "\taegis-tabbed").is_err());
        // Non-prefix occurrences are fine.
        assert!(PurposeIdentity::derive(&seed, "not-aegis-thing").is_ok());
    }

    #[test]
    fn identity_derivation_disjoint_from_unsalted_namespace() {
        use crate::crypto::{hkdf_expand_32, hkdf_salted_expand_32};
        let seed = [0x11; 32];
        // Even for byte-identical info, the salted identity extract must
        // produce different output than the unsalted namespace used by page
        // keys / meta / capability — the collision removed by 1f9081c and
        // restored here cannot recur regardless of boundary validation.
        let info = b"aegis-page-key-v1\0auth";
        let salted = hkdf_salted_expand_32(super::IDENTITY_HKDF_SALT, &seed, info);
        let unsalted = hkdf_expand_32(&seed, info);
        assert_ne!(*salted, *unsalted);
    }

    #[test]
    fn algorithm_label_bound_into_derivation() {
        use crate::crypto::hkdf_salted_expand_32;
        let seed = [0x11; 32];
        // The same purpose under a different algorithm label must yield an
        // independent key (hybrid ML-DSA slots derive under their own label).
        let ed = PurposeIdentity::derive(&seed, "some-purpose-v1").unwrap();
        let other = hkdf_salted_expand_32(
            super::IDENTITY_HKDF_SALT,
            &seed,
            b"ml-dsa-65\0some-purpose-v1",
        );
        assert_ne!(
            ed.pubkey(),
            SigningKey::from_bytes(&other).verifying_key().to_bytes()
        );
    }
}
