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
use ml_dsa::{
    KeyExport, Keypair as MlDsaKeypair, MlDsa65, SigningKey as MlDsaSigningKey,
    Signer as MlDsaSigner,
};
use zeroize::{Zeroize, Zeroizing};

/// Length of the Ed25519 public key.
pub const ED25519_PK_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const ED25519_SIG_LEN: usize = 64;

/// Length of an ML-DSA-65 (FIPS 204, category 3) encoded verifying key.
///
/// Sourced from FIPS 204 and cross-checked against the `ml-dsa` crate's own
/// `output_sizes` test (`VerifyingKeySize::<MlDsa65>::USIZE == 1952`); a
/// runtime test in this module re-asserts a produced key hits this length so a
/// crate-version drift can never silently change the consumer-facing shape.
pub const ML_DSA_65_PK_LEN: usize = 1952;
/// Length of an ML-DSA-65 signature.
///
/// 3309 bytes per FIPS 204, cross-checked against the `ml-dsa` crate's
/// `output_sizes` test (`SignatureSize::<MlDsa65>::USIZE == 3309`) and
/// re-asserted on every produced signature in the test suite. hyprstream's
/// `JsSigner` enforces this length exactly, so a wrong constant here would
/// break every hybrid browser RPC silently.
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// HKDF-Extract salt for identity derivation, owned by aegis-vault.
///
/// Restores the original-design domain separation removed in 1f9081c
/// (which chased a cross-backend pubkey-interop goal that was mooted a day
/// later when hyprstream added its own, different salt as a security fix).
/// Identity keys extract under this salt; nothing else in the vault does.
const IDENTITY_HKDF_SALT: &[u8] = b"aegis-identity-hkdf-v1";

/// Per-algorithm HKDF info prefix for Ed25519 purpose keys.
const ED25519_INFO_PREFIX: &[u8] = b"ed25519\0";

/// Per-algorithm HKDF info prefix for the ML-DSA-65 hybrid slot. Each purpose
/// derives a cryptographically independent PQ keypair under this label (see
/// the module doc): the salt domain-separates identity derivation, and the
/// distinct label keeps the PQ key disjoint from the Ed25519 key for the same
/// purpose.
const ML_DSA_65_INFO_PREFIX: &[u8] = b"ml-dsa-65\0";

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

/// Pairwise injectivity check for two algorithm labels: both must be valid
/// (single trailing NUL) and neither may be a prefix of the other. With
/// NUL-free purposes that is the necessary and sufficient condition for
/// `label || purpose` to be injective across the label set — a collision
/// `A||p == B||q` is only possible when one label is a prefix of the other
/// (then the suffix of the longer label is absorbed into the purpose).
const fn labels_injective(a: &[u8], b: &[u8]) -> bool {
    if !is_valid_alg_label(a) || !is_valid_alg_label(b) {
        return false;
    }
    let len = if a.len() < b.len() {
        a.len()
    } else {
        b.len()
    };
    let mut i = 0;
    while i < len {
        if a[i] != b[i] {
            return true;
        }
        i += 1;
    }
    false
}

// Every algorithm label is registered here. This is the compile-time gate the
// `is_valid_alg_label` doc refers to: a malformed label (interior/missing
// NUL) or a prefix collision between labels fails the build, not a test.
const _: () = assert!(is_valid_alg_label(ED25519_INFO_PREFIX));
const _: () = assert!(is_valid_alg_label(ML_DSA_65_INFO_PREFIX));
const _: () = assert!(labels_injective(ED25519_INFO_PREFIX, ML_DSA_65_INFO_PREFIX));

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

/// A derived per-purpose hybrid identity: an Ed25519 signing key plus the
/// cryptographically independent ML-DSA-65 keypair for the same purpose. Both
/// derive from the same root seed under their own algorithm label; the PQ key
/// is never exposed as raw secret material — callers ask the identity to sign.
///
/// Owned, zeroizing on drop: the Ed25519 seed and the ML-DSA-65 seed are each
/// held in a `Zeroizing` wrapper, and the per-purpose string is wiped on drop.
pub struct PurposeIdentity {
    purpose: String,
    signing_key: SigningKey,
    // ML-DSA-65 seed. The `ml_dsa` crate's `SigningKey` does not implement
    // `ZeroizeOnDrop` and expands the seed into large internal polynomial
    // state, so the durable secret is held as the compact 32-byte seed (the
    // canonical private material, mirroring the Ed25519 32-byte seed) and the
    // expanded key is reconstructed transiently per sign. This keeps the
    // long-lived secret under the same zeroize/Drop hygiene as the Ed25519
    // key; the transient expanded key exists only for the duration of a call.
    pq_seed: Zeroizing<[u8; 32]>,
    // Public, non-secret; cached at derive time so reading it never rebuilds
    // the expanded PQ key.
    pq_pubkey: [u8; ML_DSA_65_PK_LEN],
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

        // ── Ed25519 leg ───────────────────────────────────────────────────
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

        // ── ML-DSA-65 leg ─────────────────────────────────────────────────
        // Independent info under the PQ label. The 32-byte HKDF output is
        // exactly the ML-DSA-65 seed size (FIPS 204 ξ). Deterministic
        // keygen-from-seed never touches an RNG.
        let mut pq_info = Vec::with_capacity(ML_DSA_65_INFO_PREFIX.len() + purpose.len());
        pq_info.extend_from_slice(ML_DSA_65_INFO_PREFIX);
        pq_info.extend_from_slice(purpose.as_bytes());
        let pq_seed = hkdf_salted_expand_32(IDENTITY_HKDF_SALT, root_seed, &pq_info);
        pq_info.zeroize();

        let pq_seed_arr = ml_dsa::B32::from(*pq_seed);
        let pq_signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&pq_seed_arr);
        // `pq_signing_key` (expanded secret) is dropped here; only the seed
        // and the public verifying key survive into the identity.
        let pq_vk = MlDsaKeypair::verifying_key(&pq_signing_key);
        let pq_vk_bytes = KeyExport::to_bytes(&pq_vk);
        let pq_vk_slice: &[u8] = pq_vk_bytes.as_ref();
        // Defense-in-depth: the registered constant must match the crate's
        // actual encoded length. (Drift here would break JsSigner.)
        #[allow(clippy::expect_used)]
        let pq_pubkey = pq_vk_slice
            .try_into()
            .expect("ml-dsa MlDsa65 verifying key encodes to ML_DSA_65_PK_LEN bytes");

        Ok(Self {
            purpose: purpose.to_owned(),
            signing_key,
            pq_seed,
            pq_pubkey,
        })
    }

    /// 32-byte Ed25519 public key for this purpose.
    pub fn pubkey(&self) -> [u8; ED25519_PK_LEN] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// ML-DSA-65 public key for this purpose (1952 bytes, FIPS 204 encoded).
    ///
    /// Cryptographically independent of the Ed25519 pubkey: each derives under
    /// its own algorithm label, so compromising one leg exposes nothing about
    /// the other.
    pub fn pq_pubkey(&self) -> [u8; ML_DSA_65_PK_LEN] {
        self.pq_pubkey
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

    /// Sign canonical bytes with the derived ML-DSA-65 key.
    ///
    /// Returns the 3309-byte FIPS 204 signature. Signing is deterministic
    /// (the FIPS 204 optional deterministic variant) — it requires no RNG and
    /// produces a stable signature for a given key + message, matching the
    /// native server verification path. As with [`sign`], message-level domain
    /// separation is the caller's responsibility.
    ///
    /// The expanded PQ signing key is reconstructed from the seed for this
    /// call only, so the long-lived secret material never persists expanded.
    pub fn pq_sign(&self, canonical_bytes: &[u8]) -> [u8; ML_DSA_65_SIG_LEN] {
        let pq_seed_arr = ml_dsa::B32::from(*self.pq_seed);
        let pq_signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&pq_seed_arr);
        let sig = MlDsaSigner::sign(&pq_signing_key, canonical_bytes);
        // The FIPS 204 encoded signature is exactly ML_DSA_65_SIG_LEN bytes; the
        // fixed return type makes that a compile-time contract (hyprstream's
        // JsSigner enforces 3309 exactly), mirroring how `sign` returns a fixed
        // `[u8; ED25519_SIG_LEN]`. The test suite re-asserts the length on
        // every signature produced.
        let encoded = sig.encode();
        let bytes: &[u8] = encoded.as_ref();
        #[allow(clippy::expect_used)]
        bytes
            .try_into()
            .expect("ml-dsa MlDsa65 signature encodes to ML_DSA_65_SIG_LEN bytes")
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

/// Verify an ML-DSA-65 signature produced by `PurposeIdentity::pq_sign`.
/// `pubkey` is the 1952-byte encoded verifying key; `signature` is the
/// 3309-byte FIPS 204 signature. No prehash.
#[cfg(test)]
pub fn verify_pq(pubkey: &[u8], canonical_bytes: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{
        EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature, Verifier, VerifyingKey,
    };
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(pubkey) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&encoded);
    let Ok(sig) = MlDsaSignature::<MlDsa65>::try_from(signature) else {
        return false;
    };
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

    // ── ML-DSA-65 hybrid slot ──────────────────────────────────────────────

    #[test]
    fn pq_pubkey_and_signature_lengths_match_constants() {
        // Cross-check the registered constants against the crate's actual
        // output on every run. If a crate-version drift ever changes the
        // FIPS 204 encoded sizes, this fails loudly instead of silently
        // breaking hyprstream's JsSigner (which enforces 3309 exactly).
        let seed = [0x77; 32];
        let id = PurposeIdentity::derive(&seed, "hyprstream-rpc-envelope-v1").unwrap();
        assert_eq!(id.pq_pubkey().len(), ML_DSA_65_PK_LEN);
        assert_eq!(id.pq_pubkey().len(), 1952);
        let sig = id.pq_sign(b"canonical envelope bytes");
        assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);
        assert_eq!(sig.len(), 3309);
    }

    #[test]
    fn pq_derivation_is_deterministic() {
        let seed = [0x33; 32];
        let a = PurposeIdentity::derive(&seed, "hyprstream-rpc-envelope-v1").unwrap();
        let b = PurposeIdentity::derive(&seed, "hyprstream-rpc-envelope-v1").unwrap();
        assert_eq!(a.pq_pubkey(), b.pq_pubkey());
    }

    #[test]
    fn pq_sign_and_verify_roundtrip() {
        let seed = [0x55; 32];
        let id = PurposeIdentity::derive(&seed, "test-purpose-v1").unwrap();
        let msg = b"hello, post-quantum world";
        let sig = id.pq_sign(msg);
        assert!(verify_pq(&id.pq_pubkey(), msg, &sig));
    }

    #[test]
    fn pq_cross_purpose_signature_does_not_verify() {
        let seed = [0x55; 32];
        let id_a = PurposeIdentity::derive(&seed, "purpose-a").unwrap();
        let id_b = PurposeIdentity::derive(&seed, "purpose-b").unwrap();
        let msg = b"identical bytes";
        let sig_a = id_a.pq_sign(msg);
        // Cross-purpose protection: purpose-a's PQ signature does NOT verify
        // under purpose-b's PQ pubkey because HKDF derives a different seed.
        assert!(!verify_pq(&id_b.pq_pubkey(), msg, &sig_a));
        // Different purposes also yield different PQ pubkeys.
        assert_ne!(id_a.pq_pubkey(), id_b.pq_pubkey());
    }

    #[test]
    fn pq_key_independent_of_ed25519_key() {
        // The design's stated property: the PQ keypair is cryptographically
        // independent of the Ed25519 keypair for the same purpose. Each derives
        // under its own algorithm label, so the two 32-byte seeds are unrelated
        // and the pubkeys share no computable relationship.
        use crate::crypto::hkdf_salted_expand_32;
        let seed = [0x99; 32];
        let id = PurposeIdentity::derive(&seed, "hyprstream-rpc-envelope-v1").unwrap();

        let ed_seed = hkdf_salted_expand_32(
            super::IDENTITY_HKDF_SALT,
            &seed,
            &[ED25519_INFO_PREFIX, b"hyprstream-rpc-envelope-v1"].concat(),
        );
        let pq_seed = hkdf_salted_expand_32(
            super::IDENTITY_HKDF_SALT,
            &seed,
            &[ML_DSA_65_INFO_PREFIX, b"hyprstream-rpc-envelope-v1"].concat(),
        );
        assert_ne!(*ed_seed, *pq_seed);

        // The Ed25519 pubkey is not the PQ pubkey (trivially true — different
        // algorithms, different lengths — but pins that the legs are distinct
        // surfaces, not aliases).
        assert_ne!(id.pubkey().len(), id.pq_pubkey().len());
    }

    #[test]
    fn classical_surface_unchanged_by_pq_slot() {
        // Consumers that do not ask for PQ must be unaffected byte-for-byte:
        // the Ed25519 pubkey/sign shape is exactly as before the PQ leg.
        let seed = [0x11; 32];
        let id = PurposeIdentity::derive(&seed, "classical-purpose-v1").unwrap();
        assert_eq!(id.pubkey().len(), ED25519_PK_LEN);
        let sig = id.sign(b"msg");
        assert_eq!(sig.len(), ED25519_SIG_LEN);
        assert!(verify_purpose(&id.pubkey(), "classical-purpose-v1", b"msg", &sig));
    }
}
