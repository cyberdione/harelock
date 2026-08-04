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
//!   the derivation, keeping the scheme algorithm-agile: the ML-DSA-65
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
use ml_dsa::{MlDsa65, Seed as MlDsaSeed, SigningKey as MlDsaSigningKey};
use std::cell::OnceCell;
use zeroize::{Zeroize, Zeroizing};

/// Length of the Ed25519 public key.
pub const ED25519_PK_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const ED25519_SIG_LEN: usize = 64;

/// Length of the ML-DSA-65 public key (FIPS 204 encoded form).
pub const MLDSA65_PK_LEN: usize = 1952;
/// Length of an ML-DSA-65 signature (FIPS 204 encoded form).
pub const MLDSA65_SIG_LEN: usize = 3309;

/// HKDF-Extract salt for identity derivation, owned by aegis-vault.
///
/// Restores the original-design domain separation removed in 1f9081c
/// (which chased a cross-backend pubkey-interop goal that was mooted a day
/// later when hyprstream added its own, different salt as a security fix).
/// Identity keys extract under this salt; nothing else in the vault does.
const IDENTITY_HKDF_SALT: &[u8] = b"aegis-identity-hkdf-v1";

/// Per-algorithm HKDF info prefix for Ed25519 purpose keys.
const ED25519_INFO_PREFIX: &[u8] = b"ed25519\0";

/// Per-algorithm HKDF info prefix for ML-DSA-65 purpose keys.
///
/// Registered in the compile-time injectivity assertion below alongside
/// [`ED25519_INFO_PREFIX`]. The ML-DSA-65 keypair for a purpose derives from
/// the same root seed under this label; because the label + NUL-purpose ban
/// makes `label || purpose` injective, the ML-DSA-65 and Ed25519 derivations
/// consume disjoint HKDF inputs and are cryptographically independent.
const MLDSA65_INFO_PREFIX: &[u8] = b"ml-dsa-65\0";

/// Contract for algorithm-label constants: exactly one NUL, as the final
/// byte. This — together with the NUL ban on purposes — is what makes
/// `label || purpose` injective. Every label (e.g. `b"ml-dsa-65\0"`) must
/// be registered in the compile-time assertion below; a label with an
/// interior NUL or a missing terminator would silently break injectivity.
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

/// Pairwise distinguishability of two algorithm labels: both must be
/// well-formed (single trailing NUL) and neither may be a prefix of the
/// other. With NUL-free purposes this is the necessary and sufficient
/// condition for the label set to keep `label || purpose` injective — a
/// collision `A||p == B||q` is only possible when one label is a prefix of
/// the other (the suffix of the longer label is then absorbed into the
/// purpose). For two distinct well-formed labels this also rules out the
/// degenerate case of registering the same label twice.
const fn labels_injective(a: &[u8], b: &[u8]) -> bool {
    if !is_valid_alg_label(a) || !is_valid_alg_label(b) {
        return false;
    }
    let len = if a.len() < b.len() { a.len() } else { b.len() };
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
// NUL) fails the build, and the pairwise assertion fails the build if a new
// label collides with (is a prefix of, or equals) an existing one. Either
// would silently break `label || purpose` injectivity; a failing build is the
// correct response.
const _: () = assert!(is_valid_alg_label(ED25519_INFO_PREFIX));
const _: () = assert!(is_valid_alg_label(MLDSA65_INFO_PREFIX));
const _: () = assert!(labels_injective(ED25519_INFO_PREFIX, MLDSA65_INFO_PREFIX));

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

/// A derived per-purpose identity: a classical Ed25519 signing key plus an
/// ML-DSA-65 post-quantum signing key, both derived from the same vault root
/// seed under their own algorithm labels.
///
/// The long-lived secret copies zeroize on drop: the Ed25519 seed via
/// ed25519-dalek's `zeroize` feature, the PQ seed via its `Zeroizing`
/// wrapper, and the lazily materialized ml-dsa `SigningKey` via its own
/// `ZeroizeOnDrop`. The PQ dependency does **not** wipe the *transient*
/// keygen intermediates that `SigningKey::from_seed` produces internally
/// (the SHAKE absorb state and the `rhop`/`K` values the private
/// polynomials expand from) — that is the same class of exposure the
/// classical path already accepts inside ed25519-dalek's `from_bytes`,
/// and there is no memory-disclosure primitive in the browser threat
/// model to exploit it. See THREATMODEL.md.
///
/// The ML-DSA-65 keypair is only constructed when a PQ accessor is first
/// called, so consumers that never ask for PQ pay only a single
/// HKDF-SHA256 on derive; the expensive ML-DSA keygen never runs for them.
pub struct PurposeIdentity {
    purpose: String,
    signing_key: SigningKey,
    /// 32-byte ML-DSA-65 seed, derived under `MLDSA65_INFO_PREFIX || purpose`.
    /// This is PQ private-key material; `Zeroizing` wipes it on drop.
    pq_seed: Zeroizing<[u8; 32]>,
    /// ML-DSA-65 signing key materialized from `pq_seed` on first PQ use.
    /// `SigningKey<MlDsa65>` implements `ZeroizeOnDrop`, so it self-wipes.
    pq_signing_key: OnceCell<MlDsaSigningKey<MlDsa65>>,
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

        // ML-DSA-65 seed for this purpose, derived under its own algorithm
        // label from the same salt/seed. Different info → key material that
        // is cryptographically independent of the Ed25519 key above.
        let mut pq_info = Vec::with_capacity(MLDSA65_INFO_PREFIX.len() + purpose.len());
        pq_info.extend_from_slice(MLDSA65_INFO_PREFIX);
        pq_info.extend_from_slice(purpose.as_bytes());
        let pq_seed = hkdf_salted_expand_32(IDENTITY_HKDF_SALT, root_seed, &pq_info);
        pq_info.zeroize();

        Ok(Self {
            purpose: purpose.to_owned(),
            signing_key,
            pq_seed,
            pq_signing_key: OnceCell::new(),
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

    /// Materialize the ML-DSA-65 signing key from the derived seed on first
    /// PQ use. ML-DSA keygen is the expensive part of PQ signing, so it is
    /// deferred until a PQ accessor is actually called — classical-only
    /// consumers never pay it.
    fn pq_key(&self) -> &MlDsaSigningKey<MlDsa65> {
        self.pq_signing_key.get_or_init(|| {
            let mut seed = MlDsaSeed::default();
            seed.as_mut_slice().copy_from_slice(self.pq_seed.as_ref());
            let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
            // Wipe the transient local copy of the PQ seed; the durable copy
            // lives in `pq_seed`, which zeroizes on drop. `Seed: Zeroize` is
            // available under ml-dsa's `zeroize` feature.
            seed.zeroize();
            sk
        })
    }

    /// ML-DSA-65 public key (FIPS 204 encoded, 1952 bytes) for this purpose.
    ///
    /// Independent of the Ed25519 pubkey for the same purpose: the two
    /// keypairs derive under different HKDF info labels. Intended to be
    /// supplied to a verifier as the post-quantum half of a hybrid pair.
    pub fn pq_pubkey(&self) -> [u8; MLDSA65_PK_LEN] {
        // `SigningKey::as_ref()` reads the verifying key precomputed at
        // construction (stable `AsRef` surface), avoiding a per-call
        // matrix recompute. The encoded key is exactly `MLDSA65_PK_LEN`:
        // `Array` → `[u8; N]` is a length-checked `From`, so a wrong
        // constant would be a compile error here, not a runtime panic.
        self.pq_key().as_ref().encode().into()
    }

    /// Sign canonical bytes with the derived ML-DSA-65 key.
    ///
    /// Uses ML-DSA deterministic signing (empty context, no prehash),
    /// producing a fixed 3309-byte FIPS 204 signature. The verifier checks
    /// `ML-DSA-65(pq_pubkey, canonical_bytes)` directly. As with [`sign`],
    /// message-level domain separation is the caller's responsibility: frame
    /// or tag the bytes before signing.
    pub fn pq_sign(&self, canonical_bytes: &[u8]) -> Result<[u8; MLDSA65_SIG_LEN], VaultError> {
        // The deterministic `Signer::try_sign` path is exactly
        // `raw_sign_deterministic(msg, &[])` — the stable trait surface
        // rather than the dependency's `#[doc(hidden)]` helper. The encoded
        // signature is exactly `MLDSA65_SIG_LEN` (length-checked `From`, as
        // in `pq_pubkey`), so no runtime length panic can reach the wasm
        // boundary on an upstream encoding change.
        let sig = ml_dsa::Signer::try_sign(self.pq_key(), canonical_bytes)
            .map_err(|_| VaultError::Internal("ml-dsa-65 sign failed"))?;
        Ok(sig.encode().into())
    }
}

impl Drop for PurposeIdentity {
    fn drop(&mut self) {
        // ed25519-dalek SigningKey already implements zeroize internally
        // when the `zeroize` feature is enabled, so this is belt-and-braces:
        // explicitly wipe our purpose string copy too. The string itself
        // is not secret but we wipe to keep heap hygiene predictable.
        //
        // The durable PQ secret copies self-wipe via their own Drop impls:
        // `pq_seed` is `Zeroizing` and `pq_signing_key` holds an ml-dsa
        // `SigningKey` whose stored fields are wiped by its `ZeroizeOnDrop`
        // under the `zeroize` feature. The dependency does not wipe the
        // transient `from_seed` intermediates (see the struct doc) — out of
        // our reach here.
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
///
/// `pubkey` is the 1952-byte FIPS 204 encoded verifying key, `signature` is
/// the 3309-byte encoded signature. Deterministic signing path, no prehash.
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

    #[test]
    fn pq_pubkey_is_correct_length() {
        let seed = [0x11; 32];
        let id = PurposeIdentity::derive(&seed, "hyprstream-rpc-envelope-v1").unwrap();
        // FIPS 204 ML-DSA-65 encoded public key is exactly 1952 bytes.
        assert_eq!(id.pq_pubkey().len(), MLDSA65_PK_LEN);
    }

    #[test]
    fn pq_keypair_independent_of_classical() {
        use crate::crypto::hkdf_salted_expand_32;
        let seed = [0x11; 32];
        let id = PurposeIdentity::derive(&seed, "hyprstream-rpc-envelope-v1").unwrap();
        // The design's stated property: the ML-DSA-65 key derives under a
        // different algorithm label, so its seed material is unrelated to the
        // Ed25519 seed material for the same purpose. Prove it at the HKDF
        // level (the inputs are byte-disjoint by label) and at the pubkey
        // level (different algorithms, different sizes).
        let ed = hkdf_salted_expand_32(
            IDENTITY_HKDF_SALT,
            &seed,
            b"ed25519\0hyprstream-rpc-envelope-v1",
        );
        let pq = hkdf_salted_expand_32(
            IDENTITY_HKDF_SALT,
            &seed,
            b"ml-dsa-65\0hyprstream-rpc-envelope-v1",
        );
        assert_ne!(*ed, *pq);
        assert_eq!(id.pubkey().len(), ED25519_PK_LEN);
        assert_eq!(id.pq_pubkey().len(), MLDSA65_PK_LEN);
    }

    #[test]
    fn pq_sign_produces_3309_byte_signature() {
        let seed = [0x77; 32];
        let id = PurposeIdentity::derive(&seed, "sign-len-purpose").unwrap();
        let sig = id.pq_sign(b"message").unwrap();
        assert_eq!(sig.len(), MLDSA65_SIG_LEN);
    }

    #[test]
    fn pq_sign_and_verify_roundtrip() {
        let seed = [0x42; 32];
        let purpose = "hyprstream-rpc-envelope-v1";
        let id = PurposeIdentity::derive(&seed, purpose).unwrap();
        let pk = id.pq_pubkey();

        // Independently reconstruct the keypair from the PQ seed to (a) prove
        // the exported pubkey is the correct FIPS-204 key for this derivation
        // and (b) obtain a verifier without depending on pubkey-bytes decode
        // ergonomics.
        use crate::crypto::hkdf_salted_expand_32;
        let pq_seed = hkdf_salted_expand_32(
            IDENTITY_HKDF_SALT,
            &seed,
            b"ml-dsa-65\0hyprstream-rpc-envelope-v1",
        );
        let mut s = MlDsaSeed::default();
        s.as_mut_slice().copy_from_slice(&*pq_seed);
        let ref_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&s);
        let ref_vk = ref_sk.as_ref();

        // Exported pubkey matches the independently constructed keypair.
        assert_eq!(&pk[..], ref_vk.encode().as_slice());

        // Deterministic signing matches the reference key exactly.
        let msg = b"hybrid envelope canonical bytes";
        let sig = id.pq_sign(msg).unwrap();
        let ref_sig = ml_dsa::Signer::try_sign(&ref_sk, msg).unwrap();
        assert_eq!(&sig[..], ref_sig.encode().as_slice());

        // The exported signature verifies under the pubkey.
        let sig_obj = ml_dsa::Signature::<MlDsa65>::try_from(&sig[..]).unwrap();
        assert!(ref_vk.verify_with_context(msg, &[], &sig_obj));

        // A different message does not verify.
        assert!(!ref_vk.verify_with_context(b"wrong message", &[], &sig_obj));
    }

    #[test]
    fn pq_derivation_is_deterministic_across_calls() {
        let seed = [0x55; 32];
        let a = PurposeIdentity::derive(&seed, "stable-purpose-v1").unwrap();
        let b = PurposeIdentity::derive(&seed, "stable-purpose-v1").unwrap();
        assert_eq!(a.pq_pubkey(), b.pq_pubkey());
        assert_eq!(a.pq_sign(b"msg").unwrap(), b.pq_sign(b"msg").unwrap());
    }

    #[test]
    fn classical_surface_unchanged_without_pq() {
        // A consumer that never calls a PQ accessor is entirely unaffected:
        // the Ed25519 derivation is untouched (byte-identical keys/signatures)
        // and the expensive ML-DSA keygen never runs. This proves the
        // classical surface keeps working without asking for PQ.
        let seed = [0x99; 32];
        let id = PurposeIdentity::derive(&seed, "classical-only-v1").unwrap();
        let msg = b"classical surface unchanged";
        let sig = id.sign(msg);
        assert!(verify_purpose(&id.pubkey(), "classical-only-v1", msg, &sig));
        // A signature from a *different* purpose's key still does not verify
        // under this key — classical cross-purpose protection is intact.
        let other = PurposeIdentity::derive(&seed, "other-purpose").unwrap();
        let other_sig = other.sign(msg);
        assert!(!verify_purpose(
            &id.pubkey(),
            "classical-only-v1",
            msg,
            &other_sig
        ));
    }

    #[test]
    fn pq_sign_verifies_via_exported_pubkey() {
        // Consumer-path verification: reconstruct the verifying key from the
        // exported pubkey bytes and confirm the exported signature validates.
        let seed = [0x5a; 32];
        let id = PurposeIdentity::derive(&seed, "verify-pq-purpose").unwrap();
        let msg = b"canonical bytes";
        let sig = id.pq_sign(msg).unwrap();
        assert!(verify_pq(&id.pq_pubkey(), msg, &sig));
        // A different message does not verify.
        assert!(!verify_pq(&id.pq_pubkey(), b"wrong message", &sig));
    }

    #[test]
    fn pq_cross_purpose_signature_does_not_verify() {
        // Cross-purpose protection for the PQ leg: a signature made under one
        // purpose must NOT verify under another purpose's PQ pubkey, because
        // HKDF derives a different ML-DSA-65 seed per purpose. This mirrors
        // the classical cross-purpose guarantee.
        let seed = [0x55; 32];
        let id_a = PurposeIdentity::derive(&seed, "purpose-a").unwrap();
        let id_b = PurposeIdentity::derive(&seed, "purpose-b").unwrap();
        let msg = b"identical bytes";
        let sig_a = id_a.pq_sign(msg).unwrap();
        assert!(!verify_pq(&id_b.pq_pubkey(), msg, &sig_a));
        // Different purposes also yield different PQ pubkeys.
        assert_ne!(id_a.pq_pubkey(), id_b.pq_pubkey());
    }
}
