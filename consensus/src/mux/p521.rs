//! P-521 ECDSA with SHA-512 (pin P2), through the RustCrypto `p521` crate.
//!
//! No draft specifies P-521 under CHECKSIGMUX. The prototype's choices
//! (user, 2026-12-14): the public key is SEC1 compressed, 67 bytes
//! (`0x02`/`0x03` || x); the signature is fixed-size `r || s`, 132 bytes;
//! plain ECDSA, so a high `s` is valid (`p521` does not normalize `s`); the
//! message is the 32-byte CHECKSIGMUX signature message, hashed with
//! SHA-512 by the ECDSA algorithm.

use p521::ecdsa::signature::hazmat::PrehashVerifier;
use p521::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};

/// Compressed SEC1 public key size.
pub const KEY_LEN: usize = 67;
/// `r || s` signature size.
pub const SIG_LEN: usize = 132;

/// Verify a 132-byte `r || s` ECDSA signature over `m` (hashed with
/// SHA-512) against a 67-byte compressed key.
pub fn verify(pk: &[u8], m: &[u8], sig: &[u8]) -> bool {
    verify_prehash(pk, &Sha512::digest(m), sig)
}

/// [`verify`] given the SHA-512 digest `z` of the message (for the FIPS
/// 186-4 vectors, which give digests).
pub fn verify_prehash(pk: &[u8], z: &[u8], sig: &[u8]) -> bool {
    if pk.len() != KEY_LEN || !matches!(pk[0], 0x02 | 0x03) || sig.len() != SIG_LEN {
        return false;
    }
    let (Ok(key), Ok(sig)) = (
        VerifyingKey::from_sec1_bytes(pk),
        Signature::from_slice(sig),
    ) else {
        return false;
    };
    key.verify_prehash(z, &sig).is_ok()
}
