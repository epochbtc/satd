//! CHECKSIGMUX (prototype): leaf version 0xc2 and its signature schemes.
//!
//! Implements the pqc-workgroup drafts at commit
//! `ae38afd094107eb123dd9c947f541d47a7c3be413029e9520d0975c62ff2df18`:
//! `leaf-version-0xc2.mediawiki` (the opcode rules) and
//! `schnorr-bip340.mediawiki` (flag 0x02). Enforced only with
//! [`crate::flags::VERIFY_CHECKSIGMUX`], which the node sets on regtest
//! under `-test=checksigmux`.
//!
//! Every public key in a 0xc2 leaf is `flag || pubkey_data`. A flag in
//! [`SCHEMES`] is defined: its verifier runs and its cost is charged
//! against the input's budget after verification. Every other flag is
//! reserved, and a check against it passes.
//!
//! Where the two drafts disagree, the leaf version draft wins: it strips a
//! mandatory `hash_type` byte (0x00 refused) from every non-empty signature
//! before the scheme sees it, so flag 0x02 receives exactly the 64-byte
//! BIP 340 signature and a bare 64-byte signature fails. The flag 0x02
//! draft's 64-byte `SIGHASH_DEFAULT` form is unreachable under that rule.

/// The CHECKSIGMUX leaf version.
pub const LEAF_VERSION_CHECKSIGMUX: u8 = 0xc2;

/// Largest stack element in a 0xc2 leaf, on the initial stack and in
/// pushes ("Resource Limits", 520 in leaf version 0xc0).
pub const MAX_ELEMENT_SIZE: usize = 6000;

/// Flag 0x02: BIP 340 Schnorr over secp256k1 (`schnorr-bip340.mediawiki`).
pub const FLAG_BIP340: u8 = 0x02;

/// BIP 340's sigop cost under CHECKSIGMUX: 50, as in leaf version 0xc0,
/// charged whether verification succeeds or fails.
pub const COST_BIP340: i64 = 50;

/// A scheme's verifier: `(pubkey_data, signature_data, message)` to
/// `(result, cost)`.
pub type VerifyFn = fn(&[u8], &[u8], Option<&[u8; 32]>) -> (bool, i64);

/// A defined signature scheme.
pub struct Scheme {
    /// The flag byte that selects the scheme.
    pub flag: u8,
    /// A short name for logs, RPC and the walkthrough.
    pub name: &'static str,
    /// Verify `signature_data` against `pubkey_data` and the signature
    /// message, which is `None` when it cannot be computed (the result is
    /// then false). Returns the result and the cost to charge, which must
    /// be positive and depend only on the inputs.
    pub verify: VerifyFn,
}

/// The defined schemes. A flag not listed is reserved.
pub static SCHEMES: &[Scheme] = &[Scheme {
    flag: FLAG_BIP340,
    name: "bip340",
    verify: verify_bip340,
}];

/// The scheme a flag selects, or `None` for a reserved flag.
pub fn scheme(flag: u8) -> Option<&'static Scheme> {
    SCHEMES.iter().find(|s| s.flag == flag)
}

/// A `hash_type` the leaf version draft accepts: those of BIP 341 except
/// `SIGHASH_DEFAULT` (0x00).
pub fn is_valid_hash_type(hash_type: u8) -> bool {
    matches!(hash_type, 0x01..=0x03 | 0x81..=0x83)
}

/// Flag 0x02. The draft's checks on sizes, then BIP 340 `Verify`. The
/// `hash_type` was split off and checked by the caller.
fn verify_bip340(pubkey_data: &[u8], signature_data: &[u8], msg: Option<&[u8; 32]>) -> (bool, i64) {
    let ok = (|| {
        let msg = msg?;
        let key = bitcoin::secp256k1::XOnlyPublicKey::from_slice(pubkey_data).ok()?;
        let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(signature_data).ok()?;
        let msg = bitcoin::secp256k1::Message::from_digest(*msg);
        crate::sighash::secp_ctx()
            .verify_schnorr(&sig, &msg, &key)
            .ok()
    })()
    .is_some();
    (ok, COST_BIP340)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_are_unique_and_costs_positive() {
        for (i, a) in SCHEMES.iter().enumerate() {
            assert!(
                SCHEMES[i + 1..].iter().all(|b| b.flag != a.flag),
                "{}",
                a.name
            );
            let (ok, cost) = (a.verify)(&[], &[], None);
            assert!(!ok && cost > 0, "{}", a.name);
        }
        assert!(scheme(FLAG_BIP340).is_some());
        assert!(scheme(0x00).is_none() && scheme(0x01).is_none() && scheme(0xff).is_none());
    }

    #[test]
    fn hash_types() {
        for h in 0u8..=255 {
            let want = matches!(h, 1 | 2 | 3 | 0x81 | 0x82 | 0x83);
            assert_eq!(is_valid_hash_type(h), want, "{h:#x}");
        }
    }
}
