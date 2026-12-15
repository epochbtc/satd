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

pub mod bk;
pub mod finney;
pub mod p521;
pub mod shrincs;
pub mod weierstrass;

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

// Placeholder flags (pin P1): no draft assigns a CHECKSIGMUX flag to these
// schemes, so the prototype uses 0xE0-0xEF. They are not proposals.

/// bk383 Schnorr: PLACEHOLDER flag.
pub const FLAG_BK383: u8 = 0xe0;
/// bk511 Schnorr: PLACEHOLDER flag.
pub const FLAG_BK511: u8 = 0xe1;
/// Finney-512 Schnorr: PLACEHOLDER flag.
pub const FLAG_FINNEY512: u8 = 0xe2;

/// P-521 ECDSA: PLACEHOLDER flag.
pub const FLAG_P521: u8 = 0xe3;
/// SHRINCS: PLACEHOLDER flag.
pub const FLAG_SHRINCS: u8 = 0xe4;

/// bk383's cost: its weight in `bip-bk-tapscript`.
pub const COST_BK383: i64 = 147;
/// bk511's cost: its weight in `bip-bk-tapscript`.
pub const COST_BK511: i64 = 195;
/// Finney-512's cost: its per-check charge in the Finney-512 draft BIP.
pub const COST_FINNEY512: i64 = 190;
/// P-521's cost: PROVISIONAL, the prototype's own (user, 2026-12-14). No
/// proposal gives one. Measured as `bip-bk-tapscript` measures (50 times the
/// P-521 / BIP 340 verification time ratio, `tests/mux_verify_times.rs`),
/// RustCrypto's `p521` needs about 844, but a one-key spend's budget is
/// only about 258, so every such spend would fail. 204 is the cap
/// `bip-bk-tapscript` applies to its own weights: the witness bytes one
/// more check adds under CHECKSIGMUX (1 + 132 + 1 signature, 1 + 68 key
/// push, 1 opcode), so an n-of-n script never exhausts its budget.
pub const COST_P521: i64 = 204;

/// A scheme's verifier: `(pubkey_data, signature_data, message)` to
/// `(result, cost)`.
pub type VerifyFn = fn(&[u8], &[u8], Option<&[u8; 32]>) -> (bool, i64);

/// A defined signature scheme.
pub struct Scheme {
    /// The flag byte that selects the scheme.
    pub flag: u8,
    /// A short name for logs, RPC and the walkthrough.
    pub name: &'static str,
    /// `pubkey_data` length in bytes (after the flag).
    pub key_len: usize,
    /// `signature_data` lengths in bytes (before the hash_type byte).
    pub sig_len: std::ops::RangeInclusive<usize>,
    /// The highest cost charged per check with a non-empty signature.
    pub cost: i64,
    /// Verify `signature_data` against `pubkey_data` and the signature
    /// message, which is `None` when it cannot be computed (the result is
    /// then false). Returns the result and the cost to charge, which must
    /// be positive and depend only on the inputs.
    pub verify: VerifyFn,
}

/// The defined schemes. A flag not listed is reserved.
pub static SCHEMES: &[Scheme] = &[
    Scheme {
        flag: FLAG_BIP340,
        name: "bip340",
        key_len: 32,
        sig_len: 64..=64,
        cost: COST_BIP340,
        verify: verify_bip340,
    },
    Scheme {
        flag: FLAG_BK383,
        name: "bk383",
        key_len: 48,
        sig_len: 96..=96,
        cost: COST_BK383,
        verify: |pk, sig, msg| {
            let ok = msg.is_some_and(|m| bk::bk383().verify(pk, m, sig));
            (ok, COST_BK383)
        },
    },
    Scheme {
        flag: FLAG_BK511,
        name: "bk511",
        key_len: 64,
        sig_len: 128..=128,
        cost: COST_BK511,
        verify: |pk, sig, msg| {
            let ok = msg.is_some_and(|m| bk::bk511().verify(pk, m, sig));
            (ok, COST_BK511)
        },
    },
    Scheme {
        flag: FLAG_FINNEY512,
        name: "finney512",
        key_len: 64,
        sig_len: 128..=128,
        cost: COST_FINNEY512,
        verify: |pk, sig, msg| {
            let ok = msg.is_some_and(|m| finney::verify(pk, m, sig));
            (ok, COST_FINNEY512)
        },
    },
    Scheme {
        flag: FLAG_P521,
        name: "p521",
        key_len: p521::KEY_LEN,
        sig_len: p521::SIG_LEN..=p521::SIG_LEN,
        cost: COST_P521,
        verify: |pk, sig, msg| {
            let ok = msg.is_some_and(|m| p521::verify(pk, m, sig));
            (ok, COST_P521)
        },
    },
    Scheme {
        flag: FLAG_SHRINCS,
        name: "shrincs",
        key_len: shrincs::KEY_LEN,
        sig_len: shrincs::SIG_MIN..=shrincs::SIG_MAX,
        cost: shrincs::COST_STATELESS,
        verify: |pk, sig, msg| {
            let ok = msg.is_some_and(|m| shrincs::verify(pk, m, sig));
            (ok, shrincs::cost(sig))
        },
    },
];

/// The defined flags this node relays and mines, when set (pin P10).
static RELAYED: std::sync::OnceLock<[bool; 256]> = std::sync::OnceLock::new();

/// Set the defined flags to relay and mine, once, at start-up. Every flag
/// must be defined. Until it is set, every defined flag is relayed.
pub fn set_relayed(flags: &[u8]) -> Result<(), String> {
    let mut set = [false; 256];
    for &f in flags {
        if scheme(f).is_none() {
            return Err(format!("flag {f:#04x} is not a defined CHECKSIGMUX scheme"));
        }
        set[usize::from(f)] = true;
    }
    RELAYED
        .set(set)
        .map_err(|_| "the CHECKSIGMUX relay set is already set".to_string())
}

/// Whether this node relays and mines checks under `flag`. Consulted only
/// under [`crate::flags::VERIFY_CHECKSIGMUX_RELAY`], a policy flag.
pub fn is_relayed(flag: u8) -> bool {
    RELAYED.get().is_none_or(|set| set[usize::from(flag)])
}

/// The scheme named `name` in [`SCHEMES`].
pub fn scheme_by_name(name: &str) -> Option<&'static Scheme> {
    SCHEMES.iter().find(|s| s.name == name)
}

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
            assert!(!ok && cost > 0 && cost <= a.cost, "{}", a.name);
            for len in [*a.sig_len.start(), *a.sig_len.end()] {
                let sig = vec![0xff; len];
                let (ok, cost) = (a.verify)(&vec![0; a.key_len], &sig, Some(&[0; 32]));
                assert!(!ok && cost > 0 && cost <= a.cost, "{}", a.name);
            }
            assert!(
                a.flag == FLAG_BIP340 || (0xe0..=0xef).contains(&a.flag),
                "{}",
                a.name
            );
        }
        assert!(scheme(FLAG_BIP340).is_some());
        assert!(scheme(0x00).is_none() && scheme(0x01).is_none() && scheme(0xff).is_none());
    }

    /// Each check costs at most the witness bytes it adds, so an n-of-n
    /// script of one scheme never exhausts its budget (`bip-bk-tapscript`'s
    /// rule): the signature item with its hash_type byte and length prefix,
    /// the key push with its flag, and the opcode.
    #[test]
    fn no_check_costs_more_than_the_bytes_it_adds() {
        fn compact_size(n: usize) -> usize {
            if n < 0xfd { 1 } else { 3 }
        }
        fn push_size(n: usize) -> usize {
            match n {
                0..=75 => 1,
                76..=255 => 2,
                _ => 3,
            }
        }
        for a in SCHEMES {
            // Shortest signature as stateful (0xfe..), longest as stateless (0xff..).
            for (len, fill) in [(*a.sig_len.start(), 0xfe), (*a.sig_len.end(), 0xff)] {
                let (_, cost) = (a.verify)(&vec![0; a.key_len], &vec![fill; len], Some(&[0; 32]));
                let item = len + 1;
                let key = a.key_len + 1;
                let added = compact_size(item) + item + push_size(key) + key + 1;
                assert!(
                    cost as usize <= added,
                    "{} at {len} bytes: cost {cost} > {added}",
                    a.name
                );
            }
        }
    }

    #[test]
    fn hash_types() {
        for h in 0u8..=255 {
            let want = matches!(h, 1 | 2 | 3 | 0x81 | 0x82 | 0x83);
            assert_eq!(is_valid_hash_type(h), want, "{h:#x}");
        }
    }
}
