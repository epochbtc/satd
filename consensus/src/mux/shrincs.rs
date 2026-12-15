//! SHRINCS (pin P5), through the `shrincs` crate =0.2.0 (MIT), which
//! implements the SHRINCS draft's `shrincs_verify`.
//!
//! Pinned specification: SHRINCS v0.2.0, bitcoin/bips#2407 at
//! 7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de. That commit ships no test
//! vectors ("still TODO"); the crate's vectors come from the reference
//! implementation at SHRINCS/shrincs-bip f6ec72bc, whose verification the
//! later drafts leave unchanged.
//!
//! The use in a script follows `bip-checkshrincs` (rbitcoin-org/bips
//! cd00adba), the only draft that puts SHRINCS in tapscript: a 48-byte key
//! (`pk_seed || sl_root || sf_root`), the context `bitcoin/tapscript`, and
//! a cost of 750 for a stateless signature (indicator byte 255) and 75
//! otherwise. Under CHECKSIGMUX the key carries its flag, `key_version` is
//! that flag rather than `bip-checkshrincs`' 0x03, and the hash_type byte
//! has already been taken off by the leaf rules.

/// SHRINCS public key size.
pub const KEY_LEN: usize = 48;
/// Shortest signature: stateful with one tree level (indicator 254).
pub const SIG_MIN: usize = 548;
/// Longest signature: stateless (indicator 255).
pub const SIG_MAX: usize = 5777;
/// The context string of `bip-checkshrincs`.
pub const CONTEXT: &[u8] = b"bitcoin/tapscript";
/// Cost of a stateless signature.
pub const COST_STATELESS: i64 = 750;
/// Cost of a stateful signature, and of an empty `signature_data`.
pub const COST_STATEFUL: i64 = 75;

/// The cost of a check, by the signature's indicator byte.
pub fn cost(sig: &[u8]) -> i64 {
    if sig.first() == Some(&255) {
        COST_STATELESS
    } else {
        COST_STATEFUL
    }
}

/// `shrincs_verify(m, sig, "bitcoin/tapscript", pk)`.
pub fn verify(pk: &[u8], m: &[u8], sig: &[u8]) -> bool {
    pk.len() == KEY_LEN && shrincs::verify(m, sig, CONTEXT, pk)
}
