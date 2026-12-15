//! The prototype's relay policy (pin P10) under the policy flag
//! `VERIFY_CHECKSIGMUX_RELAY`: a check under a defined scheme outside the
//! node's relay set fails, unless its signature is empty; without the flag
//! (block validation) the set changes nothing. The relay set is process-wide
//! and set once, so this file is its own test binary with one test.

use bitcoin::hashes::Hash as _;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use consensus::error::ScriptError;
use consensus::flags::{
    VERIFY_CHECKSIGMUX, VERIFY_CHECKSIGMUX_RELAY, VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE,
    VERIFY_P2MR, VERIFY_P2SH, VERIFY_TAPROOT, VERIFY_WITNESS,
};
use consensus::mux::{self, FLAG_BIP340, FLAG_BK383};
use consensus::witness::compute_tapleaf_hash;

const BLOCK: u32 = VERIFY_P2SH | VERIFY_WITNESS | VERIFY_TAPROOT | VERIFY_P2MR | VERIFY_CHECKSIGMUX;
const RELAY: u32 = BLOCK | VERIFY_CHECKSIGMUX_RELAY;
const OP_CHECKSIG: u8 = 0xac;
const OP_NOT: u8 = 0x91;

/// Spend a one-leaf P2MR output whose 0xc2 leaf is `<key> OP_CHECKSIG`
/// (then `OP_NOT` when the signature is empty), under `flags`.
fn check(key: &[u8], sig: &[u8], flags: u32) -> Result<(), ScriptError> {
    let mut script = vec![key.len() as u8];
    script.extend(key);
    script.push(OP_CHECKSIG);
    if sig.is_empty() {
        script.push(OP_NOT);
    }
    let root = compute_tapleaf_hash(0xc2, &script);
    let prev = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: ScriptBuf::from_bytes([&[0x52, 0x20][..], &root].concat()),
    };
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([7; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[sig.to_vec(), script, vec![0xc3]]),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    consensus::verify_transaction(&tx, &[prev], flags).map_err(|(_, e)| match e {
        consensus::Error::ErrScript(e) => e,
        other => panic!("not a script error: {other:?}"),
    })
}

#[test]
fn a_scheme_outside_the_relay_set_fails_only_under_the_policy_flag() {
    let bip340 = [&[FLAG_BIP340][..], &[0x11; 32]].concat();
    let bk383 = [&[FLAG_BK383][..], &[0x11; 49]].concat();
    let reserved = [0xf0, 0x01];
    let bad_bip340 = [&[0x22; 64][..], &[0x01]].concat();
    let bad_bk383 = [&[0x22; 97][..], &[0x01]].concat();

    // Before a set is installed every defined scheme is relayed.
    assert!(mux::SCHEMES.iter().all(|s| mux::is_relayed(s.flag)));
    assert_eq!(check(&bk383, &bad_bk383, RELAY), Err(ScriptError::MuxSig));

    // Only defined flags can be named; a refused set installs nothing.
    assert!(mux::set_relayed(&[FLAG_BIP340, 0xf0]).is_err());
    assert!(mux::is_relayed(FLAG_BK383));

    mux::set_relayed(&[FLAG_BIP340]).unwrap();
    assert!(mux::set_relayed(&[FLAG_BK383]).is_err(), "set twice");
    assert!(mux::is_relayed(FLAG_BIP340) && !mux::is_relayed(FLAG_BK383));

    // Outside the set: refused under the policy flag, before verification.
    assert_eq!(
        check(&bk383, &bad_bk383, RELAY),
        Err(ScriptError::MuxFlagNotRelayed)
    );
    // Without it, as in a block, the check runs as usual.
    assert_eq!(check(&bk383, &bad_bk383, BLOCK), Err(ScriptError::MuxSig));
    // An empty signature is not a check under the scheme: never refused.
    assert_eq!(check(&bk383, &[], RELAY), Ok(()));
    // Inside the set: verified as usual.
    assert_eq!(check(&bip340, &bad_bip340, RELAY), Err(ScriptError::MuxSig));
    // A reserved flag keeps its own rule: discouraged, not "not relayed".
    assert_eq!(check(&reserved, &[0x01], RELAY), Ok(()));
    assert_eq!(
        check(
            &reserved,
            &[0x01],
            RELAY | VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE
        ),
        Err(ScriptError::DiscourageUpgradablePubkeyType)
    );
}
