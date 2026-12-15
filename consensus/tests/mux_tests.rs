//! CHECKSIGMUX (leaf version 0xc2) under the prototype's `VERIFY_CHECKSIGMUX`
//! flag, with flag 0x02 (BIP 340). One test per rule of the drafts at
//! pqc-workgroup/CHECKSIGMUX ae38afd094107eb123dd9c947f541d47a7c3be413029e9520d0975c62ff2df18
//! (`leaf-version-0xc2.mediawiki`, `schnorr-bip340.mediawiki`).
//!
//! The signature message is built here by hand from BIP 341 and BIP 342, not
//! with the consensus crate's code, and checked against rust-bitcoin for
//! `key_version` 0 (rust-bitcoin cannot set another).

use bitcoin::consensus::Encodable;
use bitcoin::hashes::{Hash as _, HashEngine as _, sha256};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TaprootBuilder};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Witness,
};
use consensus::error::ScriptError;
use consensus::flags::{
    VERIFY_CHECKSIGMUX, VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE,
    VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION, VERIFY_P2MR, VERIFY_P2SH, VERIFY_TAPROOT,
    VERIFY_WITNESS,
};
use consensus::witness::compute_tapleaf_hash;

const CONSENSUS: u32 =
    VERIFY_P2SH | VERIFY_WITNESS | VERIFY_TAPROOT | VERIFY_P2MR | VERIFY_CHECKSIGMUX;
const MUX: u8 = 0xc2;
const OP_0: u8 = 0x00;
const OP_TRUE: u8 = 0x51;
const OP_2: u8 = 0x52;
const OP_DROP: u8 = 0x75;
const OP_DUP: u8 = 0x76;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_NOT: u8 = 0x91;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_CHECKSIGADD: u8 = 0xba;
const OP_PUSHDATA2: u8 = 0x4d;
const SIGHASH_ALL: u8 = 0x01;

fn push(data: &[u8]) -> Vec<u8> {
    match data.len() {
        0..=75 => [&[data.len() as u8][..], data].concat(),
        76..=255 => [&[0x4c, data.len() as u8][..], data].concat(),
        n => [&[OP_PUSHDATA2][..], &(n as u16).to_le_bytes(), data].concat(),
    }
}

fn spend(spk: &ScriptBuf, witness: Vec<Vec<u8>>) -> (Transaction, Vec<TxOut>) {
    let prev = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: spk.clone(),
    };
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([7; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&witness),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: ScriptBuf::from_bytes(vec![OP_TRUE]),
        }],
    };
    (tx, vec![prev])
}

fn verify(tx: &Transaction, prevs: &[TxOut], flags: u32) -> Result<(), ScriptError> {
    consensus::verify_transaction(tx, prevs, flags).map_err(|(_, e)| match e {
        consensus::Error::ErrScript(e) => e,
        other => panic!("not a script error: {other:?}"),
    })
}

/// A one-leaf P2MR output: the depth-zero control block and the output.
fn p2mr(version: u8, script: &[u8]) -> (Vec<u8>, ScriptBuf) {
    let root = compute_tapleaf_hash(version, script);
    (
        vec![version | 1],
        ScriptBuf::from_bytes([&[0x52, 0x20][..], &root].concat()),
    )
}

fn sha(f: impl FnOnce(&mut sha256::HashEngine)) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    f(&mut e);
    sha256::Hash::from_engine(e).to_byte_array()
}

/// BIP 341 `SigMsg(SIGHASH_ALL, ext_flag = 1)` plus BIP 342's extension, for
/// input 0 with no annex and no code separator, tagged `TapSighash`.
fn message(
    tx: &Transaction,
    prevs: &[TxOut],
    leaf_version: u8,
    script: &[u8],
    key_version: u8,
) -> [u8; 32] {
    let mut e = bitcoin::TapSighash::engine();
    e.input(&[0x00, SIGHASH_ALL]);
    tx.version.consensus_encode(&mut e).unwrap();
    tx.lock_time.consensus_encode(&mut e).unwrap();
    e.input(&sha(|h| {
        tx.input
            .iter()
            .for_each(|i| drop(i.previous_output.consensus_encode(h)))
    }));
    e.input(&sha(|h| {
        prevs.iter().for_each(|p| drop(p.value.consensus_encode(h)))
    }));
    e.input(&sha(|h| {
        prevs
            .iter()
            .for_each(|p| drop(p.script_pubkey.consensus_encode(h)))
    }));
    e.input(&sha(|h| {
        tx.input
            .iter()
            .for_each(|i| drop(i.sequence.consensus_encode(h)))
    }));
    e.input(&sha(|h| {
        tx.output.iter().for_each(|o| drop(o.consensus_encode(h)))
    }));
    e.input(&[2]); // spend_type: ext_flag 1, no annex
    e.input(&0u32.to_le_bytes());
    e.input(&compute_tapleaf_hash(leaf_version, script));
    e.input(&[key_version]);
    e.input(&u32::MAX.to_le_bytes());
    bitcoin::TapSighash::from_engine(e).to_byte_array()
}

struct Signer {
    keypair: Keypair,
}

impl Signer {
    fn new(seed: u8) -> Self {
        let secp = Secp256k1::new();
        Self {
            keypair: Keypair::from_seckey_slice(&secp, &[seed; 32]).unwrap(),
        }
    }

    fn xonly(&self) -> [u8; 32] {
        self.keypair.x_only_public_key().0.serialize()
    }

    /// The CHECKSIGMUX public key: flag 0x02, then the x-only key.
    fn mux_key(&self) -> Vec<u8> {
        [&[0x02][..], &self.xonly()].concat()
    }

    /// The 64-byte BIP 340 signature over a message.
    fn sign(&self, msg: [u8; 32]) -> Vec<u8> {
        Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(msg), &self.keypair)
            .as_ref()
            .to_vec()
    }
}

/// Sign input 0 under leaf 0xc2 with key_version 0x02 and SIGHASH_ALL,
/// put `[sig, script, control]` in the witness, and verify.
fn signed(
    signer: &Signer,
    script: &[u8],
    control: &[u8],
    spk: &ScriptBuf,
) -> (Transaction, Vec<TxOut>) {
    let (mut tx, prevs) = spend(spk, vec![]);
    let mut sig = signer.sign(message(&tx, &prevs, MUX, script, 0x02));
    sig.push(SIGHASH_ALL);
    tx.input[0].witness = Witness::from_slice(&[sig, script.to_vec(), control.to_vec()]);
    (tx, prevs)
}

fn checksig_script(key: &[u8]) -> Vec<u8> {
    [push(key), vec![OP_CHECKSIG]].concat()
}

#[test]
fn the_hand_built_message_matches_rust_bitcoin_for_key_version_zero() {
    let script = vec![OP_TRUE];
    let (_, spk) = p2mr(0xc0, &script);
    let (tx, prevs) = spend(&spk, vec![]);
    let leaf =
        TapLeafHash::from_script(bitcoin::Script::from_bytes(&script), LeafVersion::TapScript);
    let theirs = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(0, &Prevouts::All(&prevs), leaf, TapSighashType::All)
        .unwrap();
    assert_eq!(
        message(&tx, &prevs, 0xc0, &script, 0),
        theirs.to_byte_array()
    );
}

#[test]
fn a_flag_0x02_signature_with_its_hash_type_byte_spends() {
    let signer = Signer::new(0x11);
    let script = checksig_script(&signer.mux_key());
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = signed(&signer, &script, &control, &spk);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()));

    // The signature covers the outputs.
    let mut changed = tx.clone();
    changed.output[0].value = Amount::from_sat(89_999);
    assert_eq!(
        verify(&changed, &prevs, CONSENSUS),
        Err(ScriptError::MuxSig)
    );
}

#[test]
fn the_message_commits_to_the_flag_as_key_version() {
    let signer = Signer::new(0x11);
    let script = checksig_script(&signer.mux_key());
    let (control, spk) = p2mr(MUX, &script);
    let (mut tx, prevs) = spend(&spk, vec![]);
    // Signed as leaf 0xc0 would sign it: key_version 0.
    let mut sig = signer.sign(message(&tx, &prevs, MUX, &script, 0x00));
    sig.push(SIGHASH_ALL);
    tx.input[0].witness = Witness::from_slice(&[sig, script.clone(), control]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Err(ScriptError::MuxSig));
}

#[test]
fn a_bare_64_byte_signature_fails() {
    // The leaf version draft makes the hash_type byte mandatory; the flag
    // 0x02 draft's 64-byte SIGHASH_DEFAULT form is unreachable (see
    // consensus::mux). Whatever the last byte, the 64 bytes are read as 63
    // of signature and one hash_type, and the spend fails.
    let signer = Signer::new(0x11);
    let script = checksig_script(&signer.mux_key());
    let (control, spk) = p2mr(MUX, &script);
    for key_version in [0x00, 0x02] {
        let (mut tx, prevs) = spend(&spk, vec![]);
        let sig = signer.sign(message(&tx, &prevs, MUX, &script, key_version));
        assert_eq!(sig.len(), 64);
        tx.input[0].witness = Witness::from_slice(&[sig.clone(), script.clone(), control.clone()]);
        let want = if matches!(sig[63], 1..=3 | 0x81..=0x83) {
            ScriptError::MuxSig
        } else {
            ScriptError::MuxSigHashtype
        };
        assert_eq!(verify(&tx, &prevs, CONSENSUS), Err(want));
    }
}

#[test]
fn hash_type_zero_and_undefined_hash_types_fail() {
    let signer = Signer::new(0x11);
    let script = checksig_script(&signer.mux_key());
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = signed(&signer, &script, &control, &spk);
    for bad in [0x00, 0x04, 0x80, 0x84, 0xff] {
        let mut tx = tx.clone();
        let mut sig = tx.input[0].witness.to_vec()[0].clone();
        *sig.last_mut().unwrap() = bad;
        tx.input[0].witness = Witness::from_slice(&[sig, script.clone(), control.clone()]);
        assert_eq!(
            verify(&tx, &prevs, CONSENSUS),
            Err(ScriptError::MuxSigHashtype),
            "{bad:#x}"
        );
    }
}

#[test]
fn a_flag_0x02_key_of_the_wrong_size_fails_verification() {
    let signer = Signer::new(0x11);
    for key in [
        vec![0x02],
        [&signer.mux_key()[..], &[0]].concat(),
        signer.mux_key()[..32].to_vec(),
    ] {
        let script = checksig_script(&key);
        let (control, spk) = p2mr(MUX, &script);
        let (tx, prevs) = signed(&signer, &script, &control, &spk);
        assert_eq!(verify(&tx, &prevs, CONSENSUS), Err(ScriptError::MuxSig));
    }
}

#[test]
fn a_reserved_flag_passes_and_is_discouraged() {
    // Outside 0x02 and the prototype's placeholder range 0xE0-0xEF.
    for flag in [0x00, 0x01, 0x03, 0xdf, 0xf0, 0xff] {
        for key in [vec![flag], vec![flag, 1, 2, 3]] {
            let script = checksig_script(&key);
            let (control, spk) = p2mr(MUX, &script);
            let (tx, prevs) = spend(&spk, vec![vec![0x5a; 7], script, control]);
            assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()), "{flag:#x}");
            assert_eq!(
                verify(
                    &tx,
                    &prevs,
                    CONSENSUS | VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE
                ),
                Err(ScriptError::DiscourageUpgradablePubkeyType),
                "{flag:#x}"
            );
        }
    }
}

#[test]
fn an_empty_public_key_fails_even_with_an_empty_signature() {
    let script = checksig_script(&[]);
    let (control, spk) = p2mr(MUX, &script);
    for sig in [vec![], vec![1; 65]] {
        let (tx, prevs) = spend(&spk, vec![sig, script.clone(), control.clone()]);
        assert_eq!(
            verify(&tx, &prevs, CONSENSUS),
            Err(ScriptError::TapscriptEmptyPubkey)
        );
    }
}

#[test]
fn an_empty_signature_pushes_false() {
    let signer = Signer::new(0x11);
    let script = checksig_script(&signer.mux_key());
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = spend(&spk, vec![vec![], script, control]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Err(ScriptError::EvalFalse));

    let script = [checksig_script(&signer.mux_key()), vec![OP_NOT]].concat();
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = spend(&spk, vec![vec![], script, control]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()));

    // OP_CHECKSIGVERIFY fails on the false result.
    let script = [push(&signer.mux_key()), vec![OP_CHECKSIGVERIFY, OP_TRUE]].concat();
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = spend(&spk, vec![vec![], script, control]);
    assert_eq!(
        verify(&tx, &prevs, CONSENSUS),
        Err(ScriptError::CheckSigVerify)
    );
}

#[test]
fn checksigadd_mixes_schemes_in_one_threshold() {
    // 2-of-2: a flag 0x02 key and a key of a reserved flag. Each signer
    // needs to know nothing of the other's scheme.
    let signer = Signer::new(0x11);
    let other = vec![0x77, 9, 9, 9];
    let script = [
        push(&signer.mux_key()),
        vec![OP_CHECKSIG],
        push(&other),
        vec![OP_CHECKSIGADD, OP_2, OP_NUMEQUAL],
    ]
    .concat();
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = spend(&spk, vec![]);
    let mut sig = signer.sign(message(&tx, &prevs, MUX, &script, 0x02));
    sig.push(SIGHASH_ALL);
    let with = |sigs: [Vec<u8>; 2]| {
        let mut tx = tx.clone();
        // Witness order: the last key's signature is pushed first.
        tx.input[0].witness = Witness::from_slice(&[
            sigs[1].clone(),
            sigs[0].clone(),
            script.clone(),
            control.clone(),
        ]);
        verify(&tx, &prevs, CONSENSUS)
    };
    assert_eq!(with([sig.clone(), vec![1]]), Ok(()));
    assert_eq!(with([sig, vec![]]), Err(ScriptError::EvalFalse));
    assert_eq!(with([vec![], vec![1]]), Err(ScriptError::EvalFalse));
}

#[test]
fn checksigadd_refuses_an_n_over_four_bytes() {
    let script = [push(&[0x77]), vec![OP_CHECKSIGADD]].concat();
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = spend(&spk, vec![vec![1], vec![1, 0, 0, 0, 0], script, control]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Err(ScriptError::ScriptNum));
}

#[test]
fn checkmultisig_stays_disabled() {
    let script = vec![OP_0, OP_0, OP_0, OP_CHECKMULTISIG];
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = spend(&spk, vec![script, control]);
    assert_eq!(
        verify(&tx, &prevs, CONSENSUS),
        Err(ScriptError::TapscriptCheckMultiSig)
    );
}

#[test]
fn elements_up_to_6000_bytes_are_allowed() {
    let script = vec![OP_DROP, OP_TRUE];
    let (control, spk) = p2mr(MUX, &script);
    for (size, want) in [(6000, Ok(())), (6001, Err(ScriptError::PushSize))] {
        let (tx, prevs) = spend(&spk, vec![vec![7; size], script.clone(), control.clone()]);
        assert_eq!(verify(&tx, &prevs, CONSENSUS), want, "initial stack {size}");
    }
    for (size, want) in [(6000, Ok(())), (6001, Err(ScriptError::PushSize))] {
        let script = [push(&vec![7; size]), vec![OP_DROP, OP_TRUE]].concat();
        let (control, spk) = p2mr(MUX, &script);
        let (tx, prevs) = spend(&spk, vec![script, control]);
        assert_eq!(verify(&tx, &prevs, CONSENSUS), want, "push {size}");
    }
    // Leaf 0xc0 keeps 520.
    let (control, spk) = p2mr(0xc0, &script);
    let (tx, prevs) = spend(&spk, vec![vec![7; 521], script.clone(), control]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Err(ScriptError::PushSize));
}

/// `k` times `OP_DUP <key> OP_CHECKSIGVERIFY` on the top signature, then
/// `OP_DROP <key> OP_CHECKSIG` on the one below it: k+1 checks.
fn repeated_checks(key: &[u8], k: usize) -> Vec<u8> {
    let mut script = Vec::new();
    for _ in 0..k {
        script.push(OP_DUP);
        script.extend(push(key));
        script.push(OP_CHECKSIGVERIFY);
    }
    script.push(OP_DROP);
    script.extend(checksig_script(key));
    script
}

#[test]
fn the_budget_is_charged_after_verification_and_wins_over_a_bad_signature() {
    let signer = Signer::new(0x11);
    let (mut spent_within, mut precedence) = (false, false);
    for k in 0..20 {
        let script = repeated_checks(&signer.mux_key(), k);
        let (control, spk) = p2mr(MUX, &script);
        let (mut tx, prevs) = spend(&spk, vec![]);
        let mut sig = signer.sign(message(&tx, &prevs, MUX, &script, 0x02));
        sig.push(SIGHASH_ALL);
        let mut bad = sig.clone();
        bad[0] ^= 1;
        let run = |tx: &mut Transaction, last: &[u8]| {
            tx.input[0].witness = Witness::from_slice(&[last, &sig[..], &script[..], &control[..]]);
            let budget = 50 + tx.input[0].witness.size() as i64;
            (verify(tx, &prevs, CONSENSUS), budget)
        };
        let (good, budget) = run(&mut tx, &sig);
        let (with_bad_last, _) = run(&mut tx, &bad);
        let (k, cost) = (k as i64, 50 * (k as i64 + 1));
        if cost <= budget {
            // Every check fits: the bad last signature fails as a signature.
            spent_within = true;
            assert_eq!(good, Ok(()), "k {k}");
            assert_eq!(with_bad_last, Err(ScriptError::MuxSig), "k {k}");
        } else if 50 * k <= budget {
            // Only the last check goes over: charged after verification,
            // and the budget failure wins over the bad signature.
            precedence = true;
            assert_eq!(good, Err(ScriptError::TapscriptValidationWeight), "k {k}");
            assert_eq!(
                with_bad_last,
                Err(ScriptError::TapscriptValidationWeight),
                "k {k}"
            );
        } else {
            assert_eq!(good, Err(ScriptError::TapscriptValidationWeight), "k {k}");
        }
    }
    assert!(spent_within && precedence);
}

#[test]
fn reserved_flags_cost_nothing() {
    // 40 checks against a reserved flag fit in a budget that holds two
    // BIP 340 checks.
    let mut script = Vec::new();
    for _ in 0..40 {
        script.extend([OP_DUP]);
        script.extend(push(&[0x79]));
        script.push(OP_CHECKSIGVERIFY);
    }
    script.extend([OP_DROP, OP_TRUE]);
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = spend(&spk, vec![vec![1], script, control]);
    assert!(50 + (tx.input[0].witness.size() as i64) < 40 * 50);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()));
}

#[test]
fn without_the_flag_leaf_0xc2_is_an_unknown_leaf_version() {
    let script = checksig_script(&[0x02, 1]); // would fail under CHECKSIGMUX
    let (control, spk) = p2mr(MUX, &script);
    let (tx, prevs) = spend(&spk, vec![vec![1; 65], script, control]);
    let without = CONSENSUS & !VERIFY_CHECKSIGMUX;
    assert_eq!(verify(&tx, &prevs, without), Ok(()));
    assert_eq!(
        verify(
            &tx,
            &prevs,
            without | VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION
        ),
        Err(ScriptError::DiscourageUpgradableTaprootVersion)
    );
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Err(ScriptError::MuxSig));
}

#[test]
fn a_p2tr_output_spends_through_a_0xc2_leaf() {
    let secp = Secp256k1::new();
    let signer = Signer::new(0x11);
    let internal = Keypair::from_seckey_slice(&secp, &[0x22; 32]).unwrap();
    let script = checksig_script(&signer.mux_key());
    let leaf_version = LeafVersion::from_consensus(MUX).unwrap();
    let tree = TaprootBuilder::new()
        .add_leaf_with_ver(0, ScriptBuf::from_bytes(script.clone()), leaf_version)
        .unwrap()
        .finalize(&secp, internal.x_only_public_key().0)
        .unwrap();
    let control = tree
        .control_block(&(ScriptBuf::from_bytes(script.clone()), leaf_version))
        .unwrap()
        .serialize();
    let spk = ScriptBuf::new_p2tr_tweaked(tree.output_key());
    let (tx, prevs) = signed(&signer, &script, &control, &spk);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()));

    let mut changed = tx.clone();
    changed.output[0].value = Amount::from_sat(89_999);
    assert_eq!(
        verify(&changed, &prevs, CONSENSUS),
        Err(ScriptError::MuxSig)
    );
}

/// A signer for any of the prototype's schemes, the key `flag || pubkey`.
enum AnySigner {
    Bip340(Signer),
    Bk383([u8; 48]),
    Bk511([u8; 64]),
    Finney512([u8; 64]),
    P521(Box<p521::ecdsa::SigningKey>),
    ShrincsStateful(Box<shrincs::Keypair>),
    ShrincsStateless(Box<shrincs::Keypair>),
}

impl AnySigner {
    fn all() -> Vec<AnySigner> {
        let mut bk383 = [0x31; 48];
        bk383[0] = 0x11;
        let mut bk511 = [0x32; 64];
        bk511[0] = 0x12;
        let mut finney = [0x33; 64];
        finney[0] = 0x13;
        vec![
            AnySigner::Bip340(Signer::new(0x11)),
            AnySigner::Bk383(bk383),
            AnySigner::Bk511(bk511),
            AnySigner::Finney512(finney),
            AnySigner::P521(Box::new({
                let mut d = [0x34; 66];
                d[0] = 0;
                p521::ecdsa::SigningKey::from_slice(&d).unwrap()
            })),
            AnySigner::ShrincsStateful(Box::new(
                shrincs::keygen(&[0x35; 48], shrincs::TreeStructure::Unbalanced { depth: 2 })
                    .unwrap(),
            )),
            AnySigner::ShrincsStateless(Box::new(
                shrincs::keygen(&[0x36; 48], shrincs::TreeStructure::Unbalanced { depth: 2 })
                    .unwrap(),
            )),
        ]
    }

    fn flag(&self) -> u8 {
        match self {
            AnySigner::Bip340(_) => consensus::mux::FLAG_BIP340,
            AnySigner::Bk383(_) => consensus::mux::FLAG_BK383,
            AnySigner::Bk511(_) => consensus::mux::FLAG_BK511,
            AnySigner::Finney512(_) => consensus::mux::FLAG_FINNEY512,
            AnySigner::P521(_) => consensus::mux::FLAG_P521,
            AnySigner::ShrincsStateful(_) | AnySigner::ShrincsStateless(_) => {
                consensus::mux::FLAG_SHRINCS
            }
        }
    }

    fn key(&self) -> Vec<u8> {
        use consensus::mux::{bk, finney};
        let data = match self {
            AnySigner::Bip340(s) => s.xonly().to_vec(),
            AnySigner::Bk383(sk) => bk::bk383().public_key(sk).unwrap(),
            AnySigner::Bk511(sk) => bk::bk511().public_key(sk).unwrap(),
            AnySigner::Finney512(sk) => finney::public_key(sk).unwrap(),
            AnySigner::P521(sk) => sk.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            AnySigner::ShrincsStateful(kp) | AnySigner::ShrincsStateless(kp) => kp.public.to_vec(),
        };
        [&[self.flag()][..], &data].concat()
    }

    /// `signature_data || SIGHASH_ALL` over the CHECKSIGMUX message.
    fn sign(&self, tx: &Transaction, prevs: &[TxOut], script: &[u8]) -> Vec<u8> {
        use consensus::mux::{bk, finney};
        let msg = message(tx, prevs, MUX, script, self.flag());
        let mut sig = match self {
            AnySigner::Bip340(s) => s.sign(msg),
            AnySigner::Bk383(sk) => bk::bk383().sign(sk, &msg, &[0; 32]).unwrap(),
            AnySigner::Bk511(sk) => bk::bk511().sign(sk, &msg, &[0; 32]).unwrap(),
            AnySigner::Finney512(sk) => finney::sign(sk, &msg, &[0; 64]).unwrap(),
            AnySigner::P521(sk) => {
                use p521::ecdsa::signature::Signer as _;
                let sig: p521::ecdsa::Signature = sk.sign(&msg);
                sig.to_bytes().to_vec()
            }
            AnySigner::ShrincsStateful(kp) => {
                let ctx = consensus::mux::shrincs::CONTEXT;
                shrincs::sign(&msg, ctx, &kp.secret, Some(0), None)
                    .unwrap()
                    .as_bytes()
                    .to_vec()
            }
            AnySigner::ShrincsStateless(kp) => {
                let ctx = consensus::mux::shrincs::CONTEXT;
                shrincs::sign(&msg, ctx, &kp.secret, None, None)
                    .unwrap()
                    .as_bytes()
                    .to_vec()
            }
        };
        sig.push(SIGHASH_ALL);
        sig
    }
}

#[test]
fn every_scheme_spends_under_its_flag() {
    for signer in AnySigner::all() {
        let scheme = consensus::mux::scheme(signer.flag()).unwrap();
        let key = signer.key();
        assert_eq!(key.len(), 1 + scheme.key_len, "{}", scheme.name);
        let script = checksig_script(&key);
        let (control, spk) = p2mr(MUX, &script);
        let (mut tx, prevs) = spend(&spk, vec![]);
        let sig = signer.sign(&tx, &prevs, &script);
        assert!(scheme.sig_len.contains(&(sig.len() - 1)), "{}", scheme.name);
        tx.input[0].witness = Witness::from_slice(&[sig.clone(), script.clone(), control.clone()]);
        assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()), "{}", scheme.name);

        // The signature covers the outputs.
        let mut changed = tx.clone();
        changed.output[0].value = Amount::from_sat(89_999);
        assert_eq!(
            verify(&changed, &prevs, CONSENSUS),
            Err(ScriptError::MuxSig),
            "{}",
            scheme.name
        );

        // One byte short or long of the scheme's size fails.
        for bad in [
            [&sig[..sig.len() - 2], &[SIGHASH_ALL][..]].concat(),
            [&sig[..sig.len() - 1], &[0, SIGHASH_ALL][..]].concat(),
        ] {
            let mut tx = tx.clone();
            tx.input[0].witness = Witness::from_slice(&[bad, script.clone(), control.clone()]);
            assert_eq!(
                verify(&tx, &prevs, CONSENSUS),
                Err(ScriptError::MuxSig),
                "{}",
                scheme.name
            );
        }

        // The same key data under another defined flag fails.
        let other = if signer.flag() == consensus::mux::FLAG_BK511 {
            consensus::mux::FLAG_FINNEY512
        } else {
            consensus::mux::FLAG_BK511
        };
        let swapped = [&[other][..], &key[1..]].concat();
        let script2 = checksig_script(&swapped);
        let (control2, spk2) = p2mr(MUX, &script2);
        let (mut tx2, prevs2) = spend(&spk2, vec![]);
        let sig2 = signer.sign(&tx2, &prevs2, &script2);
        tx2.input[0].witness = Witness::from_slice(&[sig2, script2, control2]);
        // Charged at the other scheme's cost, which may exceed the budget.
        let budget = 50 + tx2.input[0].witness.size() as i64;
        let want = if consensus::mux::scheme(other).unwrap().cost <= budget {
            ScriptError::MuxSig
        } else {
            ScriptError::TapscriptValidationWeight
        };
        assert_eq!(
            verify(&tx2, &prevs2, CONSENSUS),
            Err(want),
            "{}",
            scheme.name
        );
    }
}

#[test]
fn each_scheme_charges_its_own_cost() {
    // `k` checks of one signature fit the budget of 50 + witness size
    // exactly while k·cost does. A signer's signatures have one length, so
    // the boundary is found with a placeholder of that length, and only the
    // last k that fits and the first that does not are signed and verified.
    let script_for = |key: &[u8], k: i64| {
        let mut script = Vec::new();
        for _ in 1..k {
            script.push(OP_DUP);
            script.extend(push(key));
            script.push(OP_CHECKSIGVERIFY);
        }
        script.extend(checksig_script(key));
        script
    };
    for signer in AnySigner::all() {
        let scheme = consensus::mux::scheme(signer.flag()).unwrap();
        let key = signer.key();
        let one = script_for(&key, 1);
        let (_, spk) = p2mr(MUX, &one);
        let (tx, prevs) = spend(&spk, vec![]);
        let sig = signer.sign(&tx, &prevs, &one);
        let per = (scheme.verify)(&[], &sig[..sig.len() - 1], None).1;
        let fits = |k: i64| {
            let script = script_for(&key, k);
            let w = Witness::from_slice(&[vec![0; sig.len()], script, vec![MUX | 1]]);
            k * per <= 50 + w.size() as i64
        };
        let last = (1..200)
            .take_while(|&k| fits(k))
            .last()
            .expect("one check fits");
        assert!(last < 199, "{}: the budget never runs out", scheme.name);
        for (k, want) in [
            (last, Ok(())),
            (last + 1, Err(ScriptError::TapscriptValidationWeight)),
        ] {
            let script = script_for(&key, k);
            let (control, spk) = p2mr(MUX, &script);
            let (mut tx, prevs) = spend(&spk, vec![]);
            let sig = signer.sign(&tx, &prevs, &script);
            tx.input[0].witness = Witness::from_slice(&[sig, script, control]);
            assert_eq!(
                verify(&tx, &prevs, CONSENSUS),
                want,
                "{} k {k}",
                scheme.name
            );
        }
    }
}

#[test]
fn one_threshold_mixes_every_scheme() {
    // n-of-n over BIP 340, bk383, bk511, Finney-512, P-521 and SHRINCS
    // (stateful and stateless) keys.
    let signers = AnySigner::all();
    let mut script = Vec::new();
    for (i, s) in signers.iter().enumerate() {
        script.extend(push(&s.key()));
        script.push(if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
    }
    script.extend([0x50 + signers.len() as u8, OP_NUMEQUAL]); // OP_n OP_NUMEQUAL
    let (control, spk) = p2mr(MUX, &script);
    let (mut tx, prevs) = spend(&spk, vec![]);
    let sigs: Vec<Vec<u8>> = signers
        .iter()
        .map(|s| s.sign(&tx, &prevs, &script))
        .collect();
    // The first key's signature is on top: push in reverse.
    let mut witness: Vec<Vec<u8>> = sigs.iter().rev().cloned().collect();
    witness.extend([script.clone(), control.clone()]);
    tx.input[0].witness = Witness::from_slice(&witness);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()));

    // Without the last key's signature it is one short.
    let mut short = witness.clone();
    short[0] = vec![];
    tx.input[0].witness = Witness::from_slice(&short);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Err(ScriptError::EvalFalse));
}
