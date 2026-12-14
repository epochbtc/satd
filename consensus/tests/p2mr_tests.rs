//! P2MR (BIP 360, draft v0.13.0) under the prototype's `VERIFY_P2MR` flag.
//!
//! The construction vectors are BIP 360's own
//! (`bip-0360/ref-impl/common/tests/data/p2mr_construction.json` in
//! `bitcoin/bips` at 59520473c15be207f36155a0c83f0351de260436, BSD-3-Clause),
//! copied unchanged to `test-data/bip360_p2mr_construction.json`. The spend
//! tests walk the draft's "Script Validation" steps one by one.

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Witness,
};
use consensus::error::ScriptError;
use consensus::flags::{
    VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION, VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM,
    VERIFY_P2MR, VERIFY_P2SH, VERIFY_TAPROOT, VERIFY_WITNESS,
};
use consensus::witness::{compute_tapbranch_hash, compute_tapleaf_hash, p2mr_merkle_root};

const CONSENSUS: u32 = VERIFY_P2SH | VERIFY_WITNESS | VERIFY_TAPROOT | VERIFY_P2MR;
const OP_TRUE: u8 = 0x51;
const OP_CHECKSIG: u8 = 0xac;

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn p2mr_spk(root: &[u8; 32]) -> ScriptBuf {
    ScriptBuf::from_bytes([&[0x52, 0x20][..], root].concat())
}

/// The leaves of a vector's script tree, nested lists flattened.
fn leaves(tree: &serde_json::Value) -> Vec<serde_json::Value> {
    match tree {
        serde_json::Value::Array(items) => items.iter().flat_map(leaves).collect(),
        serde_json::Value::Object(_) => vec![tree.clone()],
        _ => vec![],
    }
}

/// Every BIP 360 vector with a script tree: each leaf hash, the Merkle root
/// each control block yields for its leaf (control block `i` belongs to the
/// leaf with id `i`), the scriptPubKey and the address.
#[test]
fn bip360_construction_vectors() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../test-data/bip360_p2mr_construction.json")).unwrap();
    let mut checked = 0;
    for v in data["test_vectors"].as_array().unwrap() {
        let Some(blocks) = v["expected"]["scriptPathControlBlocks"].as_array() else {
            continue;
        };
        let id = v["id"].as_str().unwrap();
        let mut tree = leaves(&v["given"]["scriptTree"]);
        tree.sort_by_key(|l| l["id"].as_u64().unwrap());
        let root = h32(v["intermediary"]["merkleRoot"].as_str().unwrap());
        let mut hashes: Vec<String> = tree
            .iter()
            .map(|l| {
                let version = l["leafVersion"].as_u64().unwrap() as u8;
                let script = hex::decode(l["script"].as_str().unwrap()).unwrap();
                hex::encode(compute_tapleaf_hash(version, &script))
            })
            .collect();
        let mut expected: Vec<String> = v["intermediary"]["leafHashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().to_string())
            .collect();
        hashes.sort();
        expected.sort();
        assert_eq!(hashes, expected, "{id}: leaf hashes");
        for (i, block) in blocks.iter().enumerate() {
            let control = hex::decode(block.as_str().unwrap()).unwrap();
            assert_eq!(control[0] & 1, 1, "{id}: control byte's last bit");
            let leaf = &tree[i];
            assert_eq!(
                control[0] & 0xfe,
                leaf["leafVersion"].as_u64().unwrap() as u8
            );
            let script = hex::decode(leaf["script"].as_str().unwrap()).unwrap();
            let k0 = compute_tapleaf_hash(control[0] & 0xfe, &script);
            assert_eq!(p2mr_merkle_root(&control, &k0), root, "{id}: leaf {i}");
        }
        let spk = p2mr_spk(&root);
        assert_eq!(
            hex::encode(spk.as_bytes()),
            v["expected"]["scriptPubKey"].as_str().unwrap(),
            "{id}: scriptPubKey"
        );
        let address = bitcoin::Address::from_script(&spk, bitcoin::Network::Bitcoin).unwrap();
        assert_eq!(
            address.to_string(),
            v["expected"]["bip350Address"].as_str().unwrap(),
            "{id}: address"
        );
        checked += 1;
    }
    assert_eq!(checked, 7, "BIP 360 has seven script-tree vectors");
}

/// A transaction spending one coin locked to `spk` with `witness`.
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

/// A one-leaf tree: the leaf, a depth-zero control block, the output.
fn one_leaf(version: u8, script: &[u8]) -> (Vec<u8>, ScriptBuf) {
    let root = compute_tapleaf_hash(version, script);
    (vec![version | 1], p2mr_spk(&root))
}

#[test]
fn a_depth_zero_op_true_leaf_spends() {
    let (control, spk) = one_leaf(0xc0, &[OP_TRUE]);
    let (tx, prevs) = spend(&spk, vec![vec![OP_TRUE], control]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()));
}

#[test]
fn a_leaf_deeper_in_the_tree_spends_with_its_path() {
    let a = compute_tapleaf_hash(0xc0, &[OP_TRUE]);
    let sibling = [0x42; 32];
    let root = compute_tapbranch_hash(&a, &sibling);
    let spk = p2mr_spk(&root);
    let control = [&[0xc1][..], &sibling].concat();
    let (tx, prevs) = spend(&spk, vec![vec![OP_TRUE], control.clone()]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()));
    // The wrong sibling commits to another root.
    let mut wrong = control;
    wrong[5] ^= 1;
    let (tx, prevs) = spend(&spk, vec![vec![OP_TRUE], wrong]);
    assert_eq!(
        verify(&tx, &prevs, CONSENSUS),
        Err(ScriptError::WitnessProgramMismatch)
    );
}

/// "the last bit of c[0] is unused and must be 1."
#[test]
fn the_control_bytes_last_bit_must_be_one() {
    let (_, spk) = one_leaf(0xc0, &[OP_TRUE]);
    let (tx, prevs) = spend(&spk, vec![vec![OP_TRUE], vec![0xc0]]);
    assert_eq!(
        verify(&tx, &prevs, CONSENSUS),
        Err(ScriptError::P2mrControlParity)
    );
}

/// "must have length 1 + 32 * m, for ... m ... between 0 and 128."
#[test]
fn the_control_block_is_one_plus_32_m_bytes() {
    let (_, spk) = one_leaf(0xc0, &[OP_TRUE]);
    for len in [0, 2, 32, 34, 1 + 32 * 129] {
        let mut control = vec![0u8; len];
        if let Some(b) = control.first_mut() {
            *b = 0xc1;
        }
        let (tx, prevs) = spend(&spk, vec![vec![OP_TRUE], control]);
        assert_eq!(
            verify(&tx, &prevs, CONSENSUS),
            Err(ScriptError::P2mrWrongControlSize),
            "length {len}"
        );
    }
    // 1 + 32 * 128 is the largest allowed: a size error no longer, only a
    // root mismatch.
    let mut control = vec![0u8; 1 + 32 * 128];
    control[0] = 0xc1;
    let (tx, prevs) = spend(&spk, vec![vec![OP_TRUE], control]);
    assert_eq!(
        verify(&tx, &prevs, CONSENSUS),
        Err(ScriptError::WitnessProgramMismatch)
    );
}

/// No key path: one element fails, and so do two whose last is an annex.
#[test]
fn a_witness_needs_a_script_and_a_control_block() {
    let (control, spk) = one_leaf(0xc0, &[OP_TRUE]);
    for witness in [vec![], vec![vec![0u8; 64]], vec![vec![OP_TRUE], vec![0x50]]] {
        let (tx, prevs) = spend(&spk, witness.clone());
        assert_eq!(
            verify(&tx, &prevs, CONSENSUS),
            Err(ScriptError::P2mrWitnessTooSmall),
            "{witness:?}"
        );
    }
    // With an annex after them, script and control block still spend.
    let (tx, prevs) = spend(&spk, vec![vec![OP_TRUE], control, vec![0x50, 1, 2]]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()));
}

/// A leaf version other than 0xc0 succeeds unexecuted, and policy
/// discourages it, as for taproot.
#[test]
fn an_unknown_leaf_version_succeeds_and_is_discouraged() {
    let (control, spk) = one_leaf(0xfa, &[0x6a]);
    let (tx, prevs) = spend(&spk, vec![vec![0x6a], control]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()));
    assert_eq!(
        verify(
            &tx,
            &prevs,
            CONSENSUS | VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION
        ),
        Err(ScriptError::DiscourageUpgradableTaprootVersion)
    );
}

/// A leaf script runs under BIP 342: a failing script fails.
#[test]
fn a_leaf_script_runs_as_tapscript() {
    let (control, spk) = one_leaf(0xc0, &[0x00]);
    let (tx, prevs) = spend(&spk, vec![vec![0x00], control]);
    assert_eq!(verify(&tx, &prevs, CONSENSUS), Err(ScriptError::EvalFalse));
}

/// Without `VERIFY_P2MR` a version 2 program is unknown: valid unchecked by
/// consensus, discouraged by policy. A P2SH-wrapped one is never P2MR.
#[test]
fn without_the_flag_version_2_is_an_unknown_witness_version() {
    let (_, spk) = one_leaf(0xc0, &[OP_TRUE]);
    let (tx, prevs) = spend(&spk, vec![vec![0x00]]);
    let without = VERIFY_P2SH | VERIFY_WITNESS | VERIFY_TAPROOT;
    assert_eq!(verify(&tx, &prevs, without), Ok(()));
    assert_eq!(
        verify(
            &tx,
            &prevs,
            without | VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM
        ),
        Err(ScriptError::DiscourageUpgradableWitnessProgram)
    );
    assert_eq!(
        verify(&tx, &prevs, CONSENSUS),
        Err(ScriptError::P2mrWitnessTooSmall)
    );
}

/// A BIP 340 signature in a `<key> OP_CHECKSIG` leaf commits to the BIP 342
/// signature message, which for P2MR is taproot's script-path message
/// unchanged ("Common Signature Message Construction"): rust-bitcoin's
/// taproot script-path sighash signs it.
#[test]
fn a_schnorr_checksig_leaf_spends_with_a_bip340_signature() {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_seckey_slice(&secp, &[0x11; 32]).unwrap();
    let (xonly, _) = keypair.x_only_public_key();
    let script: Vec<u8> = [&[0x20][..], &xonly.serialize(), &[OP_CHECKSIG]].concat();
    let (control, spk) = one_leaf(0xc0, &script);

    let sign = |tx: &Transaction, prevs: &[TxOut], hash_type: TapSighashType| {
        let leaf =
            TapLeafHash::from_script(bitcoin::Script::from_bytes(&script), LeafVersion::TapScript);
        let sighash = SighashCache::new(tx)
            .taproot_script_spend_signature_hash(0, &Prevouts::All(prevs), leaf, hash_type)
            .unwrap();
        let msg = Message::from_digest(sighash.to_byte_array());
        let mut sig = secp
            .sign_schnorr_no_aux_rand(&msg, &keypair)
            .as_ref()
            .to_vec();
        if hash_type != TapSighashType::Default {
            sig.push(hash_type as u8);
        }
        sig
    };

    for hash_type in [TapSighashType::Default, TapSighashType::AllPlusAnyoneCanPay] {
        let (mut tx, prevs) = spend(&spk, vec![]);
        let sig = sign(&tx, &prevs, hash_type);
        tx.input[0].witness = Witness::from_slice(&[sig.clone(), script.clone(), control.clone()]);
        assert_eq!(verify(&tx, &prevs, CONSENSUS), Ok(()), "{hash_type:?}");

        // The signature covers the outputs.
        let mut changed = tx.clone();
        changed.output[0].value = Amount::from_sat(89_999);
        assert_eq!(
            verify(&changed, &prevs, CONSENSUS),
            Err(ScriptError::SchnorrSig)
        );
    }
}
