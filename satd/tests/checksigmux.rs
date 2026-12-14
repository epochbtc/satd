//! The CHECKSIGMUX prototype on regtest (`-test=checksigmux`): P2MR
//! (BIP 360) outputs mined, spent through the mempool and confirmed, and
//! the same spend refused as non-standard without the switch.

mod common;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{
    Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};
use common::TestNode;
use serde_json::json;

const OP_TRUE: u8 = 0x51;
/// A burn address to mature coinbases to.
const ELSEWHERE: &str = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";

/// A one-leaf P2MR tree: the leaf script, its depth-zero control block
/// (leaf version 0xc0, last bit 1) and the output script `OP_2 <root>`.
fn one_leaf(script: &[u8]) -> (Vec<u8>, ScriptBuf) {
    let root =
        TapLeafHash::from_script(bitcoin::Script::from_bytes(script), LeafVersion::TapScript);
    let spk = ScriptBuf::from_bytes([&[0x52, 0x20][..], root.as_byte_array()].concat());
    (vec![0xc1], spk)
}

/// Mine one block paying `spk`, mature it, and return the coinbase outpoint
/// and value.
fn fund(node: &TestNode, spk: &ScriptBuf) -> (OutPoint, Amount) {
    let address = Address::from_script(spk, Network::Regtest)
        .unwrap()
        .to_string();
    assert!(address.starts_with("bcrt1z"), "{address}");
    let hashes = node.rpc_ok("generatetoaddress", vec![json!(1), json!(address)]);
    let block = node.rpc_ok("getblock", vec![hashes[0].clone(), json!(2)]);
    let coinbase = &block["tx"][0];
    node.rpc_ok("generatetoaddress", vec![json!(100), json!(ELSEWHERE)]);
    let value = Amount::from_btc(coinbase["vout"][0]["value"].as_f64().unwrap()).unwrap();
    (
        OutPoint::new(coinbase["txid"].as_str().unwrap().parse().unwrap(), 0),
        value,
    )
}

fn spend(outpoint: OutPoint, value: Amount, witness: &[Vec<u8>]) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(witness),
        }],
        output: vec![TxOut {
            value: value - Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[7; 20]].concat()),
        }],
    }
}

fn accept(node: &TestNode, tx: &Transaction) -> serde_json::Value {
    node.rpc_ok("testmempoolaccept", vec![json!([serialize_hex(tx)])])[0].clone()
}

#[test]
fn a_p2mr_output_is_spent_through_the_mempool_and_mined() {
    let node = TestNode::start(&["--test=checksigmux", "--consensus=rust"]);
    let info = node.rpc_ok("getdeploymentinfo", vec![]);
    let flags = info["script_flags"].to_string();
    assert!(
        flags.contains("\"P2MR\"") && flags.contains("\"CHECKSIGMUX\""),
        "{info}"
    );

    let (control, spk) = one_leaf(&[OP_TRUE]);
    let (outpoint, value) = fund(&node, &spk);

    // Another leaf script commits to another root: consensus fails it.
    let bad = spend(outpoint, value, &[vec![OP_TRUE, OP_TRUE], control.clone()]);
    let r = accept(&node, &bad);
    assert_eq!(r["allowed"], json!(false), "{r}");
    assert_eq!(
        r["reject-reason"],
        json!("mempool-script-verify-flag-failed (Witness program hash mismatch)"),
        "{r}"
    );

    // An annex is consensus-valid but non-standard, as for taproot.
    let annexed = spend(
        outpoint,
        value,
        &[vec![OP_TRUE], control.clone(), vec![0x50]],
    );
    let r = accept(&node, &annexed);
    assert_eq!(r["allowed"], json!(false), "{r}");
    assert_eq!(r["reject-reason"], json!("bad-witness-nonstandard"), "{r}");

    // A tapscript stack item over 80 bytes is non-standard, as for taproot.
    let (drop_control, drop_spk) = one_leaf(&[0x75, OP_TRUE]); // OP_DROP OP_TRUE
    let (drop_out, drop_value) = fund(&node, &drop_spk);
    let big = spend(
        drop_out,
        drop_value,
        &[vec![0u8; 81], vec![0x75, OP_TRUE], drop_control.clone()],
    );
    let r = accept(&node, &big);
    assert_eq!(r["reject-reason"], json!("bad-witness-nonstandard"), "{r}");
    let small = spend(
        drop_out,
        drop_value,
        &[vec![0u8; 80], vec![0x75, OP_TRUE], drop_control],
    );
    assert_eq!(accept(&node, &small)["allowed"], json!(true));

    // The right leaf spends, relays and confirms.
    let good = spend(outpoint, value, &[vec![OP_TRUE], control]);
    let r = accept(&node, &good);
    assert_eq!(r["allowed"], json!(true), "{r}");
    let txid = node.rpc_ok("sendrawtransaction", vec![json!(serialize_hex(&good))]);
    let hashes = node.rpc_ok("generatetoaddress", vec![json!(1), json!(ELSEWHERE)]);
    let block = node.rpc_ok("getblock", vec![hashes[0].clone(), json!(1)]);
    assert!(
        block["tx"].as_array().unwrap().contains(&txid),
        "{txid} not in {block}"
    );
}

#[test]
fn without_the_switch_a_p2mr_spend_is_non_standard() {
    let node = TestNode::start(&[]);
    let info = node.rpc_ok("getdeploymentinfo", vec![]);
    assert!(!info["script_flags"].to_string().contains("P2MR"), "{info}");

    let (control, spk) = one_leaf(&[OP_TRUE]);
    let (outpoint, value) = fund(&node, &spk);
    // Version 2 is an unknown witness version here: valid by consensus
    // whatever the witness, and refused by policy as Core refuses it.
    let r = accept(
        &node,
        &spend(outpoint, value, &[vec![OP_TRUE, OP_TRUE], control]),
    );
    assert_eq!(r["allowed"], json!(false), "{r}");
    assert_eq!(
        r["reject-details"],
        json!("bad-txns-nonstandard-inputs, input 0 witness program is undefined"),
        "{r}"
    );
}
