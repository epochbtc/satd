//! The CHECKSIGMUX prototype on regtest (`-test=checksigmux`): P2MR
//! (BIP 360) outputs mined, spent through the mempool and confirmed, and
//! the same spend refused as non-standard without the switch; a CHECKSIGMUX
//! leaf (0xc2) spent with a flag 0x02 (BIP 340) signature, a reserved
//! flag refused by policy, and a scheme outside `-checksigmuxrelay` not
//! relayed but valid in a block; and the walkthrough through `sat-cli mux`:
//! one leaf per scheme and a mixed-scheme 2-of-3 in one P2MR output, every
//! leaf spent, relayed and mined.

mod common;

use bitcoin::consensus::Encodable as _;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{Hash as _, HashEngine as _, sha256};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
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
    leaf_of_version(0xc0, script)
}

fn leaf_of_version(version: u8, script: &[u8]) -> (Vec<u8>, ScriptBuf) {
    let version_ = LeafVersion::from_consensus(version).unwrap();
    let root = TapLeafHash::from_script(bitcoin::Script::from_bytes(script), version_);
    let spk = ScriptBuf::from_bytes([&[0x52, 0x20][..], root.as_byte_array()].concat());
    (vec![version | 1], spk)
}

/// The CHECKSIGMUX signature message for input 0, `SIGHASH_ALL`, no annex
/// or code separator: BIP 341 with ext_flag 1, then BIP 342's extension with
/// `key_version` set to the key's scheme flag.
fn mux_message(tx: &Transaction, prev: &TxOut, script: &[u8], key_version: u8) -> [u8; 32] {
    let sha = |f: &dyn Fn(&mut sha256::HashEngine)| {
        let mut e = sha256::Hash::engine();
        f(&mut e);
        sha256::Hash::from_engine(e).to_byte_array()
    };
    let leaf = TapLeafHash::from_script(
        bitcoin::Script::from_bytes(script),
        LeafVersion::from_consensus(0xc2).unwrap(),
    );
    let mut e = bitcoin::TapSighash::engine();
    e.input(&[0x00, 0x01]);
    tx.version.consensus_encode(&mut e).unwrap();
    tx.lock_time.consensus_encode(&mut e).unwrap();
    e.input(&sha(&|h| {
        drop(tx.input[0].previous_output.consensus_encode(h))
    }));
    e.input(&sha(&|h| drop(prev.value.consensus_encode(h))));
    e.input(&sha(&|h| drop(prev.script_pubkey.consensus_encode(h))));
    e.input(&sha(&|h| drop(tx.input[0].sequence.consensus_encode(h))));
    e.input(&sha(&|h| drop(tx.output[0].consensus_encode(h))));
    e.input(&[2, 0, 0, 0, 0]); // ext_flag 1, no annex; input 0
    e.input(leaf.as_byte_array());
    e.input(&[key_version]);
    e.input(&u32::MAX.to_le_bytes());
    bitcoin::TapSighash::from_engine(e).to_byte_array()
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

#[test]
fn a_checksigmux_leaf_spends_with_a_flag_0x02_signature() {
    let node = TestNode::start(&["--test=checksigmux", "--consensus=rust"]);
    let secp = Secp256k1::new();
    let keypair = Keypair::from_seckey_slice(&secp, &[0x11; 32]).unwrap();
    let key = [&[0x02][..], &keypair.x_only_public_key().0.serialize()].concat();
    let script = [&[33][..], &key, &[0xac]].concat(); // <0x02 || key> OP_CHECKSIG
    let (control, spk) = leaf_of_version(0xc2, &script);
    let (outpoint, value) = fund(&node, &spk);
    let prev = TxOut {
        value,
        script_pubkey: spk,
    };

    let mut tx = spend(outpoint, value, &[]);
    let msg = Message::from_digest(mux_message(&tx, &prev, &script, 0x02));
    let mut sig = secp
        .sign_schnorr_no_aux_rand(&msg, &keypair)
        .as_ref()
        .to_vec();

    // A bare 64-byte signature fails: the hash_type byte is mandatory.
    tx.input[0].witness = Witness::from_slice(&[sig.clone(), script.clone(), control.clone()]);
    let r = accept(&node, &tx);
    assert_eq!(r["allowed"], json!(false), "{r}");

    sig.push(0x01); // SIGHASH_ALL
    tx.input[0].witness = Witness::from_slice(&[sig, script, control]);
    let r = accept(&node, &tx);
    assert_eq!(r["allowed"], json!(true), "{r}");
    let txid = node.rpc_ok("sendrawtransaction", vec![json!(serialize_hex(&tx))]);
    let hashes = node.rpc_ok("generatetoaddress", vec![json!(1), json!(ELSEWHERE)]);
    let block = node.rpc_ok("getblock", vec![hashes[0].clone(), json!(1)]);
    assert!(
        block["tx"].as_array().unwrap().contains(&txid),
        "{txid} not in {block}"
    );
}

#[test]
fn a_reserved_flag_is_valid_but_not_relayed() {
    let node = TestNode::start(&["--test=checksigmux", "--consensus=rust"]);
    let script = [&[2][..], &[0xf0, 1], &[0xac]].concat(); // <0xf0 01> OP_CHECKSIG
    let (control, spk) = leaf_of_version(0xc2, &script);
    let (outpoint, value) = fund(&node, &spk);
    let tx = spend(outpoint, value, &[vec![1], script, control]);
    let r = accept(&node, &tx);
    assert_eq!(r["allowed"], json!(false), "{r}");
    assert!(
        r["reject-reason"]
            .as_str()
            .unwrap()
            .contains("Public key version reserved for soft-fork upgrades"),
        "{r}"
    );
}

#[test]
fn a_scheme_outside_the_relay_set_is_not_relayed_but_is_valid_in_a_block() {
    // The node relays SHRINCS only, so a BIP 340 (flag 0x02) check is not
    // relayed; a block that carries it is still valid.
    let node = TestNode::start(&[
        "--test=checksigmux",
        "--consensus=rust",
        "--checksigmuxrelay=shrincs",
    ]);
    let secp = Secp256k1::new();
    let keypair = Keypair::from_seckey_slice(&secp, &[0x12; 32]).unwrap();
    let key = [&[0x02][..], &keypair.x_only_public_key().0.serialize()].concat();
    let script = [&[33][..], &key, &[0xac]].concat(); // <0x02 || key> OP_CHECKSIG
    let (control, spk) = leaf_of_version(0xc2, &script);
    let (outpoint, value) = fund(&node, &spk);
    let prev = TxOut {
        value,
        script_pubkey: spk,
    };
    let mut tx = spend(outpoint, value, &[]);
    let msg = Message::from_digest(mux_message(&tx, &prev, &script, 0x02));
    let mut sig = secp
        .sign_schnorr_no_aux_rand(&msg, &keypair)
        .as_ref()
        .to_vec();
    sig.push(0x01);
    tx.input[0].witness = Witness::from_slice(&[sig, script, control]);

    let r = accept(&node, &tx);
    assert_eq!(r["allowed"], json!(false), "{r}");
    assert!(
        r["reject-reason"]
            .as_str()
            .unwrap()
            .contains("CHECKSIGMUX signature scheme not relayed by this node"),
        "{r}"
    );

    let block = node.rpc_ok(
        "generateblock",
        vec![json!(ELSEWHERE), json!([serialize_hex(&tx)])],
    );
    let block = node.rpc_ok("getblock", vec![block["hash"].clone(), json!(1)]);
    assert!(
        block["tx"]
            .as_array()
            .unwrap()
            .contains(&json!(tx.compute_txid().to_string())),
        "{block}"
    );
}

/// `sat-cli -regtest mux ARGS...`, its JSON output.
fn sat_cli_mux(args: &[&str]) -> serde_json::Value {
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_satd"))
        .parent()
        .unwrap()
        .join("sat-cli");
    let out = std::process::Command::new(&bin)
        .arg("-regtest")
        .arg("mux")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run {}: {e} (build sat-cli first)", bin.display()));
    assert!(
        out.status.success(),
        "sat-cli mux {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn the_walkthrough_spends_a_leaf_per_scheme_and_a_mixed_2_of_3() {
    let node = TestNode::start(&["--test=checksigmux", "--consensus=rust"]);
    let secrets = [
        format!("bip340:{}", "11".repeat(32)),
        format!("bk383:{}", "21".repeat(48)),
        format!("bk511:{}", "22".repeat(64)),
        format!("finney512:{}", "23".repeat(64)),
        format!("p521:00{}", "24".repeat(65)),
        format!("shrincs:{}", "25".repeat(48)),
    ];
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let keys: Vec<String> = sat_cli_mux(&[&["key"][..], &refs].concat())
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["key"].as_str().unwrap().to_string())
        .collect();

    // One pk() leaf per scheme, then 2-of-3 over P-521, SHRINCS and bk383.
    let mut leaves: Vec<String> = keys.iter().map(|k| format!("pk({k})")).collect();
    leaves.push(format!("multi_a(2,{},{},{})", keys[4], keys[5], keys[1]));
    let leaf_refs: Vec<&str> = leaves.iter().map(String::as_str).collect();
    let tree = sat_cli_mux(&[&["tree"][..], &leaf_refs].concat());
    let address = tree["address"].as_str().unwrap();
    assert!(address.starts_with("bcrt1z"), "{address}");

    // One coinbase per leaf, matured.
    let hashes = node.rpc_ok(
        "generatetoaddress",
        vec![json!(leaves.len()), json!(address)],
    );
    node.rpc_ok("generatetoaddress", vec![json!(100), json!(ELSEWHERE)]);
    let spk = tree["scriptPubKey"].as_str().unwrap();

    let mut txids = Vec::new();
    for (i, leaf) in tree["leaves"].as_array().unwrap().iter().enumerate() {
        let block = node.rpc_ok("getblock", vec![hashes[i].clone(), json!(2)]);
        let coinbase = &block["tx"][0];
        let value = Amount::from_btc(coinbase["vout"][0]["value"].as_f64().unwrap()).unwrap();
        let outpoint = OutPoint::new(coinbase["txid"].as_str().unwrap().parse().unwrap(), 0);
        let unsigned = serialize_hex(&spend(outpoint, value, &[]));
        let prevout = format!("{spk}:{}", value.to_sat());
        let mut args = vec![
            "sign".to_string(),
            unsigned,
            "--prevout".to_string(),
            prevout,
            "--script".to_string(),
            leaf["script"].as_str().unwrap().to_string(),
            "--control".to_string(),
            leaf["control"].as_str().unwrap().to_string(),
        ];
        if i < 6 {
            // The leaf's own scheme; SHRINCS stateless.
            args.extend(["--secret".to_string(), secrets[i].clone()]);
        } else {
            // P-521 and SHRINCS (stateful, index 0) sign; bk383 does not.
            args.extend([
                "--secret".to_string(),
                secrets[4].clone(),
                "--secret".to_string(),
                secrets[5].clone(),
                "--shrincs-state".to_string(),
                "0".to_string(),
            ]);
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let signed = sat_cli_mux(&arg_refs);
        let want_signed = if i < 6 { 1 } else { 2 };
        assert_eq!(signed["signed"], json!(want_signed), "{leaf}");
        let hex = signed["hex"].as_str().unwrap();
        let tx: Transaction =
            bitcoin::consensus::deserialize(&::hex::decode(hex).unwrap()).unwrap();
        let r = accept(&node, &tx);
        assert_eq!(r["allowed"], json!(true), "leaf {}: {r}", leaf["leaf"]);
        txids.push(node.rpc_ok("sendrawtransaction", vec![json!(hex)]));
    }
    let hashes = node.rpc_ok("generatetoaddress", vec![json!(1), json!(ELSEWHERE)]);
    let block = node.rpc_ok("getblock", vec![hashes[0].clone(), json!(1)]);
    for txid in &txids {
        assert!(
            block["tx"].as_array().unwrap().contains(txid),
            "{txid} not in {block}"
        );
    }
}
