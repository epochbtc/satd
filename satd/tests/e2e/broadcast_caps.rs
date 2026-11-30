//! Electrum `blockchain.transaction.broadcast` / `broadcast_package` and
//! Esplora `POST /tx` apply `sendrawtransaction`'s default caps, as a server
//! forwarding to Bitcoin Core's `sendrawtransaction` with its defaults does:
//! `maxfeerate` 0.10 BTC/kvB and `maxburnamount` 0.

use serde_json::json;

use super::{E2eNode, RawElectrum, esplora_for};
use crate::common::{DeterministicWallet, build_signed_p2wpkh_spend_of_coinbase};

const FEE_TOO_HIGH: &str = "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)";
const BURN_TOO_HIGH: &str = "Unspendable output exceeds maximum configured by user (maxburnamount)";

fn boot() -> (E2eNode, DeterministicWallet) {
    let e2e = E2eNode::boot_with(&[
        "--esplora=1",
        "--esplorabind=127.0.0.1:0",
        "--electrum=1",
        "--electrumbind=127.0.0.1:0",
    ]);
    let w = DeterministicWallet::from_secret([0x5c; 32]);
    e2e.node.rpc_ok(
        "generatetoaddress",
        vec![json!(110), json!(w.address.to_string())],
    );
    (e2e, w)
}

fn electrum_call(
    cli: &mut RawElectrum,
    id: u64,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    cli.send(&json!({"id": id, "method": method, "params": params}).to_string());
    let v = cli.recv();
    assert_eq!(v["id"], id, "{v}");
    v
}

/// An OP_RETURN output: 50 BTC less the fee burned.
fn burn_script() -> bitcoin::ScriptBuf {
    bitcoin::ScriptBuf::new_op_return([0x01u8; 4])
}

/// 0.1 BTC on a one-in, one-out P2WPKH spend (about 110 vB): roughly
/// 0.9 BTC/kvB, nine times the default cap.
const FAT_FINGER_FEE: u64 = 10_000_000;

#[test]
fn test_e2e_electrum_broadcast_applies_the_default_caps() {
    let (mut e2e, w) = boot();
    let w = &w;
    let spk = w.address.script_pubkey();
    let mut cli = RawElectrum::connect(e2e.electrum_port.expect("electrum port"));
    electrum_call(&mut cli, 1, "server.version", json!(["test", "1.4"]));

    let (raw, _) =
        build_signed_p2wpkh_spend_of_coinbase(&e2e.node, w, 1, spk.clone(), FAT_FINGER_FEE);
    let v = electrum_call(
        &mut cli,
        2,
        "blockchain.transaction.broadcast",
        json!([raw]),
    );
    assert_eq!(
        v["error"]["message"],
        format!("mempool reject: {FEE_TOO_HIGH}"),
        "{v}"
    );

    let (raw, _) = build_signed_p2wpkh_spend_of_coinbase(&e2e.node, w, 2, burn_script(), 1_000);
    let v = electrum_call(
        &mut cli,
        3,
        "blockchain.transaction.broadcast",
        json!([raw]),
    );
    assert_eq!(
        v["error"]["message"],
        format!("mempool reject: {BURN_TOO_HIGH}"),
        "{v}"
    );

    // `submitpackage`'s default `maxburnamount` holds on a package too.
    let (raw, _) = build_signed_p2wpkh_spend_of_coinbase(&e2e.node, w, 3, burn_script(), 1_000);
    let v = electrum_call(
        &mut cli,
        4,
        "blockchain.transaction.broadcast_package",
        json!([[raw]]),
    );
    assert_eq!(
        v["error"]["message"],
        format!("the tx package was rejected by network rules.\n\n{BURN_TOO_HIGH}"),
        "{v}"
    );

    // Each member is broadcast on its own, with the single broadcast's
    // default `maxfeerate`.
    let (raw, _) =
        build_signed_p2wpkh_spend_of_coinbase(&e2e.node, w, 5, spk.clone(), FAT_FINGER_FEE);
    let v = electrum_call(
        &mut cli,
        6,
        "blockchain.transaction.broadcast_package",
        json!([[raw]]),
    );
    assert_eq!(v["result"]["success"], false, "{v}");
    assert_eq!(v["result"]["errors"][0]["error"], FEE_TOO_HIGH, "{v}");

    // A transaction under both caps is broadcast.
    let (raw, txid) = build_signed_p2wpkh_spend_of_coinbase(&e2e.node, w, 4, spk, 1_000);
    let v = electrum_call(
        &mut cli,
        5,
        "blockchain.transaction.broadcast",
        json!([raw]),
    );
    assert_eq!(v["result"], txid.as_str(), "{v}");
    e2e.node.stop();
}

#[test]
fn test_e2e_esplora_post_tx_applies_the_default_caps() {
    let (mut e2e, w) = boot();
    let w = &w;
    let spk = w.address.script_pubkey();
    let esplora = esplora_for(&e2e);

    let (raw, _) =
        build_signed_p2wpkh_spend_of_coinbase(&e2e.node, w, 1, spk.clone(), FAT_FINGER_FEE);
    let resp = esplora.post_tx(&raw);
    assert_eq!(resp.status().as_u16(), 400);
    assert_eq!(
        resp.text().unwrap(),
        format!("mempool reject: {FEE_TOO_HIGH}")
    );

    let (raw, _) = build_signed_p2wpkh_spend_of_coinbase(&e2e.node, w, 2, burn_script(), 1_000);
    let resp = esplora.post_tx(&raw);
    assert_eq!(resp.status().as_u16(), 400);
    assert_eq!(
        resp.text().unwrap(),
        format!("mempool reject: {BURN_TOO_HIGH}")
    );

    // A transaction under both caps is broadcast.
    let (raw, txid) = build_signed_p2wpkh_spend_of_coinbase(&e2e.node, w, 3, spk, 1_000);
    let resp = esplora.post_tx(&raw);
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.text().unwrap(), txid);
    e2e.node.stop();
}
