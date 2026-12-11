//! The NAP publisher over JSON-RPC on regtest: every signer class the
//! design names, a restart, a spent coin and a reorganised anchor.
//!
//! Six coinbases pay six script types. Once they are `COINBASE_MATURITY`
//! blocks below the anchor (regtest's coin age for a coinbase), each is
//! attested: P2WPKH (unprefixed simple), P2TR key
//! path and script path, P2WSH 2-of-2 (`smp`), P2SH-P2WPKH (`ful`) and P2PKH
//! (legacy, signed by the node's own `signmessagewithprivkey`), plus a
//! P2WSH 2-of-3 signed through the draft's PSBT: two signers sign copies,
//! the node's `combinepsbt` merges them and `submitnapattestation`
//! finalizes the result. The test signs BIP 322 itself, over
//! `node::bip322`'s virtual transactions.

mod common;

use base64::Engine as _;
use bitcoin::hashes::Hash as _;
use bitcoin::key::{Keypair, TapTweak as _};
use bitcoin::opcodes::all::*;
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TaprootBuilder};
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, PrivateKey, Psbt, ScriptBuf, Transaction, TxOut,
    Witness,
};
use std::process::Command;
use std::time::{Duration, Instant};

use common::{
    DeterministicWallet, TestNode, build_signed_p2wpkh_spend_of_coinbase, coinbase_txid_at,
    find_available_port, fresh_test_datadir, poll_until, test_timeout,
};
use serde_json::{Value, json};

const BURN: &str = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";
/// `nap::COINBASE_MATURITY` + `nap::ANCHOR_DEPTH`: on regtest a coinbase coin
/// is attestable this many blocks after it confirms.
const ATTESTABLE_AFTER: u64 = 100 + 6;

fn secret(n: u8) -> SecretKey {
    SecretKey::from_slice(&[n; 32]).unwrap()
}

fn compressed(sk: &SecretKey) -> CompressedPublicKey {
    CompressedPublicKey(sk.public_key(&Secp256k1::new()))
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// BIP 322's default `to_sign` for `message` against `spk`.
fn to_sign(spk: &ScriptBuf, message: &str) -> Transaction {
    let spend = node::bip322::to_spend(spk, message.as_bytes());
    node::bip322::to_sign(spend.compute_txid(), Witness::new())
}

fn ecdsa(sighash: [u8; 32], sk: &SecretKey) -> bitcoin::ecdsa::Signature {
    let signature = Secp256k1::new().sign_ecdsa(&Message::from_digest(sighash), sk);
    bitcoin::ecdsa::Signature {
        signature,
        sighash_type: EcdsaSighashType::All,
    }
}

fn schnorr(sighash: [u8; 32], keypair: &Keypair) -> bitcoin::taproot::Signature {
    let signature =
        Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(sighash), keypair);
    bitcoin::taproot::Signature {
        signature,
        sighash_type: TapSighashType::Default,
    }
}

/// Signs a `createnapattestation` draft, given the node (for
/// `signmessagewithprivkey` and `combinepsbt`).
type Sign = Box<dyn Fn(&TestNode, &Value) -> String>;

fn message_of(draft: &Value) -> &str {
    draft["message"].as_str().unwrap()
}

/// A coin's owner: its address and how it signs a message.
struct Holder {
    name: &'static str,
    address: Address,
    /// Passed to `createnapattestation`, for the PSBT.
    descriptor: Option<String>,
    formats: Value,
    sign: Sign,
}

fn holders() -> Vec<Holder> {
    let secp = Secp256k1::new();
    let net = Network::Regtest;
    let mut out = Vec::new();

    // P2WPKH, unprefixed simple, as most deployed wallets emit it.
    let sk = secret(1);
    let pk = compressed(&sk);
    let address = Address::p2wpkh(&pk, net);
    let spk = address.script_pubkey();
    out.push(Holder {
        name: "p2wpkh",
        address,
        descriptor: None,
        formats: json!(["simple", "full"]),
        sign: Box::new(move |_, draft| {
            let message = message_of(draft);
            let tx = to_sign(&spk, message);
            let sighash = SighashCache::new(&tx)
                .p2wpkh_signature_hash(0, &spk, Amount::ZERO, EcdsaSighashType::All)
                .unwrap();
            let w = Witness::p2wpkh(&ecdsa(sighash.to_byte_array(), &sk), &pk.0);
            b64(&bitcoin::consensus::serialize(&w))
        }),
    });

    // P2TR key path, `smp`.
    let keypair = Keypair::from_secret_key(&secp, &secret(2));
    let address = Address::p2tr(&secp, keypair.x_only_public_key().0, None, net);
    let spk = address.script_pubkey();
    out.push(Holder {
        name: "p2tr key path",
        address,
        descriptor: None,
        formats: json!(["simple", "full"]),
        sign: Box::new(move |_, draft| {
            let message = message_of(draft);
            let tx = to_sign(&spk, message);
            let prevout = [TxOut {
                value: Amount::ZERO,
                script_pubkey: spk.clone(),
            }];
            let sighash = SighashCache::new(&tx)
                .taproot_key_spend_signature_hash(
                    0,
                    &Prevouts::All(&prevout),
                    TapSighashType::Default,
                )
                .unwrap();
            let tweaked = keypair.tap_tweak(&Secp256k1::new(), None).to_keypair();
            let w = Witness::p2tr_key_spend(&schnorr(sighash.to_byte_array(), &tweaked));
            format!("smp{}", b64(&bitcoin::consensus::serialize(&w)))
        }),
    });

    // P2TR script path, `<key> OP_CHECKSIG` under another internal key.
    let leaf_key = Keypair::from_secret_key(&secp, &secret(3));
    let leaf = Builder::new()
        .push_x_only_key(&leaf_key.x_only_public_key().0)
        .push_opcode(OP_CHECKSIG)
        .into_script();
    let internal = Keypair::from_secret_key(&secp, &secret(4))
        .x_only_public_key()
        .0;
    let info = TaprootBuilder::new()
        .add_leaf(0, leaf.clone())
        .unwrap()
        .finalize(&secp, internal)
        .unwrap();
    let control = info
        .control_block(&(leaf.clone(), LeafVersion::TapScript))
        .unwrap();
    let address = Address::p2tr_tweaked(info.output_key(), net);
    let spk = address.script_pubkey();
    out.push(Holder {
        name: "p2tr script path",
        address,
        descriptor: None,
        formats: json!(["simple", "full"]),
        sign: Box::new(move |_, draft| {
            let message = message_of(draft);
            let tx = to_sign(&spk, message);
            let prevout = [TxOut {
                value: Amount::ZERO,
                script_pubkey: spk.clone(),
            }];
            let sighash = SighashCache::new(&tx)
                .taproot_script_spend_signature_hash(
                    0,
                    &Prevouts::All(&prevout),
                    TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
                    TapSighashType::Default,
                )
                .unwrap();
            let mut w = Witness::new();
            w.push(schnorr(sighash.to_byte_array(), &leaf_key).to_vec());
            w.push(leaf.as_bytes());
            w.push(control.serialize());
            format!("smp{}", b64(&bitcoin::consensus::serialize(&w)))
        }),
    });

    // P2WSH 2-of-2, `smp`.
    let (sk1, sk2) = (secret(5), secret(6));
    let ws = Builder::new()
        .push_opcode(OP_PUSHNUM_2)
        .push_key(&compressed(&sk1).into())
        .push_key(&compressed(&sk2).into())
        .push_opcode(OP_PUSHNUM_2)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script();
    let address = Address::p2wsh(&ws, net);
    let spk = address.script_pubkey();
    out.push(Holder {
        name: "p2wsh 2-of-2",
        address,
        descriptor: None,
        formats: json!(["simple", "full"]),
        sign: Box::new(move |_, draft| {
            let message = message_of(draft);
            let tx = to_sign(&spk, message);
            let sighash = SighashCache::new(&tx)
                .p2wsh_signature_hash(0, &ws, Amount::ZERO, EcdsaSighashType::All)
                .unwrap()
                .to_byte_array();
            let mut w = Witness::new();
            w.push([]);
            w.push(ecdsa(sighash, &sk1).to_vec());
            w.push(ecdsa(sighash, &sk2).to_vec());
            w.push(ws.as_bytes());
            format!("smp{}", b64(&bitcoin::consensus::serialize(&w)))
        }),
    });

    // P2SH-P2WPKH, which only the full format covers (D13).
    let sk = secret(7);
    let pk = compressed(&sk);
    let address = Address::p2shwpkh(&pk, net);
    let spk = address.script_pubkey();
    let redeem = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
    out.push(Holder {
        name: "p2sh-p2wpkh",
        address,
        descriptor: None,
        formats: json!(["full"]),
        sign: Box::new(move |_, draft| {
            let message = message_of(draft);
            let mut tx = to_sign(&spk, message);
            let push = PushBytesBuf::try_from(redeem.to_bytes()).unwrap();
            tx.input[0].script_sig = Builder::new().push_slice(push).into_script();
            let sighash = SighashCache::new(&tx)
                .p2wpkh_signature_hash(0, &redeem, Amount::ZERO, EcdsaSighashType::All)
                .unwrap();
            tx.input[0].witness = Witness::p2wpkh(&ecdsa(sighash.to_byte_array(), &sk), &pk.0);
            format!("ful{}", b64(&bitcoin::consensus::serialize(&tx)))
        }),
    });

    // P2PKH, legacy: Core's message signing, which satd answers itself.
    let key = PrivateKey::new(secret(8), net);
    let address = Address::p2pkh(key.public_key(&secp), net);
    out.push(Holder {
        name: "p2pkh",
        address,
        descriptor: None,
        formats: json!(["legacy", "full"]),
        sign: Box::new(move |node, draft| {
            let message = message_of(draft);
            node.rpc_ok(
                "signmessagewithprivkey",
                vec![json!(key.to_wif()), json!(message)],
            )
            .as_str()
            .unwrap()
            .to_string()
        }),
    });

    // P2WSH 2-of-3 through the PSBT: the draft is asked for with the coin's
    // descriptor, so the PSBT carries the witness script; each signer signs
    // its own copy, as a hardware signer would, and the node combines and
    // finalizes them.
    let keys = [secret(9), secret(10), secret(11)];
    let mut ws = Builder::new().push_opcode(OP_PUSHNUM_2);
    for sk in &keys {
        ws = ws.push_key(&compressed(sk).into());
    }
    let ws = ws
        .push_opcode(OP_PUSHNUM_3)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script();
    let address = Address::p2wsh(&ws, net);
    let pks: Vec<String> = keys.iter().map(|sk| compressed(sk).to_string()).collect();
    out.push(Holder {
        name: "p2wsh 2-of-3 psbt",
        address,
        descriptor: Some(format!("wsh(multi(2,{}))", pks.join(","))),
        formats: json!(["simple", "full"]),
        sign: Box::new(move |node, draft| {
            let psbt = base64::engine::general_purpose::STANDARD
                .decode(draft["psbt"].as_str().unwrap())
                .unwrap();
            let psbt = Psbt::deserialize(&psbt).unwrap();
            assert_eq!(
                psbt.inputs[0].witness_script.as_ref(),
                Some(&ws),
                "the descriptor added it"
            );
            let copies: Vec<Value> = [&keys[0], &keys[2]]
                .iter()
                .map(|sk| {
                    let mut copy = psbt.clone();
                    let sighash = SighashCache::new(&copy.unsigned_tx)
                        .p2wsh_signature_hash(0, &ws, Amount::ZERO, EcdsaSighashType::All)
                        .unwrap();
                    copy.inputs[0]
                        .partial_sigs
                        .insert(compressed(sk).into(), ecdsa(sighash.to_byte_array(), sk));
                    json!(b64(&copy.serialize()))
                })
                .collect();
            node.rpc_ok("combinepsbt", vec![json!(copies)])
                .as_str()
                .unwrap()
                .to_string()
        }),
    });
    out
}

fn list(node: &TestNode) -> Vec<Value> {
    node.rpc_ok("listnapattestations", vec![])
        .as_array()
        .unwrap()
        .clone()
}

fn error_of(r: Value) -> (i64, String) {
    (
        r["error"]["code"].as_i64().unwrap(),
        r["error"]["message"].as_str().unwrap().to_string(),
    )
}

#[test]
fn nap_publisher_signs_restarts_spends_and_reorgs() {
    let rpcport = find_available_port();
    let datadir = fresh_test_datadir("satd-nap-publisher");
    let mut node = TestNode::start_with_datadir(&datadir, rpcport, &["--nap=1"]);

    let holders = holders();
    for h in &holders {
        node.mine_blocks(1, &h.address.to_string());
    }
    // Coin `i` confirmed at height `i + 1`; the last is attestable once the
    // tip is `ATTESTABLE_AFTER` above it.
    node.mine_blocks(ATTESTABLE_AFTER, BURN);
    let outpoints: Vec<String> = (1..=holders.len() as u64)
        .map(|h| format!("{}:0", coinbase_txid_at(&node, h)))
        .collect();

    // Not yet old enough: one block short, at the anchor.
    let young = node.rpc_call_with_params(
        "createnapattestation",
        vec![
            json!(format!(
                "{}:0",
                coinbase_txid_at(&node, holders.len() as u64 + 1)
            )),
            json!("k"),
            json!("v"),
        ],
    );
    let (code, msg) = error_of(young.unwrap());
    assert_eq!(code, -26);
    assert!(msg.contains("coin-too-young"), "{msg}");

    for (h, op) in holders.iter().zip(&outpoints) {
        let mut params = vec![json!(op), json!("bip_xyz.support"), json!("yes")];
        if let Some(d) = &h.descriptor {
            params.push(json!(d));
            // A descriptor that does not parse is -5; one for another coin, -8.
            let mut bad = params.clone();
            bad[3] = json!("wsh(nonsense)");
            assert_eq!(
                error_of(
                    node.rpc_call_with_params("createnapattestation", bad.clone())
                        .unwrap()
                )
                .0,
                -5
            );
            bad[3] = json!(d.replace("multi(2,", "multi(1,"));
            let (code, msg) = error_of(
                node.rpc_call_with_params("createnapattestation", bad)
                    .unwrap(),
            );
            assert_eq!(code, -8, "{msg}");
            assert!(msg.contains("does not derive"), "{msg}");
        }
        let draft = node.rpc_ok("createnapattestation", params);
        assert_eq!(draft["address"], json!(h.address.to_string()), "{}", h.name);
        assert_eq!(draft["formats"], h.formats, "{}", h.name);
        assert_eq!(draft["warnings"], json!([]), "{}", h.name);
        let message = message_of(&draft);
        let signature = (h.sign)(&node, &draft);

        // A signature over other text is refused, naming the rule.
        let other = message.replace("value: yes", "value: no");
        let r = node
            .rpc_call_with_params("submitnapattestation", vec![json!(other), json!(signature)])
            .unwrap();
        let (code, msg) = error_of(r);
        if h.name.ends_with("psbt") {
            // A PSBT carries its message, so the mismatch is caught first.
            assert_eq!(code, -8, "{}", h.name);
            assert!(msg.contains("different message"), "{}: {msg}", h.name);
        } else {
            assert_eq!(code, -26, "{}", h.name);
            assert!(msg.contains("signature-invalid"), "{}: {msg}", h.name);
        }

        let stored = node.rpc_ok(
            "submitnapattestation",
            vec![json!(message), json!(signature)],
        );
        assert_eq!(stored["status"], "valid", "{}: {stored}", h.name);
        assert_eq!(stored["outpoint"], json!(op));
        assert_eq!(stored["amount"].as_f64(), Some(50.0), "{}", h.name);
        assert_eq!(stored["replaced"], Value::Null);
        if h.name.ends_with("psbt") {
            assert_eq!(
                stored["format"], "simple",
                "a default to_sign finalizes to simple"
            );
        }
    }
    let before = list(&node);
    assert_eq!(before.len(), holders.len());
    assert!(before.iter().all(|a| a["status"] == "valid"), "{before:?}");
    let formats: Vec<&str> = before
        .iter()
        .map(|a| a["format"].as_str().unwrap())
        .collect();
    for f in ["simple", "full", "legacy"] {
        assert!(formats.contains(&f), "{formats:?}");
    }

    // The store survives a restart.
    node.stop();
    // A clean stop writes the store to its file whole, so the file alone
    // holds every attestation, as a build that does not read the journal
    // would load it, and the journal is left empty.
    let store = datadir.join("regtest").join("nap").join("attestations.dat");
    assert_eq!(node::nap::store::load(&store).unwrap().len(), holders.len());
    assert_eq!(
        std::fs::metadata(node::nap::store::journal_path(&store))
            .unwrap()
            .len(),
        40,
        "an empty journal"
    );
    let max = format!("--napmaxattestations={}", holders.len());
    let mut node = TestNode::start_with_datadir(&datadir, rpcport, &["--nap=1", &max]);
    assert_eq!(list(&node), before);

    // At the -napmaxattestations limit a new key is refused.
    let draft = node.rpc_ok(
        "createnapattestation",
        vec![json!(outpoints[1]), json!("another.key"), json!("v")],
    );
    let warnings = draft["warnings"].to_string();
    assert!(warnings.contains("-napmaxattestations"), "{warnings}");
    let message = message_of(&draft);
    let signature = (holders[1].sign)(&node, &draft);
    let r = node
        .rpc_call_with_params(
            "submitnapattestation",
            vec![json!(message), json!(signature)],
        )
        .unwrap();
    let (code, msg) = error_of(r);
    assert_eq!(code, -26);
    assert!(msg.contains("store-full"), "{msg}");

    // Spending a coin drops its attestation.
    let wallet = DeterministicWallet::from_secret([1; 32]);
    assert_eq!(wallet.address, holders[0].address);
    let (raw, _) = build_signed_p2wpkh_spend_of_coinbase(
        &node,
        &wallet,
        1,
        wallet.address.script_pubkey(),
        1_000,
    );
    node.rpc_ok("sendrawtransaction", vec![json!(raw)]);
    node.mine_blocks(1, BURN);
    poll_until(
        || list(&node).len() == holders.len() - 1,
        test_timeout(60),
        "the spent coin's attestation is dropped",
    );
    assert!(
        list(&node)
            .iter()
            .all(|a| a["outpoint"] != json!(outpoints[0]))
    );

    // Removing one stops publishing it.
    let removed = node.rpc_ok(
        "removenapattestation",
        vec![json!(outpoints[5]), json!("bip_xyz.support")],
    );
    let p2pkh = before
        .iter()
        .find(|a| a["outpoint"] == json!(outpoints[5]))
        .unwrap();
    assert_eq!(p2pkh["format"], "legacy");
    assert_eq!(removed["id"], p2pkh["id"]);
    let r = node.rpc_call_with_params(
        "removenapattestation",
        vec![json!(outpoints[5]), json!("bip_xyz.support")],
    );
    assert_eq!(error_of(r.unwrap()).0, -8);
    assert_eq!(list(&node).len(), holders.len() - 2);

    // A reorg that replaces the anchor block: every attestation loses its
    // anchor, stays stored, and the operator is warned.
    let anchor = before[1]["anchor_hash"].as_str().unwrap().to_string();
    node.rpc_ok("invalidateblock", vec![json!(anchor)]);
    node.mine_blocks(12, &holders[1].address.to_string());
    poll_until(
        || {
            list(&node)
                .iter()
                .all(|a| a["status"] == "anchor-not-on-chain")
        },
        test_timeout(60),
        "every attestation lost its anchor",
    );
    assert_eq!(list(&node).len(), holders.len() - 2);
    poll_until(
        || {
            std::fs::read_to_string(&node.stderr_log).is_ok_and(|log| {
                log.contains("a reorg removed the anchor block of a published attestation")
            })
        },
        test_timeout(60),
        "the operator is warned about the lost anchor",
    );

    // A lost anchor found at startup is reported too: the restarted node has
    // no earlier tip to compare against.
    node.stop();
    let mut node = TestNode::start_with_datadir(&datadir, rpcport, &["--nap=1"]);
    assert_eq!(list(&node).len(), holders.len() - 2);
    poll_until(
        || {
            std::fs::read_to_string(&node.stderr_log).is_ok_and(|log| {
                log.contains("a reorg removed the anchor block of a published attestation")
            })
        },
        test_timeout(60),
        "the restarted node warns about the lost anchors",
    );
    node.stop();
    let _ = std::fs::remove_dir_all(&datadir);
}

/// `submitnapattestation` under bearer tokens. A `rpc:read` token is
/// refused with -32004 naming `nap:submit`; a `nap:submit` token submits a
/// valid attestation and is refused every other NAP method, reads and
/// node control; with `rpc:read` as well it reads, and still cannot remove
/// or stop. A `rpc:write` token still submits.
#[test]
fn nap_submit_token_submits_and_reaches_nothing_else() {
    let fixture = common::write_authfile(&[
        common::TokenSpec {
            id: "ro",
            token: "satd-test-napsubmit-ro-token-v1",
            capabilities: &["rpc:read"],
            rate_limit: None,
            watch_quota: None,
        },
        common::TokenSpec {
            id: "nap",
            token: "satd-test-napsubmit-nap-token-v1",
            capabilities: &["nap:submit"],
            rate_limit: None,
            watch_quota: None,
        },
        common::TokenSpec {
            id: "napread",
            token: "satd-test-napsubmit-napread-token-v1",
            capabilities: &["nap:submit", "rpc:read"],
            rate_limit: None,
            watch_quota: None,
        },
        common::TokenSpec {
            id: "rw",
            token: "satd-test-napsubmit-rw-token-v1",
            capabilities: &["rpc:write"],
            rate_limit: None,
            watch_quota: None,
        },
    ]);
    let authfile = format!("--authfile={}", fixture.authfile.display());
    let mut node = TestNode::start(&["--nap=1", &authfile, "--rpcauthbearer=1"]);

    // Two P2WPKH / P2TR key-path coins, attestable.
    let holders: Vec<Holder> = holders().into_iter().take(2).collect();
    for h in &holders {
        node.mine_blocks(1, &h.address.to_string());
    }
    node.mine_blocks(ATTESTABLE_AFTER, BURN);
    let signed: Vec<(String, String, String)> = holders
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let op = format!("{}:0", coinbase_txid_at(&node, i as u64 + 1));
            let draft = node.rpc_ok(
                "createnapattestation",
                vec![json!(op), json!("bip_xyz.support"), json!("yes")],
            );
            let signature = (h.sign)(&node, &draft);
            (op, message_of(&draft).to_string(), signature)
        })
        .collect();

    let url = format!("http://127.0.0.1:{}/", node.rpcport);
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let call = |bearer: &str, method: &str, params: Value| -> Value {
        let body = json!({ "jsonrpc": "2.0", "id": "t", "method": method, "params": params });
        client
            .post(&url)
            .json(&body)
            .bearer_auth(bearer)
            .send()
            .unwrap()
            .json()
            .unwrap()
    };
    let refused = |r: &Value, capability: &str| {
        assert_eq!(r["error"]["code"], -32004, "{r}");
        let msg = r["error"]["message"].as_str().unwrap();
        assert!(msg.contains(capability), "{msg}");
    };

    let (op0, message0, signature0) = &signed[0];
    let submit0 = json!([message0, signature0]);
    refused(
        &call(
            "satd-test-napsubmit-ro-token-v1",
            "submitnapattestation",
            submit0.clone(),
        ),
        "nap:submit",
    );
    assert!(list(&node).is_empty(), "a refused submit stores nothing");

    let nap = "satd-test-napsubmit-nap-token-v1";
    let stored = call(nap, "submitnapattestation", submit0);
    assert_eq!(stored["result"]["status"], "valid", "{stored}");
    assert_eq!(stored["result"]["outpoint"], json!(op0));
    assert_eq!(list(&node).len(), 1);

    let remove = json!([op0, "bip_xyz.support"]);
    for (method, params, capability) in [
        ("removenapattestation", remove.clone(), "rpc:write"),
        ("exportnapsnapshot", json!([]), "rpc:write"),
        ("stop", json!([]), "rpc:write"),
        ("listnapattestations", json!([]), "rpc:read"),
        ("getblockcount", json!([]), "rpc:read"),
    ] {
        refused(&call(nap, method, params), capability);
    }

    let napread = "satd-test-napsubmit-napread-token-v1";
    let count = call(napread, "getblockcount", json!([]));
    assert!(count["result"].is_u64(), "{count}");
    let listed = call(napread, "listnapattestations", json!([]));
    assert_eq!(listed["result"].as_array().unwrap().len(), 1, "{listed}");
    for method in ["removenapattestation", "stop"] {
        let params = if method == "stop" {
            json!([])
        } else {
            remove.clone()
        };
        refused(&call(napread, method, params), "rpc:write");
    }
    assert_eq!(list(&node).len(), 1, "still published");

    let (op1, message1, signature1) = &signed[1];
    let stored = call(
        "satd-test-napsubmit-rw-token-v1",
        "submitnapattestation",
        json!([message1, signature1]),
    );
    assert_eq!(stored["result"]["status"], "valid", "{stored}");
    assert_eq!(stored["result"]["outpoint"], json!(op1));
    assert_eq!(list(&node).len(), 2);
    node.stop();
}

/// Without `-nap=1` the NAP RPCs exist but refuse, and nothing is stored.
#[test]
fn nap_rpcs_need_the_flag() {
    let mut node = TestNode::start(&[]);
    let r = node
        .rpc_call_with_params("listnapattestations", vec![])
        .unwrap();
    let (code, msg) = error_of(r);
    assert_eq!(code, -1);
    assert!(msg.contains("NAP is disabled"), "{msg}");
    assert!(!node.datadir.join("regtest").join("nap").exists());
    node.stop();
}

/// A store that does not read back stops startup, naming the file and the
/// way out; with `-napstorerecover=1` it is moved aside, intact, with a
/// warning, and the node starts with an empty store.
#[test]
fn a_damaged_store_stops_startup_unless_recovery_is_on() {
    let rpcport = find_available_port();
    let datadir = fresh_test_datadir("satd-nap-damaged-store");
    let store_dir = datadir.join("regtest").join("nap");
    std::fs::create_dir_all(&store_dir).unwrap();
    let store = store_dir.join("attestations.dat");
    let damaged = b"SNAP but not really".to_vec();
    std::fs::write(&store, &damaged).unwrap();

    // Spawned directly: `TestNode` waits for RPC, and this node never serves.
    let log_path = datadir.join("satd-refused.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_satd"))
        .arg("--regtest")
        .arg(format!("--datadir={}", datadir.display()))
        .arg(format!("--rpcport={rpcport}"))
        .arg(format!("--port={}", find_available_port()))
        .arg("--esplora=0")
        .arg("--nap=1")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + test_timeout(120);
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break status,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "satd started with a damaged NAP store:\n{}",
                    std::fs::read_to_string(&log_path).unwrap_or_default()
                );
            }
        }
    };
    let text = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(!status.success(), "{text}");
    assert!(
        text.contains("Error loading the NAP attestation store"),
        "{text}"
    );
    assert!(text.contains("-napstorerecover=1"), "{text}");
    assert_eq!(
        std::fs::read(&store).unwrap(),
        damaged,
        "a refused start leaves the file alone"
    );

    let mut node =
        TestNode::start_with_datadir(&datadir, rpcport, &["--nap=1", "--napstorerecover=1"]);
    assert_eq!(list(&node), Vec::<Value>::new());
    let set_aside: Vec<_> = std::fs::read_dir(&store_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("attestations.dat.bad-")
        })
        .collect();
    assert_eq!(set_aside.len(), 1, "{set_aside:?}");
    assert_eq!(
        std::fs::read(&set_aside[0]).unwrap(),
        damaged,
        "the damaged file is kept as it was"
    );
    let log = std::fs::read_to_string(&node.stderr_log).unwrap_or_default();
    assert!(
        log.contains("the attestation store did not read back"),
        "{log}"
    );
    node.stop();
    let _ = std::fs::remove_dir_all(&datadir);
}
