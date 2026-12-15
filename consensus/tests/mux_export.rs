//! The prototype's CHECKSIGMUX spend vectors, exported for the
//! pqc-workgroup/CHECKSIGMUX repository: `test-data/checksigmux_spend_vectors.json`.
//!
//! Each vector is a whole transaction, its spent outputs and the input to
//! check, with the result this interpreter gives: `OK` or the error's name.
//! The test regenerates every vector, checks each against the interpreter,
//! and compares with the committed file. To rewrite the file:
//!
//! ```sh
//! CHECKSIGMUX_UPDATE_VECTORS=1 cargo test -p consensus --test mux_export
//! ```
//!
//! Every signer is deterministic (BIP 340 and the bk and Finney Schnorr
//! variants with zero auxiliary randomness, P-521 with RFC 6979, SHRINCS
//! without optional randomness), so the file is reproducible. The flags
//! from `0xE0` up are this prototype's placeholders, not assignments.

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use consensus::checker::{ExecData, SignatureChecker as _};
use consensus::flags::{
    VERIFY_CHECKSIGMUX, VERIFY_P2MR, VERIFY_P2SH, VERIFY_TAPROOT, VERIFY_WITNESS,
};
use consensus::mux::{self, bk, finney};
use consensus::sighash::TxSignatureChecker;
use consensus::witness::compute_tapleaf_hash;
use serde_json::{Value, json};

const FLAGS: u32 = VERIFY_P2SH | VERIFY_WITNESS | VERIFY_TAPROOT | VERIFY_P2MR | VERIFY_CHECKSIGMUX;
const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-data/checksigmux_spend_vectors.json"
);

enum Signer {
    Bip340([u8; 32]),
    Bk383([u8; 48]),
    Bk511([u8; 64]),
    Finney512([u8; 64]),
    P521(Box<p521::ecdsa::SigningKey>),
    /// SHRINCS, with a stateful index or stateless.
    Shrincs(Box<shrincs::Keypair>, Option<u64>),
}

impl Signer {
    fn all() -> Vec<(&'static str, Signer)> {
        let mut d = [0x24; 66];
        d[0] = 0;
        let shrincs = || {
            Box::new(
                shrincs::keygen(
                    &[0x25; 48],
                    shrincs::TreeStructure::Unbalanced { depth: 16 },
                )
                .unwrap(),
            )
        };
        vec![
            ("bip340", Signer::Bip340([0x11; 32])),
            ("bk383", Signer::Bk383([0x21; 48])),
            ("bk511", Signer::Bk511([0x22; 64])),
            ("finney512", Signer::Finney512([0x23; 64])),
            (
                "p521",
                Signer::P521(Box::new(p521::ecdsa::SigningKey::from_slice(&d).unwrap())),
            ),
            ("shrincs stateful", Signer::Shrincs(shrincs(), Some(0))),
            ("shrincs stateless", Signer::Shrincs(shrincs(), None)),
        ]
    }

    fn flag(&self) -> u8 {
        match self {
            Signer::Bip340(_) => mux::FLAG_BIP340,
            Signer::Bk383(_) => mux::FLAG_BK383,
            Signer::Bk511(_) => mux::FLAG_BK511,
            Signer::Finney512(_) => mux::FLAG_FINNEY512,
            Signer::P521(_) => mux::FLAG_P521,
            Signer::Shrincs(..) => mux::FLAG_SHRINCS,
        }
    }

    /// The CHECKSIGMUX key: flag, then the scheme's key.
    fn key(&self) -> Vec<u8> {
        let data = match self {
            Signer::Bip340(sk) => Keypair::from_seckey_slice(&Secp256k1::new(), sk)
                .unwrap()
                .x_only_public_key()
                .0
                .serialize()
                .to_vec(),
            Signer::Bk383(sk) => bk::bk383().public_key(sk).unwrap(),
            Signer::Bk511(sk) => bk::bk511().public_key(sk).unwrap(),
            Signer::Finney512(sk) => finney::public_key(sk).unwrap(),
            Signer::P521(sk) => sk.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            Signer::Shrincs(kp, _) => kp.public.to_vec(),
        };
        [vec![self.flag()], data].concat()
    }

    fn sign(&self, msg: &[u8; 32]) -> Vec<u8> {
        match self {
            Signer::Bip340(sk) => {
                let secp = Secp256k1::new();
                let kp = Keypair::from_seckey_slice(&secp, sk).unwrap();
                secp.sign_schnorr_no_aux_rand(&Message::from_digest(*msg), &kp)
                    .as_ref()
                    .to_vec()
            }
            Signer::Bk383(sk) => bk::bk383().sign(sk, msg, &[0; 32]).unwrap(),
            Signer::Bk511(sk) => bk::bk511().sign(sk, msg, &[0; 32]).unwrap(),
            Signer::Finney512(sk) => finney::sign(sk, msg, &[0; 64]).unwrap(),
            Signer::P521(sk) => {
                use p521::ecdsa::signature::Signer as _;
                let sig: p521::ecdsa::Signature = sk.sign(msg);
                sig.to_bytes().to_vec()
            }
            Signer::Shrincs(kp, state) => {
                shrincs::sign(msg, mux::shrincs::CONTEXT, &kp.secret, *state, None)
                    .unwrap()
                    .as_bytes()
                    .to_vec()
            }
        }
    }
}

fn push(data: &[u8]) -> Vec<u8> {
    match data.len() {
        n @ 0..=75 => [&[n as u8][..], data].concat(),
        n @ 76..=255 => [&[0x4c, n as u8][..], data].concat(),
        n => [&[0x4d][..], &(n as u16).to_le_bytes(), data].concat(),
    }
}

/// A one-leaf P2MR spend of `script` (leaf version 0xc2), the witness's
/// signature items still to fill.
fn unsigned(script: &[u8], seq: u8) -> (Transaction, Vec<TxOut>) {
    let root = compute_tapleaf_hash(mux::LEAF_VERSION_CHECKSIGMUX, script);
    let prev = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: ScriptBuf::from_bytes([&[0x52, 0x20][..], &root].concat()),
    };
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([seq; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[7; 20]].concat()),
        }],
    };
    (tx, vec![prev])
}

fn message(
    tx: &Transaction,
    prevs: &[TxOut],
    script: &[u8],
    hash_type: u8,
    key_version: u8,
) -> [u8; 32] {
    let checker = TxSignatureChecker::new(tx, 0, prevs[0].value, prevs);
    let mut exec = ExecData::new();
    exec.tapleaf_hash_init = true;
    exec.tapleaf_hash = compute_tapleaf_hash(mux::LEAF_VERSION_CHECKSIGMUX, script);
    exec.codeseparator_pos_init = true;
    exec.annex_init = true;
    // hash_type 0 has no message under CHECKSIGMUX; sign the ALL message.
    let ht = if hash_type == 0 { 0x01 } else { hash_type };
    checker
        .mux_signature_message(ht, key_version, &exec)
        .unwrap()
}

fn result(tx: &Transaction, prevs: &[TxOut]) -> String {
    match consensus::verify_transaction(tx, prevs, FLAGS) {
        Ok(()) => "OK".to_string(),
        Err((_, consensus::Error::ErrScript(e))) => e.test_name().to_string(),
        Err((_, e)) => panic!("not a script error: {e:?}"),
    }
}

fn vector(comment: String, tx: &Transaction, prevs: &[TxOut]) -> Value {
    json!({
        "comment": comment,
        "tx": serialize_hex(tx),
        "prevouts": prevs.iter().map(|p| json!({
            "scriptPubKey": hex::encode(p.script_pubkey.as_bytes()),
            "amountSats": p.value.to_sat(),
        })).collect::<Vec<_>>(),
        "index": 0,
        "result": result(tx, prevs),
    })
}

fn generate() -> Value {
    let signers = Signer::all();
    let mut vectors = Vec::new();
    let mut seq = 0u8;
    for (name, signer) in &signers {
        let key = signer.key();
        let script = [push(&key), vec![0xac]].concat(); // <key> OP_CHECKSIG
        let cases: [(&str, u8, u8, bool); 4] = [
            ("signs with SIGHASH_ALL", 0x01, signer.flag(), false),
            (
                "signature changed in its last byte",
                0x01,
                signer.flag(),
                true,
            ),
            ("hash_type 0x00 is refused", 0x00, signer.flag(), false),
            (
                "signed with key_version 0x00, not the flag",
                0x01,
                0x00,
                false,
            ),
        ];
        for (what, hash_type, key_version, corrupt) in cases {
            seq += 1;
            let (mut tx, prevs) = unsigned(&script, seq);
            let mut sig = signer.sign(&message(&tx, &prevs, &script, hash_type, key_version));
            if corrupt {
                *sig.last_mut().unwrap() ^= 1;
            }
            sig.push(hash_type);
            tx.input[0].witness = Witness::from_slice(&[sig, script.clone(), vec![0xc3]]);
            vectors.push(vector(
                format!("{name} (flag {:#04x}): {what}", signer.flag()),
                &tx,
                &prevs,
            ));
        }
    }

    // 2-of-3 over P-521, SHRINCS (stateful) and bk383: two sign, then one.
    let three = [&signers[4].1, &signers[5].1, &signers[1].1];
    let mut script = Vec::new();
    for (i, s) in three.iter().enumerate() {
        script.extend(push(&s.key()));
        script.push(if i == 0 { 0xac } else { 0xba }); // CHECKSIG, CHECKSIGADD
    }
    script.extend([0x52, 0x9c]); // OP_2 OP_NUMEQUAL
    for (what, signing) in [
        ("P-521 and SHRINCS sign", [true, true, false]),
        ("only P-521 signs", [true, false, false]),
    ] {
        seq += 1;
        let (mut tx, prevs) = unsigned(&script, seq);
        let mut items: Vec<Vec<u8>> = three
            .iter()
            .zip(signing)
            .map(|(s, on)| {
                if !on {
                    return Vec::new();
                }
                let mut sig = s.sign(&message(&tx, &prevs, &script, 0x01, s.flag()));
                sig.push(0x01);
                sig
            })
            .collect();
        items.reverse();
        items.push(script.clone());
        items.push(vec![0xc3]);
        tx.input[0].witness = Witness::from_slice(&items);
        vectors.push(vector(
            format!("2-of-3 over P-521, SHRINCS and bk383 (OP_CHECKSIGADD): {what}"),
            &tx,
            &prevs,
        ));
    }

    json!({
        "description": "CHECKSIGMUX (leaf version 0xc2) spends from one-leaf P2MR outputs, one input each, as satd's prototype/checksigmux branch validates them. result is OK or the Bitcoin Core-style script error name.",
        "drafts": {
            "checksigmux": "pqc-workgroup/CHECKSIGMUX ae38afd094107eb123dd9c947f541d47a7c3be413029e9520d0975c62ff2df18",
            "p2mr": "BIP 360 v0.13.0",
        },
        "flags": {
            "0x02": "BIP 340",
            "0xe0": "bk383 (placeholder)",
            "0xe1": "bk511 (placeholder)",
            "0xe2": "Finney-512 (placeholder)",
            "0xe3": "P-521 ECDSA, SHA-512 (placeholder)",
            "0xe4": "SHRINCS (placeholder)",
        },
        "vectors": vectors,
    })
}

#[test]
fn the_exported_vectors_are_current() {
    let generated = generate();
    let vectors = generated["vectors"].as_array().unwrap();
    // Each scheme: the signed spend is valid and every changed one is not.
    for v in vectors {
        let comment = v["comment"].as_str().unwrap();
        let ok = v["result"] == json!("OK");
        let want_ok = comment.ends_with("signs with SIGHASH_ALL")
            || comment.ends_with("P-521 and SHRINCS sign");
        assert_eq!(ok, want_ok, "{comment}: {}", v["result"]);
    }
    assert_eq!(vectors.len(), 7 * 4 + 2);

    let text = serde_json::to_string_pretty(&generated).unwrap() + "\n";
    if std::env::var_os("CHECKSIGMUX_UPDATE_VECTORS").is_some() {
        std::fs::write(FILE, &text).unwrap();
    }
    let committed = std::fs::read_to_string(FILE).unwrap_or_default();
    assert!(
        committed == text,
        "{FILE} is out of date; rerun with CHECKSIGMUX_UPDATE_VECTORS=1"
    );
}
