//! The CHECKSIGMUX signature message against the vectors proposed in
//! pqc-workgroup/CHECKSIGMUX#25 (head 545375b29b185bf0e522b8b75002d592e834f67e9ade99c3e70f04b63772d328,
//! `test-vectors/signature-message.json`, here
//! `test-data/checksigmux_signature_message.json`): input 1 of the BIP 341
//! wallet fixture (`test-data/bip341_wallet_vectors.json`, the same file at
//! bitcoin/bips e35a46ec, blob 11261b00) signed with SINGLE|ANYONECANPAY
//! after an executed OP_CODESEPARATOR, for leaf versions 0xc2 and 0xc0 and
//! key versions 0x42 and 0x00.

use bitcoin::consensus::deserialize;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use consensus::checker::{ExecData, SignatureChecker as _};
use consensus::sighash::TxSignatureChecker;
use consensus::witness::compute_tapleaf_hash;

fn load(name: &str) -> serde_json::Value {
    let path = format!("{}/test-data/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    ::hex::decode(s).unwrap()
}

#[test]
fn the_signature_message_matches_the_proposed_vectors() {
    let v = load("checksigmux_signature_message.json");
    let bip341 = load("bip341_wallet_vectors.json");
    let fixture = &bip341["keyPathSpending"][0]["given"];
    let tx: Transaction = deserialize(&hex(fixture["rawUnsignedTx"].as_str().unwrap())).unwrap();
    let prevs: Vec<TxOut> = fixture["utxosSpent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| TxOut {
            value: Amount::from_sat(u["amountSats"].as_u64().unwrap()),
            script_pubkey: ScriptBuf::from_bytes(hex(u["scriptPubKey"].as_str().unwrap())),
        })
        .collect();

    let given = &v["given"];
    let index = given["txinIndex"].as_u64().unwrap() as usize;
    let hash_type = given["hashType"].as_u64().unwrap() as u8;
    assert_eq!(hash_type, 0x83, "SINGLE|ANYONECANPAY");
    assert_eq!(given["annex"], serde_json::json!(null));
    let script = hex(given["script"].as_str().unwrap());
    let codesep = given["codeSeparatorPos"].as_u64().unwrap() as u32;
    let checker = TxSignatureChecker::new(&tx, index, prevs[index].value, &prevs);

    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let leaf_version = case["leafVersion"].as_u64().unwrap() as u8;
        let key_version = case["keyVersion"].as_u64().unwrap() as u8;
        let mut exec = ExecData::new();
        exec.tapleaf_hash_init = true;
        exec.tapleaf_hash = compute_tapleaf_hash(leaf_version, &script);
        exec.codeseparator_pos_init = true;
        exec.codeseparator_pos = codesep;
        exec.annex_init = true;

        // The extension the vector gives is tapleaf_hash || key_version ||
        // codesep_pos, as this code commits to it.
        let ext = [
            &exec.tapleaf_hash[..],
            &[key_version],
            &codesep.to_le_bytes(),
        ]
        .concat();
        assert_eq!(ext, hex(case["extension"].as_str().unwrap()), "{case}");

        let msg = checker
            .mux_signature_message(hash_type, key_version, &exec)
            .expect("a message");
        assert_eq!(
            msg.to_vec(),
            hex(case["sigHash"].as_str().unwrap()),
            "{case}"
        );
    }
    // The common preimage starts with epoch 0x00 and the hash type.
    let common = hex(v["epochAndSigMsg"].as_str().unwrap());
    assert_eq!(&common[..2], &[0x00, hash_type]);
}
