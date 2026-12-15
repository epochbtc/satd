//! Measurements for the CHECKSIGMUX prototype (plan row X7). Ignored by
//! default; run in release mode, one test at a time so the timings do not
//! share the machine:
//!
//! ```sh
//! cargo test --release -p consensus --test mux_measure -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Each test prints a Markdown table, and appends it to the file named by
//! `GITHUB_STEP_SUMMARY` when that is set (the `checksigmux-measure`
//! workflow runs this on GitHub-hosted runners). Only ratios and
//! extrapolations are meant for publication; absolute times depend on the
//! machine.
//!
//! 1. `verify_times`: each scheme's verification against BIP 340 through
//!    libsecp256k1, key parsing included. P-521's measured cost,
//!    `ceil(50 × ratio)`, is the method `bip-bk-tapscript` uses for its
//!    weights.
//! 2. `worst_case_blocks`: the slowest block each scheme allows. The
//!    validation budget is 50 plus the witness size, about the block's 4 M
//!    weight units in total, so a block can hold about `4,000,000 / cost`
//!    checks of one scheme, all of one signature reused through `OP_2DUP`.
//!    The time per check is measured through the interpreter, script and
//!    budget accounting included.
//! 3. `large_element_hashing` and `large_element_duplication`: the denial of
//!    service cases the CHECKSIGMUX draft's "Design rationale" names for
//!    6,000-byte elements, against today's 520, on this interpreter, which
//!    has neither the hash cache nor the copy-on-write stack the draft
//!    relies on.

use std::hint::black_box;
use std::time::Instant;

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, XOnlyPublicKey, schnorr};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use consensus::checker::{ExecData, SignatureChecker as _};
use consensus::flags::{
    VERIFY_CHECKSIGMUX, VERIFY_P2MR, VERIFY_P2SH, VERIFY_TAPROOT, VERIFY_WITNESS,
};
use consensus::mux::{self, bk, finney, shrincs};
use consensus::sighash::TxSignatureChecker;
use consensus::witness::compute_tapleaf_hash;

const FLAGS: u32 = VERIFY_P2SH | VERIFY_WITNESS | VERIFY_TAPROOT | VERIFY_P2MR | VERIFY_CHECKSIGMUX;
const MSG: [u8; 32] = [0x5a; 32];
/// A block's weight limit; witness bytes weigh one unit each.
const BLOCK_WEIGHT: f64 = 4_000_000.0;

const OP_1: u8 = 0x51;
const OP_2DROP: u8 = 0x6d;
const OP_2DUP: u8 = 0x6e;
const OP_DROP: u8 = 0x75;
const OP_DUP: u8 = 0x76;
const OP_RIPEMD160: u8 = 0xa6;
const OP_SHA256: u8 = 0xa8;
const OP_CHECKSIGVERIFY: u8 = 0xad;

/// Print a Markdown table and append it to the job summary, if any.
fn report(title: &str, header: &[&str], rows: &[Vec<String>]) {
    let mut out = format!(
        "\n### {title}\n\n| {} |\n|{}\n",
        header.join(" | "),
        "---|".repeat(header.len())
    );
    for r in rows {
        out += &format!("| {} |\n", r.join(" | "));
    }
    println!("{out}");
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .unwrap();
        f.write_all(out.as_bytes()).unwrap();
    }
}

/// Mean nanoseconds per call over enough calls to take about half a second.
fn time<T>(mut f: impl FnMut() -> T) -> f64 {
    black_box(f());
    let mut n = 1u32;
    loop {
        let start = Instant::now();
        for _ in 0..n {
            black_box(f());
        }
        let elapsed = start.elapsed();
        if elapsed.as_millis() >= 500 {
            return elapsed.as_nanos() as f64 / f64::from(n);
        }
        n *= 2;
    }
}

fn push(data: &[u8]) -> Vec<u8> {
    match data.len() {
        n @ 0..=75 => [&[n as u8][..], data].concat(),
        n @ 76..=255 => [&[0x4c, n as u8][..], data].concat(),
        n => [&[0x4d][..], &(n as u16).to_le_bytes(), data].concat(),
    }
}

/// A one-leaf P2MR spend of `script` under `leaf_version`, with `items`
/// below the script and control block.
fn p2mr_spend(leaf_version: u8, script: &[u8], items: &[Vec<u8>]) -> (Transaction, Vec<TxOut>) {
    let root = compute_tapleaf_hash(leaf_version, script);
    let prev = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: ScriptBuf::from_bytes([&[0x52, 0x20][..], &root].concat()),
    };
    let mut witness = items.to_vec();
    witness.push(script.to_vec());
    witness.push(vec![leaf_version | 1]);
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
            script_pubkey: ScriptBuf::from_bytes(vec![OP_1]),
        }],
    };
    (tx, vec![prev])
}

fn verify(tx: &Transaction, prevs: &[TxOut]) {
    consensus::verify_transaction(tx, prevs, FLAGS).expect("the measured spend is valid");
}

/// One signer per scheme for the measurements: (name, CHECKSIGMUX key,
/// signature_data over `msg`).
type Signed = (&'static str, Vec<u8>, Vec<u8>);

fn signers(msg: &[u8; 32]) -> Vec<Signed> {
    let secp = Secp256k1::new();
    let kp = Keypair::from_seckey_slice(&secp, &[0x11; 32]).unwrap();
    let bip340 = (
        "bip340",
        [
            vec![mux::FLAG_BIP340],
            kp.x_only_public_key().0.serialize().to_vec(),
        ]
        .concat(),
        secp.sign_schnorr_no_aux_rand(&Message::from_digest(*msg), &kp)
            .as_ref()
            .to_vec(),
    );
    let bk383 = (
        "bk383",
        [
            vec![mux::FLAG_BK383],
            bk::bk383().public_key(&[0x21; 48]).unwrap(),
        ]
        .concat(),
        bk::bk383().sign(&[0x21; 48], msg, &[0; 32]).unwrap(),
    );
    let bk511 = (
        "bk511",
        [
            vec![mux::FLAG_BK511],
            bk::bk511().public_key(&[0x22; 64]).unwrap(),
        ]
        .concat(),
        bk::bk511().sign(&[0x22; 64], msg, &[0; 32]).unwrap(),
    );
    let finney = (
        "finney512",
        [
            vec![mux::FLAG_FINNEY512],
            finney::public_key(&[0x23; 64]).unwrap(),
        ]
        .concat(),
        finney::sign(&[0x23; 64], msg, &[0; 64]).unwrap(),
    );
    let p521 = {
        use ::p521::ecdsa::signature::Signer as _;
        let mut d = [0x24u8; 66];
        d[0] = 0;
        let sk = ::p521::ecdsa::SigningKey::from_slice(&d).unwrap();
        let sig: ::p521::ecdsa::Signature = sk.sign(msg);
        (
            "p521",
            [
                vec![mux::FLAG_P521],
                sk.verifying_key().to_sec1_point(true).as_bytes().to_vec(),
            ]
            .concat(),
            sig.to_bytes().to_vec(),
        )
    };
    let kp = ::shrincs::keygen(
        &[0x25; 48],
        ::shrincs::TreeStructure::Unbalanced { depth: 16 },
    )
    .unwrap();
    let key = [vec![mux::FLAG_SHRINCS], kp.public.to_vec()].concat();
    let stateful = ::shrincs::sign(msg, shrincs::CONTEXT, &kp.secret, Some(0), None).unwrap();
    let stateless = ::shrincs::sign(msg, shrincs::CONTEXT, &kp.secret, None, None).unwrap();
    vec![
        bip340,
        bk383,
        bk511,
        finney,
        p521,
        (
            "shrincs stateful",
            key.clone(),
            stateful.as_bytes().to_vec(),
        ),
        ("shrincs stateless", key, stateless.as_bytes().to_vec()),
    ]
}

#[test]
#[ignore]
fn verify_times() {
    let sigs = signers(&MSG);
    let (_, key, sig) = &sigs[0];
    let verifier = Secp256k1::verification_only();
    let base = time(|| {
        let key = XOnlyPublicKey::from_slice(&key[1..]).unwrap();
        let sig = schnorr::Signature::from_slice(sig).unwrap();
        verifier
            .verify_schnorr(&sig, &Message::from_digest(MSG), &key)
            .is_ok()
    });
    let mut rows = Vec::new();
    for (name, key, sig) in &sigs {
        let scheme = mux::scheme(key[0]).unwrap();
        let (ok, cost) = (scheme.verify)(key.get(1..).unwrap(), sig, Some(&MSG));
        assert!(ok, "{name}");
        // The table's verifiers take the message the scheme signs: the
        // 32-byte digest.
        let ns = time(|| (scheme.verify)(&key[1..], sig, Some(&MSG)));
        let ratio = ns / base;
        rows.push(vec![
            name.to_string(),
            format!("{ratio:.2}"),
            format!("{:.0}", (50.0 * ratio).ceil()),
            cost.to_string(),
        ]);
    }
    report(
        "Verification time relative to BIP 340 (libsecp256k1)",
        &["scheme", "time ratio", "50 × ratio", "cost charged"],
        &rows,
    );
    // Not for publication: the machine-dependent baseline.
    println!("(bip340 baseline on this machine: {base:.0} ns)");
}

#[test]
#[ignore]
fn worst_case_blocks() {
    // Measured per check: N checks of one signature through OP_2DUP
    // OP_CHECKSIGVERIFY, with enough 6,000-byte padding pushes for the
    // budget.
    const N: usize = 64;
    let probe = p2mr_spend(mux::LEAF_VERSION_CHECKSIGMUX, &[OP_1], &[]);
    let msg_of = |script: &[u8], tx: &Transaction, prevs: &[TxOut], flag: u8| {
        let checker = TxSignatureChecker::new(tx, 0, prevs[0].value, prevs);
        let mut exec = ExecData::new();
        exec.tapleaf_hash_init = true;
        exec.tapleaf_hash = compute_tapleaf_hash(mux::LEAF_VERSION_CHECKSIGMUX, script);
        exec.codeseparator_pos_init = true;
        exec.annex_init = true;
        checker.mux_signature_message(0x01, flag, &exec).unwrap()
    };
    drop(probe);

    let mut rows = Vec::new();
    let mut baseline = None;
    for (name, key, _) in signers(&MSG) {
        let scheme = mux::scheme(key[0]).unwrap();
        let cost = if name == "shrincs stateless" {
            shrincs::COST_STATELESS
        } else if name == "shrincs stateful" {
            shrincs::COST_STATEFUL
        } else {
            scheme.cost
        };
        let mut script = Vec::new();
        let padding = (N as i64 * cost) as usize;
        for _ in 0..padding.div_ceil(6000) {
            script.extend(push(&[0u8; 6000]));
            script.push(OP_DROP);
        }
        script.extend(push(&key));
        for _ in 0..N {
            script.extend([OP_2DUP, OP_CHECKSIGVERIFY]);
        }
        script.extend([OP_2DROP, OP_1]);
        // Sign the spend itself (the message commits to the leaf).
        let (mut tx, prevs) = p2mr_spend(mux::LEAF_VERSION_CHECKSIGMUX, &script, &[]);
        let msg = msg_of(&script, &tx, &prevs, key[0]);
        let sig = signers(&msg)
            .into_iter()
            .find(|(n, _, _)| *n == name)
            .unwrap()
            .2;
        let mut item = sig;
        item.push(0x01);
        let mut w: Vec<Vec<u8>> = vec![item];
        w.push(script.clone());
        w.push(vec![mux::LEAF_VERSION_CHECKSIGMUX | 1]);
        tx.input[0].witness = Witness::from_slice(&w);
        verify(&tx, &prevs);
        let per_check = time(|| verify(&tx, &prevs)) / N as f64;
        let checks = (BLOCK_WEIGHT / cost as f64).floor();
        let block_s = checks * per_check / 1e9;
        let base = *baseline.get_or_insert(block_s);
        rows.push(vec![
            name.to_string(),
            cost.to_string(),
            format!("{checks:.0}"),
            format!("{:.2}", block_s / base),
        ]);
    }
    report(
        "Worst-case block per scheme (one signature checked again and again)",
        &[
            "scheme",
            "cost",
            "checks per block",
            "time vs BIP 340's worst block",
        ],
        &rows,
    );
}

/// The draft's CPU case: `<big> (OP_DUP OP_<hash> OP_DROP)*` over an element
/// of `size` bytes, per hash, extrapolated to a block of such scripts at 3
/// weight units per hash.
fn hashing_block(size: usize, op: u8) -> f64 {
    const K: usize = 2000;
    let leaf = if size > 520 {
        mux::LEAF_VERSION_CHECKSIGMUX
    } else {
        0xc0
    };
    let mut script = Vec::new();
    for _ in 0..K {
        script.extend([OP_DUP, op, OP_DROP]);
    }
    script.extend([OP_DROP, OP_1]);
    let (tx, prevs) = p2mr_spend(leaf, &script, &[vec![0x42; size]]);
    verify(&tx, &prevs);
    let per_hash = time(|| verify(&tx, &prevs)) / K as f64;
    (BLOCK_WEIGHT / 3.0) * per_hash / 1e9
}

#[test]
#[ignore]
fn large_element_hashing() {
    let mut rows = Vec::new();
    for (name, op) in [("RIPEMD160", OP_RIPEMD160), ("SHA256", OP_SHA256)] {
        let small = hashing_block(520, op);
        let large = hashing_block(6000, op);
        rows.push(vec![
            name.to_string(),
            "1.00".to_string(),
            format!("{:.2}", large / small),
        ]);
    }
    // Against the worst signature block of today (BIP 340 at cost 50),
    // measured the same way.
    report(
        "Hashing a large element (OP_DUP OP_hash OP_DROP, 3 weight units per hash), block time vs 520 bytes",
        &["hash", "520 bytes", "6,000 bytes"],
        &rows,
    );
    let ripemd_6000 = hashing_block(6000, OP_RIPEMD160);
    let sig_block = {
        // BIP 340 per check through the interpreter, as in worst_case_blocks.
        let secp = Secp256k1::new();
        let kp = Keypair::from_seckey_slice(&secp, &[0x11; 32]).unwrap();
        let xonly = kp.x_only_public_key().0.serialize();
        let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(MSG), &kp);
        let verifier = Secp256k1::verification_only();
        let per = time(|| {
            verifier
                .verify_schnorr(
                    &schnorr::Signature::from_slice(sig.as_ref()).unwrap(),
                    &Message::from_digest(MSG),
                    &XOnlyPublicKey::from_slice(&xonly).unwrap(),
                )
                .is_ok()
        });
        (BLOCK_WEIGHT / 50.0) * per / 1e9
    };
    report(
        "A block of 6,000-byte RIPEMD160 hashing against the worst BIP 340 signature block",
        &["block", "time ratio"],
        &[
            vec!["BIP 340, 80,000 checks".to_string(), "1.00".to_string()],
            vec![
                "RIPEMD160 of 6,000 bytes, 3 WU each".to_string(),
                format!("{:.2}", ripemd_6000 / sig_block),
            ],
        ],
    );
}

#[test]
#[ignore]
fn large_element_duplication() {
    // The draft's memory case: one element duplicated to the 1,000-item
    // stack limit, `<big> OP_DUP*999`, then dropped. Peak stack bytes, and
    // the time per script, against 520 bytes.
    let run = |size: usize| {
        let leaf = if size > 520 {
            mux::LEAF_VERSION_CHECKSIGMUX
        } else {
            0xc0
        };
        let mut script = vec![OP_DUP; 999];
        // Drop 999 (two at a time), leaving one; then replace it with true.
        script.extend(vec![OP_2DROP; 499]);
        script.extend([OP_DROP, OP_DROP, OP_1]);
        let (tx, prevs) = p2mr_spend(leaf, &script, &[vec![0x42; size]]);
        verify(&tx, &prevs);
        let ns = time(|| verify(&tx, &prevs));
        // A block of such scripts, at (script + element) weight each.
        let weight = (script.len() + size + 8) as f64;
        (ns, BLOCK_WEIGHT / weight * ns / 1e9)
    };
    let (small_ns, small_block) = run(520);
    let (large_ns, large_block) = run(6000);
    report(
        "Duplicating one element to the 1,000-item stack limit",
        &["element", "peak stack", "time per script", "block time"],
        &[
            vec![
                "520 bytes".into(),
                "520 KB".into(),
                "1.00".into(),
                "1.00".into(),
            ],
            vec![
                "6,000 bytes".into(),
                "6 MB".into(),
                format!("{:.2}", large_ns / small_ns),
                format!("{:.2}", large_block / small_block),
            ],
        ],
    );
}
