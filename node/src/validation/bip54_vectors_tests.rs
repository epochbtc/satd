//! BIP 54's test vectors (`bip-0054/test_vectors` in bitcoin/bips; see
//! `testdata/bip54/README.md`), run as Core #35793's `bip54_tests` runs them.
//!
//! The vectors are mainnet data meant to be checked with BIP 54 enforced from
//! genesis, so they run on mainnet parameters with BIP 54 forced on through
//! the `_with` entry points, and once more with it off. The vectors expect
//! every case to pass with BIP 54 off, except one coinbase case that is
//! already non-final. A rule whose check is removed therefore fails its
//! vector test.
//!
//! The transaction vectors also run through `connect_block`, on testnet5 and
//! on regtest, in `chain/connect_bip54_tests.rs`.

use std::collections::HashMap;
use std::io::Read;

use bitcoin::block::Header;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Block, BlockHash, Transaction, TxOut};
use serde_json::Value;

use crate::chain::Chain;
use crate::chain::connect::{
    ConnectError, check_block_context_with, check_transaction_context_with,
};
use crate::storage::blockindex::{BlockIndexEntry, BlockStatus};
use crate::validation::ValidationError;
use crate::validation::block::check_block;
use crate::validation::pow::{
    check_difficulty_with, check_proof_of_work_bounded, check_timestamp, median_time_past_of,
};
use crate::validation::sigops::within_bip54_sigop_limit;

/// One vector file, decompressed and parsed.
pub(crate) fn vectors(name: &str) -> Value {
    let packed: &[u8] = match name {
        "coinbases" => include_bytes!("testdata/bip54/coinbases.json.zst"),
        "sigops" => include_bytes!("testdata/bip54/sigops.json.zst"),
        "timestamps" => include_bytes!("testdata/bip54/timestamps.json.zst"),
        "txsize" => include_bytes!("testdata/bip54/txsize.json.zst"),
        _ => panic!("no BIP 54 vector file {name}"),
    };
    let mut json = Vec::new();
    ruzstd::decoding::StreamingDecoder::new(packed)
        .expect("zstd frame")
        .read_to_end(&mut json)
        .expect("zstd stream");
    serde_json::from_slice(&json).expect("vector JSON")
}

pub(crate) fn hex<T: bitcoin::consensus::Decodable>(v: &Value) -> T {
    deserialize_hex(v.as_str().expect("hex string")).expect("consensus hex")
}

pub(crate) fn rows(v: &Value) -> &[Value] {
    v.as_array().expect("array")
}

pub(crate) fn verdict(case: &Value) -> (bool, &str) {
    (
        case["valid"].as_bool().expect("valid"),
        case["comment"].as_str().expect("comment"),
    )
}

fn entry(header: Header, height: u32) -> BlockIndexEntry {
    BlockIndexEntry {
        header,
        height,
        status: BlockStatus::Valid,
        num_tx: 1,
        file_number: 0,
        data_pos: 0,
        chainwork: [0u8; 32],
    }
}

/// A mainnet header chain from genesis, as the header paths see it.
#[derive(Clone)]
struct HeaderChain {
    tip: BlockIndexEntry,
    by_hash: HashMap<BlockHash, BlockIndexEntry>,
}

impl HeaderChain {
    fn from_genesis(genesis: Header) -> Self {
        assert_eq!(
            genesis.block_hash(),
            Chain::Main.genesis_block().block_hash(),
            "the vectors start at mainnet's genesis"
        );
        let tip = entry(genesis, 0);
        let by_hash = HashMap::from([(genesis.block_hash(), tip.clone())]);
        HeaderChain { tip, by_hash }
    }

    /// Core's `ContextualCheckBlockHeader` as far as the vectors reach it:
    /// the proof of work against mainnet's limit, the difficulty schedule
    /// with BIP 54's period edges (or without, when `bip54` is off) and the
    /// median time past.
    fn extend(&mut self, header: &Header, bip54: bool) -> Result<(), ValidationError> {
        let get = |h: &BlockHash| self.by_hash.get(h).cloned();
        check_proof_of_work_bounded(header, Chain::Main)?;
        check_difficulty_with(header, &self.tip, Chain::Main, false, bip54, get)?;
        check_timestamp(header, &self.tip, get)?;
        let next = entry(*header, self.tip.height + 1);
        self.by_hash.insert(header.block_hash(), next.clone());
        self.tip = next;
        Ok(())
    }
}

/// One node of `timestamps.json`: a run of headers, then either alternative
/// continuations or the verdict on the whole chain. Returns each leaf's
/// verdict with the result of checking its chain.
fn walk_timestamps(
    node: &Value,
    chain: Option<HeaderChain>,
    bip54: bool,
    out: &mut Vec<(bool, String, Result<(), ValidationError>)>,
) {
    let mut headers = rows(&node["block_headers"]).iter().map(hex::<Header>);
    let mut chain = chain.unwrap_or_else(|| {
        HeaderChain::from_genesis(headers.next().expect("the root starts at genesis"))
    });
    let checked = headers.try_for_each(|h| chain.extend(&h, bip54));
    match node.get("extensions") {
        Some(extensions) => {
            // Every prefix leads to a valid leaf, so it is valid itself.
            checked.expect("a shared prefix is valid");
            for next in rows(extensions) {
                walk_timestamps(next, Some(chain.clone()), bip54, out);
            }
        }
        None => {
            let (valid, comment) = verdict(node);
            out.push((valid, comment.to_string(), checked));
        }
    }
}

/// `timestamps.json`: mainnet header chains from genesis across two
/// retargets, probing the timewarp bound (rule 1) at heights 2016 and 4032
/// and the Murch-Zawy bound (rule 2) at 4031. Each invalid chain fails with
/// `time-timewarp-attack` or `time-negative-interval`, as in Core's test,
/// and every chain is valid with BIP 54 off.
#[test]
fn bip54_timestamp_vectors() {
    let root = vectors("timestamps");
    let mut on = Vec::new();
    walk_timestamps(&root, None, true, &mut on);
    assert_eq!(on.len(), 9);
    assert_eq!(on.iter().filter(|(valid, ..)| !valid).count(), 2);
    let mut reasons = Vec::new();
    for (valid, comment, checked) in &on {
        match checked {
            Ok(()) => assert!(valid, "accepted: {comment}"),
            Err(e) => {
                assert!(!valid, "rejected with {e}: {comment}");
                let reason = e.to_string();
                assert!(
                    reason == "time-timewarp-attack" || reason == "time-negative-interval",
                    "{reason}: {comment}"
                );
                reasons.push(reason);
            }
        }
    }
    // One invalid case for each rule.
    reasons.sort();
    assert_eq!(reasons, ["time-negative-interval", "time-timewarp-attack"]);

    let mut off = Vec::new();
    walk_timestamps(&root, None, false, &mut off);
    for (_, comment, checked) in &off {
        assert!(checked.is_ok(), "{checked:?} without BIP 54: {comment}");
    }
}

/// `coinbases.json`: five mainnet blocks from genesis; the coinbase of the
/// one at height 4 carries the `nLockTime` and `nSequence` under test. Run
/// as Core's `AcceptBlock` runs them: the block's own checks, its header's,
/// and `ContextualCheckBlock`. Each invalid case fails with
/// `bad-cb-locktime`, `bad-cb-sequence` or (finality, a rule older than
/// BIP 54) `bad-txns-nonfinal`. With BIP 54 off only the non-final case
/// fails.
#[test]
fn bip54_coinbase_vectors() {
    let cases = vectors("coinbases");
    assert_eq!(rows(&cases).len(), 7);
    let accept = |blocks: &[Block], bip54: bool| -> Result<(), String> {
        let mut chain = HeaderChain::from_genesis(blocks[0].header);
        for (height, block) in blocks.iter().enumerate().skip(1) {
            let height = height as u32;
            check_block(block, Chain::Main, height).map_err(|e| e.to_string())?;
            let mtp = median_time_past_of(&chain.tip, |h| chain.by_hash.get(h).cloned());
            chain
                .extend(&block.header, bip54)
                .map_err(|e| e.to_string())?;
            check_block_context_with(block, height, mtp, Chain::Main, bip54)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    let mut reasons = Vec::new();
    for case in rows(&cases) {
        let (valid, comment) = verdict(case);
        let blocks: Vec<Block> = rows(&case["block_chain"]).iter().map(hex).collect();
        assert_eq!(blocks.len(), 5, "{comment}");
        match accept(&blocks, true) {
            Ok(()) => assert!(valid, "accepted: {comment}"),
            Err(reason) => {
                assert!(!valid, "rejected with {reason}: {comment}");
                assert!(
                    ["bad-cb-locktime", "bad-cb-sequence", "bad-txns-nonfinal"]
                        .contains(&reason.as_str()),
                    "{reason}: {comment}"
                );
                reasons.push(reason.clone());
            }
        }
        match accept(&blocks, false) {
            Ok(()) => {}
            Err(reason) => assert_eq!(reason, "bad-txns-nonfinal", "without BIP 54: {comment}"),
        }
    }
    reasons.sort();
    assert_eq!(
        reasons,
        [
            "bad-cb-locktime",
            "bad-cb-locktime",
            "bad-cb-sequence",
            "bad-txns-nonfinal",
            "bad-txns-nonfinal",
        ]
    );
}

/// `txsize.json`: transactions whose witness-stripped size is, or is next
/// to, 64 bytes, checked in a block's context: a 64-byte one is
/// `bad-txns-size` with BIP 54 and passes without it.
#[test]
fn bip54_tx_size_vectors() {
    let cases = vectors("txsize");
    assert_eq!(rows(&cases).len(), 13);
    // Deep enough, and late enough, that every vector is final.
    let (height, cutoff) = (1_000, u32::MAX);
    for case in rows(&cases) {
        let (valid, comment) = verdict(case);
        let tx: Transaction = hex(&case["tx"]);
        assert_eq!(tx.base_size() == 64, !valid, "{comment}");
        match check_transaction_context_with(&tx, height, cutoff, Chain::Main, true) {
            Ok(()) => assert!(valid, "accepted: {comment}"),
            Err(e) => {
                assert!(!valid, "rejected with {e}: {comment}");
                assert!(matches!(e, ConnectError::BadTxSize), "{e}: {comment}");
            }
        }
        let off = check_transaction_context_with(&tx, height, cutoff, Chain::Main, false);
        assert!(off.is_ok(), "{off:?} without BIP 54: {comment}");
    }
}

/// `sigops.json`: transactions at and one past the 2,500 limit, by input
/// type, with the outputs they spend, checked by Core's
/// `CheckSigopsBIP54`.
#[test]
fn bip54_sigops_vectors() {
    let cases = vectors("sigops");
    assert_eq!(rows(&cases).len(), 39);
    assert_eq!(
        rows(&cases)
            .iter()
            .filter(|c| c["valid"].as_bool() == Some(true))
            .count(),
        17
    );
    for case in rows(&cases) {
        let (valid, comment) = verdict(case);
        let tx: Transaction = hex(&case["tx"]);
        let spent: Vec<TxOut> = rows(&case["spent_outputs"]).iter().map(hex).collect();
        assert_eq!(spent.len(), tx.input.len(), "{comment}");
        let within =
            within_bip54_sigop_limit(&tx, spent.iter().map(|o| o.script_pubkey.as_script()));
        assert_eq!(within, valid, "{comment}");
    }
}
