//! BIP 54's block rules in `connect_block` and `check_block_context`:
//! testnet5 enforces them from block 1, and every other chain (regtest
//! without `-test=bip54`) accepts the same blocks.

use super::*;
use crate::storage::db::InMemoryStore;
use crate::validation::bip54_vectors_tests::{hex, rows, vectors, verdict};
use crate::validation::script::NoopVerifier;
use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_PUSHBYTES_0, OP_PUSHNUM_1};
use bitcoin::pow::CompactTarget;
use bitcoin::transaction::Version;
use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, Witness};

/// The parent every test block builds on.
fn parent() -> BlockHash {
    BlockHash::from_byte_array([0x42; 32])
}

/// A coinbase for `height`: BIP 34's height push and one more byte, with
/// the given lock time and sequence and a zero-value output (so it never
/// claims more than the subsidy).
fn coinbase(height: u32, lock_time: u32, sequence: u32) -> Transaction {
    Transaction {
        version: Version(2),
        lock_time: bitcoin::absolute::LockTime::from_consensus(lock_time),
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: bitcoin::script::Builder::new()
                .push_int(i64::from(height))
                .push_opcode(OP_PUSHBYTES_0)
                .into_script(),
            sequence: Sequence(sequence),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a; 20]),
        }],
    }
}

/// A coinbase BIP 54 accepts at `height`.
fn good_coinbase(height: u32) -> Transaction {
    coinbase(height, height - 1, 0xffff_fffe)
}

fn block_of(txdata: Vec<Transaction>) -> Block {
    let mut block = Block {
        header: Header {
            version: bitcoin::block::Version::from_consensus(0x2000_0000),
            prev_blockhash: parent(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txdata,
    };
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    block
}

/// A store holding `coins` (`(outpoint, output, coinbase?)`), each created
/// at height 0, and [`parent`]'s transaction count.
fn store_with(coins: &[(OutPoint, TxOut, bool)]) -> InMemoryStore {
    let store = InMemoryStore::new();
    let mut batch = StoreBatch::default();
    batch.chain_tx_puts.push((parent(), 0));
    for (outpoint, out, coinbase) in coins {
        batch.coin_puts.push((
            *outpoint,
            Coin {
                amount: out.value.to_sat(),
                script_pubkey: out.script_pubkey.clone(),
                height: 0,
                coinbase: *coinbase,
                txseq: node_index::TXSEQ_UNKNOWN,
            },
        ));
    }
    store.write_batch(batch).unwrap();
    store
}

fn connect_at(
    chain: Chain,
    height: u32,
    store: &InMemoryStore,
    block: &Block,
) -> Result<StoreBatch, ConnectError> {
    connect_block(&ConnectParams {
        replay_plan: None,
        store,
        block,
        height,
        parent_chainwork: &[0u8; 32],
        flat_pos: FlatFilePos {
            file_number: 0,
            data_pos: 0,
        },
        script_verifier: &NoopVerifier,
        median_time_past: 0,
        chain,
        pre_verified_txs: None,
        num_threads: 1,
        precomputed_txids: None,
        script_skip_txs: None,
        address_index: &Default::default(),
        sp_index: &Default::default(),
        #[cfg(feature = "block-filter-index")]
        filter_index: &Default::default(),
        phase_tracker: None,
        interrupt: None,
    })
}

/// Both of a block's verdicts on `chain` at `height`: the check the
/// block-store paths run before writing it, and the connect.
fn verdicts(chain: Chain, height: u32, store: &InMemoryStore, block: &Block) -> [String; 2] {
    let reason = |r: Result<(), ConnectError>| match r {
        Ok(()) => "ok".to_string(),
        Err(e) => e.to_string(),
    };
    [
        reason(check_block_context(block, height, 0, chain)),
        reason(connect_at(chain, height, store, block).map(|_| ())),
    ]
}

fn ok() -> [String; 2] {
    ["ok".to_string(), "ok".to_string()]
}

fn both(reason: &str) -> [String; 2] {
    [reason.to_string(), reason.to_string()]
}

fn connect_reason(r: Result<StoreBatch, ConnectError>) -> String {
    match r {
        Ok(_) => "ok".to_string(),
        Err(e) => e.to_string(),
    }
}

/// Only testnet5 enforces BIP 54. Regtest does under `-test=bip54`, which
/// no unit test installs, so here it stands for every chain without it.
#[test]
fn only_testnet5_enforces_bip54() {
    use crate::validation::pow::{bip54_active_at, enforces_bip54};
    for chain in Chain::ALL {
        assert_eq!(enforces_bip54(chain), chain == Chain::Testnet5, "{chain:?}");
    }
    assert!(
        !bip54_active_at(Chain::Testnet5, 0),
        "genesis is never checked"
    );
    assert!(bip54_active_at(Chain::Testnet5, 1));
}

/// Rule 5 at block 1, at a retarget boundary and deep in the chain: the
/// coinbase is locked to the height before its block's (`bad-cb-locktime`
/// otherwise) with a sequence that leaves the lock enforced
/// (`bad-cb-sequence`). A lock at the block's own height is already
/// non-final. Without BIP 54 any lock time that is final passes.
#[test]
fn coinbase_lock_time_is_the_previous_height_on_testnet5() {
    for height in [1u32, 2, 2015, 2016, 100_000] {
        let store = store_with(&[]);
        let check = |chain, lock_time, sequence| {
            verdicts(
                chain,
                height,
                &store,
                &block_of(vec![coinbase(height, lock_time, sequence)]),
            )
        };
        let t5 = Chain::Testnet5;
        assert_eq!(check(t5, height - 1, 0xffff_fffe), ok(), "{height}");
        assert_eq!(check(t5, height - 1, 0), ok(), "{height}");
        assert_eq!(
            check(t5, height - 1, 0xffff_ffff),
            both("bad-cb-sequence"),
            "{height}"
        );
        assert_eq!(check(t5, height, 0xffff_fffe), both("bad-txns-nonfinal"));
        if height >= 2 {
            assert_eq!(
                check(t5, height - 2, 0xffff_fffe),
                both("bad-cb-locktime"),
                "{height}"
            );
            assert_eq!(check(t5, 0, 0xffff_fffe), both("bad-cb-locktime"));
            assert_eq!(check(Chain::Regtest, height - 2, 0xffff_fffe), ok());
        }
        // A final sequence makes any lock time final, and it is the
        // lock time BIP 54 reads first.
        assert_eq!(check(t5, height + 7, 0xffff_ffff), both("bad-cb-locktime"));
        assert_eq!(check(Chain::Regtest, height + 7, 0xffff_ffff), ok());
        assert_eq!(check(Chain::Regtest, 0, 0xffff_ffff), ok());
        // A time lock is not a height.
        assert_eq!(check(t5, 500_000_000, 0xffff_ffff), both("bad-cb-locktime"));
    }
}

/// Rule 4: a transaction of exactly 64 bytes without its witness is
/// `bad-txns-size`, the coinbase included; 63 and 65 are fine, and so is a
/// 64-byte transaction without BIP 54.
#[test]
fn a_64_byte_transaction_is_bad_txns_size_on_testnet5() {
    let height = 1_000;
    let outpoint = OutPoint {
        txid: bitcoin::Txid::from_byte_array([0x11; 32]),
        vout: 0,
    };
    let coin = TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::new(),
    };
    // 60 bytes plus the output script.
    let spend = |spk_len: usize, witness: bool| Transaction {
        version: Version(1),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: if witness {
                Witness::from_slice(&[[0x51u8; 40]])
            } else {
                Witness::new()
            },
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; spk_len]),
        }],
    };
    for (spk_len, witness, size) in [
        (3, false, 63),
        (4, false, 64),
        (5, false, 65),
        (4, true, 64),
    ] {
        let tx = spend(spk_len, witness);
        assert_eq!(tx.base_size(), size);
        let block = block_of(vec![good_coinbase(height), tx]);
        let store = store_with(&[(outpoint, coin.clone(), false)]);
        let want = if size == 64 {
            both("bad-txns-size")
        } else {
            ok()
        };
        assert_eq!(
            verdicts(Chain::Testnet5, height, &store, &block),
            want,
            "{size}"
        );
        assert_eq!(
            verdicts(Chain::Regtest, height, &store, &block),
            ok(),
            "{size}"
        );
    }

    // A 64-byte coinbase: `OP_1 OP_0` (height 1) and a two-byte output.
    let mut cb = good_coinbase(1);
    cb.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a, 0x00]);
    assert_eq!(
        cb.input[0].script_sig.as_bytes(),
        [OP_PUSHNUM_1.to_u8(), 0x00]
    );
    assert_eq!(cb.base_size(), 64);
    let block = block_of(vec![cb]);
    let store = store_with(&[]);
    assert_eq!(
        verdicts(Chain::Testnet5, 1, &store, &block),
        both("bad-txns-size")
    );
    assert_eq!(verdicts(Chain::Regtest, 1, &store, &block), ok());
}

/// `OP_CHECKSIG` × `n`: `n` legacy sigops, whoever spends it.
fn checksigs(n: usize) -> ScriptBuf {
    ScriptBuf::from_bytes(vec![OP_CHECKSIG.to_u8(); n])
}

/// A transaction spending `prevouts` into one output (65 bytes or more,
/// so never BIP 54's 64).
fn spending(prevouts: &[OutPoint]) -> Transaction {
    Transaction {
        version: Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: prevouts
            .iter()
            .map(|p| TxIn {
                previous_output: *p,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; 5]),
        }],
    }
}

fn outpoint(n: u8) -> OutPoint {
    OutPoint {
        txid: bitcoin::Txid::from_byte_array([n; 32]),
        vout: u32::from(n),
    }
}

/// Rule 3 in `connect_block`: 2,500 legacy sigops over a transaction's
/// spent outputs pass and 2,501 are `bad-txns-legacy-sigops`, on testnet5
/// only. The count is per transaction, not per input or per block.
#[test]
fn legacy_sigops_over_2500_are_rejected_on_testnet5() {
    let height = 1_000;
    let coins = |counts: &[usize]| -> Vec<(OutPoint, TxOut, bool)> {
        counts
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let out = TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: checksigs(*n),
                };
                (outpoint(i as u8 + 1), out, false)
            })
            .collect()
    };
    for (counts, valid) in [
        (vec![2_500], true),
        (vec![2_501], false),
        (vec![1_250, 1_250], true),
        (vec![1_250, 1_251], false),
    ] {
        let coins = coins(&counts);
        let store = store_with(&coins);
        let prevouts: Vec<OutPoint> = coins.iter().map(|(p, ..)| *p).collect();
        let block = block_of(vec![good_coinbase(height), spending(&prevouts)]);
        let want = if valid {
            "ok"
        } else {
            "bad-txns-legacy-sigops"
        };
        assert_eq!(
            connect_reason(connect_at(Chain::Testnet5, height, &store, &block)),
            want,
            "{counts:?}"
        );
        assert_eq!(
            connect_reason(connect_at(Chain::Regtest, height, &store, &block)),
            "ok",
            "{counts:?}"
        );
    }

    // Two transactions of 2,000 each: within the limit, which is per
    // transaction.
    let coins = coins(&[2_000, 2_000]);
    let store = store_with(&coins);
    let block = block_of(vec![
        good_coinbase(height),
        spending(&[coins[0].0]),
        spending(&[coins[1].0]),
    ]);
    assert!(connect_at(Chain::Testnet5, height, &store, &block).is_ok());
}

/// Rule 3 counts an output created earlier in the same block like any
/// other: the second transaction spends the first's 2,501-sigop output.
#[test]
fn legacy_sigops_count_an_output_created_in_the_same_block() {
    let height = 1_000;
    let funding = (
        outpoint(1),
        TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; 4]),
        },
        false,
    );
    let store = store_with(std::slice::from_ref(&funding));
    for (n, want) in [(2_500, "ok"), (2_501, "bad-txns-legacy-sigops")] {
        let mut parent = spending(&[funding.0]);
        parent.output[0].script_pubkey = checksigs(n);
        let child = spending(&[OutPoint {
            txid: parent.compute_txid(),
            vout: 0,
        }]);
        let mut child = child;
        child.output[0].value = Amount::from_sat(500);
        let block = block_of(vec![good_coinbase(height), parent, child]);
        assert_eq!(
            connect_reason(connect_at(Chain::Testnet5, height, &store, &block)),
            want,
            "{n}"
        );
        assert_eq!(
            connect_reason(connect_at(Chain::Regtest, height, &store, &block)),
            "ok",
            "{n}"
        );
    }
}

/// Where rule 3 sits, as Core's `CheckTxInputs` places it: after every
/// input is found (a missing input is reported first, whichever input it
/// is), and before coinbase maturity.
#[test]
fn legacy_sigops_are_checked_after_the_inputs_resolve_and_before_maturity() {
    let height = 50;
    let heavy = (
        outpoint(1),
        TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: checksigs(2_501),
        },
        false,
    );
    // A coinbase output at height 0 is immature at 50.
    let immature = (
        outpoint(2),
        TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new(),
        },
        true,
    );
    let store = store_with(&[heavy.clone(), immature.clone()]);
    let reason = |chain, prevouts: &[OutPoint]| {
        let block = block_of(vec![good_coinbase(height), spending(prevouts)]);
        connect_reason(connect_at(chain, height, &store, &block))
    };
    // Immature first, sigops second: the sigops are reported.
    assert_eq!(
        reason(Chain::Testnet5, &[immature.0, heavy.0]),
        "bad-txns-legacy-sigops"
    );
    assert_eq!(
        reason(Chain::Regtest, &[immature.0, heavy.0]),
        "bad-txns-premature-spend-of-coinbase"
    );
    // An immature input before a missing one: the missing one is reported,
    // on every chain (Core's `HaveInputs` runs first).
    for chain in [Chain::Testnet5, Chain::Regtest] {
        assert_eq!(
            reason(chain, &[immature.0, outpoint(9)]),
            "bad-txns-inputs-missingorspent",
            "{chain:?}"
        );
        assert_eq!(
            reason(chain, &[heavy.0, outpoint(9)]),
            "bad-txns-inputs-missingorspent",
            "{chain:?}"
        );
    }
}

/// The two transaction vector files through `connect_block`, at height
/// 1,000 on testnet5 and on regtest, each transaction alone in a block with
/// the outputs it spends in the UTXO set. Scripts are not run: the
/// vectors' signatures are not the point, and their pathological cases
/// spend scripts no input could satisfy. The five pathological sigops
/// cases have no outputs, so each gets one, which BIP 54 does not count.
/// Every vector then reaches BIP 54: valid ones connect on both chains,
/// invalid ones fail only on testnet5.
#[test]
fn bip54_transaction_vectors_through_connect_block() {
    let height = 1_000;
    let mut reached = 0;
    let mut refused = 0;
    for (file, reject) in [
        ("sigops", "bad-txns-legacy-sigops"),
        ("txsize", "bad-txns-size"),
    ] {
        for case in rows(&vectors(file)) {
            let (valid, comment) = verdict(case);
            let mut tx: Transaction = hex(&case["tx"]);
            // The pathological sigops cases have no outputs, which
            // `CheckTransaction` refuses before BIP 54 is reached. An
            // output does not change what BIP 54 counts (the inputs only).
            if tx.output.is_empty() {
                tx.output.push(TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::from_bytes(vec![0x6a; 8]),
                });
            }
            let spent: Vec<TxOut> = match case.get("spent_outputs") {
                Some(outs) => rows(outs).iter().map(hex).collect(),
                // `txsize.json` names no spent outputs: an empty script
                // worth enough for any output.
                None => vec![
                    TxOut {
                        value: Amount::MAX_MONEY,
                        script_pubkey: ScriptBuf::new(),
                    };
                    tx.input.len()
                ],
            };
            let coins: Vec<(OutPoint, TxOut, bool)> = tx
                .input
                .iter()
                .zip(spent)
                .map(|(i, o)| (i.previous_output, o, false))
                .collect();
            let store = store_with(&coins);
            let block = block_of(vec![good_coinbase(height), tx]);
            let off = connect_reason(connect_at(Chain::Regtest, height, &store, &block));
            let on = connect_reason(connect_at(Chain::Testnet5, height, &store, &block));
            if off == "ok" {
                reached += 1;
                let want = if valid { "ok" } else { reject };
                assert_eq!(on, want, "{file}: {comment}");
            } else {
                refused += 1;
                assert_eq!(on, off, "{file}: {comment}");
            }
        }
    }
    // 39 + 13 vectors.
    assert_eq!(reached + refused, 52);
    assert_eq!(refused, 0, "vectors refused before BIP 54");
}
