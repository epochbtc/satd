//! Core's `tx-size-small` (CVE-2017-12842): a transaction under 65 bytes
//! without its witness is refused on every chain, on admission and in
//! `testmempoolaccept`, and `-acceptnonstdtxn` does not lift it. Where BIP 54
//! is enforced, exactly 64 bytes is its consensus `txn-size-64` instead.

use super::*;
use crate::chain::Chain;
use crate::mining::template::tests::make_funded_chain_env;
use crate::storage::coinview::Coin;
use crate::validation::script::NoopVerifier;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, Witness};

const CHAINS: [Chain; 6] = [
    Chain::Main,
    Chain::Testnet3,
    Chain::Testnet4,
    Chain::Signet,
    Chain::Regtest,
    Chain::Testnet5,
];

fn prev() -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([3; 32]),
        vout: 0,
    }
}

/// A P2PKH coin of 10,000 sat; `NoopVerifier` skips the script.
fn coin() -> Coin {
    let mut spk = vec![0x76, 0xa9, 0x14];
    spk.extend_from_slice(&[9; 20]);
    spk.extend([0x88, 0xac]);
    Coin {
        amount: 10_000,
        script_pubkey: ScriptBuf::from_bytes(spk),
        height: 0,
        coinbase: false,
        txseq: node_index::TXSEQ_UNKNOWN,
    }
}

/// One input with `OP_1` as its scriptSig, one zero-value `OP_RETURN` output
/// of `data` bytes: 63 + `data` bytes without the witness, and standard.
fn small(data: usize, version: i32) -> Transaction {
    let mut spk = vec![0x6a, data as u8];
    spk.extend(std::iter::repeat_n(0x00, data));
    Transaction {
        version: bitcoin::transaction::Version(version),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prev(),
            script_sig: ScriptBuf::from_bytes(vec![0x51]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(spk),
        }],
    }
}

/// `testmempoolaccept`'s and admission's verdicts, which must agree.
fn run(chain: Chain, tx: &Transaction, non_std: bool) -> Result<(), MempoolError> {
    let (cs, mp, dir) = make_funded_chain_env(chain, &[(prev(), coin())], Box::new(NoopVerifier));
    let mp = if non_std {
        Mempool::with_config(MempoolConfig {
            max_size_bytes: 1_000_000,
            accept_non_std_txn: true,
            ..Default::default()
        })
    } else {
        mp
    };
    let tested = mp.test_accept(tx, &cs, &NoopVerifier).map(|_| ());
    let admitted = mp
        .accept_transaction(tx.clone(), &cs, &NoopVerifier, TxSource::Rpc, false)
        .map(|_| ());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        tested.as_ref().map_err(|e| e.reject_reason()),
        admitted.as_ref().map_err(|e| e.reject_reason()),
        "{chain:?}: testmempoolaccept answers what admission does"
    );
    admitted
}

#[test]
fn under_65_non_witness_bytes_is_tx_size_small_on_every_chain() {
    for non_std in [false, true] {
        for chain in CHAINS {
            let tx = small(0, 2);
            assert_eq!(tx.base_size(), 63);
            let e = run(chain, &tx, non_std).unwrap_err();
            assert!(
                matches!(e, MempoolError::TxSizeSmall),
                "{chain:?} 63 bytes, acceptnonstdtxn={non_std}: {e:?}"
            );
            assert_eq!(e.reject_reason(), "tx-size-small");
            assert_eq!(e.state_string(), "tx-size-small");
            assert_eq!(e.rpc_code(), -26);

            // 64 bytes: BIP 54's consensus reason where it is enforced,
            // Core #35793's `PreChecks` order; `tx-size-small` elsewhere.
            let tx = small(1, 2);
            assert_eq!(tx.base_size(), 64);
            let e = run(chain, &tx, non_std).unwrap_err();
            let want = if chain == Chain::Testnet5 {
                "txn-size-64"
            } else {
                "tx-size-small"
            };
            assert_eq!(
                e.reject_reason(),
                want,
                "{chain:?} 64 bytes, acceptnonstdtxn={non_std}"
            );

            // 65 bytes clears the floor and is admitted.
            let tx = small(2, 2);
            assert_eq!(tx.base_size(), 65);
            let r = run(chain, &tx, non_std);
            assert!(
                r.is_ok(),
                "{chain:?} 65 bytes, acceptnonstdtxn={non_std}: {r:?}"
            );
        }
    }
}

/// The witness does not count: a 63-byte transaction stays too small however
/// large its witness makes it.
#[test]
fn the_witness_does_not_count_toward_the_floor() {
    let mut tx = small(0, 2);
    tx.input[0].script_sig = ScriptBuf::new();
    tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a, 0x01, 0x00]);
    tx.input[0].witness = Witness::from_slice(&[vec![0u8; 100]]);
    assert_eq!(tx.base_size(), 63);
    assert!(tx.total_size() > 65);
    let e = run(Chain::Regtest, &tx, false).unwrap_err();
    assert!(matches!(e, MempoolError::TxSizeSmall), "{e:?}");
}

/// Core's `PreChecks` runs `IsStandardTx` first: a transaction that is both
/// non-standard and too small reports the standardness reason, in
/// `testmempoolaccept` as on admission.
#[test]
fn a_standardness_failure_is_reported_first() {
    let tx = small(0, 4);
    let e = run(Chain::Main, &tx, false).unwrap_err();
    assert_eq!(e.reject_reason(), "version", "{e:?}");
    // `-acceptnonstdtxn` lifts the version rule, not the size floor.
    let e = run(Chain::Main, &tx, true).unwrap_err();
    assert!(matches!(e, MempoolError::TxSizeSmall), "{e:?}");
}
