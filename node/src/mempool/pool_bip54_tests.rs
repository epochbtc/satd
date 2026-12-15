//! BIP 54 in the mempool (testnet5; regtest only under `-test=bip54`, which
//! a unit test cannot install): a transaction no block may hold is refused
//! with Core #35793's reasons, `txn-size-64` and `bad-txns-legacy-sigops`,
//! on admission and in `testmempoolaccept`. Every other chain is unchanged.

use super::*;
use crate::chain::Chain;
use crate::mining::template::tests::make_funded_chain_env;
use crate::storage::coinview::Coin;
use crate::validation::script::NoopVerifier;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, Witness};

fn prev(tag: u8) -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([tag; 32]),
        vout: 0,
    }
}

/// A one-input, one-output transaction: `OP_1` as the scriptSig, and an
/// `OP_RETURN` output of `data` bytes. With one byte of data it is 64 bytes
/// without its witness, and standard.
fn small(spending: OutPoint, data: usize) -> Transaction {
    let mut spk = vec![0x6a, data as u8];
    spk.extend(std::iter::repeat_n(0x00, data));
    Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: spending,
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

fn admit(chain: Chain, tx: &Transaction, coins: &[(OutPoint, Coin)]) -> MempoolError {
    let (cs, mp, dir) = make_funded_chain_env(chain, coins, Box::new(NoopVerifier));
    let tested = mp.test_accept(tx, &cs, &NoopVerifier).unwrap_err();
    let admitted = mp
        .accept_transaction(tx.clone(), &cs, &NoopVerifier, TxSource::Rpc, false)
        .unwrap_err();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        tested.reject_reason(),
        admitted.reject_reason(),
        "testmempoolaccept answers what admission does"
    );
    admitted
}

#[test]
fn a_64_byte_transaction_is_refused_on_testnet5_only() {
    let tx = small(prev(1), 1);
    assert_eq!(tx.base_size(), 64);
    let e = admit(Chain::Testnet5, &tx, &[]);
    assert!(matches!(e, MempoolError::Bip54Size64), "{e:?}");
    assert_eq!(e.reject_reason(), "txn-size-64");
    assert_eq!(
        e.state_string(),
        "txn-size-64, Transactions with a witness-stripped size of exactly 64 bytes are invalid."
    );
    assert_eq!(e.rpc_code(), -26);

    // Elsewhere it is Core's policy floor, `tx-size-small`.
    for chain in [
        Chain::Main,
        Chain::Testnet3,
        Chain::Testnet4,
        Chain::Signet,
        Chain::Regtest,
    ] {
        let e = admit(chain, &tx, &[]);
        assert!(matches!(e, MempoolError::TxSizeSmall), "{chain:?}: {e:?}");
    }
    // 63 bytes is under the policy floor, 65 bytes clears it: neither is
    // BIP 54's business.
    let e = admit(Chain::Testnet5, &small(prev(1), 0), &[]);
    assert!(matches!(e, MempoolError::TxSizeSmall), "{e:?}");
    let e = admit(Chain::Testnet5, &small(prev(1), 2), &[]);
    assert!(matches!(e, MempoolError::MissingInputs), "{e:?}");
}

/// `OP_0 OP_IF OP_CHECKMULTISIG×n OP_ENDIF OP_1`: never runs a signature
/// check, but BIP 54 counts 20 for each `OP_CHECKMULTISIG` in a spent
/// output script.
fn bare_sigops(n: usize) -> Coin {
    let mut s = vec![0x00, 0x63];
    s.extend(std::iter::repeat_n(0xae, n));
    s.extend([0x68, 0x51]);
    Coin {
        amount: 100_000,
        script_pubkey: ScriptBuf::from_bytes(s),
        height: 0,
        coinbase: false,
        txseq: node_index::TXSEQ_UNKNOWN,
    }
}

fn spend(spending: OutPoint) -> Transaction {
    let mut spk = vec![0x00, 0x14];
    spk.extend_from_slice(&[7; 20]);
    Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: spending,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: ScriptBuf::from_bytes(spk),
        }],
    }
}

#[test]
fn legacy_sigops_over_bip54s_limit_are_invalid_on_testnet5_and_policy_elsewhere() {
    let tx = spend(prev(1));
    // 126 × 20 = 2,520.
    let heavy = [(prev(1), bare_sigops(126))];
    let e = admit(Chain::Testnet5, &tx, &heavy);
    assert!(matches!(e, MempoolError::Bip54LegacySigops), "{e:?}");
    assert_eq!(
        e.state_string(),
        "bad-txns-legacy-sigops, too many legacy sigops (BIP54)"
    );
    // Elsewhere the same count is policy, with Core's earlier reason.
    for chain in [Chain::Main, Chain::Testnet4, Chain::Regtest] {
        let e = admit(chain, &tx, &heavy);
        assert_eq!(
            e.state_string(),
            "bad-txns-nonstandard-inputs, non-witness sigops exceed bip54 limit",
            "{chain:?}"
        );
    }
    // 2,500 is within the limit: the output script is then refused as
    // policy, as anywhere.
    let e = admit(Chain::Testnet5, &tx, &[(prev(1), bare_sigops(125))]);
    assert_eq!(
        e.state_string(),
        "bad-txns-nonstandard-inputs, input 0 script unknown"
    );
}

/// Consensus, so `-acceptnonstdtxn` lifts neither refusal; the sigop count
/// it does lift on every other chain.
#[test]
fn acceptnonstdtxn_does_not_lift_bip54() {
    let nonstd = || {
        Mempool::with_config(MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 0,
            accept_non_std_txn: true,
            ..Default::default()
        })
    };
    let heavy = [(prev(1), bare_sigops(126))];
    let run = |chain: Chain, tx: &Transaction| {
        let (cs, _, dir) = make_funded_chain_env(chain, &heavy, Box::new(NoopVerifier));
        let mp = nonstd();
        let tested = mp.test_accept(tx, &cs, &NoopVerifier).map(|_| ());
        let admitted = mp
            .accept_transaction(tx.clone(), &cs, &NoopVerifier, TxSource::Rpc, false)
            .map(|_| ());
        let _ = std::fs::remove_dir_all(&dir);
        (tested, admitted)
    };
    let (tested, admitted) = run(Chain::Testnet5, &small(prev(2), 1));
    assert!(
        matches!(tested, Err(MempoolError::Bip54Size64)),
        "{tested:?}"
    );
    assert!(
        matches!(admitted, Err(MempoolError::Bip54Size64)),
        "{admitted:?}"
    );
    let (tested, admitted) = run(Chain::Testnet5, &spend(prev(1)));
    assert!(
        matches!(tested, Err(MempoolError::Bip54LegacySigops)),
        "{tested:?}"
    );
    assert!(
        matches!(admitted, Err(MempoolError::Bip54LegacySigops)),
        "{admitted:?}"
    );
    let (tested, admitted) = run(Chain::Regtest, &spend(prev(1)));
    assert!(tested.is_ok(), "{tested:?}");
    assert!(admitted.is_ok(), "{admitted:?}");
}
