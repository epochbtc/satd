//! `/address/:addr/utxo` against a block connecting between its reads
//! (#1429). A connect commits the coin set before it takes the block's
//! transactions out of the mempool.

use std::sync::{Arc, Mutex};

use bitcoin::{OutPoint, Transaction};
use node::chain::state::ChainState;
use node_index::{
    AddressIndex, HistoryEntry, IndexError, MempoolHistoryEntry, Scripthash, StatusUpdate,
    SubscribeError, Utxo,
};
use tokio::sync::broadcast;

use super::build_utxos;
use crate::chain_tip::Pin;
use crate::test_support::{anyone_can_spend, confirm, regtest_state, spend_in_mempool};

/// When [`OneScript`] confirms its mempool transaction.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfirmAfter {
    /// After the mempool part is read, before the coin set is.
    MempoolRead,
    /// After the coin set is read.
    UtxoRead,
}

/// An index of [`anyone_can_spend`]'s script, over `coin` and `tx`, which
/// spends it and pays the script again. `tx` is in the mempool until the
/// read `confirm_after` names, and confirms right after it.
struct OneScript {
    chain: Arc<ChainState>,
    coin: OutPoint,
    tx: Transaction,
    confirm_after: ConfirmAfter,
    /// The height `tx` confirmed at, once it has.
    confirmed_at: Mutex<Option<u32>>,
}

impl OneScript {
    fn confirm_after(&self, read: ConfirmAfter) {
        let mut confirmed_at = self.confirmed_at.lock().unwrap();
        if read == self.confirm_after && confirmed_at.is_none() {
            confirm(&self.chain, vec![self.tx.clone()]);
            *confirmed_at = Some(self.chain.tip_height());
        }
    }
}

impl AddressIndex for OneScript {
    fn confirmed_history(&self, _sh: &Scripthash) -> Result<Vec<HistoryEntry>, IndexError> {
        Ok(Vec::new())
    }
    fn mempool_history(&self, _sh: &Scripthash) -> Vec<MempoolHistoryEntry> {
        let rows = match *self.confirmed_at.lock().unwrap() {
            Some(_) => Vec::new(),
            None => vec![MempoolHistoryEntry {
                txid: self.tx.compute_txid(),
            }],
        };
        self.confirm_after(ConfirmAfter::MempoolRead);
        rows
    }
    fn balance(&self, _sh: &Scripthash) -> Result<(u64, i64), IndexError> {
        unreachable!("the UTXO route reads no balance")
    }
    fn utxos(&self, _sh: &Scripthash) -> Result<Vec<Utxo>, IndexError> {
        let rows = match *self.confirmed_at.lock().unwrap() {
            Some(height) => vec![Utxo {
                txid: self.tx.compute_txid(),
                vout: 0,
                height,
                amount_sat: self.tx.output[0].value.to_sat(),
            }],
            None => vec![Utxo {
                txid: self.coin.txid,
                vout: self.coin.vout,
                height: 1,
                amount_sat: self.tx.output[0].value.to_sat() + 10_000,
            }],
        };
        self.confirm_after(ConfirmAfter::UtxoRead);
        Ok(rows)
    }
    fn subscribe(
        &self,
        _sh: Scripthash,
    ) -> Result<broadcast::Receiver<StatusUpdate>, SubscribeError> {
        Ok(broadcast::channel(4).1)
    }
}

/// The UTXO list for the script, while `tx` confirms after the read
/// `confirm_after` names: (txid, vout, confirmed) per row.
fn utxos_confirming_after(confirm_after: ConfirmAfter) -> (Vec<(String, u32, bool)>, Transaction) {
    let (mut state, _dir) = regtest_state();
    let (coin, tx) = spend_in_mempool(&state);
    let (hash, height) = state.chain.tip_snapshot();
    let pin = Pin {
        hash,
        height,
        mempool: true,
    };
    state.address_index = Arc::new(OneScript {
        chain: state.chain.clone(),
        coin,
        tx: tx.clone(),
        confirm_after,
        confirmed_at: Mutex::new(None),
    });
    let sh = node_index::scripthash_of(&anyone_can_spend());
    let got = build_utxos(&state, &pin, &sh)
        .unwrap()
        .into_iter()
        .map(|u| (u.txid, u.vout, u.status.confirmed))
        .collect();
    assert!(
        state.mempool.get(&tx.compute_txid()).is_none(),
        "the transaction confirmed during the request"
    );
    (got, tx)
}

/// An output whose transaction confirms after the coin set is read, and so
/// is not in it, is listed from the mempool read before it: once, as the
/// unconfirmed output it was at the pin.
#[test]
fn an_output_confirming_after_the_coin_read_is_listed() {
    let (got, tx) = utxos_confirming_after(ConfirmAfter::UtxoRead);
    assert_eq!(got, vec![(tx.compute_txid().to_string(), 0, false)]);
}

/// One confirming before the coin set is read is in both reads, and is
/// listed once, as the unconfirmed output it was at the pin.
#[test]
fn an_output_confirming_before_the_coin_read_is_listed_once() {
    let (got, tx) = utxos_confirming_after(ConfirmAfter::MempoolRead);
    assert_eq!(got, vec![(tx.compute_txid().to_string(), 0, false)]);
}
