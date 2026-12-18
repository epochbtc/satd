//! `/tx/:txid/outspend/:vout` against a block connecting between its reads
//! (#1429). A connect commits the spend index before it takes the block's
//! transactions out of the mempool.

use std::sync::{Arc, Mutex};

use bitcoin::{OutPoint, Transaction, Txid};
use node::chain::state::ChainState;
use node_index::{IndexError, SpendIndex, SpendingRef};

use super::{BlockStamps, build_outspend_one};
use crate::chain_tip::Pin;
use crate::test_support::{confirm, regtest_state, spend_in_mempool};

/// A spend index over `tx`, which the index's first read finds unspent and
/// which then confirms, before anything else is read: a block connecting
/// between the read and the next one.
struct ConfirmsAfterFirstRead {
    chain: Arc<ChainState>,
    tx: Transaction,
    confirmed_at: Mutex<Option<u32>>,
}

impl SpendIndex for ConfirmsAfterFirstRead {
    fn spend_of(&self, outpoint: &OutPoint) -> Result<Option<SpendingRef>, IndexError> {
        let mut confirmed_at = self.confirmed_at.lock().unwrap();
        let Some(height) = *confirmed_at else {
            confirm(&self.chain, vec![self.tx.clone()]);
            *confirmed_at = Some(self.chain.tip_height());
            return Ok(None);
        };
        Ok(
            (self.tx.input[0].previous_output == *outpoint).then(|| SpendingRef {
                spending_txid: self.tx.compute_txid(),
                spending_vin: 0,
                height,
            }),
        )
    }
    fn spends_of_tx(&self, _txid: &Txid) -> Result<Vec<(u32, SpendingRef)>, IndexError> {
        unreachable!("the single-output route reads one spend")
    }
}

/// A spend confirming between the outspend's two reads is in one of them:
/// the output is spent, by the transaction that was in the mempool at the
/// pin.
#[test]
fn a_spend_confirming_mid_outspend_is_found() {
    let (mut state, _dir) = regtest_state();
    let (coin, spend) = spend_in_mempool(&state);
    let (hash, height) = state.chain.tip_snapshot();
    let pin = Pin {
        hash,
        height,
        mempool: true,
    };
    state.spend_index = Arc::new(ConfirmsAfterFirstRead {
        chain: state.chain.clone(),
        tx: spend.clone(),
        confirmed_at: Mutex::new(None),
    });

    let got = build_outspend_one(&state, &pin, &coin, &mut BlockStamps::default()).unwrap();

    assert!(
        state.mempool.get(&spend.compute_txid()).is_none(),
        "the spend confirmed during the request"
    );
    assert!(got.spent, "{got:?}");
    assert_eq!(got.txid, Some(spend.compute_txid().to_string()));
    assert_eq!(got.vin, Some(0));
    assert!(!got.status.as_ref().unwrap().confirmed, "{got:?}");
}
