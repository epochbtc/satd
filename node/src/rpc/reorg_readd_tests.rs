//! `gettxout`, `gettxspendingprevout` and `getblocktemplate` while a reorg
//! is between its disconnect and its mempool re-add (#1455). A spend the
//! reorg disconnected is out of the chain and not yet back in the mempool;
//! each call answers as it does once the re-add is done, as Core's readers,
//! holding `cs_main` and the mempool lock, always do.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bitcoin::{Amount, OutPoint, Transaction, Txid};
use node_index::{IndexError, SpendIndex, SpendingRef};
use serde_json::{Value, json};

use crate::chain::state::ChainState;
use crate::mempool::pool::Mempool;
use crate::reorg_readd_fixture::{HeldReorg, admit, confirm, mature_chain, spend};

/// The spend index of a chain whose spends were all disconnected.
struct NoSpends;

impl SpendIndex for NoSpends {
    fn spend_of(&self, _outpoint: &OutPoint) -> Result<Option<SpendingRef>, IndexError> {
        Ok(None)
    }
    fn spends_of_tx(&self, _txid: &Txid) -> Result<Vec<(u32, SpendingRef)>, IndexError> {
        Ok(Vec::new())
    }
}

/// Run `read` on its own thread while a reorg is held between disconnecting
/// a block that spends a mature coin and returning the spend to the
/// mempool; let the reorg finish once `read` waits on it. Returns what
/// `read` answered, the spend and the coin it spends.
fn read_mid_reorg<T: Send + 'static>(
    read: impl FnOnce(&ChainState, &Mempool, OutPoint) -> T + Send + 'static,
) -> (T, Transaction, OutPoint) {
    read_mid_reorg_held(Duration::ZERO, read)
}

/// [`read_mid_reorg`], holding the reorg in its window for `hold` once `read`
/// waits on it.
fn read_mid_reorg_held<T: Send + 'static>(
    hold: Duration,
    read: impl FnOnce(&ChainState, &Mempool, OutPoint) -> T + Send + 'static,
) -> (T, Transaction, OutPoint) {
    let (cs, mempool, dir, out, coin) = mature_chain();
    let cs = Arc::new(cs);
    let tx = spend(coin, out.value - Amount::from_sat(10_000));
    admit(&cs, &mempool, tx.clone());
    confirm(&cs, vec![tx.clone()]);

    let held = HeldReorg::invalidate_tip(cs.clone());
    assert!(cs.get_coin(&coin).is_some(), "the coin is unspent again");
    assert!(
        mempool.get(&tx.compute_txid()).is_none(),
        "the spend is not back in the mempool yet"
    );
    let reader = {
        let (cs, mempool) = (cs.clone(), mempool.clone());
        std::thread::spawn(move || read(&cs, &mempool, coin))
    };
    held.release_after_awaited(hold);
    let got = reader.join().expect("the reader answered");
    assert!(
        mempool.get(&tx.compute_txid()).is_some(),
        "the spend is back in the mempool"
    );
    let _ = std::fs::remove_dir_all(&dir);
    (got, tx, coin)
}

/// `gettxout` reports the coin spent, by the mempool, not unspent.
#[test]
fn gettxout_waits_out_a_reorgs_mempool_readd() {
    let (got, _tx, _coin) = read_mid_reorg(|cs, mempool, coin| {
        super::blockchain::get_tx_out_view(cs, Some(mempool), &coin.txid.to_string(), coin.vout)
    });
    assert_eq!(got, Ok(Value::Null));
}

/// `gettxspendingprevout` names the spend, from the mempool.
#[test]
fn gettxspendingprevout_waits_out_a_reorgs_mempool_readd() {
    let (got, tx, coin) = read_mid_reorg(|cs, mempool, coin| {
        super::txospender::get_tx_spending_prevout(
            cs,
            mempool,
            Some(&NoSpends),
            vec![json!({"txid": coin.txid.to_string(), "vout": coin.vout})],
            None,
        )
    });
    assert_eq!(
        got,
        Ok(json!([{
            "txid": coin.txid.to_string(),
            "vout": coin.vout,
            "spendingtxid": tx.compute_txid().to_string(),
        }]))
    );
}

/// `getblocktemplate`'s transactions include the spend.
#[test]
fn getblocktemplate_waits_out_a_reorgs_mempool_readd() {
    let (got, tx, _coin) = read_mid_reorg(|cs, mempool, _coin| {
        crate::mining::template::create_template(cs, mempool)
            .transactions
            .iter()
            .map(|t| t.tx.compute_txid())
            .collect::<Vec<_>>()
    });
    assert_eq!(got, vec![tx.compute_txid()]);
}

/// The transactions of a template, by txid.
fn template_txids(template: &crate::mining::template::BlockTemplate) -> Vec<Txid> {
    template
        .transactions
        .iter()
        .map(|t| t.tx.compute_txid())
        .collect()
}

/// A reorg that stays in its window past the 500 ms other readers wait is
/// waited out by template assembly, which then includes the spend rather
/// than handing out a coinbase-only template (#1506).
#[test]
fn getblocktemplate_waits_out_a_reorg_held_past_half_a_second() {
    let (got, tx, _coin) =
        read_mid_reorg_held(Duration::from_millis(1500), |cs, mempool, _coin| {
            template_txids(&crate::mining::template::create_template(cs, mempool))
        });
    assert_eq!(
        got,
        vec![tx.compute_txid()],
        "a full template, not coinbase-only"
    );
}

/// `gettxout` keeps its 500 ms wait: a reorg held longer makes it give up and
/// ask the caller to retry, well before the reorg settles (#1506).
#[test]
fn gettxout_still_gives_up_after_half_a_second() {
    let hold = Duration::from_secs(3);
    let (got, _tx, _coin) = read_mid_reorg_held(hold, |cs, mempool, coin| {
        let started = Instant::now();
        let got = super::blockchain::get_tx_out_view(
            cs,
            Some(mempool),
            &coin.txid.to_string(),
            coin.vout,
        );
        (got, started.elapsed())
    });
    let (answer, waited) = got;
    assert!(answer.is_err(), "gave up rather than answer: {answer:?}");
    assert!(
        waited < Duration::from_secs(2),
        "gave up after the short wait, not the reorg: {waited:?}"
    );
}

/// Past its own limit template assembly still falls back to a coinbase-only
/// template rather than wait on. The limit is shortened here; the node's is
/// `TEMPLATE_SETTLE_WAIT`.
#[test]
fn getblocktemplate_falls_back_past_its_wait() {
    let limit = Duration::from_millis(700);
    let (got, _tx, _coin) =
        read_mid_reorg_held(Duration::from_secs(3), move |cs, mempool, _coin| {
            let started = Instant::now();
            let template = crate::mining::template::create_template_settling_within(
                cs,
                mempool,
                crate::mining::template::block_min_tx_fee(),
                crate::mining::template::block_max_weight(),
                limit,
            );
            (template_txids(&template), started.elapsed())
        });
    let (txids, waited) = got;
    assert!(txids.is_empty(), "coinbase-only: {txids:?}");
    assert!(
        waited >= limit && waited < Duration::from_secs(2),
        "fell back at the limit: {waited:?}"
    );
}
