//! Background task: fans chain events into per-scripthash status
//! updates.
//!
//! Mempool-driven notifications are handled inline by
//! `mempool_index_task` — bundling the index mutation with the
//! notification step in the same task removes the prior race where two
//! independent broadcast consumers could fire status updates against
//! a stale `MempoolAddrIndex`.
//!
//! Subscribers see exactly one update per scripthash per "true state
//! change" — duplicate triggers (e.g. an unrelated block extending the
//! chain) are filtered by the `SubscriptionRegistry` last-seen cache.
//!
//! Optimization: only scripthashes with at least one active
//! subscriber are recomputed. A block touching 50 000 scripthashes
//! whose user count is 5 means 5 sha256 recomputations per block,
//! not 50 000.
//!
//! A connected block recomputes only the subscribed scripthashes it
//! touched: the scripts its outputs pay, the scripts its inputs spend
//! (from the block's undo data), and every script a mempool transaction
//! spending one of its outputs touches, since that transaction's history
//! row goes from `-1` to `0` once its parent confirms. A disconnect, a
//! reorg, a lagged channel, a run of more than [`MAX_NARROWED_BLOCKS`]
//! queued blocks, or a block whose data or undo cannot be read recomputes
//! every subscribed scripthash instead. Mempool transactions the block
//! confirms or conflicts out leave the mempool before the block's event is
//! sent, and `mempool_index_task` recomputes the scripthashes each one
//! touched as it leaves.
//!
//! A recompute reads each subscribed history from the index, synchronous
//! RocksDB work as long as the busiest one, so it runs on the blocking
//! pool ([`recompute_all_active_off_thread`], [`recompute_for_off_thread`],
//! [`recompute_after_chain_events`]) and never on a runtime worker. Block
//! events that queue up while one runs share the next one: it reads the
//! index as it then stands.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;

use crate::chain::events::ChainEvent;
use crate::chain::state::ChainState;
use crate::index::address::keys::{Scripthash, scripthash_of};
use crate::index::address::lookups::RocksAddressIndex;
use crate::index::address::mempool::resolve_scripthashes;
use crate::index::address::subscribe::SubscriptionRegistry;
use crate::mempool::pool::Mempool;
use node_index::{MempoolTxFacts, capped_history_rows, history_status_hash};

/// How often the notifier prunes empty channels from the registry as a
/// belt-and-suspenders measure on top of the per-subscribe prune.
/// Cheap (O(channels)) and runs alongside the chain-event loop.
const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// How often the notifier checks whether a status recompute refused during
/// an address backfill can now run. The check is two atomic loads and a
/// metadata read.
const OWED_RECOMPUTE_INTERVAL: Duration = Duration::from_secs(5);

/// The most connected blocks one recompute narrows to the scripthashes they
/// touched. Past it (a burst during sync or a reindex) reading every block
/// and its undo data could cost more than the full pass, which reads only
/// the subscribed histories, so the full pass runs instead.
const MAX_NARROWED_BLOCKS: usize = 16;

/// Spawn the chain-driven status-update notifier. Listens on
/// `ChainEvent::BlockConnected` / `BlockDisconnected` and recomputes
/// status hashes only for scripthashes with active subscribers.
///
/// `mempool` is required so the recompute path can tag mempool tx
/// status entries with `-1` for unconfirmed-with-unconfirmed-parents
/// vs `0` for unconfirmed-no-deps (Electrum spec / electrs `Height`).
pub async fn notifier_task(
    index: Arc<RocksAddressIndex>,
    registry: Arc<SubscriptionRegistry>,
    chain_state: Arc<ChainState>,
    mempool: Arc<Mempool>,
    mut chain_rx: broadcast::Receiver<ChainEvent>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut prune_ticker = tokio::time::interval(PRUNE_INTERVAL);
    // Skip the initial fire so first-event latency stays clean.
    prune_ticker.tick().await;
    let mut owed_ticker = tokio::time::interval(OWED_RECOMPUTE_INTERVAL);
    owed_ticker.tick().await;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            _ = prune_ticker.tick() => {
                registry.prune_empty();
            }
            _ = owed_ticker.tick() => {
                // Recomputes refused while an address backfill ran (chain
                // or mempool triggered) are made up once it has finished.
                if index.take_status_recompute_owed() {
                    let mut pass = std::pin::pin!(recompute_all_active_off_thread(
                        index.clone(),
                        registry.clone(),
                        mempool.clone(),
                    ));
                    loop {
                        tokio::select! {
                            _ = &mut pass => break,
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            chain_event = chain_rx.recv() => {
                let mut events = Vec::new();
                let mut lagged = false;
                match chain_event {
                    Ok(event) => events.push(event),
                    // A lagged receiver missed events, so which scripthashes
                    // they touched is unknown: everyone subscribed is
                    // recomputed.
                    Err(broadcast::error::RecvError::Lagged(_)) => lagged = true,
                    Err(broadcast::error::RecvError::Closed) => return,
                }
                // The pass reads the index as it stands when it starts,
                // which covers every event already queued.
                if drain_queued(&mut chain_rx, &mut events, &mut lagged) {
                    return;
                }
                let mut pass = std::pin::pin!(recompute_after_chain_events(
                    index.clone(),
                    registry.clone(),
                    chain_state.clone(),
                    mempool.clone(),
                    events,
                    lagged,
                ));
                loop {
                    tokio::select! {
                        _ = &mut pass => break,
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Take every chain event already queued on `rx` without waiting, adding
/// it to `events`, and set `lagged` if the receiver lagged meanwhile.
/// Returns `true` when the channel has closed.
fn drain_queued(
    rx: &mut broadcast::Receiver<ChainEvent>,
    events: &mut Vec<ChainEvent>,
    lagged: &mut bool,
) -> bool {
    loop {
        match rx.try_recv() {
            Ok(event) => {
                // A full pass is coming whatever else is queued; keeping
                // the events would only hold memory.
                if !*lagged {
                    events.push(event);
                }
            }
            Err(broadcast::error::TryRecvError::Lagged(_)) => {
                *lagged = true;
                events.clear();
            }
            Err(broadcast::error::TryRecvError::Empty) => return false,
            Err(broadcast::error::TryRecvError::Closed) => return true,
        }
    }
}

/// Which subscribed scripthashes a run of chain events needs recomputed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChainPass {
    /// Every subscribed scripthash.
    All,
    /// These scripthashes (sorted, deduplicated, not yet filtered to the
    /// subscribed ones).
    Only(Vec<Scripthash>),
}

/// Plan the recompute for `events` (in arrival order). Only a run of
/// connected blocks, each of them readable with its undo data, narrows;
/// anything else, or `lagged`, is [`ChainPass::All`].
pub(crate) fn plan_chain_pass(
    chain: &ChainState,
    mempool: &Mempool,
    events: &[ChainEvent],
    lagged: bool,
) -> ChainPass {
    if lagged || events.is_empty() || events.len() > MAX_NARROWED_BLOCKS {
        return ChainPass::All;
    }
    let mut touched = Vec::new();
    for event in events {
        let ChainEvent::BlockConnected { hash, .. } = event else {
            // A disconnect takes rows out of histories and a reorg marker
            // announces disconnects: the full pass covers both.
            return ChainPass::All;
        };
        if !block_touched(chain, mempool, hash, &mut touched) {
            return ChainPass::All;
        }
    }
    touched.sort_unstable();
    touched.dedup();
    ChainPass::Only(touched)
}

/// Add to `out` every scripthash whose status the connected block `hash`
/// can have changed: each output's script, each spent output's script (from
/// the block's undo data) and every script touched by a mempool transaction
/// spending one of the block's outputs. Returns `false` when the block or
/// its undo data cannot be read, or the block is stored stripped (its
/// stripped outputs' scripts are gone), so the caller falls back to the
/// full pass.
fn block_touched(
    chain: &ChainState,
    mempool: &Mempool,
    hash: &bitcoin::BlockHash,
    out: &mut Vec<Scripthash>,
) -> bool {
    let Some(block) = chain.get_block(hash) else {
        return false;
    };
    let inputs = block
        .txdata
        .iter()
        .filter(|tx| !tx.is_coinbase())
        .map(|tx| tx.input.len())
        .sum::<usize>();
    if inputs > 0 {
        let Ok(Some(undo)) = chain.read_undo(hash) else {
            return false;
        };
        if undo.spent_coins.len() != inputs {
            return false;
        }
        out.extend(
            undo.spent_coins
                .iter()
                .map(|coin| scripthash_of(&coin.script_pubkey)),
        );
    }
    let mut children = std::collections::HashSet::new();
    for tx in &block.txdata {
        out.extend(tx.output.iter().map(|o| scripthash_of(&o.script_pubkey)));
        let spenders =
            mempool.acting_spenders_of_outputs(&tx.compute_txid(), tx.output.len() as u32);
        children.extend(spenders.into_values().map(|(txid, _)| txid));
    }
    for child in children {
        let Some(entry) = mempool.get(&child) else {
            continue;
        };
        let (funding, spending) = resolve_scripthashes(&entry.tx, chain, mempool);
        out.extend(funding.into_iter().chain(spending).map(|(sh, _)| sh));
    }
    true
}

/// Plan and run the recompute for a run of chain events on the blocking
/// pool, returning once it is done.
pub async fn recompute_after_chain_events(
    index: Arc<RocksAddressIndex>,
    registry: Arc<SubscriptionRegistry>,
    chain: Arc<ChainState>,
    mempool: Arc<Mempool>,
    events: Vec<ChainEvent>,
    lagged: bool,
) {
    // Nobody to notify: do not read the blocks. A subscriber that joins after
    // this computes its first status itself, from the index as it then is.
    if registry.active_count() == 0 {
        return;
    }
    let pass = tokio::task::spawn_blocking(move || {
        match plan_chain_pass(&chain, &mempool, &events, lagged) {
            ChainPass::All => recompute_all_active(&index, &registry, &mempool),
            ChainPass::Only(touched) => recompute_for(&index, &registry, &mempool, &touched),
        }
    });
    if let Err(e) = pass.await {
        tracing::error!(error = %e, "address status recompute failed");
    }
}

/// [`recompute_all_active`] on the blocking pool, returning once it is done.
pub async fn recompute_all_active_off_thread(
    index: Arc<RocksAddressIndex>,
    registry: Arc<SubscriptionRegistry>,
    mempool: Arc<Mempool>,
) {
    let pass = tokio::task::spawn_blocking(move || {
        recompute_all_active(&index, &registry, &mempool)
    });
    if let Err(e) = pass.await {
        tracing::error!(error = %e, "address status recompute failed");
    }
}

/// [`recompute_for`] on the blocking pool, returning once it is done. Does
/// nothing, without a thread hop, when none of `touched` is subscribed.
pub async fn recompute_for_off_thread(
    index: Arc<RocksAddressIndex>,
    registry: Arc<SubscriptionRegistry>,
    mempool: Arc<Mempool>,
    touched: Vec<Scripthash>,
) {
    let touched = registry.subscribed(&touched);
    if touched.is_empty() {
        return;
    }
    let pass = tokio::task::spawn_blocking(move || {
        recompute_for(&index, &registry, &mempool, &touched)
    });
    if let Err(e) = pass.await {
        tracing::error!(error = %e, "address status recompute failed");
    }
}

/// Recompute status_hash for every scripthash that has at least one
/// live subscriber. Used by the chain-event path when it cannot narrow,
/// by the owed-recompute retry and by the mempool task's lagged-resync
/// path.
pub fn recompute_all_active(
    index: &RocksAddressIndex,
    registry: &SubscriptionRegistry,
    mempool: &Mempool,
) {
    for sh in registry.active_scripthashes() {
        recompute_one(index, registry, mempool, &sh);
    }
}

/// Recompute status_hash for a fixed slice of scripthashes — used by
/// the mempool task immediately after an Enter/Leave mutation. Filters
/// to active subscribers internally so a tx touching scripthashes that
/// no one cares about is a no-op.
pub fn recompute_for(
    index: &RocksAddressIndex,
    registry: &SubscriptionRegistry,
    mempool: &Mempool,
    touched: &[Scripthash],
) {
    for sh in registry.subscribed(touched) {
        recompute_one(index, registry, mempool, &sh);
    }
}

fn recompute_one(
    index: &RocksAddressIndex,
    registry: &SubscriptionRegistry,
    mempool: &Mempool,
    sh: &Scripthash,
) {
    // The status covers the history in Electrum history order, the order
    // `blockchain.scripthash.get_history` lists it in: a client checks the
    // pushed status by hashing that response as it arrived. Building the
    // rows through the same helper as the Electrum handlers keeps the two
    // from drifting apart.
    //
    // A history over the cap is refused here as it is by the handlers, so
    // the recompute costs at most `cap + 1` transactions' rows: no status
    // is pushed for it (a client could not check one against
    // `get_history`, which refuses the same history).
    let cap = index.max_history_entries();
    let rows = match capped_history_rows(index, sh, cap, |txid| mempool_facts(mempool, txid)) {
        Ok(rows) => rows,
        // A backfill is mid-run. Whatever changed is pushed when serving
        // resumes (`notifier_task` checks every `OWED_RECOMPUTE_INTERVAL`).
        Err(crate::index::address::IndexError::Incomplete) => {
            index.note_status_recompute_owed();
            return;
        }
        Err(_) => return,
    };
    registry.maybe_notify(*sh, history_status_hash(&rows));
}

/// What a history row needs about a mempool transaction, or `None` once it
/// has left the mempool. Tagged `-1` when it spends an unconfirmed parent
/// (electrs `Height::Unconfirmed { has_unconfirmed_inputs: true }`).
fn mempool_facts(mempool: &Mempool, txid: &bitcoin::Txid) -> Option<MempoolTxFacts> {
    let entry = mempool.get(txid)?;
    Some(MempoolTxFacts {
        has_unconfirmed_inputs: has_unconfirmed_inputs(&entry.tx, mempool),
        fee_sat: entry.fee,
    })
}

/// Returns `true` if `tx` spends at least one output that belongs to
/// another tx currently in `mempool`. Mirrors electrs's
/// `has_unconfirmed_inputs` check inside `Height::compute`.
fn has_unconfirmed_inputs(tx: &bitcoin::Transaction, mempool: &Mempool) -> bool {
    tx.input
        .iter()
        .any(|inp| mempool.get(&inp.previous_output.txid).is_some())
}

#[cfg(test)]
#[path = "notifier_electrumstatus_tests.rs"]
mod electrumstatus_tests;

#[cfg(test)]
#[path = "notifier_electrumbounds_tests.rs"]
mod electrumbounds_tests;

#[cfg(test)]
#[path = "notifier_indexgate_tests.rs"]
mod indexgate_tests;

#[cfg(test)]
#[path = "notifier_touched_tests.rs"]
mod touched_tests;
