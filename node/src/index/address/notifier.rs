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
//! A connected block recomputes every subscribed scripthash while at most
//! `--addrindexmaxfullrecompute` distinct ones are subscribed, so a status
//! that went stale for any reason is put right. The ones the block touched
//! go first and always complete; `--addrindexfullrecomputebudget` then bounds
//! the time spent on the others, in turn, and the next block carries on where
//! it ran out ([`RecomputeQueue`]). Above that count a block recomputes only
//! the ones it touched: the scripts its outputs pay, the scripts its inputs
//! spend (from the block's undo data), and every script a mempool transaction
//! spending one of its outputs touches, since that transaction's history row
//! goes from `-1` to `0` once its parent confirms.
//! A disconnect, a reorg, a lagged channel, or a block whose data or undo
//! cannot be read recomputes every subscribed scripthash at any count.
//! Mempool transactions the block confirms or conflicts out leave the
//! mempool before the block's event is sent, and `mempool_index_task`
//! recomputes the scripthashes each one touched as it leaves.
//!
//! A recompute reads each subscribed history from the index, synchronous
//! RocksDB work as long as the busiest one, so it runs on the blocking
//! pool ([`recompute_all_active_off_thread`], [`recompute_for_off_thread`],
//! [`recompute_after_chain_events`]) and never on a runtime worker. Block
//! events that queue up while one runs share the next one: it reads the
//! index as it then stands.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::broadcast;

use crate::chain::events::ChainEvent;
use crate::chain::state::ChainState;
use crate::index::address::keys::{Scripthash, scripthash_of};
use crate::index::address::lookups::RocksAddressIndex;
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

/// The time since some fixed instant, for the full recompute's budget.
type Clock = Arc<dyn Fn() -> Duration + Send + Sync>;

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
    chain_rx: broadcast::Receiver<ChainEvent>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let started = Instant::now();
    let clock: Clock = Arc::new(move || started.elapsed());
    notifier_task_on(
        index,
        registry,
        chain_state,
        mempool,
        chain_rx,
        shutdown,
        clock,
    )
    .await
}

/// [`notifier_task`], on the clock given.
async fn notifier_task_on(
    index: Arc<RocksAddressIndex>,
    registry: Arc<SubscriptionRegistry>,
    chain_state: Arc<ChainState>,
    mempool: Arc<Mempool>,
    mut chain_rx: broadcast::Receiver<ChainEvent>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    clock: Clock,
) {
    let mut prune_ticker = tokio::time::interval(PRUNE_INTERVAL);
    // Skip the initial fire so first-event latency stays clean.
    prune_ticker.tick().await;
    let mut owed_ticker = tokio::time::interval(OWED_RECOMPUTE_INTERVAL);
    owed_ticker.tick().await;
    // Whether the last pass found more subscribed than the full-recompute
    // limit, so that only a crossing is logged.
    let above_limit = Arc::new(AtomicBool::new(false));
    let queue = Arc::new(Mutex::new(RecomputeQueue::default()));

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
                    above_limit.clone(),
                    queue.clone(),
                    clock.clone(),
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
    /// Every subscribed scripthash, at any count.
    All,
    /// Every subscribed scripthash, as listed when the limit was checked.
    Within(Vec<Scripthash>),
    /// Every subscribed scripthash, as listed when the limit was checked:
    /// `touched` all of them, the rest within `budget`.
    Budgeted {
        subscribed: Vec<Scripthash>,
        touched: Vec<Scripthash>,
        budget: Duration,
    },
    /// The subscribed scripthashes the blocks touched (sorted, deduplicated).
    Only(Vec<Scripthash>),
}

/// Choose the recompute for `events`. The number subscribed is read once.
pub(crate) fn choose_chain_pass(
    registry: &SubscriptionRegistry,
    chain: &ChainState,
    mempool: &Mempool,
    events: &[ChainEvent],
    lagged: bool,
    above_limit: &AtomicBool,
) -> ChainPass {
    let limit = registry.max_full_recompute();
    let (count, within) = registry.active_within(limit);
    match limit_crossed(above_limit, count, limit) {
        Some(true) => tracing::info!(
            subscribed = count,
            limit,
            "more scripthashes are subscribed than -addrindexmaxfullrecompute: \
             a connected block recomputes only the ones it touched"
        ),
        Some(false) => tracing::info!(
            subscribed = count,
            limit,
            "subscribed scripthashes are within -addrindexmaxfullrecompute: \
             a connected block recomputes all of them, -addrindexfullrecomputebudget allowing"
        ),
        None => {}
    }
    // Nobody to notify: do not read the blocks. A subscriber that joins after
    // this computes its first status itself, from the index as it then is.
    if count == 0 {
        return ChainPass::Only(Vec::new());
    }
    // Without a budget there is no order to keep, so the touched ones need
    // not be known.
    let budget = registry.full_recompute_budget();
    if let (Some(list), None) = (&within, budget) {
        return ChainPass::Within(list.clone());
    }
    let pass = plan_chain_pass(chain, mempool, events, lagged, |shs| {
        registry.subscribed(shs)
    });
    match (within, budget, pass) {
        (Some(subscribed), Some(budget), ChainPass::Only(touched)) => ChainPass::Budgeted {
            subscribed,
            touched,
            budget,
        },
        (_, _, pass) => pass,
    }
}

/// The round robin of the budgeted pass: the subscribed scripthashes, least
/// recently recomputed first, kept from one block to the next.
#[derive(Debug, Default)]
pub struct RecomputeQueue(VecDeque<Scripthash>);

impl RecomputeQueue {
    /// Recompute every one of `touched`, then the rest of `subscribed` in
    /// turn until `budget` has passed on `clock`, which starts once the
    /// touched ones are done. Each goes to the back of the queue as it is
    /// recomputed, so the next pass starts where this one stopped.
    ///
    /// The budget is checked between scripthashes, so one history read can
    /// overrun it, and at least one untouched scripthash is recomputed per
    /// pass. A new subscription joins at the back and one that is gone is
    /// dropped, so whatever comes and goes, everything queued only moves
    /// forward: none is passed over, and none is recomputed twice in a pass.
    fn run(
        &mut self,
        subscribed: &[Scripthash],
        touched: &[Scripthash],
        budget: Duration,
        clock: &dyn Fn() -> Duration,
        mut recompute: impl FnMut(&Scripthash),
    ) {
        for sh in touched {
            recompute(sh);
        }
        let touched: HashSet<&Scripthash> = touched.iter().collect();
        let live: HashSet<&Scripthash> = subscribed.iter().collect();
        self.0.retain(|sh| live.contains(sh));
        let known: HashSet<Scripthash> = self.0.iter().copied().collect();
        self.0
            .extend(subscribed.iter().filter(|sh| !known.contains(*sh)));
        let (done, waiting): (Vec<_>, Vec<_>) =
            self.0.drain(..).partition(|sh| touched.contains(sh));
        let turns = waiting.len();
        self.0.extend(waiting);
        self.0.extend(done);
        let started = clock();
        for _ in 0..turns {
            let Some(sh) = self.0.pop_front() else {
                break;
            };
            recompute(&sh);
            self.0.push_back(sh);
            if clock().saturating_sub(started) >= budget {
                break;
            }
        }
    }
}

/// Record whether `count` is above `limit`, answering the new side when it
/// differs from the one recorded last.
fn limit_crossed(above_limit: &AtomicBool, count: usize, limit: usize) -> Option<bool> {
    let above = count > limit;
    (above_limit.swap(above, Ordering::Relaxed) != above).then_some(above)
}

/// The scripthashes `events` (in arrival order) touched. Only
/// a run of connected blocks, each of them readable with its undo data,
/// narrows; anything else, or `lagged`, is [`ChainPass::All`]. `subscribed`
/// filters each block's scripthashes as it is read, so what is held stays
/// bounded by the subscriptions however many blocks are queued. One that
/// joins after its block was filtered computes its first status from an
/// index that already holds the block.
pub(crate) fn plan_chain_pass(
    chain: &ChainState,
    mempool: &Mempool,
    events: &[ChainEvent],
    lagged: bool,
    subscribed: impl Fn(&[Scripthash]) -> Vec<Scripthash>,
) -> ChainPass {
    if lagged || events.is_empty() {
        return ChainPass::All;
    }
    if !events
        .iter()
        .all(|e| matches!(e, ChainEvent::BlockConnected { .. }))
    {
        // A disconnect takes rows out of histories and a reorg marker
        // announces disconnects: the full pass covers both.
        return ChainPass::All;
    }
    let mut touched = std::collections::BTreeSet::new();
    for event in events {
        let mut block = Vec::new();
        if !block_touched(chain, mempool, event.hash(), &mut block) {
            return ChainPass::All;
        }
        touched.extend(subscribed(&block));
    }
    ChainPass::Only(touched.into_iter().collect())
}

/// Add to `out` every scripthash whose status the connected block `hash`
/// can have changed: each output's script, each spent output's script (from
/// the block's undo data) and every script touched by a mempool transaction
/// spending one of the block's outputs (from its mempool entry). Returns `false` when the block or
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
        // One that has left the pool is recomputed by `mempool_index_task`.
        let Some(entry) = mempool.get(&child) else {
            continue;
        };
        // Its inputs' scripts as admission resolved them, not looked up now:
        // a reorg under way can have taken the coin out and, if it fails,
        // puts it back without an event that would repair the miss. Every
        // admitted entry has one per input; without them the set is unknown.
        if entry.prev_scripthashes.len() != entry.tx.input.len() {
            return false;
        }
        out.extend(entry.prev_scripthashes);
        out.extend(
            entry
                .tx
                .output
                .iter()
                .map(|o| scripthash_of(&o.script_pubkey)),
        );
    }
    true
}

/// Plan and run the recompute for a run of chain events on the blocking
/// pool, returning once it is done.
#[allow(clippy::too_many_arguments)]
async fn recompute_after_chain_events(
    index: Arc<RocksAddressIndex>,
    registry: Arc<SubscriptionRegistry>,
    chain: Arc<ChainState>,
    mempool: Arc<Mempool>,
    events: Vec<ChainEvent>,
    lagged: bool,
    above_limit: Arc<AtomicBool>,
    queue: Arc<Mutex<RecomputeQueue>>,
    clock: Clock,
) {
    let pass = tokio::task::spawn_blocking(move || {
        match choose_chain_pass(&registry, &chain, &mempool, &events, lagged, &above_limit) {
            ChainPass::All => recompute_all_active(&index, &registry, &mempool),
            ChainPass::Budgeted {
                subscribed,
                touched,
                budget,
            } => {
                queue
                    .lock()
                    .run(&subscribed, &touched, budget, &*clock, |sh| {
                        recompute_for(&index, &registry, &mempool, std::slice::from_ref(sh))
                    });
            }
            ChainPass::Within(list) | ChainPass::Only(list) => {
                recompute_for(&index, &registry, &mempool, &list)
            }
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

#[cfg(test)]
#[path = "notifier_fullpass_measure.rs"]
mod fullpass_measure;
