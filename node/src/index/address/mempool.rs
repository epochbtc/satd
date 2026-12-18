//! Mempool variant of the address-history index.
//!
//! Two HashMaps drive the index:
//!
//! - `by_scripthash[sh]` → set of txids in the mempool whose
//!   funding-or-spending touches `sh`.
//! - `by_txid[txid]` → list of scripthashes that the tx touches.
//!
//! `by_txid` is the inverse so a removal event (confirm / RBF / evict)
//! is O(scripthashes_per_tx) rather than O(mempool_size).
//!
//! Drives `RocksAddressIndex::mempool_history`, the unconfirmed-delta
//! component of `balance`, and (via M5) per-scripthash status updates.
//!
//! The index is populated by `mempool_index_task`, which subscribes to
//! `MempoolEvent` broadcasts. A slow subscriber that misses events
//! resyncs from a fresh `mempool.snapshot` rather than panicking.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bitcoin::{Transaction, Txid};
use parking_lot::RwLock;

use crate::chain::state::ChainState;
use crate::index::address::keys::{Scripthash, scripthash_of};
use crate::mempool::events::MempoolEvent;
use crate::mempool::pool::{Mempool, MempoolEntry};

/// In-memory address-index of mempool transactions.
#[derive(Default)]
pub struct MempoolAddrIndex {
    /// Scripthash → set of txids whose funding/spending touches it.
    by_scripthash: HashMap<Scripthash, HashSet<Txid>>,
    /// Txid → per-scripthash signed deltas the tx contributes. Stores
    /// deltas (not raw amounts) so removal subtracts exactly what the
    /// tx added, even if multiple txs touch the same scripthash. The
    /// keys also serve as the inverse-of-by_scripthash so removal is
    /// O(scripthashes_per_tx).
    by_txid: HashMap<Txid, Vec<(Scripthash, i64)>>,
    /// Per-scripthash unconfirmed delta in satoshis. Sum of per-tx
    /// contributions in `by_txid` for that scripthash. Removed on
    /// admission/removal in lock-step so it stays exact.
    delta_sat: HashMap<Scripthash, i64>,
}

impl MempoolAddrIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mempool entries whose funding/spending touches `sh`.
    pub fn entries_for(&self, sh: &Scripthash) -> Vec<Txid> {
        self.by_scripthash
            .get(sh)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Scripthashes that `txid` touches (funding outputs + spending
    /// resolved inputs). Empty if the txid isn't known to the index.
    /// Used by the notifier (M5) to narrow status-hash recomputation
    /// to only the scripthashes the touched tx affected.
    pub fn scripthashes_for(&self, txid: &Txid) -> Vec<Scripthash> {
        self.by_txid
            .get(txid)
            .map(|entries| entries.iter().map(|(sh, _)| *sh).collect())
            .unwrap_or_default()
    }

    /// Signed unconfirmed delta in satoshis for `sh`. 0 if the
    /// scripthash has no mempool entries.
    pub fn delta(&self, sh: &Scripthash) -> i64 {
        self.delta_sat.get(sh).copied().unwrap_or(0)
    }

    /// `(scripthashes_touched, scripthashes_per_value_change)` accessor
    /// used by tests.
    #[cfg(test)]
    pub fn debug_state(&self) -> (usize, usize) {
        (self.by_scripthash.len(), self.by_txid.len())
    }

    /// Record a tx admission: `funding` lists the (scripthash,
    /// amount_sat) pairs for outputs; `spending` lists the
    /// (scripthash, amount_sat) for resolved inputs.
    pub(super) fn add_tx(
        &mut self,
        txid: Txid,
        funding: &[(Scripthash, u64)],
        spending: &[(Scripthash, u64)],
    ) {
        // Idempotent: a duplicate Enter (e.g. after a Lagged resync)
        // must not double-count.
        if self.by_txid.contains_key(&txid) {
            return;
        }

        // Coalesce funding + spending into per-scripthash signed
        // deltas. A tx that funds and spends the same scripthash
        // contributes a single net entry, so removal cleanly inverts.
        let mut deltas: HashMap<Scripthash, i64> = HashMap::new();
        for (sh, amount) in funding {
            *deltas.entry(*sh).or_insert(0) += *amount as i64;
        }
        for (sh, amount) in spending {
            *deltas.entry(*sh).or_insert(0) -= *amount as i64;
        }

        let mut touched: Vec<(Scripthash, i64)> = deltas.into_iter().collect();
        touched.sort_unstable_by_key(|(sh, _)| *sh);
        for (sh, delta) in &touched {
            self.by_scripthash.entry(*sh).or_default().insert(txid);
            *self.delta_sat.entry(*sh).or_insert(0) += *delta;
        }
        self.by_txid.insert(txid, touched);
    }

    /// Forget everything we know about `txid`. Inverse of `add_tx`:
    /// subtracts exactly the per-scripthash deltas the tx contributed
    /// so any other mempool tx touching the same scripthash retains
    /// its accurate delta.
    fn remove_tx(&mut self, txid: &Txid) {
        let touched = match self.by_txid.remove(txid) {
            Some(t) => t,
            None => return,
        };
        for (sh, delta) in &touched {
            if let Some(set) = self.by_scripthash.get_mut(sh) {
                set.remove(txid);
                if set.is_empty() {
                    self.by_scripthash.remove(sh);
                }
            }
            if let Some(entry) = self.delta_sat.get_mut(sh) {
                *entry -= *delta;
                if *entry == 0 {
                    self.delta_sat.remove(sh);
                }
            }
        }
    }

    /// Drop everything and rebuild from a snapshot of the mempool's acting
    /// entries. Used after a `RecvError::Lagged` so the index re-converges
    /// with the canonical mempool state.
    ///
    /// The events it missed carried the spent output values. The entry keeps
    /// them too under `streamprevoutmeta` `amount` (the default) or `full`;
    /// otherwise it looks them up, outside a reorg's settling window: inside
    /// it, a parent the reorg disconnected is in neither the chain nor the
    /// mempool yet. The rows are built before the index is locked, so
    /// readers are not held for that wait.
    pub fn resync_from(
        index: &RwLock<Self>,
        snapshot: &[(Txid, MempoolEntry)],
        chain_state: &ChainState,
        mempool: &Mempool,
    ) {
        let rows_of = || -> Vec<(Txid, TxRows)> {
            snapshot
                .iter()
                .map(|(txid, entry)| {
                    let rows = tx_rows(
                        &entry.tx,
                        &entry.prev_scripthashes,
                        Some(&entry.prev_amounts),
                        chain_state,
                        mempool,
                    );
                    (*txid, rows)
                })
                .collect()
        };
        // A reorg stuck in its window past the wait: the lookups as they
        // stand, rather than no resync. A scripthash still comes from the
        // entry; only an amount can be missed.
        let rows = chain_state.settled_read(rows_of).unwrap_or_else(rows_of);
        let mut idx = index.write();
        idx.by_scripthash.clear();
        idx.by_txid.clear();
        idx.delta_sat.clear();
        for (txid, (funding, spending)) in rows {
            idx.add_tx(txid, &funding, &spending);
        }
    }
}

/// `(scripthash, amount_sat)` — used in pairs by the mempool variant
/// for funding outputs and resolved spending inputs.
pub type ScriptHashAmount = (Scripthash, u64);

/// A transaction's funding rows (its outputs) and spending rows (its
/// inputs), as [`tx_rows`] builds them.
type TxRows = (Vec<ScriptHashAmount>, Vec<ScriptHashAmount>);

/// The index rows of mempool transaction `tx`. Outputs are trivial (hash
/// the output's `script_pubkey`).
///
/// An input's scripthash comes from `prev_scripthashes`, which admission
/// records on the entry for every input, and its amount from
/// `prev_amounts`, which the `Enter` event carries. Neither is looked up
/// again: by the time the event is read, the parent may have confirmed and
/// left the mempool, or been disconnected by a reorg and not yet returned
/// to it, and an input that resolves nowhere would be left out of the index
/// until the transaction leaves the mempool (#1459). Only a value the caller
/// does not have (a lagged resync's amounts, an entry built outside
/// admission) is looked up, by [`lookup_prevout`].
///
/// An input whose scripthash cannot be had is logged and dropped; one whose
/// amount cannot be had keeps its row, counted at 0.
fn tx_rows(
    tx: &Transaction,
    prev_scripthashes: &[Scripthash],
    prev_amounts: Option<&[u64]>,
    chain_state: &ChainState,
    mempool: &Mempool,
) -> TxRows {
    let mut funding = Vec::with_capacity(tx.output.len());
    for out in &tx.output {
        let sh = scripthash_of(&out.script_pubkey);
        funding.push((sh, out.value.to_sat()));
    }

    // Parallel to the inputs, or not used at all.
    let per_input = |v: usize| v == tx.input.len();
    let prev_scripthashes = Some(prev_scripthashes).filter(|v| per_input(v.len()));
    let prev_amounts = prev_amounts.filter(|v| per_input(v.len()));

    let mut spending = Vec::with_capacity(tx.input.len());
    for (i, input) in tx.input.iter().enumerate() {
        if input.previous_output.is_null() {
            continue;
        }
        let recorded = (prev_scripthashes.map(|v| v[i]), prev_amounts.map(|v| v[i]));
        let (sh, amount) = match recorded {
            (Some(sh), Some(amount)) => (Some(sh), Some(amount)),
            (sh, amount) => {
                let found = lookup_prevout(&input.previous_output, chain_state, mempool);
                (
                    sh.or(found.map(|(sh, _)| sh)),
                    amount.or(found.map(|(_, amount)| amount)),
                )
            }
        };
        let Some(sh) = sh else {
            tracing::debug!(
                "address-index: no scripthash for input prev_output {}:{}",
                input.previous_output.txid,
                input.previous_output.vout
            );
            continue;
        };
        if amount.is_none() {
            tracing::debug!(
                "address-index: no amount for input prev_output {}:{}; counted at 0",
                input.previous_output.txid,
                input.previous_output.vout
            );
        }
        spending.push((sh, amount.unwrap_or(0)));
    }

    (funding, spending)
}

/// The scripthash and value of the output `outpoint` names: from a parent
/// in the mempool, else from the chain's coin set.
///
/// The mempool first. A connect commits a block's coins before it takes the
/// block's transactions out of the mempool, so a parent that confirms
/// between the two reads is in at least one of them; read the other way
/// round, it could be in neither.
fn lookup_prevout(
    outpoint: &bitcoin::OutPoint,
    chain_state: &ChainState,
    mempool: &Mempool,
) -> Option<ScriptHashAmount> {
    if let Some(parent) = mempool.get(&outpoint.txid)
        && let Some(out) = parent.tx.output.get(outpoint.vout as usize)
    {
        return Some((scripthash_of(&out.script_pubkey), out.value.to_sat()));
    }
    #[cfg(test)]
    tests::between_lookups(outpoint);
    chain_state
        .get_coin(outpoint)
        .map(|coin| (scripthash_of(&coin.script_pubkey), coin.amount))
}

/// Index mempool transaction `txid` on its `Enter`, with the spent output
/// values the event carried, and return the scripthashes it touches. `None`
/// if it has already left the mempool: its `Leave*` follows.
fn index_entered(
    index: &RwLock<MempoolAddrIndex>,
    txid: Txid,
    prev_amounts: Option<&[u64]>,
    chain_state: &ChainState,
    mempool: &Mempool,
) -> Option<Vec<Scripthash>> {
    let entry = mempool.get(&txid)?;
    let (funding, spending) = tx_rows(
        &entry.tx,
        &entry.prev_scripthashes,
        prev_amounts,
        chain_state,
        mempool,
    );
    let mut idx = index.write();
    idx.add_tx(txid, &funding, &spending);
    Some(idx.scripthashes_for(&txid))
}

/// Notification side-effects fired in lock-step with each mempool
/// event after the index mutation has applied. Bundling them into the
/// same task that maintains the index removes the previous race
/// between the mempool index and the M5 notifier task — both used to
/// consume the broadcast independently with no ordering guarantee, so
/// a notify could see a stale `MempoolAddrIndex` and dedupe-skip.
pub struct NotifyBundle {
    pub index: Arc<crate::index::address::lookups::RocksAddressIndex>,
    pub registry: Arc<crate::index::address::subscribe::SubscriptionRegistry>,
}

/// Background task: subscribe to mempool events and keep the index in
/// sync. Runs until shutdown is signalled.
///
/// If `notify` is provided, after each `Enter` / `Leave*` mutation the
/// task recomputes status hashes for the touched scripthashes (filtered
/// to those with active subscribers) and fires the corresponding
/// `StatusUpdate` notifications. The mutate-then-notify ordering is
/// guaranteed by running both inside the single `tokio::select!` arm.
/// The recompute reads subscribed histories from the index, so it runs
/// on the blocking pool; the arm waits for it before taking the next
/// event.
pub async fn mempool_index_task(
    index: Arc<RwLock<MempoolAddrIndex>>,
    mempool: Arc<Mempool>,
    chain_state: Arc<ChainState>,
    mut rx: tokio::sync::broadcast::Receiver<MempoolEvent>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    notify: Option<NotifyBundle>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            event = rx.recv() => {
                match event {
                    Ok(MempoolEvent::Enter { txid, prev_amounts, .. }) => {
                        // Gone between the `Enter` and this read: the
                        // follow-up `Leave*` would be a no-op anyway; skip.
                        let Some(touched) = index_entered(
                            &index,
                            txid,
                            prev_amounts.as_deref(),
                            &chain_state,
                            &mempool,
                        ) else {
                            continue;
                        };
                        if let Some(bundle) = &notify {
                            crate::index::address::notifier::recompute_for_off_thread(
                                bundle.index.clone(),
                                bundle.registry.clone(),
                                mempool.clone(),
                                touched,
                            )
                            .await;
                        }
                    }
                    Ok(MempoolEvent::LeaveConfirmed { txid, .. })
                    | Ok(MempoolEvent::LeaveEvicted { txid, .. })
                    | Ok(MempoolEvent::LeaveReplaced { txid, .. }) => {
                        // Capture touched scripthashes BEFORE the remove
                        // since `remove_tx` clears `by_txid[txid]`.
                        let touched: Vec<Scripthash> = {
                            let mut idx = index.write();
                            let touched = idx.scripthashes_for(&txid);
                            idx.remove_tx(&txid);
                            touched
                        };
                        if let Some(bundle) = &notify {
                            crate::index::address::notifier::recompute_for_off_thread(
                                bundle.index.clone(),
                                bundle.registry.clone(),
                                mempool.clone(),
                                touched,
                            )
                            .await;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // Subscriber fell behind — drain stale events
                        // and resync from the canonical mempool. Acting class
                        // only (design §6.1/§10): the incremental path is fed
                        // by acting-only events (a quarantined admission emits
                        // no `Enter`), so the resync must match or the address
                        // index would leak the quarantine class into history.
                        //
                        // A walk over the whole mempool plus a pass over
                        // every subscribed history: the blocking pool's
                        // work, not a runtime worker's.
                        let (index, mempool, chain_state, notify) = (
                            index.clone(),
                            mempool.clone(),
                            chain_state.clone(),
                            notify.as_ref().map(|b| (b.index.clone(), b.registry.clone())),
                        );
                        let resync = tokio::task::spawn_blocking(move || {
                            let snapshot = mempool.get_acting_entries();
                            MempoolAddrIndex::resync_from(
                                &index, &snapshot, &chain_state, &mempool,
                            );
                            // After resync, recompute every active subscriber
                            // so anyone who was waiting on a missed event
                            // converges on the truth.
                            if let Some((addr_index, registry)) = notify {
                                crate::index::address::notifier::recompute_all_active(
                                    &addr_index,
                                    &registry,
                                    &mempool,
                                );
                            }
                        });
                        if let Err(e) = resync.await {
                            tracing::error!(error = %e, "address mempool index resync failed");
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    use std::cell::RefCell;

    use bitcoin::{Amount, OutPoint, ScriptBuf};

    use crate::reorg_readd_fixture::{
        HeldReorg, admit, anyone_can_spend, confirm, mature_chain, spend, spend_to,
    };

    type LookupHook = Box<dyn FnOnce()>;

    thread_local! {
        /// Run once, between [`lookup_prevout`]'s two lookups of the
        /// outpoint it names, on this thread.
        static BETWEEN_LOOKUPS: RefCell<Option<(OutPoint, LookupHook)>> = RefCell::new(None);
    }

    /// The hook [`lookup_prevout`] runs between its lookups of `outpoint`.
    pub(super) fn between_lookups(outpoint: &OutPoint) {
        let hook = BETWEEN_LOOKUPS.with(|h| {
            let mut h = h.borrow_mut();
            if h.as_ref().is_some_and(|(at, _)| at == outpoint) {
                h.take()
            } else {
                None
            }
        });
        if let Some((_, hook)) = hook {
            hook();
        }
    }

    /// Confirm `family`'s parent between the lookups of the child's input.
    fn confirm_parent_mid_lookup(family: &Family) {
        let (cs, parent) = (family.cs.clone(), family.parent.clone());
        let at = OutPoint {
            txid: parent.compute_txid(),
            vout: 0,
        };
        let hook: Box<dyn FnOnce()> = Box::new(move || {
            confirm(&cs, vec![parent]);
        });
        BETWEEN_LOOKUPS.with(|h| *h.borrow_mut() = Some((at, hook)));
    }

    /// A script other than [`anyone_can_spend`], for a child's output, so
    /// that the parent's script is in the child's rows only by its input.
    fn elsewhere() -> ScriptBuf {
        ScriptBuf::new_p2wsh(&ScriptBuf::from_bytes(vec![0x52]).wscript_hash())
    }

    /// A parent spending a mature coin and a child spending the parent, both
    /// admitted, with the spent output values the child's `Enter` carried.
    struct Family {
        cs: Arc<ChainState>,
        mempool: Arc<Mempool>,
        dir: std::path::PathBuf,
        parent: Transaction,
        child: Transaction,
        child_amounts: Arc<[u64]>,
    }

    impl Family {
        /// With the parent confirmed first when `parent_confirmed`.
        fn new(parent_confirmed: bool) -> Self {
            let (cs, mempool, dir, out, coin) = mature_chain();
            let cs = Arc::new(cs);
            let (events, mut rx) = tokio::sync::broadcast::channel(64);
            mempool.set_event_sender(events);
            let parent = spend(coin, out.value - Amount::from_sat(10_000));
            admit(&cs, &mempool, parent.clone());
            if parent_confirmed {
                confirm(&cs, vec![parent.clone()]);
            }
            let child = spend_to(
                OutPoint {
                    txid: parent.compute_txid(),
                    vout: 0,
                },
                parent.output[0].value - Amount::from_sat(10_000),
                elsewhere(),
            );
            admit(&cs, &mempool, child.clone());
            let child_txid = child.compute_txid();
            let mut child_amounts = None;
            while let Ok(event) = rx.try_recv() {
                if let MempoolEvent::Enter {
                    txid, prev_amounts, ..
                } = event
                    && txid == child_txid
                {
                    child_amounts = prev_amounts;
                }
            }
            Self {
                cs,
                mempool,
                dir,
                parent,
                child,
                child_amounts: child_amounts.expect("the child's Enter carries its amounts"),
            }
        }

        /// The child's `Enter`, as the index task takes it.
        fn enter_child(&self, index: &RwLock<MempoolAddrIndex>) {
            index_entered(
                index,
                self.child.compute_txid(),
                Some(&self.child_amounts),
                &self.cs,
                &self.mempool,
            )
            .expect("the child is in the mempool");
        }

        /// The child's spending row is in `index`: the parent's script has
        /// the child, at minus the parent's output.
        fn assert_spending_row(&self, index: &RwLock<MempoolAddrIndex>) {
            let sh = scripthash_of(&anyone_can_spend());
            let child = self.child.compute_txid();
            let idx = index.read();
            assert!(
                idx.entries_for(&sh).contains(&child),
                "the child's spending row is indexed"
            );
            let spent = self.parent.output[0].value.to_sat() as i64;
            assert_eq!(
                idx.by_txid
                    .get(&child)
                    .and_then(|rows| rows.iter().find(|(s, _)| *s == sh)),
                Some(&(sh, -spent)),
                "recorded for its Leave, at the parent's output"
            );
        }
    }

    impl Drop for Family {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The parent confirms between the lookups of the child's input: the
    /// spending row comes from the entry and the event, not the lookups.
    #[test]
    fn an_input_whose_parent_confirms_mid_lookup_is_indexed() {
        let family = Family::new(false);
        confirm_parent_mid_lookup(&family);
        let index = RwLock::new(MempoolAddrIndex::new());
        family.enter_child(&index);
        family.assert_spending_row(&index);
    }

    /// The child's input spends a coin a reorg has disconnected and not yet
    /// returned to the mempool: the spending row is indexed all the same.
    #[test]
    fn an_input_whose_coin_a_reorg_holds_is_indexed() {
        let family = Family::new(true);
        let held = HeldReorg::invalidate_tip(family.cs.clone());
        let parent_out = OutPoint {
            txid: family.parent.compute_txid(),
            vout: 0,
        };
        assert!(family.cs.get_coin(&parent_out).is_none());
        assert!(family.mempool.get(&parent_out.txid).is_none());
        let index = RwLock::new(MempoolAddrIndex::new());
        family.enter_child(&index);
        drop(held);
        family.assert_spending_row(&index);
    }

    /// A lagged resync takes the child's input scripthash from its entry,
    /// and its amount from the parent where it is found first: the mempool.
    #[test]
    fn a_resync_indexes_an_input_whose_parent_confirms_mid_lookup() {
        let family = Family::new(false);
        let snapshot = family.mempool.get_acting_entries();
        confirm_parent_mid_lookup(&family);
        let index = RwLock::new(MempoolAddrIndex::new());
        MempoolAddrIndex::resync_from(&index, &snapshot, &family.cs, &family.mempool);
        family.assert_spending_row(&index);
    }

    /// A lagged resync during a reorg that outlasts its wait takes the
    /// amounts the entries keep (`streamprevoutmeta` `amount`, the default)
    /// rather than counting a disconnected parent's output at 0.
    #[test]
    fn a_resync_past_a_reorgs_wait_takes_the_entries_amounts() {
        let family = Family::new(true);
        let held = HeldReorg::invalidate_tip(family.cs.clone());
        let snapshot = family.mempool.get_acting_entries();
        assert!(!snapshot[0].1.prev_amounts.is_empty(), "kept by default");
        let index = RwLock::new(MempoolAddrIndex::new());
        MempoolAddrIndex::resync_from(&index, &snapshot, &family.cs, &family.mempool);
        drop(held);
        family.assert_spending_row(&index);
    }

    /// A lagged resync during a reorg waits for the reorg to return its
    /// spends to the mempool, and then finds the child's parent there.
    #[test]
    fn a_resync_waits_out_a_reorgs_mempool_readd() {
        let family = Family::new(true);
        let held = HeldReorg::invalidate_tip(family.cs.clone());
        let snapshot = family.mempool.get_acting_entries();
        assert_eq!(snapshot.len(), 1, "the child alone, until the re-add");
        let index = Arc::new(RwLock::new(MempoolAddrIndex::new()));
        let resync = {
            let (index, cs, mempool) = (index.clone(), family.cs.clone(), family.mempool.clone());
            std::thread::spawn(move || {
                MempoolAddrIndex::resync_from(&index, &snapshot, &cs, &mempool);
            })
        };
        held.release_once_awaited();
        resync.join().unwrap();
        assert!(family.mempool.get(&family.parent.compute_txid()).is_some());
        family.assert_spending_row(&index);
    }

    fn fixture_txid(byte: u8) -> Txid {
        Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array([byte; 32]))
    }

    #[test]
    fn test_address_index_mempool_add_then_query() {
        let mut idx = MempoolAddrIndex::new();
        let sh = [0xab; 32];
        let txid = fixture_txid(1);
        idx.add_tx(txid, &[(sh, 1000)], &[]);

        assert_eq!(idx.entries_for(&sh), vec![txid]);
        assert_eq!(idx.delta(&sh), 1000);
    }

    #[test]
    fn test_address_index_mempool_add_funding_and_spending() {
        let mut idx = MempoolAddrIndex::new();
        let sh = [0xcd; 32];
        let txid = fixture_txid(2);
        // Tx funds 2000 to sh and consumes 500 from sh — net +1500.
        idx.add_tx(txid, &[(sh, 2000)], &[(sh, 500)]);

        assert_eq!(idx.entries_for(&sh), vec![txid]);
        assert_eq!(idx.delta(&sh), 1500);
    }

    #[test]
    fn test_address_index_mempool_remove() {
        let mut idx = MempoolAddrIndex::new();
        let sh = [0x11; 32];
        let txid = fixture_txid(3);
        idx.add_tx(txid, &[(sh, 5000)], &[]);
        idx.remove_tx(&txid);

        assert!(idx.entries_for(&sh).is_empty());
        // Per-tx delta tracking: the delta drops back to zero exactly,
        // and the now-empty entry is removed.
        assert_eq!(idx.delta(&sh), 0);
        let (n_sh, n_tx) = idx.debug_state();
        assert_eq!(n_sh, 0);
        assert_eq!(n_tx, 0);
    }

    #[test]
    fn test_address_index_mempool_remove_one_of_two_preserves_other_delta() {
        // Two mempool txs both fund the same scripthash. Removing one
        // must leave the other's delta intact — a fix for the prior
        // wholesale `delta_sat.remove` behavior.
        let mut idx = MempoolAddrIndex::new();
        let sh = [0xee; 32];
        let txid_a = fixture_txid(10);
        let txid_b = fixture_txid(11);

        idx.add_tx(txid_a, &[(sh, 1000)], &[]);
        idx.add_tx(txid_b, &[(sh, 2500)], &[]);
        assert_eq!(idx.delta(&sh), 3500);

        idx.remove_tx(&txid_a);
        assert_eq!(
            idx.delta(&sh),
            2500,
            "removing one tx must subtract only its delta"
        );
        assert_eq!(idx.entries_for(&sh), vec![txid_b]);

        idx.remove_tx(&txid_b);
        assert_eq!(idx.delta(&sh), 0);
        let (n_sh, _) = idx.debug_state();
        assert_eq!(n_sh, 0);
    }

    #[test]
    fn test_address_index_mempool_self_funding_and_spending_net_delta() {
        // A single tx that funds and spends the same scripthash should
        // contribute exactly its net delta on add and remove cleanly.
        let mut idx = MempoolAddrIndex::new();
        let sh = [0xff; 32];
        let txid = fixture_txid(12);
        idx.add_tx(txid, &[(sh, 800)], &[(sh, 300)]);
        assert_eq!(idx.delta(&sh), 500);

        idx.remove_tx(&txid);
        assert_eq!(idx.delta(&sh), 0);
        let (n_sh, n_tx) = idx.debug_state();
        assert_eq!(n_sh, 0);
        assert_eq!(n_tx, 0);
    }

    #[test]
    fn test_address_index_mempool_idempotent_re_add() {
        let mut idx = MempoolAddrIndex::new();
        let sh = [0x22; 32];
        let txid = fixture_txid(4);
        idx.add_tx(txid, &[(sh, 1000)], &[]);
        idx.add_tx(txid, &[(sh, 1000)], &[]); // duplicate Enter (e.g. lagged resync)

        // Still one entry, delta unchanged.
        assert_eq!(idx.entries_for(&sh).len(), 1);
        assert_eq!(idx.delta(&sh), 1000);
    }

    #[test]
    fn test_address_index_mempool_unrelated_scripthash_not_touched() {
        let mut idx = MempoolAddrIndex::new();
        let sh_a = [0x33; 32];
        let sh_b = [0x44; 32];
        let txid = fixture_txid(5);
        idx.add_tx(txid, &[(sh_a, 1000)], &[]);

        assert_eq!(idx.entries_for(&sh_a).len(), 1);
        assert!(idx.entries_for(&sh_b).is_empty());
        assert_eq!(idx.delta(&sh_b), 0);
    }
}
