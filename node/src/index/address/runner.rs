//! Two-pass deferred-backfill runner.
//!
//! Walks every block from genesis to a snapshot height taken at task
//! start, populating the `addr_funding` (pass 1) and `addr_spending`
//! (pass 2) CFs without re-reading flat-file undo data. Pass 1 also
//! materializes a temporary `(outpoint -> scripthash)` CF
//! (`addr_backfill_outpoint_to_scripthash`) that pass 2 consults to
//! resolve each input's scripthash.
//!
//! The supervisor in `main.rs` owns serialization (one runner at a
//! time) and crash-recovery: on startup if `cursor.state == Running`
//! the runner is respawned at `cursor_height + 1` of the current pass.
//! `Paused` is sticky across restart — the supervisor will not
//! auto-respawn until the operator calls `resumeindex`.
//!
//! ## Active-chain selection and reorg safety
//!
//! At `start()` time the runner records the chain tip hash as
//! `snapshot_tip_hash` in the persisted cursor and walks back via
//! `prev_blockhash` to build a `Vec<BlockHash>` indexed by height.
//! All subsequent block reads use that vector — *not* the live height
//! index, which can transiently point at header-only blocks for
//! heights past the tip after a reorg.
//!
//! Before each batch we check that the live height index still has
//! `snapshot_tip_hash` at `snapshot_height`. If a reorg invalidated
//! the anchor, the runner aborts with `ReorgInvalidated → Failed`
//! rather than committing rows for blocks no longer on the active
//! chain. The operator restarts via `backfillindex address`, which
//! captures a fresh snapshot.
//!
//! ## Write durability
//!
//! Backfill writes go through `Store::write_batch_mode(WriteMode::Normal)`
//! explicitly so cursor + row + temp-CF advances stay durable even
//! when the chain is in `BulkLoad` (WAL-disabled) mode for IBD.
//!
//! ## Concurrency with live `connect_block`
//!
//! - Backfill writes addr-CF rows for heights ≤ snapshot
//! - Live writes addr-CF rows for heights > snapshot
//! - Disjoint height prefixes → no key collisions; an exact-key
//!   duplicate via reorg-disconnect→reconnect at h ≤ snapshot is
//!   caught by the per-batch reorg check above and aborts the run.
//! - Each batch's anchor check and its write run together under the
//!   chain's `accept_lock`, which every reorg holds for its whole length,
//!   so a write never lands for a block a reorg has just disconnected.
//! - After a reorg aborts a run, `cleanup_stale_rows_after_reorg` removes
//!   only rows no active block owns; the live path already replaced the
//!   rest.

use std::sync::Arc;
use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, OutPoint};

use crate::chain::state::ChainState;
use crate::index::address::backfill::{BackfillError, BackfillHandle};
use crate::index::address::config::AddressIndexConfig;
use crate::index::address::cursor::BackfillState;
use crate::index::address::keys::{
    AddrFundingKeyV3, AddrFundingRowV3, AddrSpendingKeyV3, AddrSpendingRowV3, scripthash_of,
};
use crate::storage::opreturn_strip::StoredBlock;
use crate::storage::{BackfillCursorWrite, Store, StoreBatch, WriteMode};

/// Inter-task command from RPC handlers to the supervisor.
#[derive(Debug)]
pub enum BackfillCommand {
    /// Operator invoked `backfillindex address`. Supervisor spawns a
    /// fresh runner unless one is already in flight.
    Start,
}

/// Pre-flight: refuse to start a backfill if free disk is below this
/// threshold. Two-pass mode allocates the temp CF (~56 GB peak on
/// mainnet) plus headroom for live IBD continuation and compaction.
pub const PREFLIGHT_REQUIRED_FREE_BYTES: u64 = 80 * 1_073_741_824;

/// Periodic durable-flush cadence. Mirrors the IBD connect loop's
/// 1000-block durable checkpoint so backfill cursor + addr-CF +
/// temp-CF advances are bounded on disk even when the chain is in
/// `BulkLoad` (WAL-disabled) mode for IBD. See review finding #8.
const DURABLE_FLUSH_EVERY_N_BLOCKS: u32 = 1000;

/// In-memory snapshot of the active chain at runner start time.
/// `hashes[h]` is the active-chain block hash at height `h`. Indexed
/// 0..=snapshot_height inclusive.
struct ActiveChainSnapshot {
    hashes: Vec<BlockHash>,
}

impl ActiveChainSnapshot {
    fn snapshot_height(&self) -> u32 {
        // hashes is non-empty post-construction; height 0 = genesis only.
        (self.hashes.len() - 1) as u32
    }

    fn anchor_hash(&self) -> BlockHash {
        self.hashes[self.snapshot_height() as usize]
    }
}

/// The address-index keys the live connect path wrote for a run of active
/// blocks, derived the way `connect_block` derives them.
#[derive(Default)]
struct LiveKeys {
    funding: std::collections::HashSet<AddrFundingKeyV3>,
    spending: std::collections::HashSet<AddrSpendingKeyV3>,
    spent: std::collections::HashSet<(u64, u32)>,
}

impl LiveKeys {
    /// Keys of the active blocks at heights `from..` (`live_hashes` is the
    /// active chain by height). `None` when a block, its undo data or its
    /// ordinal base cannot be read.
    fn collect(chain: &ChainState, live_hashes: &[BlockHash], from: u32) -> Option<Self> {
        let store = chain.store_ref();
        let mut keys = Self::default();
        for &hash in live_hashes.iter().skip(from as usize) {
            // The stored form: an OP_RETURN-stripped block's outputs keep their
            // `0x6a` first byte, so they are skipped as unspendable exactly as
            // the originals were.
            let block = chain.get_stored_block(&hash)?.block;
            let undo = store.get_undo(&hash)?;
            let first_txseq = store.get_cumulative_tx_count(&block.header.prev_blockhash)?;
            let mut undo_cursor = 0usize;
            for (tx_idx, tx) in block.txdata.iter().enumerate() {
                let txseq = first_txseq + tx_idx as u64;
                for (vout, output) in tx.output.iter().enumerate() {
                    // As `connect_block`: unspendable outputs are not indexed.
                    if crate::chain::connect::is_unspendable(&output.script_pubkey) {
                        continue;
                    }
                    keys.funding.insert(AddrFundingKeyV3 {
                        scripthash: scripthash_of(&output.script_pubkey),
                        txseq,
                        vout: vout as u32,
                    });
                }
                if tx.is_coinbase() {
                    continue;
                }
                for (vin, input) in tx.input.iter().enumerate() {
                    let coin = undo.spent_coins.get(undo_cursor)?;
                    undo_cursor += 1;
                    keys.spending.insert(AddrSpendingKeyV3 {
                        scripthash: scripthash_of(&coin.script_pubkey),
                        txseq,
                        vin: vin as u32,
                    });
                    let funding_txseq = if coin.txseq != node_index::TXSEQ_UNKNOWN {
                        Some(coin.txseq)
                    } else {
                        store.get_tx_seq(&input.previous_output.txid)
                    };
                    if let Some(funding_txseq) = funding_txseq {
                        keys.spent
                            .insert((funding_txseq, input.previous_output.vout));
                    }
                }
            }
        }
        Some(keys)
    }
}

/// Drives a single backfill run end-to-end. One runner per
/// `BackfillCommand::Start`; the supervisor enforces "at most one".
pub struct BackfillRunner {
    pub handle: Arc<BackfillHandle>,
    pub chain: Arc<ChainState>,
    pub cfg: AddressIndexConfig,
    pub shutdown: tokio::sync::watch::Receiver<bool>,
}

impl BackfillRunner {
    /// Current progress over the two-pass walk, as the ETA's rate meter
    /// measures it.
    fn progress_ratio(&self) -> f64 {
        self.handle.cursor().progress_ratio()
    }

    /// Run to completion (or pause/cancel/shutdown). Synchronous;
    /// callers should `tokio::task::spawn_blocking` this.
    ///
    /// The RPC handler (or the supervisor on auto-resume) is
    /// responsible for synchronously transitioning the cursor to
    /// `Running` and creating the temp CF *before* spawning a runner.
    /// The runner refuses any other entry state — that lets duplicate
    /// `backfillindex` calls be rejected atomically at the RPC layer
    /// rather than racing inside the supervisor.
    pub fn run(self) -> Result<(), BackfillError> {
        // Refuse to run when the address index is turned off. Without
        // this guard, an auto-resume after `--addressindex=0` would
        // advance the cursor to Completed without writing rows, and a
        // later re-enable would silently leave gaps in history. See
        // review finding #4.
        if !self.cfg.enabled {
            return Err(BackfillError::AddressIndexDisabled);
        }

        // Defensive: the supervisor should only spawn us for active
        // backfill states (Running or Paused). Fresh starts go through
        // RPC and persist Running; auto-resume on startup fires for
        // Running or Paused. Paused is allowed so a sticky-paused
        // cursor across restart has a live runner to observe
        // `resumeindex`/`cancelindex` — the check_pause_loop below
        // will wait at the entry point until the operator hits resume.
        let cur = self.handle.cursor();
        if !matches!(cur.state, BackfillState::Running | BackfillState::Paused) {
            return Err(BackfillError::Chain(format!(
                "runner spawned with unexpected state {} (expected Running or Paused)",
                cur.state.label()
            )));
        }

        // The cursor, persisted Running or Paused, already holds this run's
        // prune lock; refuse a run whose blocks went before it did (#1432).
        self.chain
            .check_backfill_not_pruned(crate::chain::state::PRUNE_LOCK_ADDRESS)
            .map_err(BackfillError::Chain)?;

        // Verify the temp CF exists (created by the RPC handler) and
        // build the active-chain snapshot from the persisted anchor.
        // A reorg that invalidated the anchor between RPC dispatch and
        // runner start surfaces as ReorgInvalidated → Failed.
        let snapshot = self.acquire_snapshot()?;

        // Anchor the ETA's rate meter here — the moment this process
        // starts walking — rather than at `start()` time. Held across
        // both passes so every exit path clears it (#546).
        let _stint = self.handle.begin_stint(self.progress_ratio());

        // Pass 1: funding rows + temp CF. Resume from cursor_height
        // when picking up after pause/crash.
        let cur = self.handle.cursor();
        if cur.pass <= 1 {
            self.run_pass_1(&snapshot, cur.cursor_height)?;
            self.handle
                .advance_to_pass_2(self.chain.store_ref().as_ref())?;
        }

        // Pass 2: spending rows via temp-CF lookup.
        let cur = self.handle.cursor();
        let resume_from = if cur.pass == 2 { cur.cursor_height } else { 0 };
        self.run_pass_2(&snapshot, resume_from)?;

        // Mark Completed before dropping the temp CF so a crash between
        // these two steps replays the drop on next start (idempotent).
        self.handle
            .mark_completed(self.chain.store_ref().as_ref())?;
        self.chain.store_ref().drop_backfill_temp_cf()?;
        tracing::info!(
            snapshot_height = snapshot.snapshot_height(),
            "addr-index backfill: completed"
        );
        Ok(())
    }

    /// Read the persisted anchor (`snapshot_tip_hash`,
    /// `snapshot_height`), verify it's still on the active chain, and
    /// walk back from there to build the in-memory hash vector.
    /// Called both on fresh-start (RPC just persisted the anchor) and
    /// on resume.
    fn acquire_snapshot(&self) -> Result<ActiveChainSnapshot, BackfillError> {
        if !self.chain.store_ref().backfill_temp_cf_exists() {
            return Err(BackfillError::Chain(
                "backfill temp CF is missing — \
                 run cancelindex address to clear stale state and retry"
                    .into(),
            ));
        }
        let cur = self.handle.cursor();
        let anchor_hash = BlockHash::from_byte_array(cur.snapshot_tip_hash);
        self.verify_anchor_active(cur.snapshot_height, anchor_hash)?;
        self.walk_back(cur.snapshot_height, anchor_hash)
    }

    /// Walk back from `(anchor_height, anchor_hash)` to genesis using
    /// `prev_blockhash`, building a per-height hash vector.
    fn walk_back(
        &self,
        anchor_height: u32,
        anchor_hash: BlockHash,
    ) -> Result<ActiveChainSnapshot, BackfillError> {
        let mut hashes = vec![BlockHash::all_zeros(); (anchor_height + 1) as usize];
        let mut h = anchor_height;
        let mut current = anchor_hash;
        loop {
            hashes[h as usize] = current;
            if h == 0 {
                break;
            }
            let entry = self
                .chain
                .store_ref()
                .get_block_index(&current)
                .ok_or_else(|| {
                    BackfillError::Chain(format!(
                        "snapshot walk: missing block index entry for {} at height {}",
                        current, h
                    ))
                })?;
            current = entry.header.prev_blockhash;
            h -= 1;
        }
        Ok(ActiveChainSnapshot { hashes })
    }

    /// Cheap reorg check: confirm the live active-chain block at
    /// `snapshot_height` is still our anchor hash. The verification
    /// walks back from the current chain tip via `prev_blockhash` so
    /// it consults only active-chain ancestry, not the height-index
    /// (which can transiently point at header-only or stored
    /// side-chain blocks). See review-2 finding #2.
    fn verify_anchor_active(
        &self,
        snapshot_height: u32,
        anchor_hash: BlockHash,
    ) -> Result<(), BackfillError> {
        // Atomic read of (tip_hash, tip_height). Two separate
        // `tip_hash()`/`tip_height()` calls would race against live
        // chain extension and produce false reorg diagnostics
        // (review-3 finding #1).
        let (tip_hash, tip_height) = self.chain.tip_snapshot();
        if tip_height < snapshot_height {
            return Err(BackfillError::ReorgInvalidated {
                height: snapshot_height,
                detail: format!(
                    "tip dropped below snapshot height (tip {} < snapshot {})",
                    tip_height, snapshot_height
                ),
            });
        }
        // Walk back tip_height -> snapshot_height via prev_blockhash.
        // For mainnet at steady state this is 0 hops; during normal
        // tip-extension it's a small constant.
        let mut current = tip_hash;
        let mut h = tip_height;
        while h > snapshot_height {
            let entry = self
                .chain
                .store_ref()
                .get_block_index(&current)
                .ok_or_else(|| BackfillError::ReorgInvalidated {
                    height: snapshot_height,
                    detail: format!(
                        "missing block-index entry walking back from tip {}",
                        current
                    ),
                })?;
            current = entry.header.prev_blockhash;
            h -= 1;
        }
        if current != anchor_hash {
            return Err(BackfillError::ReorgInvalidated {
                height: snapshot_height,
                detail: format!(
                    "anchor {} no longer on active chain at height {} (live: {})",
                    anchor_hash, snapshot_height, current
                ),
            });
        }
        Ok(())
    }

    /// Write `batch` only if `anchor` is still the active block at
    /// `anchor_height`, checking and writing under `accept_lock`. A reorg
    /// holds that lock for its whole length, so it cannot land between the
    /// check and the write: rows are never written for a block a reorg has
    /// just disconnected (whose rows the disconnect has already removed).
    fn write_if_anchor_active(
        &self,
        anchor_height: u32,
        anchor: BlockHash,
        batch: StoreBatch,
    ) -> Result<(), BackfillError> {
        self.chain.with_accept_lock(|| {
            self.verify_anchor_active(anchor_height, anchor)?;
            self.chain
                .store_ref()
                .write_batch_mode(batch, WriteMode::Normal)?;
            Ok(())
        })
    }

    /// Walk the OLD snapshot (rebuilt from `cursor.snapshot_tip_hash`)
    /// for the heights backfill has already touched, find divergences
    /// against the live active chain, and emit row removes for any
    /// OLD blocks that are no longer active. Called by the supervisor
    /// before persisting `Failed` after a `ReorgInvalidated` error.
    /// Bounded work: reads only divergent blocks (typically <10 for a
    /// normal reorg).
    ///
    /// It never removes a key the active chain owns. A replacement block on
    /// the same parent numbers its transactions from the same ordinal, so a
    /// transaction re-mined at the same position, or any output paying the
    /// same script at the same position, has exactly the key the displaced
    /// block's row had; by now the reorg's disconnect has removed the
    /// displaced rows and its connect has written the replacement's under
    /// those keys. What is left to remove is what only a backfill wrote and
    /// no live block owns (for example the rows an older pass 1 wrote for
    /// unspendable outputs, which the live path does not index). Runs under
    /// `accept_lock` so the active chain cannot move while it decides.
    pub fn cleanup_stale_rows_after_reorg(
        chain: &ChainState,
        handle: &BackfillHandle,
    ) -> Result<(), BackfillError> {
        chain.with_accept_lock(|| Self::cleanup_stale_rows_locked(chain, handle))
    }

    fn cleanup_stale_rows_locked(
        chain: &ChainState,
        handle: &BackfillHandle,
    ) -> Result<(), BackfillError> {
        let cur = handle.cursor();
        if cur.snapshot_height == 0 {
            return Ok(());
        }
        let old_anchor = BlockHash::from_byte_array(cur.snapshot_tip_hash);
        // Rebuild OLD snapshot. Parent walks via the persisted block
        // index, which retains side-chain entries — they aren't
        // unlinked when the active chain reorgs.
        let mut old_hashes = vec![BlockHash::all_zeros(); (cur.snapshot_height + 1) as usize];
        {
            let mut h = cur.snapshot_height;
            let mut current = old_anchor;
            loop {
                old_hashes[h as usize] = current;
                if h == 0 {
                    break;
                }
                let entry = chain.store_ref().get_block_index(&current).ok_or_else(|| {
                    BackfillError::Chain(format!(
                        "reorg cleanup: missing block index for {} at height {}",
                        current, h
                    ))
                })?;
                current = entry.header.prev_blockhash;
                h -= 1;
            }
        }
        let old_snapshot = ActiveChainSnapshot { hashes: old_hashes };

        // Build the LIVE active-chain hash vector by walking back from
        // the current tip. We must not use get_block_hash_by_height
        // here — that's not an active-chain oracle (header/store
        // paths can pollute it with side-chain entries). Review-3 #2.
        let (live_tip_hash, live_tip_height) = chain.tip_snapshot();
        let live_hashes_len = (live_tip_height as usize + 1).max(1);
        let mut live_hashes = vec![BlockHash::all_zeros(); live_hashes_len];
        {
            let mut h = live_tip_height;
            let mut current = live_tip_hash;
            loop {
                live_hashes[h as usize] = current;
                if h == 0 {
                    break;
                }
                let entry = chain.store_ref().get_block_index(&current).ok_or_else(|| {
                    BackfillError::Chain(format!(
                        "reorg cleanup: missing block index walking live tip back at height {}",
                        h
                    ))
                })?;
                current = entry.header.prev_blockhash;
                h -= 1;
            }
        }

        // Determine which heights backfill has already written to:
        //   pass 1: funding rows for 1..=cursor_height
        //   pass 2: ALL funding rows (1..=snapshot_height) plus
        //           spending rows for 1..=cursor_height
        let funding_high = if cur.pass >= 2 {
            cur.snapshot_height
        } else {
            cur.cursor_height
        };
        let spending_high = if cur.pass >= 2 { cur.cursor_height } else { 0 };

        // The keys the active chain owns from the first divergent height up:
        // exactly the rows the live connect path wrote for those blocks.
        let first_divergent = (1..=funding_high)
            .find(|h| live_hashes.get(*h as usize) != Some(&old_snapshot.hashes[*h as usize]));
        let live = match first_divergent {
            None => LiveKeys::default(),
            Some(d) => match LiveKeys::collect(chain, &live_hashes, d) {
                Some(keys) => keys,
                None => {
                    // Without them a remove could hit a live row. Leaving a
                    // stale row is the lesser harm: the run is marked
                    // Failed, the indexes stop serving, and the next
                    // backfill rewrites what it covers.
                    tracing::warn!(
                        from_height = d,
                        "addr-index reorg cleanup: cannot read the active chain's blocks \
                         above the fork; removing nothing"
                    );
                    return Ok(());
                }
            },
        };

        let mut total_funding_removes = 0u64;
        let mut total_spending_removes = 0u64;

        // We commit removes in per-block batches. RocksDB write
        // amplification is fine because cleanup is bounded.
        for h in 1..=funding_high {
            let old_hash = old_snapshot.hashes[h as usize];
            // Active-chain hash at h: from the live walk-back vector,
            // not the height index. Heights past the live tip are
            // implicitly non-active.
            let live_hash = live_hashes.get(h as usize).copied();
            if live_hash == Some(old_hash) {
                // OLD block at this height is still active — its rows
                // are valid for the new chain too. Skip.
                continue;
            }
            // OLD block is no longer active. Emit removes.
            // Rows are named by ordinal and scripthash, never by txid, so an
            // OP_RETURN-stripped block's filled form names them correctly:
            // only unspendable outputs differ, and those have no rows.
            let old_block = match chain.get_stored_block(&old_hash) {
                Some(b) => b.block,
                None => {
                    // Pruned or missing; we wrote rows but can't read
                    // the block to derive scripthashes. Best effort:
                    // log and continue; operators can re-run backfill
                    // post-cleanup which will overwrite/re-add as
                    // needed for the new active chain.
                    tracing::warn!(
                        height = h,
                        old_hash = %old_hash,
                        "addr-index reorg cleanup: missing block data; skipping height"
                    );
                    continue;
                }
            };
            // The ordinal base of the block being cleaned up. `chain_tx`
            // is hash-keyed, so the *old* block's own row is still on
            // disk after the reorg and still describes the numbering the
            // rows were written under — which is the numbering they have
            // to be removed under.
            let old_first_txseq = match chain
                .store_ref()
                .get_cumulative_tx_count(&old_block.header.prev_blockhash)
            {
                Some(v) => v,
                None => {
                    tracing::warn!(
                        height = h,
                        old_hash = %old_hash,
                        "addr-index reorg cleanup: no cumulative transaction count for \
                         the displaced block's parent, so its rows cannot be named; \
                         skipping height"
                    );
                    continue;
                }
            };
            let mut batch = StoreBatch::default();
            for (tx_idx, tx) in old_block.txdata.iter().enumerate() {
                let txseq = old_first_txseq + tx_idx as u64;
                for (vout, output) in tx.output.iter().enumerate() {
                    let key = AddrFundingKeyV3 {
                        scripthash: scripthash_of(&output.script_pubkey),
                        txseq,
                        vout: vout as u32,
                    };
                    if live.funding.contains(&key) {
                        continue;
                    }
                    batch.addr_funding_removes.push(key);
                    total_funding_removes += 1;
                }
                if h <= spending_high && !tx.is_coinbase() {
                    for (vin, input) in tx.input.iter().enumerate() {
                        let prev = input.previous_output;
                        // Both removes now need the temp CF: the
                        // address-index remove needs the scripthash and
                        // the spend remove needs the funding ordinal,
                        // and both are in the one value.
                        //
                        // A miss therefore skips both, where the
                        // outpoint-keyed remove used to be emitted
                        // unconditionally (review M7). That is not a
                        // regression: a temp-CF miss means pass 1 never
                        // recorded this output, so pass 2 never wrote
                        // either row for it, and there is nothing to
                        // remove. An unconditional remove against an
                        // ordinal this code cannot know would name some
                        // other transaction's output.
                        let (sh, funding_txseq) =
                            match chain.store_ref().lookup_backfill_temp(&prev) {
                                Ok(Some(v)) => v,
                                Ok(None) | Err(_) => continue,
                            };
                        if !live.spent.contains(&(funding_txseq, prev.vout)) {
                            batch.spent_removes.push((funding_txseq, prev.vout));
                        }
                        let key = AddrSpendingKeyV3 {
                            scripthash: sh,
                            txseq,
                            vin: vin as u32,
                        };
                        if !live.spending.contains(&key) {
                            batch.addr_spending_removes.push(key);
                            total_spending_removes += 1;
                        }
                    }
                }
            }
            chain
                .store_ref()
                .write_batch_mode(batch, WriteMode::Normal)?;
        }
        if total_funding_removes > 0 || total_spending_removes > 0 {
            tracing::info!(
                funding = total_funding_removes,
                spending = total_spending_removes,
                "addr-index reorg cleanup: removed stale rows for divergent OLD blocks"
            );
            chain.store_ref().flush_durable()?;
        }
        Ok(())
    }

    fn read_via_snapshot(
        &self,
        snapshot: &ActiveChainSnapshot,
        h: u32,
    ) -> Result<StoredBlock, BackfillError> {
        let hash = *snapshot.hashes.get(h as usize).ok_or_else(|| {
            BackfillError::Chain(format!(
                "snapshot index out of range: h={} (snapshot_height={})",
                h,
                snapshot.snapshot_height()
            ))
        })?;
        self.chain.get_stored_block(&hash).ok_or_else(|| {
            BackfillError::Chain(format!(
                "missing block data for {} at height {} (pruned or corrupt?)",
                hash, h
            ))
        })
    }

    fn run_pass_1(
        &self,
        snapshot: &ActiveChainSnapshot,
        resume_from: u32,
    ) -> Result<(), BackfillError> {
        let snapshot_height = snapshot.snapshot_height();
        let anchor = snapshot.anchor_hash();
        let started_at_unix = self.handle.cursor().started_at_unix;
        let debug_delay = debug_delay_ms();

        // Genesis. Pass 1 starts at height 1 because live indexing skips
        // the genesis coinbase's outputs (unspendable, never in the UTXO
        // set — review-2 finding #7), but the genesis coinbase still
        // holds ordinal 0 and every ordinal after it is offset from
        // that. A node enabling `-addressindex` on a datadir that ran
        // with both transaction-index consumers off has no ordinal rows
        // at all, so pass 1 writes them — and it has to start where the
        // numbering starts.
        if resume_from == 0
            && let Some(block) = self.chain.get_block(&snapshot.hashes[0])
            && let Some(coinbase) = block.txdata.first()
        {
            let txid = coinbase.compute_txid();
            let mut batch = StoreBatch::default();
            batch.tx_loc_puts.push((txid, 0));
            batch.txseq_txid_puts.push((0, txid));
            batch.txseq_block_puts.push((0, 0));
            self.chain
                .store_ref()
                .write_batch_mode(batch, WriteMode::Normal)?;
        }

        // Loop starts at height 1 (resume_from is 0 on a fresh start),
        // matching connect.rs's "skip genesis coinbase" semantics:
        // height 0 only contains the genesis coinbase, which live
        // indexing skips. See review-2 finding #7.
        for h in (resume_from + 1)..=snapshot_height {
            self.check_pause_loop()?;
            // Reorg detection (cheap O(1) point lookup). Catches
            // reorgs that happened since the last batch.
            self.verify_anchor_active(snapshot_height, anchor)?;
            if debug_delay > 0 {
                std::thread::sleep(Duration::from_millis(debug_delay));
            }

            let block = self.read_via_snapshot(snapshot, h)?;

            // The ordinal this block's transactions are numbered from.
            // `chain_tx` is hash-keyed and written by `connect_block`
            // for every block on the active chain, so the snapshot's own
            // parent hash is the right key; the anchor checks around
            // this write are what catch a reorg underneath it.
            //
            // Without it the ordinal rows cannot be placed, so a gap is
            // a hard failure rather than a skipped block: a mis-numbered
            // row is worse than no row, because nothing downstream can
            // tell it apart from a correct one.
            let first_txseq = self
                .chain
                .store_ref()
                .get_cumulative_tx_count(&snapshot.hashes[(h - 1) as usize])
                .ok_or(BackfillError::ChainTxGap { height: h })?;

            let mut batch = StoreBatch::default();
            for (tx_idx, tx) in block.block.txdata.iter().enumerate() {
                // The stored txid: an OP_RETURN-stripped transaction's is in
                // its strip record, and its filled bytes hash to something
                // else.
                let txid = block.txid(tx_idx);
                // Ordinal rows. Idempotent on a resumed pass: the same
                // block yields the same ordinals, so a rewrite lands on
                // identical values.
                let txseq = first_txseq + tx_idx as u64;
                batch.tx_loc_puts.push((txid, txseq));
                batch.txseq_txid_puts.push((txseq, txid));
                for (vout, output) in tx.output.iter().enumerate() {
                    // As `connect_block`: unspendable outputs are not
                    // indexed, and no input can spend one, so pass 2 never
                    // needs its lookup row either.
                    if crate::chain::connect::is_unspendable(&output.script_pubkey) {
                        continue;
                    }
                    let sh = scripthash_of(&output.script_pubkey);
                    batch.addr_funding_puts.push(AddrFundingRowV3 {
                        scripthash: sh,
                        txseq,
                        vout: vout as u32,
                        amount_sat: output.value.to_sat(),
                    });
                    batch.addr_backfill_temp_puts.push((
                        OutPoint {
                            txid,
                            vout: vout as u32,
                        },
                        sh,
                        txseq,
                    ));
                }
            }
            batch.txseq_block_puts.push((first_txseq, h));
            batch.backfill_cursor_advance = Some(BackfillCursorWrite {
                state: BackfillState::Running,
                pass: 1,
                cursor_height: h,
                snapshot_height,
                started_at_unix,
                snapshot_tip_hash: [0u8; 32], // anchor unchanged; skip write
            });
            // Force WriteMode::Normal so cursor + row + temp-CF
            // advances are durable even when the chain is in BulkLoad
            // (WAL-disabled) mode for IBD. See review finding #8.
            self.write_if_anchor_active(snapshot_height, anchor, batch)?;

            let mut cur = self.handle.cursor();
            cur.cursor_height = h;
            cur.pass = 1;
            cur.snapshot_height = snapshot_height;
            self.handle.set_cursor(cur);

            // Post-write anchor check. Catches a reorg that landed
            // AFTER the pre-write check but BEFORE this write — those
            // rows are now stale. Returning ReorgInvalidated lets the
            // supervisor's cleanup walk remove them. This is what
            // makes the final batch in each pass reorg-safe (there's
            // no next iteration to catch it). Review-3 finding #3.
            self.verify_anchor_active(snapshot_height, anchor)?;

            if h.is_multiple_of(DURABLE_FLUSH_EVERY_N_BLOCKS) {
                tracing::info!(
                    pass = 1,
                    h,
                    snapshot_height,
                    "addr-index backfill: pass 1 progress"
                );
                // Bound the WAL-replay window even when the chain is
                // in BulkLoad mode. flush_durable() blocks until the
                // memtable hits SST, so cursor + rows up to here are
                // truly persistent on a kill -9 thereafter.
                if let Err(e) = self.chain.store_ref().flush_durable() {
                    tracing::warn!(error = %e, "addr-index backfill: periodic flush_durable failed");
                }
            }
        }
        Ok(())
    }

    fn run_pass_2(
        &self,
        snapshot: &ActiveChainSnapshot,
        resume_from: u32,
    ) -> Result<(), BackfillError> {
        let snapshot_height = snapshot.snapshot_height();
        let anchor = snapshot.anchor_hash();
        let started_at_unix = self.handle.cursor().started_at_unix;
        let debug_delay = debug_delay_ms();

        for h in (resume_from + 1)..=snapshot_height {
            self.check_pause_loop()?;
            self.verify_anchor_active(snapshot_height, anchor)?;
            if debug_delay > 0 {
                std::thread::sleep(Duration::from_millis(debug_delay));
            }

            let block = self.read_via_snapshot(snapshot, h)?.block;

            // This block's ordinal base, for the spending end of each
            // `spent` row. Same source and same failure mode as pass 1.
            let spending_first_txseq = self
                .chain
                .store_ref()
                .get_cumulative_tx_count(&snapshot.hashes[(h - 1) as usize])
                .ok_or(BackfillError::ChainTxGap { height: h })?;

            let mut batch = StoreBatch::default();
            for (tx_idx, tx) in block.txdata.iter().enumerate() {
                if tx.is_coinbase() {
                    continue;
                }
                for (vin, input) in tx.input.iter().enumerate() {
                    let prev = input.previous_output;
                    let (sh, funding_txseq) = self
                        .chain
                        .store_ref()
                        .lookup_backfill_temp(&prev)?
                        .ok_or(BackfillError::TempCfMiss(prev))?;
                    batch.addr_spending_puts.push(AddrSpendingRowV3 {
                        scripthash: sh,
                        txseq: spending_first_txseq + tx_idx as u64,
                        vin: vin as u32,
                        funding_txseq,
                        funding_vout: prev.vout,
                    });
                    // The spend index rides the same pass-2 walk: one row
                    // per consumed UTXO, written atomically with the
                    // address-index spending row. Both ends are named by
                    // ordinal — the funding end from the temp CF, the
                    // spending end from this block's own numbering.
                    batch.spent_puts.push(node_index::SpentRow {
                        funding_txseq,
                        vout: prev.vout,
                        spending_txseq: spending_first_txseq + tx_idx as u64,
                        vin: vin as u32,
                    });
                }
            }
            batch.backfill_cursor_advance = Some(BackfillCursorWrite {
                state: BackfillState::Running,
                pass: 2,
                cursor_height: h,
                snapshot_height,
                started_at_unix,
                snapshot_tip_hash: [0u8; 32],
            });
            self.write_if_anchor_active(snapshot_height, anchor, batch)?;

            let mut cur = self.handle.cursor();
            cur.cursor_height = h;
            cur.pass = 2;
            self.handle.set_cursor(cur);

            // Post-write anchor check. Critical for the FINAL pass-2
            // batch — without it, a reorg landing between pre-check
            // and write would commit stale spending rows and the
            // cursor would still go to Completed. See review-3 #3.
            self.verify_anchor_active(snapshot_height, anchor)?;

            if h.is_multiple_of(DURABLE_FLUSH_EVERY_N_BLOCKS) {
                tracing::info!(
                    pass = 2,
                    h,
                    snapshot_height,
                    "addr-index backfill: pass 2 progress"
                );
                if let Err(e) = self.chain.store_ref().flush_durable() {
                    tracing::warn!(error = %e, "addr-index backfill: periodic flush_durable failed");
                }
            }
        }
        Ok(())
    }

    /// Check pause/cancel/shutdown flags between batches. Returns
    /// `Err(Cancelled)` or `Err(Shutdown)` as appropriate; otherwise
    /// returns `Ok(())` after waiting out any pause window.
    fn check_pause_loop(&self) -> Result<(), BackfillError> {
        // Whether *this* call stopped the ETA's clock. The re-anchor below
        // keys off this rather than off the persisted state, because
        // `mark_paused` can fail and its error is deliberately not fatal to
        // the walk — and a failing store is exactly the situation that gets
        // a backfill paused. Keying off the persisted state would then skip
        // the re-anchor for ever, leaving `getindexinfo` reporting no ETA on
        // a backfill that is running normally again.
        let mut stint_ended = false;
        loop {
            if *self.shutdown.borrow() {
                return Err(BackfillError::Shutdown);
            }
            if self.handle.is_cancelled() {
                self.handle
                    .mark_cancelled(self.chain.store_ref().as_ref())?;
                self.chain.store_ref().drop_backfill_temp_cf()?;
                return Err(BackfillError::Cancelled);
            }
            if !self.handle.is_paused() {
                // Paused → Running mirror when an operator hits
                // `resumeindex` mid-pause.
                let was_paused = self.handle.cursor().state == BackfillState::Paused;
                if was_paused {
                    let _ = self.handle.mark_running(self.chain.store_ref().as_ref());
                }
                // Back to work: re-anchor so the paused span is not
                // extrapolated as working time (#546).
                if stint_ended || was_paused {
                    self.handle.reanchor_stint(self.progress_ratio());
                }
                return Ok(());
            }
            // Stop the ETA's clock for as long as the pause lasts. Called
            // unconditionally (and idempotent) because a runner spawned
            // against an already-`Paused` cursor never takes the
            // Running→Paused transition below.
            self.handle.end_stint();
            stint_ended = true;
            // First entry into pause: persist Paused so a restart
            // during a paused run stays paused.
            if self.handle.cursor().state == BackfillState::Running {
                let _ = self.handle.mark_paused(self.chain.store_ref().as_ref());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// Disk-space pre-flight gate. Refuses if free bytes on the chain
/// data dir are below `PREFLIGHT_REQUIRED_FREE_BYTES`. Non-fatal on
/// platforms where free space can't be queried (treated as best
/// effort: don't block the operator). Called synchronously from the
/// `backfillindex` RPC handler so a failure surfaces to the caller
/// rather than getting buried in a runner log.
pub fn preflight_disk(chain: &ChainState) -> Result<(), BackfillError> {
    let required = preflight_required_bytes();
    if required == 0 {
        return Ok(());
    }
    let datadir = chain.blocks_dir();
    let have = match crate::diskspace::free_disk_bytes(datadir) {
        Some(b) => b,
        None => {
            tracing::warn!(
                "addr-index backfill: could not read free-disk space, skipping pre-flight gate"
            );
            return Ok(());
        }
    };
    if have < required {
        return Err(BackfillError::InsufficientDisk {
            have,
            need: required,
        });
    }
    Ok(())
}

/// Test/CI knob: `SATD_BACKFILL_PREFLIGHT_BYTES` overrides the default
/// 80 GB headroom. Set to `0` to disable the check entirely. Used by
/// the regtest suite — regtest chains are tiny (KB to MB) and the
/// mainnet-class threshold blocks every backfill test on a runner with
/// less than 80 GB free. Production never sets this; the default is
/// unchanged.
fn preflight_required_bytes() -> u64 {
    std::env::var("SATD_BACKFILL_PREFLIGHT_BYTES")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(PREFLIGHT_REQUIRED_FREE_BYTES)
}

/// Test/operations debug knob: per-block sleep injected between
/// batches. Reads `SATD_BACKFILL_DEBUG_DELAY_MS` at every batch (not
/// cached) so tests can flip it mid-run. Default 0; production never
/// sets it. Bounded at 5000 ms to bound pathological misuse.
fn debug_delay_ms() -> u64 {
    std::env::var("SATD_BACKFILL_DEBUG_DELAY_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(|v| v.min(5_000))
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "runner_indexgate_tests.rs"]
mod indexgate_tests;
