use bitcoin::{BlockHash, OutPoint, Txid};
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering};

use super::blockindex::{BlockIndexEntry, BlockStatus};
use super::coinview::Coin;
use super::flatfile::PendingRecord;
use super::undo::UndoData;
use super::{Store, StoreBatch, StoreError, WriteMode};

/// The dirty-coin count at which the cache flushes: the whole clean-coin
/// budget, as Bitcoin Core lets its coins cache fill `-dbcache` before it
/// writes. The cache flushed at a quarter of it, which during initial sync
/// came to a flush every few hundred blocks: each one wrote coins a later
/// block would have spent (the fresh-elision Core gets from a full cache)
/// and synced the block files, and stack samples put the connector in a
/// flush more than half the time. The cost is memory, up to the clean budget
/// again for dirty coins, and replay after a crash, which reconnects the
/// blocks since the last flush (user decision, 2026-11-08).
fn dirty_flush_threshold(clean_cap: usize) -> u32 {
    u32::try_from(clean_cap).unwrap_or(u32::MAX).max(1)
}

/// How many `block_index` rows `store_block` may hand over before their
/// block-file bytes are synced and the rows written in one batch.
pub const HELD_ROWS_MAX: usize = 64;

/// How long the oldest held row may wait for that batch.
pub const HELD_ROWS_MAX_AGE: std::time::Duration = std::time::Duration::from_millis(100);

/// Syncs the block files: every byte written to them so far is on disk when
/// it returns. Set by the chain state, which owns the files.
pub type FlatSync = Box<dyn Fn() -> std::io::Result<()> + Send + Sync>;

/// A `block_index` row for a stored block whose bytes may not be synced yet.
struct HeldRow {
    hash: BlockHash,
    entry: BlockIndexEntry,
    at: std::time::Instant,
    /// Keeps the pruner off the record's file until the row is written.
    _pending: PendingRecord,
}

/// Default dbcache size in MB (matches Bitcoin Core).
const DEFAULT_DBCACHE_MB: u64 = 450;

/// Dirty coin entry — must be flushed to backing store before eviction.
enum DirtyEntry {
    /// Coin exists in backing store and was modified/added. `fresh` = true means
    /// the coin was created in this flush window (never written to backing store).
    ///
    /// `replaces` is the (amount, height) of the row the backing store holds
    /// for this outpoint, when the coin was put back over a stored coin that
    /// this window spent: a reorg disconnecting a block and reconnecting a
    /// branch that re-mines its transactions. The flush writes the coin over
    /// that row, and the store must count it as a replacement, not an
    /// addition. `None` with `fresh == false` is a coin restored after a
    /// failed flush, whose stored row is not known.
    Present {
        coin: Coin,
        fresh: bool,
        replaces: Option<(u64, u32)>,
    },
    /// Coin was spent. Carries (amount, height) for counter/histogram updates.
    /// The store holds (or may hold) its row: a coin created and spent in the
    /// same flush window has no entry at all, since the spend erases it.
    ///
    /// `row_unknown` = true means the spent coin was one restored after a
    /// failed flush, so whether the store holds its row is not known. The
    /// flush still writes the remove, but a coin put back over this entry is
    /// counted as a new row, not as a replacement of one.
    Spent {
        amount: u64,
        height: u32,
        row_unknown: bool,
    },
}

/// In-memory write cache wrapping a persistent Store.
///
/// Two-tier coin cache:
/// - **Dirty map**: unbounded HashMap, flushed periodically to backing store.
/// - **Clean LRU**: bounded LruCache, auto-evicts coldest entries.
///
/// All overlay caches (block_index, height_hash, undo, tx_loc) are
/// bounded LRU caches to prevent unbounded memory growth.
pub struct CoinCache {
    /// Byte budget the clean-coin LRU's entry cap was derived from, behind
    /// `getchainstates`' `coins_tip_cache_bytes`. Reported, not measured —
    /// Core's field is the configured size too.
    clean_cap_bytes: u64,
    inner: Box<dyn Store>,
    dirty: RwLock<HashMap<OutPoint, DirtyEntry>>,
    clean: Mutex<LruCache<OutPoint, Coin>>,
    /// Invalidation generation for the clean-coin LRU (issue #583).
    /// Bumped — under the `clean` lock — by every batch absorption that
    /// touches coins. The paths that insert into `clean` from data read
    /// *outside* that lock (the read-through populate in
    /// `get_coin`/`get_coins_batch`, and `flush_inner`'s promotion of
    /// drained coins after the inner write) snapshot this counter before
    /// their unlocked read and skip the insert if it has moved: their
    /// data may predate a disconnect's `clean.pop` + dirty `Spent`, and
    /// inserting it would silently resurrect a coin. The dirty `Spent`
    /// entry masks such a resurrected entry only until the next flush
    /// drains it — after that the stale coin answers reads until eviction
    /// or restart (the in-memory phantom-UTXO shape of #583, observed as
    /// a multi-day `bad-txns-BIP30` wedge). A skipped insert costs only
    /// cache warmth; the caller still gets its result.
    ///
    /// Ordering: `Relaxed` is sufficient — every decisive load happens
    /// while holding the `clean` mutex, and every bump happens while
    /// holding it too, so the mutex orders bump against check. The
    /// out-of-lock snapshot can only read a value ≤ the current one,
    /// which fails the comparison in the safe (skip) direction.
    clean_gen: AtomicU64,
    dirty_count: AtomicU32,
    pending_tip: Mutex<Option<BlockHash>>,
    count_delta: AtomicI64,
    amount_delta: AtomicI64,
    pending_batch: Mutex<StoreBatch>,
    /// Every hash that may have a row in `pending_batch.block_index_puts`
    /// (a superset: a superseded row can leave its hash behind).
    /// `get_block_index` scans those rows only for a hash in here. The scan
    /// is linear, and the pending rows grow with every block connected since
    /// the last flush, so header acceptance, which looks up hashes that are
    /// mostly nowhere in the cache, paid for the whole vector on each.
    /// Added to wherever rows go into the batch, emptied only where the
    /// batch is taken or reset; taken after `pending_batch` when both are.
    pending_bi_hashes: Mutex<std::collections::HashSet<BlockHash>>,
    block_index_cache: Mutex<LruCache<BlockHash, BlockIndexEntry>>,
    /// Group commit for stored blocks' `block_index` rows (D3).
    ///
    /// A row that names a block-file position must never reach the inner
    /// store before the bytes it points at are synced: RocksDB can flush a
    /// row to disk on its own, WAL or no WAL, and after a power loss that
    /// row would point at bytes that never made it (the mainnet-954866
    /// hole). `store_block` used to fsync the block file once per block for
    /// that, which held initial sync to one flush latency per block (~4 ms
    /// on a SATA SSD, 10-15 ms on a spinning or virtual disk).
    ///
    /// Instead its rows wait here, readable through `get_block_index` and
    /// `for_each_block_index`, until [`HELD_ROWS_MAX`] of them have gathered
    /// or the oldest is [`HELD_ROWS_MAX_AGE`] old. Then one sync of the block
    /// files covers them all and they are written in one batch
    /// ([`Self::commit_held_rows`]). Every flush commits them first, so a
    /// connect's `Valid` row for a block can never reach the inner store
    /// ahead of that block's synced bytes either. A crash loses at most the
    /// held rows; their blocks are downloaded again, as in Core.
    held_rows: Mutex<Vec<HeldRow>>,
    /// Serializes commits of `held_rows`.
    held_commit: Mutex<()>,
    /// Syncs the block files before held rows are written.
    flat_sync: std::sync::OnceLock<FlatSync>,
    // Perf counters (atomic, zero overhead)
    pub perf_dirty_hits: AtomicU64,
    pub perf_clean_hits: AtomicU64,
    pub perf_store_misses: AtomicU64,
    height_hash_cache: Mutex<LruCache<u32, BlockHash>>,
    undo_cache: Mutex<LruCache<BlockHash, UndoData>>,
    /// `txid -> ordinal` read-through cache. Keyed the same way the old
    /// `txid -> block_hash` cache was; the block is composed from the
    /// ordinal through the inner store's `txseq_block`, which is one
    /// small ungated family and already hot.
    tx_loc_cache: Mutex<LruCache<Txid, u64>>,
    /// Read-through cache for cumulative tx counts written by the current
    /// connect run but not yet flushed to the inner store, so
    /// `getchaintxstats` sees the tip's count immediately after a block
    /// connects. Falls back to the inner store on miss.
    chain_tx_cache: Mutex<LruCache<BlockHash, u64>>,
    /// Dirty coin flush threshold (~25% of clean coin cap). Atomic so that
    /// `resize_clean()` can update it live — otherwise the node would keep
    /// accumulating dirty entries up to the original high-water mark after
    /// an adaptive-cache shrink, defeating the point of the shrink.
    flush_threshold: AtomicU32,
    /// Current write-durability mode. 0 = Normal (WAL enabled), 1 = BulkLoad
    /// (WAL disabled — only safe during IBD where loss on crash can be
    /// replayed from the flat-file block store). Set via `set_write_mode`.
    write_mode: AtomicU8,
    /// Number of times `flush()` has successfully drained the dirty set.
    /// Used by tests to assert the periodic-flush policy in reindex and
    /// the normal connect loop actually fires — without this counter a
    /// regression that stops flushing would be silent until memory
    /// exhaustion.
    pub flush_count: AtomicU64,
    /// Serializes cache flushes against a reorg's multi-step cache mutation
    /// (issue #262 follow-up). A reorg applies disconnect + reconnect +
    /// triggering connect to the cache only, then commits with a flush or
    /// discards on failure; the in-memory discard cannot undo an on-disk
    /// write. Block connection runs on one thread, but `flush()` /
    /// `flush_durable()` are also reachable from other threads
    /// (`gettxoutsetinfo`, `dumptxoutset`, the block-filter backfill
    /// runner). The reorg holds this lock for its window (via
    /// `FlushExclusion`) so no such external flush can persist a
    /// partially-applied reorg. The reorg's own checkpoint flush goes
    /// through the held handle (`flush_inner`) and never re-acquires, so
    /// the lock is non-reentrant by construction.
    flush_guard: Mutex<()>,
    /// Thread that currently holds the flush exclusion, i.e. the one thread
    /// entitled to mutate this cache for the duration of a reorg. `None`
    /// outside a reorg. Read only when `exclusive_active` says there is
    /// something to read, so the ordinary write path never takes this lock.
    exclusive_owner: Mutex<Option<std::thread::ThreadId>>,
    /// Fast-path gate for `exclusive_owner`: true exactly while a
    /// [`FlushExclusion`] is alive.
    exclusive_active: std::sync::atomic::AtomicBool,
    /// Set when some thread other than the exclusion holder mutated this
    /// cache while the exclusion was held. That is a broken invariant, not a
    /// recoverable condition: see [`CoinCache::discard_uncommitted`].
    foreign_write_during_exclusion: std::sync::atomic::AtomicBool,
}

/// Why [`CoinCache::discard_uncommitted`] refused to discard.
///
/// Both variants mean the same thing operationally — the cache does not hold
/// only the aborting reorg's own work, so throwing it away would destroy
/// someone else's — and neither is recoverable in-process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscardRefused {
    /// Another thread wrote to the cache after the reorg took the exclusion.
    ForeignWrite,
    /// The exclusion handle presented belongs to a different `CoinCache`.
    WrongCache,
}

impl std::fmt::Display for DiscardRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForeignWrite => write!(
                f,
                "another thread mutated the coin cache while a reorg held the flush exclusion"
            ),
            Self::WrongCache => write!(
                f,
                "the flush exclusion presented belongs to a different coin cache"
            ),
        }
    }
}

/// RAII flush-exclusion held by a reorg for the duration of its cache
/// mutation. While alive, external `CoinCache::flush` / `flush_durable`
/// calls block. The holder flushes via [`FlushExclusion::flush`], which
/// does NOT re-acquire the guard (avoiding self-deadlock).
///
/// It doubles as the reorg's claim to be the *only* thread mutating the
/// cache: the holding thread's id is recorded for as long as this is alive,
/// and any write arriving from another thread meanwhile is remembered. That
/// is what makes [`CoinCache::discard_uncommitted`]'s caller contract
/// checkable rather than merely documented — see its doc comment.
///
/// Crate-internal: this is a reorg-coordination primitive, not part of the
/// public API. Exposing the ability to freeze all cache flushes to library
/// consumers would be a footgun.
pub(crate) struct FlushExclusion<'a> {
    cache: &'a CoinCache,
    _guard: parking_lot::MutexGuard<'a, ()>,
}

impl FlushExclusion<'_> {
    /// Flush while already holding the exclusion lock — used for the
    /// reorg's own pre-reorg checkpoint flush. Equivalent to `flush()`
    /// minus the guard acquisition.
    pub(crate) fn flush(&self) -> Result<(), StoreError> {
        self.cache.flush_inner()
    }
}

impl Drop for FlushExclusion<'_> {
    fn drop(&mut self) {
        // Order matters: close the gate before releasing ownership, so a
        // write racing the drop is either attributed to the still-recorded
        // owner or not examined at all — never examined against `None`.
        self.cache
            .exclusive_active
            .store(false, std::sync::atomic::Ordering::Release);
        *self.cache.exclusive_owner.lock() = None;
    }
}

fn decode_write_mode(v: u8) -> WriteMode {
    if v == 1 {
        WriteMode::BulkLoad
    } else {
        WriteMode::Normal
    }
}

fn lru<K: std::hash::Hash + Eq, V>(cap: usize) -> LruCache<K, V> {
    LruCache::new(NonZeroUsize::new(cap).unwrap())
}

impl CoinCache {
    /// Create a CoinCache with the given dbcache budget in MB.
    ///
    /// LRU caps are derived from the budget:
    /// - Clean coins: 80% of budget (at ~200 bytes/entry)
    /// - Height hash: fixed 2M entries (~72 MB, must cover full chain)
    /// - Block index: 2% of budget (at ~300 bytes/entry)
    /// - Undo: fixed 1000 entries (large per-block, recent only)
    /// - Tx index: 5% of budget (at ~64 bytes/entry)
    /// - Dirty flush threshold: ~25% of clean coin cap
    pub fn new(inner: Box<dyn Store>, dbcache_mb: u64) -> Self {
        let budget = dbcache_mb as usize * 1_000_000;

        let clean_cap = (budget * 80 / 100) / 200; // 80% at ~200 bytes/entry
        // The byte budget the clean-coin LRU is sized from, kept so
        // `getchainstates` can report Core's `coins_tip_cache_bytes`. The
        // cache is *bounded* by entry count, so this is the budget the count
        // was derived from — which is what Core reports too: its field is the
        // configured size, not current usage.
        let clean_cap_bytes = (budget * 80 / 100) as u64;
        let height_hash_cap = 2_000_000; // fixed — must cover full chain
        let block_index_cap = (budget * 2 / 100) / 300; // 2% at ~300 bytes/entry
        let undo_cap = 1_000; // fixed — recent blocks only
        let tx_index_cap = (budget * 5 / 100) / 64; // 5% at ~64 bytes/entry
        let chain_tx_cap = 8_192; // fixed — only the unflushed-block window
        let flush_threshold = dirty_flush_threshold(clean_cap);

        Self {
            clean_cap_bytes,
            inner,
            dirty: RwLock::new(HashMap::new()),
            clean: Mutex::new(lru(clean_cap.max(1))),
            clean_gen: AtomicU64::new(0),
            dirty_count: AtomicU32::new(0),
            pending_tip: Mutex::new(None),
            count_delta: AtomicI64::new(0),
            amount_delta: AtomicI64::new(0),
            pending_batch: Mutex::new(StoreBatch::default()),
            pending_bi_hashes: Mutex::new(std::collections::HashSet::new()),
            block_index_cache: Mutex::new(lru(block_index_cap.max(1))),
            height_hash_cache: Mutex::new(lru(height_hash_cap)),
            undo_cache: Mutex::new(lru(undo_cap)),
            tx_loc_cache: Mutex::new(lru(tx_index_cap.max(1))),
            chain_tx_cache: Mutex::new(lru(chain_tx_cap)),
            flush_threshold: AtomicU32::new(flush_threshold),
            perf_dirty_hits: AtomicU64::new(0),
            perf_clean_hits: AtomicU64::new(0),
            perf_store_misses: AtomicU64::new(0),
            write_mode: AtomicU8::new(0),
            flush_count: AtomicU64::new(0),
            flush_guard: Mutex::new(()),
            held_rows: Mutex::new(Vec::new()),
            held_commit: Mutex::new(()),
            flat_sync: std::sync::OnceLock::new(),
            exclusive_owner: Mutex::new(None),
            exclusive_active: std::sync::atomic::AtomicBool::new(false),
            foreign_write_during_exclusion: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Switch the underlying-store write mode for subsequent writes and
    /// flushes. Use `BulkLoad` during IBD (when crash-recovery replay is
    /// cheap relative to WAL overhead); `Normal` otherwise.
    ///
    /// Leaving `BulkLoad` performs a durable flush *before* the switch,
    /// by construction: WAL-less writes are volatile until their memtables
    /// reach SST files, so restoring `Normal` without flushing strands
    /// acknowledged writes in memory where the next process exit silently
    /// drops them (the mainnet-952978 bug shape). Fail-closed callers
    /// (reindex, IBD completion) should still call `flush_durable`
    /// explicitly so errors propagate; this transition flush is the
    /// backstop and only logs on failure.
    pub fn set_write_mode(&self, mode: WriteMode) {
        if self.current_write_mode() == WriteMode::BulkLoad
            && mode == WriteMode::Normal
            && let Err(e) = Store::flush_durable(self)
        {
            tracing::error!(
                error = %e,
                "durable flush on BulkLoad->Normal transition failed; \
                 WAL-less writes may be lost if the process exits before \
                 the next successful flush"
            );
        }
        let v = match mode {
            WriteMode::Normal => 0,
            WriteMode::BulkLoad => 1,
        };
        self.write_mode.store(v, Ordering::Relaxed);
    }

    /// The active write-durability mode.
    ///
    /// Deliberately private: it describes RocksDB batching only. It was
    /// briefly `pub` so `ChainState::write_block_durable` could skip the
    /// flat-file fsync in `BulkLoad` — an exemption that was wrong (a
    /// WAL-less write still lands via automatic memtable flush, so IBD is the
    /// *more* exposed path, not the safe one) and has been removed. Nothing
    /// outside this module should gate durability on it.
    fn current_write_mode(&self) -> WriteMode {
        decode_write_mode(self.write_mode.load(Ordering::Relaxed))
    }

    /// Create a CoinCache with the default 450 MB budget (for tests).
    pub fn default(inner: Box<dyn Store>) -> Self {
        Self::new(inner, DEFAULT_DBCACHE_MB)
    }

    /// Test-only direct access to the wrapped backing store. Lets tests
    /// simulate the historical block-index corruption (a HeaderOnly
    /// write reaching the inner store without going through the cache
    /// dominance filter) so the repair pass has something to repair.
    /// Never use outside `#[cfg(test)]` — bypassing the cache means
    /// none of its invariants hold.
    #[cfg(test)]
    pub fn inner_for_test(&self) -> &dyn Store {
        &*self.inner
    }

    /// Test-only: drop the non-coin read-through overlays so subsequent
    /// reads resolve against the inner store.
    ///
    /// Tests reached for `discard_uncommitted` to do this, which worked
    /// because they flushed first and so had nothing left to discard. It is
    /// no longer the same operation: `discard_uncommitted` is a reorg
    /// rollback that requires the flush exclusion and can refuse. This is the
    /// thing those tests actually wanted.
    ///
    /// Note what it does *not* drop: the clean coin LRU, which `flush`
    /// promotes into. Coin reads still answer from memory afterwards.
    #[cfg(test)]
    pub(crate) fn drop_read_overlays(&self) {
        self.block_index_cache.lock().clear();
        self.height_hash_cache.lock().clear();
        self.undo_cache.lock().clear();
        self.tx_loc_cache.lock().clear();
        self.chain_tx_cache.lock().clear();
    }

    /// Test-only: drop a single hash from the block-index LRU. After
    /// corrupting the inner store directly, the cache may still serve a
    /// stale (correct) entry from the LRU — invalidating it forces the
    /// next read to fall through to the (now-corrupted) inner store,
    /// matching what a real post-restart cache would do.
    #[cfg(test)]
    pub fn invalidate_block_index_cache(&self, hash: &BlockHash) {
        self.block_index_cache.lock().pop(hash);
    }

    /// Set the function that syncs the block files. Held rows are written
    /// only after it returns. Without one (a cache with no block files, as
    /// in some unit tests) they are written without a sync.
    pub fn set_flat_sync(&self, sync: FlatSync) {
        let _ = self.flat_sync.set(sync);
    }

    /// Take a stored block's `block_index` row, which names a block-file
    /// record that may not be synced yet. It is readable at once and
    /// reaches the inner store with the next group commit; see
    /// `held_rows`. The commit never runs here: the caller holds the accept
    /// lock, and an fsync under it would put the disk's flush latency back
    /// on the store path (#547). The commit thread takes the batch once it
    /// is full or old enough ([`Self::commit_held_rows_if_due`]).
    pub fn hold_block_row(&self, hash: BlockHash, entry: BlockIndexEntry, pending: PendingRecord) {
        self.block_index_cache.lock().put(hash, entry.clone());
        self.held_rows.lock().push(HeldRow {
            hash,
            entry,
            at: std::time::Instant::now(),
            _pending: pending,
        });
    }

    /// Drop a held row whose store did not complete: the caller's own write
    /// failed after holding it, and the block is to stay unindexed, as a
    /// failed store left it before rows were held. Its record stays in the
    /// block file, unreferenced.
    pub fn unhold_block_row(&self, hash: &BlockHash) {
        let _commit = self.held_commit.lock();
        self.held_rows.lock().retain(|r| r.hash != *hash);
        self.block_index_cache.lock().pop(hash);
    }

    /// Commit the held rows if [`HELD_ROWS_MAX`] have gathered or the oldest
    /// has waited [`HELD_ROWS_MAX_AGE`].
    pub fn commit_held_rows_if_due(&self) -> Result<(), StoreError> {
        let due = {
            let held = self.held_rows.lock();
            held.len() >= HELD_ROWS_MAX
                || held
                    .first()
                    .is_some_and(|r| r.at.elapsed() >= HELD_ROWS_MAX_AGE)
        };
        if due { self.commit_held_rows() } else { Ok(()) }
    }

    /// Number of rows waiting for a group commit.
    pub fn held_row_count(&self) -> usize {
        self.held_rows.lock().len()
    }

    /// Sync the block files once, then write every row held when the sync
    /// started. Rows held during the sync wait for the next commit: their
    /// bytes may have been written after the sync began.
    ///
    /// The rows stay readable from `held_rows` until the write has
    /// returned, and none of this runs under the block-file lock, so block
    /// reads do not wait on the fsync (#547).
    pub fn commit_held_rows(&self) -> Result<(), StoreError> {
        let _commit = self.held_commit.lock();
        let n = self.held_rows.lock().len();
        if n == 0 {
            return Ok(());
        }
        if let Some(sync) = self.flat_sync.get() {
            sync()?;
        }
        let batch = {
            let held = self.held_rows.lock();
            StoreBatch {
                block_index_puts: held[..n.min(held.len())]
                    .iter()
                    .map(|r| (r.hash, r.entry.clone()))
                    .collect(),
                ..StoreBatch::default()
            }
        };
        self.inner
            .write_batch_mode(batch, self.current_write_mode())?;
        let mut held = self.held_rows.lock();
        let n = n.min(held.len());
        held.drain(..n);
        Ok(())
    }

    /// The held row for `hash`, if any; the last one wins.
    fn held_row(&self, hash: &BlockHash) -> Option<BlockIndexEntry> {
        self.held_rows
            .lock()
            .iter()
            .rev()
            .find(|r| r.hash == *hash)
            .map(|r| r.entry.clone())
    }

    /// Flush dirty coins to the backing store.
    ///
    /// Acquires the flush-exclusion lock so a concurrent reorg (which holds
    /// it via [`CoinCache::lock_flush_exclusion`]) cannot have this
    /// thread persist a partially-applied reorg. See `flush_guard`.
    pub fn flush(&self) -> Result<(), StoreError> {
        let _g = self.flush_guard.lock();
        self.flush_inner()
    }

    /// Acquire the flush-exclusion lock for the duration of a reorg's
    /// multi-step cache mutation. Hold the returned guard from the
    /// pre-reorg checkpoint flush until the cache holds a *consistent*
    /// full-reorg delta (i.e. through the triggering block's commit) or
    /// until the reorg is discarded — whichever comes first. While held,
    /// external `flush` / `flush_durable` block. Flush the checkpoint via
    /// `FlushExclusion::flush` (no re-acquire). See `flush_guard`.
    ///
    /// Crate-internal: only the reorg path in `chain::state` may hold this.
    ///
    /// Also claims exclusive mutation rights for the calling thread until the
    /// handle drops. Nothing *prevents* another thread from writing — the
    /// lock that does that is `ChainState::accept_lock` — but such a write is
    /// recorded, and `discard_uncommitted` refuses to run afterwards.
    pub(crate) fn lock_flush_exclusion(&self) -> FlushExclusion<'_> {
        use std::sync::atomic::Ordering;
        let guard = self.flush_guard.lock();
        // Under `flush_guard`, so no other exclusion can be alive and these
        // three stores cannot interleave with another scope's setup.
        *self.exclusive_owner.lock() = Some(std::thread::current().id());
        self.foreign_write_during_exclusion
            .store(false, Ordering::Relaxed);
        self.exclusive_active.store(true, Ordering::Release);
        FlushExclusion {
            cache: self,
            _guard: guard,
        }
    }

    /// Record a mutation arriving from a thread that is not the current
    /// exclusion holder.
    ///
    /// Costs one relaxed atomic load on the ordinary write path, which is
    /// once per block, not once per coin. The mutex is only touched while a
    /// reorg is actually in progress.
    fn note_mutation(&self) {
        use std::sync::atomic::Ordering;
        if !self.exclusive_active.load(Ordering::Acquire) {
            return;
        }
        let owner = *self.exclusive_owner.lock();
        let Some(owner) = owner else { return };
        if owner == std::thread::current().id() {
            return;
        }
        if !self
            .foreign_write_during_exclusion
            .swap(true, Ordering::AcqRel)
        {
            // Once per scope: the point is to name the condition, and a
            // thread that wrote once usually writes repeatedly.
            tracing::error!(
                owner = ?owner,
                writer = ?std::thread::current().id(),
                "A thread wrote to the coin cache while a reorg held exclusive \
                 mutation rights. Every chain mutator must hold accept_lock; \
                 one of them does not."
            );
        }
    }

    /// Flush dirty coins to the backing store. Caller must hold the
    /// flush-exclusion lock (via `flush` or `FlushExclusion`).
    ///
    /// Optimizations:
    /// - **FRESH elision**: coins created and spent in the same flush window never
    ///   touch the backing store (Core PR #17487 insight).
    /// - **Move semantics**: flushed coins are moved (not cloned) to the clean LRU,
    ///   avoiding the allocation burst that caused glibc malloc fragmentation.
    ///
    /// The pending batch stays locked from the moment it is taken until the
    /// backing-store write returns (and, on failure, until its rows are back
    /// in it). Every overlay read (`get_tx_seq`, `txids_of_seqs`, the
    /// address, spend, filter, tweak and height overlays) looks at the
    /// pending batch first and then falls through to the backing store. If
    /// the lock were released after the take, a read in that window would
    /// find the newest blocks' rows in neither place. Holding it makes such
    /// a read wait for the write instead. The cost is that overlay reads,
    /// and writes that buffer into the pending batch, wait for one RocksDB
    /// batch write while a flush is in progress.
    ///
    /// Lock order, which every other site agrees with: `flush_guard` (taken
    /// by the caller) → `dirty` → `pending_batch` → `pending_tip`. `dirty`
    /// and `pending_tip` are released before the backing-store write; only
    /// `pending_batch` is held across it. Nothing else holds `dirty` or
    /// `pending_tip` while waiting for `pending_batch`, and the backing
    /// store never calls back into this cache. On failure the pending rows
    /// are put back and the lock released *before* `dirty` and
    /// `pending_tip` are taken again, so the failure path does not invert
    /// the order either.
    fn flush_inner(&self) -> Result<(), StoreError> {
        // Held store rows go first. A block whose `Valid` row is in the batch
        // below had its store row held before it connected; that row must be
        // committed (its bytes synced) before the `Valid` row is written, or
        // the store row, committed later, would land on top of it.
        //
        // The commit syncs the block files, which takes the block-file lock,
        // and the pruner holds that lock while it reads entries through the
        // batch lock. So commit with no lock held, then check under the batch
        // lock that no held row belongs to a block the batch carries a row
        // for; a connect in between can add one, and then commit again. No
        // connect can add to the batch while the lock is held, so the check
        // holds until the batch is written.
        let (mut dirty, mut pending) = loop {
            self.commit_held_rows()?;
            let dirty = self.dirty.write();
            let pending = self.pending_batch.lock();
            let needs_commit = {
                let held = self.held_rows.lock();
                !held.is_empty()
                    && pending
                        .block_index_puts
                        .iter()
                        .any(|(h, _)| held.iter().any(|r| r.hash == *h))
            };
            if !needs_commit {
                break (dirty, pending);
            }
        };
        let mut batch = std::mem::take(&mut *pending);
        // The taken rows' hashes stay in `pending_bi_hashes` until the write
        // has returned. A reader whose hash is there takes the batch lock,
        // which this flush holds across the write, and so sees the row either
        // pending or written, never neither: cleared here, it would read the
        // backing store's pre-flush status while the row was in flight.

        // Pre-allocate batch vectors based on dirty map size
        batch.coin_puts.reserve(dirty.len());

        // Drain dirty map: build batch and collect surviving coins for LRU promotion
        let mut promote: Vec<(OutPoint, Coin)> = Vec::with_capacity(dirty.len());
        // The removes of coins with no known stored row (`Spent::row_unknown`).
        // `coin_removes` has no room for that, and a failed write hands the
        // batch back to `restore_after_failed_flush`, which needs it.
        let mut rowless_removes: std::collections::HashSet<OutPoint> =
            std::collections::HashSet::new();

        for (outpoint, entry) in dirty.drain() {
            match entry {
                DirtyEntry::Present { coin, replaces, .. } => {
                    if let Some((amount, height)) = replaces {
                        batch.coin_overwrites.push((outpoint, amount, height));
                    }
                    // Serialize for RocksDB batch (needs owned Coin)
                    batch.coin_puts.push((outpoint, coin.clone()));
                    // Move (not clone) into promote list for LRU insertion
                    promote.push((outpoint, coin));
                }
                DirtyEntry::Spent {
                    amount,
                    height,
                    row_unknown,
                    ..
                } => {
                    if row_unknown {
                        rowless_removes.insert(outpoint);
                    }
                    batch.coin_removes.push((outpoint, amount, height));
                }
            }
        }

        batch.tip = self.pending_tip.lock().take();

        let puts = batch.coin_puts.len();
        let removes = batch.coin_removes.len();
        let overwrites = batch.coin_overwrites.len();
        let index_puts = batch.block_index_puts.len();
        let undo_puts = batch.undo_puts.len();

        // Snapshot the clean-LRU invalidation generation while the dirty
        // write lock is still held: `absorb_batch` needs that lock, so no
        // bump can be mid-flight here. Any bump observed at promotion time
        // below therefore happened strictly after this drain (issue #583).
        let generation = self.clean_gen.load(Ordering::Relaxed);

        drop(dirty);
        self.dirty_count.store(0, Ordering::Relaxed);
        self.count_delta.store(0, Ordering::Relaxed);
        self.amount_delta.store(0, Ordering::Relaxed);

        #[cfg(feature = "block-filter-index")]
        let has_filter_rows = !batch.filter_puts.is_empty()
            || !batch.filter_header_puts.is_empty()
            || !batch.filter_removes.is_empty()
            || !batch.filter_hash_puts.is_empty()
            || !batch.filter_digest_puts.is_empty();
        #[cfg(not(feature = "block-filter-index"))]
        let has_filter_rows = false;
        let has_data = puts > 0
            || removes > 0
            || batch.tip.is_some()
            || !batch.block_index_puts.is_empty()
            || !batch.height_hash_puts.is_empty()
            // Removes need their own terms. `take` above has already emptied
            // `pending`, so anything this gate misses is DISCARDED, not
            // deferred. A removes-only pending batch became materially more
            // likely once `merge` started retaining away the put that used to
            // keep this gate true; today it is still covered incidentally
            // because `disconnect_block` always sets `tip`, which is an
            // accident of that emitter rather than a guarantee.
            || !batch.height_hash_removes.is_empty()
            || !batch.undo_puts.is_empty()
            || !batch.tx_loc_puts.is_empty()
            || !batch.tx_loc_removes.is_empty()
            || !batch.txseq_txid_puts.is_empty()
            || !batch.txseq_txid_removes.is_empty()
            || !batch.txseq_block_puts.is_empty()
            || !batch.txseq_block_removes.is_empty()
            || !batch.addr_funding_removes.is_empty()
            || !batch.addr_spending_removes.is_empty()
            || !batch.spent_removes.is_empty()
            || !batch.chain_tx_puts.is_empty()
            // Silent-payment tweak rows ride the chainstate batch. They only
            // ever enter `pending` alongside a connect/disconnect (which set
            // block_index/tip), so today this is redundant — but guarding it
            // here means a future path that buffers SP rows without a
            // co-occurring block-index/tip write can't silently drop them.
            || !batch.sp_tweak_puts.is_empty()
            || !batch.sp_tweak_removes.is_empty()
            // Strip records ride a connect batch only as removes (a fresh
            // copy of a block superseding its record), which no other term
            // here would keep.
            || batch.has_opreturn_strip_ops()
            || has_filter_rows;

        if has_data {
            let mode = self.current_write_mode();
            tracing::info!(
                coin_puts = puts,
                coin_removes = removes,
                coin_overwrites = overwrites,
                block_index = index_puts,
                undo = undo_puts,
                ?mode,
                "Flushing write cache to disk"
            );
            if let Err((returned, e)) = self.inner.write_batch_recoverable(batch, mode) {
                match returned {
                    Some(batch) => {
                        self.restore_after_failed_flush(*batch, &rowless_removes, pending)
                    }
                    // The inner store cannot say what it applied, so replaying
                    // could double-apply. Nothing to do but say so: the delta
                    // is gone and the caller's error is the only signal.
                    None => tracing::error!(
                        error = %e,
                        coin_puts = puts,
                        coin_removes = removes,
                        "Flush failed and the backing store could not return the \
                         batch; the in-memory delta is lost and this chainstate \
                         must be rebuilt"
                    ),
                }
                return Err(e);
            }
        }
        // The rows are in the backing store now; readers may look again. The
        // batch is empty and nothing can have entered it while the lock was
        // held, so no hash in the set still has a pending row.
        self.pending_bi_hashes.lock().clear();
        drop(pending);

        // Move flushed coins to clean LRU (cache warming) — unless a batch
        // was absorbed while the inner write ran. The drained coins were
        // read under the dirty lock, but the promotion happens after a
        // window spanning an entire backing-store write; a batch absorbed
        // in that window may have re-spent any of these coins (popping
        // `clean` and staging a new `Spent`), and promoting the drained
        // copy would resurrect it once that `Spent` in turn flushes
        // (issue #583). Promotion is only warming: skipping it costs a
        // few store re-reads, never correctness.
        if !promote.is_empty() {
            let mut clean = self.clean.lock();
            if self.clean_gen.load(Ordering::Relaxed) == generation {
                for (outpoint, coin) in promote {
                    clean.put(outpoint, coin);
                }
            }
        }

        self.flush_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Put back what [`Self::flush_inner`] drained to build a batch the
    /// backing store then refused to write.
    ///
    /// `flush_inner` empties the dirty map, takes the pending tip, and zeroes
    /// the counters *before* the inner write, so that coin readers are not
    /// held behind a multi-second RocksDB call (the buffered non-coin rows
    /// stay locked until the write returns; `pending` is that lock, still
    /// held). That is fine when the write succeeds and silent data loss when
    /// it does not:
    /// a transient ENOSPC or I/O error would discard an entire flush window's
    /// UTXO delta — the shape of #567 with no reorg involved.
    ///
    /// Two deliberate imprecisions, both safe:
    ///
    /// - Restored coins come back with `fresh: false` regardless of what they
    ///   were. `fresh` means "absent from the backing store", which licenses
    ///   eliding a later spend; after a failed write that is exactly what we
    ///   can no longer be sure of for anything in the batch, and `false` is
    ///   the conservative direction. The cost is that a later spend of such a
    ///   coin emits a real remove for a key the store may not hold — a RocksDB
    ///   delete of a missing key, which is a no-op for the rows (the running
    ///   counters still count it out). A coin that replaced a stored row
    ///   keeps its `replaces`, since the batch carries it. Any other restored
    ///   coin has no known row, and keeps that through a later spend
    ///   (`row_unknown`), so putting it back is counted as a new row rather
    ///   than as a replacement of one that may never have been written. A
    ///   restored remove keeps it too: `rowless_removes` names the removes
    ///   whose coin had no known row, which the batch has no field for, so
    ///   that a second failed flush does not turn one into a known row.
    /// - Coins created *and* spent inside the failed window were elided from
    ///   the batch entirely, so they are not restored, and that is correct:
    ///   they have no row in the backing store (the write failed, and it would
    ///   not have written them anyway), none in `clean` (`write_batch_mode`
    ///   pops every outpoint it touches), and none in `dirty`. Every read
    ///   misses, which is the truth — the coin was created and spent. Their
    ///   contribution to the counters is likewise zero, restored or not.
    ///
    /// Entries written by another thread between the drain and here win:
    /// their value is newer. The counters are additive rather than restored
    /// wholesale for the same reason.
    fn restore_after_failed_flush(
        &self,
        mut batch: StoreBatch,
        rowless_removes: &std::collections::HashSet<OutPoint>,
        mut pending: parking_lot::MutexGuard<'_, StoreBatch>,
    ) {
        let coin_puts = std::mem::take(&mut batch.coin_puts);
        let coin_removes = std::mem::take(&mut batch.coin_removes);
        let coin_overwrites: HashMap<OutPoint, (u64, u32)> =
            std::mem::take(&mut batch.coin_overwrites)
                .into_iter()
                .map(|(outpoint, amount, height)| (outpoint, (amount, height)))
                .collect();
        let tip = batch.tip.take();

        // Non-coin rows go back into the pending batch first, while the
        // flush's lock on it is still held, so no reader sees them missing.
        // They go *underneath* anything buffered since the drain (nothing
        // can have been while the lock was held, but the merge order keeps
        // a newer write winning regardless). The lock is then released
        // before `dirty` is taken: `flush_inner` takes `dirty` first, and
        // the failure path must not take them in the other order.
        let newer = std::mem::take(&mut *pending);
        batch.merge(newer);
        self.pending_bi_hashes
            .lock()
            .extend(batch.block_index_puts.iter().map(|(h, _)| *h));
        *pending = batch;
        drop(pending);

        // `dirty_count` mirrors the map's population, so only ops actually
        // inserted may count — an entry re-dirtied since the drain was
        // already counted by its newer writer, and adding it again drifts
        // the gauge high, triggering premature flushes. The value deltas
        // below are different: they are per-op linear sums, correct to add
        // unconditionally even on a collision (the newer writer's delta and
        // this op's delta both describe real not-yet-on-disk movement).
        let mut restored = 0u32;
        let mut count_delta = 0i64;
        let mut amount_delta = 0i64;
        {
            use std::collections::hash_map::Entry;
            let mut dirty = self.dirty.write();
            for (outpoint, coin) in coin_puts {
                let replaces = coin_overwrites.get(&outpoint).copied();
                // A replacement is one coin in place of one: the delta the
                // failed write would have applied is the amount difference.
                if let Some((stored_amount, _)) = replaces {
                    amount_delta -= stored_amount as i64;
                } else {
                    count_delta += 1;
                }
                amount_delta += coin.amount as i64;
                if let Entry::Vacant(slot) = dirty.entry(outpoint) {
                    slot.insert(DirtyEntry::Present {
                        coin,
                        fresh: false,
                        replaces,
                    });
                    restored += 1;
                }
            }
            for (outpoint, amount, height) in coin_removes {
                count_delta -= 1;
                amount_delta -= amount as i64;
                if let Entry::Vacant(slot) = dirty.entry(outpoint) {
                    slot.insert(DirtyEntry::Spent {
                        amount,
                        height,
                        row_unknown: rowless_removes.contains(&outpoint),
                    });
                    restored += 1;
                }
            }
        }
        self.dirty_count.fetch_add(restored, Ordering::Relaxed);
        self.count_delta.fetch_add(count_delta, Ordering::Relaxed);
        self.amount_delta.fetch_add(amount_delta, Ordering::Relaxed);

        if let Some(tip) = tip {
            let mut pending = self.pending_tip.lock();
            if pending.is_none() {
                *pending = Some(tip);
            }
        }

        tracing::error!(
            restored_coins = restored,
            "Flush to the backing store failed; the in-memory delta has been \
             restored and will be retried on the next flush"
        );
    }

    /// Number of dirty entries pending flush.
    pub fn dirty_count(&self) -> u32 {
        self.dirty_count.load(Ordering::Relaxed)
    }

    /// Whether the buffered delta has reached the flush threshold: the dirty
    /// coins and the index rows buffered with them, which wait in memory for
    /// the same flush. Counting coins alone let the rows grow without bound
    /// once spent fresh coins stopped counting (an IBD with the address
    /// index on held millions of them, gigabytes, between flushes).
    pub fn needs_flush(&self) -> bool {
        let held = self.dirty_count() as usize + self.pending_batch.lock().index_row_count();
        held > self.flush_threshold() as usize
    }

    /// Approximate total cache size (dirty + clean coins).
    pub fn cache_size(&self) -> usize {
        self.dirty_count.load(Ordering::Relaxed) as usize + self.clean.lock().len()
    }

    /// Dirty coin count threshold at which the cache should be flushed.
    /// This is ~25% of the clean coin LRU cap — and tracks it live across
    /// `resize_clean` calls.
    pub fn flush_threshold(&self) -> u32 {
        self.flush_threshold.load(Ordering::Relaxed)
    }

    /// Resize the clean-coins LRU capacity. Used by adaptive cache sizing.
    ///
    /// `new_cap` is clamped to a minimum of 1 (NonZeroUsize constraint of the
    /// underlying LRU). Shrinking evicts the coldest entries to fit; growing
    /// is O(1) rehash. Dirty coins are unaffected — those live in a separate
    /// HashMap until flushed.
    ///
    /// Updates the derived dirty-flush threshold (25% of the new clean cap)
    /// so subsequent dirty accumulation stays within the new budget.
    pub fn resize_clean(&self, new_cap: usize) {
        let cap = std::num::NonZeroUsize::new(new_cap.max(1)).unwrap();
        let mut clean = self.clean.lock();
        if clean.cap() != cap {
            clean.resize(cap);
        }
        // Track the new threshold on the same shrink so dirty accumulation
        // honors the new clean cap. Never below 1 to keep `flush` reachable.
        let new_threshold = dirty_flush_threshold(new_cap);
        self.flush_threshold.store(new_threshold, Ordering::Relaxed);
    }

    /// Current clean-LRU capacity (entry count).
    pub fn clean_cap(&self) -> usize {
        self.clean.lock().cap().get()
    }

    /// Discard every uncommitted (un-flushed) cache mutation, returning the
    /// cache to exactly the last-flushed on-disk state held by the inner
    /// store. Does NOT touch the inner store.
    ///
    /// This is the rollback primitive for the atomic-reorg path (issue
    /// #262). The reorg driver flushes the pre-reorg active chain to the
    /// inner store first, then applies the whole reorg (disconnect +
    /// reconnect + triggering connect) to this cache *only*. On any failure
    /// it calls this to drop the partial reorg wholesale — no block-body
    /// replay, and it cannot itself fail. Because the inner store already
    /// holds the pre-reorg chain, clearing the dirty map, the buffered
    /// non-coin batch, the pending tip, the running deltas, and the
    /// non-coin read-through overlays is sufficient and exact: every
    /// subsequent read resolves to the inner store's pre-reorg state.
    ///
    /// Caller contract, now checked at the boundaries rather than assumed:
    /// the aborting reorg must hold this cache's [`FlushExclusion`], and no
    /// other thread may have mutated the discardable delta since it took
    /// that exclusion. "Checked", not "proved": `note_mutation` is
    /// check-then-act, so a foreign write that straddles the exclusion's
    /// start or this discard can escape the flag. What the check does
    /// deliver is detection of any *repeat* writer — the #567 connector
    /// wrote eight blocks into the window — and a second look at the flag
    /// after the clears below narrows the far boundary too. The atomicity
    /// relies on both — on no flush landing the partial reorg on disk (an
    /// in-memory discard cannot undo an on-disk write), and on everything
    /// buffered belonging to the reorg doing the discarding.
    ///
    /// The second half used to read "satd connects on a single thread; see
    /// the connect loop in `net::manager`". satd connects on one thread and
    /// reorgs on another, and issue #567 is what that cost: an
    /// `invalidateblock` reorg aborted and this method threw away eight
    /// blocks the connector had committed into the same cache, destroying
    /// their UTXOs and resurrecting the invalidated branch's spends. The
    /// lock that makes the claim true is `ChainState::accept_lock`, which
    /// every chain mutator including the connector now takes. This check is
    /// what stops a future mutator that forgets from corrupting a UTXO set
    /// silently: a refusal is returned instead, and the caller fail-stops.
    ///
    /// Returning `Err` means nothing was discarded — the cache is left
    /// exactly as it was, which is the only safe thing to do when its
    /// contents cannot be attributed.
    ///
    /// Mirrors `clear_chainstate` but deliberately omits the
    /// `inner.clear_chainstate()` call — the inner store must be preserved.
    pub(crate) fn discard_uncommitted(
        &self,
        excl: &FlushExclusion<'_>,
    ) -> Result<(), DiscardRefused> {
        use std::sync::atomic::Ordering;
        if !std::ptr::eq(excl.cache, self) {
            return Err(DiscardRefused::WrongCache);
        }
        if self.foreign_write_during_exclusion.load(Ordering::Acquire) {
            return Err(DiscardRefused::ForeignWrite);
        }
        self.dirty.write().clear();
        self.dirty_count.store(0, Ordering::Relaxed);
        self.count_delta.store(0, Ordering::Relaxed);
        self.amount_delta.store(0, Ordering::Relaxed);
        *self.pending_tip.lock() = None;
        *self.pending_batch.lock() = StoreBatch::default();
        self.pending_bi_hashes.lock().clear();
        // The non-coin overlays receive reorg-tentative values
        // unconditionally in `write_batch_mode` (the side-chain blocks'
        // index/height/undo/tx/chain-tx rows), so they MUST be cleared —
        // otherwise a stale height->side-hash mapping would survive the
        // abort. Reads then fall through to the inner store's pre-reorg
        // state.
        self.block_index_cache.lock().clear();
        self.height_hash_cache.lock().clear();
        self.undo_cache.lock().clear();
        self.tx_loc_cache.lock().clear();
        self.chain_tx_cache.lock().clear();
        // Second look: a foreign writer whose `note_mutation` check
        // interleaved the start of this discard can have landed (and
        // flagged) mid-clear. Its write is already destroyed — that cannot
        // be helped from here — but returning refused turns silent
        // destruction into the caller's fail-stop, which is the contract.
        if self
            .foreign_write_during_exclusion
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(DiscardRefused::ForeignWrite);
        }
        // The clean coin LRU is deliberately NOT cleared. During a reorg
        // it only ever loses entries — `write_batch_mode` pops every coin
        // it touches — and gains none with a reorg-tentative value (coins
        // enter `clean` solely via flush-promotion, which does not run
        // mid-reorg, or via read-through, which serves the inner store's
        // pre-reorg value). So every entry remaining in `clean` already
        // agrees with the restored inner state. Clearing a multi-million-
        // entry LRU on every failed reorg would impose a cold-cache stall
        // for no correctness gain, so we keep it warm.
        Ok(())
    }
}

impl CoinCache {
    /// Absorb a batch into the cache, forwarding to the inner store only
    /// what does not belong to a reorg's retractable state.
    ///
    /// The recoverable form is the primitive because the only failure point —
    /// the pass-through forward below — can hand its rows back, and a caller
    /// that drained state to build the batch needs them. See
    /// `Store::write_batch_recoverable`.
    fn absorb_batch(
        &self,
        mut batch: StoreBatch,
        mode: WriteMode,
    ) -> Result<(), (Option<Box<StoreBatch>>, StoreError)> {
        // Every chainstate mutation funnels through here — `write_batch`,
        // `write_batch_mode` and `write_batch_recoverable` all delegate to
        // this one function — so this is the one place that can notice a
        // writer trespassing on a reorg's exclusive window. But only a batch
        // that touches the *discardable delta* — coins staged into the dirty
        // map, a buffered tip — counts as trespassing. A coin-free, tip-less
        // batch takes the pass-through branch below, straight into the inner
        // store, where `discard_uncommitted` cannot touch it: an index
        // backfill or a prune running beside a reorg is not a hole in the
        // reorg's rollback, and flagging it would turn a safe discard into a
        // spurious process fail-stop.
        let coin_dirty = batch.coin_puts.len() + batch.coin_removes.len();
        // A batch that moves the tip is a block connect or disconnect, and
        // belongs to whatever reorg is in flight even when it moves no coins.
        let moves_tip = batch.tip.is_some();
        if coin_dirty > 0 || moves_tip {
            self.note_mutation();
        }
        // Honor the caller's explicit mode for the inner-store call.
        // The default trait impl ignores `mode` and delegates to
        // `write_batch`, which would then use `current_write_mode()`
        // — defeating the backfill runner's intent of forcing
        // WriteMode::Normal mid-IBD. See PR #93 review finding #4.
        // Absorb coin operations into dirty map
        if coin_dirty > 0 {
            let mut dirty = self.dirty.write();
            let mut clean = self.clean.lock();

            // Invalidate in-flight clean-LRU populates (issue #583): a
            // reader that missed `clean` before this batch's pops must not
            // insert its result afterwards — it may have read the inner
            // store before the disconnect this batch carries, and the
            // insert would resurrect a coin the pops below are retiring.
            // Bumped under the `clean` lock so a guarded insert cannot
            // interleave between this bump and the pops.
            self.clean_gen.fetch_add(1, Ordering::Relaxed);

            let mut entries_delta: i64 = 0;
            for (outpoint, coin) in batch.coin_puts {
                self.amount_delta
                    .fetch_add(coin.amount as i64, Ordering::Relaxed);
                self.count_delta.fetch_add(1, Ordering::Relaxed);
                clean.pop(&outpoint);
                // `fresh` means "absent from the backing store", which is what
                // licenses eliding a later spend: if the store never had it,
                // create-then-spend inside one window needs no write at all.
                //
                // With no dirty entry, "absent" rests on an invariant on the
                // callers, which is worth stating since nothing enforces it: a
                // `coin_put` for an outpoint with no dirty entry is only ever
                // issued for an outpoint the store does not hold. Connection
                // creates outputs under txids that are not in the UTXO set,
                // and disconnection re-adds only coins whose spend has already
                // reached the store. Break that invariant and the failure is a
                // phantom UTXO — an elided remove leaving a spent coin in the
                // store — not a lost one.
                //
                // With a `Spent` entry, the outpoint was spent in this window
                // and is being put back: a reorg that disconnects a block and
                // connects a branch re-mining its transactions does this to
                // every output they create. Whether the store holds a row is
                // then exactly what the `Spent` entry records. A fresh coin's
                // spend erased it, so its outpoint has no entry and the coin is
                // fresh again (Core erases a FRESH coin on spend, and re-adds
                // it FRESH). A `Spent` entry's row is still stored: the flush
                // will write this coin over that row, and must count it as a
                // replacement.
                // Treating either case as "not fresh, new row" miscounted the
                // UTXO set by one coin per re-mined output, in both
                // directions.
                let (fresh, replaces) = match dirty.get(&outpoint) {
                    None => (true, None),
                    // A restored coin's row is not known; neither is this one's.
                    Some(DirtyEntry::Spent {
                        row_unknown: true, ..
                    }) => (false, None),
                    Some(DirtyEntry::Spent {
                        amount,
                        height,
                        row_unknown: false,
                    }) => (false, Some((*amount, *height))),
                    // Re-putting an unspent coin: no caller does this. Keep
                    // what is known about the stored row.
                    Some(DirtyEntry::Present {
                        fresh, replaces, ..
                    }) => (*fresh, *replaces),
                };
                let previous = dirty.insert(
                    outpoint,
                    DirtyEntry::Present {
                        coin,
                        fresh,
                        replaces,
                    },
                );
                if previous.is_none() {
                    entries_delta += 1;
                }
            }

            for (outpoint, spent_amount, spent_height) in batch.coin_removes {
                self.amount_delta
                    .fetch_sub(spent_amount as i64, Ordering::Relaxed);
                self.count_delta.fetch_sub(1, Ordering::Relaxed);
                clean.pop(&outpoint);
                // If the coin was fresh (created in this flush window), mark the
                // spend as fresh too — it can be elided entirely during flush.
                // If it was put back over a stored row, the flush deletes that
                // row, which is the one the store counted. If it was restored
                // after a failed flush, whether it has a row stays unknown.
                let (amount, height, row_unknown) = match dirty.get(&outpoint) {
                    // Created in this window and never written: the spend
                    // erases it, as Core's `SpendCoin` erases a FRESH coin.
                    // Nothing about it needs to reach the store, and kept as
                    // a spent marker it would hold memory and count toward
                    // the flush threshold until the flush dropped it, which
                    // during IBD is most of what the dirty map held.
                    Some(DirtyEntry::Present { fresh: true, .. }) => {
                        dirty.remove(&outpoint);
                        entries_delta -= 1;
                        continue;
                    }
                    Some(DirtyEntry::Present {
                        replaces: Some((amount, height)),
                        ..
                    }) => (*amount, *height, false),
                    Some(DirtyEntry::Present { .. }) => (spent_amount, spent_height, true),
                    Some(DirtyEntry::Spent { row_unknown, .. }) => {
                        (spent_amount, spent_height, *row_unknown)
                    }
                    None => (spent_amount, spent_height, false),
                };
                let previous = dirty.insert(
                    outpoint,
                    DirtyEntry::Spent {
                        amount,
                        height,
                        row_unknown,
                    },
                );
                if previous.is_none() {
                    entries_delta += 1;
                }
            }

            // The map's population, not the operations: a coin created and
            // spent in one window is no entry at all, and a coin written twice
            // is one.
            if entries_delta >= 0 {
                self.dirty_count
                    .fetch_add(entries_delta as u32, Ordering::Relaxed);
            } else {
                self.dirty_count
                    .fetch_sub(entries_delta.unsigned_abs() as u32, Ordering::Relaxed);
            }
        }

        if batch.tip.is_some() {
            *self.pending_tip.lock() = batch.tip;
        }

        // Update overlay LRU AND filter dominated entries OUT of the batch.
        //
        // Dominance rule: a HeaderOnly write must not clobber an existing
        // DataStored or Valid entry. Without this filter, accept_headers'
        // batch (which checks `get_block_index` before deciding to write
        // but cannot lock across that check + the inner write) can clobber
        // a concurrent store_block's DataStored update — leaving
        // `has_block_data()` permanently false and permanently stalling the
        // connect loop. (Reproduced on mainnet, 2026-05-12; ~435 holes
        // observed in a single IBD range.)
        //
        // The previous incarnation filtered only the cache LRU put, leaving
        // the dominated entry in the batch we forwarded to the inner store.
        // The inner-store dominance check (`rocksdb_store::write_batch_mode`)
        // is the second line of defense but it consults on-disk state, not
        // the in-flight cache — so cache-only writes still leaked through.
        // Filtering the batch here keeps the cache and the forwarded batch
        // in agreement, and the inner-store check stays as defense-in-depth.
        //
        // `seen` tracks within-batch dominance so a HeaderOnly entry can't
        // be saved by appearing earlier in the same batch as a DataStored
        // entry for the same hash — keep highest-status per hash.
        {
            let mut bi = self.block_index_cache.lock();
            let mut seen: HashMap<BlockHash, BlockStatus> = HashMap::new();
            let original = std::mem::take(&mut batch.block_index_puts);
            let mut filtered = Vec::with_capacity(original.len());
            for (hash, entry) in original {
                let dominant_status = seen
                    .get(&hash)
                    .copied()
                    .or_else(|| bi.peek(&hash).map(|e| e.status));
                let dominated = entry.status == BlockStatus::HeaderOnly
                    && matches!(
                        dominant_status,
                        Some(BlockStatus::DataStored) | Some(BlockStatus::Valid)
                    );
                if dominated {
                    continue;
                }
                bi.put(hash, entry.clone());
                seen.insert(hash, entry.status);
                filtered.push((hash, entry));
            }
            batch.block_index_puts = filtered;
        }
        {
            let mut hh = self.height_hash_cache.lock();
            for &(height, hash) in &batch.height_hash_puts {
                hh.put(height, hash);
            }
            for &height in &batch.height_hash_removes {
                hh.pop(&height);
            }
        }
        {
            let mut uc = self.undo_cache.lock();
            for (hash, undo) in &batch.undo_puts {
                uc.put(*hash, undo.clone());
            }
        }
        {
            // `connect_block` fills `tx_loc_puts` regardless of whether
            // `-txindex` is on, and the inner store drops them when it is
            // off. Absorbing them here anyway would make this cache the only
            // place those rows exist: `get_tx_location` would answer from the
            // LRU on a node that never wrote the index, letting
            // `getrawtransaction` resolve an arbitrary txid until the entry
            // aged out. Mirror the inner store instead — removes still apply,
            // so a stale row can never outlive its block.
            //
            // The gate is `has_txindex()` and not "either index is on"
            // deliberately: this cache only ever serves `get_tx_location`,
            // which is itself `-txindex`-gated. `get_tx_seq` goes to the
            // inner store, so an address-index-only node loses nothing.
            let mut ti = self.tx_loc_cache.lock();
            if self.inner.has_txindex() {
                for &(txid, seq) in &batch.tx_loc_puts {
                    ti.put(txid, seq);
                }
            }
            for txid in &batch.tx_loc_removes {
                ti.pop(txid);
            }
        }
        {
            let mut ctx = self.chain_tx_cache.lock();
            for &(hash, count) in &batch.chain_tx_puts {
                ctx.put(hash, count);
            }
        }

        // Non-coin operations:
        // - Without coins (store_block, accept_headers): write to backing store immediately
        // - With coins (connect_block): buffer for flush
        #[cfg(feature = "block-filter-index")]
        let has_filter = !batch.filter_puts.is_empty()
            || !batch.filter_header_puts.is_empty()
            || !batch.filter_removes.is_empty()
            || !batch.filter_hash_puts.is_empty()
            || !batch.filter_digest_puts.is_empty();
        #[cfg(not(feature = "block-filter-index"))]
        let has_filter = false;
        let has_non_coin = !batch.block_index_puts.is_empty()
            || !batch.height_hash_puts.is_empty()
            || !batch.height_hash_removes.is_empty()
            || !batch.undo_puts.is_empty()
            || !batch.tx_loc_puts.is_empty()
            || !batch.tx_loc_removes.is_empty()
            || !batch.txseq_txid_puts.is_empty()
            || !batch.txseq_txid_removes.is_empty()
            || !batch.txseq_block_puts.is_empty()
            || !batch.txseq_block_removes.is_empty()
            || !batch.chain_tx_puts.is_empty()
            || !batch.addr_funding_puts.is_empty()
            || !batch.addr_spending_puts.is_empty()
            || !batch.addr_funding_removes.is_empty()
            || !batch.addr_spending_removes.is_empty()
            || !batch.spent_puts.is_empty()
            || !batch.spent_removes.is_empty()
            || !batch.addr_backfill_temp_puts.is_empty()
            || batch.backfill_cursor_advance.is_some()
            || !batch.sp_tweak_puts.is_empty()
            || !batch.sp_tweak_removes.is_empty()
            || batch.sp_backfill_cursor_advance.is_some()
            || !batch.opreturn_strip_puts.is_empty()
            || !batch.opreturn_strip_removes.is_empty()
            || batch.opreturn_strip_meta.is_some()
            || has_filter
            || {
                #[cfg(feature = "block-filter-index")]
                {
                    batch.filter_backfill_cursor_advance.is_some()
                }
                #[cfg(not(feature = "block-filter-index"))]
                {
                    false
                }
            };

        // A batch with no coins and no tip goes straight to the backing store,
        // bypassing both the flush-exclusion and `discard_uncommitted`. That
        // looks alarming next to the reorg atomicity `discard_uncommitted`
        // promises, so it is worth writing down why it is not a hole.
        //
        // The routing is per batch, not global. Everything a reorg writes
        // tentatively — every disconnect, every reconnect — moves the tip, so
        // it is buffered and therefore discardable. What takes this branch is
        // writes that are not part of the reorg's tentative state and must not
        // be rolled back with it: `store_block` recording an arriving block,
        // `accept_header(s)`, `mark_subtree_invalid` stamping an invalidation,
        // an index backfill. Those are durable facts about blocks, not about
        // which chain is active, and a reorg aborting should not undo them.
        //
        // The one thing to preserve when touching this: nothing that a failed
        // reorg must be able to retract may reach here.
        //
        // Routing on coins alone was not enough. A block whose every output is
        // unspendable and which spends nothing (a coinbase-only block whose
        // sole output is an OP_RETURN) yields empty `coin_puts` and empty
        // `coin_removes`, because `connect_block` and `disconnect_block` both
        // skip unspendable outputs. Its rows then went straight to the backing
        // store: they survived a reorg abort that should have retracted them,
        // and in a reorg that succeeded, the disconnect's still-pending
        // removes for the same height (`height_hash_removes`, `filter_removes`,
        // `sp_tweak_removes`) hid them from reads and deleted them at the next
        // flush, so the next block's filter header chained off zeros. Such a
        // batch always carries the tip, so the tip routes it here instead.
        if has_non_coin {
            if coin_dirty == 0 && !moves_tip {
                let mut pass_through = StoreBatch {
                    block_index_puts: batch.block_index_puts,
                    coin_puts: Vec::new(),
                    coin_removes: Vec::new(),
                    coin_overwrites: Vec::new(),
                    tip: None,
                    height_hash_puts: batch.height_hash_puts,
                    height_hash_removes: batch.height_hash_removes,
                    undo_puts: batch.undo_puts,
                    tx_loc_puts: batch.tx_loc_puts,
                    tx_loc_removes: batch.tx_loc_removes,
                    txseq_txid_puts: batch.txseq_txid_puts,
                    txseq_txid_removes: batch.txseq_txid_removes,
                    txseq_block_puts: batch.txseq_block_puts,
                    txseq_block_removes: batch.txseq_block_removes,
                    chain_tx_puts: batch.chain_tx_puts,
                    addr_funding_puts: batch.addr_funding_puts,
                    addr_spending_puts: batch.addr_spending_puts,
                    addr_funding_removes: batch.addr_funding_removes,
                    addr_spending_removes: batch.addr_spending_removes,
                    spent_puts: batch.spent_puts,
                    spent_removes: batch.spent_removes,
                    addr_backfill_temp_puts: batch.addr_backfill_temp_puts,
                    backfill_cursor_advance: batch.backfill_cursor_advance,
                    #[cfg(feature = "block-filter-index")]
                    filter_puts: batch.filter_puts,
                    #[cfg(feature = "block-filter-index")]
                    filter_header_puts: batch.filter_header_puts,
                    #[cfg(feature = "block-filter-index")]
                    filter_removes: batch.filter_removes,
                    #[cfg(feature = "block-filter-index")]
                    filter_hash_puts: batch.filter_hash_puts,
                    #[cfg(feature = "block-filter-index")]
                    filter_digest_puts: batch.filter_digest_puts,
                    #[cfg(feature = "block-filter-index")]
                    filter_backfill_cursor_advance: batch.filter_backfill_cursor_advance,
                    sp_tweak_puts: batch.sp_tweak_puts,
                    sp_tweak_removes: batch.sp_tweak_removes,
                    sp_backfill_cursor_advance: batch.sp_backfill_cursor_advance,
                    opreturn_strip_puts: batch.opreturn_strip_puts,
                    opreturn_strip_removes: batch.opreturn_strip_removes,
                    opreturn_strip_meta: batch.opreturn_strip_meta,
                };
                // A pass-through write is *newer* than anything still buffered
                // for the same hash, and it lands in the inner store directly.
                // Drop the superseded pending entries first, before the write:
                // leaving them would let `flush_inner` replay a stale `Valid`
                // over the `Invalid` that `mark_subtree_invalid` just wrote, or
                // over `prune_blocks`' `Pruned`, resurrecting a status the node
                // deliberately retired. It also keeps `get_block_index`'s
                // pending lookup from shadowing the newer inner value.
                //
                // Ordering matters: clearing before the write means a reader in
                // the gap sees the inner store's older value, which is what it
                // would have seen anyway. Clearing after would briefly serve
                // the buffered value, which is strictly older.
                if !pass_through.block_index_puts.is_empty() {
                    let superseded: std::collections::HashSet<BlockHash> = pass_through
                        .block_index_puts
                        .iter()
                        .map(|(h, _)| *h)
                        .collect();
                    let mut pending = self.pending_batch.lock();
                    pending
                        .block_index_puts
                        .retain(|(h, _)| !superseded.contains(h));
                }
                // A newer row for a block whose store row is still held
                // (`held_rows`) replaces the held one and waits for the same
                // group commit. Written straight through, it could carry the
                // record's position to disk ahead of the record's bytes, and
                // the held row, committed later, would land on top of it: an
                // `invalidateblock` would come back as `DataStored`. The
                // commit lock keeps a commit in progress from writing the old
                // entry and then dropping the new one. Taken with the batch
                // lock released: `flush_inner` takes them the other way round.
                if !pass_through.block_index_puts.is_empty() && self.held_row_count() > 0 {
                    let _commit = self.held_commit.lock();
                    let mut held = self.held_rows.lock();
                    let mut lru = self.block_index_cache.lock();
                    pass_through.block_index_puts.retain(|(h, e)| {
                        match held.iter_mut().rev().find(|r| r.hash == *h) {
                            // A `HeaderOnly` row never replaces one that holds
                            // data: the dominance rule above, which misses
                            // when the LRU has evicted the held entry.
                            Some(row)
                                if e.status == BlockStatus::HeaderOnly
                                    && matches!(
                                        row.entry.status,
                                        BlockStatus::DataStored | BlockStatus::Valid
                                    ) =>
                            {
                                lru.put(*h, row.entry.clone());
                                false
                            }
                            Some(row) => {
                                row.entry = e.clone();
                                lru.put(*h, e.clone());
                                false
                            }
                            None => true,
                        }
                    });
                }
                // The same for strip records. A buffered remove left behind
                // a newer pass-through put would shadow the record in reads
                // and delete it at the next flush, and the punched bytes
                // would then read as an intact block.
                if pass_through.has_opreturn_strip_ops() {
                    let superseded: std::collections::HashSet<BlockHash> = pass_through
                        .opreturn_strip_puts
                        .iter()
                        .map(|(h, _)| *h)
                        .chain(pass_through.opreturn_strip_removes.iter().copied())
                        .collect();
                    let mut pending = self.pending_batch.lock();
                    pending
                        .opreturn_strip_puts
                        .retain(|(h, _)| !superseded.contains(h));
                    pending
                        .opreturn_strip_removes
                        .retain(|h| !superseded.contains(h));
                    if pass_through.opreturn_strip_meta.is_some() {
                        pending.opreturn_strip_meta = None;
                    }
                }
                self.write_pass_through(pass_through, mode)?;
            } else {
                let mut pending = self.pending_batch.lock();
                self.pending_bi_hashes
                    .lock()
                    .extend(batch.block_index_puts.iter().map(|(h, _)| *h));
                pending.block_index_puts.extend(batch.block_index_puts);
                pending.undo_puts.extend(batch.undo_puts);
                pending.chain_tx_puts.extend(batch.chain_tx_puts);
                // Every keyed index's puts and removes need last-writer-wins
                // dedup by key (so connect→disconnect→connect or
                // disconnect→connect sequences before flush land on the
                // correct final state). Build a StoreBatch carrying only
                // those fields and route it through `merge` — the fields
                // extended above are put-only, or hash-keyed with no
                // corresponding remove, so ordering alone resolves them.
                let keyed = StoreBatch {
                    height_hash_puts: batch.height_hash_puts,
                    height_hash_removes: batch.height_hash_removes,
                    tx_loc_puts: batch.tx_loc_puts,
                    tx_loc_removes: batch.tx_loc_removes,
                    txseq_txid_puts: batch.txseq_txid_puts,
                    txseq_txid_removes: batch.txseq_txid_removes,
                    txseq_block_puts: batch.txseq_block_puts,
                    txseq_block_removes: batch.txseq_block_removes,
                    addr_funding_puts: batch.addr_funding_puts,
                    addr_spending_puts: batch.addr_spending_puts,
                    addr_funding_removes: batch.addr_funding_removes,
                    addr_spending_removes: batch.addr_spending_removes,
                    spent_puts: batch.spent_puts,
                    spent_removes: batch.spent_removes,
                    addr_backfill_temp_puts: batch.addr_backfill_temp_puts,
                    backfill_cursor_advance: batch.backfill_cursor_advance,
                    #[cfg(feature = "block-filter-index")]
                    filter_puts: batch.filter_puts,
                    #[cfg(feature = "block-filter-index")]
                    filter_header_puts: batch.filter_header_puts,
                    #[cfg(feature = "block-filter-index")]
                    filter_removes: batch.filter_removes,
                    #[cfg(feature = "block-filter-index")]
                    filter_hash_puts: batch.filter_hash_puts,
                    #[cfg(feature = "block-filter-index")]
                    filter_digest_puts: batch.filter_digest_puts,
                    #[cfg(feature = "block-filter-index")]
                    filter_backfill_cursor_advance: batch.filter_backfill_cursor_advance,
                    sp_tweak_puts: batch.sp_tweak_puts,
                    sp_tweak_removes: batch.sp_tweak_removes,
                    sp_backfill_cursor_advance: batch.sp_backfill_cursor_advance,
                    // Buffered with the connect that carries them; reads
                    // consult the pending batch (`pending_opreturn_strip`).
                    opreturn_strip_puts: batch.opreturn_strip_puts,
                    opreturn_strip_removes: batch.opreturn_strip_removes,
                    opreturn_strip_meta: batch.opreturn_strip_meta,
                    ..Default::default()
                };
                pending.merge(keyed);
            }
        }

        Ok(())
    }
}

/// What the pending batch says about a transaction's `tx_loc` row.
enum PendingTxLoc {
    /// A connected-since-flush block numbered it at this ordinal.
    Put(u64),
    /// A disconnected-since-flush block took it off the chain.
    Removed,
    /// The pending batch has nothing to say; the flushed rows stand.
    Untouched,
}

impl CoinCache {
    /// Write a pass-through batch to the backing store, then drop the
    /// pending filter rows it supersedes.
    ///
    /// The filter backfill and the header chain check write here, while the
    /// live connect path may still hold a pending row for the same height
    /// whose header chained off the all-zero fallback (the rows below it did
    /// not exist yet). Left in place, that row shadowed the newer one in
    /// reads and the next flush wrote it back over it, breaking the BIP 157
    /// header chain from that height on.
    ///
    /// The rule is last-writer-wins by `(filter_type, height)`, as
    /// `StoreBatch::merge` applies between pending batches: a filter put
    /// replaces a pending filter put, a header put a pending header put, a
    /// put cancels a pending remove, and a remove drops both pending puts.
    ///
    /// `pending` is held across the write, as `flush_inner` holds it, and
    /// rows are dropped only once the write succeeded: a failed write leaves
    /// pending as it was, and no reader or flush sees the rows in neither
    /// place.
    fn write_pass_through(
        &self,
        pass_through: StoreBatch,
        mode: WriteMode,
    ) -> Result<(), (Option<Box<StoreBatch>>, StoreError)> {
        #[cfg(feature = "block-filter-index")]
        if !pass_through.filter_puts.is_empty()
            || !pass_through.filter_header_puts.is_empty()
            || !pass_through.filter_removes.is_empty()
        {
            use node_filter_index::FilterKey;
            use std::collections::HashSet;
            let filter_puts: HashSet<FilterKey> =
                pass_through.filter_puts.iter().map(|r| r.key).collect();
            let header_puts: HashSet<FilterKey> = pass_through
                .filter_header_puts
                .iter()
                .map(|r| r.key)
                .collect();
            let removes: HashSet<FilterKey> = pass_through.filter_removes.iter().copied().collect();
            let mut pending = self.pending_batch.lock();
            self.inner.write_batch_recoverable(pass_through, mode)?;
            pending
                .filter_puts
                .retain(|r| !filter_puts.contains(&r.key) && !removes.contains(&r.key));
            pending
                .filter_header_puts
                .retain(|r| !header_puts.contains(&r.key) && !removes.contains(&r.key));
            pending
                .filter_removes
                .retain(|k| !filter_puts.contains(k) && !header_puts.contains(k));
            return Ok(());
        }
        self.inner.write_batch_recoverable(pass_through, mode)
    }

    /// What the pending batch says about a block's strip record: `Some`
    /// when it puts or removes one (`Some(None)` for a remove), `None`
    /// when the flushed rows stand. `merge` keeps puts and removes disjoint
    /// across batches, but one batch can carry both for a hash, and the
    /// stores apply a batch's puts before its removes. So a remove wins
    /// here, as it will at the flush.
    fn pending_opreturn_strip(&self, hash: &BlockHash) -> Option<Option<Vec<u8>>> {
        let pending = self.pending_batch.lock();
        if pending.opreturn_strip_removes.contains(hash) {
            Some(None)
        } else {
            pending
                .opreturn_strip_puts
                .iter()
                .rev()
                .find(|(h, _)| h == hash)
                .map(|(_, record)| Some(record.clone()))
        }
    }

    fn pending_tx_loc(&self, txid: &Txid) -> PendingTxLoc {
        let pending = self.pending_batch.lock();
        if let Some((_, seq)) = pending.tx_loc_puts.iter().find(|(t, _)| t == txid) {
            PendingTxLoc::Put(*seq)
        } else if pending.tx_loc_removes.contains(txid) {
            PendingTxLoc::Removed
        } else {
            PendingTxLoc::Untouched
        }
    }

    /// The ordinal the flushed rows give a transaction: the LRU first,
    /// which mirrors the inner store, then the inner store itself.
    fn flushed_tx_seq(&self, txid: &Txid) -> Option<u64> {
        if let Some(&seq) = self.tx_loc_cache.lock().get(txid) {
            return Some(seq);
        }
        self.inner.get_tx_seq(txid)
    }
}

impl Store for CoinCache {
    fn get_opreturn_strip(&self, hash: &BlockHash) -> Result<Option<Vec<u8>>, StoreError> {
        match self.pending_opreturn_strip(hash) {
            Some(pending) => Ok(pending),
            None => self.inner.get_opreturn_strip(hash),
        }
    }

    fn opreturn_strip_meta(&self) -> Result<Option<Vec<u8>>, StoreError> {
        if let Some(meta) = self.pending_batch.lock().opreturn_strip_meta.clone() {
            return Ok(Some(meta));
        }
        self.inner.opreturn_strip_meta()
    }

    /// Straight to the inner store: strip records travel in coin-free
    /// batches, which skip the pending batch, so nothing is held back here
    /// but the odd removal riding a coin batch, for at most a flush.
    fn for_each_opreturn_strip(
        &self,
        f: &mut dyn FnMut(&BlockHash, &[u8]),
    ) -> Result<(), StoreError> {
        self.inner.for_each_opreturn_strip(f)
    }

    /// Straight to the inner store. A strip remove still pending here finds
    /// no family at its flush and is skipped, as for a node that never
    /// stripped.
    fn drop_opreturn_strip_cf(&self) -> Result<(), StoreError> {
        self.inner.drop_opreturn_strip_cf()
    }

    fn get_coin(&self, outpoint: &OutPoint) -> Option<Coin> {
        // Snapshot the invalidation generation BEFORE the dirty check: if
        // a batch pops this outpoint from `clean` after this load, the
        // guarded populate below must notice and skip (issue #583).
        let generation = self.clean_gen.load(Ordering::Relaxed);

        // 1. Check dirty map
        {
            let dirty = self.dirty.read();
            if let Some(entry) = dirty.get(outpoint) {
                return match entry {
                    DirtyEntry::Present { coin, .. } => Some(coin.clone()),
                    DirtyEntry::Spent { .. } => None,
                };
            }
        }

        // 2. Check clean LRU
        {
            let mut clean = self.clean.lock();
            if let Some(coin) = clean.get(outpoint) {
                return Some(coin.clone());
            }
        }

        // 3. Cache miss — read from backing store, populate LRU (auto-evicts
        // if full). The populate is guarded: if any coin batch was absorbed
        // since the snapshot, this read may predate a disconnect's
        // invalidation of exactly this outpoint, and caching it would
        // resurrect a retired coin (#583). The caller still gets the value
        // it read — only the cache insert is skipped.
        let coin = self.inner.get_coin(outpoint)?;
        {
            let mut clean = self.clean.lock();
            if self.clean_gen.load(Ordering::Relaxed) == generation {
                clean.put(*outpoint, coin.clone());
            }
        }
        Some(coin)
    }

    fn has_coin(&self, outpoint: &OutPoint) -> bool {
        {
            let dirty = self.dirty.read();
            if let Some(entry) = dirty.get(outpoint) {
                return matches!(entry, DirtyEntry::Present { .. });
            }
        }
        {
            let mut clean = self.clean.lock();
            if clean.get(outpoint).is_some() {
                return true;
            }
        }
        self.inner.has_coin(outpoint)
    }

    fn write_batch(&self, batch: StoreBatch) -> Result<(), StoreError> {
        // Use the cache's currently-configured mode; the explicit-mode
        // path runs through `write_batch_mode` instead.
        self.write_batch_mode(batch, self.current_write_mode())
    }

    fn write_batch_mode(&self, batch: StoreBatch, mode: WriteMode) -> Result<(), StoreError> {
        self.absorb_batch(batch, mode).map_err(|(_, e)| e)
    }

    /// Layered-store caveat (see the trait doc): on a pass-through failure
    /// the returned batch is the *filtered pass-through remainder*, not the
    /// caller's original — coins and the tip were already absorbed into the
    /// cache (where they are safe: the failure did not touch them), overlay
    /// LRUs were updated, dominated entries were filtered out, and
    /// superseded pending rows were cleared. Replaying the returned batch
    /// restores the correct final state; comparing it to the input does
    /// not.
    fn write_batch_recoverable(
        &self,
        batch: StoreBatch,
        mode: WriteMode,
    ) -> Result<(), (Option<Box<StoreBatch>>, StoreError)> {
        self.absorb_batch(batch, mode)
    }

    fn flush_durable(&self) -> Result<(), StoreError> {
        // First drain the cache's dirty map to the inner store, then ask the
        // inner store to flush its memtables to SST files. After this returns,
        // the on-disk state includes every write observed so far even with
        // the WAL disabled (BulkLoad mode).
        //
        // Hold the flush-exclusion lock across BOTH steps — and call
        // `flush_inner` rather than `self.flush()` so the single
        // acquisition is non-reentrant — so a concurrent reorg can neither
        // have its partial cache drained here nor have the inner store
        // sync'd to disk mid-reorg. See `flush_guard`.
        let _g = self.flush_guard.lock();
        self.flush_inner()?;
        self.inner.flush_durable()
    }

    fn get_block_index(&self, hash: &BlockHash) -> Option<BlockIndexEntry> {
        if let Some(entry) = self.block_index_cache.lock().get(hash) {
            return Some(entry.clone());
        }
        // The LRU is a cache, not the record. `write_batch` mirrors a
        // coin-carrying batch's `block_index_puts` into it *and* buffers them
        // in `pending_batch`; only the second survives eviction. Falling
        // straight through to `inner` on an LRU miss therefore reads the
        // *pre-connect* status — `store_block`'s `DataStored` — for a block
        // `connect_block` has already stamped `Valid`, because that upgrade
        // is still buffered.
        //
        // That is not a stale-read nuisance: `require_connected_parent` reads
        // exactly this to decide whether a parent was ever connected, so an
        // eviction between two connects turns a healthy parent into
        // `ParentNeverConnected` and refuses to extend the chain. Eviction is
        // cheap to provoke — every `store_block` and every `accept_headers`
        // batch puts to the same LRU, up to 2000 entries per `headers`
        // message, against a capacity of `dbcache_mb * 66.7`.
        //
        // Header and `store_block` batches carry no coins, so they take the
        // `coin_dirty == 0` pass-through and never land here; the pending vec
        // holds one entry per connect/disconnect since the last flush. The
        // scan runs backwards because the buffer is append-only and the last
        // write for a hash wins, matching how `flush_inner` replays it.
        if self.pending_bi_hashes.lock().contains(hash)
            && let Some((_, entry)) = self
                .pending_batch
                .lock()
                .block_index_puts
                .iter()
                .rev()
                .find(|(h, _)| h == hash)
        {
            return Some(entry.clone());
        }
        // A stored block's row waiting for its group commit (`held_rows`).
        if let Some(entry) = self.held_row(hash) {
            return Some(entry);
        }
        self.inner.get_block_index(hash)
    }

    fn get_tip(&self) -> Option<BlockHash> {
        if let Some(tip) = *self.pending_tip.lock() {
            return Some(tip);
        }
        self.inner.get_tip()
    }

    fn get_block_hash_by_height(&self, height: u32) -> Option<BlockHash> {
        if let Some(&hash) = self.height_hash_cache.lock().get(&height) {
            return Some(hash);
        }
        self.inner.get_block_hash_by_height(height)
    }

    fn get_undo(&self, hash: &BlockHash) -> Option<UndoData> {
        if let Some(undo) = self.undo_cache.lock().get(hash) {
            return Some(undo.clone());
        }
        self.inner.get_undo(hash)
    }

    fn read_undo(&self, hash: &BlockHash) -> Result<Option<UndoData>, StoreError> {
        if let Some(undo) = self.undo_cache.lock().get(hash) {
            return Ok(Some(undo.clone()));
        }
        self.inner.read_undo(hash)
    }

    fn get_cumulative_tx_count(&self, hash: &BlockHash) -> Option<u64> {
        if let Some(&count) = self.chain_tx_cache.lock().get(hash) {
            return Some(count);
        }
        self.inner.get_cumulative_tx_count(hash)
    }

    fn chain_tx_backfill_complete(&self) -> bool {
        self.inner.chain_tx_backfill_complete()
    }

    fn prune_height(&self) -> Option<u32> {
        self.inner.prune_height()
    }

    fn set_prune_height(&self, height: u32) -> Result<(), StoreError> {
        self.inner.set_prune_height(height)
    }

    fn mark_chain_tx_backfill_complete(&self) -> Result<(), StoreError> {
        self.inner.mark_chain_tx_backfill_complete()
    }

    /// Diagnostic delegation. The trait default returns Ok with zero
    /// rows, so without this passthrough the blockfile audit would
    /// silently report an empty `block_index` (same shape bug as
    /// PR #193's per-CF diagnostics).
    /// Scans the inner store with the pending block-index writes overlaid.
    ///
    /// Rows still buffered here have not reached the inner store, and the
    /// callers that exist build a parent -> children map out of the scan, so a
    /// bare passthrough silently truncates any subtree whose rows this cache
    /// is still holding. Snapshot the pending state and drop the lock before
    /// the scan: it can be long, and holding the batch lock across it would
    /// stall every writer.
    ///
    /// Overlaying here is what lets a caller mid-write scan the index without
    /// forcing a flush first — a flush the reorg path cannot even take,
    /// because it holds the flush exclusion while it runs.
    fn for_each_block_index(
        &self,
        visit: &mut dyn FnMut(BlockHash, BlockIndexEntry),
    ) -> Result<crate::storage::BlockIndexScanStats, StoreError> {
        let overlaid: std::collections::HashMap<BlockHash, BlockIndexEntry> = {
            // Held store rows first, then the pending batch over them: a
            // block's connect row is newer than its store row. A Vec of puts
            // may name the same hash twice; the last write wins, which is
            // what `collect` into a map gives.
            let mut rows: std::collections::HashMap<BlockHash, BlockIndexEntry> = self
                .held_rows
                .lock()
                .iter()
                .map(|r| (r.hash, r.entry.clone()))
                .collect();
            let pending = self.pending_batch.lock();
            rows.extend(pending.block_index_puts.iter().cloned());
            rows
        };
        // The overlaid rows first: a scan of the inner store can fail
        // partway, and a caller that keeps what it reached (the connector's
        // recovery scan) must still have reached these. A stored block's row
        // waits in `held_rows` for up to `HELD_ROWS_MAX_AGE`, so during
        // initial sync the block to connect next is often one of them.
        for (h, entry) in &overlaid {
            visit(*h, entry.clone());
        }
        self.inner.for_each_block_index(&mut |h, entry| {
            if overlaid.contains_key(&h) {
                return;
            }
            visit(h, entry);
        })
    }

    /// Scans the inner store with the pending batch overlaid.
    ///
    /// Rows still buffered here have not reached the inner store, so a bare
    /// passthrough would report a height as absent that this cache is about
    /// to write — and the one caller that exists reads "absent" as "damaged,
    /// rewrite it". Snapshot the pending state and drop the lock before the
    /// scan: it can be long, and holding the batch lock across it would stall
    /// every writer.
    fn for_each_height_hash(
        &self,
        visit: &mut dyn FnMut(u32, BlockHash),
    ) -> Result<crate::storage::HeightHashScanStats, StoreError> {
        let (removed, overlaid) = {
            let pending = self.pending_batch.lock();
            let removed: std::collections::HashSet<u32> =
                pending.height_hash_removes.iter().copied().collect();
            let overlaid: std::collections::HashMap<u32, BlockHash> =
                pending.height_hash_puts.iter().copied().collect();
            (removed, overlaid)
        };
        let stats = self.inner.for_each_height_hash(&mut |height, hash| {
            if removed.contains(&height) || overlaid.contains_key(&height) {
                return;
            }
            visit(height, hash);
        })?;
        for (height, hash) in overlaid {
            visit(height, hash);
        }
        Ok(stats)
    }

    fn coin_count(&self) -> u64 {
        let base = self.inner.coin_count() as i64;
        let delta = self.count_delta.load(Ordering::Relaxed);
        (base + delta).max(0) as u64
    }

    fn for_each_coin_snapshot(
        &self,
        f: &mut dyn FnMut(&OutPoint, &Coin) -> Result<(), StoreError>,
    ) -> Result<crate::storage::CoinSnapshotBase, StoreError> {
        // Pure delegation: the caller is required to flush dirty entries
        // before invoking this (see ChainState::dump_utxo_snapshot), so
        // the inner Store's snapshot already contains every coin and its
        // consistent base.
        self.inner.for_each_coin_snapshot(f)
    }

    fn coin_total_amount(&self) -> u64 {
        let base = self.inner.coin_total_amount() as i64;
        let delta = self.amount_delta.load(Ordering::Relaxed);
        (base + delta).max(0) as u64
    }

    fn utxo_height_hist(&self) -> Vec<u64> {
        self.inner.utxo_height_hist()
    }

    // No overlay for the dirty coins, same as the histogram above: readers
    // flush first. The build needs no flush either. A dirty coin is not in
    // the build's snapshot, and reaches the store in a later batch, which
    // lands in the build's pending deltas, so it is counted exactly once.
    fn utxo_recent_heights(&self) -> Option<crate::storage::RecentHeightWindow> {
        self.inner.utxo_recent_heights()
    }

    fn build_recent_window(
        &self,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<crate::storage::RecentWindowBuild, StoreError> {
        self.inner.build_recent_window(cancel)
    }

    fn get_tx_location(&self, txid: &Txid) -> Option<BlockHash> {
        // A faithful view of the inner store: the LRU is only populated when
        // the inner store actually writes the index (see `write_batch`), so
        // this never reports a row the store does not hold. That matters
        // beyond `getrawtransaction` — `verify_chainstate` counts absent rows
        // through here, and a filter applied at read time would make every
        // row on a non-txindex node read as absent.
        if let Some(&seq) = self.tx_loc_cache.lock().get(txid) {
            // The ordinal is the inner store's, but the block it lands
            // in is resolved through the overlay: a reorg's pending
            // batch can have moved this ordinal into a different block
            // than the one the inner rows still describe.
            let (_first, height) = self.block_of_seq(seq)?;
            return self.get_block_hash_by_height(height);
        }
        self.inner.get_tx_location(txid)
    }

    fn has_txindex(&self) -> bool {
        self.inner.has_txindex()
    }

    fn get_tx_seq(&self, txid: &Txid) -> Option<u64> {
        // Same active-chain-not-flush-bound semantics as `lookup_spend`:
        // a just-connected block's rows sit in `pending_batch` until the
        // flush, and the ordinal families are what every other index
        // resolves through — an ordinal that reads as absent here makes
        // the row that names it look like corruption.
        //
        // The LRU alone is not enough: it is populated only when the
        // inner store has `-txindex`, so on an `-addressindex`-only node
        // it is always empty.
        match self.pending_tx_loc(txid) {
            PendingTxLoc::Put(seq) => Some(seq),
            PendingTxLoc::Removed => None,
            PendingTxLoc::Untouched => self.flushed_tx_seq(txid),
        }
    }

    fn txids_of_seqs(&self, seqs: &[u64]) -> Vec<Option<Txid>> {
        if seqs.is_empty() {
            return Vec::new();
        }
        // One pass over the pending batch for the whole slice, not one
        // per ordinal: this is the batched read the index scans use, and
        // a per-row pending scan would put the scan's cost back.
        let (pending_puts, pending_removes) = {
            let pending = self.pending_batch.lock();
            if pending.txseq_txid_puts.is_empty() && pending.txseq_txid_removes.is_empty() {
                (None, None)
            } else {
                (
                    Some(
                        pending
                            .txseq_txid_puts
                            .iter()
                            .copied()
                            .collect::<std::collections::HashMap<u64, Txid>>(),
                    ),
                    Some(
                        pending
                            .txseq_txid_removes
                            .iter()
                            .copied()
                            .collect::<std::collections::HashSet<u64>>(),
                    ),
                )
            }
        };
        let mut out = self.inner.txids_of_seqs(seqs);
        if let (Some(puts), Some(removes)) = (pending_puts, pending_removes) {
            for (i, seq) in seqs.iter().enumerate() {
                if let Some(txid) = puts.get(seq) {
                    out[i] = Some(*txid);
                } else if removes.contains(seq) {
                    out[i] = None;
                }
            }
        }
        out
    }

    fn block_of_seq(&self, seq: u64) -> Option<(u64, u32)> {
        // The block covering an ordinal is the one with the greatest
        // `first_txseq` not above it. The pending batch holds two kinds
        // of edits to that map: rows for blocks connected since the last
        // flush, which can only improve on the inner answer, and rows
        // for blocks a reorg disconnected, which make the inner answer
        // *wrong* until the flush lands. A disconnected block's row
        // still sits in the inner store, and `seek_for_prev` will find
        // it whenever the replacement chain numbers the same ordinal
        // from a lower base — a replacement block with more transactions
        // than the one it displaced does exactly that. So an inner row
        // the pending batch removed is not a candidate at all, whatever
        // its base; the pending rows are the only truth above the last
        // surviving inner base.
        let (pending_best, removed) = {
            let pending = self.pending_batch.lock();
            let removed: std::collections::HashSet<u64> =
                pending.txseq_block_removes.iter().copied().collect();
            let best = pending
                .txseq_block_puts
                .iter()
                .filter(|(first, _)| *first <= seq && !removed.contains(first))
                .max_by_key(|(first, _)| *first)
                .copied();
            (best, removed)
        };
        let inner = self
            .inner
            .block_of_seq(seq)
            .filter(|(ifirst, _)| !removed.contains(ifirst));
        match (pending_best, inner) {
            (Some((pfirst, pheight)), Some((ifirst, _))) if pfirst >= ifirst => {
                Some((pfirst, pheight))
            }
            (Some((pfirst, pheight)), None) => Some((pfirst, pheight)),
            (_, other) => other,
        }
    }

    fn clear_chainstate(&self) -> Result<(), StoreError> {
        self.note_mutation();
        self.dirty.write().clear();
        self.clean.lock().clear();
        self.dirty_count.store(0, Ordering::Relaxed);
        self.count_delta.store(0, Ordering::Relaxed);
        self.amount_delta.store(0, Ordering::Relaxed);
        *self.pending_tip.lock() = None;
        *self.pending_batch.lock() = StoreBatch::default();
        self.pending_bi_hashes.lock().clear();
        self.block_index_cache.lock().clear();
        self.height_hash_cache.lock().clear();
        self.undo_cache.lock().clear();
        self.tx_loc_cache.lock().clear();
        self.chain_tx_cache.lock().clear();
        self.inner.clear_chainstate()
    }

    fn clear_all(&self) -> Result<(), StoreError> {
        self.note_mutation();
        self.dirty.write().clear();
        self.clean.lock().clear();
        self.dirty_count.store(0, Ordering::Relaxed);
        self.count_delta.store(0, Ordering::Relaxed);
        self.amount_delta.store(0, Ordering::Relaxed);
        *self.pending_tip.lock() = None;
        *self.pending_batch.lock() = StoreBatch::default();
        self.pending_bi_hashes.lock().clear();
        self.block_index_cache.lock().clear();
        self.height_hash_cache.lock().clear();
        self.undo_cache.lock().clear();
        self.tx_loc_cache.lock().clear();
        self.chain_tx_cache.lock().clear();
        // Wiping the store wipes the rows waiting to be written to it. The
        // commit lock is held across the wipe, so no commit writes a row into
        // the wiped store, and the rows are cleared after it, so one held
        // while the wipe ran is dropped too.
        let _commit = self.held_commit.lock();
        let wiped = self.inner.clear_all();
        self.held_rows.lock().clear();
        wiped
    }

    fn get_coins_batch(&self, outpoints: &[OutPoint]) -> Vec<Option<Coin>> {
        if outpoints.is_empty() {
            return Vec::new();
        }

        let mut results: Vec<Option<Coin>> = vec![None; outpoints.len()];
        let mut misses: Vec<(usize, OutPoint)> = Vec::new();

        // Same populate guard as `get_coin` (issue #583); the window here
        // spans an entire batched inner-store read, so it is wider.
        let generation = self.clean_gen.load(Ordering::Relaxed);

        // 1. Check dirty map (single lock acquisition for all keys)
        {
            let dirty = self.dirty.read();
            let mut clean = self.clean.lock();
            for (i, outpoint) in outpoints.iter().enumerate() {
                if let Some(entry) = dirty.get(outpoint) {
                    self.perf_dirty_hits.fetch_add(1, Ordering::Relaxed);
                    results[i] = match entry {
                        DirtyEntry::Present { coin, .. } => Some(coin.clone()),
                        DirtyEntry::Spent { .. } => None,
                    };
                } else if let Some(coin) = clean.get(outpoint) {
                    self.perf_clean_hits.fetch_add(1, Ordering::Relaxed);
                    results[i] = Some(coin.clone());
                } else {
                    misses.push((i, *outpoint));
                }
            }
        }

        // 2. Batch fetch misses from backing store
        if !misses.is_empty() {
            self.perf_store_misses
                .fetch_add(misses.len() as u64, Ordering::Relaxed);
            let miss_outpoints: Vec<OutPoint> = misses.iter().map(|(_, op)| *op).collect();
            let fetched = self.inner.get_coins_batch(&miss_outpoints);
            let mut clean = self.clean.lock();
            let cacheable = self.clean_gen.load(Ordering::Relaxed) == generation;
            for ((idx, outpoint), coin_opt) in misses.into_iter().zip(fetched) {
                if cacheable && let Some(coin) = &coin_opt {
                    clean.put(outpoint, coin.clone());
                }
                results[idx] = coin_opt;
            }
        }

        results
    }

    fn resize_block_cache(&self, bytes: usize) {
        self.inner.resize_block_cache(bytes);
    }

    fn block_cache_capacity_bytes(&self) -> usize {
        self.inner.block_cache_capacity_bytes()
    }

    fn coins_tip_cache_bytes(&self) -> Option<u64> {
        Some(self.clean_cap_bytes)
    }

    fn chainstate_l0_files(&self) -> u64 {
        self.inner.chainstate_l0_files()
    }

    fn chainstate_pending_compaction_bytes(&self) -> u64 {
        self.inner.chainstate_pending_compaction_bytes()
    }

    fn pending_compaction_bytes_by_cf(&self) -> Vec<(&'static str, u64)> {
        self.inner.pending_compaction_bytes_by_cf()
    }

    fn sst_bytes_by_cf(&self) -> Vec<(&'static str, u64)> {
        self.inner.sst_bytes_by_cf()
    }

    fn estimated_keys_by_cf(&self) -> Vec<(&'static str, u64)> {
        self.inner.estimated_keys_by_cf()
    }

    fn compact_chainstate(&self) -> Result<(), StoreError> {
        // Drain pending writes before forcing a compaction so the dirty
        // overlay's contents are visible to the compaction range and
        // included in the resulting SSTs. Without this, a subsequent
        // flush would re-introduce L0 files immediately after the manual
        // compaction completed, making the periodic compactor's effort
        // wasted.
        self.flush()?;
        self.inner.compact_chainstate()
    }

    fn iter_addr_funding(
        &self,
        sh: &crate::index::address::Scripthash,
    ) -> Vec<(crate::index::address::AddrFundingKey, u64)> {
        self.iter_addr_funding_limited(sh, usize::MAX)
    }

    fn iter_addr_funding_limited(
        &self,
        sh: &crate::index::address::Scripthash,
        limit: usize,
    ) -> Vec<(crate::index::address::AddrFundingKey, u64)> {
        // Reads see committed-to-inner-store rows merged with the
        // pending (not-yet-flushed) write batch. Without this merge,
        // queries between a connect_block and the next flush would
        // miss the latest blocks' rows — the address index is
        // chainstate-bound, not flush-bound.
        //
        // RocksDB applies puts-then-removes per CF in
        // `write_batch_mode`, so if a key has both a pending put and a
        // pending remove (e.g. connect-then-disconnect before flush),
        // the on-disk outcome is "removed". We mirror that here so the
        // pre-flush read view matches the post-flush state.
        //
        // The pending rows are ordinal-keyed, as they are on disk, so
        // they are resolved here — through `self`, not `inner`, because
        // a block connected since the last flush has its own ordinal
        // rows in this same pending batch.
        let (pending_removes, pending_raw) = {
            let pending = self.pending_batch.lock();
            let removes: std::collections::HashSet<crate::index::address::AddrFundingKeyV3> =
                pending
                    .addr_funding_removes
                    .iter()
                    .filter(|k| &k.scripthash == sh)
                    .copied()
                    .collect();
            let raw: Vec<(u64, u32, u64)> = pending
                .addr_funding_puts
                .iter()
                .filter(|r| &r.scripthash == sh && !removes.contains(&r.key()))
                .map(|r| (r.txseq, r.vout, r.amount_sat))
                .collect();
            (removes, raw)
        };
        let pending_puts =
            crate::storage::rocksdb_store::resolve_funding_rows_for(self, sh, pending_raw);

        // Round-1 review M4: bound the inner scan. The handler only
        // needs to know "is there more than `cap`?", so asking inner
        // for `limit + 1` rows is enough — pending puts may displace
        // some, but the merged total is still <= limit + 1 + |pending
        // puts|, which the handler then checks against its cap.
        // `limit = usize::MAX` (the unbounded wrapper above) preserves
        // the original "scan everything" behaviour for callers that
        // need a complete view (Esplora's address-balance summing path).
        let inner_limit = limit.saturating_add(1);
        let inner_rows = self.inner.iter_addr_funding_limited(sh, inner_limit);
        // Dedupe by key with pending taking precedence over inner.
        // Without this, an inner row that also has a matching pending
        // put (e.g. a write that bypassed the pending-batch path via
        // the no-coin pass-through, while a coincident pending entry
        // is still buffered) would surface twice in the merged result.
        // Backfill is the first writer that goes through the no-coin
        // pass-through alongside a non-empty pending_batch.
        //
        // Both sides are resolved by now, so the dedup and the
        // pending-remove filter compare resolved keys. A pending remove
        // names an ordinal; the inner row it would hide resolves to the
        // same `(height, txid, vout)`, so translate the removes once
        // rather than resolving every inner row back to an ordinal.
        let removed_resolved: std::collections::HashSet<crate::index::address::AddrFundingKey> =
            crate::storage::rocksdb_store::resolve_funding_rows_for(
                self,
                sh,
                pending_removes
                    .iter()
                    .map(|k| (k.txseq, k.vout, 0u64))
                    .collect(),
            )
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let pending_keys: std::collections::HashSet<crate::index::address::AddrFundingKey> =
            pending_puts.iter().map(|(k, _)| k.clone()).collect();
        let mut all: Vec<(crate::index::address::AddrFundingKey, u64)> = inner_rows
            .into_iter()
            .filter(|(k, _)| !removed_resolved.contains(k) && !pending_keys.contains(k))
            .chain(pending_puts)
            .collect();
        all.sort_by(|(a, _), (b, _)| (a.height, a.txid, a.vout).cmp(&(b.height, b.txid, b.vout)));
        // Round-2 review M3: honor the trait contract — return at
        // most `limit` rows. Without this truncate a large in-flight
        // pending batch could push the merged result past `limit + 1`,
        // weakening the `cap + 1` sentinel handlers rely on.
        // `limit = usize::MAX` (the unbounded wrapper above) is a
        // no-op truncate.
        all.truncate(limit);
        all
    }

    fn iter_addr_spending(
        &self,
        sh: &crate::index::address::Scripthash,
    ) -> Vec<(crate::index::address::AddrSpendingKey, OutPoint)> {
        self.iter_addr_spending_limited(sh, usize::MAX)
    }

    fn iter_addr_spending_limited(
        &self,
        sh: &crate::index::address::Scripthash,
        limit: usize,
    ) -> Vec<(crate::index::address::AddrSpendingKey, OutPoint)> {
        // See iter_addr_funding_limited for the limit + 1 + |pending|
        // bounding rationale, and for why the pending rows are resolved
        // through `self` rather than `inner`.
        let (pending_removes, pending_raw) = {
            let pending = self.pending_batch.lock();
            let removes: std::collections::HashSet<crate::index::address::AddrSpendingKeyV3> =
                pending
                    .addr_spending_removes
                    .iter()
                    .filter(|k| &k.scripthash == sh)
                    .copied()
                    .collect();
            let raw: Vec<(u64, u32, u64, u32)> = pending
                .addr_spending_puts
                .iter()
                .filter(|r| &r.scripthash == sh && !removes.contains(&r.key()))
                .map(|r| (r.txseq, r.vin, r.funding_txseq, r.funding_vout))
                .collect();
            (removes, raw)
        };
        let pending_puts =
            crate::storage::rocksdb_store::resolve_spending_rows_for(self, sh, pending_raw);

        let inner_limit = limit.saturating_add(1);
        let inner_rows = self.inner.iter_addr_spending_limited(sh, inner_limit);
        // Dedupe by key with pending taking precedence over inner.
        // See `iter_addr_funding_limited` for the rationale, including
        // why the pending removes are translated once rather than every
        // inner row being resolved back to an ordinal.
        let removed_resolved: std::collections::HashSet<crate::index::address::AddrSpendingKey> =
            crate::storage::rocksdb_store::resolve_spending_rows_for(
                self,
                sh,
                pending_removes
                    .iter()
                    .map(|k| (k.txseq, k.vin, k.txseq, 0u32))
                    .collect(),
            )
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let pending_keys: std::collections::HashSet<crate::index::address::AddrSpendingKey> =
            pending_puts.iter().map(|(k, _)| k.clone()).collect();
        let mut all: Vec<(crate::index::address::AddrSpendingKey, OutPoint)> = inner_rows
            .into_iter()
            .filter(|(k, _)| !removed_resolved.contains(k) && !pending_keys.contains(k))
            .chain(pending_puts)
            .collect();
        all.sort_by(|(a, _), (b, _)| (a.height, a.txid, a.vin).cmp(&(b.height, b.txid, b.vin)));
        // Round-2 review M3: honor the trait contract — see
        // iter_addr_funding_limited for the rationale.
        all.truncate(limit);
        all
    }

    fn addr_rows_desc(
        &self,
        sh: &crate::index::address::Scripthash,
        below: Option<u64>,
        min_txs: usize,
    ) -> crate::storage::AddrRowsDesc {
        use crate::storage::{AddrRowKey, AddrRowsDesc};
        // The not-yet-flushed rows of `sh`, keyed as on disk, so the merge
        // below is the one the flush will make: the inner rows plus the
        // pending puts, less the pending removes (a put and a remove of one
        // key end up removed, as in `iter_addr_funding_limited`).
        let wanted = |txseq: u64| below.is_none_or(|b| txseq < b);
        let (removes, puts) = {
            let pending = self.pending_batch.lock();
            let removes: std::collections::HashSet<AddrRowKey> = pending
                .addr_funding_removes
                .iter()
                .filter(|k| &k.scripthash == sh)
                .map(|k| AddrRowKey {
                    txseq: k.txseq,
                    spending: false,
                    index: k.vout,
                })
                .chain(
                    pending
                        .addr_spending_removes
                        .iter()
                        .filter(|k| &k.scripthash == sh)
                        .map(|k| AddrRowKey {
                            txseq: k.txseq,
                            spending: true,
                            index: k.vin,
                        }),
                )
                .collect();
            let puts: Vec<AddrRowKey> = pending
                .addr_funding_puts
                .iter()
                .filter(|r| &r.scripthash == sh && wanted(r.txseq))
                .map(|r| AddrRowKey {
                    txseq: r.txseq,
                    spending: false,
                    index: r.vout,
                })
                .chain(
                    pending
                        .addr_spending_puts
                        .iter()
                        .filter(|r| &r.scripthash == sh && wanted(r.txseq))
                        .map(|r| AddrRowKey {
                            txseq: r.txseq,
                            spending: true,
                            index: r.vin,
                        }),
                )
                .collect();
            (removes, puts)
        };
        let inner = self.inner.addr_rows_desc(sh, below, min_txs);
        // The inner run covers every ordinal down to its lowest one. A
        // pending row below that belongs to the next run, which reads the
        // inner rows it has to be merged with.
        let floor = inner.next_below.unwrap_or(0);
        let rows: std::collections::BTreeSet<AddrRowKey> = inner
            .rows
            .into_iter()
            .chain(puts.into_iter().filter(|r| r.txseq >= floor))
            .filter(|r| !removes.contains(r))
            .collect();
        AddrRowsDesc {
            rows: rows.into_iter().rev().collect(),
            next_below: inner.next_below,
        }
    }

    fn create_backfill_temp_cf(&self) -> Result<(), StoreError> {
        self.inner.create_backfill_temp_cf()
    }

    fn drop_backfill_temp_cf(&self) -> Result<(), StoreError> {
        self.inner.drop_backfill_temp_cf()
    }

    fn backfill_temp_cf_exists(&self) -> bool {
        self.inner.backfill_temp_cf_exists()
    }

    fn lookup_backfill_temp(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<(crate::index::address::Scripthash, u64)>, StoreError> {
        self.inner.lookup_backfill_temp(outpoint)
    }

    fn read_backfill_cursor(&self) -> crate::index::address::cursor::BackfillCursor {
        self.inner.read_backfill_cursor()
    }

    fn read_backfill_last_error(&self) -> Option<String> {
        self.inner.read_backfill_last_error()
    }

    fn write_backfill_last_error(&self, msg: &str) -> Result<(), StoreError> {
        self.inner.write_backfill_last_error(msg)
    }

    // Filter-index backfill cursor forwarders (issue #555). Production
    // reads all go through the CoinCache layer; without these, the trait
    // defaults win (`idle()` / `None` / `Err`), so a paused or interrupted
    // filter backfill never auto-resumed after a restart, its failure
    // reason was silently dropped, and `getindexinfo` never showed a
    // `last_error` for the filter index.
    #[cfg(feature = "block-filter-index")]
    fn read_filter_backfill_cursor(&self) -> node_filter_index::cursor::BackfillCursor {
        self.inner.read_filter_backfill_cursor()
    }

    #[cfg(feature = "block-filter-index")]
    fn read_filter_backfill_last_error(&self) -> Option<String> {
        self.inner.read_filter_backfill_last_error()
    }

    #[cfg(feature = "block-filter-index")]
    fn write_filter_backfill_last_error(&self, msg: &str) -> Result<(), StoreError> {
        self.inner.write_filter_backfill_last_error(msg)
    }

    // Index-completeness marker forwarders. Without these, the
    // trait defaults (return `true`) leak through and mask the
    // upgrade-gap detection done at store-open time.
    fn spent_complete(&self) -> bool {
        self.inner.spent_complete()
    }

    fn mark_spent_complete(&self) -> Result<(), StoreError> {
        self.inner.mark_spent_complete()
    }

    fn mark_index_incomplete_after_snapshot(&self) -> Result<(), StoreError> {
        self.inner.mark_index_incomplete_after_snapshot()
    }

    fn tx_index_complete(&self) -> bool {
        self.inner.tx_index_complete()
    }

    fn address_index_complete(&self) -> bool {
        self.inner.address_index_complete()
    }

    fn mark_address_index_complete(&self) -> Result<(), StoreError> {
        self.inner.mark_address_index_complete()
    }

    #[cfg(feature = "block-filter-index")]
    fn get_filter(&self, filter_type: u8, height: u32) -> Option<Vec<u8>> {
        // Pending-batch peek first: the filter row may have been
        // pushed by `connect_block` but not yet flushed to the inner
        // store. The BIP 157 P2P arms and `getblockfilter` need
        // up-to-the-second freshness so the latest mined block
        // becomes queryable as soon as it's connected — without this
        // peek, they would silently 404 until the CoinCache hit a
        // flush threshold. Last-writer-wins by `(filter_type, height)`
        // mirrors `StoreBatch::merge`'s semantics.
        use node_filter_index::FilterKey;
        let key = FilterKey {
            filter_type,
            height,
        };
        let pending = self.pending_batch.lock();
        if pending.filter_removes.contains(&key) {
            return None;
        }
        if let Some(row) = pending.filter_puts.iter().rev().find(|r| r.key == key) {
            return Some(row.filter.clone());
        }
        drop(pending);
        self.inner.get_filter(filter_type, height)
    }

    #[cfg(feature = "block-filter-index")]
    fn get_filter_by_hash(
        &self,
        filter_type: u8,
        block_hash: &[u8; 32],
    ) -> Option<(Vec<u8>, [u8; 32])> {
        // A row a disconnect pushed and the cache has not flushed yet. Never
        // removed, so a pending row and a flushed one agree.
        let pending = self.pending_batch.lock();
        if let Some(row) = pending
            .filter_hash_puts
            .iter()
            .rev()
            .find(|r| r.filter_type == filter_type && r.block_hash == *block_hash)
        {
            return Some((row.filter.clone(), row.header));
        }
        drop(pending);
        self.inner.get_filter_by_hash(filter_type, block_hash)
    }

    #[cfg(feature = "block-filter-index")]
    fn get_filter_digest(&self, filter_type: u8, block_hash: &[u8; 32]) -> Option<[u8; 32]> {
        // A row a connect pushed and the cache has not flushed yet. Never
        // removed, so a pending row and a flushed one agree.
        let pending = self.pending_batch.lock();
        if let Some(row) = pending
            .filter_digest_puts
            .iter()
            .rev()
            .find(|r| r.filter_type == filter_type && r.block_hash == *block_hash)
        {
            return Some(row.filter_hash);
        }
        drop(pending);
        self.inner.get_filter_digest(filter_type, block_hash)
    }

    #[cfg(feature = "block-filter-index")]
    fn put_filter_digests(
        &self,
        rows: &[node_filter_index::FilterDigestRow],
    ) -> Result<(), StoreError> {
        self.inner.put_filter_digests(rows)
    }

    #[cfg(feature = "block-filter-index")]
    fn get_filter_header(&self, filter_type: u8, height: u32) -> Option<[u8; 32]> {
        use node_filter_index::FilterKey;
        let key = FilterKey {
            filter_type,
            height,
        };
        let pending = self.pending_batch.lock();
        if pending.filter_removes.contains(&key) {
            return None;
        }
        if let Some(row) = pending
            .filter_header_puts
            .iter()
            .rev()
            .find(|r| r.key == key)
        {
            return Some(row.header);
        }
        drop(pending);
        self.inner.get_filter_header(filter_type, height)
    }

    #[cfg(feature = "block-filter-index")]
    fn block_filter_index_complete(&self) -> bool {
        self.inner.block_filter_index_complete()
    }

    #[cfg(feature = "block-filter-index")]
    fn mark_block_filter_index_complete(&self) -> Result<(), StoreError> {
        self.inner.mark_block_filter_index_complete()
    }

    #[cfg(feature = "block-filter-index")]
    fn filter_header_chain_checked(&self) -> bool {
        self.inner.filter_header_chain_checked()
    }

    #[cfg(feature = "block-filter-index")]
    fn mark_filter_header_chain_checked(&self) -> Result<(), StoreError> {
        self.inner.mark_filter_header_chain_checked()
    }

    // BIP 352 SP-index forwarders. Always compiled (the SP index follows
    // the address-index model). Without these, the trait defaults
    // (`silent_payment_index_complete` → true, `read_sp_backfill_cursor`
    // → idle) would leak through the CoinCache wrapper and mask both the
    // upgrade-gap detection done at store-open and the persisted backfill
    // cursor, so `getindexinfo` would wrongly report synced and the
    // supervisor would never auto-resume.
    fn get_sp_tweaks_row(&self, height: u32) -> Option<node_sp_index::SpBlockRow> {
        // Pending-batch peek first: a just-connected block's tweak row may
        // not have flushed to the inner store yet. Last-writer-wins by
        // height mirrors `StoreBatch::merge`.
        let pending = self.pending_batch.lock();
        if pending.sp_tweak_removes.contains(&height) {
            return None;
        }
        if let Some((_, row)) = pending
            .sp_tweak_puts
            .iter()
            .rev()
            .find(|(h, _)| *h == height)
        {
            return Some(row.clone());
        }
        drop(pending);
        self.inner.get_sp_tweaks_row(height)
    }

    fn get_sp_tweaks_row_checked(
        &self,
        height: u32,
    ) -> Result<Option<node_sp_index::SpBlockRow>, StoreError> {
        // Mirror `get_sp_tweaks_row`'s pending-batch peek so the wrapper cannot
        // fake an empty height for a row still buffered — then delegate to the
        // inner checked read so a storage/decode error is preserved rather than
        // swallowed into `None` (which would silently gap an unclamped replay).
        let pending = self.pending_batch.lock();
        if pending.sp_tweak_removes.contains(&height) {
            return Ok(None);
        }
        if let Some((_, row)) = pending
            .sp_tweak_puts
            .iter()
            .rev()
            .find(|(h, _)| *h == height)
        {
            return Ok(Some(row.clone()));
        }
        drop(pending);
        self.inner.get_sp_tweaks_row_checked(height)
    }

    fn silent_payment_index_complete(&self) -> bool {
        self.inner.silent_payment_index_complete()
    }

    fn mark_silent_payment_index_complete(&self) -> Result<(), StoreError> {
        self.inner.mark_silent_payment_index_complete()
    }

    fn read_sp_backfill_cursor(&self) -> node_sp_index::cursor::BackfillCursor {
        self.inner.read_sp_backfill_cursor()
    }

    fn read_sp_backfill_last_error(&self) -> Option<String> {
        self.inner.read_sp_backfill_last_error()
    }

    fn write_sp_backfill_last_error(&self, msg: &str) -> Result<(), StoreError> {
        self.inner.write_sp_backfill_last_error(msg)
    }

    fn lookup_spend(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<node_index::SpendingRef>, StoreError> {
        // Same active-chain-not-flush-bound semantics as
        // `iter_addr_spending`: a just-connected block's spend may
        // be sitting in `pending_batch` until flush, so consult it
        // before forwarding to the inner store. Without this,
        // `RocksSpendIndex::spend_of` could return `Ok(None)` for an
        // outpoint that was just spent — and with `spent.complete`
        // true (fresh datadir), the round-3 H2 enforcement would
        // surface that as definitive "unspent". (Round-4 M1.)
        //
        // The pending rows are ordinal-keyed, so the outpoint has to be
        // named that way first — through the pending batch, which is
        // what makes this work for a spend of an output created by the
        // very same unflushed block.
        //
        // Round-1 review: when the pending batch has edited the funding
        // transaction's own `tx_loc`, the inner store's rows for its
        // outputs are keyed under an ordinal a reorg has retired, and
        // every one of them was removed by the same reorg — a spender
        // sits at or above the funding block, and disconnecting the
        // funding block disconnects everything above it first. Those
        // removes name the *old* ordinal, so they cannot be matched
        // against the new one here; the inner rows are simply not
        // consulted. What is spent is then exactly what the pending
        // batch says is spent.
        let (funding_txseq, funding_moved) = match self.pending_tx_loc(&outpoint.txid) {
            PendingTxLoc::Removed => return Ok(None),
            PendingTxLoc::Put(seq) => (seq, true),
            PendingTxLoc::Untouched => match self.flushed_tx_seq(&outpoint.txid) {
                Some(seq) => (seq, false),
                None => return self.inner.lookup_spend(outpoint),
            },
        };
        let key = (funding_txseq, outpoint.vout);
        let (pending_put, pending_remove) = {
            let pending = self.pending_batch.lock();
            // Pending remove takes precedence: the on-disk net effect of
            // remove-then-put is the put (last-writer-wins), but
            // remove-only flips a previously-set entry off. Mirror that.
            (
                pending
                    .spent_puts
                    .iter()
                    .find(|r| r.key() == key)
                    .map(|r| (r.spending_txseq, r.vin)),
                pending.spent_removes.contains(&key),
            )
        };
        if let Some((spending_txseq, vin)) = pending_put {
            // Resolve through `self`, not `inner`: the spending
            // transaction's own ordinal rows are in the same pending
            // batch as the spend row.
            return Ok(resolve_spending_ref_via(self, spending_txseq, vin));
        }
        if pending_remove || funding_moved {
            return Ok(None);
        }
        self.inner.lookup_spend(outpoint)
    }

    fn lookup_spends_of_tx(
        &self,
        txid: &Txid,
    ) -> Result<Vec<(u32, node_index::SpendingRef)>, StoreError> {
        // Same chainstate-bound-not-flush-bound contract as
        // `lookup_spend`. Esplora answers `/tx/:txid/outspends` from
        // here and `/tx/:txid/outspend/:vout` from `lookup_spend`, so
        // an overlay on one and not the other would make the two
        // endpoints disagree about the tip block's own spends.
        // Same reorg rule as `lookup_spend`: a pending `tx_loc` edit for
        // the funding transaction retires every inner row for it.
        let (funding_txseq, funding_moved) = match self.pending_tx_loc(txid) {
            PendingTxLoc::Removed => return Ok(Vec::new()),
            PendingTxLoc::Put(seq) => (seq, true),
            PendingTxLoc::Untouched => match self.flushed_tx_seq(txid) {
                Some(seq) => (seq, false),
                None => return self.inner.lookup_spends_of_tx(txid),
            },
        };
        let (pending_puts, pending_removes) = {
            let pending = self.pending_batch.lock();
            (
                pending
                    .spent_puts
                    .iter()
                    .filter(|r| r.funding_txseq == funding_txseq)
                    .map(|r| (r.vout, r.spending_txseq, r.vin))
                    .collect::<Vec<_>>(),
                pending
                    .spent_removes
                    .iter()
                    .filter(|(seq, _)| *seq == funding_txseq)
                    .map(|(_, vout)| *vout)
                    .collect::<std::collections::HashSet<u32>>(),
            )
        };
        if pending_puts.is_empty() && pending_removes.is_empty() && !funding_moved {
            return self.inner.lookup_spends_of_tx(txid);
        }

        // Pending puts win over the inner row for the same vout; a
        // pending remove with no matching put drops it; a moved funding
        // transaction has no inner rows worth reading.
        let inner_rows = if funding_moved {
            Vec::new()
        } else {
            self.inner.lookup_spends_of_tx(txid)?
        };
        let mut merged: std::collections::BTreeMap<u32, node_index::SpendingRef> = inner_rows
            .into_iter()
            .filter(|(vout, _)| !pending_removes.contains(vout))
            .collect();
        for (vout, spending_txseq, vin) in pending_puts {
            // Resolve through `self`: the spending transaction's own
            // ordinal rows are in the same pending batch.
            if let Some(sref) = resolve_spending_ref_via(self, spending_txseq, vin) {
                merged.insert(vout, sref);
            }
        }
        Ok(merged.into_iter().collect())
    }
}

/// [`resolve_spending_ref`](crate::storage::rocksdb_store) for an
/// arbitrary store — here so the cache can resolve against itself and
/// see its own pending ordinal rows.
fn resolve_spending_ref_via(
    store: &dyn Store,
    spending_txseq: u64,
    vin: u32,
) -> Option<node_index::SpendingRef> {
    let resolved = crate::index::resolve::resolve_txseqs(store, &[spending_txseq])
        .into_iter()
        .next()
        .flatten()?;
    Some(node_index::SpendingRef {
        spending_txid: resolved.txid,
        spending_vin: vin,
        height: resolved.height,
    })
}

#[cfg(test)]
#[path = "coin_cache_electrumbounds_tests.rs"]
mod electrumbounds_tests;

#[cfg(test)]
#[path = "coin_cache_indexgate_tests.rs"]
mod indexgate_tests;

#[cfg(all(test, feature = "block-filter-index"))]
#[path = "coin_cache_filtertail_tests.rs"]
mod filtertail_tests;

#[cfg(test)]
mod tests {
    use super::super::blockindex::{BlockIndexEntry, BlockStatus, work_for_bits};
    use super::super::db::InMemoryStore;
    use super::super::undo::UndoData;
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::pow::CompactTarget;

    fn make_cache(dbcache_mb: u64) -> CoinCache {
        CoinCache::new(Box::new(InMemoryStore::new()), dbcache_mb)
    }

    fn make_coin(amount: u64, height: u32) -> Coin {
        Coin {
            amount,
            script_pubkey: bitcoin::ScriptBuf::new(),
            height,
            coinbase: false,
            txseq: node_index::TXSEQ_UNKNOWN,
        }
    }

    fn make_outpoint(txid_byte: u8, vout: u32) -> OutPoint {
        OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [txid_byte; 32],
            )),
            vout,
        }
    }

    fn make_block_hash(byte: u8) -> BlockHash {
        BlockHash::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array([byte; 32]))
    }

    fn make_test_entry(height: u32) -> BlockIndexEntry {
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        BlockIndexEntry {
            header: genesis.header,
            height,
            status: BlockStatus::Valid,
            num_tx: 1,
            file_number: 0,
            data_pos: 0,
            chainwork: work_for_bits(CompactTarget::from_consensus(0x207fffff)),
        }
    }

    // ---------------------------------------------------------------
    // 0. FRESH elision: the two sides of the invariant it depends on
    // ---------------------------------------------------------------

    /// A coin created and spent inside one flush window must not be in the
    /// store afterwards.
    ///
    /// This pins the observable contract, not the elision. Skipping the write
    /// pair entirely and writing both then removing both reach the same end
    /// state, which is exactly why the `fresh` flag is safe to have — it is an
    /// optimisation underneath a contract, not the contract itself. What would
    /// break the contract is eliding a remove for a coin the store *does*
    /// hold, which is the next test.
    #[test]
    fn fresh_coin_created_and_spent_in_one_window_never_reaches_the_store() {
        let cache = make_cache(10);
        let op = make_outpoint(0x5a, 0);

        let mut put = StoreBatch::default();
        put.coin_puts.push((op, make_coin(7_000, 9)));
        cache.write_batch(put).unwrap();

        let mut spend = StoreBatch::default();
        spend.coin_removes.push((op, 7_000, 9));
        cache.write_batch(spend).unwrap();

        cache.flush().unwrap();
        cache.drop_read_overlays(); // read the store itself

        assert!(
            cache.get_coin(&op).is_none(),
            "the coin must not be in the store"
        );
    }

    /// The other side, and the one that matters: spending a coin the store
    /// already holds must remove it. `fresh` must be false here — were the
    /// caller invariant in `write_batch_mode` ever broken so that it were
    /// true, the remove would be elided and the store would keep a spent coin.
    /// A phantom UTXO rather than a lost one.
    #[test]
    fn spending_a_store_resident_coin_emits_a_real_remove() {
        let inner = InMemoryStore::new();
        let op = make_outpoint(0x5b, 0);
        let mut seed = StoreBatch::default();
        seed.coin_puts.push((op, make_coin(4_200, 3)));
        inner.write_batch(seed).unwrap();
        let cache = CoinCache::new(Box::new(inner), 10);

        assert!(cache.get_coin(&op).is_some(), "seeded into the store");

        let mut spend = StoreBatch::default();
        spend.coin_removes.push((op, 4_200, 3));
        cache.write_batch(spend).unwrap();

        cache.flush().unwrap();
        cache.drop_read_overlays();

        assert!(
            cache.get_coin(&op).is_none(),
            "a spend of a store-resident coin must not be elided"
        );
    }

    // ---------------------------------------------------------------
    // 1. get_coin read-through: inner store hit populates clean LRU
    // ---------------------------------------------------------------
    #[test]
    fn test_get_coin_read_through() {
        let inner = InMemoryStore::new();
        let op = make_outpoint(0x01, 0);
        let coin = make_coin(1000, 1);

        // Seed the inner store directly.
        let mut batch = StoreBatch::default();
        batch.coin_puts.push((op, coin.clone()));
        inner.write_batch(batch).unwrap();

        let cache = CoinCache::new(Box::new(inner), 10);

        // First get_coin — cache miss, reads from inner.
        let c1 = cache.get_coin(&op).unwrap();
        assert_eq!(c1.amount, 1000);

        // Second get_coin — should hit the clean LRU. dirty_count stays 0
        // because read-through only populates clean, not dirty.
        let c2 = cache.get_coin(&op).unwrap();
        assert_eq!(c2.amount, 1000);
        assert_eq!(cache.dirty_count(), 0);
    }

    // ---------------------------------------------------------------
    // 2. Dirty coin takes priority over inner store
    // ---------------------------------------------------------------
    #[test]
    fn test_get_coin_dirty_takes_priority() {
        let inner = InMemoryStore::new();
        let op = make_outpoint(0x02, 0);

        // Seed inner with amount=500.
        let mut seed = StoreBatch::default();
        seed.coin_puts.push((op, make_coin(500, 1)));
        inner.write_batch(seed).unwrap();

        let cache = CoinCache::new(Box::new(inner), 10);

        // Write a dirty coin with amount=999.
        let mut batch = StoreBatch::default();
        batch.coin_puts.push((op, make_coin(999, 2)));
        cache.write_batch(batch).unwrap();

        let c = cache.get_coin(&op).unwrap();
        assert_eq!(c.amount, 999);
    }

    // ---------------------------------------------------------------
    // 3. Spent coin returns None
    // ---------------------------------------------------------------
    #[test]
    fn test_get_coin_spent_returns_none() {
        let cache = make_cache(10);
        let op = make_outpoint(0x03, 0);

        // Add then spend.
        let mut b1 = StoreBatch::default();
        b1.coin_puts.push((op, make_coin(100, 1)));
        cache.write_batch(b1).unwrap();

        let mut b2 = StoreBatch::default();
        b2.coin_removes.push((op, 100, 0));
        cache.write_batch(b2).unwrap();

        assert!(cache.get_coin(&op).is_none());
    }

    // ---------------------------------------------------------------
    // 4. has_coin returns true for dirty Present
    // ---------------------------------------------------------------
    #[test]
    fn test_has_coin_dirty_present() {
        let cache = make_cache(10);
        let op = make_outpoint(0x04, 0);

        let mut batch = StoreBatch::default();
        batch.coin_puts.push((op, make_coin(50, 1)));
        cache.write_batch(batch).unwrap();

        assert!(cache.has_coin(&op));
    }

    // ---------------------------------------------------------------
    // 5. has_coin returns false for dirty Spent
    // ---------------------------------------------------------------
    #[test]
    fn test_has_coin_dirty_spent() {
        let cache = make_cache(10);
        let op = make_outpoint(0x05, 0);

        let mut b1 = StoreBatch::default();
        b1.coin_puts.push((op, make_coin(50, 1)));
        cache.write_batch(b1).unwrap();

        let mut b2 = StoreBatch::default();
        b2.coin_removes.push((op, 50, 0));
        cache.write_batch(b2).unwrap();

        assert!(!cache.has_coin(&op));
    }

    // ---------------------------------------------------------------
    // 6. write_batch absorbs coins into dirty map
    // ---------------------------------------------------------------
    #[test]
    fn test_write_batch_absorbs_coins() {
        let cache = make_cache(10);

        let mut batch = StoreBatch::default();
        batch
            .coin_puts
            .push((make_outpoint(0x10, 0), make_coin(100, 1)));
        batch
            .coin_puts
            .push((make_outpoint(0x11, 0), make_coin(200, 2)));
        cache.write_batch(batch).unwrap();

        assert_eq!(cache.dirty_count(), 2);
    }

    // ---------------------------------------------------------------
    // 7. write_batch tracks count_delta and amount_delta
    // ---------------------------------------------------------------
    #[test]
    fn test_write_batch_tracks_deltas() {
        let cache = make_cache(10);

        // Add two coins: amounts 1000 and 2000.
        let mut b1 = StoreBatch::default();
        b1.coin_puts
            .push((make_outpoint(0x20, 0), make_coin(1000, 1)));
        b1.coin_puts
            .push((make_outpoint(0x21, 0), make_coin(2000, 2)));
        cache.write_batch(b1).unwrap();

        assert_eq!(cache.count_delta.load(Ordering::Relaxed), 2);
        assert_eq!(cache.amount_delta.load(Ordering::Relaxed), 3000);

        // Remove one coin (spent amount = 1000).
        let mut b2 = StoreBatch::default();
        b2.coin_removes.push((make_outpoint(0x20, 0), 1000, 0));
        cache.write_batch(b2).unwrap();

        assert_eq!(cache.count_delta.load(Ordering::Relaxed), 1);
        assert_eq!(cache.amount_delta.load(Ordering::Relaxed), 2000);
    }

    // ---------------------------------------------------------------
    // 8. flush writes coins to inner store
    // ---------------------------------------------------------------
    #[test]
    fn test_flush_writes_to_inner() {
        let inner = InMemoryStore::new();
        let cache = CoinCache::new(Box::new(inner), 10);

        let op = make_outpoint(0x30, 0);
        let mut batch = StoreBatch::default();
        batch.coin_puts.push((op, make_coin(7777, 5)));
        cache.write_batch(batch).unwrap();

        // Before flush — inner should NOT have the coin (it's only in dirty).
        // We can't easily access inner through CoinCache, but after flush
        // we can verify via the cache itself (which will read-through).
        cache.flush().unwrap();

        // After flush, dirty is empty. get_coin should read-through from inner.
        assert_eq!(cache.dirty_count(), 0);
        let c = cache.get_coin(&op).unwrap();
        assert_eq!(c.amount, 7777);
    }

    // ---------------------------------------------------------------
    // 9. flush clears dirty count
    // ---------------------------------------------------------------
    #[test]
    fn test_flush_clears_dirty() {
        let cache = make_cache(10);

        let mut batch = StoreBatch::default();
        batch
            .coin_puts
            .push((make_outpoint(0x40, 0), make_coin(100, 1)));
        batch
            .coin_puts
            .push((make_outpoint(0x41, 0), make_coin(200, 2)));
        batch.coin_removes.push((make_outpoint(0x42, 0), 300, 0));
        cache.write_batch(batch).unwrap();

        assert_eq!(cache.dirty_count(), 3);
        cache.flush().unwrap();
        assert_eq!(cache.dirty_count(), 0);
    }

    // ---------------------------------------------------------------
    // 10. flush resets deltas to zero
    // ---------------------------------------------------------------
    #[test]
    fn test_flush_resets_deltas() {
        let cache = make_cache(10);

        let mut batch = StoreBatch::default();
        batch
            .coin_puts
            .push((make_outpoint(0x50, 0), make_coin(500, 1)));
        cache.write_batch(batch).unwrap();

        assert_ne!(cache.count_delta.load(Ordering::Relaxed), 0);
        assert_ne!(cache.amount_delta.load(Ordering::Relaxed), 0);

        cache.flush().unwrap();

        assert_eq!(cache.count_delta.load(Ordering::Relaxed), 0);
        assert_eq!(cache.amount_delta.load(Ordering::Relaxed), 0);
    }

    // ---------------------------------------------------------------
    // 11. flush includes pending tip
    // ---------------------------------------------------------------
    #[test]
    fn test_flush_includes_pending_tip() {
        let cache = make_cache(10);
        let tip_hash = make_block_hash(0xAA);

        // Set tip via write_batch (needs a coin to trigger buffering path,
        // but tip is set regardless).
        let batch = StoreBatch {
            tip: Some(tip_hash),
            coin_puts: vec![(make_outpoint(0x60, 0), make_coin(1, 1))],
            ..Default::default()
        };
        cache.write_batch(batch).unwrap();

        // pending_tip is set, but inner store doesn't have it yet.
        // After flush, inner should have it, and get_tip reads through.
        cache.flush().unwrap();
        assert_eq!(cache.get_tip().unwrap(), tip_hash);
    }

    // ---------------------------------------------------------------
    // 12. flush includes pending non-coin batch data
    // ---------------------------------------------------------------
    #[test]
    fn test_flush_includes_pending_batch() {
        let cache = make_cache(10);
        let bh = make_block_hash(0xBB);
        let entry = make_test_entry(10);

        // Batch with coins + block_index — non-coins are buffered.
        let mut batch = StoreBatch::default();
        batch
            .coin_puts
            .push((make_outpoint(0x70, 0), make_coin(1, 1)));
        batch.block_index_puts.push((bh, entry.clone()));
        cache.write_batch(batch).unwrap();

        // Before flush: block_index is in overlay cache but check that
        // after flush it's persisted by clearing the overlay and re-reading.
        cache.flush().unwrap();
        cache.block_index_cache.lock().clear();
        let recovered = cache.get_block_index(&bh).unwrap();
        assert_eq!(recovered.height, 10);
    }

    // ---------------------------------------------------------------
    // 13. Non-coin batch passes through immediately
    // ---------------------------------------------------------------
    #[test]
    fn test_no_coin_batch_passes_through() {
        let cache = make_cache(10);
        let bh = make_block_hash(0xCC);
        let entry = make_test_entry(20);

        // Batch with block_index only (no coins).
        let mut batch = StoreBatch::default();
        batch.block_index_puts.push((bh, entry.clone()));
        cache.write_batch(batch).unwrap();

        // Should be in inner immediately — clear overlay and verify.
        cache.block_index_cache.lock().clear();
        let recovered = cache.get_block_index(&bh).unwrap();
        assert_eq!(recovered.height, 20);
    }

    // ---------------------------------------------------------------
    // 14. Coin batch buffers non-coin data until flush
    // ---------------------------------------------------------------
    #[test]
    fn test_coin_batch_buffers_non_coins() {
        let cache = make_cache(10);
        let bh = make_block_hash(0xDD);
        let entry = make_test_entry(30);

        // Batch with coins + block_index.
        let mut batch = StoreBatch::default();
        batch
            .coin_puts
            .push((make_outpoint(0x80, 0), make_coin(1, 1)));
        batch.block_index_puts.push((bh, entry.clone()));
        cache.write_batch(batch).unwrap();

        // Before flush: clear overlay — inner should NOT have it yet.
        cache.block_index_cache.lock().clear();
        // The inner doesn't have the block_index entry yet because it was buffered.
        // get_block_index falls through to inner, which returns None.
        // But wait — CoinCache::get_block_index checks overlay first, then inner.
        // We cleared the overlay, so it should go to inner. Since the batch with
        // coins buffers non-coin ops, inner should not have it.
        assert!(cache.inner.get_block_index(&bh).is_none());

        cache.flush().unwrap();

        // After flush, inner should have it.
        let recovered = cache.inner.get_block_index(&bh).unwrap();
        assert_eq!(recovered.height, 30);
    }

    /// An evicted LRU entry must not resurrect the pre-connect status.
    ///
    /// `store_block` writes `DataStored` through the coin-less pass-through,
    /// so it lands in the inner store. `connect_block` upgrades it to `Valid`
    /// in a batch that carries coins, so that upgrade is buffered and only
    /// *mirrored* into the LRU. If the LRU drops it before the flush,
    /// `get_block_index` must still report `Valid` — `require_connected_parent`
    /// reads this to decide whether a parent was ever connected, and reading
    /// the inner store's stale `DataStored` refuses to extend a healthy chain.
    #[test]
    fn buffered_block_index_survives_lru_eviction() {
        let cache = make_cache(10);
        let bh = make_block_hash(0xDE);

        // store_block: no coins, so this passes through to the inner store.
        let mut stored = make_test_entry(41);
        stored.status = BlockStatus::DataStored;
        let mut batch = StoreBatch::default();
        batch.block_index_puts.push((bh, stored));
        cache.write_batch(batch).unwrap();
        assert_eq!(
            cache.inner.get_block_index(&bh).unwrap().status,
            BlockStatus::DataStored,
        );

        // connect_block: carries coins, so the Valid upgrade is buffered.
        let mut batch = StoreBatch::default();
        batch
            .coin_puts
            .push((make_outpoint(0x81, 0), make_coin(1, 1)));
        batch.block_index_puts.push((bh, make_test_entry(41)));
        cache.write_batch(batch).unwrap();

        // The inner store still holds the pre-connect status...
        assert_eq!(
            cache.inner.get_block_index(&bh).unwrap().status,
            BlockStatus::DataStored,
        );
        // ...so once the LRU evicts the mirrored copy, the pending batch is
        // the only remaining witness that this block was connected.
        cache.block_index_cache.lock().clear();
        assert_eq!(
            cache.get_block_index(&bh).unwrap().status,
            BlockStatus::Valid,
            "an evicted LRU entry fell through to the inner store's pre-connect status",
        );
    }

    /// A flush must not resurrect a status the node deliberately retired.
    ///
    /// `mark_subtree_invalid` and `prune_blocks` write block-index entries with
    /// no coins attached, so they take the pass-through and land in the inner
    /// store immediately. If the buffered `Valid` from the earlier connect were
    /// left in place, `flush_inner` would replay it afterwards and put the
    /// block back to `Valid` — undoing an invalidate or a prune at the next
    /// flush.
    #[test]
    fn a_passthrough_write_supersedes_the_buffered_entry() {
        let cache = make_cache(10);
        let bh = make_block_hash(0xDF);

        // connect_block: coins attached, so the Valid entry is buffered.
        let mut batch = StoreBatch::default();
        batch
            .coin_puts
            .push((make_outpoint(0x82, 0), make_coin(1, 1)));
        batch.block_index_puts.push((bh, make_test_entry(42)));
        cache.write_batch(batch).unwrap();

        // invalidate_block: no coins, so this goes straight to the inner store.
        let mut invalid = make_test_entry(42);
        invalid.status = BlockStatus::Invalid;
        let mut batch = StoreBatch::default();
        batch.block_index_puts.push((bh, invalid));
        cache.write_batch(batch).unwrap();
        assert_eq!(
            cache.get_block_index(&bh).unwrap().status,
            BlockStatus::Invalid,
        );

        cache.flush().unwrap();
        assert_eq!(
            cache.inner.get_block_index(&bh).unwrap().status,
            BlockStatus::Invalid,
            "the flush replayed a stale buffered entry over a newer write",
        );
    }

    // ---------------------------------------------------------------
    // 15. Overlay block_index cache
    // ---------------------------------------------------------------
    #[test]
    fn test_overlay_block_index() {
        let cache = make_cache(10);
        let bh = make_block_hash(0xE0);
        let entry = make_test_entry(40);

        let mut batch = StoreBatch::default();
        batch.block_index_puts.push((bh, entry.clone()));
        cache.write_batch(batch).unwrap();

        let recovered = cache.get_block_index(&bh).unwrap();
        assert_eq!(recovered.height, 40);
    }

    // ---------------------------------------------------------------
    // 16. Overlay height_hash cache
    // ---------------------------------------------------------------
    #[test]
    fn test_overlay_height_hash() {
        let cache = make_cache(10);
        let bh = make_block_hash(0xE1);

        let mut batch = StoreBatch::default();
        batch.height_hash_puts.push((100, bh));
        cache.write_batch(batch).unwrap();

        assert_eq!(cache.get_block_hash_by_height(100).unwrap(), bh);
    }

    /// A reorg's remove and the replacement block's put for the SAME height
    /// coalesce into one pending batch. They must not annihilate each other:
    /// the put is the later op, so the replacement block's hash has to
    /// survive the flush.
    ///
    /// This was a real defect. Two heights in the middle of a healthy active
    /// chain answered `-8: Block height out of range` on a synced mainnet
    /// node — but only after a restart, because the warm in-memory height
    /// cache sees the ops in correct per-call order and masks the loss for as
    /// long as the process lives.
    #[test]
    fn height_hash_put_after_remove_in_one_pending_batch_survives_flush() {
        let cache = make_cache(10);
        let new_hash = make_block_hash(0xB1);
        const H: u32 = 956337;

        // Coins dirty => non-coin ops are BUFFERED into `pending_batch`
        // rather than passed straight through to the store.
        let mut warm = StoreBatch::default();
        warm.coin_puts
            .push((make_outpoint(0x01, 0), make_coin(50, 1)));
        cache.write_batch(warm).unwrap();

        // 1. The reorg disconnects the old block at height H.
        let mut disconnect = StoreBatch::default();
        disconnect
            .coin_puts
            .push((make_outpoint(0x02, 0), make_coin(51, 1)));
        disconnect.height_hash_removes.push(H);
        cache.write_batch(disconnect).unwrap();

        // 2. The replacement block connects at the SAME height.
        let mut connect = StoreBatch::default();
        connect
            .coin_puts
            .push((make_outpoint(0x03, 0), make_coin(52, 1)));
        connect.height_hash_puts.push((H, new_hash));
        cache.write_batch(connect).unwrap();

        // The merge resolved the collision in favour of the later op, so the
        // pending batch no longer carries both.
        {
            let pending = cache.pending_batch.lock();
            assert!(!pending.height_hash_removes.contains(&H));
            assert!(pending.height_hash_puts.iter().any(|(h, _)| *h == H));
        }

        assert_eq!(
            cache.get_block_hash_by_height(H),
            Some(new_hash),
            "warm cache"
        );

        cache.flush_durable().unwrap();

        // Read as a restarted node does: nothing in the in-memory height
        // cache, straight through to whatever actually persisted.
        cache.height_hash_cache.lock().pop(&H);
        assert_eq!(
            cache.get_block_hash_by_height(H),
            Some(new_hash),
            "height {H} lost: a put and a remove for the same height survived \
             into one batch, and `write_batch` applies every put before every \
             remove"
        );
    }

    /// The height-index scan must see rows that are still buffered here.
    ///
    /// Its only caller reads "no row" as "damaged, rederive it", so a bare
    /// passthrough to the inner store would have the audit rebuild heights
    /// this cache was about to write anyway — and, worse, miss that a pending
    /// remove had already retired a row the inner store still holds.
    #[test]
    fn height_hash_scan_overlays_the_pending_batch() {
        let cache = make_cache(10);
        let committed = make_block_hash(0xC0);
        let buffered = make_block_hash(0xC1);

        // Land one row in the inner store with no coins dirty (pass-through).
        let mut through = StoreBatch::default();
        through.height_hash_puts.push((100, committed));
        cache.write_batch(through).unwrap();

        // Now dirty the coins so subsequent index ops buffer instead.
        let mut warm = StoreBatch::default();
        warm.coin_puts
            .push((make_outpoint(0x41, 0), make_coin(50, 1)));
        cache.write_batch(warm).unwrap();

        let mut buffered_batch = StoreBatch::default();
        buffered_batch
            .coin_puts
            .push((make_outpoint(0x42, 0), make_coin(51, 1)));
        buffered_batch.height_hash_puts.push((101, buffered));
        buffered_batch.height_hash_removes.push(100);
        cache.write_batch(buffered_batch).unwrap();

        let mut seen: std::collections::HashMap<u32, BlockHash> = std::collections::HashMap::new();
        cache
            .for_each_height_hash(&mut |h, hash| {
                seen.insert(h, hash);
            })
            .unwrap();

        assert_eq!(
            seen.get(&101),
            Some(&buffered),
            "a buffered put must be visible or the audit rewrites it"
        );
        assert_eq!(
            seen.get(&100),
            None,
            "a buffered remove must hide the inner store's row"
        );
    }

    /// The mirror case, which is what stops the fix from being "apply removes
    /// before puts". Connect then disconnect at the same height inside one
    /// pending batch has to leave the row GONE — the remove is the later op.
    #[test]
    fn height_hash_remove_after_put_in_one_pending_batch_leaves_no_row() {
        let cache = make_cache(10);
        const H: u32 = 956337;

        let mut warm = StoreBatch::default();
        warm.coin_puts
            .push((make_outpoint(0x21, 0), make_coin(50, 1)));
        cache.write_batch(warm).unwrap();

        let mut connect = StoreBatch::default();
        connect
            .coin_puts
            .push((make_outpoint(0x22, 0), make_coin(51, 1)));
        connect.height_hash_puts.push((H, make_block_hash(0xB3)));
        cache.write_batch(connect).unwrap();

        let mut disconnect = StoreBatch::default();
        disconnect
            .coin_puts
            .push((make_outpoint(0x23, 0), make_coin(52, 1)));
        disconnect.height_hash_removes.push(H);
        cache.write_batch(disconnect).unwrap();

        cache.flush_durable().unwrap();
        cache.height_hash_cache.lock().pop(&H);
        assert_eq!(
            cache.get_block_hash_by_height(H),
            None,
            "height {H} resurrected: the disconnect was the later op"
        );
    }

    /// The cache re-materialises a `StoreBatch` three times — the
    /// `has_non_coin` gate, the pass-through literal, and the buffered
    /// `keyed` literal — and every one of them enumerates fields by
    /// name. A field missing from any of the three is dropped in
    /// silence: no error, no log, just a row that never reaches disk.
    /// This walks a batch carrying one row in every field through the
    /// buffered path (the one with a `..Default::default()` and so the
    /// one that can silently omit), flushes, and reads each back.
    #[test]
    fn coin_cache_forwards_every_batch_field() {
        let cache = make_cache(64);
        let txid = bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
            [0x5a; 32],
        ));
        let hash = make_block_hash(0x5b);

        let mut batch = StoreBatch::default();
        // A coin forces the buffered branch: with `coin_dirty == 0` the
        // whole batch takes the pass-through literal instead.
        batch
            .coin_puts
            .push((make_outpoint(0x5c, 0), make_coin(77, 1)));
        batch.height_hash_puts.push((9, hash));
        batch.tx_loc_puts.push((txid, 4));
        batch.txseq_txid_puts.push((4, txid));
        batch.txseq_block_puts.push((4, 9));
        batch.chain_tx_puts.push((hash, 5));
        cache.write_batch(batch).unwrap();
        cache.flush_durable().unwrap();
        cache.tx_loc_cache.lock().pop(&txid);

        assert_eq!(cache.get_block_hash_by_height(9), Some(hash));
        assert_eq!(cache.get_cumulative_tx_count(&hash), Some(5));
        assert_eq!(
            cache.get_tx_seq(&txid),
            Some(4),
            "tx_loc_puts dropped by one of the three batch literals"
        );
        assert_eq!(
            cache.txids_of_seqs(&[4]),
            vec![Some(txid)],
            "txseq_txid_puts dropped by one of the three batch literals"
        );
        assert!(
            cache.has_coin(&make_outpoint(0x5c, 0)),
            "the coin itself must survive the round trip"
        );
    }

    /// During IBD the chain runs in BulkLoad mode and blocks connect far
    /// faster than the cache flushes, so `connect_block`'s read of the
    /// parent's cumulative transaction count almost always lands on a row
    /// that is still only in the pending batch. Since schema 4 that read
    /// is the source of every index row's key and is fail-closed, so a
    /// cache that could not serve it would refuse to connect the second
    /// block of every flush window — which no test would have caught,
    /// because the small chains unit tests build fit inside one window.
    #[test]
    fn coin_cache_serves_parent_chain_tx_from_pending_batch_under_bulkload() {
        // A cache big enough that 3000 blocks' worth of writes never
        // trigger an automatic flush.
        let cache = make_cache(512);
        cache.set_write_mode(WriteMode::BulkLoad);

        // Distinct hashes: the counter is keyed by block hash, and a
        // collision would let a wrong answer look right.
        let block_hash = |i: u64| {
            BlockHash::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array({
                let mut b = [0u8; 32];
                b[..8].copy_from_slice(&i.to_le_bytes());
                b
            }))
        };

        const BLOCKS: u64 = 3_000;
        let mut running = 0u64;
        for i in 0..BLOCKS {
            let hash = block_hash(i);

            // What `connect_block` does: read the parent's count, add
            // this block's transactions, write the result.
            if i > 0 {
                assert_eq!(
                    cache.get_cumulative_tx_count(&block_hash(i - 1)),
                    Some(running),
                    "block {i}: the parent's count must be visible before the flush; \
                     connect_block fails closed without it"
                );
            }
            let num_tx = (i % 5) + 1;
            running += num_tx;

            let mut batch = StoreBatch::default();
            // A coin, so the batch buffers rather than passing straight
            // through — the pass-through path is not the one under test.
            batch
                .coin_puts
                .push((make_outpoint((i % 251) as u8, i as u32), make_coin(10, 1)));
            batch.chain_tx_puts.push((hash, running));
            cache.write_batch(batch).unwrap();
        }

        cache.flush_durable().unwrap();
        assert_eq!(
            cache.get_cumulative_tx_count(&block_hash(BLOCKS - 1)),
            Some(running),
            "the series must survive the flush intact"
        );
    }

    /// Same defect on the txindex, with a more routine trigger: a reorg
    /// removes the displaced block's txids and the replacement chain re-mines
    /// the same transactions, so put and remove collide on one txid. Losing
    /// the row makes `getrawtransaction` report a transaction that IS in the
    /// chain as unknown.
    #[test]
    fn tx_index_put_after_remove_in_one_pending_batch_survives_flush() {
        let cache = make_cache(10);
        let txid = bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
            [0x77; 32],
        ));
        const NEW_SEQ: u64 = 42;

        let mut warm = StoreBatch::default();
        warm.coin_puts
            .push((make_outpoint(0x11, 0), make_coin(50, 1)));
        cache.write_batch(warm).unwrap();

        let mut disconnect = StoreBatch::default();
        disconnect
            .coin_puts
            .push((make_outpoint(0x12, 0), make_coin(51, 1)));
        disconnect.tx_loc_removes.push(txid);
        disconnect.txseq_txid_removes.push(NEW_SEQ);
        cache.write_batch(disconnect).unwrap();

        let mut connect = StoreBatch::default();
        connect
            .coin_puts
            .push((make_outpoint(0x13, 0), make_coin(52, 1)));
        connect.tx_loc_puts.push((txid, NEW_SEQ));
        connect.txseq_txid_puts.push((NEW_SEQ, txid));
        cache.write_batch(connect).unwrap();

        cache.flush_durable().unwrap();
        cache.tx_loc_cache.lock().pop(&txid);
        assert_eq!(
            cache.get_tx_seq(&txid),
            Some(NEW_SEQ),
            "txindex entry lost: `getrawtransaction` would report a tx that IS \
             in the chain as unknown"
        );
        assert_eq!(
            cache.txids_of_seqs(&[NEW_SEQ]),
            vec![Some(txid)],
            "the reverse map lost the same row; every index keyed on this \
             ordinal would resolve to nothing"
        );
    }

    /// Round-1 review (PR 801 M1): a reorg's pending batch removes the
    /// displaced blocks' `txseq_block` rows, but those rows still sit in
    /// the inner store until the flush. When the replacement block is
    /// longer than the one it displaced, an ordinal it now covers used
    /// to belong to the *next* displaced block, whose inner row has a
    /// higher base than the replacement's pending row — and the overlay
    /// preferred the higher base, i.e. a block that is no longer on the
    /// chain. `get_tx_location` resolved through the inner store outright
    /// and never saw the pending rows at all.
    #[test]
    fn block_of_seq_overlay_masks_an_inner_row_the_pending_batch_removed() {
        let cache = make_cache(10);
        let moved = bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
            [0x6a; 32],
        ));

        // On disk: block 5 numbers 10..=19, block 6 numbers 20..=24.
        // `moved` is block 6's third transaction, ordinal 22.
        let (h5_old, h6_old) = (make_block_hash(0x05), make_block_hash(0x06));
        let mut seed = StoreBatch::default();
        for (hash, height, first, num_tx) in [(h5_old, 5u32, 10u64, 10u32), (h6_old, 6, 20, 5)] {
            let mut entry = make_test_entry(height);
            entry.num_tx = num_tx;
            seed.block_index_puts.push((hash, entry));
            seed.height_hash_puts.push((height, hash));
            seed.txseq_block_puts.push((first, height));
        }
        seed.tx_loc_puts.push((moved, 22));
        seed.txseq_txid_puts.push((22, moved));
        cache.write_batch(seed).unwrap();
        cache.flush_durable().unwrap();
        assert_eq!(cache.block_of_seq(22), Some((20, 6)));
        assert_eq!(cache.get_tx_location(&moved), Some(h6_old));

        // Reorg, unflushed: both blocks come off, and the replacement
        // block 5 carries fifteen transactions, so it now numbers
        // 10..=24 and `moved` (still ordinal 22) is inside it.
        let h5_new = make_block_hash(0x55);
        let mut disconnect = StoreBatch::default();
        disconnect.txseq_block_removes.push(20);
        disconnect.txseq_block_removes.push(10);
        disconnect.height_hash_removes.push(6);
        disconnect.tx_loc_removes.push(moved);
        disconnect.txseq_txid_removes.push(22);
        disconnect
            .coin_puts
            .push((make_outpoint(0x12, 0), make_coin(51, 1)));
        cache.write_batch(disconnect).unwrap();
        let mut connect = StoreBatch::default();
        let mut entry = make_test_entry(5);
        entry.num_tx = 15;
        connect.block_index_puts.push((h5_new, entry));
        connect.height_hash_puts.push((5, h5_new));
        connect.txseq_block_puts.push((10, 5));
        connect.tx_loc_puts.push((moved, 22));
        connect.txseq_txid_puts.push((22, moved));
        connect
            .coin_puts
            .push((make_outpoint(0x13, 0), make_coin(52, 1)));
        cache.write_batch(connect).unwrap();

        assert_eq!(
            cache.block_of_seq(22),
            Some((10, 5)),
            "ordinal 22 is in the replacement block 5; the displaced block 6's \
             inner row must not win on its higher base"
        );
        assert_eq!(
            cache.get_tx_location(&moved),
            Some(h5_new),
            "getrawtransaction would name a block the transaction is no longer in"
        );

        // The flush lands the same answer.
        cache.flush_durable().unwrap();
        assert_eq!(cache.block_of_seq(22), Some((10, 5)));
        assert_eq!(cache.get_tx_location(&moved), Some(h5_new));
    }

    /// The txindex mirror: a tx that the replacement chain does *not* re-mine
    /// must stay gone.
    #[test]
    fn tx_index_remove_after_put_in_one_pending_batch_leaves_no_row() {
        let cache = make_cache(10);
        let txid = bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
            [0x78; 32],
        ));

        let mut warm = StoreBatch::default();
        warm.coin_puts
            .push((make_outpoint(0x31, 0), make_coin(50, 1)));
        cache.write_batch(warm).unwrap();

        const SEQ: u64 = 43;
        let mut connect = StoreBatch::default();
        connect
            .coin_puts
            .push((make_outpoint(0x32, 0), make_coin(51, 1)));
        connect.tx_loc_puts.push((txid, SEQ));
        connect.txseq_txid_puts.push((SEQ, txid));
        cache.write_batch(connect).unwrap();

        let mut disconnect = StoreBatch::default();
        disconnect
            .coin_puts
            .push((make_outpoint(0x33, 0), make_coin(52, 1)));
        disconnect.tx_loc_removes.push(txid);
        disconnect.txseq_txid_removes.push(SEQ);
        cache.write_batch(disconnect).unwrap();

        cache.flush_durable().unwrap();
        cache.tx_loc_cache.lock().pop(&txid);
        assert_eq!(
            cache.get_tx_seq(&txid),
            None,
            "txindex row resurrected: the disconnect was the later op"
        );
        assert_eq!(cache.txids_of_seqs(&[SEQ]), vec![None]);
    }

    // ---------------------------------------------------------------
    // 17. Overlay undo cache
    // ---------------------------------------------------------------
    #[test]
    fn test_overlay_undo() {
        let cache = make_cache(10);
        let bh = make_block_hash(0xE2);
        let undo = UndoData {
            spent_coins: vec![make_coin(42, 1)],
        };

        let mut batch = StoreBatch::default();
        batch.undo_puts.push((bh, undo));
        cache.write_batch(batch).unwrap();

        let recovered = cache.get_undo(&bh).unwrap();
        assert_eq!(recovered.spent_coins.len(), 1);
        assert_eq!(recovered.spent_coins[0].amount, 42);
    }

    // ---------------------------------------------------------------
    // 18. Empty flush is a no-op (no error)
    // ---------------------------------------------------------------
    #[test]
    fn test_empty_flush_is_noop() {
        let cache = make_cache(10);
        // Flush with nothing dirty — should succeed without error.
        cache.flush().unwrap();
        assert_eq!(cache.dirty_count(), 0);
    }

    // ---------------------------------------------------------------
    // 19. clear_chainstate clears everything
    // ---------------------------------------------------------------
    #[test]
    fn test_clear_chainstate() {
        let cache = make_cache(10);
        let op = make_outpoint(0xF0, 0);

        // Add a coin, set tip, add block_index overlay.
        let mut batch = StoreBatch::default();
        batch.coin_puts.push((op, make_coin(500, 1)));
        batch.tip = Some(make_block_hash(0xF1));
        batch
            .block_index_puts
            .push((make_block_hash(0xF2), make_test_entry(50)));
        batch.height_hash_puts.push((50, make_block_hash(0xF2)));
        cache.write_batch(batch).unwrap();

        assert!(cache.has_coin(&op));
        assert_eq!(cache.dirty_count(), 1);

        cache.clear_chainstate().unwrap();

        assert!(!cache.has_coin(&op));
        assert_eq!(cache.dirty_count(), 0);
        assert_eq!(cache.count_delta.load(Ordering::Relaxed), 0);
        assert_eq!(cache.amount_delta.load(Ordering::Relaxed), 0);
        assert!(cache.get_tip().is_none());
        // Overlay caches are cleared.
        assert!(cache.block_index_cache.lock().is_empty());
        assert!(cache.height_hash_cache.lock().is_empty());
        assert!(cache.undo_cache.lock().is_empty());
    }

    // ---------------------------------------------------------------
    // 20. default() uses 450 MB budget
    // ---------------------------------------------------------------
    #[test]
    fn test_default_uses_450mb() {
        let cache = CoinCache::default(Box::new(InMemoryStore::new()));
        // 450 MB budget: clean_cap = (450_000_000 * 80 / 100) / 200 = 1_800_000,
        // and dirty coins may fill the same budget before a flush.
        assert_eq!(cache.flush_threshold(), 1_800_000);
    }

    // ---------------------------------------------------------------
    // 21. Larger dbcache produces larger flush_threshold
    // ---------------------------------------------------------------
    #[test]
    fn test_dbcache_scales_caps() {
        let small = make_cache(100);
        let large = make_cache(1000);
        assert!(
            large.flush_threshold() > small.flush_threshold(),
            "large.flush_threshold ({}) should be > small.flush_threshold ({})",
            large.flush_threshold(),
            small.flush_threshold()
        );
    }

    // ---------------------------------------------------------------
    // 22. resize_clean updates BOTH the LRU cap AND the flush threshold
    // ---------------------------------------------------------------
    #[test]
    fn test_resize_clean_updates_flush_threshold() {
        let cache = CoinCache::default(Box::new(InMemoryStore::new()));
        let initial_threshold = cache.flush_threshold();
        assert!(initial_threshold > 0);

        // Shrink to 100_000 entries: the threshold shrinks with it.
        cache.resize_clean(100_000);
        assert_eq!(cache.clean_cap(), 100_000);
        assert_eq!(
            cache.flush_threshold(),
            100_000,
            "threshold should shrink with clean LRU"
        );

        // Grow back: threshold tracks the new cap.
        cache.resize_clean(2_000_000);
        assert_eq!(cache.flush_threshold(), 2_000_000);

        // Shrink to 0 clamps to minimum 1 (never lose reachability of flush).
        cache.resize_clean(0);
        assert_eq!(cache.flush_threshold(), 1);
        assert_eq!(cache.clean_cap(), 1);
    }

    // ---------------------------------------------------------------
    // 22. coin_count() = inner count + delta
    // ---------------------------------------------------------------
    #[test]
    fn test_coin_count_with_delta() {
        let inner = InMemoryStore::new();

        // Seed inner with 3 coins.
        let mut seed = StoreBatch::default();
        seed.coin_puts
            .push((make_outpoint(0xA0, 0), make_coin(100, 1)));
        seed.coin_puts
            .push((make_outpoint(0xA1, 0), make_coin(200, 2)));
        seed.coin_puts
            .push((make_outpoint(0xA2, 0), make_coin(300, 3)));
        inner.write_batch(seed).unwrap();

        let cache = CoinCache::new(Box::new(inner), 10);
        assert_eq!(cache.coin_count(), 3);

        // Add one dirty coin.
        let mut b1 = StoreBatch::default();
        b1.coin_puts
            .push((make_outpoint(0xA3, 0), make_coin(400, 4)));
        cache.write_batch(b1).unwrap();
        assert_eq!(cache.coin_count(), 4);

        // Remove one coin.
        let mut b2 = StoreBatch::default();
        b2.coin_removes.push((make_outpoint(0xA0, 0), 100, 0));
        cache.write_batch(b2).unwrap();
        assert_eq!(cache.coin_count(), 3);
    }

    // ---------------------------------------------------------------
    // 23. coin_total_amount() = inner total + delta
    // ---------------------------------------------------------------
    #[test]
    fn test_coin_total_amount_with_delta() {
        let inner = InMemoryStore::new();

        // Seed inner with total = 100 + 200 = 300.
        let mut seed = StoreBatch::default();
        seed.coin_puts
            .push((make_outpoint(0xB0, 0), make_coin(100, 1)));
        seed.coin_puts
            .push((make_outpoint(0xB1, 0), make_coin(200, 2)));
        inner.write_batch(seed).unwrap();

        let cache = CoinCache::new(Box::new(inner), 10);
        assert_eq!(cache.coin_total_amount(), 300);

        // Add coin with amount 500.
        let mut b1 = StoreBatch::default();
        b1.coin_puts
            .push((make_outpoint(0xB2, 0), make_coin(500, 3)));
        cache.write_batch(b1).unwrap();
        assert_eq!(cache.coin_total_amount(), 800);

        // Remove coin with spent_amount 200.
        let mut b2 = StoreBatch::default();
        b2.coin_removes.push((make_outpoint(0xB1, 0), 200, 0));
        cache.write_batch(b2).unwrap();
        assert_eq!(cache.coin_total_amount(), 600);
    }

    // ---------------------------------------------------------------
    // Regression: flush must complete under concurrent read pressure
    // ---------------------------------------------------------------
    //
    // Before the fix, flush() reacquired dirty.write() for shrink_to_fit()
    // after dropping the initial write lock. With multiple threads
    // continuously holding dirty.read() via get_coins_batch(), the
    // writer was starved indefinitely on reader-preferring RwLock
    // implementations (Linux pthreads default).
    //
    // This test spawns reader threads that hammer get_coin() and
    // get_coins_batch() while the main thread flushes. The flush must
    // complete within a reasonable timeout — if it deadlocks/starves,
    // the test fails.
    #[test]
    fn test_flush_completes_under_concurrent_read_pressure() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering as AOrdering},
        };
        use std::time::{Duration, Instant};

        let cache = Arc::new(make_cache(450));

        // Populate dirty map with enough coins to make flush non-trivial
        let num_coins = 10_000;
        let mut batch = StoreBatch::default();
        for i in 0..num_coins {
            let op = make_outpoint((i % 256) as u8, i as u32);
            batch.coin_puts.push((op, make_coin(1000 + i as u64, 1)));
        }
        cache.write_batch(batch).unwrap();

        // Also populate some coins in the backing store so get_coin has
        // work to do (read-through path)
        {
            let inner_batch = StoreBatch {
                coin_puts: (0..1000u32)
                    .map(|i| (make_outpoint(0xFF, i), make_coin(500, 0)))
                    .collect(),
                ..StoreBatch::default()
            };
            cache.inner.write_batch(inner_batch).unwrap();
        }

        let stop = Arc::new(AtomicBool::new(false));

        // Spawn reader threads that continuously take dirty.read() via
        // get_coin() and get_coins_batch() — this is the exact access
        // pattern that caused write starvation in the old code.
        let num_readers = 8;
        let readers: Vec<_> = (0..num_readers)
            .map(|t| {
                let cache = Arc::clone(&cache);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut i = 0u32;
                    while !stop.load(AOrdering::Relaxed) {
                        // Alternate between single get_coin and batch lookups
                        if i.is_multiple_of(3) {
                            let ops: Vec<_> = (0..100)
                                .map(|j| make_outpoint((t * 31 + j) as u8, j))
                                .collect();
                            let _ = cache.get_coins_batch(&ops);
                        } else {
                            let op = make_outpoint((t * 31 + i % 256) as u8, i);
                            let _ = cache.get_coin(&op);
                        }
                        i = i.wrapping_add(1);
                    }
                })
            })
            .collect();

        // Give readers time to saturate the read lock
        std::thread::sleep(Duration::from_millis(50));

        // Flush must complete promptly despite continuous read pressure.
        // The old code would deadlock here trying to reacquire dirty.write()
        // for shrink_to_fit() while readers hold dirty.read().
        let start = Instant::now();
        cache.flush().expect("flush should succeed");
        let flush_duration = start.elapsed();

        // Signal readers to stop
        stop.store(true, AOrdering::Relaxed);
        for handle in readers {
            handle.join().unwrap();
        }

        // Flush should complete in well under 5 seconds.
        // In practice it takes <100ms. A deadlock would hang forever.
        assert!(
            flush_duration < Duration::from_secs(5),
            "flush took {:?} — possible write starvation",
            flush_duration,
        );

        // Verify flush actually worked: dirty map should be empty
        assert_eq!(cache.dirty_count(), 0);

        // Coins should be accessible via clean LRU after flush
        let op = make_outpoint(0, 0);
        assert!(cache.get_coin(&op).is_some());
    }

    // ---------------------------------------------------------------
    // Write-mode toggle propagates to inner store and is round-trippable.
    // Regression: IBD uses BulkLoad (WAL disabled) during sync and must
    // restore Normal on exit. Since CoinCache mediates the mode via an
    // AtomicU8, this test pins that round-trip.
    // ---------------------------------------------------------------
    #[test]
    fn test_write_mode_round_trip() {
        let cache = make_cache(16);

        // Default is Normal
        assert_eq!(cache.current_write_mode(), WriteMode::Normal);

        // Flip to BulkLoad, confirm visible
        cache.set_write_mode(WriteMode::BulkLoad);
        assert_eq!(cache.current_write_mode(), WriteMode::BulkLoad);

        // Writes succeed in BulkLoad mode (InMemoryStore ignores mode,
        // but this exercises the write_batch_mode path without error)
        let op = make_outpoint(9, 0);
        let coin = make_coin(1_000, 1);
        let batch = StoreBatch {
            coin_puts: vec![(op, coin)],
            ..Default::default()
        };
        cache.write_batch(batch).unwrap();

        // Restore Normal, confirm visible
        cache.set_write_mode(WriteMode::Normal);
        assert_eq!(cache.current_write_mode(), WriteMode::Normal);
    }

    // ---------------------------------------------------------------
    // flush_durable is idempotent and safe to call with no dirty data.
    // Regression: IBD calls flush_durable on completion and every 1000
    // blocks. Must not error on an empty cache.
    // ---------------------------------------------------------------
    #[test]
    fn test_flush_durable_empty_is_ok() {
        let cache = make_cache(16);
        cache
            .flush_durable()
            .expect("empty flush_durable must succeed");
        cache
            .flush_durable()
            .expect("repeated flush_durable must succeed");
    }

    // ---------------------------------------------------------------
    // Pending put + remove for the same address row must net to
    // "removed" on read, matching the puts-then-removes order used
    // when the batch eventually flushes to RocksDB. Otherwise
    // connect+disconnect of an address-touching block before flush
    // would leak stale rows to confirmed_history / status hashes.
    // ---------------------------------------------------------------
    #[test]
    fn test_pending_addr_funding_put_then_remove_nets_to_empty() {
        use crate::index::address::{AddrFundingRowV3, scripthash_of};

        let cache = make_cache(16);
        let sh = scripthash_of(&bitcoin::ScriptBuf::new());
        let txid = bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
            [0x99; 32],
        ));
        // The row names its transaction by ordinal, so the families it
        // resolves through have to exist or the read (correctly) drops
        // it as unresolvable.
        seed_ordinal_block(&cache, 1, 1, &[txid]);

        // Connect-side: stage a funding row in the pending batch.
        let mut connect = StoreBatch::default();
        connect.addr_funding_puts.push(AddrFundingRowV3 {
            scripthash: sh,
            txseq: 1,
            vout: 0,
            amount_sat: 1_000,
        });
        cache.write_batch(connect).unwrap();

        assert_eq!(
            cache.iter_addr_funding(&sh).len(),
            1,
            "pending put must be visible before disconnect"
        );

        // Disconnect-side: stage the matching remove in the same
        // pending batch (no flush in between).
        let mut disconnect = StoreBatch::default();
        disconnect
            .addr_funding_removes
            .push(crate::index::address::AddrFundingKeyV3 {
                scripthash: sh,
                txseq: 1,
                vout: 0,
            });
        cache.write_batch(disconnect).unwrap();

        assert!(
            cache.iter_addr_funding(&sh).is_empty(),
            "pending put + pending remove for same key must net to empty"
        );

        // After flush the on-disk state must agree.
        cache.flush_durable().unwrap();
        assert!(
            cache.iter_addr_funding(&sh).is_empty(),
            "post-flush funding rows must remain empty"
        );
    }

    /// A txid whose internal bytes start with `first` and end with
    /// `last`: `Txid::cmp` is decided by `first`, the display hex by
    /// `last`, so the two orders can be made to disagree.
    fn txid_with_ends(first: u8, last: u8) -> bitcoin::Txid {
        let mut bytes = [0u8; 32];
        bytes[0] = first;
        bytes[31] = last;
        bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(bytes))
    }

    /// The overlay merges flushed and pending rows and sorts the union
    /// into the documented `(height, txid, vout)` order — by `Txid::cmp`,
    /// the order the lockstep merge compares by, not by display hex
    /// (round-1 review, PR 803 H1). Block position, internal order and
    /// display order are three different orders here.
    #[test]
    fn overlay_addr_rows_are_in_txid_order_across_pending_and_flushed() {
        use crate::index::address::{AddrFundingRowV3, AddrSpendingRowV3, scripthash_of};

        let cache = make_cache(16);
        let sh = scripthash_of(&bitcoin::ScriptBuf::new());
        let txids = [
            txid_with_ends(0x03, 0x01),
            txid_with_ends(0x02, 0x02),
            txid_with_ends(0x01, 0x03),
        ];
        assert!(txids[0] > txids[1] && txids[1] > txids[2]);
        assert!(txids[0].to_string() < txids[1].to_string());
        seed_ordinal_block(&cache, 7, 70, &txids);

        // The spends' funding side, in an earlier block.
        let funder = make_outpoint(0x60, 0).txid;
        seed_ordinal_block(&cache, 3, 30, &[funder]);

        // Positions 0 and 2 are flushed; position 1 is pending.
        let row_pair = |i: usize| {
            (
                AddrFundingRowV3 {
                    scripthash: sh,
                    txseq: 70 + i as u64,
                    vout: 0,
                    amount_sat: 1,
                },
                AddrSpendingRowV3 {
                    scripthash: sh,
                    txseq: 70 + i as u64,
                    vin: 0,
                    funding_txseq: 30,
                    funding_vout: i as u32,
                },
            )
        };
        let mut flushed = StoreBatch::default();
        for i in [0usize, 2] {
            let (f, s) = row_pair(i);
            flushed.addr_funding_puts.push(f);
            flushed.addr_spending_puts.push(s);
        }
        cache.write_batch(flushed).unwrap();
        cache.flush_durable().unwrap();
        let mut pending = StoreBatch::default();
        let (f, s) = row_pair(1);
        pending.addr_funding_puts.push(f);
        pending.addr_spending_puts.push(s);
        pending.coin_puts.push((make_outpoint(0x61, 0), a_coin(7)));
        cache.write_batch(pending).unwrap();

        let mut expected = txids.to_vec();
        expected.sort();
        let funding: Vec<bitcoin::Txid> = cache
            .iter_addr_funding(&sh)
            .into_iter()
            .map(|(k, _)| k.txid)
            .collect();
        assert_eq!(
            funding, expected,
            "overlay funding rows must be in (height, txid, vout) order by Txid::cmp"
        );
        let spending: Vec<bitcoin::Txid> = cache
            .iter_addr_spending(&sh)
            .into_iter()
            .map(|(k, _)| k.txid)
            .collect();
        assert_eq!(
            spending, expected,
            "overlay spending rows must be in (height, txid, vin) order by Txid::cmp"
        );
    }

    #[test]
    fn test_pending_addr_funding_remove_then_put_keeps_row() {
        // Disconnect-then-reconnect of a block (e.g. an A→B→A reorg
        // before flush) should leave the row present. The previous
        // implementation's per-key netting only handled the
        // put-then-remove direction; remove-then-put would have
        // dropped the new put.
        use crate::index::address::{AddrFundingRowV3, scripthash_of};

        let cache = make_cache(16);
        let sh = scripthash_of(&bitcoin::ScriptBuf::new());
        let txid = bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
            [0x55; 32],
        ));
        seed_ordinal_block(&cache, 1, 1, &[txid]);

        // Stage a remove for the row first (e.g. disconnecting block A).
        let mut disconnect = StoreBatch::default();
        disconnect
            .addr_funding_removes
            .push(crate::index::address::AddrFundingKeyV3 {
                scripthash: sh,
                txseq: 1,
                vout: 0,
            });
        cache.write_batch(disconnect).unwrap();

        // Now stage a put for the same key (reconnecting the same block
        // or an alternate block at the same height that reuses the row).
        let mut reconnect = StoreBatch::default();
        reconnect.addr_funding_puts.push(AddrFundingRowV3 {
            scripthash: sh,
            txseq: 1,
            vout: 0,
            amount_sat: 7_777,
        });
        cache.write_batch(reconnect).unwrap();

        let rows = cache.iter_addr_funding(&sh);
        assert_eq!(rows.len(), 1, "remove-then-put must leave the row present");
        assert_eq!(rows[0].1, 7_777);

        // Survives the flush.
        cache.flush_durable().unwrap();
        let after = cache.iter_addr_funding(&sh);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].1, 7_777);
    }

    #[test]
    fn test_pending_addr_spending_remove_then_put_keeps_row() {
        use crate::index::address::{AddrSpendingRowV3, scripthash_of};

        let cache = make_cache(16);
        let sh = scripthash_of(&bitcoin::ScriptBuf::new());
        let txid = bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
            [0x66; 32],
        ));
        let prev = make_outpoint(0xdd, 1);
        // Both ends of the row name a transaction by ordinal, so both
        // need to exist or the read (correctly) drops the row.
        seed_ordinal_block(&cache, 1, 1, &[txid]);
        seed_ordinal_block(&cache, 9, 900, &[prev.txid]);

        let mut disconnect = StoreBatch::default();
        disconnect
            .addr_spending_removes
            .push(crate::index::address::AddrSpendingKeyV3 {
                scripthash: sh,
                txseq: 1,
                vin: 0,
            });
        cache.write_batch(disconnect).unwrap();

        let mut reconnect = StoreBatch::default();
        reconnect.addr_spending_puts.push(AddrSpendingRowV3 {
            scripthash: sh,
            txseq: 1,
            vin: 0,
            funding_txseq: 900,
            funding_vout: prev.vout,
        });
        cache.write_batch(reconnect).unwrap();

        let rows = cache.iter_addr_spending(&sh);
        assert_eq!(rows.len(), 1, "remove-then-put must leave the row present");

        cache.flush_durable().unwrap();
        let after = cache.iter_addr_spending(&sh);
        assert_eq!(after.len(), 1);
    }

    #[test]
    fn test_pending_addr_spending_put_then_remove_nets_to_empty() {
        use crate::index::address::{AddrSpendingRowV3, scripthash_of};

        let cache = make_cache(16);
        let sh = scripthash_of(&bitcoin::ScriptBuf::new());
        let spending_txid = bitcoin::Txid::from_raw_hash(
            bitcoin::hashes::sha256d::Hash::from_byte_array([0x77; 32]),
        );
        let prev = make_outpoint(0xaa, 0);
        seed_ordinal_block(&cache, 1, 1, &[spending_txid]);
        seed_ordinal_block(&cache, 9, 900, &[prev.txid]);

        let mut connect = StoreBatch::default();
        connect.addr_spending_puts.push(AddrSpendingRowV3 {
            scripthash: sh,
            txseq: 1,
            vin: 0,
            funding_txseq: 900,
            funding_vout: 0,
        });
        cache.write_batch(connect).unwrap();
        assert_eq!(cache.iter_addr_spending(&sh).len(), 1);

        let mut disconnect = StoreBatch::default();
        disconnect
            .addr_spending_removes
            .push(crate::index::address::AddrSpendingKeyV3 {
                scripthash: sh,
                txseq: 1,
                vin: 0,
            });
        cache.write_batch(disconnect).unwrap();

        assert!(
            cache.iter_addr_spending(&sh).is_empty(),
            "pending spending put + remove for same key must net to empty"
        );

        cache.flush_durable().unwrap();
        assert!(cache.iter_addr_spending(&sh).is_empty());
    }

    /// Seed the ordinal rows a `spent` lookup resolves through, in a
    /// coin-free batch so it lands in the inner store rather than the
    /// pending buffer — matching a block connected before the one under
    /// test.
    fn seed_ordinal_block(
        cache: &CoinCache,
        height: u32,
        first_txseq: u64,
        txids: &[bitcoin::Txid],
    ) {
        let hash = make_block_hash(0x50u8.wrapping_add(height as u8));
        let mut batch = StoreBatch::default();
        let mut entry = make_test_entry(height);
        entry.num_tx = txids.len() as u32;
        batch.block_index_puts.push((hash, entry));
        batch.height_hash_puts.push((height, hash));
        batch.txseq_block_puts.push((first_txseq, height));
        for (i, txid) in txids.iter().enumerate() {
            batch.tx_loc_puts.push((*txid, first_txseq + i as u64));
            batch.txseq_txid_puts.push((first_txseq + i as u64, *txid));
        }
        cache.write_batch(batch).unwrap();
        cache.flush_durable().unwrap();
    }

    fn a_coin(height: u32) -> crate::storage::coinview::Coin {
        crate::storage::coinview::Coin {
            amount: 1_000,
            script_pubkey: bitcoin::ScriptBuf::new(),
            height,
            coinbase: false,
            txseq: node_index::TXSEQ_UNKNOWN,
        }
    }

    #[test]
    fn test_pending_lookup_spend_visible_before_flush() {
        // A just-connected block buffers `spent` rows in the pending
        // batch; lookup_spend must see them before flush (round-4 M1).
        let cache = make_cache(16);
        let prev = make_outpoint(0x11, 0);
        let spender = make_outpoint(0x22, 0).txid;
        seed_ordinal_block(&cache, 5, 10, &[prev.txid]);
        seed_ordinal_block(&cache, 50, 20, &[spender]);
        let expected = node_index::SpendingRef {
            spending_txid: spender,
            spending_vin: 3,
            height: 50,
        };

        let mut batch = StoreBatch::default();
        batch.spent_puts.push(node_index::SpentRow {
            funding_txseq: 10,
            vout: prev.vout,
            spending_txseq: 20,
            vin: 3,
        });
        // Force the connect-shape (coin_puts non-empty) so the cache
        // takes the pending-buffered path.
        batch.coin_puts.push((make_outpoint(0x33, 0), a_coin(50)));
        cache.write_batch(batch).unwrap();

        // Pre-flush lookup must see the buffered spend.
        assert_eq!(
            cache.lookup_spend(&prev).unwrap(),
            Some(expected),
            "a pending spend row must be visible before flush"
        );

        cache.flush_durable().unwrap();
        assert_eq!(cache.lookup_spend(&prev).unwrap(), Some(expected));
    }

    #[test]
    fn coin_cache_lookup_spend_overlay_hides_a_pending_remove() {
        // Pre-existing on-disk row, then a disconnect-shape pending
        // remove → lookup must report None even before flush.
        let cache = make_cache(16);
        let prev = make_outpoint(0x77, 0);
        let spender = make_outpoint(0x99, 0).txid;
        seed_ordinal_block(&cache, 3, 30, &[prev.txid]);
        seed_ordinal_block(&cache, 100, 40, &[spender]);
        let expected = node_index::SpendingRef {
            spending_txid: spender,
            spending_vin: 1,
            height: 100,
        };

        let mut commit = StoreBatch::default();
        commit.spent_puts.push(node_index::SpentRow {
            funding_txseq: 30,
            vout: prev.vout,
            spending_txseq: 40,
            vin: 1,
        });
        cache.write_batch(commit).unwrap();
        cache.flush_durable().unwrap();
        assert_eq!(cache.lookup_spend(&prev).unwrap(), Some(expected));

        // Now buffer a remove via the connect-shape path.
        let mut disconnect = StoreBatch::default();
        disconnect.spent_removes.push((30, prev.vout));
        disconnect
            .coin_puts
            .push((make_outpoint(0x88, 0), a_coin(101)));
        cache.write_batch(disconnect).unwrap();

        assert_eq!(
            cache.lookup_spend(&prev).unwrap(),
            None,
            "a pending spend remove must hide the inner row"
        );

        cache.flush_durable().unwrap();
        assert_eq!(cache.lookup_spend(&prev).unwrap(), None);
    }

    /// Round-1 review (PR 802 M1): a reorg re-mines the funding
    /// transaction at a different ordinal, and its old spender is not
    /// re-mined. The pending batch removes the spend under the *old*
    /// ordinal; the overlay resolved the outpoint to the *new* one, so
    /// the remove never matched, and the inner store — still keyed on
    /// the old ordinal — answered with a spend that is no longer on the
    /// chain. Esplora's outspend would have named an orphaned spender
    /// until the flush.
    #[test]
    fn lookup_spend_drops_inner_rows_once_a_reorg_moved_the_funding_ordinal() {
        let cache = make_cache(16);
        let funding = make_outpoint(0x41, 0);
        let spender = make_outpoint(0x42, 0).txid;
        // On disk: block 5 = [funding] at ordinal 10, block 6 = [spender]
        // at ordinal 20, and the spend row between them.
        seed_ordinal_block(&cache, 5, 10, &[funding.txid]);
        seed_ordinal_block(&cache, 6, 20, &[spender]);
        let mut commit = StoreBatch::default();
        commit.spent_puts.push(node_index::SpentRow {
            funding_txseq: 10,
            vout: 0,
            spending_txseq: 20,
            vin: 0,
        });
        cache.write_batch(commit).unwrap();
        cache.flush_durable().unwrap();
        assert!(cache.lookup_spend(&funding).unwrap().is_some());
        assert_eq!(cache.lookup_spends_of_tx(&funding.txid).unwrap().len(), 1);

        // Reorg, unflushed: block 6 off (its spend row with it), block 5
        // off, then a replacement block 5 whose coinbase takes ordinal
        // 10 and pushes the funding transaction to 11. The spender is
        // not re-mined.
        let mut disconnect = StoreBatch::default();
        disconnect.spent_removes.push((10, 0));
        disconnect.tx_loc_removes.extend([spender, funding.txid]);
        disconnect.txseq_txid_removes.extend([20, 10]);
        disconnect.txseq_block_removes.extend([20, 10]);
        disconnect
            .coin_puts
            .push((make_outpoint(0x43, 0), a_coin(5)));
        cache.write_batch(disconnect).unwrap();
        let coinbase = make_outpoint(0x44, 0).txid;
        let mut connect = StoreBatch::default();
        let hash = make_block_hash(0xa5);
        let mut entry = make_test_entry(5);
        entry.num_tx = 2;
        connect.block_index_puts.push((hash, entry));
        connect.height_hash_puts.push((5, hash));
        connect.txseq_block_puts.push((10, 5));
        connect
            .tx_loc_puts
            .extend([(coinbase, 10), (funding.txid, 11)]);
        connect
            .txseq_txid_puts
            .extend([(10, coinbase), (11, funding.txid)]);
        connect.coin_puts.push((make_outpoint(0x45, 0), a_coin(5)));
        cache.write_batch(connect).unwrap();
        assert_eq!(cache.get_tx_seq(&funding.txid), Some(11));

        assert_eq!(
            cache.lookup_spend(&funding).unwrap(),
            None,
            "the only spender was disconnected and not re-mined; the inner \
             row under the retired ordinal must not answer"
        );
        assert!(
            cache.lookup_spends_of_tx(&funding.txid).unwrap().is_empty(),
            "outspends must agree with outspend"
        );

        cache.flush_durable().unwrap();
        assert_eq!(cache.lookup_spend(&funding).unwrap(), None);
        assert!(cache.lookup_spends_of_tx(&funding.txid).unwrap().is_empty());
    }

    /// The adjacent case: the funding transaction is disconnected and
    /// not re-mined at all, so the overlay has no ordinal for it. The
    /// old code fell through to the inner store, which still had one.
    #[test]
    fn lookup_spend_drops_inner_rows_once_a_reorg_disconnected_the_funding_tx() {
        let cache = make_cache(16);
        let funding = make_outpoint(0x51, 0);
        let spender = make_outpoint(0x52, 0).txid;
        seed_ordinal_block(&cache, 5, 10, &[funding.txid]);
        seed_ordinal_block(&cache, 6, 20, &[spender]);
        let mut commit = StoreBatch::default();
        commit.spent_puts.push(node_index::SpentRow {
            funding_txseq: 10,
            vout: 0,
            spending_txseq: 20,
            vin: 0,
        });
        cache.write_batch(commit).unwrap();
        cache.flush_durable().unwrap();
        assert!(cache.lookup_spend(&funding).unwrap().is_some());

        let mut disconnect = StoreBatch::default();
        disconnect.spent_removes.push((10, 0));
        disconnect.tx_loc_removes.extend([spender, funding.txid]);
        disconnect.txseq_txid_removes.extend([20, 10]);
        disconnect.txseq_block_removes.extend([20, 10]);
        disconnect
            .coin_puts
            .push((make_outpoint(0x53, 0), a_coin(5)));
        cache.write_batch(disconnect).unwrap();
        assert_eq!(cache.get_tx_seq(&funding.txid), None);

        assert_eq!(
            cache.lookup_spend(&funding).unwrap(),
            None,
            "a funding transaction the reorg took off the chain has no spends"
        );
        assert!(cache.lookup_spends_of_tx(&funding.txid).unwrap().is_empty());
    }

    #[test]
    fn test_pending_lookup_spend_put_after_remove_takes_precedence() {
        // remove-then-put in the same pending batch (e.g. reorg
        // disconnect followed by reconnect) must end up visible.
        let cache = make_cache(16);
        let prev = make_outpoint(0xee, 2);
        let spender = make_outpoint(0xff, 0).txid;
        seed_ordinal_block(&cache, 7, 70, &[prev.txid]);
        seed_ordinal_block(&cache, 200, 90, &[spender]);
        let expected = node_index::SpendingRef {
            spending_txid: spender,
            spending_vin: 0,
            height: 200,
        };

        let mut step1 = StoreBatch::default();
        step1.spent_removes.push((70, prev.vout));
        step1.coin_puts.push((make_outpoint(0xab, 0), a_coin(200)));
        cache.write_batch(step1).unwrap();

        let mut step2 = StoreBatch::default();
        step2.spent_puts.push(node_index::SpentRow {
            funding_txseq: 70,
            vout: prev.vout,
            spending_txseq: 90,
            vin: 0,
        });
        step2.coin_puts.push((make_outpoint(0xcd, 0), a_coin(201)));
        cache.write_batch(step2).unwrap();

        // After remove-then-put, the put must win (it's the latest
        // operation against `prev`).
        assert_eq!(cache.lookup_spend(&prev).unwrap(), Some(expected));
    }

    // ---------------------------------------------------------------
    // Block-index dominance filter: cache layer drops dominated entries
    // OUT of the batch before forwarding to the inner store.
    // ---------------------------------------------------------------
    #[test]
    fn cache_filter_drops_header_only_clobbering_data_stored() {
        let inner = Box::new(InMemoryStore::new());
        let cache = CoinCache::new(inner, 10);
        let hash = make_block_hash(0x77);

        // First batch: write DataStored (e.g. via store_block).
        let mut batch1 = StoreBatch::default();
        let mut entry_ds = make_test_entry(100);
        entry_ds.status = BlockStatus::DataStored;
        entry_ds.file_number = 9;
        entry_ds.data_pos = 4242;
        batch1.block_index_puts.push((hash, entry_ds.clone()));
        cache.write_batch(batch1).unwrap();

        // Second batch: a HeaderOnly write for the same hash
        // (simulating a late accept_headers batch). Must be DROPPED —
        // not just skipped at the LRU but also stripped from what we
        // forward to the inner store, so the wedge cannot recur on a
        // cache-evicted hash.
        let mut batch2 = StoreBatch::default();
        let entry_ho = BlockIndexEntry {
            status: BlockStatus::HeaderOnly,
            file_number: 0,
            data_pos: 0,
            ..entry_ds.clone()
        };
        batch2.block_index_puts.push((hash, entry_ho));
        cache.write_batch(batch2).unwrap();

        // Cache lookup: still DataStored.
        let cached = cache.get_block_index(&hash).unwrap();
        assert_eq!(cached.status, BlockStatus::DataStored);
        assert_eq!(cached.file_number, 9);

        // Force a flush and re-check: inner store must also be
        // DataStored. (The whole point of filtering the batch — not
        // just the LRU — is that the inner store agrees with the cache.)
        cache.flush().unwrap();
        // Drop the cache LRU so the next read falls through to inner.
        cache.block_index_cache.lock().clear();
        let from_inner = cache.get_block_index(&hash).unwrap();
        assert_eq!(
            from_inner.status,
            BlockStatus::DataStored,
            "inner store must reflect the dominance filter — not just the LRU"
        );
        assert_eq!(from_inner.file_number, 9);
    }

    #[test]
    fn cache_filter_in_batch_keeps_highest_status() {
        // A single batch carrying both (X, DataStored) and (X, HeaderOnly)
        // for the same hash. The HeaderOnly entry must be stripped from
        // the batch the cache forwards to the inner store, regardless
        // of order. (RocksDB WriteBatch keeps last-put-wins per key, so
        // an unfiltered batch in HeaderOnly-second order produces a
        // HeaderOnly disk state — the wedge mechanism.)
        let inner = Box::new(InMemoryStore::new());
        let cache = CoinCache::new(inner, 10);
        let hash = make_block_hash(0x99);

        let mut ds = make_test_entry(200);
        ds.status = BlockStatus::DataStored;
        ds.file_number = 3;
        ds.data_pos = 999;
        let ho = BlockIndexEntry {
            status: BlockStatus::HeaderOnly,
            file_number: 0,
            data_pos: 0,
            ..ds.clone()
        };

        let mut batch = StoreBatch::default();
        batch.block_index_puts.push((hash, ds.clone()));
        batch.block_index_puts.push((hash, ho));
        cache.write_batch(batch).unwrap();

        cache.flush().unwrap();
        cache.block_index_cache.lock().clear();
        let from_inner = cache.get_block_index(&hash).unwrap();
        assert_eq!(from_inner.status, BlockStatus::DataStored);
        assert_eq!(from_inner.file_number, 3);
    }

    // ---------------------------------------------------------------
    // flush failure atomicity
    // ---------------------------------------------------------------

    /// A flush that the backing store refuses must lose nothing.
    ///
    /// `flush_inner` drains the dirty map, takes the buffered non-coin rows
    /// and the pending tip, and zeroes the counters before calling the inner
    /// store, so readers are not held behind a multi-second RocksDB write.
    /// That made a transient write fault — ENOSPC, an IO error — destroy the
    /// whole flush window's delta: the same silent UTXO loss as #567 with no
    /// reorg involved, and with the node carrying on as if nothing had
    /// happened.
    ///
    /// Every read must answer as it did before the attempt, and the retry
    /// must write the complete delta.
    #[test]
    fn a_failed_flush_leaves_the_cache_exactly_as_it_was() {
        use crate::storage::test_store::ControllableStore;

        let store = ControllableStore::new();
        let controls = store.controls();
        let cache = CoinCache::new(Box::new(store), 10);

        // Committed baseline: X on disk.
        let x = make_outpoint(0xF0, 0);
        let mut base = StoreBatch::default();
        base.coin_puts.push((x, make_coin(5_000, 1)));
        base.tip = Some(make_block_hash(0x01));
        cache.write_batch(base).unwrap();
        cache.flush().unwrap();
        let base_count = cache.coin_count();
        let base_amount = cache.coin_total_amount();

        // An unflushed window: create Y, spend X, create and spend Z (the
        // FRESH-elision case), plus non-coin rows and a new tip.
        let y = make_outpoint(0xF1, 0);
        let z = make_outpoint(0xF2, 0);
        let block = make_block_hash(0x02);
        let mut delta = StoreBatch::default();
        delta.coin_puts.push((y, make_coin(7_000, 2)));
        delta.coin_puts.push((z, make_coin(1_000, 2)));
        delta.coin_removes.push((x, 5_000, 1));
        delta.block_index_puts.push((block, make_test_entry(2)));
        delta.height_hash_puts.push((2, block));
        delta.undo_puts.push((block, UndoData::default()));
        delta.chain_tx_puts.push((block, 42));
        delta.tip = Some(block);
        cache.write_batch(delta).unwrap();
        let mut spend_z = StoreBatch::default();
        spend_z.coin_removes.push((z, 1_000, 2));
        cache.write_batch(spend_z).unwrap();

        let expect_cache_state = |cache: &CoinCache, when: &str| {
            assert!(cache.get_coin(&y).is_some(), "Y unspent {when}");
            assert!(cache.get_coin(&x).is_none(), "X spent {when}");
            assert!(cache.get_coin(&z).is_none(), "Z created and spent {when}");
            assert_eq!(cache.get_tip(), Some(block), "tip {when}");
            assert!(cache.get_block_index(&block).is_some(), "index row {when}");
            assert_eq!(
                cache.get_block_hash_by_height(2),
                Some(block),
                "height row {when}"
            );
            assert!(cache.get_undo(&block).is_some(), "undo {when}");
            assert_eq!(
                cache.get_cumulative_tx_count(&block),
                Some(42),
                "chain_tx {when}"
            );
            assert_eq!(cache.coin_count(), base_count, "coin_count {when}");
            assert_eq!(
                cache.coin_total_amount(),
                base_amount - 5_000 + 7_000,
                "total amount {when}"
            );
        };
        expect_cache_state(&cache, "before the flush");

        controls.fail_next_write();
        let err = cache.flush().expect_err("the injected fault must surface");
        assert!(err.to_string().contains("injected write fault"), "{err}");

        expect_cache_state(&cache, "after the failed flush");
        assert!(
            cache.dirty_count() > 0,
            "the delta is still pending, not silently dropped"
        );

        // The retry writes everything, and the state survives being read cold.
        cache.flush().expect("retry succeeds");
        expect_cache_state(&cache, "after the successful retry");
        // Drop the read-through overlays so the checks below hit the store.
        // Safe as a pure overlay drop because the flush above already drained
        // the dirty map and pending batch. The exclusion is taken here purely
        // to satisfy the discard's caller contract; no foreign write can have
        // landed inside a window this test opens and closes in one statement.
        let excl = cache.lock_flush_exclusion();
        assert_eq!(cache.discard_uncommitted(&excl), Ok(()));
        drop(excl);
        assert!(
            cache.get_block_index(&block).is_some(),
            "index row reached disk"
        );
        assert_eq!(cache.get_block_hash_by_height(2), Some(block));
        assert!(cache.get_undo(&block).is_some());
        assert_eq!(cache.get_cumulative_tx_count(&block), Some(42));
    }

    /// A failed flush that carried a coin put back over its stored row must
    /// restore it as a replacement: the count must not grow by the coin the
    /// store already holds, and the retry must still tell the store which row
    /// it replaces.
    #[test]
    fn a_failed_flush_restores_a_replacement_as_a_replacement() {
        use crate::storage::test_store::ControllableStore;

        let store = ControllableStore::new();
        let controls = store.controls();
        let cache = CoinCache::new(Box::new(store), 10);

        let x = make_outpoint(0xF4, 0);
        let mut base = StoreBatch::default();
        base.coin_puts.push((x, make_coin(5_000, 1)));
        cache.write_batch(base).unwrap();
        cache.flush().unwrap();

        // The reorg: spend X, then put it back one block higher.
        let mut spend = StoreBatch::default();
        spend.coin_removes.push((x, 5_000, 1));
        cache.write_batch(spend).unwrap();
        let mut again = StoreBatch::default();
        again.coin_puts.push((x, make_coin(5_000, 2)));
        cache.write_batch(again).unwrap();
        assert_eq!(cache.coin_count(), 1);

        controls.fail_next_write();
        cache.flush().expect_err("the injected fault must surface");
        assert_eq!(cache.coin_count(), 1, "coin_count after the failed flush");
        assert_eq!(
            cache.coin_total_amount(),
            5_000,
            "total amount after the failed flush"
        );
        assert!(
            matches!(
                cache.dirty.read().get(&x),
                Some(DirtyEntry::Present {
                    replaces: Some((5_000, 1)),
                    ..
                })
            ),
            "the restored entry must still name the row it replaces"
        );

        cache.flush().expect("retry succeeds");
        assert_eq!(cache.coin_count(), 1);
        assert_eq!(cache.get_coin(&x).unwrap().height, 2);
    }

    /// A coin restored after a failed flush has no known row in the store.
    /// Spending it and putting it back in one window, as a reorg re-mining
    /// it does, must not make it a replacement: the store would count a row
    /// out that may never have been written.
    #[test]
    fn a_restored_coin_put_back_after_a_spend_is_not_a_replacement() {
        use crate::storage::test_store::ControllableStore;

        let store = ControllableStore::new();
        let controls = store.controls();
        let cache = CoinCache::new(Box::new(store), 10);

        let y = make_outpoint(0xF5, 0);
        let mut create = StoreBatch::default();
        create.coin_puts.push((y, make_coin(6_000, 3)));
        cache.write_batch(create).unwrap();
        controls.fail_next_write();
        cache.flush().expect_err("the injected fault must surface");
        assert!(matches!(
            cache.dirty.read().get(&y),
            Some(DirtyEntry::Present {
                fresh: false,
                replaces: None,
                ..
            })
        ));

        let mut spend = StoreBatch::default();
        spend.coin_removes.push((y, 6_000, 3));
        cache.write_batch(spend).unwrap();
        let mut again = StoreBatch::default();
        again.coin_puts.push((y, make_coin(6_000, 4)));
        cache.write_batch(again).unwrap();
        assert!(
            matches!(
                cache.dirty.read().get(&y),
                Some(DirtyEntry::Present {
                    fresh: false,
                    replaces: None,
                    ..
                })
            ),
            "no stored row is known, so the put-back must not name one"
        );

        cache.flush().expect("retry succeeds");
        assert_eq!(cache.coin_count(), 1);
        assert_eq!(cache.coin_total_amount(), 6_000);
        assert_eq!(cache.get_coin(&y).unwrap().height, 4);
    }

    /// The same coin through a second failed flush. Spending the restored
    /// coin stages a remove of a row nobody knows exists; when that flush
    /// fails too, the restored remove must still say so, or putting the coin
    /// back names a stored row to replace and the store counts out a row
    /// that may never have been written.
    ///
    /// The assertions are on the entries, because the test store counts the
    /// rows it holds rather than keeping running totals, so a wrongly named
    /// replacement does not move its count. RocksDB counts the replaced row
    /// out (`a_coin_put_back_over_its_stored_row_is_counted_once`).
    #[test]
    fn a_restored_spend_still_has_no_known_row_after_a_second_failed_flush() {
        use crate::storage::test_store::ControllableStore;

        let store = ControllableStore::new();
        let controls = store.controls();
        let cache = CoinCache::new(Box::new(store), 10);

        let z = make_outpoint(0xF6, 0);
        let mut create = StoreBatch::default();
        create.coin_puts.push((z, make_coin(8_000, 3)));
        cache.write_batch(create).unwrap();
        controls.fail_next_write();
        cache
            .flush()
            .expect_err("the first injected fault must surface");

        let mut spend = StoreBatch::default();
        spend.coin_removes.push((z, 8_000, 3));
        cache.write_batch(spend).unwrap();
        controls.fail_next_write();
        cache
            .flush()
            .expect_err("the second injected fault must surface");
        assert!(
            matches!(
                cache.dirty.read().get(&z),
                Some(DirtyEntry::Spent {
                    row_unknown: true,
                    ..
                })
            ),
            "the restored remove must still have no known row"
        );

        let mut again = StoreBatch::default();
        again.coin_puts.push((z, make_coin(8_000, 4)));
        cache.write_batch(again).unwrap();
        assert!(
            matches!(
                cache.dirty.read().get(&z),
                Some(DirtyEntry::Present {
                    fresh: false,
                    replaces: None,
                    ..
                })
            ),
            "no stored row is known, so the put-back must not name one"
        );

        cache.flush().expect("retry succeeds");
        assert_eq!(cache.coin_count(), 1);
        assert_eq!(cache.coin_total_amount(), 8_000);
        assert_eq!(cache.get_coin(&z).unwrap().height, 4);
    }

    /// A block-index row a failed flush hands back to the pending batch is
    /// still found once the LRU has lost it: the restore puts its hash back
    /// among those `get_block_index` scans the pending rows for
    /// (`pending_bi_hashes`), which the flush emptied when it took the batch.
    #[test]
    fn a_row_a_failed_flush_hands_back_is_still_read() {
        use crate::storage::test_store::ControllableStore;

        let store = ControllableStore::new();
        let controls = store.controls();
        let cache = CoinCache::new(Box::new(store), 10);

        let hash = BlockHash::from_byte_array([0x5C; 32]);
        let mut connect = StoreBatch::default();
        connect
            .coin_puts
            .push((make_outpoint(0xF5, 0), make_coin(1_000, 7)));
        connect.block_index_puts.push((hash, make_test_entry(7)));
        cache.write_batch(connect).unwrap();

        controls.fail_next_write();
        assert!(cache.flush().is_err());
        cache.block_index_cache.lock().clear();
        assert_eq!(
            cache.get_block_index(&hash).map(|e| e.height),
            Some(7),
            "the handed-back row is read"
        );
    }

    /// A coin created and spent between two flushes leaves nothing behind,
    /// as Core's `SpendCoin` erases a FRESH coin: no entry, nothing counted
    /// toward the flush threshold, nothing written. Kept as a spent marker,
    /// these were most of the dirty map during IBD and brought each flush
    /// on about three times as soon.
    #[test]
    fn a_coin_created_and_spent_between_flushes_leaves_no_entry() {
        let cache = make_cache(10);
        let y = make_outpoint(0xE1, 0);
        let mut create = StoreBatch::default();
        create.coin_puts.push((y, make_coin(5_000, 3)));
        cache.write_batch(create).unwrap();
        assert_eq!(cache.dirty_count(), 1);

        let mut spend = StoreBatch::default();
        spend.coin_removes.push((y, 5_000, 3));
        cache.write_batch(spend).unwrap();
        assert_eq!(cache.dirty_count(), 0, "the spend erased the entry");
        assert!(cache.dirty.read().is_empty());
        assert!(cache.get_coin(&y).is_none());

        cache.flush().unwrap();
        assert!(cache.get_coin(&y).is_none());
        assert!(
            cache.inner.get_coin(&y).is_none(),
            "nothing reached the store"
        );
    }

    /// The index rows buffered with the coins count toward the flush, so
    /// they cannot pile up in memory while the coins alone stay under it.
    #[test]
    fn buffered_index_rows_count_toward_the_flush() {
        let cache = make_cache(10);
        let threshold = cache.flush_threshold() as usize;
        let mut small = StoreBatch::default();
        small
            .coin_puts
            .push((make_outpoint(0xE4, 0), make_coin(1_000, 1)));
        small
            .tx_loc_puts
            .push((bitcoin::Txid::from_byte_array([0xE4; 32]), 1));
        cache.write_batch(small).unwrap();
        assert!(!cache.needs_flush(), "two rows are under the threshold");

        let mut rows = StoreBatch::default();
        rows.coin_puts
            .push((make_outpoint(0xE5, 0), make_coin(1_000, 1)));
        rows.tx_loc_puts = (0..threshold as u64)
            .map(|i| {
                let mut txid = [0u8; 32];
                txid[..8].copy_from_slice(&i.to_le_bytes());
                (bitcoin::Txid::from_byte_array(txid), i)
            })
            .collect();
        cache.write_batch(rows).unwrap();
        assert_eq!(cache.dirty_count(), 2, "two coins");
        assert!(cache.needs_flush(), "the buffered rows reach the threshold");
        cache.flush().unwrap();
        assert!(!cache.needs_flush());
    }

    /// `dirty_count` is the dirty map's population. A spend of a stored coin
    /// is one entry, and stays one if the coin is put back (a reorg
    /// re-mining its transaction); a coin re-created after its fresh spend
    /// is one entry again, and is written.
    #[test]
    fn dirty_count_is_the_number_of_entries() {
        let cache = make_cache(10);
        let stored = make_outpoint(0xE2, 0);
        let mut create = StoreBatch::default();
        create.coin_puts.push((stored, make_coin(1_000, 1)));
        cache.write_batch(create).unwrap();
        cache.flush().unwrap();
        assert_eq!(cache.dirty_count(), 0);

        let mut spend = StoreBatch::default();
        spend.coin_removes.push((stored, 1_000, 1));
        cache.write_batch(spend).unwrap();
        assert_eq!(cache.dirty_count(), 1);
        let mut put_back = StoreBatch::default();
        put_back.coin_puts.push((stored, make_coin(1_000, 1)));
        cache.write_batch(put_back).unwrap();
        assert_eq!(cache.dirty_count(), 1, "one outpoint, one entry");

        let y = make_outpoint(0xE3, 0);
        for batch in [
            StoreBatch {
                coin_puts: vec![(y, make_coin(2_000, 2))],
                ..Default::default()
            },
            StoreBatch {
                coin_removes: vec![(y, 2_000, 2)],
                ..Default::default()
            },
            StoreBatch {
                coin_puts: vec![(y, make_coin(2_000, 2))],
                ..Default::default()
            },
        ] {
            cache.write_batch(batch).unwrap();
        }
        assert_eq!(cache.dirty_count(), 2);
        assert_eq!(cache.dirty.read().len(), 2);
        cache.flush().unwrap();
        assert!(
            cache.inner.get_coin(&y).is_some(),
            "the re-created coin is written"
        );
        assert!(cache.inner.get_coin(&stored).is_some());
    }

    /// The restore must not overwrite a write that arrived while the failed
    /// flush was in flight — that write is newer, and the whole reason the
    /// dirty lock is dropped before the inner call is to let it happen.
    #[test]
    fn a_failed_flush_does_not_clobber_writes_made_since_the_drain() {
        use crate::storage::test_store::ControllableStore;

        let store = ControllableStore::new();
        let controls = store.controls();
        let cache = CoinCache::new(Box::new(store), 10);

        let y = make_outpoint(0xF3, 0);

        // Simulate the interleaving directly: the flush drained the create of
        // `y` out of the dirty map, a spend of `y` landed while the write was
        // in flight (finding no entry, so recorded as a spend of a stored
        // coin), and the failed flush hands the drained batch back.
        let mut drained = StoreBatch::default();
        drained.coin_puts.push((y, make_coin(7_000, 2)));
        let mut spend = StoreBatch::default();
        spend.coin_removes.push((y, 7_000, 2));
        cache.write_batch(spend).unwrap();
        let gauge_before = cache.dirty_count();
        cache.restore_after_failed_flush(
            drained,
            &std::collections::HashSet::new(),
            cache.pending_batch.lock(),
        );

        assert!(
            cache.get_coin(&y).is_none(),
            "the newer spend wins over the restored create"
        );
        // The restored put collided with the newer spend's entry and was not
        // inserted, so it must not move the population gauge either — an
        // unconditional add here drifts it high and triggers premature
        // flushes.
        assert_eq!(
            cache.dirty_count(),
            gauge_before,
            "a fully-colliding restore must leave dirty_count unchanged"
        );
        let _ = controls;
    }

    /// Pins the load-bearing merge polarity in `restore_after_failed_flush`:
    /// the restored (older) batch must sit *under* rows buffered since the
    /// drain, and the pending tip must keep its newer value. Reversing
    /// either — `newer.merge(older)`, or an unconditional pending-tip
    /// overwrite — resurrects stale height/index rows on the next flush,
    /// the #564 shape, and this test fails.
    #[test]
    fn a_restored_batch_sits_under_newer_noncoin_rows_not_over_them() {
        use crate::storage::test_store::ControllableStore;

        let store = ControllableStore::new();
        let cache = CoinCache::new(Box::new(store), 10);

        let hash_a = make_block_hash(0xA1);
        let hash_b = make_block_hash(0xB1);
        let hash_c = make_block_hash(0xC1);
        let tip_new = make_block_hash(0xEE);
        let tip_old = make_block_hash(0xDD);

        // Newer state, written "since the drain": height 2 -> B, height 3 -> C,
        // and a new tip. The coin makes the batch buffer (coin-free batches
        // pass through and would not model the pending-batch collision).
        let mut newer = StoreBatch::default();
        newer
            .coin_puts
            .push((make_outpoint(0xF4, 0), make_coin(1_000, 2)));
        newer.height_hash_puts.push((2, hash_b));
        newer.height_hash_puts.push((3, hash_c));
        newer.tip = Some(tip_new);
        cache.write_batch(newer).unwrap();

        // The drained (older) batch handed back by a failed flush: a stale
        // height 2 -> A put, a stale remove of height 3, and the old tip.
        let mut older = StoreBatch::default();
        older.height_hash_puts.push((2, hash_a));
        older.height_hash_removes.push(3);
        older.tip = Some(tip_old);
        cache.restore_after_failed_flush(
            older,
            &std::collections::HashSet::new(),
            cache.pending_batch.lock(),
        );

        // Newer values win immediately...
        assert_eq!(cache.get_block_hash_by_height(2), Some(hash_b));
        assert_eq!(cache.get_tip(), Some(tip_new));

        // ...and, decisively, in what the next flush writes to the store.
        cache.flush().unwrap();
        // Pure overlay drop after a full flush; see the note on the same
        // pattern above for why an exclusion is taken around it.
        let excl = cache.lock_flush_exclusion();
        assert_eq!(cache.discard_uncommitted(&excl), Ok(()));
        drop(excl);
        assert_eq!(
            cache.get_block_hash_by_height(2),
            Some(hash_b),
            "the newer height row must reach the store, not the restored stale one"
        );
        assert_eq!(
            cache.get_block_hash_by_height(3),
            Some(hash_c),
            "the newer put must survive the restored stale remove"
        );
        assert_eq!(cache.get_tip(), Some(tip_new), "the newer tip must win");
    }

    // ---------------------------------------------------------------
    // discard_uncommitted: the atomic-reorg rollback primitive (#262)
    // ---------------------------------------------------------------
    #[test]
    fn test_discard_uncommitted_restores_flushed_state() {
        let cache = make_cache(10);

        // Committed (flushed) baseline: coin X exists on disk.
        let x = make_outpoint(0xC0, 0);
        let mut base = StoreBatch::default();
        base.coin_puts.push((x, make_coin(5_000, 1)));
        base.tip = Some(make_block_hash(0x01));
        cache.write_batch(base).unwrap();
        cache.flush().unwrap();
        assert_eq!(cache.dirty_count(), 0);
        let base_count = cache.coin_count();

        // Uncommitted reorg-style delta: create a FRESH coin Y, spend the
        // committed coin X, and advance the pending tip — none flushed.
        let y = make_outpoint(0xC1, 0);
        let mut delta = StoreBatch::default();
        delta.coin_puts.push((y, make_coin(7_000, 2)));
        delta.coin_removes.push((x, 5_000, 1));
        delta.tip = Some(make_block_hash(0x02));
        cache.write_batch(delta).unwrap();
        assert!(cache.dirty_count() > 0, "delta is dirty before discard");
        assert!(
            cache.get_coin(&y).is_some(),
            "fresh coin visible pre-discard"
        );
        assert!(
            cache.get_coin(&x).is_none(),
            "X spent in the delta pre-discard"
        );
        assert_eq!(cache.get_tip(), Some(make_block_hash(0x02)));

        // Discard the delta: cache returns to exactly the flushed state.
        {
            let excl = cache.lock_flush_exclusion();
            cache.discard_uncommitted(&excl).expect("no foreign writer");
        }
        assert_eq!(cache.dirty_count(), 0, "no dirty entries after discard");
        assert!(
            cache.get_coin(&y).is_none(),
            "FRESH coin from the discarded delta must be gone"
        );
        assert!(
            cache.get_coin(&x).is_some(),
            "committed coin X must be restored (the spend was discarded)"
        );
        assert_eq!(
            cache.get_tip(),
            Some(make_block_hash(0x01)),
            "tip back to flushed"
        );
        assert_eq!(
            cache.coin_count(),
            base_count,
            "coin_count back to baseline"
        );

        // A subsequent flush must NOT elide or drop the restored coin —
        // the exact failure the fix prevents.
        cache.flush().unwrap();
        assert!(
            cache.get_coin(&x).is_some(),
            "committed coin survives the post-discard flush"
        );
        assert!(
            cache.get_coin(&y).is_none(),
            "discarded coin stays gone after flush"
        );
        assert_eq!(cache.coin_count(), base_count);
    }

    /// The rollback primitive must not run over another thread's writes.
    ///
    /// Issue #567: `discard_uncommitted` throws away everything unflushed on
    /// the assumption that the aborting reorg put it all there. When that was
    /// false — the connector was committing blocks into the same cache with
    /// no lock — the discard destroyed eight blocks of UTXOs. The assumption
    /// is now checked, and a discard that would destroy someone else's work
    /// refuses instead. Refusing changes nothing about the cache: the caller
    /// fail-stops, and the last consistent state on disk is the reorg's own
    /// pre-reorg checkpoint.
    #[test]
    fn discard_uncommitted_refuses_after_a_foreign_write() {
        let cache = make_cache(10);

        let x = make_outpoint(0xD0, 0);
        let mut base = StoreBatch::default();
        base.coin_puts.push((x, make_coin(5_000, 1)));
        cache.write_batch(base).unwrap();
        cache.flush().unwrap();

        // A reorg takes the exclusion and stages a delta of its own.
        let excl = cache.lock_flush_exclusion();
        let mine = make_outpoint(0xD1, 0);
        let mut delta = StoreBatch::default();
        delta.coin_puts.push((mine, make_coin(6_000, 2)));
        cache.write_batch(delta).unwrap();

        // Another thread writes anyway — the defect this guards against.
        let theirs = make_outpoint(0xD2, 0);
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut b = StoreBatch::default();
                b.coin_puts.push((theirs, make_coin(9_000, 3)));
                cache.write_batch(b).unwrap();
            });
        });

        assert_eq!(
            cache.discard_uncommitted(&excl),
            Err(DiscardRefused::ForeignWrite)
        );
        assert!(
            cache.get_coin(&theirs).is_some(),
            "a refused discard destroys nothing"
        );
        assert!(cache.get_coin(&mine).is_some());
        assert!(cache.dirty_count() > 0);
    }

    /// The exclusion is a claim about one specific cache. Presenting another
    /// cache's handle proves nothing about this one, so it is refused rather
    /// than accepted on the strength of having the right type.
    #[test]
    fn discard_uncommitted_refuses_an_exclusion_from_another_cache() {
        let cache = make_cache(10);
        let other = make_cache(10);

        let op = make_outpoint(0xD3, 0);
        let mut b = StoreBatch::default();
        b.coin_puts.push((op, make_coin(1_000, 1)));
        cache.write_batch(b).unwrap();

        let foreign_excl = other.lock_flush_exclusion();
        assert_eq!(
            cache.discard_uncommitted(&foreign_excl),
            Err(DiscardRefused::WrongCache)
        );
        assert!(cache.get_coin(&op).is_some(), "nothing was discarded");
    }

    /// The owning thread's own writes are not foreign writes — otherwise the
    /// guard would refuse every real reorg abort, which is the failure mode
    /// that turns a safety check into an outage.
    #[test]
    fn a_reorgs_own_writes_do_not_trip_the_discard_guard() {
        let cache = make_cache(10);
        let excl = cache.lock_flush_exclusion();
        for i in 0..4u8 {
            let mut b = StoreBatch::default();
            b.coin_puts
                .push((make_outpoint(0xD4, i as u32), make_coin(100, 1)));
            cache.write_batch(b).unwrap();
        }
        assert_eq!(cache.discard_uncommitted(&excl), Ok(()));
        assert_eq!(cache.dirty_count(), 0);
    }

    /// A coin-free, tip-less batch — an index backfill's rows, a prune's
    /// status stamps, `store_block` recording an arrival — takes the
    /// pass-through branch straight into the inner store, where
    /// `discard_uncommitted` cannot touch it. It is therefore not a foreign
    /// write, and must not turn an aborted reorg into a process fail-stop:
    /// a multi-hour address backfill beside an operator `invalidateblock`
    /// is a supported combination, not corruption. Removing the
    /// discardable-content gate on the `note_mutation` call makes this
    /// fail.
    #[test]
    fn a_coin_free_pass_through_write_is_not_a_foreign_write() {
        let cache = make_cache(10);

        // A reorg takes the exclusion and stages a delta of its own.
        let excl = cache.lock_flush_exclusion();
        let mine = make_outpoint(0xD7, 0);
        let mut delta = StoreBatch::default();
        delta.coin_puts.push((mine, make_coin(6_000, 2)));
        cache.write_batch(delta).unwrap();

        // Another thread lands a coin-free pass-through write mid-window —
        // the shape of every backfill and prune batch.
        let entry = make_test_entry(9);
        let hash = entry.header.block_hash();
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut b = StoreBatch::default();
                b.block_index_puts.push((hash, entry));
                cache.write_batch(b).unwrap();
            });
        });

        // The discard is refused by nothing: the pass-through write is not
        // part of the discardable delta.
        assert_eq!(cache.discard_uncommitted(&excl), Ok(()));
        // And it survived the discard — it was never in the delta.
        assert!(
            cache.get_block_index(&hash).is_some(),
            "the pass-through row must survive a discard untouched"
        );
        // A tip-carrying batch, by contrast, IS discardable state and does
        // trip the guard even with no coins aboard. (Drop the first
        // exclusion before taking the second: shadowing would run the
        // non-reentrant acquisition while the old guard is still alive.)
        drop(excl);
        let excl = cache.lock_flush_exclusion();
        std::thread::scope(|s| {
            s.spawn(|| {
                let b = StoreBatch {
                    tip: Some(
                        bitcoin::constants::genesis_block(bitcoin::Network::Regtest).block_hash(),
                    ),
                    ..Default::default()
                };
                cache.write_batch(b).unwrap();
            });
        });
        assert_eq!(
            cache.discard_uncommitted(&excl),
            Err(DiscardRefused::ForeignWrite),
            "a foreign tip write is discardable state and must be flagged"
        );
    }

    /// `write_batch_recoverable` is a second public door into the cache, and
    /// it must be as guarded as `write_batch`. Both delegate to
    /// `absorb_batch`, which is where the flag is raised — so this is a
    /// regression pin on that placement: move the `note_mutation` gate up
    /// into `write_batch_mode` (where it originally lived, before the
    /// recoverable path existed) and a foreign write arriving through the
    /// recoverable door becomes invisible to the discard, which is the
    /// silent-destruction shape the guard exists to stop.
    #[test]
    fn a_foreign_recoverable_write_trips_the_discard_guard() {
        let cache = make_cache(10);

        // A reorg takes the exclusion and stages its own delta.
        let excl = cache.lock_flush_exclusion();
        let mut delta = StoreBatch::default();
        delta
            .coin_puts
            .push((make_outpoint(0xD9, 0), make_coin(7_000, 3)));
        cache.write_batch(delta).unwrap();

        // Another thread writes discardable state through the *recoverable*
        // door — the door `SplitStore` and the flush-restore path use.
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut b = StoreBatch::default();
                b.coin_puts
                    .push((make_outpoint(0xD9, 1), make_coin(8_000, 3)));
                cache
                    .write_batch_recoverable(b, WriteMode::Normal)
                    .map_err(|(_, e)| e)
                    .expect("the foreign write itself succeeds");
            });
        });

        assert_eq!(
            cache.discard_uncommitted(&excl),
            Err(DiscardRefused::ForeignWrite),
            "a foreign write through write_batch_recoverable must be flagged"
        );
    }

    /// The guard is scoped to the exclusion, not to the life of the process:
    /// writes from other threads before it is taken, or after it is dropped,
    /// say nothing about whether a later reorg owns the cache.
    #[test]
    fn the_discard_guard_only_looks_inside_the_exclusion_window() {
        let cache = make_cache(10);

        // Before: another thread writes with no reorg in progress.
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut b = StoreBatch::default();
                b.coin_puts
                    .push((make_outpoint(0xD5, 0), make_coin(100, 1)));
                cache.write_batch(b).unwrap();
            });
        });

        // A first reorg comes and goes with a foreign write inside it.
        {
            let excl = cache.lock_flush_exclusion();
            std::thread::scope(|s| {
                s.spawn(|| {
                    let mut b = StoreBatch::default();
                    b.coin_puts
                        .push((make_outpoint(0xD5, 1), make_coin(100, 1)));
                    cache.write_batch(b).unwrap();
                });
            });
            assert_eq!(
                cache.discard_uncommitted(&excl),
                Err(DiscardRefused::ForeignWrite)
            );
        }

        // A second reorg with a clean window discards normally.
        let excl = cache.lock_flush_exclusion();
        let mut b = StoreBatch::default();
        b.coin_puts
            .push((make_outpoint(0xD5, 2), make_coin(100, 1)));
        cache.write_batch(b).unwrap();
        assert_eq!(cache.discard_uncommitted(&excl), Ok(()));
    }

    // ---------------------------------------------------------------
    // Flush-exclusion lock: a held FlushExclusion (a reorg in progress)
    // blocks a concurrent flush from another thread until released, so no
    // external flush can persist a partially-applied reorg (#262 followup).
    // ---------------------------------------------------------------
    #[test]
    fn test_flush_exclusion_blocks_concurrent_flush() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let cache = Arc::new(make_cache(10));

        // Stage a dirty coin so the other thread's flush has real work.
        let op = make_outpoint(0xE0, 0);
        let mut b = StoreBatch::default();
        b.coin_puts.push((op, make_coin(4_242, 1)));
        cache.write_batch(b).unwrap();

        // Hold the exclusion on this thread (simulating a reorg window).
        let excl = cache.lock_flush_exclusion();

        let other_started = Arc::new(AtomicBool::new(false));
        let other_done = Arc::new(AtomicBool::new(false));
        let handle = {
            let cache = Arc::clone(&cache);
            let other_started = Arc::clone(&other_started);
            let other_done = Arc::clone(&other_done);
            std::thread::spawn(move || {
                // Signal that we have reached the flush call, then block on
                // flush_guard until the exclusion is released.
                other_started.store(true, Ordering::SeqCst);
                cache.flush().unwrap();
                other_done.store(true, Ordering::SeqCst);
            })
        };

        // Wait until the other thread has actually reached the flush call
        // (so the assertion below provably exercises the block, not a
        // not-yet-started thread), then give it time to park on the lock.
        while !other_started.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !other_done.load(Ordering::SeqCst),
            "concurrent flush must be blocked while the reorg exclusion is held"
        );

        // The reorg's own checkpoint-style flush works through the held
        // handle without re-acquiring (would deadlock otherwise).
        excl.flush().unwrap();

        // Release the exclusion; the blocked flush now completes.
        drop(excl);
        handle.join().expect("other flush thread");
        assert!(
            other_done.load(Ordering::SeqCst),
            "flush must complete once the exclusion is released"
        );

        // No deadlock / lock left poisoned: ordinary flush + durable flush
        // still work after the exclusion lifecycle.
        cache.flush().unwrap();
        cache.flush_durable().unwrap();
        assert_eq!(cache.get_coin(&op).unwrap().amount, 4_242);
    }

    /// Restoring `Normal` from `BulkLoad` must durably flush, by
    /// construction: WAL-less writes still in memtables are silently lost
    /// on process exit, so the transition itself has to checkpoint them —
    /// no caller can be trusted to remember (mainnet-952978 regression).
    #[test]
    fn bulkload_to_normal_transition_flushes_durably() {
        let inner = InMemoryStore::new();
        let durable_flushes = inner.flush_durable_counter();
        let cache = CoinCache::new(Box::new(inner), 64);

        cache.set_write_mode(WriteMode::BulkLoad);
        let mut batch = StoreBatch::default();
        batch
            .coin_puts
            .push((make_outpoint(0xEE, 0), make_coin(9_999, 7)));
        cache.write_batch(batch).unwrap();
        assert_eq!(
            durable_flushes.load(Ordering::Relaxed),
            0,
            "entering/holding BulkLoad must not flush on its own"
        );

        cache.set_write_mode(WriteMode::Normal);
        assert_eq!(
            durable_flushes.load(Ordering::Relaxed),
            1,
            "leaving BulkLoad must durably flush the backing store"
        );
        // The transition drained the cache's dirty map too (flush_durable
        // flushes the cache before the inner store), so the write survived.
        assert_eq!(
            cache.get_coin(&make_outpoint(0xEE, 0)).unwrap().amount,
            9_999
        );

        // Normal -> Normal and Normal -> BulkLoad are not transitions out
        // of BulkLoad and must not flush.
        cache.set_write_mode(WriteMode::Normal);
        cache.set_write_mode(WriteMode::BulkLoad);
        assert_eq!(durable_flushes.load(Ordering::Relaxed), 1);
    }

    // ── Filter-backfill cursor forwarding (issue #555) ────────────────

    #[cfg(feature = "block-filter-index")]
    #[test]
    fn the_filter_backfill_cursor_reads_through_the_cache() {
        // Production reads the cursor through the CoinCache layer only;
        // tests that read `InMemoryStore` directly exercised a different
        // path, which is what hid the missing forwarders: the trait
        // defaults won and a paused backfill decayed to `idle()` on
        // restart, never resuming. Write the cursor the way the backfill
        // does (bundled into a StoreBatch) and read it back through the
        // cache.
        use node_filter_index::cursor::BackfillState;

        let cache = make_cache(10);

        let batch = StoreBatch {
            filter_backfill_cursor_advance: Some(crate::storage::FilterBackfillCursorWrite {
                state: BackfillState::Paused,
                cursor_height: 400_000,
                snapshot_height: 500_000,
                started_at_unix: 1_700_000_000,
                snapshot_tip_hash: [0xab; 32],
            }),
            ..Default::default()
        };
        cache.write_batch(batch).unwrap();

        let cur = cache.read_filter_backfill_cursor();
        assert_eq!(
            cur.state,
            BackfillState::Paused,
            "the persisted cursor must not decay to idle through the cache"
        );
        assert_eq!(cur.cursor_height, 400_000);
        assert_eq!(cur.snapshot_height, 500_000);
        assert_eq!(cur.snapshot_tip_hash, [0xab; 32]);
    }

    #[cfg(feature = "block-filter-index")]
    #[test]
    fn the_filter_backfill_last_error_round_trips_through_the_cache() {
        // The failure path does `let _ = store.write_filter_backfill_last_error(..)`,
        // so the default `Err` was silently swallowed and `getindexinfo`
        // never showed a `last_error` for the filter index.
        let cache = make_cache(10);
        assert_eq!(cache.read_filter_backfill_last_error(), None);
        cache
            .write_filter_backfill_last_error("undo data missing at height 12345")
            .unwrap();
        assert_eq!(
            cache.read_filter_backfill_last_error().as_deref(),
            Some("undo data missing at height 12345")
        );
    }

    // ── Clean-LRU resurrection races (issue #583) ─────────────────────
    //
    // Three paths insert into the clean LRU from data read outside the
    // `clean` lock: `get_coin`'s populate, `get_coins_batch`'s populate,
    // and `flush_inner`'s promotion. Each can interleave with a batch
    // absorption that is retiring the same coin, re-inserting it after
    // the absorption's `clean.pop` — an in-memory phantom UTXO that
    // answers reads until eviction or restart. The tests below drive
    // each interleaving deterministically with a store wrapper that
    // pauses inside the unlocked window.

    use super::super::CoinSnapshotBase;
    use std::sync::Arc;

    /// Rendezvous control for [`GateStore`]. `arm()` before spawning the
    /// gated thread; `open()` from the test thread once the mutation has
    /// been interleaved. `pause()` disarms on release so later calls
    /// pass through.
    struct GateCtl {
        armed: std::sync::atomic::AtomicBool,
        enter: std::sync::Barrier,
        exit: std::sync::Barrier,
    }

    impl GateCtl {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                armed: std::sync::atomic::AtomicBool::new(false),
                enter: std::sync::Barrier::new(2),
                exit: std::sync::Barrier::new(2),
            })
        }

        fn arm(&self) {
            self.armed.store(true, Ordering::SeqCst);
        }

        /// Called by the gated thread. Blocks until the test opens the gate.
        fn pause(&self) {
            if self.armed.swap(false, Ordering::SeqCst) {
                self.enter.wait();
                self.exit.wait();
            }
        }

        /// Called by the test thread: wait for the gated thread to arrive,
        /// run `mutate` while it is parked in the window, then release it.
        fn open_after(&self, mutate: impl FnOnce()) {
            self.enter.wait();
            mutate();
            self.exit.wait();
        }
    }

    /// A `Store` that delegates to an `InMemoryStore` but can pause at the
    /// top of `get_coin` / `get_coins_batch` / `write_batch_recoverable`,
    /// exactly inside the windows the CoinCache holds no lock across.
    struct GateStore {
        inner: InMemoryStore,
        read_gate: Arc<GateCtl>,
        write_gate: Arc<GateCtl>,
    }

    impl Store for GateStore {
        fn get_block_index(&self, hash: &BlockHash) -> Option<BlockIndexEntry> {
            self.inner.get_block_index(hash)
        }
        fn get_coin(&self, outpoint: &OutPoint) -> Option<Coin> {
            self.read_gate.pause();
            self.inner.get_coin(outpoint)
        }
        fn get_coins_batch(&self, outpoints: &[OutPoint]) -> Vec<Option<Coin>> {
            self.read_gate.pause();
            self.inner.get_coins_batch(outpoints)
        }
        fn has_coin(&self, outpoint: &OutPoint) -> bool {
            self.inner.has_coin(outpoint)
        }
        fn get_tip(&self) -> Option<BlockHash> {
            self.inner.get_tip()
        }
        fn get_block_hash_by_height(&self, height: u32) -> Option<BlockHash> {
            self.inner.get_block_hash_by_height(height)
        }
        fn write_batch(&self, batch: StoreBatch) -> Result<(), StoreError> {
            self.inner.write_batch(batch)
        }
        fn write_batch_recoverable(
            &self,
            batch: StoreBatch,
            mode: WriteMode,
        ) -> Result<(), (Option<Box<StoreBatch>>, StoreError)> {
            self.write_gate.pause();
            self.inner.write_batch_recoverable(batch, mode)
        }
        fn get_opreturn_strip(&self, hash: &BlockHash) -> Result<Option<Vec<u8>>, StoreError> {
            self.inner.get_opreturn_strip(hash)
        }
        fn opreturn_strip_meta(&self) -> Result<Option<Vec<u8>>, StoreError> {
            self.inner.opreturn_strip_meta()
        }
        fn for_each_opreturn_strip(
            &self,
            f: &mut dyn FnMut(&BlockHash, &[u8]),
        ) -> Result<(), StoreError> {
            self.inner.for_each_opreturn_strip(f)
        }
        fn drop_opreturn_strip_cf(&self) -> Result<(), StoreError> {
            self.inner.drop_opreturn_strip_cf()
        }
        fn get_undo(&self, hash: &BlockHash) -> Option<UndoData> {
            self.inner.get_undo(hash)
        }
        fn coin_count(&self) -> u64 {
            self.inner.coin_count()
        }
        fn coin_total_amount(&self) -> u64 {
            self.inner.coin_total_amount()
        }
        fn utxo_height_hist(&self) -> Vec<u64> {
            self.inner.utxo_height_hist()
        }
        fn get_tx_location(&self, txid: &Txid) -> Option<BlockHash> {
            self.inner.get_tx_location(txid)
        }
        fn has_txindex(&self) -> bool {
            self.inner.has_txindex()
        }
        fn clear_chainstate(&self) -> Result<(), StoreError> {
            self.inner.clear_chainstate()
        }
        fn clear_all(&self) -> Result<(), StoreError> {
            self.inner.clear_all()
        }
        fn for_each_coin_snapshot(
            &self,
            f: &mut dyn FnMut(&OutPoint, &Coin) -> Result<(), StoreError>,
        ) -> Result<CoinSnapshotBase, StoreError> {
            self.inner.for_each_coin_snapshot(f)
        }
    }

    /// A cache over a gated store whose inner store already holds `op`.
    fn gated_cache_with_coin(op: OutPoint) -> (Arc<CoinCache>, Arc<GateCtl>, Arc<GateCtl>) {
        let read_gate = GateCtl::new();
        let write_gate = GateCtl::new();
        let store = GateStore {
            inner: InMemoryStore::new(),
            read_gate: read_gate.clone(),
            write_gate: write_gate.clone(),
        };
        let mut batch = StoreBatch::default();
        batch.coin_puts.push((op, make_coin(9_000, 7)));
        store.inner.write_batch(batch).unwrap();
        let cache = Arc::new(CoinCache::new(Box::new(store), 10));
        (cache, read_gate, write_gate)
    }

    /// Absorb a batch that spends `op`, the way a disconnect retires a
    /// coin: pops the clean LRU, stages a dirty `Spent`.
    fn absorb_spend(cache: &CoinCache, op: OutPoint) {
        let mut batch = StoreBatch::default();
        batch.coin_removes.push((op, 9_000, 7));
        cache.write_batch(batch).unwrap();
    }

    #[test]
    fn a_read_through_populate_cannot_resurrect_a_spent_coin() {
        let op = make_outpoint(0xD1, 0);
        let (cache, read_gate, _wg) = gated_cache_with_coin(op);

        // Reader misses dirty and clean, and parks inside the unlocked
        // read-through window.
        read_gate.arm();
        let reader = {
            let cache = cache.clone();
            std::thread::spawn(move || cache.get_coin(&op))
        };
        // While it is parked: a batch spends the coin. The pop finds
        // nothing in clean; the reader's populate is what must not land.
        read_gate.open_after(|| absorb_spend(&cache, op));
        // The reader's answer predates the spend — that ordering is fine.
        assert_eq!(reader.join().unwrap().unwrap().amount, 9_000);

        // Flush drains the Spent entry (the mask) to the store.
        cache.flush().unwrap();

        // Without the populate guard the clean LRU still holds the coin
        // here, and it answers reads forever: the #583 phantom.
        assert!(
            cache.get_coin(&op).is_none(),
            "a coin spent during the read-through window must not survive in the clean LRU"
        );
    }

    #[test]
    fn a_batched_populate_cannot_resurrect_a_spent_coin() {
        let op = make_outpoint(0xD2, 0);
        let (cache, read_gate, _wg) = gated_cache_with_coin(op);

        read_gate.arm();
        let reader = {
            let cache = cache.clone();
            std::thread::spawn(move || cache.get_coins_batch(&[op]))
        };
        read_gate.open_after(|| absorb_spend(&cache, op));
        assert_eq!(reader.join().unwrap()[0].as_ref().unwrap().amount, 9_000);

        cache.flush().unwrap();
        assert!(
            cache.get_coin(&op).is_none(),
            "a coin spent during the batched read-through window must not survive in the clean LRU"
        );
    }

    /// A block-index row in flight in a flush is read as written or as
    /// pending, never as the backing store's pre-flush status. The flush
    /// holds the batch lock across its write so readers wait it out; a reader
    /// only takes that lock for a hash in `pending_bi_hashes`, so the taken
    /// rows' hashes must stay there until the write has returned.
    #[test]
    fn a_row_in_flight_in_a_flush_is_not_read_as_its_old_status() {
        let op = make_outpoint(0xD4, 0);
        let (cache, _rg, write_gate) = gated_cache_with_coin(op);
        let hash = BlockHash::from_byte_array([0x6B; 32]);
        let mut stored = make_test_entry(9);
        stored.status = BlockStatus::DataStored;
        let mut valid = stored.clone();
        valid.status = BlockStatus::Valid;

        // The backing store has the stored row; a connect buffers `Valid`.
        let mut store_row = StoreBatch::default();
        store_row.block_index_puts.push((hash, stored));
        cache.write_batch(store_row).unwrap();
        let mut connect = StoreBatch::default();
        connect
            .coin_puts
            .push((make_outpoint(0xD5, 0), make_coin(1_000, 9)));
        connect.block_index_puts.push((hash, valid));
        cache.write_batch(connect).unwrap();

        write_gate.arm();
        let flusher = {
            let cache = cache.clone();
            std::thread::spawn(move || cache.flush().unwrap())
        };
        let reader = std::sync::Mutex::new(None);
        write_gate.open_after(|| {
            // The flush is parked inside its write. The LRU has lost the row.
            cache.block_index_cache.lock().clear();
            let cache = cache.clone();
            *reader.lock().unwrap() = Some(std::thread::spawn(move || {
                cache.get_block_index(&hash).map(|e| e.status)
            }));
            std::thread::sleep(std::time::Duration::from_millis(200));
        });
        flusher.join().unwrap();
        let read = reader.lock().unwrap().take().unwrap().join().unwrap();
        assert_eq!(
            read,
            Some(BlockStatus::Valid),
            "the in-flight row was read as its pre-flush status"
        );
    }

    #[test]
    fn flush_promotion_cannot_resurrect_a_coin_spent_during_the_write() {
        let op = make_outpoint(0xD3, 0);
        let (cache, _rg, write_gate) = gated_cache_with_coin(op);

        // Stage a fresh version of the coin in the dirty map so the flush
        // has something to drain and promote. (Spend the stored copy and
        // re-create it, as a reorg's reconnect would.)
        absorb_spend(&cache, op);
        let mut batch = StoreBatch::default();
        batch.coin_puts.push((op, make_coin(9_000, 7)));
        cache.write_batch(batch).unwrap();

        // Flush drains the Present entry and parks inside the inner
        // write — after dropping the dirty lock, before promotion.
        write_gate.arm();
        let flusher = {
            let cache = cache.clone();
            std::thread::spawn(move || cache.flush().unwrap())
        };
        // While it is parked: a batch spends the coin. Its `clean.pop`
        // finds nothing; the flush's promotion is what must not land.
        write_gate.open_after(|| absorb_spend(&cache, op));
        flusher.join().unwrap();

        // Drain the Spent entry (the mask) to the store.
        cache.flush().unwrap();

        assert!(
            cache.get_coin(&op).is_none(),
            "a coin spent during the flush's inner write must not be promoted into the clean LRU"
        );
    }
}
