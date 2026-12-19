use bitcoin::{Block, BlockHash, Transaction, TxOut, Txid, Wtxid};
use crossbeam_channel::bounded;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::thread;

use crate::chain::Chain;
use crate::chain::replay_plan::ReplayPlan;
use crate::storage::Store;
use crate::storage::blockindex::{BlockIndexEntry, BlockStatus};
use crate::storage::coinview::Coin;
use crate::storage::flatfile::FlatFilePos;
use crate::storage::opreturn_strip::{self, StoredBlock};
use crate::validation::script::{
    ConsensusVerifier, PrimaryEngine, RustVerifier, ScriptContext, ScriptVerifier,
};
use crate::validation::tx::check_transaction;

/// A block that has been pre-read, deserialized, and partially validated
/// by a background prefetch worker.
pub struct PreprocessedBlock {
    pub height: u32,
    pub hash: BlockHash,
    pub block: Block,
    pub entry: BlockIndexEntry,
    pub parent: BlockIndexEntry,
    pub flat_pos: FlatFilePos,
    pub mtp: u32,
    /// Pre-computed txids (one per transaction in the block). For a block
    /// replayed from an OP_RETURN-stripped copy, `block` is its filled form
    /// and these are the recorded txids.
    pub txids: Vec<Txid>,
    /// The recorded wtxids of a stripped block; `None` for an intact one.
    pub wtxids: Option<Vec<Wtxid>>,
    /// The stripped transactions of a stripped block, whose scripts cannot
    /// be verified (see `ConnectParams::script_skip_txs`). Empty otherwise.
    pub script_skip_txs: HashSet<usize>,
    /// Tx indices where all inputs were speculatively resolved AND scripts
    /// were pre-verified successfully. Only populated in assumevalid mode.
    pub script_verified_txs: HashSet<usize>,
    /// `validation::block::check_block` already ran on `block`, off the connect
    /// thread. Consumers must run it themselves when this is false — the
    /// conservative default for anything not produced by a prefetch worker.
    pub context_free_checked: bool,
}

/// Read a block from a flat file without holding the FlatFileManager mutex.
/// Replicates the `read_block_direct` pattern from `ChainState`, including
/// de-obfuscation with the blocks-dir xor key (Core v28+ `xor.dat`).
fn read_block_from_file(blocks_dir: &Path, pos: &FlatFilePos, xor_key: &[u8; 8]) -> Option<Block> {
    bitcoin::consensus::deserialize(&read_bytes_from_file(blocks_dir, pos, xor_key)?).ok()
}

/// The raw, xor-decoded bytes of the block record at `pos`.
fn read_bytes_from_file(
    blocks_dir: &Path,
    pos: &FlatFilePos,
    xor_key: &[u8; 8],
) -> Option<Vec<u8>> {
    let path = blocks_dir.join(format!("blk{:05}.dat", pos.file_number));
    let mut file = File::open(&path).ok()?;
    // Flat file layout: [magic:4][size:4][block_data:size]
    // data_pos points to the start of the record (the magic bytes).
    file.seek(SeekFrom::Start(pos.data_pos as u64)).ok()?;
    let mut header = [0u8; 8];
    file.read_exact(&mut header).ok()?;
    crate::storage::flatfile::xor_in_place(&mut header, xor_key, pos.data_pos as u64);
    let size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if size == 0 || size > 4_000_000 {
        return None;
    }
    let mut data = vec![0u8; size];
    file.read_exact(&mut data).ok()?;
    crate::storage::flatfile::xor_in_place(&mut data, xor_key, pos.data_pos as u64 + 8);
    Some(data)
}

/// Prefetch and pre-process a single block at the given height.
///
/// Performs the following work off the connect thread:
/// 1. Reads the block index entry and parent entry
/// 2. Reads the raw block from flat files (no mutex)
/// 3. Runs `check_block` on the bytes it read
/// 4. Computes MTP via read-only store lookups
/// 5. Computes txids and runs context-free `check_transaction`
/// 6. Speculatively resolves UTXO inputs (cache warming)
///
/// Once `cancel` is set, script pre-verification stops at the next
/// transaction: the prefetcher is stopping and nothing will take the block.
/// A block of large transactions can take tens of seconds to verify here,
/// and stopping the prefetcher waits for every worker (#868).
#[allow(clippy::too_many_arguments)]
pub fn prefetch_block(
    store: &dyn Store,
    blocks_dir: &Path,
    blocks_xor_key: &[u8; 8],
    plan: Option<&ReplayPlan>,
    height: u32,
    _assumevalid: bool,
    primary_engine: PrimaryEngine,
    chain: Chain,
    verify_pool: &VerifyPool,
    cancel: &Arc<AtomicBool>,
) -> Option<PreprocessedBlock> {
    // 1. Get block hash and entry. During a chainstate reindex the chain to
    //    replay comes from the plan, not the height→hash index (see
    //    `chain::replay_plan`); on the IBD path there is no plan and the index
    //    is authoritative — it is written forward as blocks connect, and
    //    `connect_stored_block` rejects anything that does not extend the tip.
    let hash = match plan {
        Some(p) => p.hash_at(height)?,
        None => store.get_block_hash_by_height(height)?,
    };
    let entry = store.get_block_index(&hash)?;

    if !matches!(entry.status, BlockStatus::DataStored | BlockStatus::Valid) {
        return None;
    }

    // 2. Get parent entry
    let parent = store.get_block_index(&entry.header.prev_blockhash)?;

    // 3. Read block from flat file (no lock — direct file read)
    let flat_pos = FlatFilePos {
        file_number: entry.file_number,
        data_pos: entry.data_pos,
    };
    //
    // A replay reads a stripped block through its strip record, as the
    // direct path does. IBD stays unaware of records: it connects blocks as
    // they arrive, and a block is stripped only once it is deep in the
    // active chain. A record that does not verify defers to the direct
    // read, which stops the replay with the error.
    let stored = if plan.is_some() {
        let bytes = read_bytes_from_file(blocks_dir, &flat_pos, blocks_xor_key)?;
        match opreturn_strip::decode_for_replay(store, bytes, &hash, blocks_xor_key) {
            Ok(stored) => stored,
            Err(e) => {
                tracing::debug!(height, block = %hash, error = %e, "prefetch: deferring to the direct read");
                return None;
            }
        }
    } else {
        StoredBlock::intact(read_block_from_file(blocks_dir, &flat_pos, blocks_xor_key)?)
    };
    let (txids, wtxids, script_skip_txs) = if stored.is_stripped() {
        (
            stored.txids(),
            Some(stored.wtxids()),
            stored.stripped_tx_indices(),
        )
    } else {
        (
            stored
                .block
                .txdata
                .iter()
                .map(|tx| tx.compute_txid())
                .collect(),
            None,
            HashSet::new(),
        )
    };
    let block = stored.block;

    // 4. Context-free block validation, off the connect thread.
    //
    // Nothing else re-derives the block from its own bytes: the record framing
    // in the flat files carries no checksum (the `-reindex` scan reads the
    // header and checks the length only), and a bit flipped inside a
    // transaction payload leaves the 80-byte header hashing correctly.
    // Without this the corrupted block connects, its UTXO delta lands, and the
    // reindex reports success — Bitcoin Core runs `CheckBlock` on every block
    // during reindex for this reason. Returning `None` hands the block to the
    // direct-read path, which repeats the check and fails the replay with the
    // specific error.
    crate::chain::connect::debug_assert_block_height(store, &block, height);
    if let Err(e) = crate::validation::block::check_block_with_hashes(
        &block,
        &txids,
        wtxids.as_deref(),
        chain,
        height,
    ) {
        tracing::warn!(
            height,
            block = %hash,
            error = %e,
            "prefetch: block failed context-free validation; deferring to the direct read"
        );
        return None;
    }

    // 5. Compute MTP (read-only store lookups). A window with a missing block
    //    goes to the direct-read path too, which fails the connect with
    //    `MedianTimeWindowGap`.
    let mtp = match crate::chain::connect::median_time_past_with_plan(store, plan, height) {
        Ok(mtp) => mtp,
        Err(e) => {
            tracing::debug!(height, block = %hash, error = %e, "prefetch: deferring to the direct read");
            return None;
        }
    };

    // 6. Context-free work: check_transaction (the txids were taken above)
    for tx in &block.txdata {
        // Context-free check — if it fails, connect_block will catch it
        let _ = check_transaction(tx);
    }

    // 7. Speculative UTXO resolution (cache warming) + optional script pre-verification.
    //
    // The batch lookup always warms the CoinCache for the connect thread.
    // In assumevalid mode, the results are also used for script pre-verification.
    // Single batch lookup — no redundant DB queries.
    let input_keys: Vec<(usize, usize, bitcoin::OutPoint)> = block
        .txdata
        .iter()
        .enumerate()
        .flat_map(|(tx_idx, tx)| {
            if tx.is_coinbase() {
                return Vec::new();
            }
            tx.input
                .iter()
                .enumerate()
                .map(|(input_idx, input)| (tx_idx, input_idx, input.previous_output))
                .collect::<Vec<_>>()
        })
        .collect();
    let outpoints: Vec<bitcoin::OutPoint> = input_keys.iter().map(|(_, _, op)| *op).collect();
    let coins = store.get_coins_batch(&outpoints); // single batch lookup — warms cache

    // 8. Speculative script verification — always attempted, not just assumevalid.
    //
    // Pre-verifies scripts using the coins resolved above. The connect thread
    // will skip primary verification for txs where all inputs still exist
    // (coins are immutable — if the connect thread finds the coin, it is
    // necessarily the same data the prefetch worker used). Shadow dispatch
    // is handled separately by the connect thread via dispatch_shadow().
    //
    // Runs on the prefetcher's shared `VerifyPool` (not rayon, to avoid
    // deadlock risk with the connect thread's rayon pool), so all workers
    // together verify on at most the pool's thread count (#1218).
    let block = Arc::new(block);
    let script_verified_txs: HashSet<usize> = {
        let mut spec_coins: HashMap<(usize, usize), Coin> = HashMap::new();
        for ((tx_idx, input_idx, _), coin_opt) in input_keys.into_iter().zip(coins) {
            if let Some(coin) = coin_opt {
                spec_coins.insert((tx_idx, input_idx), coin);
            }
        }

        let verifiable: Vec<(usize, Vec<TxOut>)> = block
            .txdata
            .iter()
            .enumerate()
            .filter_map(|(tx_idx, tx)| {
                // A stripped transaction's signatures commit to bytes
                // that are gone: connect_block skips its scripts.
                if tx.is_coinbase() || script_skip_txs.contains(&tx_idx) {
                    return None;
                }
                let mut prev_outputs = Vec::with_capacity(tx.input.len());
                for (input_idx, _) in tx.input.iter().enumerate() {
                    let coin = spec_coins.get(&(tx_idx, input_idx))?;
                    prev_outputs.push(TxOut {
                        value: bitcoin::Amount::from_sat(coin.amount),
                        script_pubkey: coin.script_pubkey.clone(),
                    });
                }
                Some((tx_idx, prev_outputs))
            })
            .collect();

        verify_speculatively(
            verify_pool,
            &block,
            verifiable,
            primary_engine,
            chain,
            ScriptContext::block(height, hash),
            cancel,
        )
    };
    // The pool drops its references before the call returns, so this does
    // not copy the block.
    let block = Arc::unwrap_or_clone(block);

    Some(PreprocessedBlock {
        height,
        hash,
        block,
        entry,
        parent,
        flat_pos,
        mtp,
        txids,
        wtxids,
        script_skip_txs,
        script_verified_txs,
        context_free_checked: true,
    })
}

/// Verify `verifiable`'s scripts on the shared pool and return the indexes of
/// the transactions that passed. Each entry is a transaction's index in
/// `block` and the outputs it spends. A transaction not reached before
/// `cancel` is set is left out, as a failed one is: the connect thread
/// verifies whatever is missing from the set, so leaving one out costs time,
/// never correctness.
fn verify_speculatively(
    pool: &VerifyPool,
    block: &Arc<Block>,
    verifiable: Vec<(usize, Vec<TxOut>)>,
    primary_engine: PrimaryEngine,
    chain: Chain,
    at: ScriptContext,
    cancel: &Arc<AtomicBool>,
) -> HashSet<usize> {
    // Use whichever concrete engine the user configured as primary.
    // Prefetch's "OK" result causes the connect thread to skip its
    // own primary verify, so this engine must match the user's
    // authoritative choice — otherwise we'd covertly promote the
    // other engine to authoritative for pre-verified txs.
    let verify: VerifyFn = Arc::new(move |tx, prev_outputs| match primary_engine {
        PrimaryEngine::Cpp => ConsensusVerifier::new(chain)
            .verify_transaction(tx, prev_outputs, at)
            .is_ok(),
        PrimaryEngine::Rust => RustVerifier::new(chain)
            .verify_transaction(tx, prev_outputs, at)
            .is_ok(),
    });
    pool.verify(block, verifiable, verify, cancel)
}

/// Verifies one transaction against the outputs it spends; `true` if it passes.
pub type VerifyFn = Arc<dyn Fn(&Transaction, &[TxOut]) -> bool + Send + Sync>;

/// Threads in the shared verify pool on a machine with `cpus` CPUs: half of
/// them, so the connect thread's verification keeps the rest.
fn verify_pool_size(cpus: usize) -> usize {
    (cpus / 2).max(1)
}

/// The script-verification threads every prefetch worker shares (#1218).
///
/// Each worker used to verify its block on up to eight threads of its own,
/// so `-prefetchworkers` workers could run eight times that many verify
/// threads at once and starve the connect thread, which verifies the block
/// at the tip. Workers now hand their blocks to this pool, and a pool thread
/// verifies one transaction at a time, so prefetch verifies at most `size`
/// transactions at once however many workers there are.
pub struct VerifyPool {
    jobs: crossbeam_channel::Sender<Arc<BlockJob>>,
    size: usize,
}

/// One block's verification, shared by the pool threads working on it.
struct BlockJob {
    block: Arc<Block>,
    items: Vec<(usize, Vec<TxOut>)>,
    /// The next entry of `items` to claim.
    next: AtomicUsize,
    verified: parking_lot::Mutex<Vec<usize>>,
    verify: VerifyFn,
    cancel: Arc<AtomicBool>,
    done: Arc<JobDone>,
}

/// Counts the pool threads still working on a job; the submitter waits for
/// zero. Kept apart from `BlockJob` so a thread drops its reference to the
/// block before it reports, and the submitter gets the block back uncopied.
struct JobDone {
    pending: parking_lot::Mutex<usize>,
    cv: parking_lot::Condvar,
}

impl JobDone {
    fn finish_one(&self) {
        let mut pending = self.pending.lock();
        *pending -= 1;
        if *pending == 0 {
            self.cv.notify_all();
        }
    }
}

/// Reports a pool thread's share of a job as finished when dropped, so a
/// verifier that panics cannot leave the submitter waiting forever.
struct FinishGuard(Arc<JobDone>);

impl Drop for FinishGuard {
    fn drop(&mut self) {
        self.0.finish_one();
    }
}

impl VerifyPool {
    /// Start a pool of `size` threads (at least one). The threads exit once
    /// the pool is dropped and the jobs in hand are done; the handles are
    /// for joining them.
    pub fn spawn(size: usize) -> (Arc<Self>, Vec<thread::JoinHandle<()>>) {
        let size = size.max(1);
        let (jobs, rx) = crossbeam_channel::unbounded::<Arc<BlockJob>>();
        let handles = (0..size)
            .map(|n| {
                let rx = rx.clone();
                thread::Builder::new()
                    .name(format!("prefetch-verify-{n}"))
                    .spawn(move || {
                        while let Ok(job) = rx.recv() {
                            let _finish = FinishGuard(job.done.clone());
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                job.run()
                            }));
                            // Drop the block before reporting (see `JobDone`).
                            drop(job);
                        }
                    })
                    .expect("failed to spawn prefetch verify thread")
            })
            .collect();
        (Arc::new(Self { jobs, size }), handles)
    }

    /// The pool's thread count: the most transactions it verifies at once.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Verify `items` (transaction index in `block`, spent outputs) with
    /// `verify` and return the indexes that passed. Blocks until the pool
    /// threads are done with the job and have dropped their references to
    /// `block`.
    fn verify(
        &self,
        block: &Arc<Block>,
        items: Vec<(usize, Vec<TxOut>)>,
        verify: VerifyFn,
        cancel: &Arc<AtomicBool>,
    ) -> HashSet<usize> {
        if items.is_empty() {
            return HashSet::new();
        }
        // Hand the job to as many threads as can share it: each claims
        // transactions one at a time until none are left.
        let shares = self.size.min(items.len());
        let done = Arc::new(JobDone {
            pending: parking_lot::Mutex::new(shares),
            cv: parking_lot::Condvar::new(),
        });
        let job = Arc::new(BlockJob {
            block: block.clone(),
            items,
            next: AtomicUsize::new(0),
            verified: parking_lot::Mutex::new(Vec::new()),
            verify,
            cancel: cancel.clone(),
            done: done.clone(),
        });
        for _ in 0..shares {
            if self.jobs.send(job.clone()).is_err() {
                // No pool thread is left to take it.
                done.finish_one();
            }
        }
        {
            let mut pending = done.pending.lock();
            while *pending > 0 {
                done.cv.wait(&mut pending);
            }
        }
        job.verified.lock().drain(..).collect()
    }
}

impl BlockJob {
    fn run(&self) {
        loop {
            let i = self.next.fetch_add(1, Ordering::Relaxed);
            let Some((tx_idx, prev_outputs)) = self.items.get(i) else {
                return;
            };
            if self.cancel.load(Ordering::Relaxed) {
                return;
            }
            if (self.verify)(&self.block.txdata[*tx_idx], prev_outputs) {
                self.verified.lock().push(*tx_idx);
            }
        }
    }
}

/// Handle returned by `start_prefetcher` to control the background pipeline.
pub struct PrefetchHandle {
    shutdown: Arc<AtomicBool>,
    workers: Vec<thread::JoinHandle<()>>,
    /// Update this to tell the prefetcher the connect cursor has advanced.
    pub cursor: Arc<AtomicU32>,
    /// Shared buffer: workers insert, connect thread removes by height.
    buffer: PrefetchBuffer,
}

impl PrefetchHandle {
    /// Signal all workers to stop and join their threads. A worker drops the
    /// block it is on at its next transaction rather than finishing it.
    pub fn stop(self) {
        self.shutdown.store(true, Ordering::Relaxed);
        for w in self.workers {
            let _ = w.join();
        }
    }

    /// Signal every worker to stop and return without waiting for them.
    /// For shutdown: one transaction's scripts can take a worker tens of
    /// seconds, and a worker holds nothing shutdown needs. It only reads the
    /// store and fills a buffer no one will take, and it exits at its next
    /// transaction (#868).
    pub fn abandon(self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }

    /// Notify the prefetcher that the connect thread has advanced to `height`.
    pub fn advance_cursor(&self, height: u32) {
        self.cursor.store(height, Ordering::Relaxed);
    }

    /// Try to take a preprocessed block for the given height.
    /// Returns None if the block hasn't been prefetched yet.
    pub fn take_block(&self, height: u32) -> Option<PreprocessedBlock> {
        self.buffer.lock().remove(&height)
    }
}

/// Shared prefetch buffer: workers insert by height, connect thread removes by height.
/// No coordinator needed — direct lookup eliminates the ordering bottleneck that
/// caused 0% prefetch hit rates.
pub type PrefetchBuffer = Arc<parking_lot::Mutex<HashMap<u32, PreprocessedBlock>>>;

/// Start the prefetch pipeline.
///
/// Spawns `num_workers` background threads that read, deserialize, and
/// pre-process upcoming blocks. Results go into a shared buffer keyed by
/// height. The connect thread calls `take_block(height)` to retrieve them.
///
/// Call `prefetch_handle.advance_cursor(height)` after each successful
/// connection so the dispatcher assigns new work ahead of the cursor.
#[allow(clippy::too_many_arguments)]
pub fn start_prefetcher(
    store: Arc<dyn Store + Send + Sync>,
    blocks_dir: PathBuf,
    blocks_xor_key: [u8; 8],
    plan: Option<Arc<ReplayPlan>>,
    start_height: u32,
    num_workers: usize,
    lookahead: usize,
    assumevalid: bool,
    primary_engine: PrimaryEngine,
    chain: Chain,
) -> PrefetchHandle {
    let shutdown = Arc::new(AtomicBool::new(false));
    let cursor = Arc::new(AtomicU32::new(start_height));
    let buffer: PrefetchBuffer = Arc::new(parking_lot::Mutex::new(HashMap::new()));

    // `-prefetchworkers=0` turns prefetching off: start no threads, and let
    // every `take_block` miss.
    if num_workers == 0 {
        return PrefetchHandle {
            shutdown,
            workers: Vec::new(),
            cursor,
            buffer,
        };
    }

    // Work dispatch channel
    let (work_tx, work_rx) = bounded::<u32>(lookahead * 2);

    // One verify pool for every worker, sized to half the CPUs, so prefetch
    // leaves cores for the connect thread's own verification however many
    // workers there are (#1218). Its threads join last in `stop`: they exit
    // once the workers holding the pool have.
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let verify_threads = verify_pool_size(cpus);
    let (verify_pool, verify_handles) = VerifyPool::spawn(verify_threads);

    let mut workers = Vec::with_capacity(num_workers + 1 + verify_handles.len());

    // Spawn worker threads — process heights, insert into shared buffer.
    // Threads are named so /proc/self/task dumps from the stall watchdog
    // attribute them as `prefetch-N` rather than the default `satd`.
    for n in 0..num_workers {
        let w_rx = work_rx.clone();
        let w_store = store.clone();
        let w_dir = blocks_dir.clone();
        let w_shutdown = shutdown.clone();
        let w_buffer = buffer.clone();
        let w_plan = plan.clone();
        let w_pool = verify_pool.clone();

        workers.push(
            thread::Builder::new()
                .name(format!("prefetch-{}", n))
                .spawn(move || {
                    while !w_shutdown.load(Ordering::Relaxed) {
                        match w_rx.recv_timeout(std::time::Duration::from_millis(500)) {
                            Ok(height) => {
                                if let Some(pre) = prefetch_block(
                                    &*w_store,
                                    &w_dir,
                                    &blocks_xor_key,
                                    w_plan.as_deref(),
                                    height,
                                    assumevalid,
                                    primary_engine,
                                    chain,
                                    &w_pool,
                                    &w_shutdown,
                                ) {
                                    w_buffer.lock().insert(height, pre);
                                }
                            }
                            Err(_) => continue,
                        }
                    }
                })
                .expect("failed to spawn prefetch worker thread"),
        );
    }

    // Dispatcher thread: assigns work ahead of the connect cursor
    let disp_shutdown = shutdown.clone();
    let disp_cursor = cursor.clone();
    let disp_store = store.clone();
    let disp_buffer = buffer.clone();
    let disp_plan = plan.clone();

    workers.push(
        thread::Builder::new()
            .name("prefetch-dispatch".into())
            .spawn(move || {
                let mut next_to_assign = disp_cursor.load(Ordering::Relaxed);

                while !disp_shutdown.load(Ordering::Relaxed) {
                    let current_cursor = disp_cursor.load(Ordering::Relaxed);
                    if current_cursor > next_to_assign {
                        next_to_assign = current_cursor;
                    }

                    // Evict stale entries below cursor
                    {
                        let mut buf = disp_buffer.lock();
                        buf.retain(|h, _| *h >= current_cursor);
                    }

                    // Assign work up to lookahead ahead of cursor
                    while next_to_assign < current_cursor + lookahead as u32 {
                        let next_hash = match &disp_plan {
                            Some(p) => p.hash_at(next_to_assign),
                            None => disp_store.get_block_hash_by_height(next_to_assign),
                        };
                        let has_data = next_hash
                            .and_then(|hash| disp_store.get_block_index(&hash))
                            .is_some_and(|entry| {
                                matches!(entry.status, BlockStatus::DataStored | BlockStatus::Valid)
                            });
                        if has_data {
                            let _ = work_tx.try_send(next_to_assign);
                        }
                        next_to_assign += 1;
                    }

                    thread::sleep(std::time::Duration::from_millis(10));
                }
            })
            .expect("failed to spawn prefetch-dispatch thread"),
    );
    drop(verify_pool);
    workers.extend(verify_handles);

    PrefetchHandle {
        shutdown,
        workers,
        cursor,
        buffer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A transaction not reached before the prefetcher is told to stop is
    /// left out of the verified set, so a worker gives up within one
    /// transaction instead of finishing a block that can take tens of
    /// seconds to verify (#868). Leaving one out is safe: the connect
    /// thread verifies every transaction not in the set.
    ///
    /// Perturbation: drop the `cancel` check and the cancelled call verifies
    /// the transaction.
    /// `abandon` signals the workers and returns without waiting for them.
    ///
    /// Perturbation: make it join the workers, as `stop` does, and it waits
    /// for the busy one.
    #[test]
    fn abandon_returns_without_waiting_for_a_busy_worker() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let busy = thread::spawn(move || {
            let _ = release_rx.recv();
        });
        let handle = PrefetchHandle {
            shutdown: shutdown.clone(),
            workers: vec![busy],
            cursor: Arc::new(AtomicU32::new(0)),
            buffer: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        };
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            handle.abandon();
            let _ = done_tx.send(());
        });
        let returned = done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok();
        let _ = release_tx.send(());
        assert!(returned, "abandon must not wait for a busy worker");
        assert!(
            shutdown.load(Ordering::Relaxed),
            "abandon must signal the workers"
        );
    }

    #[test]
    fn a_cancelled_verification_verifies_nothing() {
        use bitcoin::hashes::Hash as _;
        let tx = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: Txid::from_byte_array([7; 32]),
                    vout: 0,
                },
                ..Default::default()
            }],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::from(vec![0x51]),
            }],
        };
        // Spends an OP_TRUE output with an empty scriptSig.
        let spent = vec![TxOut {
            value: bitcoin::Amount::from_sat(2_000),
            script_pubkey: bitcoin::ScriptBuf::from(vec![0x51]),
        }];
        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block.txdata.push(tx);
        let block = Arc::new(block);
        let verifiable = || vec![(1usize, spent.clone())];
        let network = crate::chain::Chain::Regtest;
        let (pool, _threads) = VerifyPool::spawn(2);

        let running = Arc::new(AtomicBool::new(false));
        assert_eq!(
            verify_speculatively(
                &pool,
                &block,
                verifiable(),
                PrimaryEngine::Rust,
                network,
                ScriptContext::unmined(1),
                &running
            ),
            HashSet::from([1]),
            "fixture: the transaction must verify when not cancelled"
        );
        let stopped = Arc::new(AtomicBool::new(true));
        assert!(
            verify_speculatively(
                &pool,
                &block,
                verifiable(),
                PrimaryEngine::Rust,
                network,
                ScriptContext::unmined(1),
                &stopped
            )
            .is_empty(),
            "a cancelled verification must verify nothing"
        );
    }

    /// A block of `n` transactions; transaction `i` carries `i` as its
    /// lock time so an injected verifier can tell them apart.
    fn numbered_block(n: u32) -> Block {
        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block.txdata = (0..n)
            .map(|i| Transaction {
                version: bitcoin::transaction::Version::ONE,
                lock_time: bitcoin::absolute::LockTime::from_consensus(i),
                input: vec![],
                output: vec![],
            })
            .collect();
        block
    }

    /// `-prefetchworkers=0` is accepted and prefetches nothing, so it must
    /// not leave an idle verify pool behind.
    #[test]
    fn no_prefetch_workers_start_no_threads() {
        let start = |num_workers| {
            start_prefetcher(
                Arc::new(crate::storage::db::InMemoryStore::new()),
                PathBuf::new(),
                [0; 8],
                None,
                0,
                num_workers,
                4,
                false,
                PrimaryEngine::Rust,
                Chain::Regtest,
            )
        };
        let none = start(0);
        assert!(none.workers.is_empty());
        assert!(none.take_block(0).is_none());
        none.stop();
        let one = start(1);
        assert!(!one.workers.is_empty());
        one.stop();
    }

    #[test]
    fn the_verify_pool_leaves_half_the_cpus_to_the_connect_thread() {
        assert_eq!(verify_pool_size(1), 1);
        assert_eq!(verify_pool_size(2), 1);
        assert_eq!(verify_pool_size(3), 1);
        assert_eq!(verify_pool_size(32), 16);
    }

    /// However many workers verify at once, the shared pool runs at most
    /// its size in verifications at a time, so prefetch cannot crowd out the
    /// connect thread (#1218). Each of 16 workers verifies 12 blocks of 40
    /// transactions on a pool of 3; the injected verifier records how many
    /// calls overlap. Every block's result is the set the verifier passes.
    ///
    /// Perturbation: have `VerifyPool::spawn` start eight threads per unit of
    /// `size` (the old per-worker fan-out) and the high-water mark exceeds 3.
    #[test]
    fn prefetch_verification_never_exceeds_the_pool_size() {
        const POOL: usize = 3;
        const WORKERS: usize = 16;
        const BLOCKS: usize = 12;
        const TXS: u32 = 40;

        let in_flight = Arc::new(AtomicUsize::new(0));
        let high_water = Arc::new(AtomicUsize::new(0));
        let verify: VerifyFn = {
            let in_flight = in_flight.clone();
            let high_water = high_water.clone();
            Arc::new(move |tx, _| {
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                high_water.fetch_max(now, Ordering::SeqCst);
                thread::sleep(std::time::Duration::from_micros(200));
                in_flight.fetch_sub(1, Ordering::SeqCst);
                // Every third transaction fails.
                tx.lock_time.to_consensus_u32() % 3 != 0
            })
        };
        let expected: HashSet<usize> = (1..TXS as usize).filter(|i| i % 3 != 0).collect();

        let (pool, threads) = VerifyPool::spawn(POOL);
        assert_eq!(pool.size(), POOL);
        let cancel = Arc::new(AtomicBool::new(false));
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                let pool = pool.clone();
                let verify = verify.clone();
                let cancel = cancel.clone();
                let expected = expected.clone();
                thread::spawn(move || {
                    for _ in 0..BLOCKS {
                        let block = Arc::new(numbered_block(TXS));
                        // Index 0 stands for the coinbase and is not submitted.
                        let items = (1..TXS as usize).map(|i| (i, vec![])).collect();
                        let verified = pool.verify(&block, items, verify.clone(), &cancel);
                        assert_eq!(
                            Arc::strong_count(&block),
                            1,
                            "the pool must let go of the block"
                        );
                        assert_eq!(verified, expected);
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().expect("a worker's results were wrong");
        }
        let peak = high_water.load(Ordering::SeqCst);
        assert!(
            peak <= POOL,
            "{peak} verifications ran at once on a pool of {POOL}"
        );
        assert_eq!(
            peak, POOL,
            "fixture: the workers must keep the whole pool busy"
        );

        // The pool threads exit once the last reference is dropped.
        drop(verify);
        drop(pool);
        for t in threads {
            t.join().unwrap();
        }
    }

    /// A verifier that panics costs only the transactions it had not reached:
    /// the submitter still returns, and the pool keeps working.
    #[test]
    fn a_panicking_verifier_does_not_hang_the_submitter() {
        let (pool, _threads) = VerifyPool::spawn(2);
        let cancel = Arc::new(AtomicBool::new(false));
        let block = Arc::new(numbered_block(8));
        let items = || (1..8usize).map(|i| (i, vec![])).collect::<Vec<_>>();
        let panics: VerifyFn = Arc::new(|tx, _| {
            assert!(tx.lock_time.to_consensus_u32() != 4, "verifier bug");
            true
        });
        let verified = pool.verify(&block, items(), panics, &cancel);
        assert!(!verified.contains(&4));
        let all: VerifyFn = Arc::new(|_, _| true);
        assert_eq!(
            pool.verify(&block, items(), all, &cancel),
            (1..8usize).collect::<HashSet<_>>(),
            "the pool must still verify after a panic"
        );
    }

    #[test]
    fn test_read_block_from_nonexistent_file() {
        let pos = FlatFilePos {
            file_number: 999,
            data_pos: 0,
        };
        assert!(read_block_from_file(Path::new("/nonexistent"), &pos, &[0u8; 8]).is_none());
    }
}
