//! BIP 157 serving off the P2P manager loop, one peer's requests at a time.
//!
//! Answering `getcfilters` reads up to 1000 filters, and `getcfheaders` up
//! to 2000 rows: each block's filter hash where the index holds it, and
//! otherwise its filter, which it hashes and keeps the hash of
//! ([`node_filter_index::DIGEST_KEY_TAG`]). That is too much for the
//! manager's event loop, which every peer's messages pass through, and for
//! blocking reads on an async worker.
//!
//! A request that passes the manager's checks (Core's
//! `PrepareBlockFilterRequest`) becomes a [`FilterJob`] on its peer's queue,
//! which one task works through in order. What bounds it:
//!
//! * The write loop reads nothing more from the peer until the request has
//!   been served ([`ReadHold`]), as for `getdata`, so a peer that pipelines
//!   waits its turn as in Core. This also keeps the write loop from parking a
//!   pong behind replies only it can drain.
//! * At most [`MAX_CONCURRENT_READS`] reads run at once over all peers.
//! * Nothing is read for a peer whose send buffer is over Core's limit, and
//!   `getcfilters` reads at most [`CFILTERS_CHUNK`] filters, and
//!   [`CFILTERS_CHUNK_BYTES`], at a time.
//! * Replies read and not yet written to their peers' sockets are held to
//!   [`FILTER_REPLY_BUDGET`] bytes over all peers (#1454). A read waits for
//!   room in it, so peers that ask and then stop reading delay other peers'
//!   requests rather than adding to what the node holds. Core has no such
//!   budget: each peer's replies are bounded only by its send buffer, and
//!   Core queues a whole `getcfilters` reply (up to 1000 filters) at once.
//! * A disconnect stops the task, and a read in progress at its next row.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::p2p::message::NetworkMessage;
use bitcoin::p2p::message_filter::{CFCheckpt, CFHeaders, CFilter};
use node_filter_index::{FilterDigestRow, FilterIndex};
use tokio::sync::{Semaphore, mpsc, watch};

use crate::chain::state::ChainState;
use crate::net::flow::InFlight;
use crate::net::peer::PeerId;
use crate::net::send_queue::{MAX_SEND_BUFFER_BYTES, PeerSender, SendQueue, queued_size};

/// How many requests one peer may have waiting behind the one being
/// answered. The read pause keeps a peer to one request in all; this is the
/// backstop should that fail, and a peer past it is disconnected.
pub const MAX_QUEUED_FILTER_REQUESTS: usize = 16;

/// Most filters read per trip to the blocking pool while answering
/// `getcfilters`.
const CFILTERS_CHUNK: u32 = 8;

/// Most bytes of `cfilter` replies read per trip to the blocking pool, past
/// which a trip stops after the filter that crossed it: about eight mainnet
/// filters of recent blocks. Reserved from [`FILTER_REPLY_BUDGET`] before
/// the trip.
pub const CFILTERS_CHUNK_BYTES: usize = 256 * 1024;

/// Trips to the blocking pool in progress at once, over all peers.
///
/// Measured (#1454, regtest, in-memory 25 KB filters, 8 to 32 peers
/// reading maximal `getcfilters` replies as fast as they come): a light
/// client's 1000-height `getcfheaders` took 17-19 ms at every limit from
/// one to eight, the hashing its own reply needs, while the heavy peers'
/// throughput went from 0.29 M filters/s at one read to 1.2 M at four and
/// 1.5 M at eight. Four keeps most of that throughput without letting
/// filter reads take more of the blocking pool.
pub const MAX_CONCURRENT_READS: usize = 4;

/// Bytes of BIP 157 replies (`cfilter`, `cfheaders`, `cfcheckpt`) the node
/// holds at once over all peers: read from the index, or queued to a peer
/// and not yet written to its socket.
///
/// One peer that asks and stops reading holds up to its send buffer
/// ([`MAX_SEND_BUFFER_BYTES`]) plus one chunk. Measured in #1454 with
/// 25 KB filters: without a budget, 50, 125 and 200 such peers held 50, 125
/// and 200 MB of queued replies; with it, 33.5 MB (32 MiB) in each case.
/// 32 MiB lets about two dozen peers fill their send buffers at once
/// before the rest wait.
pub const FILTER_REPLY_BUDGET: usize = 32 << 20;

/// The least budget [`FilterQueues::with_limits`] accepts: one peer's full
/// send buffer, plus a chunk being read and a chunk being queued, so one
/// peer can never wait on its own holdings.
pub const MIN_FILTER_REPLY_BUDGET: usize = MAX_SEND_BUFFER_BYTES + 2 * CFILTERS_CHUNK_BYTES;

/// How often a worker looks again at a send buffer that is over the limit.
const SEND_BUFFER_POLL: Duration = Duration::from_millis(10);

/// A checked request, with the stop block's height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterRequest {
    pub kind: FilterRequestKind,
    pub filter_type: u8,
    /// Unused by `getcfcheckpt`.
    pub start_height: u32,
    pub stop_height: u32,
    pub stop_hash: bitcoin::BlockHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterRequestKind {
    CFilters,
    CFHeaders,
    CFCheckpt,
}

/// The write loop's pause on reading from a peer, ended on drop.
pub struct ReadHold(Option<Arc<SendQueue>>);

impl ReadHold {
    /// Take over the pause the write loop began as it handed the request on.
    pub fn adopt(sender: Option<PeerSender>) -> Self {
        Self(sender.map(|s| s.queue().clone()))
    }
}

impl Drop for ReadHold {
    fn drop(&mut self) {
        if let Some(q) = self.0.take() {
            q.note_getdata_handled();
        }
    }
}

/// What is released when a request has been dealt with, however that ends.
/// Declared in drop order: the message is counted out before the peer is
/// read again, so a `ping` read next finds it done.
pub struct Ticket {
    pub in_flight: InFlight,
    pub hold: ReadHold,
}

/// One request on a peer's queue, with the index to answer from.
pub struct FilterJob {
    pub request: FilterRequest,
    pub index: Arc<dyn FilterIndex>,
    pub ticket: Ticket,
}

/// Why a job was not queued.
#[derive(Debug, PartialEq, Eq)]
pub enum QueueError {
    /// The peer already has [`MAX_QUEUED_FILTER_REQUESTS`] requests waiting.
    Full,
    /// The peer is gone.
    Gone,
}

struct PeerQueue {
    jobs: mpsc::Sender<FilterJob>,
    /// Dropped with the entry, which is what stops the worker: closing
    /// `jobs` alone would leave it the requests already queued.
    _alive: watch::Sender<()>,
}

/// Every peer's filter queue.
pub struct FilterQueues {
    queues: parking_lot::Mutex<HashMap<PeerId, PeerQueue>>,
    reads: Arc<Semaphore>,
    budget: Arc<Budget>,
}

impl Default for FilterQueues {
    fn default() -> Self {
        Self::with_limits(MAX_CONCURRENT_READS, FILTER_REPLY_BUDGET)
    }
}

impl FilterQueues {
    /// `reads` trips to the blocking pool at once (at least one) and
    /// `budget` bytes of replies held (at least
    /// [`MIN_FILTER_REPLY_BUDGET`]). The defaults are
    /// [`MAX_CONCURRENT_READS`] and [`FILTER_REPLY_BUDGET`].
    pub fn with_limits(reads: usize, budget: usize) -> Self {
        let budget = budget
            .clamp(MIN_FILTER_REPLY_BUDGET, u32::MAX as usize)
            .min(Semaphore::MAX_PERMITS);
        Self {
            queues: Default::default(),
            reads: Arc::new(Semaphore::new(reads.clamp(1, Semaphore::MAX_PERMITS))),
            budget: Arc::new(Budget {
                bytes: Semaphore::new(budget),
                total: budget,
            }),
        }
    }

    /// Bytes of the reply budget held now, over all peers.
    pub fn budget_in_use(&self) -> usize {
        self.budget.in_use()
    }

    /// The reply budget, in bytes.
    pub fn budget_total(&self) -> usize {
        self.budget.total
    }

    /// Queue `job` for `peer`, starting the peer's worker on its first
    /// request. `sender` gives the peer's send queue, or `None` once it has
    /// gone; it is only asked for when a worker has to be started.
    pub fn push(
        &self,
        peer: PeerId,
        job: FilterJob,
        chain_state: &Arc<ChainState>,
        sender: impl FnOnce() -> Option<PeerSender>,
    ) -> Result<(), QueueError> {
        let mut queues = self.queues.lock();
        let queue = match queues.entry(peer) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(v) => {
                let Some(msg_tx) = sender() else {
                    return Err(QueueError::Gone);
                };
                let (jobs, rx) = mpsc::channel(MAX_QUEUED_FILTER_REQUESTS);
                let (alive, gone) = watch::channel(());
                let worker = Worker {
                    msg_tx,
                    chain_state: Arc::clone(chain_state),
                    reads: Arc::clone(&self.reads),
                    budget: Arc::clone(&self.budget),
                    gone: gone.clone(),
                };
                tokio::spawn(worker.run(rx, gone));
                v.insert(PeerQueue {
                    jobs,
                    _alive: alive,
                })
            }
        };
        match queue.jobs.try_send(job) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(QueueError::Full),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                // The worker stopped because the peer's send queue closed.
                queues.remove(&peer);
                Err(QueueError::Gone)
            }
        }
    }

    /// The peer has gone: stop its worker. Requests it has not answered are
    /// not answered.
    pub fn forget(&self, peer: PeerId) {
        self.queues.lock().remove(&peer);
    }

    /// Whether `peer` has a queue, for tests.
    #[cfg(test)]
    pub fn has_queue(&self, peer: PeerId) -> bool {
        self.queues.lock().contains_key(&peer)
    }
}

/// The peer's send queue has closed.
struct Closed;

/// The bytes of replies all peers' workers may hold.
struct Budget {
    /// One permit a byte.
    bytes: Semaphore,
    total: usize,
}

impl Budget {
    fn in_use(&self) -> usize {
        self.total.saturating_sub(self.bytes.available_permits())
    }
}

/// The part of the [`Budget`] one worker holds: the replies it is reading,
/// and an upper bound on those it has queued to its peer and the peer's
/// write loop has not yet written. Given back as the peer's queue drains,
/// and all of it when the worker stops.
struct Charge {
    budget: Arc<Budget>,
    held: usize,
}

impl Charge {
    fn new(budget: Arc<Budget>) -> Self {
        Self { budget, held: 0 }
    }

    /// Take `n` more bytes, waiting while the budget is spent. Never more
    /// than the budget leaves beside what this worker already holds, so a
    /// worker never waits on itself.
    ///
    /// While it waits it keeps settling against `queue`, of which
    /// `unqueued` bytes of what it holds are not yet part: a worker parked
    /// here still gives back what its peer drains. Otherwise, with every
    /// worker parked and the budget spent, peers that read again freed
    /// nothing, and serving stopped until one disconnected.
    async fn take(&mut self, n: usize, queue: &SendQueue, unqueued: usize) {
        let n = n.min(self.budget.total.saturating_sub(self.held));
        if n == 0 {
            return;
        }
        let budget = Arc::clone(&self.budget);
        // `n` fits: the total is clamped to `u32::MAX`. The semaphore is
        // never closed. Kept across the polls below, so the wait keeps its
        // place in the semaphore's queue.
        let acquire = budget.bytes.acquire_many(n as u32);
        tokio::pin!(acquire);
        loop {
            tokio::select! {
                permits = &mut acquire => {
                    if let Ok(permits) = permits {
                        permits.forget();
                        self.held += n;
                    }
                    return;
                }
                () = tokio::time::sleep(SEND_BUFFER_POLL) => {
                    self.settle_beside(queue, unqueued);
                }
            }
        }
    }

    /// Give back `n` bytes.
    fn give_back(&mut self, n: usize) {
        let n = n.min(self.held);
        if n > 0 {
            self.held -= n;
            self.budget.bytes.add_permits(n);
        }
    }

    /// Hold no more than the peer's queue still holds. Called only when
    /// everything this worker read has been queued: each of its replies is
    /// counted in `queued` until written, so what it still has queued is
    /// at most the smaller of the two.
    fn settle(&mut self, queue: &SendQueue) {
        self.settle_beside(queue, 0);
    }

    /// [`Self::settle`], when `unqueued` of the bytes held are replies read
    /// and not yet queued.
    fn settle_beside(&mut self, queue: &SendQueue, unqueued: usize) {
        let bound = queue.queued_bytes().saturating_add(unqueued);
        if self.held > bound {
            self.give_back(self.held - bound);
        }
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.give_back(self.held);
    }
}

/// One peer's worker.
struct Worker {
    msg_tx: PeerSender,
    chain_state: Arc<ChainState>,
    reads: Arc<Semaphore>,
    budget: Arc<Budget>,
    /// Closed once the peer has gone.
    gone: watch::Receiver<()>,
}

impl Worker {
    /// Answer the peer's requests in the order they were queued, until it is
    /// gone. Between requests the worker's share of the budget is given back
    /// as the peer's queue drains.
    async fn run(self, mut rx: mpsc::Receiver<FilterJob>, mut gone: watch::Receiver<()>) {
        let mut charge = Charge::new(Arc::clone(&self.budget));
        let serve_all = async {
            loop {
                let job = if charge.held > 0 {
                    tokio::select! {
                        job = rx.recv() => job,
                        () = tokio::time::sleep(SEND_BUFFER_POLL) => {
                            charge.settle(self.msg_tx.queue());
                            continue;
                        }
                    }
                } else {
                    rx.recv().await
                };
                let Some(job) = job else {
                    return;
                };
                let served = self.serve(job.request, job.index, &mut charge).await;
                drop(job.ticket);
                if served.is_err() {
                    return;
                }
            }
        };
        tokio::select! {
            biased;
            _ = gone.changed() => {}
            _ = serve_all => {}
        }
    }

    /// Answer one request. A row missing from the index, or a reorg that
    /// takes the stop block's active ancestors off the active chain, ends the
    /// reply where it is; only a closed send queue is an error.
    async fn serve(
        &self,
        req: FilterRequest,
        index: Arc<dyn FilterIndex>,
        charge: &mut Charge,
    ) -> Result<(), Closed> {
        let chain = Arc::clone(&self.chain_state);
        let Ok(Some(ancestry)) =
            tokio::task::spawn_blocking(move || Ancestry::of(&chain, &req)).await
        else {
            return Ok(());
        };
        let ancestry = Arc::new(ancestry);
        let mut from = req.start_height;
        loop {
            let to = match req.kind {
                FilterRequestKind::CFilters => {
                    from.saturating_add(CFILTERS_CHUNK - 1).min(req.stop_height)
                }
                _ => req.stop_height,
            };
            let reserve = reply_reservation(&req, from);
            let read = self
                .read(
                    req,
                    from,
                    to,
                    reserve,
                    Arc::clone(&index),
                    Arc::clone(&ancestry),
                    charge,
                )
                .await;
            let next = from.saturating_add(read.msgs.len() as u32);
            // Counted at the size the peer's queue counts them at.
            let size: usize = read.msgs.iter().map(queued_size).sum();
            if size > reserve {
                // The reserve held is these replies, not yet queued.
                charge
                    .take(size - reserve, self.msg_tx.queue(), reserve)
                    .await;
            } else {
                charge.give_back(reserve - size);
            }
            for msg in read.msgs {
                self.msg_tx.send(msg).await.map_err(|_| Closed)?;
            }
            if read.ended || req.kind != FilterRequestKind::CFilters || next > req.stop_height {
                return Ok(());
            }
            from = next;
        }
    }

    /// The replies for `from..=to`, read on the blocking pool once the
    /// peer's send buffer has room, `reserve` bytes of the budget have been
    /// taken, and a read slot is free.
    #[allow(clippy::too_many_arguments)]
    async fn read(
        &self,
        req: FilterRequest,
        from: u32,
        to: u32,
        reserve: usize,
        index: Arc<dyn FilterIndex>,
        ancestry: Arc<Ancestry>,
        charge: &mut Charge,
    ) -> Read {
        let queue = self.msg_tx.queue();
        while queue.over_limit() {
            charge.settle(queue);
            tokio::time::sleep(SEND_BUFFER_POLL).await;
        }
        charge.settle(queue);
        // Taken before the read slot, so a read waiting for the budget holds
        // no slot.
        charge.take(reserve, queue, 0).await;
        // Never closed, so this cannot fail.
        let Ok(permit) = Arc::clone(&self.reads).acquire_owned().await else {
            return Read::ended();
        };
        let (chain, gone) = (Arc::clone(&self.chain_state), self.gone.clone());
        tokio::task::spawn_blocking(move || {
            // Held by the read itself: it outlives a worker stopped here.
            let _permit = permit;
            let index = CheckedIndex {
                index,
                gone,
                ancestry: Arc::clone(&ancestry),
            };
            let ty = req.filter_type;
            let read = match req.kind {
                FilterRequestKind::CFilters => {
                    read_cfilters(&index, &chain, ty, from, to, CFILTERS_CHUNK_BYTES)
                }
                FilterRequestKind::CFHeaders => {
                    Read::whole(cfheaders(&index, &chain, ty, from, to, req.stop_hash))
                }
                FilterRequestKind::CFCheckpt => {
                    Read::whole(cfcheckpt(&index, ty, to, req.stop_hash))
                }
            };
            // Rows read by height belong to whichever chain is active, so
            // after a reorg they may be another chain's than the one asked
            // about. Rows read by hash are the block's own.
            if ancestry.still_active(&chain) {
                read
            } else {
                Read::ended()
            }
        })
        .await
        .unwrap_or_else(|_| Read::ended())
    }
}

/// What one trip to the blocking pool read.
struct Read {
    msgs: Vec<NetworkMessage>,
    /// The reply ends here: a row was missing, or the chain moved.
    ended: bool,
}

impl Read {
    fn ended() -> Self {
        Self {
            msgs: Vec::new(),
            ended: true,
        }
    }

    fn whole(msg: Option<NetworkMessage>) -> Self {
        Self {
            msgs: msg.into_iter().collect(),
            ended: true,
        }
    }
}

/// The bytes to take from the budget before reading the next part of
/// `req`'s reply from `from`: a chunk for `getcfilters`, and the exact size
/// of the one message for the other two, which their heights fix.
fn reply_reservation(req: &FilterRequest, from: u32) -> usize {
    use crate::index::filter::lookups::CHECKPOINT_INTERVAL;
    // Message header, filter type, stop hash, and a count's compact size.
    const FIXED: usize = 24 + 1 + 32 + 9;
    match req.kind {
        FilterRequestKind::CFilters => CFILTERS_CHUNK_BYTES,
        FilterRequestKind::CFHeaders => {
            // The previous filter header, then one hash a height.
            let n = req.stop_height.saturating_sub(from) as usize + 1;
            FIXED + 32 + 32 * n
        }
        FilterRequestKind::CFCheckpt => {
            FIXED + 32 * (req.stop_height / CHECKPOINT_INTERVAL) as usize
        }
    }
}

/// Which block each height of a request names: the stop block's ancestors.
///
/// Core serves a stop block off the active chain that its
/// `BlockRequestAllowed` admits, reading each height's filter from the height
/// index when that height's active block is the ancestor and from the hash
/// index otherwise (`LookupRange`, `index/blockfilterindex.cpp`). Here the
/// ancestors above the highest one still on the active chain (`fork`) are
/// read by hash, and the rest by height. For a stop block on the active
/// chain, the usual case, `fork` is the stop block and everything is read by
/// height.
struct Ancestry {
    /// The highest ancestor on the active chain when the request was taken
    /// up, if the walk reached one: the height reads are its ancestors only
    /// while it stays there.
    fork: Option<(u32, bitcoin::BlockHash)>,
    /// The height of `off_chain[0]`.
    off_chain_from: u32,
    /// The ancestors above `fork`, lowest first, read by hash.
    off_chain: Vec<bitcoin::BlockHash>,
}

impl Default for Ancestry {
    /// Everything read by height, with nothing to check afterwards.
    fn default() -> Self {
        Self {
            fork: None,
            off_chain_from: u32::MAX,
            off_chain: Vec::new(),
        }
    }
}

impl Ancestry {
    /// Walk back from the stop block until an ancestor on the active chain,
    /// or below the lowest height the request reads. `None` when the walk
    /// meets a block it cannot look up.
    fn of(chain: &ChainState, req: &FilterRequest) -> Option<Self> {
        let lowest = match req.kind {
            // The header before the range, too.
            FilterRequestKind::CFHeaders => req.start_height.saturating_sub(1),
            FilterRequestKind::CFilters => req.start_height,
            // Every 1000th height; the walk ends at the fork, which
            // `BlockRequestAllowed` keeps within a month's work of the tip.
            FilterRequestKind::CFCheckpt => 0,
        };
        let (mut hash, mut height) = (req.stop_hash, req.stop_height);
        let mut off_chain = Vec::new();
        let fork = loop {
            if chain.active_chain_contains(&hash, height) {
                break Some((height, hash));
            }
            off_chain.push(hash);
            if height <= lowest {
                break None;
            }
            hash = chain.get_block_index(&hash)?.header.prev_blockhash;
            height -= 1;
        };
        off_chain.reverse();
        Some(Self {
            fork,
            off_chain_from: height + u32::from(fork.is_some()),
            off_chain,
        })
    }

    /// The block at `height` when it is read by hash.
    fn off_chain_at(&self, height: u32) -> Option<bitcoin::BlockHash> {
        let i = height.checked_sub(self.off_chain_from)?;
        self.off_chain.get(i as usize).copied()
    }

    /// Whether `height` is read by hash.
    fn is_off_chain(&self, height: u32) -> bool {
        height >= self.off_chain_from
    }

    /// Whether the rows read by height are still the stop block's ancestors.
    fn still_active(&self, chain: &ChainState) -> bool {
        self.fork
            .is_none_or(|(height, hash)| chain.active_chain_contains(&hash, height))
    }
}

/// The index as one peer's read sees it: no more rows once the peer is gone,
/// and each height's rows those of the stop block's ancestor.
struct CheckedIndex {
    index: Arc<dyn FilterIndex>,
    gone: watch::Receiver<()>,
    ancestry: Arc<Ancestry>,
}

impl CheckedIndex {
    fn is_gone(&self) -> bool {
        self.gone.has_changed().is_err()
    }
    /// The filter and header of the off-chain ancestor at `height`.
    fn off_chain_rows(&self, filter_type: u8, height: u32) -> Option<(Vec<u8>, [u8; 32])> {
        let hash = self.ancestry.off_chain_at(height)?;
        self.index
            .stale_filter(filter_type, &hash.to_byte_array())
            .ok()
            .flatten()
    }
    fn filter_at(&self, filter_type: u8, height: u32) -> Option<Vec<u8>> {
        if self.is_gone() {
            return None;
        }
        if self.ancestry.is_off_chain(height) {
            return self.off_chain_rows(filter_type, height).map(|(f, _)| f);
        }
        self.index.filter_at(filter_type, height).ok()
    }
    fn header_at(&self, filter_type: u8, height: u32) -> Option<[u8; 32]> {
        if self.is_gone() {
            return None;
        }
        if self.ancestry.is_off_chain(height) {
            return self.off_chain_rows(filter_type, height).map(|(_, h)| h);
        }
        self.index.header_at(filter_type, height).ok()
    }
    /// The double SHA-256 of the filter at `height`: the stored hash of the
    /// stop block's ancestor there, or else its filter, hashed. A hash
    /// computed for a block whose filter is known to be that block's is
    /// added to `learned`, to be kept.
    fn filter_hash_at(
        &self,
        chain_state: &ChainState,
        filter_type: u8,
        height: u32,
        learned: &mut Vec<FilterDigestRow>,
    ) -> Option<[u8; 32]> {
        use crate::index::filter::filter_hash;
        if self.is_gone() {
            return None;
        }
        let block_hash = self.block_hash_at(chain_state, height)?.to_byte_array();
        if let Ok(Some(hash)) = self.index.filter_hash(filter_type, &block_hash) {
            return Some(hash);
        }
        let mut learn = |filter_hash| {
            learned.push(FilterDigestRow {
                filter_type,
                block_hash,
                filter_hash,
            })
        };
        if self.ancestry.is_off_chain(height) {
            // Read by the block's hash: the block's own filter.
            let (filter, _) = self.off_chain_rows(filter_type, height)?;
            let hash = filter_hash(&filter);
            learn(hash);
            return Some(hash);
        }
        // A height row is whichever block is active there, so the block and
        // its filter are read from one chainstate before the hash is kept
        // as that block's. Where the chain moved under the read, the reply
        // is still answered (the read is checked against the stop block's
        // ancestry afterwards) and nothing is kept.
        let read = chain_state.coherent_read_once(|| {
            (
                chain_state.get_block_hash_by_height(height),
                self.index.filter_at(filter_type, height).ok(),
            )
        });
        match read {
            Some((Some(active), Some(filter))) => {
                let hash = filter_hash(&filter);
                if active.to_byte_array() == block_hash {
                    learn(hash);
                }
                Some(hash)
            }
            Some((_, filter)) => filter.map(|f| filter_hash(&f)),
            None => self.filter_at(filter_type, height).map(|f| filter_hash(&f)),
        }
    }
    /// The hash of the stop block's ancestor at `height`.
    fn block_hash_at(&self, chain_state: &ChainState, height: u32) -> Option<bitcoin::BlockHash> {
        if self.ancestry.is_off_chain(height) {
            return self.ancestry.off_chain_at(height);
        }
        chain_state.get_block_hash_by_height(height)
    }
}

/// The `cfilter` replies for `from..=to`, ending at the first height
/// without a block or a filter, and stopping early, not ending, after the
/// filter that brings the read to `max_bytes`.
fn read_cfilters(
    index: &CheckedIndex,
    chain_state: &ChainState,
    filter_type: u8,
    from: u32,
    to: u32,
    max_bytes: usize,
) -> Read {
    let mut msgs = Vec::with_capacity((to - from + 1) as usize);
    let mut bytes = 0;
    for h in from..=to {
        let Some(block_hash) = index.block_hash_at(chain_state, h) else {
            return Read { msgs, ended: true };
        };
        let Some(filter) = index.filter_at(filter_type, h) else {
            return Read { msgs, ended: true };
        };
        let msg = NetworkMessage::CFilter(CFilter {
            filter_type,
            block_hash,
            filter,
        });
        bytes += queued_size(&msg);
        msgs.push(msg);
        if bytes >= max_bytes {
            break;
        }
    }
    Read { msgs, ended: false }
}

/// The `cfheaders` reply: the filter header before `start_height` (zero for
/// the genesis block) and the hash of each filter in the range. `None` when
/// the index lacks a row. Filter hashes it had to compute are kept in the
/// index, so the next request over the range reads no filters.
fn cfheaders(
    index: &CheckedIndex,
    chain_state: &ChainState,
    filter_type: u8,
    start_height: u32,
    stop_height: u32,
    stop_hash: bitcoin::BlockHash,
) -> Option<NetworkMessage> {
    use bitcoin::bip158::{FilterHash, FilterHeader};
    let previous_filter_header = if start_height == 0 {
        FilterHeader::from_byte_array([0u8; 32])
    } else {
        FilterHeader::from_byte_array(index.header_at(filter_type, start_height - 1)?)
    };
    let mut filter_hashes = Vec::with_capacity((stop_height - start_height + 1) as usize);
    let mut learned = Vec::new();
    let mut complete = true;
    for h in start_height..=stop_height {
        let Some(hash) = index.filter_hash_at(chain_state, filter_type, h, &mut learned) else {
            complete = false;
            break;
        };
        filter_hashes.push(FilterHash::from_byte_array(hash));
    }
    // Kept whether or not the reply is sent: each row is fixed by its block.
    if !learned.is_empty()
        && let Err(e) = index.index.store_filter_hashes(&learned)
    {
        tracing::debug!("could not keep {} filter hashes: {e}", learned.len());
    }
    if !complete {
        return None;
    }
    Some(NetworkMessage::CFHeaders(CFHeaders {
        filter_type,
        stop_hash,
        previous_filter_header,
        filter_hashes,
    }))
}

/// The `cfcheckpt` reply: the filter header at every 1000th height up to
/// `stop_height`. `None` when the index lacks a row.
fn cfcheckpt(
    index: &CheckedIndex,
    filter_type: u8,
    stop_height: u32,
    stop_hash: bitcoin::BlockHash,
) -> Option<NetworkMessage> {
    use crate::index::filter::lookups::CHECKPOINT_INTERVAL;
    let max_idx = stop_height / CHECKPOINT_INTERVAL;
    let mut filter_headers = Vec::with_capacity(max_idx as usize);
    for i in 1..=max_idx {
        let header = index.header_at(filter_type, i * CHECKPOINT_INTERVAL)?;
        filter_headers.push(bitcoin::bip158::FilterHeader::from_byte_array(header));
    }
    Some(NetworkMessage::CFCheckpt(CFCheckpt {
        filter_type,
        stop_hash,
        filter_headers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_filter_index::IndexError;

    /// `index` for a peer that stays, as long as the sender is kept.
    fn checked(index: impl FilterIndex + 'static) -> (CheckedIndex, watch::Sender<()>) {
        let (alive, gone) = watch::channel(());
        let index = Arc::new(index);
        (
            CheckedIndex {
                index,
                gone,
                ancestry: Default::default(),
            },
            alive,
        )
    }

    /// A regtest chain of `blocks` blocks over genesis.
    fn chain(blocks: usize) -> ChainState {
        let (cs, _dir) = crate::chain::state::tests::make_chain_state();
        let mempool = crate::mempool::pool::Mempool::new(1_000_000, 0);
        for i in 0..blocks {
            let block = crate::mining::miner::build_block_to_script(
                &cs,
                &mempool,
                bitcoin::ScriptBuf::new_op_return([i as u8]),
                None,
            )
            .expect("mine regtest block");
            cs.accept_block(&block).expect("accept block");
        }
        cs
    }

    /// [`Rows`], counting filter reads, and keeping filter hashes by block
    /// hash as the store does.
    #[derive(Default)]
    struct KeepsHashes {
        filter_reads: std::sync::atomic::AtomicUsize,
        hashes: parking_lot::Mutex<HashMap<[u8; 32], [u8; 32]>>,
    }

    impl KeepsHashes {
        fn filter_reads(&self) -> usize {
            self.filter_reads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl FilterIndex for KeepsHashes {
        fn filter_at(&self, ty: u8, h: u32) -> Result<Vec<u8>, IndexError> {
            self.filter_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Rows.filter_at(ty, h)
        }
        fn header_at(&self, ty: u8, h: u32) -> Result<[u8; 32], IndexError> {
            Rows.header_at(ty, h)
        }
        fn headers_range(&self, _: u8, _: u32, _: u32) -> Result<Vec<[u8; 32]>, IndexError> {
            Ok(Vec::new())
        }
        fn checkpoints_to(&self, _: u8, _: u32) -> Result<Vec<[u8; 32]>, IndexError> {
            Ok(Vec::new())
        }
        fn filter_hash(&self, _: u8, block: &[u8; 32]) -> Result<Option<[u8; 32]>, IndexError> {
            Ok(self.hashes.lock().get(block).copied())
        }
        fn store_filter_hashes(&self, rows: &[FilterDigestRow]) -> Result<(), IndexError> {
            let mut hashes = self.hashes.lock();
            for row in rows {
                hashes.insert(row.block_hash, row.filter_hash);
            }
            Ok(())
        }
        fn is_complete(&self) -> bool {
            true
        }
    }

    fn hashes_of(msg: Option<NetworkMessage>) -> Vec<[u8; 32]> {
        let Some(NetworkMessage::CFHeaders(h)) = msg else {
            panic!("a reply");
        };
        h.filter_hashes.iter().map(|f| f.to_byte_array()).collect()
    }

    /// The first `getcfheaders` over a range reads and hashes each filter,
    /// as before the hashes were stored, and keeps each hash under its
    /// block. The next one over the range reads no filter, and sends the
    /// same hashes.
    ///
    /// Perturbation: drop the stored-hash lookup in `filter_hash_at`, and
    /// the second request reads the filters again.
    #[test]
    fn cfheaders_reads_no_filters_once_their_hashes_are_kept() {
        let chain = chain(6);
        let index = Arc::new(KeepsHashes::default());
        let (alive, gone) = watch::channel(());
        let checked = CheckedIndex {
            index: index.clone(),
            gone,
            ancestry: Default::default(),
        };
        // What `cfheaders` sent before the hashes were stored.
        let old: Vec<[u8; 32]> = (1u32..=6)
            .map(|h| {
                bitcoin::hashes::sha256d::Hash::hash(&Rows.filter_at(0, h).unwrap()).to_byte_array()
            })
            .collect();
        let first = hashes_of(cfheaders(&checked, &chain, 0, 1, 6, stop()));
        assert_eq!(first, old);
        assert_eq!(index.filter_reads(), 6);
        // Kept under each height's block.
        for (h, hash) in (1u32..=6).zip(&old) {
            let block = chain.get_block_hash_by_height(h).unwrap().to_byte_array();
            assert_eq!(index.hashes.lock().get(&block), Some(hash), "height {h}");
        }
        let second = hashes_of(cfheaders(&checked, &chain, 0, 1, 6, stop()));
        assert_eq!(second, old);
        assert_eq!(index.filter_reads(), 6, "no filter read the second time");
        drop(alive);
    }

    /// A stored hash is what is sent, not the filter's: the reply does not
    /// depend on the filter at all once the hash is there.
    #[test]
    fn cfheaders_sends_the_stored_hash() {
        let chain = chain(2);
        let index = Arc::new(KeepsHashes::default());
        let b2 = chain.get_block_hash_by_height(2).unwrap().to_byte_array();
        index.hashes.lock().insert(b2, [0xee; 32]);
        let (_alive, gone) = watch::channel(());
        let checked = CheckedIndex {
            index: index.clone(),
            gone,
            ancestry: Default::default(),
        };
        let got = hashes_of(cfheaders(&checked, &chain, 0, 1, 2, stop()));
        assert_eq!(got[1], [0xee; 32]);
        assert_eq!(index.filter_reads(), 1, "only height 1's filter is read");
    }

    /// The same against the index over a store: rows written before filter
    /// hashes were stored (no hash rows) give the `cfheaders` they always
    /// did, and leave a hash row for each block, after which the filters
    /// are not read: overwritten, the reply does not change.
    #[test]
    fn an_index_without_hash_rows_is_backfilled_on_first_use() {
        use crate::index::filter::RocksFilterIndex;
        use crate::storage::db::InMemoryStore;
        use crate::storage::{Store, StoreBatch};
        use node_filter_index::{FilterHeaderRow, FilterIndexConfig, FilterKey, FilterRow};
        let chain = chain(4);
        let store = Arc::new(InMemoryStore::new());
        let write = |filter_of: &dyn Fn(u32) -> Vec<u8>| {
            let mut batch = StoreBatch::default();
            for height in 0..=4 {
                let key = FilterKey {
                    filter_type: 0,
                    height,
                };
                batch.filter_puts.push(FilterRow {
                    key,
                    filter: filter_of(height),
                });
                batch.filter_header_puts.push(FilterHeaderRow {
                    key,
                    header: [height as u8; 32],
                });
            }
            store.write_batch(batch).unwrap();
        };
        write(&|h| vec![h as u8; 10 + h as usize]);
        store.mark_block_filter_index_complete().unwrap();
        let index = Arc::new(RocksFilterIndex::new(
            store.clone(),
            FilterIndexConfig {
                enabled: true,
                peer_serve: true,
            },
        ));
        let (_alive, gone) = watch::channel(());
        let checked = CheckedIndex {
            index,
            gone,
            ancestry: Default::default(),
        };
        let old: Vec<[u8; 32]> = (1u32..=4)
            .map(|h| bitcoin::hashes::sha256d::Hash::hash(&vec![h as u8; 10 + h as usize]))
            .map(|h| h.to_byte_array())
            .collect();
        assert_eq!(hashes_of(cfheaders(&checked, &chain, 0, 1, 4, stop())), old);
        for (h, hash) in (1u32..=4).zip(&old) {
            let block = chain.get_block_hash_by_height(h).unwrap().to_byte_array();
            assert_eq!(store.get_filter_digest(0, &block).as_ref(), Some(hash));
        }
        write(&|_| b"not the filter".to_vec());
        assert_eq!(hashes_of(cfheaders(&checked, &chain, 0, 1, 4, stop())), old);
    }

    /// A read in progress stops at its next row once the peer has gone.
    #[test]
    fn no_rows_are_read_for_a_peer_that_has_gone() {
        let (index, alive) = checked(Rows);
        assert!(cfheaders(&index, &chain(2), 0, 1, 2, stop()).is_some());
        drop(alive);
        assert!(cfheaders(&index, &chain(2), 0, 1, 2, stop()).is_none());
        assert!(index.header_at(0, 1).is_none());
    }

    /// Filter `h` is `h` repeated `h + 1` times; header `h` is `h` repeated.
    struct Rows;

    impl FilterIndex for Rows {
        fn filter_at(&self, _: u8, h: u32) -> Result<Vec<u8>, IndexError> {
            Ok(vec![h as u8; h as usize + 1])
        }
        fn header_at(&self, _: u8, h: u32) -> Result<[u8; 32], IndexError> {
            Ok([h as u8; 32])
        }
        fn headers_range(&self, _: u8, _: u32, _: u32) -> Result<Vec<[u8; 32]>, IndexError> {
            Ok(Vec::new())
        }
        fn checkpoints_to(&self, _: u8, _: u32) -> Result<Vec<[u8; 32]>, IndexError> {
            Ok(Vec::new())
        }
        fn is_complete(&self) -> bool {
            true
        }
    }

    /// Filter `h` is missing at and above `from`.
    struct MissingFrom(u32);

    impl FilterIndex for MissingFrom {
        fn filter_at(&self, _: u8, h: u32) -> Result<Vec<u8>, IndexError> {
            if h >= self.0 {
                Err(IndexError::NotFound(h))
            } else {
                Ok(Vec::new())
            }
        }
        fn header_at(&self, _: u8, h: u32) -> Result<[u8; 32], IndexError> {
            if h >= self.0 {
                Err(IndexError::NotFound(h))
            } else {
                Ok([0; 32])
            }
        }
        fn headers_range(&self, _: u8, _: u32, _: u32) -> Result<Vec<[u8; 32]>, IndexError> {
            Ok(Vec::new())
        }
        fn checkpoints_to(&self, _: u8, _: u32) -> Result<Vec<[u8; 32]>, IndexError> {
            Ok(Vec::new())
        }
        fn is_complete(&self) -> bool {
            true
        }
    }

    fn stop() -> bitcoin::BlockHash {
        bitcoin::BlockHash::from_byte_array([7; 32])
    }

    /// `cfheaders` carries the header before the range and the double
    /// SHA-256 of each filter in it, as BIP 157 defines them.
    #[test]
    fn cfheaders_carries_the_previous_header_and_each_filter_hash() {
        let Some(NetworkMessage::CFHeaders(h)) =
            cfheaders(&checked(Rows).0, &chain(6), 0, 3, 6, stop())
        else {
            panic!("a reply");
        };
        assert_eq!(h.filter_type, 0);
        assert_eq!(h.stop_hash, stop());
        assert_eq!(h.previous_filter_header.to_byte_array(), [2u8; 32]);
        let want: Vec<[u8; 32]> = (3u32..=6)
            .map(|n| {
                bitcoin::hashes::sha256d::Hash::hash(&vec![n as u8; n as usize + 1]).to_byte_array()
            })
            .collect();
        let got: Vec<[u8; 32]> = h.filter_hashes.iter().map(|f| f.to_byte_array()).collect();
        assert_eq!(got, want);
    }

    /// From the genesis block the previous header is all zeros.
    #[test]
    fn cfheaders_from_genesis_starts_from_zero() {
        let Some(NetworkMessage::CFHeaders(h)) =
            cfheaders(&checked(Rows).0, &chain(0), 0, 0, 0, stop())
        else {
            panic!("a reply");
        };
        assert_eq!(h.previous_filter_header.to_byte_array(), [0u8; 32]);
        assert_eq!(h.filter_hashes.len(), 1);
    }

    /// A row missing from the index sends nothing rather than a short reply.
    #[test]
    fn a_missing_row_sends_no_cfheaders_or_cfcheckpt() {
        assert!(cfheaders(&checked(MissingFrom(5)).0, &chain(9), 0, 1, 9, stop()).is_none());
        assert!(cfcheckpt(&checked(MissingFrom(1500)).0, 0, 2500, stop()).is_none());
    }

    /// `cfcheckpt` names the header at every 1000th height up to the stop.
    #[test]
    fn cfcheckpt_names_every_thousandth_header() {
        let Some(NetworkMessage::CFCheckpt(c)) = cfcheckpt(&checked(Rows).0, 0, 2999, stop())
        else {
            panic!("a reply");
        };
        let got: Vec<[u8; 32]> = c.filter_headers.iter().map(|f| f.to_byte_array()).collect();
        assert_eq!(got, vec![[1000u32 as u8; 32], [2000u32 as u8; 32]]);
        let Some(NetworkMessage::CFCheckpt(c)) = cfcheckpt(&checked(Rows).0, 0, 999, stop()) else {
            panic!("a reply");
        };
        assert!(c.filter_headers.is_empty());
    }
}
