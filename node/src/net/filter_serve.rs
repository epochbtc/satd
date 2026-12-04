//! BIP 157 serving off the P2P manager loop, one peer's requests at a time.
//!
//! Answering `getcfilters`, `getcfheaders` or `getcfcheckpt` reads up to
//! 2000 filters, and `getcfheaders` hashes each. That is too much for the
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
//!   `getcfilters` reads [`CFILTERS_CHUNK`] filters at a time.
//! * A disconnect stops the task, and a read in progress at its next row.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::p2p::message::NetworkMessage;
use bitcoin::p2p::message_filter::{CFCheckpt, CFHeaders, CFilter};
use node_filter_index::FilterIndex;
use tokio::sync::{Semaphore, mpsc, watch};

use crate::chain::state::ChainState;
use crate::net::flow::InFlight;
use crate::net::peer::PeerId;
use crate::net::send_queue::{PeerSender, SendQueue};

/// How many requests one peer may have waiting behind the one being
/// answered. The read pause keeps a peer to one request in all; this is the
/// backstop should that fail, and a peer past it is disconnected.
pub const MAX_QUEUED_FILTER_REQUESTS: usize = 16;

/// Filters read per trip to the blocking pool while answering `getcfilters`.
const CFILTERS_CHUNK: u32 = 8;

/// Trips to the blocking pool in progress at once, over all peers.
pub const MAX_CONCURRENT_READS: usize = 4;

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
}

impl Default for FilterQueues {
    fn default() -> Self {
        Self {
            queues: Default::default(),
            reads: Arc::new(Semaphore::new(MAX_CONCURRENT_READS)),
        }
    }
}

impl FilterQueues {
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

/// One peer's worker.
struct Worker {
    msg_tx: PeerSender,
    chain_state: Arc<ChainState>,
    reads: Arc<Semaphore>,
    /// Closed once the peer has gone.
    gone: watch::Receiver<()>,
}

impl Worker {
    /// Answer the peer's requests in the order they were queued, until it is
    /// gone.
    async fn run(self, mut rx: mpsc::Receiver<FilterJob>, mut gone: watch::Receiver<()>) {
        let serve_all = async {
            while let Some(job) = rx.recv().await {
                let served = self.serve(job.request, job.index).await;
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
    async fn serve(&self, req: FilterRequest, index: Arc<dyn FilterIndex>) -> Result<(), Closed> {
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
            let msgs = self
                .read(req, from, to, Arc::clone(&index), Arc::clone(&ancestry))
                .await;
            let complete = match req.kind {
                FilterRequestKind::CFilters => msgs.len() as u64 == u64::from(to - from) + 1,
                _ => true,
            };
            for msg in msgs {
                self.msg_tx.send(msg).await.map_err(|_| Closed)?;
            }
            if !complete || to >= req.stop_height {
                return Ok(());
            }
            from = to + 1;
        }
    }

    /// The replies for `from..=to`, read on the blocking pool once the
    /// peer's send buffer has room and a read slot is free.
    async fn read(
        &self,
        req: FilterRequest,
        from: u32,
        to: u32,
        index: Arc<dyn FilterIndex>,
        ancestry: Arc<Ancestry>,
    ) -> Vec<NetworkMessage> {
        while self.msg_tx.queue().over_limit() {
            tokio::time::sleep(SEND_BUFFER_POLL).await;
        }
        // Never closed, so this cannot fail.
        let Ok(permit) = Arc::clone(&self.reads).acquire_owned().await else {
            return Vec::new();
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
            let msgs = match req.kind {
                FilterRequestKind::CFilters => read_cfilters(&index, &chain, ty, from, to),
                FilterRequestKind::CFHeaders => cfheaders(&index, ty, from, to, req.stop_hash)
                    .into_iter()
                    .collect(),
                FilterRequestKind::CFCheckpt => cfcheckpt(&index, ty, to, req.stop_hash)
                    .into_iter()
                    .collect(),
            };
            // Rows read by height belong to whichever chain is active, so
            // after a reorg they may be another chain's than the one asked
            // about. Rows read by hash are the block's own.
            if ancestry.still_active(&chain) {
                msgs
            } else {
                Vec::new()
            }
        })
        .await
        .unwrap_or_default()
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
    /// The hash of the stop block's ancestor at `height`.
    fn block_hash_at(&self, chain_state: &ChainState, height: u32) -> Option<bitcoin::BlockHash> {
        if self.ancestry.is_off_chain(height) {
            return self.ancestry.off_chain_at(height);
        }
        chain_state.get_block_hash_by_height(height)
    }
}

/// The `cfilter` replies for `from..=to`, stopping short at the first
/// height without a block or a filter.
fn read_cfilters(
    index: &CheckedIndex,
    chain_state: &ChainState,
    filter_type: u8,
    from: u32,
    to: u32,
) -> Vec<NetworkMessage> {
    let mut out = Vec::with_capacity((to - from + 1) as usize);
    for h in from..=to {
        let Some(block_hash) = index.block_hash_at(chain_state, h) else {
            break;
        };
        let Some(filter) = index.filter_at(filter_type, h) else {
            break;
        };
        out.push(NetworkMessage::CFilter(CFilter {
            filter_type,
            block_hash,
            filter,
        }));
    }
    out
}

/// The `cfheaders` reply: the filter header before `start_height` (zero for
/// the genesis block) and the hash of each filter in the range. `None` when
/// the index lacks a row.
fn cfheaders(
    index: &CheckedIndex,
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
    // The filter hash is not stored, so it is computed from the filter.
    let mut filter_hashes = Vec::with_capacity((stop_height - start_height + 1) as usize);
    for h in start_height..=stop_height {
        let blob = index.filter_at(filter_type, h)?;
        let hash = bitcoin::hashes::sha256d::Hash::hash(&blob).to_byte_array();
        filter_hashes.push(FilterHash::from_byte_array(hash));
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

    /// A read in progress stops at its next row once the peer has gone.
    #[test]
    fn no_rows_are_read_for_a_peer_that_has_gone() {
        let (index, alive) = checked(Rows);
        assert!(cfheaders(&index, 0, 1, 2, stop()).is_some());
        drop(alive);
        assert!(cfheaders(&index, 0, 1, 2, stop()).is_none());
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
        let Some(NetworkMessage::CFHeaders(h)) = cfheaders(&checked(Rows).0, 0, 3, 6, stop())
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
        let Some(NetworkMessage::CFHeaders(h)) = cfheaders(&checked(Rows).0, 0, 0, 0, stop())
        else {
            panic!("a reply");
        };
        assert_eq!(h.previous_filter_header.to_byte_array(), [0u8; 32]);
        assert_eq!(h.filter_hashes.len(), 1);
    }

    /// A row missing from the index sends nothing rather than a short reply.
    #[test]
    fn a_missing_row_sends_no_cfheaders_or_cfcheckpt() {
        assert!(cfheaders(&checked(MissingFrom(5)).0, 0, 1, 9, stop()).is_none());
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
