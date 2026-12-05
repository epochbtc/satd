//! Private broadcast: the queue of locally submitted transactions that
//! leave this node only over short-lived connections of their own through
//! Tor, as Bitcoin Core v32.1's `-privatebroadcast`
//! (`src/private_broadcast.{h,cpp}`).
//!
//! A transaction is planned [`INITIAL_CONNECTION_COUNT`] sends. A send is
//! a connection that completed its handshake and was handed the
//! transaction ([`Queue::pick_tx_for_send`]), whether or not the peer then
//! confirms it; a connection that ends before that is no send, and another
//! is opened in its place. Each retry the timer grants
//! ([`Queue::try_grant_retry`]) plans one more, up to [`MAX_SEND_ATTEMPTS`].
//! A transaction that comes back from the network is resolved: it is no
//! longer listed or retried, but the sends already planned for it still go
//! out. It leaves the queue once resolved, fully sent and with every
//! connection closed (at the next [`Queue::add`]), or when aborted.
//!
//! Core opens connections against one counter shared by every
//! transaction, which its own comments say can overshoot. Here the
//! connections to open are worked out from each transaction's planned and
//! picked sends ([`Queue::connections_needed`]), so a transaction that is
//! aborted takes exactly its own pending connections with it. What a peer
//! sees is the same.
//!
//! The connections and their sessions are the peer manager's
//! (`manager_privbcast.rs`); nothing here touches the network. Times are
//! microseconds since the epoch on the node clock
//! (`crate::time::now_micros`), passed in so tests can move them.

use crate::net::peer::{PeerAddr, PeerId};
use crate::net::reachable::Network;
use bitcoin::{Transaction, Txid, Wtxid};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// How many transactions the queue holds at most: Core's
/// `PrivateBroadcast::MAX_TRANSACTIONS`. A submission past it is refused,
/// and nothing queued is evicted for it.
pub const MAX_TRANSACTIONS: usize = 10_000;

/// How many sends a transaction gets at most, retries included: Core's
/// `PrivateBroadcast::MAX_SEND_ATTEMPTS`. Past it the transaction stays
/// listed with no attempts remaining until it is submitted again.
pub const MAX_SEND_ATTEMPTS: usize = 1_000;

/// The sends planned for a new transaction: Core's
/// `PrivateBroadcast::INITIAL_CONNECTION_COUNT`.
pub const INITIAL_CONNECTION_COUNT: usize = 3;

/// A transaction confirmed by some peer, but by none for this long, is
/// stale, due another send if it is still valid: Core's `STALE_DURATION`.
pub const STALE_AFTER: Duration = Duration::from_secs(60);

/// A transaction no peer has confirmed is stale this long after it was
/// added: Core's `INITIAL_STALE_DURATION`.
pub const INITIAL_STALE_AFTER: Duration = Duration::from_secs(300);

/// How many private broadcast connections may be open or being dialled at
/// once: Core's `MAX_PRIVATE_BROADCAST_CONNECTIONS`.
pub const MAX_CONNECTIONS: usize = 64;

/// How long a private broadcast connection may stay open: Core's
/// `PRIVATE_BROADCAST_MAX_CONNECTION_LIFETIME`.
pub const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(180);

/// The user agent of a private broadcast connection's `version`: a constant
/// other than the node's own, as Core sends.
pub const USER_AGENT: &str = "/pynode:0.0.1/";

/// What [`Queue::add`] did: Core's `PrivateBroadcast::AddResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddResult {
    /// Newly added, or reset after it had used up its send attempts.
    Added,
    /// Already queued with send attempts remaining; nothing changed.
    AlreadyPresent,
    /// The queue holds [`MAX_TRANSACTIONS`]; nothing changed.
    QueueFull,
}

/// One peer a transaction was handed to, for `getprivatebroadcastinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSendInfo {
    /// The address the connection was dialled at.
    pub addr: PeerAddr,
    /// When the transaction was picked for this peer.
    pub sent: u64,
    /// When the peer confirmed it with a `pong`, if it has.
    pub received: Option<u64>,
}

/// One queued transaction and the peers it went to.
#[derive(Debug, Clone)]
pub struct TxBroadcastInfo {
    pub tx: Arc<Transaction>,
    pub txid: Txid,
    pub wtxid: Wtxid,
    /// When it was added (or last reset).
    pub time_added: u64,
    /// Sends it may still get: [`MAX_SEND_ATTEMPTS`] less those made.
    pub attempts_remaining: usize,
    pub peers: Vec<PeerSendInfo>,
}

/// A transaction picked for one connection: Core's `SendStatus`.
#[derive(Debug, Clone)]
struct SendStatus {
    peer: PeerId,
    addr: PeerAddr,
    picked: u64,
    confirmed: Option<u64>,
    disconnected: bool,
}

/// Core's `TxSendStatus`, with the transaction.
#[derive(Debug, Clone)]
struct Entry {
    tx: Arc<Transaction>,
    txid: Txid,
    time_added: u64,
    sends: Vec<SendStatus>,
    /// Sends granted so far, the initial ones included.
    planned: usize,
    /// It came back from the network, or is no longer valid: it is not
    /// listed or retried, but its planned sends still go out.
    resolved: bool,
    /// Order of insertion, which breaks a priority tie.
    seq: u64,
}

impl Entry {
    /// Core's `DerivePriority`, as a key whose smallest value is the most
    /// urgent: fewest picks, fewest confirmations, oldest last pick, oldest
    /// last confirmation. Insertion order breaks a tie.
    fn priority(&self) -> (usize, usize, u64, u64, u64) {
        (
            self.sends.len(),
            self.confirmed(),
            self.sends.iter().map(|s| s.picked).max().unwrap_or(0),
            self.last_confirmed(),
            self.seq,
        )
    }

    fn confirmed(&self) -> usize {
        self.sends.iter().filter(|s| s.confirmed.is_some()).count()
    }

    fn last_confirmed(&self) -> u64 {
        self.sends
            .iter()
            .filter_map(|s| s.confirmed)
            .max()
            .unwrap_or(0)
    }
}

/// The transactions waiting for private broadcast: Core's
/// `PrivateBroadcast`.
#[derive(Debug)]
pub struct Queue {
    entries: HashMap<Wtxid, Entry>,
    next_seq: u64,
    max_transactions: usize,
    max_send_attempts: usize,
}

impl Default for Queue {
    fn default() -> Self {
        Self::with_limits(MAX_TRANSACTIONS, MAX_SEND_ATTEMPTS)
    }
}

impl Queue {
    pub fn new() -> Self {
        Self::default()
    }

    /// A queue with its caps given, as Core's constructor takes them.
    pub fn with_limits(max_transactions: usize, max_send_attempts: usize) -> Self {
        Self {
            entries: HashMap::new(),
            next_seq: 0,
            max_transactions,
            max_send_attempts,
        }
    }

    /// Core's `IsPending`: sends planned and not yet made. Resolution is
    /// deliberately ignored, so the planned sends complete.
    fn is_pending(&self, e: &Entry) -> bool {
        e.sends.len() < e.planned.min(self.max_send_attempts)
    }

    /// Add a transaction: Core's `Add`. Entries resolved, fully sent and
    /// with every connection closed are dropped first. One with the same
    /// wtxid already here is left as it is ([`AddResult::AlreadyPresent`])
    /// unless it has used up its send attempts, when it starts over
    /// ([`AddResult::Added`]). Past the cap the queue refuses it
    /// ([`AddResult::QueueFull`]). A transaction with the same txid and
    /// another witness is a transaction of its own.
    pub fn add(&mut self, tx: Transaction, now: u64) -> AddResult {
        let max = self.max_send_attempts;
        self.entries.retain(|_, e| {
            let pending = e.sends.len() < e.planned.min(max);
            !(e.resolved && !pending && e.sends.iter().all(|s| s.disconnected))
        });
        let wtxid = crate::validation::decode::wtxid(&tx);
        if let Some(e) = self.entries.get_mut(&wtxid) {
            if e.sends.len() < max {
                return AddResult::AlreadyPresent;
            }
            e.time_added = now;
            e.sends.clear();
            e.planned = INITIAL_CONNECTION_COUNT;
            e.resolved = false;
            return AddResult::Added;
        }
        if self.entries.len() >= self.max_transactions {
            return AddResult::QueueFull;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let txid = tx.compute_txid();
        self.entries.insert(
            wtxid,
            Entry {
                tx: Arc::new(tx),
                txid,
                time_added: now,
                sends: Vec::new(),
                planned: INITIAL_CONNECTION_COUNT,
                resolved: false,
                seq,
            },
        );
        AddResult::Added
    }

    /// Forget a transaction (an abort): Core's `Remove`. Returns the
    /// planned sends it had not made, or `None` if it was not here.
    pub fn remove(&mut self, wtxid: &Wtxid) -> Option<usize> {
        let max = self.max_send_attempts;
        self.entries
            .remove(wtxid)
            .map(|e| e.planned.min(max).saturating_sub(e.sends.len()))
    }

    /// The transaction came back from the network, or is no longer valid:
    /// Core's `MarkResolved`. Returns whether it was here.
    pub fn mark_resolved(&mut self, wtxid: &Wtxid) -> bool {
        match self.entries.get_mut(wtxid) {
            Some(e) => {
                e.resolved = true;
                true
            }
            None => false,
        }
    }

    /// The connection to `peer` closed: Core's `NodeDisconnected`.
    pub fn peer_disconnected(&mut self, peer: PeerId) {
        if let Some(s) = self.send_of_mut(peer) {
            s.disconnected = true;
        }
    }

    /// Grant a stale transaction one more send, if it is unresolved, has no
    /// planned send left and has not reached its attempt limit: Core's
    /// `TryGrantRetry`.
    pub fn try_grant_retry(&mut self, wtxid: &Wtxid) -> bool {
        let max = self.max_send_attempts;
        match self.entries.get_mut(wtxid) {
            Some(e) if !e.resolved && e.sends.len() >= e.planned.min(max) && e.planned < max => {
                e.planned += 1;
                true
            }
            _ => false,
        }
    }

    /// The transaction to send to `peer`, newly through its handshake,
    /// remembered as picked for it: Core's `PickTxForSend`. The most
    /// urgent by Core's priority among those with a planned send left;
    /// `None` when there is none, or when `peer` already has one (a second
    /// transaction to one peer would link them).
    pub fn pick_tx_for_send(
        &mut self,
        peer: PeerId,
        addr: &PeerAddr,
        now: u64,
    ) -> Option<Arc<Transaction>> {
        if self.send_of(peer).is_some() {
            return None;
        }
        let wtxid = self
            .entries
            .iter()
            .filter(|(_, e)| self.is_pending(e))
            .min_by_key(|(_, e)| e.priority())
            .map(|(w, _)| *w)?;
        let entry = self.entries.get_mut(&wtxid)?;
        entry.sends.push(SendStatus {
            peer,
            addr: addr.clone(),
            picked: now,
            confirmed: None,
            disconnected: false,
        });
        Some(entry.tx.clone())
    }

    fn send_of(&self, peer: PeerId) -> Option<(&Entry, &SendStatus)> {
        self.entries
            .values()
            .find_map(|e| e.sends.iter().find(|s| s.peer == peer).map(|s| (e, s)))
    }

    fn send_of_mut(&mut self, peer: PeerId) -> Option<&mut SendStatus> {
        self.entries
            .values_mut()
            .find_map(|e| e.sends.iter_mut().find(|s| s.peer == peer))
    }

    /// The transaction picked for `peer`, if one was: Core's
    /// `GetTxForNode`.
    pub fn tx_for_peer(&self, peer: PeerId) -> Option<Arc<Transaction>> {
        self.send_of(peer).map(|(e, _)| e.tx.clone())
    }

    /// The txid of the transaction picked for `peer`, if one was.
    pub fn txid_for_peer(&self, peer: PeerId) -> Option<Txid> {
        self.send_of(peer).map(|(e, _)| e.txid)
    }

    /// `peer` answered the `ping` after the transaction with its `pong`:
    /// Core's `NodeConfirmedReception`. Nothing for a peer with no send.
    pub fn peer_confirmed(&mut self, peer: PeerId, now: u64) {
        if let Some(s) = self.send_of_mut(peer) {
            s.confirmed = Some(now);
        }
    }

    /// Whether any transaction has a planned send left: Core's
    /// `HavePendingTransactions`.
    pub fn has_pending(&self) -> bool {
        self.entries.values().any(|e| self.is_pending(e))
    }

    /// Entries held, resolved ones not yet dropped included.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Core's `GetStale`: the unresolved transactions with attempts left
    /// that no peer has confirmed within [`STALE_AFTER`] of `now`, or, never
    /// confirmed, that were added more than [`INITIAL_STALE_AFTER`] ago.
    pub fn stale(&self, now: u64) -> Vec<Arc<Transaction>> {
        let initial = now.saturating_sub(INITIAL_STALE_AFTER.as_micros() as u64);
        let later = now.saturating_sub(STALE_AFTER.as_micros() as u64);
        let mut stale: Vec<&Entry> = self
            .entries
            .values()
            .filter(|e| !e.resolved && e.planned < self.max_send_attempts)
            .filter(|e| {
                if e.confirmed() == 0 {
                    e.time_added < initial
                } else {
                    e.last_confirmed() < later
                }
            })
            .collect();
        stale.sort_by_key(|e| e.seq);
        stale.into_iter().map(|e| e.tx.clone()).collect()
    }

    /// Connections still to open for every transaction together: each
    /// one's planned sends not yet made. Resolved transactions count too,
    /// as their planned sends still go out.
    pub fn connections_needed(&self) -> usize {
        let max = self.max_send_attempts;
        self.entries
            .values()
            .map(|e| e.planned.min(max).saturating_sub(e.sends.len()))
            .sum()
    }

    /// Every unresolved transaction and the peers it went to, oldest first:
    /// Core's `GetBroadcastInfo`.
    pub fn info(&self) -> Vec<TxBroadcastInfo> {
        let mut entries: Vec<(&Wtxid, &Entry)> =
            self.entries.iter().filter(|(_, e)| !e.resolved).collect();
        entries.sort_by_key(|(_, e)| e.seq);
        entries
            .into_iter()
            .map(|(wtxid, e)| TxBroadcastInfo {
                tx: e.tx.clone(),
                txid: e.txid,
                wtxid: *wtxid,
                time_added: e.time_added,
                attempts_remaining: self
                    .max_send_attempts
                    .saturating_sub(e.sends.len().min(self.max_send_attempts)),
                peers: e
                    .sends
                    .iter()
                    .map(|s| PeerSendInfo {
                        addr: s.addr.clone(),
                        sent: s.picked,
                        received: s.confirmed,
                    })
                    .collect(),
            })
            .collect()
    }

    /// Core's `AbortPrivateBroadcast`: remove every listed (unresolved)
    /// transaction whose txid or wtxid is `id` (bytes in internal order); a
    /// txid can stand for several with different witnesses. Returns those
    /// removed, oldest first.
    pub fn remove_matching(&mut self, id: &[u8; 32]) -> Vec<Arc<Transaction>> {
        use bitcoin::hashes::Hash as _;
        let mut hits: Vec<(u64, Wtxid)> = self
            .entries
            .iter()
            .filter(|(w, e)| {
                !e.resolved && (w.as_byte_array() == id || e.txid.as_byte_array() == id)
            })
            .map(|(w, e)| (e.seq, *w))
            .collect();
        hits.sort_unstable();
        hits.into_iter()
            .filter_map(|(_, w)| self.entries.remove(&w).map(|e| e.tx))
            .collect()
    }
}

/// The networks a private broadcast connection may go to, Core's
/// `PickNetwork` candidates: the onion network when it is reachable, and
/// IPv4 and IPv6 (each when reachable) through the same Tor proxy once an
/// outbound onion handshake has shown that the proxy is Tor
/// (`tor_proven`), so that a clearnet peer is reached through a Tor exit,
/// never directly. Without onion nothing: there is no other private
/// network. Another network (I2P, say) would join the list here.
pub fn candidate_networks(reachable: impl Fn(Network) -> bool, tor_proven: bool) -> Vec<Network> {
    let mut nets = Vec::with_capacity(3);
    if reachable(Network::Onion) {
        nets.push(Network::Onion);
        if tor_proven {
            for net in [Network::Ipv4, Network::Ipv6] {
                if reachable(net) {
                    nets.push(net);
                }
            }
        }
    }
    nets
}

#[cfg(test)]
#[path = "private_broadcast_tests.rs"]
mod tests;
