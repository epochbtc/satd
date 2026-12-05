//! Private broadcast: the queue of locally submitted transactions that
//! leave this node only over short-lived connections of their own through
//! Tor, as Bitcoin Core's `-privatebroadcast` (PR #29415,
//! `src/private_broadcast.{h,cpp}`).
//!
//! A transaction waits here, keyed by wtxid, until the network sends it
//! back. Each one wants [`CONNECTIONS_PER_TX`] peers to confirm it (a
//! `pong` after the transaction): a connection that picks it and closes
//! without that confirmation leaves the want open, so another connection
//! replaces it. Core counts the connections to open in one counter shared
//! by every transaction, which its own comments say can overshoot; here
//! each transaction keeps its own count ([`Queue::connections_needed`]),
//! so a transaction that leaves the queue takes exactly its own
//! connections with it. What a peer sees is the same.
//!
//! The connections and their sessions are the peer manager's
//! (`manager_privbcast.rs`); nothing here touches the network.

use crate::net::peer::{PeerAddr, PeerId};
use crate::net::reachable::Network;
use bitcoin::{Transaction, Txid, Wtxid};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// How many transactions the queue holds at most: Core v32.1's
/// `PrivateBroadcast::MAX_TRANSACTIONS`. A submission past it is refused,
/// and nothing queued is evicted for it.
pub const MAX_TRANSACTIONS: usize = 10_000;

/// What [`Queue::add`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddResult {
    Added,
    /// A transaction with the same wtxid was already queued; nothing changed.
    AlreadyPresent,
    /// The queue holds [`MAX_TRANSACTIONS`]; nothing changed.
    QueueFull,
}

/// How many peers each transaction is sent to: Core's
/// `NUM_PRIVATE_BROADCAST_PER_TX`.
pub const CONNECTIONS_PER_TX: usize = 3;

/// How many private broadcast connections may be open or being dialled at
/// once: Core's `MAX_PRIVATE_BROADCAST_CONNECTIONS`.
pub const MAX_CONNECTIONS: usize = 64;

/// A transaction no peer has confirmed for this long is stale, due another
/// connection if it is still valid: Core's `STALE_DURATION`.
pub const STALE_AFTER: Duration = Duration::from_secs(60);

/// How long a private broadcast connection may stay open: Core's
/// `PRIVATE_BROADCAST_MAX_CONNECTION_LIFETIME`.
pub const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(180);

/// The user agent of a private broadcast connection's `version`: a constant
/// other than the node's own, as Core sends.
pub const USER_AGENT: &str = "/pynode:0.0.1/";

/// One peer a transaction was handed to, for `getprivatebroadcastinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSendInfo {
    /// The address the connection was dialled at.
    pub addr: PeerAddr,
    /// When the transaction was picked for this peer (microseconds since
    /// the epoch, on the node clock).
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
    pub peers: Vec<PeerSendInfo>,
}

/// A transaction picked for one connection: Core's `SendStatus`.
#[derive(Debug, Clone)]
struct SendStatus {
    peer: PeerId,
    addr: PeerAddr,
    picked: u64,
    confirmed: Option<u64>,
    /// The connection is still open. An open, unconfirmed send still
    /// counts toward its transaction's peers; a closed one no longer does.
    open: bool,
}

#[derive(Debug, Clone)]
struct Entry {
    tx: Arc<Transaction>,
    txid: Txid,
    sends: Vec<SendStatus>,
    /// How many confirmations the transaction is after: starts at
    /// [`CONNECTIONS_PER_TX`], one more each time it is found stale and
    /// still valid ([`Queue::want_another`]).
    wanted: usize,
    /// Order of insertion, which breaks a priority tie.
    seq: u64,
}

impl Entry {
    fn confirmed(&self) -> usize {
        self.sends.iter().filter(|s| s.confirmed.is_some()).count()
    }

    /// Connections still to open for this transaction: what it wants, less
    /// the peers that confirmed it and those still holding it on an open
    /// connection.
    fn needed(&self) -> usize {
        let covered = self
            .sends
            .iter()
            .filter(|s| s.confirmed.is_some() || s.open)
            .count();
        self.wanted.saturating_sub(covered)
    }

    /// Core's `DerivePriority`, as a key whose smallest value is the most
    /// urgent: fewest picks, fewest confirmations, oldest last pick, oldest
    /// last confirmation. Insertion order breaks a tie.
    fn priority(&self) -> (usize, usize, u64, u64, u64) {
        let last_picked = self.sends.iter().map(|s| s.picked).max().unwrap_or(0);
        let last_confirmed = self
            .sends
            .iter()
            .filter_map(|s| s.confirmed)
            .max()
            .unwrap_or(0);
        (
            self.sends.len(),
            self.confirmed(),
            last_picked,
            last_confirmed,
            self.seq,
        )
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
/// `PrivateBroadcast`. Times are microseconds since the epoch on the node
/// clock (`crate::time::now_micros`), passed in so tests can move them.
#[derive(Debug, Default)]
pub struct Queue {
    entries: HashMap<Wtxid, Entry>,
    next_seq: u64,
}

impl Queue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a transaction. One with the same wtxid already here is left as
    /// it is ([`AddResult::AlreadyPresent`]); past [`MAX_TRANSACTIONS`] the
    /// queue refuses it ([`AddResult::QueueFull`]). A transaction with the
    /// same txid and another witness is a transaction of its own.
    pub fn add(&mut self, tx: Transaction) -> AddResult {
        self.add_capped(tx, MAX_TRANSACTIONS)
    }

    /// [`Self::add`] with the cap given, for tests.
    pub fn add_capped(&mut self, tx: Transaction, cap: usize) -> AddResult {
        let wtxid = crate::validation::decode::wtxid(&tx);
        if self.entries.contains_key(&wtxid) {
            return AddResult::AlreadyPresent;
        }
        if self.entries.len() >= cap {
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
                sends: Vec::new(),
                wanted: CONNECTIONS_PER_TX,
                seq,
            },
        );
        AddResult::Added
    }

    /// Forget a transaction: it came back from the network, it is no
    /// longer valid, or the operator aborted it. Returns how many peers
    /// had confirmed it, or `None` if it was not here.
    pub fn remove(&mut self, wtxid: &Wtxid) -> Option<usize> {
        self.entries.remove(wtxid).map(|e| e.confirmed())
    }

    /// The transaction to send to `peer`, newly through its handshake,
    /// remembered as picked for it: Core's `PickTxForSend`. Among the
    /// transactions that still need a connection, the most urgent by
    /// Core's priority; when none needs one (the connection was opened
    /// for a transaction that has since left, or been covered), the most
    /// urgent of all, as Core picks. `None` when the queue is empty.
    pub fn pick_tx_for_send(
        &mut self,
        peer: PeerId,
        addr: &PeerAddr,
        now: u64,
    ) -> Option<Arc<Transaction>> {
        let needy = self
            .entries
            .iter()
            .filter(|(_, e)| e.needed() > 0)
            .min_by_key(|(_, e)| e.priority())
            .map(|(w, _)| *w);
        let wtxid = needy.or_else(|| {
            self.entries
                .iter()
                .min_by_key(|(_, e)| e.priority())
                .map(|(w, _)| *w)
        })?;
        let entry = self.entries.get_mut(&wtxid)?;
        entry.sends.push(SendStatus {
            peer,
            addr: addr.clone(),
            picked: now,
            confirmed: None,
            open: true,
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

    /// Whether `peer` confirmed its transaction: Core's
    /// `DidNodeConfirmReception`.
    pub fn did_peer_confirm(&self, peer: PeerId) -> bool {
        self.send_of(peer)
            .is_some_and(|(_, s)| s.confirmed.is_some())
    }

    /// The connection to `peer` closed. An unconfirmed send no longer
    /// covers its transaction, which then needs another connection.
    /// Returns whether it closed unconfirmed.
    pub fn peer_closed(&mut self, peer: PeerId) -> bool {
        match self.send_of_mut(peer) {
            Some(s) => {
                s.open = false;
                s.confirmed.is_none()
            }
            None => false,
        }
    }

    /// Whether any transaction is waiting: Core's
    /// `HavePendingTransactions`.
    pub fn has_pending(&self) -> bool {
        !self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The transactions no peer has confirmed within [`STALE_AFTER`] of
    /// `now`, never-confirmed ones included: Core's `GetStale`.
    pub fn stale(&self, now: u64) -> Vec<Arc<Transaction>> {
        let cutoff = now.saturating_sub(STALE_AFTER.as_micros() as u64);
        let mut stale: Vec<&Entry> = self
            .entries
            .values()
            .filter(|e| e.last_confirmed() < cutoff)
            .collect();
        stale.sort_by_key(|e| e.seq);
        stale.into_iter().map(|e| e.tx.clone()).collect()
    }

    /// A stale transaction that is still valid wants one more peer: one
    /// more connection is due for it, unless one already is (a connection
    /// that closed unconfirmed and is being replaced), so a retry never
    /// stacks on a pending one. `false` if it is not here.
    pub fn want_another(&mut self, wtxid: &Wtxid) -> bool {
        match self.entries.get_mut(wtxid) {
            Some(e) => {
                if e.needed() == 0 {
                    e.wanted += 1;
                }
                true
            }
            None => false,
        }
    }

    /// Remove every transaction whose txid or wtxid is `id` (bytes in
    /// internal order), as Core's `AbortPrivateBroadcast` matches: a txid
    /// can stand for several transactions with different witnesses.
    /// Returns those removed, oldest first.
    pub fn remove_matching(&mut self, id: &[u8; 32]) -> Vec<Arc<Transaction>> {
        let mut hits: Vec<(u64, Wtxid)> = self
            .entries
            .iter()
            .filter(|(w, e)| {
                use bitcoin::hashes::Hash as _;
                w.as_byte_array() == id || e.txid.as_byte_array() == id
            })
            .map(|(w, e)| (e.seq, *w))
            .collect();
        hits.sort_unstable();
        hits.into_iter()
            .filter_map(|(_, w)| self.entries.remove(&w).map(|e| e.tx))
            .collect()
    }

    /// Connections still to open for every transaction together: each
    /// one's want less its confirmations and its open connections.
    pub fn connections_needed(&self) -> usize {
        self.entries.values().map(Entry::needed).sum()
    }

    /// Every queued transaction and the peers it went to, oldest first:
    /// Core's `GetBroadcastInfo`.
    pub fn info(&self) -> Vec<TxBroadcastInfo> {
        let mut entries: Vec<(&Wtxid, &Entry)> = self.entries.iter().collect();
        entries.sort_by_key(|(_, e)| e.seq);
        entries
            .into_iter()
            .map(|(wtxid, e)| TxBroadcastInfo {
                tx: e.tx.clone(),
                txid: e.txid,
                wtxid: *wtxid,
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
