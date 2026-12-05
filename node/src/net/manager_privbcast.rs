//! Private broadcast connections, as Bitcoin Core's `-privatebroadcast`
//! (PR #29415: `CConnman::ThreadPrivateBroadcast`, and the
//! `PRIVATE_BROADCAST` paths of `net_processing.cpp`). The queue they serve
//! is [`crate::net::private_broadcast`].
//!
//! A private broadcast connection is [`ConnType::PrivateBroadcast`]. It is
//! dialled only through the proxy that reaches Tor (the one `.onion`
//! dials use, never a clearnet route and never directly), with SOCKS
//! credentials of its own whatever `-proxyrandomize` says, so each one
//! gets its own Tor circuit. Its target is drawn at random from the
//! address book: an onion, or (once an outbound onion handshake has shown
//! the proxy is Tor) an IPv4 or IPv6 address reached through a Tor exit.
//! Never one already connected or being dialled, banned, discouraged, or
//! one of ours; and, as Core's address book weighs its draw, an address
//! tried in the last ten minutes or failing repeatedly is drawn rarely.
//!
//! The session ([`PeerManager::run_private_broadcast_session`]): a blank
//! `version` (no services, time 0, empty addresses, the user agent
//! [`private_broadcast::USER_AGENT`], height 0, relay off, a nonce left
//! out of the self-connection check); after the peer's `version`, our
//! `verack` and nothing else (no `wtxidrelay`, `sendaddrv2`,
//! `sendheaders`, `getaddr`, pings or fee filter); after the peer's
//! `verack`, one `inv(MSG_TX, txid)`; on a `getdata` for exactly that txid
//! (as `MSG_TX` or `MSG_WITNESS_TX`) the transaction with its witness and
//! a `ping`; on the matching `pong` the peer has it, and the connection
//! closes. A peer that asks for anything else is dropped. A peer whose
//! `version` turns relay off or lacks the services an outbound peer must
//! offer is dropped, and replaced. Everything else the peer sends is
//! ignored, and the connection lives at most
//! [`private_broadcast::MAX_CONNECTION_LIFETIME`].
//!
//! It takes no slot of any connection budget: not `-maxconnections`, not
//! the outbound grants, not the network groups. At most
//! [`private_broadcast::MAX_CONNECTIONS`] are open or being dialled at
//! once. The address book learns the attempt and the services the peer
//! states, nothing more: no `Good`, no `Connected`, and no address is sent
//! or taken.
//!
//! Nothing here runs until a transaction is queued
//! ([`PeerManager::private_broadcast_enqueue`]).

use super::*;
use crate::net::private_broadcast::{self, AddResult, Queue, TxBroadcastInfo};
use crate::net::reachable::Network;
use bitcoin::{Transaction, Wtxid};
use rand::seq::SliceRandom as _;

/// The log target of everything private broadcast logs.
const LOG: &str = "privatebroadcast";

/// How a private broadcast session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// The peer confirmed the transaction with its `pong`.
    Confirmed,
    /// The peer's `version` turned transaction relay off.
    NoRelay,
    /// The peer lacks the services an outbound peer must offer.
    MissingServices,
    /// The handshake finished with no transaction left to send.
    InVain,
    /// The peer asked for something other than the one transaction
    /// announced to it.
    UnexpectedGetData,
    /// The handshake did not finish within `-peertimeout`.
    HandshakeTimeout,
    /// The connection reached its lifetime without a confirmation.
    Timeout,
    /// The peer closed the connection, or a send to it failed.
    PeerClosed,
    /// The node closed it: `disconnectnode`, a ban, networking turned off
    /// or shutdown.
    Aborted,
}

/// The connections the loop holds: dials under way, and connections open
/// with or without a transaction picked.
#[derive(Debug, Default)]
struct Slots {
    /// Dials under way, by a token of their own, with their targets.
    dialing: HashMap<u64, PeerAddr>,
    next_token: u64,
    /// Open connections: whether each has picked its transaction, and the
    /// target it was dialled at. The target stays reserved here from the
    /// moment the dial ends until the connection closes, so no second
    /// connection goes to it while the peer is not yet registered.
    open: HashMap<PeerId, OpenSlot>,
}

#[derive(Debug)]
struct OpenSlot {
    picked: bool,
    target: PeerAddr,
}

impl Slots {
    fn total(&self) -> usize {
        self.dialing.len() + self.open.len()
    }

    /// Dials and connections that have not picked a transaction yet: each
    /// stands for one of the connections the queue needs.
    fn unassigned(&self) -> usize {
        self.dialing.len() + self.open.values().filter(|s| !s.picked).count()
    }

    /// Whether a dial or an open connection holds `target`.
    fn holds(&self, target: &PeerAddr) -> bool {
        self.dialing.values().any(|a| a == target)
            || self.open.values().any(|s| &s.target == target)
    }
}

/// Private broadcast's state on the peer manager. Always present; idle
/// until a transaction is queued.
#[derive(Default)]
pub(super) struct PrivateBroadcastState {
    queue: parking_lot::Mutex<Queue>,
    slots: parking_lot::Mutex<Slots>,
    /// An outbound onion connection has completed its `version` exchange,
    /// so the onion proxy is a proxy to Tor and not a misconfigured plain
    /// SOCKS5 proxy: clearnet targets may then be reached through it, out
    /// of a Tor exit. Core's `m_outbound_tor_ok_at_least_once`.
    tor_proven: AtomicBool,
    /// `-privatebroadcast`: local submissions go through the queue.
    enabled: AtomicBool,
    /// The loop has been started.
    running: AtomicBool,
    /// Wakes the loop: a transaction was queued, granted a retry or
    /// aborted, or a connection or dial ended.
    wake: tokio::sync::Notify,
    /// How each session ended, for tests.
    #[cfg(test)]
    pub(super) ends: parking_lot::Mutex<Vec<(PeerId, SessionEnd)>>,
    /// A connection lifetime in place of
    /// [`private_broadcast::MAX_CONNECTION_LIFETIME`], for tests.
    #[cfg(test)]
    pub(super) lifetime: parking_lot::Mutex<Option<Duration>>,
    /// A retry interval in place of the 2 to 3 minutes, for tests.
    #[cfg(test)]
    pub(super) retry_every: parking_lot::Mutex<Option<Duration>>,
}

impl PrivateBroadcastState {
    /// Connections to open now: those the queue needs that no dial or
    /// connection without a transaction already stands for, within
    /// [`private_broadcast::MAX_CONNECTIONS`].
    fn to_open(&self) -> usize {
        let needed = self.queue.lock().connections_needed();
        let slots = self.slots.lock();
        needed
            .saturating_sub(slots.unassigned())
            .min(private_broadcast::MAX_CONNECTIONS.saturating_sub(slots.total()))
    }

    fn lifetime(&self) -> Duration {
        #[cfg(test)]
        if let Some(d) = *self.lifetime.lock() {
            return d;
        }
        private_broadcast::MAX_CONNECTION_LIFETIME
    }

    /// An outbound onion connection is sending its `verack`.
    pub(super) fn note_tor_handshake(&self) {
        self.tor_proven.store(true, Ordering::Relaxed);
    }
}

/// Why a private broadcast dial failed.
enum DialError {
    /// The proxy itself failed: nothing is known of the target.
    Proxy(String),
    /// The target could not be reached, or its transport failed.
    Target(String),
}

/// Core's `-privatebroadcast` refusal when no private network is reachable
/// at the moment of a submission (`sendrawtransaction`, `src/rpc/mempool.cpp`).
pub const UNREACHABLE: &str = "-privatebroadcast is enabled, but none of the Tor or I2P networks is \
     reachable. Maybe the location of the Tor proxy couldn't be retrieved from the Tor daemon at \
     startup. Check whether the Tor daemon is running and that -torcontrol, -torpassword and \
     -i2psam are configured properly.";

impl PeerManager {
    /// `-privatebroadcast`: from now on local single-transaction
    /// submissions are broadcast privately ([`Self::submit_and_announce`]).
    /// Set once at startup, before [`Self::spawn_private_broadcast`].
    pub fn enable_private_broadcast(&self) {
        self.private_broadcast
            .enabled
            .store(true, Ordering::Relaxed);
    }

    /// Whether `-privatebroadcast` is on.
    pub fn private_broadcast_enabled(&self) -> bool {
        self.private_broadcast.enabled.load(Ordering::Relaxed)
    }

    /// Whether a private broadcast connection can be made now: onion is
    /// reachable through a proxy. Without it a submission is refused
    /// ([`UNREACHABLE`]); nothing falls back to clearnet.
    pub fn private_broadcast_reachable(&self) -> bool {
        self.network_reachable(Network::Onion) && self.onion_proxy_addr().is_some()
    }

    /// Start private broadcast's tasks: the connection loop and the retry
    /// timer. Both end at shutdown. Called once at startup with the option
    /// on; a second call does nothing.
    pub fn spawn_private_broadcast(self: &Arc<Self>) {
        if self.private_broadcast.running.swap(true, Ordering::Relaxed) {
            return;
        }
        let pm = Arc::clone(self);
        tokio::spawn(async move { pm.private_broadcast_loop().await });
        let pm = Arc::clone(self);
        tokio::spawn(async move { pm.private_broadcast_retry_loop().await });
    }

    /// The private submission of a local transaction, Core's
    /// `BroadcastTransaction` with `NO_MEMPOOL_PRIVATE_BROADCAST`: refused
    /// when no private network is reachable; otherwise checked as
    /// `testmempoolaccept` would check it, unless a transaction with its
    /// txid is already in the pool (Core skips the check then; one the
    /// pool holds back from relay is refused as `Quarantined`), and queued.
    /// It is not put in the mempool, not marked unbroadcast and not
    /// announced. A second submission of a queued wtxid is ignored.
    ///
    /// `allow_quarantined` does not apply here: it admits a relay-quarantined
    /// transaction into the pool and holds it there, but under private
    /// broadcast nothing is pooled, so there is nothing to admit and hold,
    /// and broadcasting it would release what the policy withholds. A
    /// relay-quarantined transaction is refused with or without it.
    pub(super) fn private_broadcast_submit(
        &self,
        tx: Transaction,
        allow_quarantined: bool,
    ) -> Result<bitcoin::Txid, MempoolError> {
        // Deliberately unused; see above.
        let _ = allow_quarantined;
        if !self.private_broadcast_reachable() {
            return Err(MempoolError::PrivateBroadcastUnreachable);
        }
        let txid = tx.compute_txid();
        match self.mempool.get(&txid) {
            // Already pooled (from a peer, or from before the option was
            // on): Core skips the check then. But an entry the policy holds
            // back from relay must not go on the wire this way either:
            // refused as a fresh local submission drawing that verdict is.
            Some(entry) if !entry.scope.assists_relay() => {
                return Err(MempoolError::Quarantined(
                    entry
                        .quarantine_rule
                        .unwrap_or_else(|| "(policy)".to_string()),
                ));
            }
            Some(_) => {}
            // `test_accept` checks as a local submission, so a fresh
            // relay-quarantined transaction is refused there.
            None => {
                self.mempool.test_accept(
                    &tx,
                    &self.chain_state,
                    self.chain_state.script_verifier(),
                )?;
            }
        }
        match self.private_broadcast_enqueue(tx) {
            AddResult::Added | AddResult::AlreadyPresent => Ok(txid),
            AddResult::QueueFull => Err(MempoolError::PrivateBroadcastFull),
        }
    }

    /// Queue `tx` for private broadcast and have connections opened for it:
    /// three, each through Tor to a random peer. A transaction with the same
    /// wtxid already queued is ignored, and a full queue refuses it. The caller
    /// has already checked the transaction; it is not added to the
    /// mempool. The connections open once [`Self::spawn_private_broadcast`]
    /// has run.
    pub fn private_broadcast_enqueue(&self, tx: Transaction) -> AddResult {
        let txid = tx.compute_txid();
        let wtxid = crate::validation::decode::wtxid(&tx);
        let added = self
            .private_broadcast
            .queue
            .lock()
            .add(tx, crate::time::now_micros());
        match added {
            AddResult::Added => {}
            AddResult::AlreadyPresent => {
                tracing::debug!(
                    target: LOG,
                    "Ignoring unnecessary request to schedule an already scheduled transaction: txid={txid}, wtxid={wtxid}"
                );
                return added;
            }
            AddResult::QueueFull => {
                tracing::debug!(
                    target: LOG,
                    "Rejecting private broadcast, queue full (cap={}): txid={txid}, wtxid={wtxid}",
                    private_broadcast::MAX_TRANSACTIONS
                );
                return added;
            }
        }
        tracing::debug!(
            target: LOG,
            "Requesting {} new connections due to txid={txid}, wtxid={wtxid}",
            private_broadcast::INITIAL_CONNECTION_COUNT
        );
        self.private_broadcast.wake.notify_one();
        AddResult::Added
    }

    /// Take a transaction out of the queue at once, as an abort does.
    /// Returns the planned sends it had not made, or `None` if it was not
    /// queued.
    pub fn private_broadcast_remove(&self, wtxid: &Wtxid) -> Option<usize> {
        self.private_broadcast.queue.lock().remove(wtxid)
    }

    /// `abortprivatebroadcast`: take out every listed transaction whose
    /// txid or wtxid is `id` (bytes in internal order). Returns them.
    pub fn private_broadcast_abort(&self, id: &[u8; 32]) -> Vec<Arc<Transaction>> {
        let removed = self.private_broadcast.queue.lock().remove_matching(id);
        // Their connections not yet opened are no longer needed; the loop
        // reads the count afresh.
        self.private_broadcast.wake.notify_one();
        removed
    }

    /// An ordinary peer sent us `wtxid`: if it was queued, it reached the
    /// network and is resolved (Core's `MarkResolved`): it is no longer
    /// listed or retried, though its planned sends still go out. Returns
    /// whether it was queued.
    pub(super) fn private_broadcast_received(
        &self,
        id: PeerId,
        txid: bitcoin::Txid,
        wtxid: &Wtxid,
    ) -> bool {
        let resolved = self.private_broadcast.queue.lock().mark_resolved(wtxid);
        if resolved {
            tracing::debug!(
                target: LOG,
                "Received our privately broadcast transaction (txid={txid}) from the network from peer={id}"
            );
        }
        resolved
    }

    /// The transactions due a retry: Core's `GetStale` (no confirmation in
    /// the last minute, or none ever and added more than five minutes ago).
    pub fn private_broadcast_stale(&self) -> Vec<Arc<Transaction>> {
        self.private_broadcast_stale_at(crate::time::now_micros())
    }

    fn private_broadcast_stale_at(&self, now: u64) -> Vec<Arc<Transaction>> {
        self.private_broadcast.queue.lock().stale(now)
    }

    /// Core's `ReattemptPrivateBroadcast`: each stale transaction is checked
    /// again as `testmempoolaccept` would; one still valid is granted one
    /// more send if it has none left and attempts remain (`TryGrantRetry`),
    /// one no longer valid (mined, conflicted, already in the pool) is
    /// resolved.
    pub fn private_broadcast_reattempt(&self) {
        self.private_broadcast_reattempt_at(crate::time::now_micros());
    }

    /// [`Self::private_broadcast_reattempt`] as of `now` (microseconds on
    /// the node clock).
    pub(super) fn private_broadcast_reattempt_at(&self, now: u64) {
        for tx in self.private_broadcast_stale_at(now) {
            let txid = tx.compute_txid();
            let wtxid = crate::validation::decode::wtxid(&tx);
            match self.mempool.test_accept(
                &tx,
                &self.chain_state,
                self.chain_state.script_verifier(),
            ) {
                Ok(_) => {
                    if !self.private_broadcast.queue.lock().try_grant_retry(&wtxid) {
                        continue;
                    }
                    tracing::debug!(
                        target: LOG,
                        "Reattempting broadcast of stale txid={txid} wtxid={wtxid}"
                    );
                    self.private_broadcast.wake.notify_one();
                }
                Err(e) => {
                    tracing::debug!(
                        target: LOG,
                        "Giving up broadcast attempts for txid={txid} wtxid={wtxid}: {}",
                        e.reject_reason()
                    );
                    self.private_broadcast.queue.lock().mark_resolved(&wtxid);
                }
            }
        }
    }

    /// The retry timer: [`Self::private_broadcast_reattempt`] every 2 to 3
    /// minutes, as Core schedules it. Core's first pass runs at startup,
    /// when the queue (memory only) is always empty, so the first pass
    /// here waits one interval. A transaction is first stale five minutes
    /// after it is added (the queue's initial stale duration), so its
    /// first retry comes at the first pass after that.
    async fn private_broadcast_retry_loop(self: Arc<Self>) {
        use rand::Rng as _;
        let mut shutdown = self.shutdown.clone();
        loop {
            let every = Duration::from_secs(120)
                + Duration::from_millis(rand::thread_rng().gen_range(0..60_000));
            #[cfg(test)]
            let every = self.private_broadcast.retry_every.lock().unwrap_or(every);
            tokio::select! {
                _ = tokio::time::sleep(every) => {}
                r = shutdown.changed() => if r.is_err() { return },
            }
            if *shutdown.borrow() {
                return;
            }
            self.private_broadcast_reattempt();
        }
    }

    /// Every queued transaction and the peers it went to.
    pub fn private_broadcast_info(&self) -> Vec<TxBroadcastInfo> {
        self.private_broadcast.queue.lock().info()
    }

    /// Whether an outbound onion handshake has shown that the onion proxy
    /// reaches Tor.
    pub fn private_broadcast_tor_proven(&self) -> bool {
        self.private_broadcast.tor_proven.load(Ordering::Relaxed)
    }

    /// Private broadcast connections open or being dialled.
    pub fn private_broadcast_connections(&self) -> usize {
        self.private_broadcast.slots.lock().total()
    }

    /// Core's `ThreadPrivateBroadcast`: while connections are needed and
    /// fewer than the cap are open, pick a network and a target and dial
    /// it, each dial in a task of its own.
    async fn private_broadcast_loop(self: Arc<Self>) {
        let mut shutdown = self.shutdown.clone();
        let state = &self.private_broadcast;
        loop {
            if *shutdown.borrow() {
                return;
            }
            let pause = if !self.is_network_active() {
                Some(Duration::from_secs(5))
            } else if state.to_open() == 0 {
                tokio::select! {
                    _ = state.wake.notified() => {}
                    r = shutdown.changed() => if r.is_err() { return },
                }
                continue;
            } else {
                match self.private_broadcast_pick_network() {
                    None => {
                        tracing::warn!(
                            target: LOG,
                            "Unable to open private broadcast connections: Tor is not reachable"
                        );
                        Some(Duration::from_secs(5))
                    }
                    Some(net) => match self.private_broadcast_draw_target(net) {
                        None => {
                            tracing::debug!(
                                target: LOG,
                                network = ?net,
                                "Connections needed but the address book has no address to try, will retry"
                            );
                            Some(Duration::from_millis(500))
                        }
                        Some(target) => {
                            self.spawn_private_broadcast_dial(target);
                            None
                        }
                    },
                }
            };
            if let Some(pause) = pause {
                tokio::select! {
                    _ = tokio::time::sleep(pause) => {}
                    r = shutdown.changed() => if r.is_err() { return },
                }
            }
        }
    }

    /// The network for the next connection, at random among
    /// [`private_broadcast::candidate_networks`]; `None` when Tor is not
    /// reachable.
    fn private_broadcast_pick_network(&self) -> Option<Network> {
        let reachable = *self.reachable.read();
        let onion = self.network_reachable(Network::Onion) && self.onion_proxy_addr().is_some();
        let nets = private_broadcast::candidate_networks(
            |net| match net {
                Network::Onion => onion,
                other => reachable.contains(other),
            },
            self.private_broadcast_tor_proven(),
        );
        nets.choose(&mut rand::thread_rng()).copied()
    }

    /// A target on `net`, drawn from the address book among those
    /// [`Self::private_broadcast_may_target`] allows, each weighted by its
    /// [`crate::net::addrman::AddrEntry::chance`], as Core's
    /// `addrman.Select` weighs an entry by `GetChance`: an address dialled
    /// in the last ten minutes counts a hundredth, and each failed attempt
    /// takes a third off, so the loop does not keep returning to addresses
    /// that just failed.
    pub(super) fn private_broadcast_draw_target(&self, net: Network) -> Option<PeerAddr> {
        self.private_broadcast_draw_target_with(net, &mut rand::thread_rng())
    }

    /// [`Self::private_broadcast_draw_target`] with the random source given.
    pub(super) fn private_broadcast_draw_target_with(
        &self,
        net: Network,
        rng: &mut impl rand::Rng,
    ) -> Option<PeerAddr> {
        let reachable = *self.reachable.read();
        let now = now_unix_secs();
        let mut candidates: Vec<(PeerAddr, f64)> = self
            .addrman
            .read()
            .iter()
            .filter(|e| match &e.addr {
                PeerAddr::Onion { .. } => net == Network::Onion,
                PeerAddr::Socket(sa) => reachable.network_of(sa) == net,
            })
            .map(|e| (e.addr.clone(), e.chance(now)))
            .collect();
        // Filtered with the book's lock let go: the checks take other locks.
        candidates.retain(|(a, _)| self.private_broadcast_may_target(a));
        // The book iterates in no fixed order; sorted, a seeded draw is
        // reproducible.
        candidates.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        let total: f64 = candidates.iter().map(|(_, c)| c).sum();
        if candidates.is_empty() || total <= 0.0 {
            return None;
        }
        let mut point = rng.gen_range(0.0..total);
        for (addr, chance) in &candidates {
            if point < *chance {
                return Some(addr.clone());
            }
            point -= chance;
        }
        // Rounding left the point past the last weight.
        candidates.pop().map(|(a, _)| a)
    }

    /// Whether a private broadcast connection may go to `target`: a valid
    /// address, not connected or being dialled (by any connection), not
    /// held by another private broadcast connection (dialling, or open and
    /// not yet in the peer table), not banned or discouraged, and not one
    /// of ours.
    fn private_broadcast_may_target(&self, target: &PeerAddr) -> bool {
        let valid = match target {
            PeerAddr::Socket(sa) => crate::net::is_valid(sa.ip()),
            PeerAddr::Onion { .. } => true,
        };
        valid
            && !self.is_book_addr_connected(target)
            && !self.is_dial_in_flight(target)
            && !self.private_broadcast.slots.lock().holds(target)
            && !self.is_peer_addr_banned_or_discouraged(target)
            && !self.is_own_address(target)
    }

    /// Reserve a slot for a dial to `target` and run the dial in a task.
    /// The slot stays the connection's until its session ends.
    fn spawn_private_broadcast_dial(self: &Arc<Self>, target: PeerAddr) {
        let token = {
            let mut slots = self.private_broadcast.slots.lock();
            let token = slots.next_token;
            slots.next_token += 1;
            slots.dialing.insert(token, target.clone());
            token
        };
        let pm = Arc::clone(self);
        tokio::spawn(async move {
            pm.private_broadcast_dial(token, target).await;
        });
    }

    /// Dial `target`, then hand the connection to its session. A failed
    /// dial frees its slot, so the loop tries another address.
    pub(super) async fn private_broadcast_dial(self: &Arc<Self>, token: u64, target: PeerAddr) {
        let result = self.private_broadcast_connect(&target).await;
        // Core's `Attempt`: made whenever the proxy itself did not fail.
        if !matches!(result, Err(DialError::Proxy(_))) {
            self.addrman.write().mark_attempt(&target, now_unix_secs());
        }
        let (conn, id) = match result {
            Ok(ok) => ok,
            Err(DialError::Proxy(e) | DialError::Target(e)) => {
                tracing::debug!(target: LOG, %target, "Failed to connect, will retry to a different address: {e}");
                self.private_broadcast.slots.lock().dialing.remove(&token);
                // Keeps a dial that fails at once from spinning the loop.
                tokio::time::sleep(Duration::from_millis(100)).await;
                self.private_broadcast.wake.notify_one();
                return;
            }
        };
        {
            let mut slots = self.private_broadcast.slots.lock();
            // One step, so the target is never unreserved in between.
            slots.dialing.remove(&token);
            slots.open.insert(
                id,
                OpenSlot {
                    picked: false,
                    target: target.clone(),
                },
            );
        }
        if !self.is_network_active() {
            self.private_broadcast_conn_ended(id);
            return;
        }
        tracing::debug!(target: LOG, %target, id, "Socket connected");
        let (addr, onion_host) = match &target {
            PeerAddr::Socket(sa) => (*sa, None),
            // The placeholder every onion peer carries.
            PeerAddr::Onion { host, port } => {
                (SocketAddr::from(([0, 0, 0, 0], *port)), Some(host.as_str()))
            }
        };
        self.spawn_peer(
            id,
            addr,
            IncomingTransport::Established(Box::new(conn)),
            Direction::Outbound,
            onion_host,
            None,
            Some(ConnType::PrivateBroadcast),
        );
        // `spawn_peer` refuses a peer when networking went off meanwhile;
        // its session then never runs to free the slot.
        if !self.peers.read().contains_key(&id) {
            self.private_broadcast_conn_ended(id);
        }
    }

    /// The SOCKS dial through the onion proxy, with credentials of its
    /// own, to an onion or a clearnet address.
    async fn private_broadcast_socks(&self, target: &PeerAddr) -> Result<TcpStream, DialError> {
        if self.onion_disabled.load(Ordering::Relaxed) {
            return Err(DialError::Proxy(
                ".onion connections are disabled (-onion=0)".into(),
            ));
        }
        let proxy_addr = self
            .onion_proxy_addr()
            .ok_or_else(|| DialError::Proxy("no proxy reaches Tor".into()))?;
        // A circuit of its own, whatever -proxyrandomize says.
        let token = format!("{:016x}", rand::random::<u64>());
        let cred = Some((token.as_str(), token.as_str()));
        let timeouts = self.socks_dial_timeouts();
        let result = match target {
            PeerAddr::Onion { host, port } => {
                proxy::connect_socks5_classified(
                    &proxy_addr,
                    (host.as_str(), *port),
                    cred,
                    timeouts,
                )
                .await
            }
            PeerAddr::Socket(sa) => {
                // As Core's `Socks5` sends it: the address as text.
                proxy::connect_socks5_classified(
                    &proxy_addr,
                    proxy::core_target(*sa),
                    cred,
                    timeouts,
                )
                .await
            }
        };
        result.map_err(|e| match e {
            proxy::Socks5Failure::Proxy(e) => DialError::Proxy(e),
            proxy::Socks5Failure::Target(e) | proxy::Socks5Failure::Refused(e) => {
                DialError::Target(e)
            }
        })
    }

    /// Reach `target` and establish the transport: BIP 324 v2 when this
    /// node speaks it and the book says the peer does (Core's
    /// `use_v2transport`), else v1; after a failed v2 handshake, one v1
    /// dial on a fresh circuit. Returns the connection and its peer id.
    async fn private_broadcast_connect(
        &self,
        target: &PeerAddr,
    ) -> Result<(Connection, PeerId), DialError> {
        let magic = self.chain_state.p2p_magic();
        let mut stream = self.private_broadcast_socks(target).await?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let peer_v2 = self
            .addrman
            .read()
            .get(target)
            .is_some_and(|e| ServiceFlags::from(e.services).has(ServiceFlags::P2P_V2));
        let v2 = self.v2_transport_enabled() && (peer_v2 || self.v2_only());
        if !v2 {
            return Ok((Connection::with_magic(stream, magic), id));
        }
        let timeout = Duration::from_millis(self.connect_timeout_ms.load(Ordering::Relaxed));
        let handshake = tokio::time::timeout(
            timeout,
            crate::net::v2transport::initiator_handshake(&mut stream, magic, id, None),
        )
        .await;
        if let Ok(Ok((cipher, leftover))) = handshake {
            return Ok((
                Connection::v2(crate::net::v2transport::V2Connection::new(
                    stream, cipher, leftover,
                )),
                id,
            ));
        }
        drop(stream);
        if self.v2_only() {
            return Err(DialError::Target(
                "v2only: outbound v2 handshake failed".into(),
            ));
        }
        tracing::debug!(target: LOG, "retrying with v1 transport protocol for peer={id}");
        let stream = self.private_broadcast_socks(target).await?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        Ok((Connection::with_magic(stream, magic), id))
    }

    /// A private broadcast connection ended (or never started): it gives up
    /// its slot, and its send, if it made one, is closed (Core's
    /// `NodeDisconnected`). Safe to call twice.
    pub(super) fn private_broadcast_conn_ended(&self, id: PeerId) {
        let state = &self.private_broadcast;
        if state.slots.lock().open.remove(&id).is_none() {
            return;
        }
        // A connection that picked its transaction made its send, confirmed
        // or not; one that never picked one stood for nothing, and the loop
        // opens another in its place if sends are still planned.
        state.queue.lock().peer_disconnected(id);
        state.wake.notify_one();
    }

    /// The blank `version` of a private broadcast connection, Core's for
    /// `PRIVATE_BROADCAST`: no services, time 0, both addresses empty (all
    /// zero, port 0), [`private_broadcast::USER_AGENT`], height 0 and relay
    /// off. Its nonce is never recorded, so the self-connection check
    /// cannot match it: a peer replaying it to our listener learns nothing.
    pub(super) fn private_broadcast_version() -> VersionMessage {
        let empty = Address {
            services: ServiceFlags::NONE,
            address: [0; 8],
            port: 0,
        };
        VersionMessage {
            version: PROTOCOL_VERSION,
            services: ServiceFlags::NONE,
            timestamp: 0,
            receiver: empty.clone(),
            sender: empty,
            nonce: rand::random(),
            user_agent: private_broadcast::USER_AGENT.to_string(),
            start_height: 0,
            relay: false,
        }
    }

    /// A private broadcast connection from its transport on: the session,
    /// then the close. Ends `Ok` either way; the caller then reports the
    /// peer gone.
    pub(super) async fn run_private_broadcast_session(
        self: &Arc<Self>,
        id: PeerId,
        conn: Connection,
    ) -> Result<(), String> {
        let end = self.private_broadcast_session(id, conn).await;
        tracing::debug!(target: LOG, ?end, "Private broadcast connection closed, peer={id}");
        self.peers.write().remove(&id);
        #[cfg(test)]
        self.private_broadcast.ends.lock().push((id, end));
        self.private_broadcast_conn_ended(id);
        Ok(())
    }

    async fn private_broadcast_session(
        self: &Arc<Self>,
        id: PeerId,
        conn: Connection,
    ) -> SessionEnd {
        let Some((stats, abort, book_addr, onion)) = self.peers.read().get(&id).map(|h| {
            (
                h.stats.clone(),
                h.disconnect.clone(),
                Self::dialled_book_addr(&h.info),
                h.info.onion_host.is_some(),
            )
        }) else {
            return SessionEnd::Aborted;
        };
        let lifetime = tokio::time::Instant::now() + self.private_broadcast.lifetime();
        let handshake_by = (tokio::time::Instant::now()
            + Duration::from_secs(self.peer_connect_timeout_secs.load(Ordering::Relaxed)))
        .min(lifetime);

        let (mut reader, mut writer) = conn.split();
        reader.set_counters(stats.clone());
        writer.set_counters(stats);
        // The read side in a task of its own, as `peer_task` reads: a
        // `recv` cancelled mid-message would lose the bytes it had taken.
        let (read_tx, mut read_rx) = mpsc::channel::<NetworkMessage>(64);
        let read_task = tokio::spawn(async move {
            while let Ok(msg) = reader.recv().await {
                if read_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });
        let end = self
            .private_broadcast_exchange(
                id,
                &mut writer,
                &mut read_rx,
                &abort,
                (handshake_by, lifetime),
                book_addr,
                onion,
            )
            .await;
        read_task.abort();
        end
    }

    /// The exchange itself; see the module's documentation.
    #[allow(clippy::too_many_arguments)]
    async fn private_broadcast_exchange(
        self: &Arc<Self>,
        id: PeerId,
        writer: &mut crate::net::connection::ConnectionWriter,
        read_rx: &mut mpsc::Receiver<NetworkMessage>,
        abort: &tokio::sync::Notify,
        (handshake_by, lifetime): (tokio::time::Instant, tokio::time::Instant),
        book_addr: Option<PeerAddr>,
        onion: bool,
    ) -> SessionEnd {
        use survey_conn::{Next, next_message};
        let ended = |next: Next, timeout: SessionEnd| match next {
            Next::Msg(_) => unreachable!("a message is not an end"),
            Next::Timeout => timeout,
            Next::Closed => SessionEnd::PeerClosed,
            Next::Aborted => SessionEnd::Aborted,
        };
        if let Err(end) = send_bounded(
            writer,
            NetworkMessage::Version(Self::private_broadcast_version()),
            handshake_by,
            SessionEnd::HandshakeTimeout,
            abort,
        )
        .await
        {
            return end;
        }

        // The peer's `version`; anything before it is ignored.
        let theirs = loop {
            match next_message(read_rx, handshake_by, abort).await {
                Next::Msg(NetworkMessage::Version(v)) => {
                    log_received(id, &NetworkMessage::Version(v.clone()));
                    match crate::net::limits::accept_version(v) {
                        Ok(v) => break v,
                        Err(len) => tracing::debug!(
                            target: LOG,
                            "ignoring version message with a {len}-byte user agent, peer={id}"
                        ),
                    }
                }
                Next::Msg(other) => log_received(id, &other),
                next => return ended(next, SessionEnd::HandshakeTimeout),
            }
        };
        // Core's `SetServices`: the services the peer states, the one thing
        // the address book learns besides the attempt.
        if let Some(addr) = &book_addr {
            self.addrman
                .write()
                .set_services(addr, theirs.services.to_u64());
        }
        if let Some(h) = self.peers.write().get_mut(&id) {
            h.info.set_version(theirs.clone());
        }
        if let Some(wanted) = self.missing_desirable_services(theirs.services) {
            tracing::debug!(
                target: LOG,
                "peer does not offer the expected services ({:08x} offered, {:08x} expected), disconnecting peer={id}",
                theirs.services.to_u64(),
                wanted.to_u64()
            );
            return SessionEnd::MissingServices;
        }
        if !theirs.relay {
            tracing::debug!(
                target: LOG,
                "Disconnecting: does not support transaction relay (connected in vain), peer={id}"
            );
            return SessionEnd::NoRelay;
        }
        if let Err(end) = send_bounded(
            writer,
            NetworkMessage::Verack,
            handshake_by,
            SessionEnd::HandshakeTimeout,
            abort,
        )
        .await
        {
            return end;
        }
        if onion {
            self.private_broadcast.note_tor_handshake();
        }

        // The peer's `verack`; anything before it is ignored.
        loop {
            match next_message(read_rx, handshake_by, abort).await {
                Next::Msg(NetworkMessage::Verack) => break,
                Next::Msg(other) => log_received(id, &other),
                next => return ended(next, SessionEnd::HandshakeTimeout),
            }
        }

        let addr = book_addr.unwrap_or_else(|| PeerAddr::Socket(SocketAddr::from(([0; 4], 0))));
        let tx = {
            let picked = self.private_broadcast.queue.lock().pick_tx_for_send(
                id,
                &addr,
                crate::time::now_micros(),
            );
            if let Some(slot) = self.private_broadcast.slots.lock().open.get_mut(&id) {
                slot.picked = true;
            }
            match picked {
                Some(tx) => tx,
                None => {
                    tracing::debug!(
                        target: LOG,
                        "Disconnecting: no more transactions for private broadcast (connected in vain), peer={id}"
                    );
                    return SessionEnd::InVain;
                }
            }
        };
        let txid = tx.compute_txid();
        tracing::debug!(
            target: LOG,
            "P2P handshake completed, sending INV for txid={txid}, wtxid={}, peer={id}",
            crate::validation::decode::wtxid(&tx)
        );
        if let Err(end) = send_bounded(
            writer,
            NetworkMessage::Inv(vec![Inventory::Transaction(txid)]),
            lifetime,
            SessionEnd::Timeout,
            abort,
        )
        .await
        {
            return end;
        }

        // Only `getdata` and `pong` count from here; everything else is
        // ignored.
        let mut ping: Option<u64> = None;
        loop {
            let msg = match next_message(read_rx, lifetime, abort).await {
                Next::Msg(msg) => msg,
                next => {
                    if matches!(next, Next::Timeout) {
                        tracing::debug!(
                            target: LOG,
                            "Disconnecting: did not complete the transaction send within {} seconds, peer={id}",
                            private_broadcast::MAX_CONNECTION_LIFETIME.as_secs()
                        );
                    }
                    return ended(next, SessionEnd::Timeout);
                }
            };
            log_received(id, &msg);
            match msg {
                NetworkMessage::GetData(inv) => {
                    let wanted = inv.len() == 1
                        && matches!(
                            inv[0],
                            Inventory::Transaction(t) | Inventory::WitnessTransaction(t) if t == txid
                        );
                    if !wanted {
                        tracing::debug!(
                            target: LOG,
                            "Disconnecting: got an unexpected GETDATA message, peer={id}"
                        );
                        return SessionEnd::UnexpectedGetData;
                    }
                    if let Err(end) = send_bounded(
                        writer,
                        NetworkMessage::Tx(tx.as_ref().clone()),
                        lifetime,
                        SessionEnd::Timeout,
                        abort,
                    )
                    .await
                    {
                        return end;
                    }
                    if ping.is_none() {
                        let nonce = loop {
                            let n: u64 = rand::random();
                            if n != 0 {
                                break n;
                            }
                        };
                        if let Err(end) = send_bounded(
                            writer,
                            NetworkMessage::Ping(nonce),
                            lifetime,
                            SessionEnd::Timeout,
                            abort,
                        )
                        .await
                        {
                            return end;
                        }
                        ping = Some(nonce);
                    }
                }
                NetworkMessage::Pong(n) if ping == Some(n) => {
                    self.private_broadcast
                        .queue
                        .lock()
                        .peer_confirmed(id, crate::time::now_micros());
                    tracing::debug!(
                        target: LOG,
                        "Got a PONG (the transaction will probably reach the network), marking for disconnect, peer={id}"
                    );
                    return SessionEnd::Confirmed;
                }
                other => tracing::debug!(
                    target: LOG,
                    "Ignoring incoming message '{}', peer={id}",
                    handshake_msg_type(&other)
                ),
            }
        }
    }
}

/// Send `msg`, bounded as the session is: by `deadline` (ending the
/// session as `timeout`) and by the node closing the connection (`abort`).
/// A peer that stops reading would otherwise hold the session, and its
/// slot, past its lifetime, and out of reach of `disconnectnode`, a ban or
/// shutdown. A send cut short leaves the stream mid-message; the session
/// ends and the connection closes, so nothing else is written to it.
async fn send_bounded(
    writer: &mut crate::net::connection::ConnectionWriter,
    msg: NetworkMessage,
    deadline: tokio::time::Instant,
    timeout: SessionEnd,
    abort: &tokio::sync::Notify,
) -> Result<(), SessionEnd> {
    tokio::select! {
        r = tokio::time::timeout_at(deadline, writer.send(msg)) => match r {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(SessionEnd::PeerClosed),
            Err(_) => {
                tracing::debug!(target: LOG, "Disconnecting: a send did not finish by the session's deadline");
                Err(timeout)
            }
        },
        _ = abort.notified() => Err(SessionEnd::Aborted),
    }
}

#[cfg(test)]
#[path = "manager_privbcast_tests.rs"]
mod tests;
