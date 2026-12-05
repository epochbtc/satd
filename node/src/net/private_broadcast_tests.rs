//! The private broadcast queue: Bitcoin Core v32.1's
//! `private_broadcast_tests`, case for case, and the per-transaction
//! connection count.

use super::*;
use bitcoin::{OutPoint, ScriptBuf, Sequence, TxIn, Witness, absolute::LockTime, transaction};
use std::net::SocketAddr;

/// Core's `MakeDummyTx`: one input whose sequence is `id`, with
/// `num_witness` empty witness items.
fn dummy_tx(id: u32, num_witness: usize) -> Transaction {
    let mut witness = Witness::new();
    for _ in 0..num_witness {
        witness.push([]);
    }
    Transaction {
        version: transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence(id),
            witness,
        }],
        output: Vec::new(),
    }
}

fn addr(port: u16) -> PeerAddr {
    PeerAddr::Socket(SocketAddr::from(([160, 176, 192, 1], port)))
}

const SEC: u64 = 1_000_000;
const T0: u64 = 1_800_000_000 * SEC;

fn info_of(q: &Queue, tx: &Transaction) -> TxBroadcastInfo {
    q.info()
        .into_iter()
        .find(|i| i.wtxid == crate::validation::decode::wtxid(tx))
        .expect("queued")
}

/// Core's `private_broadcast_tests/basic`, step for step.
const MIN: u64 = 60 * SEC;

fn wtxid(tx: &Transaction) -> Wtxid {
    crate::validation::decode::wtxid(tx)
}

/// Core's `basic`, step for step.
#[test]
fn basic() {
    let mut now = T0;
    let mut pb = Queue::new();
    let recipient1: PeerId = 1;
    let addr1 = addr(1111);

    // No transactions initially.
    assert!(pb.pick_tx_for_send(recipient1, &addr1, now).is_none());
    assert_eq!(pb.stale(now).len(), 0);
    assert!(!pb.has_pending());
    assert_eq!(pb.info().len(), 0);

    // Make a transaction and add it.
    let tx1 = dummy_tx(1, 0);
    assert_eq!(pb.add(tx1.clone(), now), AddResult::Added);
    assert_eq!(pb.add(tx1.clone(), now), AddResult::AlreadyPresent);

    // Another transaction with the same txid and a different wtxid.
    let tx2 = dummy_tx(1, 1);
    assert_eq!(tx1.compute_txid(), tx2.compute_txid());
    assert_ne!(wtxid(&tx1), wtxid(&tx2));
    assert_eq!(pb.add(tx2.clone(), now), AddResult::Added);

    let check_peer_counts = |pb: &Queue, n1: usize, n2: usize| {
        assert_eq!(pb.info().len(), 2);
        assert_eq!(info_of(pb, &tx1).peers.len(), n1);
        assert_eq!(info_of(pb, &tx2).peers.len(), n2);
    };
    check_peer_counts(&pb, 0, 0);

    let for1 = pb.pick_tx_for_send(recipient1, &addr1, now).unwrap();
    assert!(*for1 == tx1 || *for1 == tx2);

    // A second pick must return the other transaction.
    let recipient2: PeerId = 2;
    let addr2 = addr(2222);
    let for2 = pb.pick_tx_for_send(recipient2, &addr2, now).unwrap();
    assert!(*for2 == tx1 || *for2 == tx2);
    assert_ne!(for1, for2);

    check_peer_counts(&pb, 1, 1);

    let nonexistent: PeerId = 0;

    // The transactions <-> recipients mapping is right.
    assert!(pb.tx_for_peer(nonexistent).is_none());
    assert_eq!(pb.tx_for_peer(recipient1).unwrap(), for1);
    assert_eq!(pb.tx_for_peer(recipient2).unwrap(), for2);

    // No reception confirmed yet.
    for info in pb.info() {
        assert!(info.peers.iter().all(|p| p.received.is_none()));
    }

    // 1. Freshly added transactions are not stale yet.
    assert_eq!(pb.stale(now).len(), 0);
    // 2. Past the initial stale duration...
    now += INITIAL_STALE_AFTER.as_micros() as u64 + MIN;
    // 3. ...both unconfirmed transactions are.
    assert_eq!(pb.stale(now).len(), 2);

    // Reception confirmed by recipient1.
    pb.peer_confirmed(nonexistent, now); // A no-op.
    pb.peer_confirmed(recipient1, now);

    let infos = pb.info();
    assert_eq!(infos.len(), 2);
    {
        let i = info_of(&pb, &for1);
        assert_eq!(i.peers.len(), 1);
        assert_eq!(i.peers[0].addr, addr1);
        assert!(i.peers[0].received.is_some());
    }
    {
        let i = info_of(&pb, &for2);
        assert_eq!(i.peers.len(), 1);
        assert_eq!(i.peers[0].addr, addr2);
        assert!(i.peers[0].received.is_none());
    }

    let stale = pb.stale(now);
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0], for2);

    now += 10 * 3600 * SEC;
    assert_eq!(pb.stale(now).len(), 2);

    // Remove answers the planned sends not yet made: 3 planned, 1 made.
    assert_eq!(pb.remove(&wtxid(&for1)), Some(2));
    assert_eq!(pb.remove(&wtxid(&for1)), None);
    assert_eq!(pb.remove(&wtxid(&for2)), Some(2));
    assert_eq!(pb.remove(&wtxid(&for2)), None);

    assert_eq!(pb.info().len(), 0);
    assert!(pb.pick_tx_for_send(nonexistent, &addr(3333), now).is_none());
}

/// Core's `complete_all_initial_sends`: a transaction that comes back is
/// resolved and no longer listed, but its remaining initial sends still
/// go out; then nothing more.
#[test]
fn complete_all_initial_sends() {
    let mut pb = Queue::new();
    let tx = dummy_tx(1, 0);
    assert_eq!(pb.add(tx.clone(), T0), AddResult::Added);
    let address = addr(1111);

    // The first send, then the transaction comes back from the network.
    assert_eq!(*pb.pick_tx_for_send(1, &address, T0).unwrap(), tx);
    assert_eq!(pb.add(tx.clone(), T0), AddResult::AlreadyPresent);
    assert!(pb.mark_resolved(&wtxid(&tx)));
    assert_eq!(pb.add(tx.clone(), T0), AddResult::AlreadyPresent);
    assert_eq!(*pb.tx_for_peer(1).unwrap(), tx);
    assert!(pb.info().is_empty());

    // Receipt must not prevent either of the two remaining initial sends.
    assert_eq!(*pb.pick_tx_for_send(2, &address, T0).unwrap(), tx);
    assert_eq!(*pb.pick_tx_for_send(3, &address, T0).unwrap(), tx);

    assert_eq!(pb.add(tx.clone(), T0), AddResult::AlreadyPresent);
    pb.peer_disconnected(1);
    assert!(pb.pick_tx_for_send(4, &address, T0).is_none());
}

/// Core's `stale_unpicked_tx`: an unconfirmed transaction waits the longer
/// initial stale duration.
#[test]
fn stale_unpicked_tx() {
    let mut pb = Queue::new();
    let tx = dummy_tx(42, 0);
    assert_eq!(pb.add(tx.clone(), T0), AddResult::Added);
    assert_eq!(pb.stale(T0).len(), 0);
    let mut now = T0 + INITIAL_STALE_AFTER.as_micros() as u64 - MIN;
    assert_eq!(pb.stale(now).len(), 0);
    now += 2 * MIN;
    let stale = pb.stale(now);
    assert_eq!(stale.len(), 1);
    assert_eq!(*stale[0], tx);
}

/// Core's `send_attempt_limit`.
#[test]
fn send_attempt_limit() {
    let mut now = T0;
    let max_attempts = 5;
    let mut pb = Queue::with_limits(MAX_TRANSACTIONS, max_attempts);
    let tx = dummy_tx(1, 0);
    assert_eq!(pb.add(tx.clone(), now), AddResult::Added);
    let address = addr(1111);

    let mut node: PeerId = 0;
    for attempt in 0..max_attempts {
        if attempt >= INITIAL_CONNECTION_COUNT {
            assert!(pb.try_grant_retry(&wtxid(&tx)));
        }
        assert!(pb.has_pending());
        assert_eq!(*pb.pick_tx_for_send(node, &address, now).unwrap(), tx);
        node += 1;
    }

    // The transaction and its whole send history remain, but no further
    // connection is opened for it.
    assert!(!pb.has_pending());
    assert!(!pb.try_grant_retry(&wtxid(&tx)));
    assert!(pb.pick_tx_for_send(node, &address, now).is_none());
    node += 1;
    let info = pb.info();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].peers.len(), max_attempts);
    assert_eq!(info[0].attempts_remaining, 0);

    now += INITIAL_STALE_AFTER.as_micros() as u64 + MIN;
    assert!(pb.stale(now).is_empty());

    // An exhausted transaction does not hold up another.
    let next = dummy_tx(2, 0);
    assert_eq!(pb.add(next.clone(), now), AddResult::Added);
    assert!(pb.has_pending());
    assert_eq!(*pb.pick_tx_for_send(node, &address, now).unwrap(), next);
    node += 1;

    // Adding the exhausted one again resets it, with a fresh initial stale
    // period.
    assert_eq!(pb.add(tx.clone(), now), AddResult::Added);
    assert!(pb.has_pending());
    assert!(pb.stale(now).is_empty());
    let reset = info_of(&pb, &tx);
    assert!(reset.peers.is_empty());
    assert_eq!(reset.attempts_remaining, max_attempts);
    assert_eq!(reset.time_added, now);
    assert_eq!(*pb.pick_tx_for_send(node, &address, now).unwrap(), tx);
}

/// Core's `reset_with_equivalent_transaction_reference`: a resubmission of
/// an exhausted transaction resets it, its send and confirmation history
/// included.
#[test]
fn reset_with_equivalent_transaction() {
    let mut pb = Queue::with_limits(MAX_TRANSACTIONS, 1);
    let tx = dummy_tx(1, 0);
    let address = addr(1111);
    assert_eq!(pb.add(tx.clone(), T0), AddResult::Added);
    assert_eq!(*pb.pick_tx_for_send(0, &address, T0).unwrap(), tx);
    pb.peer_confirmed(0, T0);
    let confirmed = pb.info();
    assert_eq!(confirmed.len(), 1);
    assert_eq!(confirmed[0].peers.len(), 1);
    assert!(confirmed[0].peers[0].received.is_some());
    assert!(!pb.has_pending());

    assert_eq!(pb.add(tx.clone(), T0), AddResult::Added);
    assert!(pb.has_pending());
    assert!(pb.tx_for_peer(0).is_none());
    let info = pb.info();
    assert_eq!(info.len(), 1);
    assert!(info[0].peers.is_empty());
    assert_eq!(pb.remove(&wtxid(&tx)), Some(1));
}

/// Core's `rejection_at_cap`.
#[test]
fn rejection_at_cap() {
    let mut pb = Queue::new();
    let txs: Vec<Transaction> = (0..MAX_TRANSACTIONS as u32)
        .map(|i| dummy_tx(i, 0))
        .collect();
    for tx in &txs {
        assert_eq!(pb.add(tx.clone(), T0), AddResult::Added);
    }
    assert_eq!(pb.info().len(), MAX_TRANSACTIONS);
    for i in 0..5 {
        let tx = dummy_tx(MAX_TRANSACTIONS as u32 + i, 0);
        assert_eq!(pb.add(tx, T0), AddResult::QueueFull);
    }
    assert_eq!(pb.info().len(), MAX_TRANSACTIONS);
    // Nothing was evicted.
    let present: std::collections::HashSet<Wtxid> = pb.info().iter().map(|i| i.wtxid).collect();
    assert!(txs.iter().all(|tx| present.contains(&wtxid(tx))));
    // Already present at the cap is AlreadyPresent, not QueueFull.
    assert_eq!(pb.add(txs[0].clone(), T0), AddResult::AlreadyPresent);
    // Removing one frees exactly one place.
    assert!(pb.remove(&wtxid(&txs[0])).is_some());
    assert_eq!(pb.info().len(), MAX_TRANSACTIONS - 1);
    let fresh = dummy_tx(u32::MAX, 0);
    assert_eq!(pb.add(fresh.clone(), T0), AddResult::Added);
    assert_eq!(pb.info().len(), MAX_TRANSACTIONS);
    // A removed transaction can come back as a new entry.
    assert!(pb.remove(&wtxid(&fresh)).is_some());
    assert_eq!(pb.add(fresh, T0), AddResult::Added);
    assert_eq!(pb.info().len(), MAX_TRANSACTIONS);
}

/// The pick order is Core's: fewest picks first, then fewest
/// confirmations, then the oldest last pick.
#[test]
fn the_least_sent_transaction_is_picked_first() {
    let mut pb = Queue::new();
    let (a, b, c) = (dummy_tx(1, 0), dummy_tx(2, 0), dummy_tx(3, 0));
    for tx in [&a, &b, &c] {
        assert_eq!(pb.add(tx.clone(), T0), AddResult::Added);
    }
    let mut picked: Vec<Txid> = (1..=3)
        .map(|p| {
            pb.pick_tx_for_send(p, &addr(p as u16), T0 + p * SEC)
                .unwrap()
                .compute_txid()
        })
        .collect();
    picked.sort();
    let mut all = vec![a.compute_txid(), b.compute_txid(), c.compute_txid()];
    all.sort();
    assert_eq!(picked, all);
    // The fourth goes to the one picked longest ago.
    let first = pb.tx_for_peer(1).unwrap();
    assert_eq!(
        pb.pick_tx_for_send(4, &addr(4), T0 + 10 * SEC).unwrap(),
        first
    );
    // With every count equal, a confirmation makes a transaction less
    // urgent than one without.
    let second = pb.tx_for_peer(2).unwrap();
    let third = pb.tx_for_peer(3).unwrap();
    pb.peer_confirmed(2, T0 + 11 * SEC);
    pb.pick_tx_for_send(5, &addr(5), T0 + 12 * SEC);
    assert_eq!(pb.tx_for_peer(5).unwrap(), third);
    assert_ne!(pb.tx_for_peer(5).unwrap(), second);
    // A peer that already has a transaction gets no second one.
    assert!(pb.pick_tx_for_send(5, &addr(5), T0 + 13 * SEC).is_none());
}

/// Connections are counted per transaction: its planned sends not yet
/// made. A connection that picked its transaction is a send whether or not
/// it was confirmed; one that never picked one stands for nothing, so the
/// count is unchanged when it closes and another takes its place. An
/// aborted transaction takes exactly its own pending connections with it;
/// a resolved one keeps them.
#[test]
fn connections_are_counted_per_transaction() {
    let mut pb = Queue::new();
    assert_eq!(pb.connections_needed(), 0);
    let a = dummy_tx(1, 0);
    let b = dummy_tx(2, 0);
    pb.add(a.clone(), T0);
    assert_eq!(pb.connections_needed(), 3);
    pb.add(b.clone(), T0);
    assert_eq!(pb.connections_needed(), 6);
    assert_eq!(pb.add(a.clone(), T0), AddResult::AlreadyPresent);
    assert_eq!(pb.connections_needed(), 6);

    // a, b, a by priority.
    for p in 1..=3 {
        pb.pick_tx_for_send(p, &addr(p as u16), T0);
    }
    assert_eq!(pb.txid_for_peer(1), Some(a.compute_txid()));
    assert_eq!(pb.txid_for_peer(2), Some(b.compute_txid()));
    assert_eq!(pb.txid_for_peer(3), Some(a.compute_txid()));
    assert_eq!(pb.connections_needed(), 1 + 2);
    // An unconfirmed close is still a send.
    pb.peer_disconnected(3);
    assert_eq!(pb.connections_needed(), 1 + 2);

    // Resolved: a's last send still goes out.
    assert!(pb.mark_resolved(&wtxid(&a)));
    assert_eq!(pb.connections_needed(), 1 + 2);
    // Aborted: b's two go, a's one stays.
    assert_eq!(pb.remove(&wtxid(&b)), Some(2));
    assert_eq!(pb.connections_needed(), 1);
    pb.pick_tx_for_send(4, &addr(4), T0);
    assert_eq!(pb.connections_needed(), 0);
}

/// A resolved entry stays (and keeps its place against the cap) until its
/// sends are made and every one of its connections has closed; the next
/// add then drops it. Abort does not reach a resolved one.
#[test]
fn a_resolved_transaction_is_dropped_once_its_connections_close() {
    let mut pb = Queue::with_limits(2, MAX_SEND_ATTEMPTS);
    let a = dummy_tx(1, 0);
    pb.add(a.clone(), T0);
    for p in 1..=3 {
        pb.pick_tx_for_send(p, &addr(p as u16), T0);
    }
    pb.mark_resolved(&wtxid(&a));
    assert!(
        pb.remove_matching(bitcoin::hashes::Hash::as_byte_array(&a.compute_txid()))
            .is_empty(),
        "not listed"
    );
    pb.add(dummy_tx(2, 0), T0);
    assert_eq!(pb.len(), 2);
    assert_eq!(
        pb.add(dummy_tx(3, 0), T0),
        AddResult::QueueFull,
        "a still holds its place"
    );
    for p in 1..=2 {
        pb.peer_disconnected(p);
    }
    assert_eq!(
        pb.add(dummy_tx(3, 0), T0),
        AddResult::QueueFull,
        "one connection still open"
    );
    pb.peer_disconnected(3);
    assert_eq!(pb.add(dummy_tx(3, 0), T0), AddResult::Added);
    assert_eq!(pb.len(), 2);
}

/// A retry is granted only to an unresolved transaction whose planned
/// sends are all made, below the attempt limit; a resolved one gets none
/// and is not stale.
#[test]
fn a_retry_is_granted_only_when_the_planned_sends_are_made() {
    let mut pb = Queue::new();
    let a = dummy_tx(1, 0);
    pb.add(a.clone(), T0);
    assert!(!pb.try_grant_retry(&wtxid(&a)), "three still planned");
    for p in 1..=3 {
        pb.pick_tx_for_send(p, &addr(p as u16), T0);
    }
    assert!(pb.try_grant_retry(&wtxid(&a)));
    assert_eq!(pb.connections_needed(), 1);
    assert!(
        !pb.try_grant_retry(&wtxid(&a)),
        "the granted one is still due"
    );
    pb.pick_tx_for_send(4, &addr(4), T0);
    pb.mark_resolved(&wtxid(&a));
    assert!(!pb.try_grant_retry(&wtxid(&a)));
    assert!(pb.stale(T0 + 3600 * SEC).is_empty());
    assert!(!pb.try_grant_retry(&wtxid(&dummy_tx(9, 0))));
}

/// Abort matches a txid or a wtxid; a txid takes every witness of it.
#[test]
fn remove_matching_takes_a_txid_or_a_wtxid() {
    use bitcoin::hashes::Hash as _;
    let mut pb = Queue::new();
    let plain = dummy_tx(1, 0);
    let witnessed = dummy_tx(1, 1);
    let other = dummy_tx(2, 1);
    for tx in [&plain, &witnessed, &other] {
        pb.add(tx.clone(), T0);
    }
    assert!(pb.remove_matching(&[9; 32]).is_empty());
    let by_wtxid = pb.remove_matching(wtxid(&other).as_byte_array());
    assert_eq!(by_wtxid.len(), 1);
    assert_eq!(*by_wtxid[0], other);
    let by_txid = pb.remove_matching(plain.compute_txid().as_byte_array());
    assert_eq!(by_txid.len(), 2);
    assert_eq!(*by_txid[0], plain);
    assert_eq!(*by_txid[1], witnessed);
    assert!(pb.is_empty());
}

#[test]
fn networks_are_onion_then_clearnet_through_tor() {
    let all = |_: Network| true;
    assert_eq!(candidate_networks(all, false), vec![Network::Onion]);
    assert_eq!(
        candidate_networks(all, true),
        vec![Network::Onion, Network::Ipv4, Network::Ipv6]
    );
    let no_v6 = |n: Network| n != Network::Ipv6;
    assert_eq!(
        candidate_networks(no_v6, true),
        vec![Network::Onion, Network::Ipv4]
    );
    let no_onion = |n: Network| n != Network::Onion;
    assert!(candidate_networks(no_onion, true).is_empty());
    assert!(candidate_networks(no_onion, false).is_empty());
}
