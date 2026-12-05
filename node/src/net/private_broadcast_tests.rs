//! The private broadcast queue: Bitcoin Core's `private_broadcast_tests`
//! (`basic`), and the per-transaction connection count.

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
        .find(|i| i.wtxid == tx.compute_wtxid())
        .expect("queued")
}

/// Core's `private_broadcast_tests/basic`, step for step.
#[test]
fn basic() {
    let mut pb = Queue::new();
    let now = T0;
    let recipient1: PeerId = 1;
    let addr1 = addr(1111);

    // No transactions initially.
    assert!(pb.pick_tx_for_send(recipient1, &addr1, now).is_none());
    assert_eq!(pb.stale(now).len(), 0);
    assert!(!pb.has_pending());
    assert_eq!(pb.info().len(), 0);

    // Make a transaction and add it.
    let tx1 = dummy_tx(1, 0);
    assert_eq!(pb.add(tx1.clone()), AddResult::Added);
    assert_eq!(pb.add(tx1.clone()), AddResult::AlreadyPresent);

    // Another transaction with the same txid and a different wtxid.
    let tx2 = dummy_tx(1, 1);
    assert_eq!(tx1.compute_txid(), tx2.compute_txid());
    assert_ne!(tx1.compute_wtxid(), tx2.compute_wtxid());
    assert_eq!(pb.add(tx2.clone()), AddResult::Added);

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
    assert!(!pb.did_peer_confirm(recipient1));
    assert!(!pb.did_peer_confirm(recipient2));
    assert!(!pb.did_peer_confirm(nonexistent));

    assert_eq!(pb.stale(now).len(), 2);

    // Reception confirmed by recipient1.
    pb.peer_confirmed(nonexistent, now); // A no-op.
    pb.peer_confirmed(recipient1, now);

    assert!(pb.did_peer_confirm(recipient1));
    assert!(!pb.did_peer_confirm(recipient2));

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

    assert_eq!(pb.stale(now).len(), 1);
    assert_eq!(pb.stale(now)[0], for2);

    let later = now + 10 * 3600 * SEC;
    assert_eq!(pb.stale(later).len(), 2);

    assert_eq!(pb.remove(&for1.compute_wtxid()), Some(1));
    assert_eq!(pb.remove(&for1.compute_wtxid()), None);
    assert_eq!(pb.remove(&for2.compute_wtxid()), Some(0));
    assert_eq!(pb.remove(&for2.compute_wtxid()), None);

    assert_eq!(pb.info().len(), 0);
    assert!(
        pb.pick_tx_for_send(nonexistent, &addr(3333), later)
            .is_none()
    );
}

/// The pick order is Core's: fewest picks first, then fewest
/// confirmations, then the oldest last pick.
#[test]
fn the_least_sent_transaction_is_picked_first() {
    let mut pb = Queue::new();
    let (a, b, c) = (dummy_tx(1, 0), dummy_tx(2, 0), dummy_tx(3, 0));
    for tx in [&a, &b, &c] {
        assert_eq!(pb.add(tx.clone()), AddResult::Added);
    }
    // Three picks reach each transaction once.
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
    // 5 took the third (one pick, no confirmation) over the second (one
    // pick, one confirmation).
    assert_eq!(pb.tx_for_peer(5).unwrap(), third);
    assert_ne!(pb.tx_for_peer(5).unwrap(), second);
}

/// Each transaction wants three peers: three connections are needed per
/// transaction, an open connection covers its transaction, a confirmed
/// one covers it for good, and one that closes unconfirmed is to be
/// replaced. A transaction leaving the queue takes exactly its own
/// connections with it.
#[test]
fn connections_are_counted_per_transaction() {
    let mut pb = Queue::new();
    assert_eq!(pb.connections_needed(), 0);
    let a = dummy_tx(1, 0);
    let b = dummy_tx(2, 0);
    pb.add(a.clone());
    assert_eq!(pb.connections_needed(), CONNECTIONS_PER_TX);
    pb.add(b.clone());
    assert_eq!(pb.connections_needed(), 2 * CONNECTIONS_PER_TX);
    assert_eq!(
        pb.add(a.clone()),
        AddResult::AlreadyPresent,
        "a second submission is ignored"
    );
    assert_eq!(pb.connections_needed(), 2 * CONNECTIONS_PER_TX);

    // Three connections reach their handshake: with every count equal the
    // older transaction goes first, so a, b, a.
    for p in 1..=3 {
        pb.pick_tx_for_send(p, &addr(p as u16), T0);
    }
    assert_eq!(pb.txid_for_peer(1), Some(a.compute_txid()));
    assert_eq!(pb.txid_for_peer(2), Some(b.compute_txid()));
    assert_eq!(pb.txid_for_peer(3), Some(a.compute_txid()));
    assert_eq!(pb.connections_needed(), 1 + 2);

    // One of a's confirms and closes: still covered.
    pb.peer_confirmed(1, T0);
    assert!(!pb.peer_closed(1), "closed confirmed");
    assert_eq!(pb.connections_needed(), 1 + 2);
    // a's other closes unconfirmed: a needs another connection.
    assert!(pb.peer_closed(3), "closed unconfirmed");
    assert_eq!(pb.connections_needed(), 2 + 2);
    // A peer with no send closes: nothing changes.
    assert!(!pb.peer_closed(99));
    assert_eq!(pb.connections_needed(), 2 + 2);

    // a leaves: its two go, b's two stay.
    assert_eq!(pb.remove(&a.compute_wtxid()), Some(1));
    assert_eq!(pb.connections_needed(), 2);
    assert_eq!(pb.remove(&b.compute_wtxid()), Some(0));
    assert_eq!(pb.connections_needed(), 0);
}

/// A connection opened for a transaction that has since left the queue
/// still gets a transaction when another is waiting, the most urgent of
/// those that need no connection, as Core picks; with the queue empty it
/// gets none.
#[test]
fn a_connection_nothing_needs_takes_the_most_urgent() {
    let mut pb = Queue::new();
    let a = dummy_tx(1, 0);
    pb.add(a.clone());
    for p in 1..=3 {
        pb.pick_tx_for_send(p, &addr(p as u16), T0);
    }
    assert_eq!(pb.connections_needed(), 0);
    assert_eq!(
        pb.pick_tx_for_send(4, &addr(4), T0).unwrap().compute_txid(),
        a.compute_txid()
    );
    pb.remove(&a.compute_wtxid());
    assert!(pb.pick_tx_for_send(5, &addr(5), T0).is_none());
}

/// A stale transaction that is still valid wants one more peer.
#[test]
fn a_stale_transaction_wants_another_connection() {
    let mut pb = Queue::new();
    let a = dummy_tx(1, 0);
    pb.add(a.clone());
    for p in 1..=3 {
        pb.pick_tx_for_send(p, &addr(p as u16), T0);
        pb.peer_confirmed(p, T0);
        pb.peer_closed(p);
    }
    assert_eq!(pb.connections_needed(), 0);
    assert!(
        pb.stale(T0 + 30 * SEC).is_empty(),
        "confirmed within the minute"
    );
    let stale = pb.stale(T0 + 61 * SEC);
    assert_eq!(stale.len(), 1);
    assert!(pb.want_another(&stale[0].compute_wtxid()));
    assert_eq!(pb.connections_needed(), 1);
    assert!(!pb.want_another(&dummy_tx(9, 0).compute_wtxid()));
}

/// The networks: onion when reachable, and IPv4/IPv6 (each when
/// reachable) only once the onion proxy has shown it is Tor. Nothing
/// without onion.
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

/// A retry asks for one more connection only when none is already due: a
/// transaction whose connection closed unconfirmed (and is being
/// replaced) is not given a second one on top.
#[test]
fn a_retry_does_not_stack_on_a_pending_connection() {
    let mut pb = Queue::new();
    let a = dummy_tx(1, 0);
    let wtxid = crate::validation::decode::wtxid(&a);
    pb.add(a.clone());
    // Three still to open: a retry adds none.
    assert!(pb.want_another(&wtxid));
    assert_eq!(pb.connections_needed(), 3);
    for p in 1..=3 {
        pb.pick_tx_for_send(p, &addr(p as u16), T0);
    }
    // All three open: one more.
    assert!(pb.want_another(&wtxid));
    assert_eq!(pb.connections_needed(), 1);
    // That one is still due: no second.
    assert!(pb.want_another(&wtxid));
    assert_eq!(pb.connections_needed(), 1);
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
        pb.add(tx.clone());
    }
    assert!(pb.remove_matching(&[9; 32]).is_empty());
    let by_wtxid = pb.remove_matching(crate::validation::decode::wtxid(&other).as_byte_array());
    assert_eq!(by_wtxid.len(), 1);
    assert_eq!(*by_wtxid[0], other);
    let by_txid = pb.remove_matching(plain.compute_txid().as_byte_array());
    assert_eq!(by_txid.len(), 2);
    assert_eq!(*by_txid[0], plain);
    assert_eq!(*by_txid[1], witnessed);
    assert!(pb.is_empty());
}

/// The queue holds at most its cap: past it a submission is refused and
/// nothing queued is evicted; a resubmission of a queued wtxid is still
/// "already present"; a removal frees a place. Core v32.1's cap test,
/// in small.
#[test]
fn the_queue_is_capped() {
    let mut pb = Queue::new();
    for i in 0..3 {
        assert_eq!(pb.add_capped(dummy_tx(i, 0), 3), AddResult::Added);
    }
    assert_eq!(pb.add_capped(dummy_tx(9, 0), 3), AddResult::QueueFull);
    assert_eq!(pb.len(), 3);
    assert_eq!(pb.add_capped(dummy_tx(0, 0), 3), AddResult::AlreadyPresent);
    pb.remove(&crate::validation::decode::wtxid(&dummy_tx(1, 0)));
    assert_eq!(pb.add_capped(dummy_tx(9, 0), 3), AddResult::Added);
    assert_eq!(
        pb.add(dummy_tx(10, 0)),
        AddResult::Added,
        "the real cap is far off"
    );
}
