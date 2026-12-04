//! Address relay, as Core's `ProcessAddrs` / `RelayAddress` /
//! `MaybeSendAddr` do it (#1423): a fresh, routable address from an
//! unsolicited `addr` of at most ten entries is passed on to other peers,
//! never back to the one that sent it.

use super::*;
use crate::net::flow::InFlight;

fn mk_pm() -> (Arc<PeerManager>, tempfile::TempDir) {
    use crate::chain::state::AssumeValid;
    use crate::storage::db::InMemoryStore;
    use crate::storage::flatfile::FlatFileManager;
    use crate::validation::script::NoopVerifier;

    let dir = tempfile::TempDir::new().unwrap();
    let chain_state = Arc::new(
        ChainState::new(
            Box::new(InMemoryStore::new()),
            FlatFileManager::new(&dir.path().join("blocks")).unwrap(),
            Chain::Regtest,
            Box::new(NoopVerifier),
            AssumeValid::Disabled,
            450,
            4,
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap(),
    );
    let mempool = Arc::new(Mempool::new(1_000_000, 0));
    let fee_estimator = Arc::new(FeeEstimator::new());
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let pm = PeerManager::new(chain_state, mempool, fee_estimator, shutdown_rx);
    (pm, dir)
}

/// A connected inbound peer with address relay set up, exempt from the
/// address rate limit.
fn add_peer(pm: &PeerManager, id: PeerId) -> mpsc::Receiver<NetworkMessage> {
    let mut info = PeerInfo::new(
        id,
        SocketAddr::from(([9, 9, 9, id as u8], 50000)),
        Direction::Inbound,
    );
    info.state = PeerState::Connected;
    info.permissions.addr = true;
    let (tx, rx) = mpsc::channel::<NetworkMessage>(64);
    pm.peers.write().insert(
        id,
        PeerHandle {
            info,
            msg_tx: tx.into(),
            disconnect: Arc::new(tokio::sync::Notify::new()),
            flow: Arc::new(crate::net::flow::PeerFlow::new()),
            last_getheaders_sent: None,
            header_sync: Default::default(),
            last_mempool_served: None,
            tx_relay: Default::default(),
            fee_filter_sent: None,
            stats: PeerStats::new(NetTotals::new()),
        },
    );
    assert!(pm.setup_address_relay(id));
    rx
}

fn addr_msg(entries: &[(u32, SocketAddr)]) -> NetworkMessage {
    NetworkMessage::Addr(
        entries
            .iter()
            .map(|(t, a)| {
                (
                    *t,
                    Address::new(a, ServiceFlags::NETWORK | ServiceFlags::WITNESS),
                )
            })
            .collect(),
    )
}

/// Every peer's relay timer made due, and the queues flushed.
fn flush(pm: &PeerManager) {
    for h in pm.peers.write().values_mut() {
        h.info.addr_relay.make_due();
    }
    pm.send_addrs();
}

/// The addresses relayed to a peer.
fn relayed(rx: &mut mpsc::Receiver<NetworkMessage>) -> Vec<SocketAddr> {
    let mut got = Vec::new();
    while let Ok(m) = rx.try_recv() {
        match m {
            NetworkMessage::Addr(a) => {
                got.extend(a.iter().filter_map(|(_, x)| x.socket_addr().ok()))
            }
            NetworkMessage::AddrV2(a) => got.extend(a.iter().filter_map(|m| m.socket_addr().ok())),
            _ => {}
        }
    }
    got
}

fn now32() -> u32 {
    now_unix_secs() as u32
}

/// A fresh self-announcement reaches the other peers (two, as the address
/// is on a reachable network), and not the peer that sent it. Perturbation:
/// drop the `maybe_relay_address` call and nothing is relayed.
#[test]
fn a_fresh_unsolicited_address_is_relayed_to_others_not_back() {
    let (pm, _dir) = mk_pm();
    let mut a = add_peer(&pm, 1);
    let mut b = add_peer(&pm, 2);
    let mut c = add_peer(&pm, 3);
    let announced = SocketAddr::from(([1, 2, 3, 4], 8333));
    pm.handle_message(1, addr_msg(&[(now32(), announced)]), InFlight::adopt(None));
    flush(&pm);
    assert_eq!(relayed(&mut b), vec![announced]);
    assert_eq!(relayed(&mut c), vec![announced]);
    assert!(relayed(&mut a).is_empty(), "never back to its sender");

    // B announcing it again does not echo it to C, which has it, or to A,
    // which sent it.
    pm.handle_message(2, addr_msg(&[(now32(), announced)]), InFlight::adopt(None));
    flush(&pm);
    assert!(relayed(&mut a).is_empty());
    assert!(relayed(&mut c).is_empty());
}

/// An address dated more than ten minutes ago, an unroutable one, one in a
/// message of more than ten, and one in the answer to our `getaddr` are not
/// relayed. Perturbation: drop the size test and the eleven are relayed.
#[test]
fn stale_unroutable_bulk_and_solicited_addresses_are_not_relayed() {
    let (pm, _dir) = mk_pm();
    let _a = add_peer(&pm, 1);
    let mut b = add_peer(&pm, 2);

    let stale = SocketAddr::from(([1, 2, 3, 4], 8333));
    pm.handle_message(
        1,
        addr_msg(&[(now32() - 11 * 60, stale)]),
        InFlight::adopt(None),
    );
    let private = SocketAddr::from(([10, 2, 3, 4], 8333));
    pm.handle_message(1, addr_msg(&[(now32(), private)]), InFlight::adopt(None));
    let eleven: Vec<(u32, SocketAddr)> = (0..11)
        .map(|i| (now32(), SocketAddr::from(([1, 3, i, 4], 8333))))
        .collect();
    pm.handle_message(1, addr_msg(&eleven), InFlight::adopt(None));
    flush(&pm);
    assert!(relayed(&mut b).is_empty());

    // A `getaddr` outstanding: its answer is not relayed, and a later
    // unsolicited one is.
    pm.note_getaddr_sent(1);
    let solicited = SocketAddr::from(([1, 4, 3, 4], 8333));
    pm.handle_message(1, addr_msg(&[(now32(), solicited)]), InFlight::adopt(None));
    flush(&pm);
    assert!(relayed(&mut b).is_empty(), "the answer to our getaddr");
    let later = SocketAddr::from(([1, 5, 3, 4], 8333));
    pm.handle_message(1, addr_msg(&[(now32(), later)]), InFlight::adopt(None));
    flush(&pm);
    assert_eq!(relayed(&mut b), vec![later]);
}

/// An address goes only to peers that relay addresses: nothing is queued
/// for a block-relay-only link. And it waits for the peer's timer.
/// Perturbation: drop the `addr_relay_enabled` test from the candidates and
/// the address is queued for the block-relay link.
#[test]
fn relay_waits_for_the_timer_and_skips_block_relay_links() {
    let (pm, _dir) = mk_pm();
    let _a = add_peer(&pm, 1);
    let mut b = add_peer(&pm, 2);
    let mut blocks_only = add_peer(&pm, 3);
    {
        let mut peers = pm.peers.write();
        let h = peers.get_mut(&3).unwrap();
        h.info.addr_relay_enabled = false;
    }
    let announced = SocketAddr::from(([1, 2, 3, 4], 8333));
    pm.handle_message(1, addr_msg(&[(now32(), announced)]), InFlight::adopt(None));
    assert_eq!(pm.peers.read()[&3].info.addr_relay.queued(), 0);
    // The first look at the timer only schedules it.
    pm.send_addrs();
    assert!(relayed(&mut b).is_empty(), "not before the timer");
    flush(&pm);
    assert_eq!(relayed(&mut b), vec![announced]);
    assert!(relayed(&mut blocks_only).is_empty());
}

/// An address without `NODE_NETWORK` or `NODE_NETWORK_LIMITED` is not
/// relayed (Core's `MayHaveUsefulAddressDB` test in `ProcessAddrs`), and a
/// discouraged onion is not relayed even by a node that cannot reach onions.
/// Perturbation: drop either test from `maybe_relay_address` and its half
/// fails.
#[test]
fn useless_and_discouraged_addresses_are_not_relayed() {
    use bitcoin::p2p::address::{AddrV2, AddrV2Message};
    let (pm, _dir) = mk_pm();
    let _a = add_peer(&pm, 1);
    let mut b = add_peer(&pm, 2);
    pm.peers.write().get_mut(&2).unwrap().info.wants_addrv2 = true;

    let useless = SocketAddr::from(([1, 2, 3, 4], 8333));
    pm.handle_message(
        1,
        NetworkMessage::Addr(vec![(
            now32(),
            Address::new(&useless, ServiceFlags::WITNESS),
        )]),
        InFlight::adopt(None),
    );
    flush(&pm);
    assert!(relayed(&mut b).is_empty(), "no useful services");

    let key = [7u8; 32];
    let host = crate::net::peer::torv3_to_onion_host(&key);
    pm.discouraged
        .write()
        .insert(crate::net::ban::DiscourageKey::Onion(host));
    let onion = |key: [u8; 32]| {
        NetworkMessage::AddrV2(vec![AddrV2Message {
            time: now32(),
            services: ServiceFlags::NETWORK,
            addr: AddrV2::TorV3(key),
            port: 8333,
        }])
    };
    pm.handle_message(1, onion(key), InFlight::adopt(None));
    flush(&pm);
    let got = |rx: &mut mpsc::Receiver<NetworkMessage>| -> usize {
        let mut n = 0;
        while let Ok(m) = rx.try_recv() {
            if let NetworkMessage::AddrV2(a) = m {
                n += a.len();
            }
        }
        n
    };
    assert_eq!(got(&mut b), 0, "a discouraged onion");
    // The must-relay half: another onion goes.
    pm.handle_message(1, onion([8u8; 32]), InFlight::adopt(None));
    flush(&pm);
    assert_eq!(got(&mut b), 1, "an onion that is not discouraged");
}

/// What we send a peer in our own `addr` / `addrv2` is known to it, so our
/// self-advertisement coming back as gossip is not relayed to it again.
/// Perturbation: make `note_addrs_known` do nothing and it is.
#[test]
fn our_own_advertisement_is_not_relayed_back_to_a_peer_we_told() {
    let (pm, _dir) = mk_pm();
    let _a = add_peer(&pm, 1);
    let mut b = add_peer(&pm, 2);
    let ours = SocketAddr::from(([1, 2, 3, 4], 8333));
    pm.note_addrs_known(2, &addr_msg(&[(now32(), ours)]));
    pm.handle_message(1, addr_msg(&[(now32(), ours)]), InFlight::adopt(None));
    flush(&pm);
    assert!(relayed(&mut b).is_empty());
}
