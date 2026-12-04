//! `getaddr`, answered as Core answers it (`ProcessMessage`,
//! `CConnman::GetAddresses`): inbound peers only, once per connection, from
//! a sample of the address book cached per listener, with no live peers and
//! none of our own addresses in it.

use super::*;
use crate::net::flow::InFlight;

fn mk_pm() -> (Arc<PeerManager>, tempfile::TempDir) {
    mk_pm_with_proxy(None)
}

fn mk_pm_with_proxy(proxy: Option<String>) -> (Arc<PeerManager>, tempfile::TempDir) {
    use crate::chain::state::AssumeValid;
    use crate::storage::db::InMemoryStore;
    use crate::storage::flatfile::FlatFileManager;
    use crate::validation::script::NoopVerifier;

    let dir = tempfile::TempDir::new().unwrap();
    let store = Box::new(InMemoryStore::new());
    let flat_files = FlatFileManager::new(&dir.path().join("blocks")).unwrap();
    let chain_state = Arc::new(
        ChainState::new(
            store,
            flat_files,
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
    let pm = PeerManager::with_config(
        chain_state,
        mempool,
        fee_estimator,
        shutdown_rx,
        0,
        125,
        DEFAULT_MAX_INBOUND_PER_IP,
        86400,
        proxy,
        None,
        1,
        50_000,
        0,
        None,
    );
    (pm, dir)
}

fn add_peer(pm: &PeerManager, info: PeerInfo) -> mpsc::Receiver<NetworkMessage> {
    let (tx, rx) = mpsc::channel::<NetworkMessage>(64);
    pm.peers.write().insert(
        info.id,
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
    rx
}

fn peer(id: PeerId, addr: SocketAddr, direction: Direction) -> PeerInfo {
    let mut info = PeerInfo::new(id, addr, direction);
    info.state = PeerState::Connected;
    info
}

/// `n` gossiped addresses, each in a /16 of its own.
fn fill_book(pm: &PeerManager, n: usize) {
    let source = IpAddr::from([198, 51, 100, 1]);
    for i in 0..n {
        let a = SocketAddr::from(([1 + (i / 250) as u8, (i % 250) as u8, 9, 9], 8333));
        pm.add_learned_addr_from(a, 9, source);
    }
}

/// The addresses in every addr/addrv2 message waiting on `rx`.
fn answered(rx: &mut mpsc::Receiver<NetworkMessage>) -> Option<Vec<SocketAddr>> {
    let mut got: Option<Vec<SocketAddr>> = None;
    while let Ok(m) = rx.try_recv() {
        match m {
            NetworkMessage::Addr(a) => got
                .get_or_insert_with(Vec::new)
                .extend(a.iter().filter_map(|(_, x)| x.socket_addr().ok())),
            NetworkMessage::AddrV2(a) => {
                got.get_or_insert_with(Vec::new)
                    .extend(a.iter().filter_map(|m| match m.addr {
                        bitcoin::p2p::address::AddrV2::Ipv4(ip) => {
                            Some(SocketAddr::from((ip, m.port)))
                        }
                        bitcoin::p2p::address::AddrV2::Ipv6(ip) => {
                            Some(SocketAddr::from((ip, m.port)))
                        }
                        _ => None,
                    }))
            }
            _ => {}
        }
    }
    got
}

/// An inbound peer gets one answer, a sample of the address book of at most
/// 23% of it, with neither the node's live peers nor its own addresses in
/// it. Asking again on the same connection gets nothing. Perturbation:
/// drop the once-per-connection check and the second request is answered.
#[test]
fn an_inbound_peer_gets_one_sample_of_the_address_book() {
    let (pm, _dir) = mk_pm();
    fill_book(&pm, 200);
    let external = SocketAddr::from(([44, 33, 22, 11], 8333));
    pm.external_addrs.write().push(external);
    let connected = SocketAddr::from(([44, 44, 44, 44], 8333));
    let _c = add_peer(&pm, peer(9, connected, Direction::Outbound));
    let mut rx = add_peer(
        &pm,
        peer(
            1,
            SocketAddr::from(([10, 1, 1, 1], 50000)),
            Direction::Inbound,
        ),
    );

    pm.handle_message(1, NetworkMessage::GetAddr, InFlight::adopt(None));
    let got = answered(&mut rx).expect("an inbound peer is answered");
    assert_eq!(got.len(), 200 * 23 / 100, "23% of the book");
    let book: std::collections::HashSet<PeerAddr> =
        pm.addrman.read().iter().map(|e| e.addr.clone()).collect();
    assert!(
        got.iter().all(|a| book.contains(&PeerAddr::Socket(*a))),
        "only address-book entries"
    );
    assert!(!got.contains(&connected), "no live peer list");
    assert!(!got.contains(&external), "not our own address");

    pm.handle_message(1, NetworkMessage::GetAddr, InFlight::adopt(None));
    assert_eq!(answered(&mut rx), None, "one answer per connection");
}

/// An outbound peer is not answered: Core's defence against a peer that
/// plants addresses in our book and asks for them back.
/// Perturbation: drop the inbound check and this is answered.
#[test]
fn an_outbound_peer_is_not_answered() {
    let (pm, _dir) = mk_pm();
    fill_book(&pm, 50);
    let mut rx = add_peer(
        &pm,
        peer(
            1,
            SocketAddr::from(([198, 51, 100, 7], 8333)),
            Direction::Outbound,
        ),
    );
    pm.handle_message(1, NetworkMessage::GetAddr, InFlight::adopt(None));
    assert_eq!(answered(&mut rx), None);
}

/// Two inbound peers on the same listener get the same cached sample; each
/// other listener (the onion one, another bind) has a cache of its own, and
/// a peer with the `addr` permission a fresh one. Perturbation: key the
/// cache on nothing and the onion peer gets the clearnet sample.
#[test]
fn the_sample_is_cached_per_listener() {
    let (pm, _dir) = mk_pm();
    fill_book(&pm, 400);
    let mut a = add_peer(
        &pm,
        peer(
            1,
            SocketAddr::from(([10, 1, 1, 1], 50000)),
            Direction::Inbound,
        ),
    );
    let mut b = add_peer(
        &pm,
        peer(
            2,
            SocketAddr::from(([10, 1, 1, 2], 50000)),
            Direction::Inbound,
        ),
    );
    let mut onion = peer(
        3,
        SocketAddr::from(([127, 0, 0, 1], 50003)),
        Direction::Inbound,
    );
    onion.direction = Direction::Inbound;
    onion.inbound_onion = true;
    let mut o = add_peer(&pm, onion);
    for id in [1, 2, 3] {
        pm.handle_message(id, NetworkMessage::GetAddr, InFlight::adopt(None));
    }
    let (sa, sb, so) = (
        answered(&mut a).unwrap(),
        answered(&mut b).unwrap(),
        answered(&mut o).unwrap(),
    );
    assert_eq!(sa, sb, "one listener, one cached sample");
    assert_ne!(sa, so, "the onion listener's sample is its own");

    // Two onion binds are two listeners (Core's p2p_getaddr_caching.py).
    let mut onion2 = peer(
        5,
        SocketAddr::from(([127, 0, 0, 1], 50005)),
        Direction::Inbound,
    );
    onion2.inbound_onion = true;
    onion2.bind_addr = Some(SocketAddr::from(([127, 0, 0, 1], 18446)));
    let mut o2 = add_peer(&pm, onion2);
    pm.handle_message(5, NetworkMessage::GetAddr, InFlight::adopt(None));
    assert_ne!(
        answered(&mut o2).unwrap(),
        so,
        "another bind, another sample"
    );

    let mut fresh = peer(
        4,
        SocketAddr::from(([10, 1, 1, 4], 50000)),
        Direction::Inbound,
    );
    fresh.permissions.addr = true;
    let mut f = add_peer(&pm, fresh);
    pm.handle_message(4, NetworkMessage::GetAddr, InFlight::adopt(None));
    assert_ne!(
        answered(&mut f).unwrap(),
        sa,
        "the addr permission skips the cache"
    );
}

/// Our `-externalip` addresses go to an outbound peer on the same IP family
/// at the handshake (Core's `GetLocalAddrForPeer` push), not in `getaddr`.
#[test]
fn externals_are_advertised_to_outbound_peers_on_their_family() {
    let (pm, _dir) = mk_pm();
    let v4 = SocketAddr::from(([44, 33, 22, 11], 8333));
    let v6: SocketAddr = "[2a01:4f8::50]:8333".parse().unwrap();
    pm.external_addrs.write().extend([v4, v6]);
    let _r = add_peer(
        &pm,
        peer(
            1,
            SocketAddr::from(([198, 51, 100, 7], 8333)),
            Direction::Outbound,
        ),
    );
    let Some(NetworkMessage::Addr(a)) = pm.self_advertise_externals(1) else {
        panic!("a legacy addr")
    };
    let got: Vec<SocketAddr> = a.iter().filter_map(|(_, x)| x.socket_addr().ok()).collect();
    assert_eq!(got, vec![v4]);
    let mut onion = peer(
        2,
        SocketAddr::from(([0, 0, 0, 0], 8333)),
        Direction::Outbound,
    );
    onion.onion_host = Some("a".repeat(56) + ".onion");
    let _o = add_peer(&pm, onion);
    assert!(
        pm.self_advertise_externals(2).is_none(),
        "nothing clearnet to an onion peer"
    );
}

/// An `-externalip` address Core calls unroutable is never claimed: not
/// self-advertised, not the version message's sender, not in
/// `localaddresses` (Core's `AddLocal` refuses it). An `fc00::/8` address is
/// left out even under `-cjdnsreachable`: satd cannot encode it as CJDNS.
/// Perturbation: read `external_addrs` unfiltered and the private address
/// goes out.
#[test]
fn an_unroutable_externalip_is_never_advertised() {
    let (pm, _dir) = mk_pm();
    let public = SocketAddr::from(([44, 33, 22, 11], 8333));
    let cjdns: SocketAddr = "[fc32::1]:8333".parse().unwrap();
    pm.set_external_addrs(vec![
        SocketAddr::from(([10, 1, 2, 3], 8333)),
        SocketAddr::from(([127, 0, 0, 1], 8333)),
        SocketAddr::from(([100, 64, 0, 1], 8333)),
        SocketAddr::from(([192, 0, 2, 1], 8333)),
        public,
        cjdns,
    ]);
    let _r = add_peer(
        &pm,
        peer(
            1,
            SocketAddr::from(([198, 51, 100, 7], 8333)),
            Direction::Outbound,
        ),
    );
    let Some(NetworkMessage::Addr(a)) = pm.self_advertise_externals(1) else {
        panic!("a legacy addr")
    };
    let got: Vec<SocketAddr> = a.iter().filter_map(|(_, x)| x.socket_addr().ok()).collect();
    assert_eq!(got, vec![public], "only the routable address is advertised");
    let local: Vec<String> = pm
        .local_addresses()
        .into_iter()
        .map(|(h, _, _)| h)
        .collect();
    assert_eq!(local, vec!["44.33.22.11".to_string()]);

    pm.set_reachable(crate::net::reachable::ReachableNets {
        cjdns: true,
        cjdns_flip: true,
        ..Default::default()
    });
    let local: Vec<String> = pm
        .local_addresses()
        .into_iter()
        .map(|(h, _, _)| h)
        .collect();
    assert_eq!(
        local,
        vec!["44.33.22.11".to_string()],
        "no CJDNS encoding, so no CJDNS self-advertisement"
    );

    pm.set_external_addrs(vec![SocketAddr::from(([10, 1, 2, 3], 8333)), public]);
    let version = pm.build_version_message(
        SocketAddr::from(([198, 51, 100, 7], 8333)),
        ConnType::OutboundFullRelay,
    );
    let dummy = SocketAddr::from(([0, 0, 0, 0], 0));
    assert_eq!(
        version.sender.socket_addr().ok(),
        Some(dummy),
        "addr_from is Core's dummy, never -externalip"
    );
}

/// A block-relay-only link carries no address traffic, so neither our
/// `-externalip` addresses nor our onion go out on one (Core's
/// `SetupAddressRelay`).
#[test]
fn nothing_is_self_advertised_to_a_block_relay_only_peer() {
    let (pm, _dir) = mk_pm();
    pm.external_addrs
        .write()
        .push(SocketAddr::from(([44, 33, 22, 11], 8333)));
    *pm.advertised_onion.write() = Some(PeerAddr::Onion {
        host: "5g72ppm3krkorsfopcm2bi7wlv4ohhs4u4mlseymasn7g7zhdcyjpfid.onion".to_string(),
        port: 8333,
    });
    let mut full = peer(
        1,
        SocketAddr::from(([198, 51, 100, 7], 8333)),
        Direction::Outbound,
    );
    full.wants_addrv2 = true;
    let _f = add_peer(&pm, full);
    let mut blocks_only = peer(
        2,
        SocketAddr::from(([198, 51, 100, 8], 8333)),
        Direction::Outbound,
    );
    blocks_only.wants_addrv2 = true;
    blocks_only.conn_type = ConnType::BlockRelay;
    let _b = add_peer(&pm, blocks_only);
    let mut onion_full = peer(
        3,
        SocketAddr::from(([0, 0, 0, 0], 8333)),
        Direction::Outbound,
    );
    onion_full.wants_addrv2 = true;
    onion_full.onion_host = Some("a".repeat(56) + ".onion");
    let _of = add_peer(&pm, onion_full);
    let mut onion_blocks = peer(
        4,
        SocketAddr::from(([0, 0, 0, 0], 8333)),
        Direction::Outbound,
    );
    onion_blocks.wants_addrv2 = true;
    onion_blocks.onion_host = Some("b".repeat(56) + ".onion");
    onion_blocks.conn_type = ConnType::BlockRelay;
    let _ob = add_peer(&pm, onion_blocks);
    assert!(pm.self_advertise_externals(1).is_some() && pm.self_advertise_addrv2(3).is_some());
    assert!(
        pm.self_advertise_externals(2).is_none(),
        "no -externalip on a block-relay-only link"
    );
    assert!(
        pm.self_advertise_addrv2(4).is_none(),
        "no onion on a block-relay-only link"
    );
}

const OUR_ONION: &str = "5g72ppm3krkorsfopcm2bi7wlv4ohhs4u4mlseymasn7g7zhdcyjpfid.onion";

/// Our onion goes only on a link that keeps our IP from the peer: in on the
/// onion listener, or out through the proxy (to an onion, or to a routable
/// address under `-proxy`). A clearnet peer, in or out, would see it arrive
/// from our IP and could tie the two. Perturbation: drop the
/// `link_hides_our_ip` check and the clearnet peers are told the onion.
#[test]
fn our_onion_goes_only_to_links_that_hide_our_ip() {
    let (pm, _dir) = mk_pm();
    *pm.advertised_onion.write() = Some(PeerAddr::Onion {
        host: OUR_ONION.to_string(),
        port: 8333,
    });
    let addrv2 = |id, addr: SocketAddr, direction| {
        let mut p = peer(id, addr, direction);
        p.wants_addrv2 = true;
        p
    };
    let _out = add_peer(
        &pm,
        addrv2(
            1,
            SocketAddr::from(([198, 51, 100, 7], 8333)),
            Direction::Outbound,
        ),
    );
    let _inb = add_peer(
        &pm,
        addrv2(
            2,
            SocketAddr::from(([198, 51, 100, 8], 50000)),
            Direction::Inbound,
        ),
    );
    let mut via_onion = addrv2(
        3,
        SocketAddr::from(([0, 0, 0, 0], 8333)),
        Direction::Outbound,
    );
    via_onion.onion_host = Some("a".repeat(56) + ".onion");
    let _vo = add_peer(&pm, via_onion);
    let mut in_onion = addrv2(
        4,
        SocketAddr::from(([127, 0, 0, 1], 50001)),
        Direction::Inbound,
    );
    in_onion.inbound_onion = true;
    let _io = add_peer(&pm, in_onion);
    assert!(
        pm.self_advertise_addrv2(1).is_none(),
        "not to a direct outbound clearnet peer"
    );
    assert!(
        pm.self_advertise_addrv2(2).is_none(),
        "not to an inbound clearnet peer"
    );
    assert!(
        pm.self_advertise_addrv2(3).is_some(),
        "to an outbound onion peer"
    );
    assert!(
        pm.self_advertise_addrv2(4).is_some(),
        "to a peer in on the onion listener"
    );

    // Under `-proxy` a routable outbound dial goes through the proxy, so the
    // peer sees the proxy's address, not ours.
    let (proxied, _pdir) = mk_pm_with_proxy(Some("127.0.0.1:9050".to_string()));
    *proxied.advertised_onion.write() = Some(PeerAddr::Onion {
        host: OUR_ONION.to_string(),
        port: 8333,
    });
    let _pout = add_peer(
        &proxied,
        addrv2(
            1,
            SocketAddr::from(([44, 44, 44, 7], 8333)),
            Direction::Outbound,
        ),
    );
    let _pinb = add_peer(
        &proxied,
        addrv2(
            2,
            SocketAddr::from(([44, 44, 44, 8], 50000)),
            Direction::Inbound,
        ),
    );
    let _plan = add_peer(
        &proxied,
        addrv2(
            5,
            SocketAddr::from(([10, 1, 2, 3], 8333)),
            Direction::Outbound,
        ),
    );
    assert!(
        proxied.self_advertise_addrv2(1).is_some(),
        "to an outbound clearnet peer reached through -proxy"
    );
    assert!(
        proxied.self_advertise_addrv2(2).is_none(),
        "an inbound clearnet peer still sees our IP"
    );
    assert!(
        proxied.self_advertise_addrv2(5).is_none(),
        "a private address is dialled directly, not through -proxy"
    );
}

/// A `getaddr` reply never carries one of our own addresses, cached or
/// not: our onion handed out on the clearnet listener, or our
/// `-externalip` on the onion one, would link the two. The cached sample is
/// filtered too, since our onion can be registered, or gossiped back to us,
/// after it was taken. Perturbation: drop the `retain` in `getaddr_reply`
/// and both come back.
#[test]
fn our_own_addresses_never_come_back_in_getaddr() {
    let (pm, _dir) = mk_pm();
    let external = SocketAddr::from(([44, 33, 22, 11], 8333));
    pm.external_addrs.write().push(external);
    pm.set_advertised_onion(OUR_ONION.to_string(), 8333);
    let stranger = SocketAddr::from(([5, 6, 7, 8], 8333));
    let entry = |addr| GetAddrEntry {
        addr,
        time: 1,
        services: ServiceFlags::NETWORK,
    };
    let planted = vec![
        entry(PeerAddr::Socket(stranger)),
        entry(PeerAddr::Onion {
            host: OUR_ONION.to_uppercase(),
            port: 8333,
        }),
        entry(PeerAddr::Socket(SocketAddr::from((
            [44, 33, 22, 11],
            18333,
        )))),
        entry(PeerAddr::Socket(SocketAddr::new(
            IpAddr::V6(std::net::Ipv4Addr::new(44, 33, 22, 11).to_ipv6_mapped()),
            8333,
        ))),
    ];
    for onion in [false, true] {
        let key = GetAddrCacheKey { bind: None, onion };
        pm.addr_response_cache
            .lock()
            .insert(key, (u64::MAX, planted.clone()));
        let got: Vec<PeerAddr> = pm
            .getaddr_reply(key, false)
            .into_iter()
            .map(|e| e.addr)
            .collect();
        assert_eq!(
            got,
            vec![PeerAddr::Socket(stranger)],
            "only the stranger is handed out (onion listener: {onion})"
        );
    }
}

/// Every onion of ours stays out of `getaddr`: one withdrawn while Tor
/// restarts, and an `-externalip` onion the node does not advertise.
/// Perturbation: compare against `advertised_onion` alone and both are
/// handed out.
#[test]
fn withdrawn_and_unadvertised_onions_of_ours_stay_out_of_getaddr() {
    let (pm, _dir) = mk_pm();
    let spare = "b".repeat(56) + ".onion";
    pm.set_advertised_onion(OUR_ONION.to_string(), 8333);
    pm.clear_advertised_onion();
    pm.add_own_onions([spare.clone()]);
    let stranger = SocketAddr::from(([5, 6, 7, 8], 8333));
    let entry = |addr| GetAddrEntry {
        addr,
        time: 1,
        services: ServiceFlags::NETWORK,
    };
    let key = GetAddrCacheKey {
        bind: None,
        onion: false,
    };
    pm.addr_response_cache.lock().insert(
        key,
        (
            u64::MAX,
            vec![
                entry(PeerAddr::Socket(stranger)),
                entry(PeerAddr::Onion {
                    host: OUR_ONION.to_string(),
                    port: 8333,
                }),
                entry(PeerAddr::Onion {
                    host: spare.to_uppercase(),
                    port: 9999,
                }),
            ],
        ),
    );
    let got: Vec<PeerAddr> = pm
        .getaddr_reply(key, false)
        .into_iter()
        .map(|e| e.addr)
        .collect();
    assert_eq!(got, vec![PeerAddr::Socket(stranger)]);
}

/// A link that hides our IP is told our onion and not our `-externalip`:
/// both on one link would tie them together. With no onion to announce, a
/// peer reached through `-proxy` still learns `-externalip`. A direct
/// clearnet peer gets `-externalip` either way. Perturbation: drop the
/// `hidden` clause and the proxied peer is sent both.
#[test]
fn a_link_that_hides_our_ip_never_gets_both_our_onion_and_our_ip() {
    let (pm, _dir) = mk_pm_with_proxy(Some("127.0.0.1:9050".to_string()));
    pm.external_addrs
        .write()
        .push(SocketAddr::from(([44, 33, 22, 11], 8333)));
    let mut proxied = peer(
        1,
        SocketAddr::from(([44, 44, 44, 7], 8333)),
        Direction::Outbound,
    );
    proxied.wants_addrv2 = true;
    let _p = add_peer(&pm, proxied);
    let _d = add_peer(
        &pm,
        peer(
            2,
            SocketAddr::from(([10, 1, 2, 3], 8333)),
            Direction::Outbound,
        ),
    );
    assert!(
        pm.self_advertise_externals(1).is_some(),
        "no onion yet: the proxied peer learns -externalip"
    );

    pm.set_advertised_onion(OUR_ONION.to_string(), 8333);
    assert!(
        pm.self_advertise_addrv2(1).is_some(),
        "the proxied peer is told the onion"
    );
    assert!(
        pm.self_advertise_externals(1).is_none(),
        "and so not our IP"
    );
    assert!(
        pm.self_advertise_addrv2(2).is_none(),
        "a direct peer is not told the onion"
    );
    assert!(
        pm.self_advertise_externals(2).is_some(),
        "but still learns -externalip"
    );
}

/// Both self-advertisements follow the one read of our onion the handshake
/// took, not the live value: an onion registered after that read cannot
/// reach a link that has just been told `-externalip`. Perturbation: read
/// `advertised_onion` afresh in `self_advertise_addrv2_given` and the link
/// gets the onion too.
#[test]
fn both_self_advertisements_follow_the_handshakes_one_read_of_our_onion() {
    let (pm, _dir) = mk_pm_with_proxy(Some("127.0.0.1:9050".to_string()));
    pm.external_addrs
        .write()
        .push(SocketAddr::from(([44, 33, 22, 11], 8333)));
    let mut proxied = peer(
        1,
        SocketAddr::from(([44, 44, 44, 7], 8333)),
        Direction::Outbound,
    );
    proxied.wants_addrv2 = true;
    let _p = add_peer(&pm, proxied);
    let read_at_handshake: Option<PeerAddr> = None;
    pm.set_advertised_onion(OUR_ONION.to_string(), 8333);
    assert!(
        pm.self_advertise_externals_given(1, read_at_handshake.as_ref())
            .is_some()
    );
    assert!(
        pm.self_advertise_addrv2_given(1, read_at_handshake)
            .is_none(),
        "not both on one hidden link"
    );
}

/// An outbound peer whose `version` says it sees us at `seen`.
fn reporting_peer(pm: &PeerManager, id: PeerId, addr: SocketAddr, seen: SocketAddr) -> PeerInfo {
    let mut info = peer(id, addr, Direction::Outbound);
    info.version = Some(pm.build_version_message(seen, ConnType::OutboundFullRelay));
    info
}

/// `-discover` announces, to an outbound peer, the address that peer
/// reports seeing us at, with our listen port rather than the port it saw
/// (Core's `GetLocalAddrForPeer`), and the address joins our own, so
/// `getaddr` never hands it out. The peer chose that IP, so it is ours at
/// our listen port only: another node at the IP stays in the reply. Off,
/// nothing is announced. Perturbation: drop the `discover` check and the
/// first assertion fails; drop the `discovered` insert and the `getaddr`
/// one does, and so does matching the IP alone; keep the set when turned
/// off and the last one does. Not listening, nothing is announced.
#[test]
fn discover_announces_the_address_an_outbound_peer_sees_us_at() {
    let (pm, _dir) = mk_pm();
    let seen = SocketAddr::from(([81, 2, 3, 4], 51234));
    let _r = add_peer(
        &pm,
        reporting_peer(&pm, 1, SocketAddr::from(([44, 1, 1, 1], 8333)), seen),
    );
    pm.set_listen_port(Some(18444));
    assert!(pm.self_advertise_externals(1).is_none(), "off by default");

    pm.set_discover(true);
    let Some(NetworkMessage::Addr(a)) = pm.self_advertise_externals(1) else {
        panic!("a legacy addr")
    };
    let got: Vec<SocketAddr> = a.iter().filter_map(|(_, x)| x.socket_addr().ok()).collect();
    assert_eq!(got, vec![SocketAddr::from(([81, 2, 3, 4], 18444))]);

    let key = GetAddrCacheKey {
        bind: None,
        onion: true,
    };
    let entry = |addr| GetAddrEntry {
        addr,
        time: 1,
        services: ServiceFlags::NETWORK,
    };
    let stranger = PeerAddr::Socket(SocketAddr::from(([5, 6, 7, 8], 8333)));
    let same_ip = PeerAddr::Socket(SocketAddr::from(([81, 2, 3, 4], 8333)));
    let ours = PeerAddr::Socket(SocketAddr::from(([81, 2, 3, 4], 18444)));
    pm.addr_response_cache.lock().insert(
        key,
        (
            u64::MAX,
            vec![entry(stranger.clone()), entry(same_ip.clone()), entry(ours)],
        ),
    );
    let got: Vec<PeerAddr> = pm
        .getaddr_reply(key, false)
        .into_iter()
        .map(|e| e.addr)
        .collect();
    assert_eq!(
        got,
        vec![stranger, same_ip],
        "the discovered address is ours and stays out of getaddr; its IP at another port is not"
    );

    pm.set_discover(false);
    assert!(pm.self_advertise_externals(1).is_none(), "turned off again");
    assert!(
        pm.discovered.read().is_empty(),
        "turning it off forgets what it announced"
    );

    pm.set_discover(true);
    pm.set_listen_port(None);
    assert!(
        pm.self_advertise_externals(1).is_none(),
        "a node that does not listen announces nothing"
    );
}

/// A report is the peer's word, so the addresses kept as ours are the
/// latest [`MAX_DISCOVERED_IPS`]: peers each claiming another IP cannot
/// grow the set. Perturbation: drop the cap and it grows past it.
#[test]
fn discovered_addresses_are_bounded() {
    let (pm, _dir) = mk_pm();
    pm.set_listen_port(Some(18444));
    pm.set_discover(true);
    let n = MAX_DISCOVERED_IPS as u8 + 3;
    for i in 0..n {
        let seen = SocketAddr::from(([81, 2, 3, i + 1], 51234));
        let id = PeerId::from(i + 1);
        let _r = add_peer(
            &pm,
            reporting_peer(&pm, id, SocketAddr::from(([44, 1, 2, i + 1], 8333)), seen),
        );
        assert!(pm.self_advertise_externals(id).is_some());
    }
    let kept: Vec<SocketAddr> = pm.discovered.read().iter().copied().collect();
    assert_eq!(kept.len(), MAX_DISCOVERED_IPS);
    assert_eq!(
        kept.last(),
        Some(&SocketAddr::from(([81, 2, 3, n], 18444))),
        "the latest is kept"
    );
    assert!(pm.is_own_address(&PeerAddr::Socket(SocketAddr::from(([81, 2, 3, n], 18444)))));
    assert!(
        !pm.is_own_address(&PeerAddr::Socket(SocketAddr::from(([81, 2, 3, 1], 18444)))),
        "the oldest is dropped"
    );
}

/// A report is used only where Core's `IsPeerAddrLocalGood` would, and
/// never on a link through the proxy, whose peer sees the proxy's exit;
/// `-externalip` on the family wins over it. Perturbation: drop the
/// `link_hides_our_ip` check and the proxied peer is told the report.
#[test]
fn discover_skips_hidden_links_bad_reports_and_yields_to_externalip() {
    let seen = SocketAddr::from(([81, 2, 3, 4], 51234));
    let (proxied, _d) = mk_pm_with_proxy(Some("127.0.0.1:9050".to_string()));
    proxied.set_listen_port(Some(18444));
    proxied.set_discover(true);
    let _p = add_peer(
        &proxied,
        reporting_peer(&proxied, 1, SocketAddr::from(([44, 1, 1, 2], 8333)), seen),
    );
    assert!(
        proxied.self_advertise_externals(1).is_none(),
        "a proxied peer sees the exit, not us"
    );

    let (pm, _dir) = mk_pm();
    pm.set_listen_port(Some(18444));
    pm.set_discover(true);
    let public = SocketAddr::from(([44, 1, 1, 3], 8333));
    let _a = add_peer(
        &pm,
        reporting_peer(&pm, 1, public, SocketAddr::from(([10, 0, 0, 5], 51234))),
    );
    let _b = add_peer(
        &pm,
        reporting_peer(&pm, 2, SocketAddr::from(([192, 168, 1, 5], 8333)), seen),
    );
    let _c = add_peer(
        &pm,
        reporting_peer(&pm, 3, public, "[2a01:4f8::1]:51234".parse().unwrap()),
    );
    let mut onion = reporting_peer(&pm, 4, SocketAddr::from(([127, 0, 0, 1], 8333)), seen);
    onion.direction = Direction::Inbound;
    onion.inbound_onion = true;
    let _d = add_peer(&pm, onion);
    assert!(
        pm.self_advertise_externals(1).is_none(),
        "an unroutable report"
    );
    assert!(
        pm.self_advertise_externals(2).is_none(),
        "an unroutable peer"
    );
    assert!(
        pm.self_advertise_externals(3).is_none(),
        "a report on the other family"
    );
    assert!(
        pm.self_advertise_externals(4).is_none(),
        "an inbound onion link"
    );

    let external = SocketAddr::from(([44, 33, 22, 11], 8333));
    pm.set_external_addrs(vec![external]);
    let _e = add_peer(&pm, reporting_peer(&pm, 5, public, seen));
    let Some(NetworkMessage::Addr(a)) = pm.self_advertise_externals(5) else {
        panic!("a legacy addr")
    };
    let got: Vec<SocketAddr> = a.iter().filter_map(|(_, x)| x.socket_addr().ok()).collect();
    assert_eq!(got, vec![external], "-externalip wins over the report");
}

/// An `addr` message entry from inbound peer `id` at `peer_ip`, dated
/// `time`, with the addr permission so the rate limit stays out of the way.
fn gossip(pm: &PeerManager, id: PeerId, peer_ip: [u8; 4], entries: &[(u32, SocketAddr)]) {
    use bitcoin::p2p::{Address, ServiceFlags};
    if !pm.peers.read().contains_key(&id) {
        let mut info = peer(id, SocketAddr::from((peer_ip, 50000)), Direction::Inbound);
        info.permissions.addr = true;
        std::mem::forget(add_peer(pm, info));
    }
    let msg = NetworkMessage::Addr(
        entries
            .iter()
            .map(|(t, a)| {
                (
                    *t,
                    Address::new(a, ServiceFlags::NETWORK | ServiceFlags::WITNESS),
                )
            })
            .collect(),
    );
    pm.handle_message(id, msg, InFlight::adopt(None));
}

fn book_seen(pm: &PeerManager, a: SocketAddr) -> u64 {
    pm.addrman
        .read()
        .get(&PeerAddr::Socket(a))
        .expect("in the book")
        .last_seen
}

/// #1421: an address is dated by the time its `addr` entry gave it, less
/// Core's two-hour penalty for one heard of from another peer; a time in
/// the future, or before 1973, reads as five days ago; a self-announcement
/// takes no penalty. Perturbation: date entries `now` again and the
/// three-day-old address reads as just seen.
#[test]
fn a_gossiped_address_keeps_the_time_the_message_gave_it() {
    const H: u64 = 60 * 60;
    const D: u64 = 24 * H;
    let (pm, _dir) = mk_pm();
    let now = now_unix_secs();
    let old = SocketAddr::from(([1, 2, 3, 4], 8333));
    let future = SocketAddr::from(([1, 3, 3, 4], 8333));
    let ancient = SocketAddr::from(([1, 4, 3, 4], 8333));
    let own = SocketAddr::from(([1, 5, 3, 4], 8333));
    gossip(
        &pm,
        1,
        [9, 9, 9, 9],
        &[
            ((now - 3 * D) as u32, old),
            ((now + 20 * 60) as u32, future),
            (99_999_999, ancient),
        ],
    );
    gossip(&pm, 2, [1, 5, 3, 4], &[((now - 3 * D) as u32, own)]);
    let near = |got: u64, want: u64| got.abs_diff(want) <= 5;
    assert!(near(book_seen(&pm, old), now - 3 * D - 2 * H));
    assert!(near(book_seen(&pm, future), now - 5 * D - 2 * H));
    assert!(near(book_seen(&pm, ancient), now - 5 * D - 2 * H));
    assert!(near(book_seen(&pm, own), now - 3 * D));
}

/// #1421: a known address's time moves forward only once an announcement
/// is past the update interval, an hour for an address seen in the last
/// day and a day otherwise, and never back. Perturbation: always take the
/// newer time and the half-hour step moves it.
#[test]
fn a_known_address_is_refreshed_only_past_the_update_interval() {
    const H: u64 = 60 * 60;
    const D: u64 = 24 * H;
    let (pm, _dir) = mk_pm();
    let now = now_unix_secs();
    let a = SocketAddr::from(([1, 2, 3, 4], 8333));
    // Self-announced, so no penalty muddies the arithmetic.
    let src = [1, 2, 3, 4];
    gossip(&pm, 1, src, &[((now - 2 * H) as u32, a)]);
    assert_eq!(book_seen(&pm, a), now - 2 * H);
    // Half an hour newer, online: inside the one-hour interval.
    gossip(&pm, 1, src, &[((now - 90 * 60) as u32, a)]);
    assert_eq!(book_seen(&pm, a), now - 2 * H);
    // Older: never back.
    gossip(&pm, 1, src, &[((now - 5 * H) as u32, a)]);
    assert_eq!(book_seen(&pm, a), now - 2 * H);
    // Past the interval: moves.
    gossip(&pm, 1, src, &[(now as u32, a)]);
    assert_eq!(book_seen(&pm, a), now);

    // Offline (announced over a day ago): a day's interval.
    let b = SocketAddr::from(([1, 7, 3, 4], 8333));
    let src_b = [1, 7, 3, 4];
    gossip(&pm, 3, src_b, &[((now - 10 * D) as u32, b)]);
    gossip(&pm, 3, src_b, &[((now - 9 * D - 2 * H) as u32, b)]);
    assert_eq!(book_seen(&pm, b), now - 10 * D);
    gossip(&pm, 3, src_b, &[((now - 8 * D) as u32, b)]);
    assert_eq!(book_seen(&pm, b), now - 8 * D);
}

/// A gossiped IPv4-mapped IPv6 address is the IPv4 address, one book entry
/// per host, as Core's `CNetAddr` holds it. rust-bitcoin reads a legacy
/// `addr` entry so already; an `addrv2` `IPv6` entry it does not.
/// Perturbation: drop the normalization and the mapped form gets an entry
/// of its own.
#[test]
fn a_gossiped_mapped_address_is_its_ipv4_address() {
    use bitcoin::p2p::address::{AddrV2, AddrV2Message};
    let (pm, _dir) = mk_pm();
    gossip(&pm, 1, [9, 9, 9, 9], &[]);
    let v4 = std::net::Ipv4Addr::new(1, 2, 3, 4);
    let msg = NetworkMessage::AddrV2(vec![AddrV2Message {
        time: now_unix_secs() as u32,
        services: bitcoin::p2p::ServiceFlags::NETWORK,
        addr: AddrV2::Ipv6(v4.to_ipv6_mapped()),
        port: 8333,
    }]);
    pm.handle_message(1, msg, InFlight::adopt(None));
    let book = pm.addrman.read();
    assert!(
        book.get(&PeerAddr::Socket(SocketAddr::from((v4, 8333))))
            .is_some()
    );
    let mapped = SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), 8333);
    assert!(book.get(&PeerAddr::Socket(mapped)).is_none());
}
