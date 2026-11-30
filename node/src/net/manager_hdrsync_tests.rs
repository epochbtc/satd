//! Header sync continuation: after a full `headers` batch, the next
//! `getheaders` to that peer starts from the last header it sent, as Core's
//! `ProcessHeadersMessage` does (`MaybeSendGetHeaders(pfrom,
//! GetLocator(pindexLast))`), whether or not the batch held new headers.

use super::*;

fn mk_pm() -> (Arc<PeerManager>, tempfile::TempDir) {
    use crate::chain::state::AssumeValid;
    use crate::storage::db::InMemoryStore;
    use crate::storage::flatfile::FlatFileManager;
    use crate::validation::script::NoopVerifier;

    let dir = tempfile::TempDir::new().unwrap();
    let flat_files = FlatFileManager::new(&dir.path().join("blocks")).unwrap();
    let chain_state = Arc::new(
        ChainState::new(
            Box::new(InMemoryStore::new()),
            flat_files,
            Network::Regtest,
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
    let pm = PeerManager::new(
        chain_state,
        mempool,
        fee_estimator,
        Network::Regtest,
        shutdown_rx,
    );
    (pm, dir)
}

fn add_peer(pm: &PeerManager, id: PeerId) -> mpsc::Receiver<NetworkMessage> {
    let addr = SocketAddr::from(([10, 63, 0, id as u8], 8333));
    let mut info = PeerInfo::new(id, addr, Direction::Outbound);
    info.state = PeerState::Connected;
    info.services = ServiceFlags::NETWORK | ServiceFlags::WITNESS;
    info.best_height = 3000;
    let (tx, rx) = mpsc::channel::<NetworkMessage>(4096);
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
    rx
}

fn drain(rx: &mut mpsc::Receiver<NetworkMessage>) -> Vec<NetworkMessage> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

/// `n` regtest headers on top of genesis, timestamps from `time_base`.
fn header_chain(n: u32, time_base: u32) -> Vec<bitcoin::block::Header> {
    let mut parent = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
    (1..=n)
        .map(|i| {
            let mut block = bitcoin::Block {
                header: bitcoin::block::Header {
                    version: bitcoin::block::Version::from_consensus(0x2000_0000),
                    prev_blockhash: parent,
                    merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                    time: time_base + i,
                    bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff),
                    nonce: 0,
                },
                txdata: Vec::new(),
            };
            crate::chain::state::tests::grind_test_pow(&mut block);
            parent = block.block_hash();
            block.header
        })
        .collect()
}

/// A peer whose active chain is `chain` answers a locator the way Core's
/// `ProcessGetHeaders` does: from the first locator hash on its chain (or
/// genesis), the next 2000 headers.
fn serve(
    chain: &[bitcoin::block::Header],
    locator: &[bitcoin::BlockHash],
) -> Vec<bitcoin::block::Header> {
    let genesis = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
    let fork_height = locator
        .iter()
        .find_map(|h| {
            if *h == genesis {
                return Some(0);
            }
            chain
                .iter()
                .position(|hdr| hdr.block_hash() == *h)
                .map(|i| i + 1)
        })
        .unwrap_or(0);
    chain[fork_height..chain.len().min(fork_height + 2000)].to_vec()
}

/// The node first learns a 2100-header branch from one peer. A second peer
/// is on a 3000-header chain that forks at genesis, so its first 2000
/// headers carry less work than the branch the node already has and do not
/// move the height rows. A locator built from those rows leads the second
/// peer back to genesis and the same 2000 headers on every request, and
/// header sync could not continue past the competing branch. Continuing
/// from the peer's last header reaches its tip.
#[test]
fn full_headers_batch_continues_from_the_peers_last_header() {
    let (pm, _dir) = mk_pm();
    let branch = header_chain(2100, 1_600_000_000);
    let chain = header_chain(3000, 1_500_000_000);

    let mut branch_rx = add_peer(&pm, 1);
    pm.handle_headers(1, branch[..2000].to_vec());
    pm.handle_headers(1, branch[2000..].to_vec());
    assert_eq!(
        pm.chain_state.best_header_hash(),
        branch.last().unwrap().block_hash()
    );
    drain(&mut branch_rx);

    let mut rx = add_peer(&pm, 2);
    let mut request = match sync::make_getheaders(&pm.chain_state) {
        NetworkMessage::GetHeaders(gh) => Some(gh),
        _ => unreachable!(),
    };
    let mut rounds = 0;
    while let Some(gh) = request.take() {
        rounds += 1;
        assert!(rounds <= 10, "header sync did not converge");
        let reply = serve(&chain, &gh.locator_hashes);
        if reply.is_empty() {
            break;
        }
        pm.handle_headers(2, reply);
        request = drain(&mut rx).into_iter().rev().find_map(|m| match m {
            NetworkMessage::GetHeaders(gh) => Some(gh),
            _ => None,
        });
    }
    drain(&mut branch_rx);

    assert_eq!(
        pm.chain_state.best_header_hash(),
        chain.last().unwrap().block_hash(),
        "the second peer's chain has the most work; header sync must reach its tip"
    );
}

/// A full batch the node already has still asks that peer for what follows
/// it, from its last header. Core continues on a full batch whether or not it
/// held anything new.
#[test]
fn full_batch_of_known_headers_still_asks_for_the_next() {
    let (pm, _dir) = mk_pm();
    let chain = header_chain(2000, 1_500_000_000);
    let _rx1 = add_peer(&pm, 1);
    pm.handle_headers(1, chain.clone());

    let mut rx = add_peer(&pm, 2);
    pm.handle_headers(2, chain.clone());
    let asked: Vec<_> = drain(&mut rx)
        .into_iter()
        .filter_map(|m| match m {
            NetworkMessage::GetHeaders(gh) => Some(gh),
            _ => None,
        })
        .collect();
    assert_eq!(
        asked.len(),
        1,
        "one getheaders to the peer that sent the full batch"
    );
    assert_eq!(
        asked[0].locator_hashes[0],
        chain.last().unwrap().block_hash()
    );

    // A short batch is the end of the peer's chain: no follow-up.
    pm.handle_headers(2, chain[..10].to_vec());
    assert!(
        !drain(&mut rx)
            .iter()
            .any(|m| matches!(m, NetworkMessage::GetHeaders(_))),
        "a batch under 2000 headers ends the exchange"
    );
}

/// On the height rows the branch locator is the ordinary one. Off them it
/// starts with the branch's own blocks, spaced as Core spaces them, and
/// still ends at genesis.
#[test]
fn branch_locator_follows_the_branch_then_the_rows() {
    let (pm, _dir) = mk_pm();
    let cs = &pm.chain_state;
    let rows = header_chain(300, 1_500_000_000);
    let side = header_chain(200, 1_600_000_000);
    assert_eq!(cs.accept_headers(&rows).0, 300);
    assert_eq!(cs.accept_headers(&side).0, 200);

    let tip = rows.last().unwrap().block_hash();
    assert_eq!(
        sync::build_locator_for_branch(cs, tip).unwrap(),
        sync::build_locator(cs)
    );

    let locator = sync::build_locator_for_branch(cs, side.last().unwrap().block_hash()).unwrap();
    let height_of = |h: &bitcoin::BlockHash| {
        side.iter()
            .position(|s| s.block_hash() == *h)
            .map(|i| i as u32 + 1)
    };
    let heights: Vec<u32> = locator.iter().filter_map(height_of).collect();
    assert_eq!(
        heights[..11],
        [200, 199, 198, 197, 196, 195, 194, 193, 192, 191, 189]
    );
    assert_eq!(
        heights.len(),
        locator.len() - 1,
        "every entry but genesis is on the branch"
    );
    assert_eq!(
        *locator.last().unwrap(),
        bitcoin::constants::genesis_block(Network::Regtest).block_hash()
    );
    assert!(sync::build_locator_for_branch(cs, bitcoin::BlockHash::all_zeros()).is_none());
}

/// A full batch of new headers asks only the peer that sent it for more.
/// Asking three other peers too, on every batch, started three more request
/// chains per batch, each fetching the same headers to the tip: 5.6 GB of
/// `headers` for a 78 MB mainnet header chain (#1229).
#[test]
fn a_full_batch_asks_only_its_own_peer_for_more() {
    let (pm, _dir) = mk_pm();
    let chain = header_chain(2000, 1_500_000_000);
    let mut rx1 = add_peer(&pm, 1);
    let mut others: Vec<_> = (2..=4).map(|id| add_peer(&pm, id)).collect();

    pm.handle_headers(1, chain.clone());
    assert_eq!(
        pm.chain_state.headers_tip_height(),
        2000,
        "the batch was new"
    );

    let asked = drain(&mut rx1)
        .iter()
        .filter(|m| matches!(m, NetworkMessage::GetHeaders(_)))
        .count();
    assert_eq!(asked, 1, "the sending peer is asked for the next batch");
    for rx in &mut others {
        assert!(
            !drain(rx)
                .iter()
                .any(|m| matches!(m, NetworkMessage::GetHeaders(_))),
            "no other peer is asked for headers on a batch"
        );
    }
}

fn getheaders_sent(rx: &mut mpsc::Receiver<NetworkMessage>) -> usize {
    drain(rx)
        .iter()
        .filter(|m| matches!(m, NetworkMessage::GetHeaders(_)))
        .count()
}

fn add_inbound_peer(pm: &PeerManager, id: PeerId) -> mpsc::Receiver<NetworkMessage> {
    let rx = add_peer(pm, id);
    let mut peers = pm.peers.write();
    let info = &mut peers.get_mut(&id).unwrap().info;
    info.direction = Direction::Inbound;
    info.conn_type = ConnType::Inbound;
    rx
}

/// A node whose best header is more than a day old syncs headers with one
/// peer, as Core does, not with every peer it connects to: each one would
/// otherwise send the whole header chain.
#[test]
fn a_node_far_behind_syncs_headers_with_one_peer() {
    let (pm, _dir) = mk_pm();
    let mut rxs: Vec<_> = (1..=4).map(|id| add_peer(&pm, id)).collect();

    pm.start_header_syncs();
    let asked: usize = rxs.iter_mut().map(getheaders_sent).sum();
    assert_eq!(asked, 1, "one sync peer");

    pm.start_header_syncs();
    let asked: usize = rxs.iter_mut().map(getheaders_sent).sum();
    assert_eq!(asked, 0, "while it syncs, no other peer starts");
}

/// A sync peer that answers with less than a full batch keeps the slot, as
/// in Core, where `nSyncStarted` counts it until it disconnects or its
/// header-download timeout expires (`p2p_initial_headers_sync.py`). satd
/// handed the slot on at once.
#[test]
fn a_sync_peer_that_runs_out_keeps_the_slot() {
    let (pm, _dir) = mk_pm();
    let chain = header_chain(100, 1_500_000_000);
    let mut rxs: Vec<_> = (1..=4).map(|id| add_peer(&pm, id)).collect();
    pm.start_header_syncs();
    let first = rxs
        .iter_mut()
        .position(|rx| getheaders_sent(rx) == 1)
        .expect("one sync peer") as PeerId
        + 1;

    pm.handle_headers(first, chain);
    assert_eq!(pm.chain_state.headers_tip_height(), 100);
    pm.start_header_syncs();
    let asked: usize = rxs.iter_mut().map(getheaders_sent).sum();
    assert_eq!(
        asked, 0,
        "no other peer starts while the best header is old"
    );
}

/// Once the best header is less than a day old, header sync runs with every
/// peer (Core's `m_best_header->Time() > NodeClock::now() - 24h`).
#[test]
fn every_peer_syncs_once_the_best_header_is_recent() {
    let (pm, _dir) = mk_pm();
    let now = crate::time::now_secs() as u32;
    let chain = header_chain(100, now - 3_600);
    let mut rxs: Vec<_> = (1..=4).map(|id| add_peer(&pm, id)).collect();
    pm.start_header_syncs();
    let first = rxs
        .iter_mut()
        .position(|rx| getheaders_sent(rx) == 1)
        .expect("one sync peer") as PeerId
        + 1;

    pm.handle_headers(first, chain);
    pm.start_header_syncs();
    let asked: Vec<usize> = rxs.iter_mut().map(getheaders_sent).collect();
    let mut expected = vec![1; 4];
    expected[first as usize - 1] = 0;
    assert_eq!(asked, expected, "every other peer starts");
}

/// The one sync peer is an outbound one while there is one: Core's
/// `fPreferredDownload`. Inbound peers are anyone who connected to us.
#[test]
fn an_inbound_peer_is_not_the_sync_peer_while_an_outbound_one_can_be() {
    let (pm, _dir) = mk_pm();
    let mut inbound = add_inbound_peer(&pm, 1);
    let mut outbound = add_peer(&pm, 2);

    pm.start_header_syncs();
    assert_eq!(getheaders_sent(&mut inbound), 0);
    assert_eq!(getheaders_sent(&mut outbound), 1);
}

/// The slot passes on when the sync peer leaves: an inbound peer takes it
/// once the outbound sync peer has disconnected.
#[test]
fn an_inbound_peer_syncs_once_the_outbound_one_leaves() {
    let (pm, _dir) = mk_pm();
    let mut inbound = add_inbound_peer(&pm, 1);
    let mut outbound = add_peer(&pm, 2);
    pm.start_header_syncs();
    assert_eq!(getheaders_sent(&mut outbound), 1);

    pm.handle_headers(2, header_chain(100, 1_500_000_000));
    pm.start_header_syncs();
    assert_eq!(
        getheaders_sent(&mut inbound),
        0,
        "the sync peer still holds the slot"
    );
    pm.handle_peer_disconnected(2);
    pm.start_header_syncs();
    assert_eq!(
        getheaders_sent(&mut inbound),
        1,
        "the inbound peer takes the slot"
    );
}

/// An outbound peer still in its version handshake does not hold back a
/// connected inbound one: the handshake may run to its timeout.
#[test]
fn a_handshaking_outbound_peer_does_not_hold_back_an_inbound_one() {
    let (pm, _dir) = mk_pm();
    let mut inbound = add_inbound_peer(&pm, 1);
    let _handshaking = add_peer(&pm, 2);
    pm.peers.write().get_mut(&2).unwrap().info.state = PeerState::Connecting;
    pm.start_header_syncs();
    assert_eq!(getheaders_sent(&mut inbound), 1);
}

/// A feeler connection is dropped once its handshake is done and never
/// syncs headers, so it cannot hold the slot.
#[test]
fn a_feeler_never_syncs_headers() {
    let (pm, _dir) = mk_pm();
    let mut feeler = add_peer(&pm, 1);
    pm.peers.write().get_mut(&1).unwrap().info.conn_type = ConnType::Feeler;
    let mut outbound = add_peer(&pm, 2);
    pm.start_header_syncs();
    assert_eq!(getheaders_sent(&mut feeler), 0);
    assert_eq!(getheaders_sent(&mut outbound), 1);
}

/// With only inbound peers, one of them syncs.
#[test]
fn an_inbound_peer_syncs_when_there_is_no_outbound_one() {
    let (pm, _dir) = mk_pm();
    let mut rxs: Vec<_> = (1..=2).map(|id| add_inbound_peer(&pm, id)).collect();
    pm.start_header_syncs();
    let asked: usize = rxs.iter_mut().map(getheaders_sent).sum();
    assert_eq!(asked, 1);
}

/// Core's header-download timeout (v32.1 `net_processing.cpp:6470`): while
/// the best header is more than a day old, the one sync peer is disconnected
/// once 15 minutes plus 1 ms per expected header have passed, and another
/// peer takes the sync over. satd polled other peers every 10 s instead.
#[test]
fn the_sync_peer_is_replaced_after_its_header_download_timeout() {
    let (pm, _dir) = mk_pm();
    let mut rxs: Vec<_> = (1..=3).map(|id| add_peer(&pm, id)).collect();
    pm.start_header_syncs();
    let first = rxs
        .iter_mut()
        .position(|rx| getheaders_sent(rx) == 1)
        .expect("one sync peer") as PeerId
        + 1;
    let HeadersTimeout::At(at) = pm.peers.read()[&first].header_sync.download_timeout else {
        panic!("no timeout set");
    };
    // The regtest genesis is from 2011: about 15 years of ten-minute blocks
    // are expected, 1 ms each on top of the 15 minutes.
    let now = crate::time::now_micros();
    let expected = (now / 1_000_000 - 1_296_688_602) / 600;
    let base = HEADERS_DOWNLOAD_TIMEOUT_BASE_MICROS + expected * 1_000;
    assert!(
        at >= now - 5_000_000 + base && at <= now + base,
        "timeout {at}, now {now}, base {base}"
    );

    pm.check_headers_sync_timeouts(at);
    assert!(
        pm.peers.read().contains_key(&first),
        "not before the timeout"
    );
    pm.check_headers_sync_timeouts(at + 1);
    assert!(
        !pm.peers.read().contains_key(&first),
        "the sync peer was not disconnected"
    );
    pm.start_header_syncs();
    let next: usize = rxs.iter_mut().map(getheaders_sent).sum();
    assert_eq!(next, 1, "another peer takes the sync over");
}

/// A `noban` sync peer is not disconnected for the timeout: it loses the
/// sync slot, as in Core, and header sync starts again with one peer (Core
/// notes the noban peer itself may be asked again).
#[test]
fn a_noban_sync_peer_only_loses_the_slot() {
    let (pm, _dir) = mk_pm();
    let mut rx1 = add_peer(&pm, 1);
    pm.peers.write().get_mut(&1).unwrap().info.permissions.noban = true;
    pm.start_header_syncs();
    assert_eq!(getheaders_sent(&mut rx1), 1);
    let mut rx2 = add_peer(&pm, 2);
    let HeadersTimeout::At(at) = pm.peers.read()[&1].header_sync.download_timeout else {
        panic!("no timeout set");
    };
    pm.check_headers_sync_timeouts(at + 1);
    assert!(
        pm.peers.read().contains_key(&1),
        "a noban peer stays connected"
    );
    assert!(
        !pm.peers.read()[&1].header_sync.started,
        "but loses the sync slot"
    );
    pm.start_header_syncs();
    assert_eq!(
        getheaders_sent(&mut rx1) + getheaders_sent(&mut rx2),
        1,
        "the slot is free again"
    );
}

/// The sync peer is kept when no other preferred-download peer could take
/// over, as Core requires `m_num_preferred_download_peers - fPreferredDownload
/// >= 1`.
#[test]
fn the_only_sync_peer_is_kept_past_its_timeout() {
    let (pm, _dir) = mk_pm();
    let _rx = add_peer(&pm, 1);
    pm.start_header_syncs();
    pm.check_headers_sync_timeouts(u64::MAX);
    assert!(pm.peers.read().contains_key(&1));
}

/// Before header sync has started with a peer, a block `inv` from it brings
/// a `getheaders` once per peer and once per block across peers (Core's
/// `inv` handler), so a newly found block is not answered with a header-chain
/// download from every peer announcing it.
#[test]
fn a_block_inv_brings_one_getheaders_per_block_before_sync() {
    let (pm, _dir) = mk_pm();
    let mut sync_rx = add_peer(&pm, 1);
    pm.start_header_syncs();
    assert_eq!(getheaders_sent(&mut sync_rx), 1);
    let mut rx2 = add_peer(&pm, 2);
    let mut rx3 = add_peer(&pm, 3);
    let block_a = bitcoin::BlockHash::from_byte_array([0xa1; 32]);
    let block_b = bitcoin::BlockHash::from_byte_array([0xb2; 32]);

    pm.handle_inv(2, vec![Inventory::Block(block_a)]);
    assert_eq!(
        getheaders_sent(&mut rx2),
        1,
        "the first announcer of a block is asked"
    );
    pm.handle_inv(3, vec![Inventory::Block(block_a)]);
    assert_eq!(
        getheaders_sent(&mut rx3),
        0,
        "the same block from another peer is not"
    );
    pm.handle_inv(2, vec![Inventory::Block(block_b)]);
    assert_eq!(
        getheaders_sent(&mut rx2),
        0,
        "once per peer before its sync starts"
    );
    pm.handle_inv(3, vec![Inventory::Block(block_b)]);
    assert_eq!(
        getheaders_sent(&mut rx3),
        1,
        "a new block from a new peer is"
    );

    // The sync peer itself is asked on every new block, once its initial
    // `getheaders` is answered: until then that request covers the block.
    pm.handle_inv(1, vec![Inventory::Block(block_b)]);
    assert_eq!(
        getheaders_sent(&mut sync_rx),
        0,
        "the initial request is outstanding"
    );
    pm.handle_headers(1, Vec::new());
    pm.handle_inv(1, vec![Inventory::Block(block_b)]);
    assert_eq!(getheaders_sent(&mut sync_rx), 1);
}

/// The IBD connector decides on BulkLoad from the gap to the best header,
/// not to its scheduler's target: a fresh node starts IBD on its first
/// `headers` batch, 2,000 blocks, which alone is under the BulkLoad
/// threshold however long the chain behind it is.
#[test]
fn the_catch_up_gap_runs_to_the_best_header() {
    let (pm, _dir) = mk_pm();
    let _rx = add_peer(&pm, 1);
    pm.handle_headers(1, header_chain(2000, 1_500_000_000));
    pm.handle_headers(1, header_chain(2100, 1_500_000_000)[2000..].to_vec());
    assert_eq!(pm.chain_state.headers_tip_height(), 2100);
    assert_eq!(PeerManager::ibd_catchup_gap(&pm.chain_state, 2000), 2100);
    assert_eq!(
        PeerManager::ibd_catchup_gap(&pm.chain_state, 2500),
        2500,
        "a target past the headers counts"
    );
}

/// Peer `id` with header sync started and nothing outstanding: the initial
/// `getheaders` has gone out and been answered with an empty `headers`.
fn synced_peer(pm: &PeerManager, id: PeerId) -> mpsc::Receiver<NetworkMessage> {
    let mut rx = add_peer(pm, id);
    pm.start_header_syncs();
    assert_eq!(
        getheaders_sent(&mut rx),
        1,
        "header sync starts with the peer"
    );
    pm.handle_headers(id, Vec::new());
    rx
}

/// A header whose parent the node has never seen: a BIP 130 announcement
/// that does not connect.
fn unconnecting_header() -> bitcoin::block::Header {
    *header_chain(3, 1_700_000_000).last().unwrap()
}

/// Backdate the outstanding `getheaders` to `peer` by `secs`.
fn age_getheaders(pm: &PeerManager, id: PeerId, secs: u64) {
    let mut peers = pm.peers.write();
    let sent = peers
        .get_mut(&id)
        .unwrap()
        .last_getheaders_sent
        .as_mut()
        .expect("one is outstanding");
    *sent = sent.checked_sub(Duration::from_secs(secs)).unwrap();
}

/// Core's `MaybeSendGetHeaders`: a peer that keeps sending headers that do
/// not connect, or block `inv`s, draws one `getheaders` and then none
/// while that one is outstanding and under `HEADERS_RESPONSE_TIME` (2
/// minutes) old. A fixed 2 s interval let it draw one every 2 s (#1262).
#[test]
fn announcement_spam_draws_one_getheaders_per_response_time() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    let header = unconnecting_header();

    for i in 0..20u8 {
        pm.handle_headers(1, vec![header]);
        pm.handle_inv(
            1,
            vec![Inventory::Block(bitcoin::BlockHash::from_byte_array(
                [i; 32],
            ))],
        );
    }
    assert_eq!(
        getheaders_sent(&mut rx),
        1,
        "one getheaders for the whole burst"
    );

    age_getheaders(&pm, 1, 3);
    pm.handle_headers(1, vec![header]);
    pm.handle_inv(
        1,
        vec![Inventory::Block(bitcoin::BlockHash::from_byte_array(
            [0xee; 32],
        ))],
    );
    assert_eq!(
        getheaders_sent(&mut rx),
        0,
        "3 s on, the request is still outstanding"
    );

    age_getheaders(&pm, 1, 118);
    pm.handle_headers(1, vec![header]);
    assert_eq!(
        getheaders_sent(&mut rx),
        1,
        "past HEADERS_RESPONSE_TIME a new one goes out"
    );
    pm.handle_headers(1, vec![header]);
    assert_eq!(getheaders_sent(&mut rx), 0, "and is outstanding in turn");
}

/// Headers that do not connect cannot be the answer to our `getheaders`,
/// so they leave it outstanding (Core #36422's check in
/// `p2p_sendheaders.py`).
#[test]
fn unconnecting_headers_do_not_answer_the_getheaders() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    let header = unconnecting_header();

    pm.handle_headers(1, vec![header]);
    assert_eq!(getheaders_sent(&mut rx), 1);
    let sent = pm.peers.read()[&1].last_getheaders_sent;
    assert!(sent.is_some());
    pm.handle_headers(1, vec![header]);
    assert_eq!(
        pm.peers.read()[&1].last_getheaders_sent,
        sent,
        "the request stands"
    );
    assert_eq!(getheaders_sent(&mut rx), 0);
}

/// A `headers` reply that is empty, or whose first header connects to the
/// block index, answers the outstanding `getheaders`: the next announcement
/// is followed by a request at once.
#[test]
fn a_headers_reply_answers_the_getheaders() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    let header = unconnecting_header();

    pm.handle_headers(1, vec![header]);
    assert_eq!(getheaders_sent(&mut rx), 1);
    pm.handle_headers(1, Vec::new());
    pm.handle_headers(1, vec![header]);
    assert_eq!(getheaders_sent(&mut rx), 1, "an empty reply answers it");

    pm.handle_headers(1, header_chain(5, 1_500_000_000));
    assert_eq!(pm.chain_state.headers_tip_height(), 5, "the reply connects");
    pm.handle_headers(1, vec![header]);
    assert_eq!(getheaders_sent(&mut rx), 1, "connecting headers answer it");

    pm.handle_headers(1, header_chain(5, 1_500_000_000));
    pm.handle_inv(
        1,
        vec![Inventory::Block(bitcoin::BlockHash::from_byte_array(
            [0x77; 32],
        ))],
    );
    assert_eq!(
        getheaders_sent(&mut rx),
        1,
        "so do known headers that connect, before a block inv"
    );
}

/// A full batch answers the request and asks for the next one, which is
/// then the outstanding request: an announcement before its answer brings
/// no second request chain.
#[test]
fn the_continuation_is_the_outstanding_getheaders() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    pm.handle_headers(1, header_chain(2000, 1_500_000_000));
    assert_eq!(getheaders_sent(&mut rx), 1, "the continuation");
    pm.handle_headers(1, vec![unconnecting_header()]);
    pm.handle_inv(
        1,
        vec![Inventory::Block(bitcoin::BlockHash::from_byte_array(
            [0x55; 32],
        ))],
    );
    assert_eq!(
        getheaders_sent(&mut rx),
        0,
        "the continuation's answer covers the announcements"
    );
}

/// Starting header sync records its `getheaders` as outstanding, on both
/// paths that send it (the connection's own opening request and the sync
/// loop's): an announcement that arrives before the answer brings no second
/// request.
#[test]
fn the_opening_getheaders_is_outstanding() {
    let (pm, _dir) = mk_pm();
    let mut rx = add_peer(&pm, 1);
    assert!(pm.start_header_sync(1), "the peer takes the sync slot");
    assert!(pm.peers.read()[&1].last_getheaders_sent.is_some());
    pm.handle_headers(1, vec![unconnecting_header()]);
    pm.handle_inv(
        1,
        vec![Inventory::Block(bitcoin::BlockHash::from_byte_array(
            [0x33; 32],
        ))],
    );
    assert_eq!(
        getheaders_sent(&mut rx),
        0,
        "the opening request covers the announcements"
    );
}

/// Core's `ConsiderEviction` (v32.1 `net_processing.cpp:5501`): an outbound
/// peer whose best known block has less work than our tip gets
/// `CHAIN_SYNC_TIMEOUT` (20 min), then one `getheaders` from the tip's
/// parent and `HEADERS_RESPONSE_TIME` (2 min) to answer, then is
/// disconnected. satd kept such a peer for as long as it stayed connected.
#[test]
fn an_outbound_peer_behind_our_tip_is_disconnected() {
    let (pm, _dir) = mk_pm();
    let chain = header_chain(10, 1_600_000_000);
    pm.chain_state.accept_headers(&chain);
    let mut rx = add_peer(&pm, 1);
    let t0 = 1_800_000_000;
    {
        let mut peers = pm.peers.write();
        let h = peers.get_mut(&1).unwrap();
        h.header_sync.started = true;
        h.info.conn_time = std::time::UNIX_EPOCH + Duration::from_secs(t0);
    }
    pm.consider_evictions(t0);
    assert!(
        getheaders_sent(&mut rx) == 0,
        "the timer starts; nothing is sent yet"
    );
    pm.consider_evictions(t0 + CHAIN_SYNC_TIMEOUT_SECS);
    assert_eq!(getheaders_sent(&mut rx), 0, "not before the timeout");
    pm.consider_evictions(t0 + CHAIN_SYNC_TIMEOUT_SECS + 1);
    assert_eq!(
        getheaders_sent(&mut rx),
        1,
        "one getheaders when it expires"
    );
    pm.consider_evictions(t0 + CHAIN_SYNC_TIMEOUT_SECS + 1 + HEADERS_RESPONSE_TIME.as_secs());
    assert!(
        pm.peers.read().contains_key(&1),
        "the answer has until the response time"
    );
    pm.consider_evictions(t0 + CHAIN_SYNC_TIMEOUT_SECS + 2 + HEADERS_RESPONSE_TIME.as_secs());
    assert!(
        !pm.peers.read().contains_key(&1),
        "the peer with an old chain was not disconnected"
    );
}

/// A peer that shows our tip's work in time clears its timer, and a
/// `chain_sync_protect` peer, or an inbound one, is never challenged.
#[test]
fn a_peer_that_shows_our_tips_work_or_is_protected_is_kept() {
    let (pm, _dir) = mk_pm();
    let chain = header_chain(10, 1_600_000_000);
    pm.chain_state.accept_headers(&chain);
    let tip = pm.chain_state.tip_hash();
    let _rx1 = add_peer(&pm, 1);
    let _rx2 = add_peer(&pm, 2);
    let _rx3 = add_inbound_peer(&pm, 3);
    let t0 = 1_800_000_000;
    for id in 1..=3 {
        let mut peers = pm.peers.write();
        let h = peers.get_mut(&id).unwrap();
        h.header_sync.started = true;
        h.info.conn_time = std::time::UNIX_EPOCH + Duration::from_secs(t0);
    }
    pm.peers
        .write()
        .get_mut(&2)
        .unwrap()
        .info
        .chain_sync_protect = true;
    pm.consider_evictions(t0);
    // Peer 1 announces our tip before the timeout.
    pm.peers.write().get_mut(&1).unwrap().info.best_known_block = Some(tip);
    pm.consider_evictions(t0 + 60);
    assert!(
        pm.peers.read()[&1].header_sync.chain_sync.timeout.is_none(),
        "the timer is cleared"
    );
    let late = t0 + CHAIN_SYNC_TIMEOUT_SECS + HEADERS_RESPONSE_TIME.as_secs() + 10;
    pm.consider_evictions(late);
    pm.consider_evictions(late + HEADERS_RESPONSE_TIME.as_secs() + 10);
    for id in 1..=3 {
        assert!(
            pm.peers.read().contains_key(&id),
            "peer {id} was disconnected"
        );
    }
}

/// The first chain-sync timer runs from the pass that first finds the peer
/// a candidate, as Core's first `SendMessages` with `fSyncStarted` sets it,
/// not from the connection: a peer that starts header sync late gets the
/// full 20 minutes.
#[test]
fn the_first_chain_sync_timer_runs_from_first_candidacy() {
    let (pm, _dir) = mk_pm();
    let mut rx = add_peer(&pm, 1);
    let t0 = 1_800_000_000;
    {
        let mut peers = pm.peers.write();
        let h = peers.get_mut(&1).unwrap();
        h.header_sync.started = true;
        h.info.conn_time = std::time::UNIX_EPOCH + Duration::from_secs(t0 - 3_600);
    }
    pm.consider_evictions(t0);
    assert_eq!(
        pm.peers.read()[&1].header_sync.chain_sync.timeout,
        Some(t0 + CHAIN_SYNC_TIMEOUT_SECS)
    );
    assert_eq!(
        getheaders_sent(&mut rx),
        0,
        "no challenge on first candidacy"
    );
}

/// A peer that serves no blocks (no `NODE_NETWORK` or
/// `NODE_NETWORK_LIMITED`, a light client) never takes the sync slot, as
/// Core checks `CanServeBlocks`; it would hold it until its timeout.
#[test]
fn a_peer_that_serves_no_blocks_never_syncs_headers() {
    let (pm, _dir) = mk_pm();
    let mut light = add_inbound_peer(&pm, 1);
    pm.peers.write().get_mut(&1).unwrap().info.services = ServiceFlags::WITNESS;
    pm.start_header_syncs();
    assert_eq!(getheaders_sent(&mut light), 0);
    let mut full = add_inbound_peer(&pm, 2);
    pm.start_header_syncs();
    assert_eq!(
        getheaders_sent(&mut full),
        1,
        "a block-serving peer takes the slot"
    );
}

/// Block announcements stop only during initial block download, by the IBD
/// latch, as Core's `UpdatedBlockTip` does. A best header far above the tip
/// (one an `invalidateblock` left behind, say) used to silence them, and a
/// peer then learned of new blocks only by polling, which neither Core nor
/// satd does now (#1122).
#[test]
fn blocks_are_announced_out_of_ibd_whatever_the_header_tip() {
    let (pm, _dir) = mk_pm();
    let cs = Arc::clone(&pm.chain_state);
    let now = crate::time::now_secs() as u32;
    let genesis = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
    let tip = crate::chain::state::tests::build_test_block(genesis, 1, now - 60);
    cs.accept_block(&tip).expect("connect the tip");
    assert!(!cs.is_initial_block_download(), "fixture: out of IBD");
    // A header chain 40 above the tip.
    let mut parent = tip.block_hash();
    let ahead: Vec<_> = (2..=41)
        .map(|h| {
            let b = crate::chain::state::tests::build_test_block(parent, h, now - 60 + h);
            parent = b.block_hash();
            b.header
        })
        .collect();
    assert_eq!(cs.accept_headers(&ahead).0, 40);
    pm.refresh_headers_tip();
    let mut rx = add_peer(&pm, 1);
    pm.announce_block(tip.block_hash());
    let announced = drain(&mut rx)
        .iter()
        .any(|m| matches!(m, NetworkMessage::Inv(_) | NetworkMessage::Headers(_)));
    assert!(announced, "the tip was not announced");
}

/// Every way a peer can announce `header`'s block before we know its parent.
type Announce = fn(&Arc<PeerManager>, &bitcoin::block::Header);
const ANNOUNCEMENTS: [(&str, Announce); 4] = [
    ("cmpctblock", |pm, h| {
        assert!(pm.accept_compact_header(1, h).is_none());
    }),
    ("headers", |pm, h| pm.handle_headers(1, vec![*h])),
    ("inv", |pm, h| {
        pm.handle_inv(1, vec![Inventory::Block(h.block_hash())])
    }),
    ("block", |pm, h| {
        PeerManager::hold_for_parent(
            &mut crate::net::orphan_blocks::OrphanBlocks::new(),
            1,
            bitcoin::Block {
                header: *h,
                txdata: Vec::new(),
            },
            false,
            Network::Regtest,
            &Arc::downgrade(pm),
        )
    }),
];

fn unconnected(pm: &PeerManager) -> Option<UnconnectedAnnouncement> {
    pm.peers.read()[&1].header_sync.unconnected
}

/// The `headers` reply ends at the announcer's tip, which the block it just
/// announced is not yet part of (#1453). The node asks again by itself once
/// the reply is in, and gets there with no further announcement.
#[test]
fn a_reply_below_the_announced_block_is_followed_by_another_request() {
    for (kind, announce) in ANNOUNCEMENTS {
        let (pm, _dir) = mk_pm();
        let mut rx = synced_peer(&pm, 1);
        let chain = header_chain(4, 1_700_000_000);

        // Before the request, so it is never aged past its two minutes by a
        // slow run.
        let start = Instant::now();
        announce(&pm, &chain[2]);
        assert_eq!(getheaders_sent(&mut rx), 1, "{kind}");
        announce(&pm, &chain[3]);
        assert_eq!(getheaders_sent(&mut rx), 0, "{kind}: one is outstanding");

        // The outstanding request is never doubled, however late it is.
        pm.retry_unconnected_announcements(start + Duration::from_secs(30));
        assert_eq!(getheaders_sent(&mut rx), 0, "{kind}: still outstanding");

        pm.handle_headers(1, chain[..3].to_vec());
        assert_eq!(pm.chain_state.headers_tip_height(), 3, "{kind}");
        pm.retry_unconnected_announcements(start);
        assert_eq!(
            getheaders_sent(&mut rx),
            0,
            "{kind}: the peer has a moment to announce the block again"
        );

        pm.retry_unconnected_announcements(Instant::now() + Duration::from_secs(2));
        let asked: Vec<_> = drain(&mut rx)
            .into_iter()
            .filter_map(|m| match m {
                NetworkMessage::GetHeaders(gh) => Some(gh),
                _ => None,
            })
            .collect();
        assert_eq!(asked.len(), 1, "{kind}: the reply did not cover the block");
        pm.handle_headers(1, serve(&chain, &asked[0].locator_hashes));
        assert_eq!(pm.chain_state.headers_tip_height(), 4, "{kind}");

        pm.retry_unconnected_announcements(Instant::now() + Duration::from_secs(60));
        assert_eq!(getheaders_sent(&mut rx), 0, "{kind}: nothing left to ask");
        assert_eq!(unconnected(&pm), None, "{kind}: nothing is kept");
    }
}

/// Tick for `secs` seconds from `from`, the peer answering each request with
/// an empty `headers`; returns how many it was sent.
fn tick_answering_empty(
    pm: &PeerManager,
    rx: &mut mpsc::Receiver<NetworkMessage>,
    from: Instant,
    secs: u64,
) -> usize {
    let mut asked = 0;
    for t in 0..secs * 2 {
        pm.retry_unconnected_announcements(from + Duration::from_millis(500 * t));
        let sent = getheaders_sent(rx);
        asked += sent;
        for _ in 0..sent {
            pm.handle_headers(1, Vec::new());
        }
    }
    asked
}

/// A peer that takes long to connect what it announced is asked more than
/// once, further and further apart, and not without end. A flood of
/// announcements draws no more than one does, and no more state is kept.
#[test]
fn a_flood_of_unconnectable_announcements_draws_a_bounded_number_of_requests() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    let chain = header_chain(2, 1_600_000_000);
    let start = Instant::now();

    let mut junk = 0u32;
    let mut flood = |pm: &PeerManager| {
        for _ in 0..500 {
            junk += 1;
            let mut h = unconnecting_header();
            h.nonce = junk;
            h.prev_blockhash = bitcoin::BlockHash::from_byte_array([0xab; 32]);
            assert!(pm.accept_compact_header(1, &h).is_none());
            pm.retry_unconnected_announcements(start + Duration::from_secs(60));
        }
    };

    flood(&pm);
    assert_eq!(getheaders_sent(&mut rx), 1, "one for the whole flood");
    pm.handle_headers(1, Vec::new());
    let asked = tick_answering_empty(&pm, &mut rx, start, 600);
    assert_eq!(asked, UNCONNECTED_RETRIES as usize);

    // The gate is open again, so the next flood draws one request, as in
    // Core. It brings no new retries.
    flood(&pm);
    assert_eq!(getheaders_sent(&mut rx), 1);
    pm.handle_headers(1, Vec::new());
    let later = start + Duration::from_secs(3600);
    assert_eq!(
        tick_answering_empty(&pm, &mut rx, later, 600),
        0,
        "the retries are used up"
    );

    // New headers from the peer bring them back.
    pm.handle_headers(1, chain.clone());
    assert_eq!(pm.chain_state.headers_tip_height(), 2);
    assert_eq!(
        tick_answering_empty(&pm, &mut rx, Instant::now(), 600),
        UNCONNECTED_RETRIES as usize
    );
}

/// The retries back off: 1, 2, 4, 8 and 16 seconds apart.
#[test]
fn the_retries_back_off() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    assert!(
        pm.accept_compact_header(1, &unconnecting_header())
            .is_none()
    );
    assert_eq!(getheaders_sent(&mut rx), 1);
    pm.handle_headers(1, Vec::new());
    let due = unconnected(&pm).unwrap().next_retry;
    for secs in [0u64, 2, 6, 14, 30] {
        let at = due + Duration::from_secs(secs);
        pm.retry_unconnected_announcements(at - Duration::from_millis(1));
        assert_eq!(getheaders_sent(&mut rx), 0, "not before {secs} s");
        pm.retry_unconnected_announcements(at);
        assert_eq!(getheaders_sent(&mut rx), 1, "at {secs} s");
        pm.handle_headers(1, Vec::new());
    }
}

/// Announcements that connect, and one whose reply covers it, send nothing
/// more than before, and a block indexed by any route ends the wait.
#[test]
fn a_covered_announcement_draws_no_further_request() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    let chain = header_chain(6, 1_700_000_000);
    let later = |s| Instant::now() + Duration::from_secs(s);

    assert!(pm.accept_compact_header(1, &chain[0]).is_some());
    pm.handle_headers(1, vec![chain[1]]);
    assert_eq!(unconnected(&pm), None);
    pm.retry_unconnected_announcements(later(60));
    assert_eq!(getheaders_sent(&mut rx), 0, "both connected");

    assert!(pm.accept_compact_header(1, &chain[3]).is_none());
    assert_eq!(getheaders_sent(&mut rx), 1);
    pm.handle_headers(1, chain[2..4].to_vec());
    pm.retry_unconnected_announcements(later(60));
    assert_eq!(getheaders_sent(&mut rx), 0, "the reply covered it");
    assert_eq!(unconnected(&pm), None);

    // The header comes from elsewhere; the reply has nothing new.
    assert!(pm.accept_compact_header(1, &chain[5]).is_none());
    assert_eq!(getheaders_sent(&mut rx), 1);
    assert_eq!(pm.chain_state.accept_headers(&chain[4..]).0, 2);
    pm.handle_headers(1, Vec::new());
    pm.retry_unconnected_announcements(later(60));
    assert_eq!(getheaders_sent(&mut rx), 0, "the block is known");
    assert_eq!(unconnected(&pm), None);
}

/// An announcement after the last one was indexed, with no tick between the
/// two, starts with its own retries and its own delay.
#[test]
fn an_indexed_announcement_does_not_use_up_the_next_ones_retries() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    let chain = header_chain(2, 1_600_000_000);
    assert!(pm.accept_compact_header(1, &chain[1]).is_none());
    getheaders_sent(&mut rx);
    pm.handle_headers(1, Vec::new());
    tick_answering_empty(&pm, &mut rx, Instant::now(), 600);
    assert_eq!(unconnected(&pm).unwrap().retries, UNCONNECTED_RETRIES);

    assert_eq!(pm.chain_state.accept_headers(&chain).0, 2);
    let junk = header_chain(3, 1_700_000_000)[2];
    assert!(pm.accept_compact_header(1, &junk).is_none());
    let u = unconnected(&pm).unwrap();
    assert_eq!((u.hash, u.retries), (junk.block_hash(), 0));
}

/// An `inv` is remembered only where it may bring a `getheaders`: not from a
/// second peer announcing the same block before its header sync has started,
/// or the retry would start the header download the `inv` was not let to.
#[test]
fn an_inv_that_may_not_ask_for_headers_is_not_retried() {
    let (pm, _dir) = mk_pm();
    let mut sync_rx = add_peer(&pm, 1);
    pm.start_header_syncs();
    assert_eq!(getheaders_sent(&mut sync_rx), 1);
    let mut rx2 = add_peer(&pm, 2);
    let mut rx3 = add_peer(&pm, 3);
    let block = bitcoin::BlockHash::from_byte_array([0xa1; 32]);
    pm.handle_inv(2, vec![Inventory::Block(block)]);
    pm.handle_inv(3, vec![Inventory::Block(block)]);
    assert_eq!(getheaders_sent(&mut rx2), 1);
    assert_eq!(getheaders_sent(&mut rx3), 0);
    assert!(pm.peers.read()[&2].header_sync.unconnected.is_some());
    assert_eq!(pm.peers.read()[&3].header_sync.unconnected, None);
    pm.retry_unconnected_announcements(Instant::now() + Duration::from_secs(10));
    assert_eq!(getheaders_sent(&mut rx3), 0);
}

/// An announcement that arrives while the tick looks at the one before it is
/// neither dropped with it nor asked for on its account.
#[test]
fn an_announcement_replaced_during_the_tick_is_left_for_the_next() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    let chain = header_chain(1, 1_600_000_000);
    assert_eq!(pm.chain_state.accept_headers(&chain).0, 1);
    let later = unconnecting_header();
    assert!(pm.accept_compact_header(1, &later).is_none());
    assert_eq!(getheaders_sent(&mut rx), 1);
    pm.handle_headers(1, Vec::new());
    let due = Instant::now() + Duration::from_secs(10);

    // The tick saw the known block; the peer has announced `later` since.
    pm.retry_unconnected_announcement(1, chain[0].block_hash(), due);
    assert_eq!(unconnected(&pm).map(|u| u.hash), Some(later.block_hash()));
    // Or it saw an unknown one that `later` replaced.
    pm.retry_unconnected_announcement(1, bitcoin::BlockHash::from_byte_array([9; 32]), due);
    assert_eq!(getheaders_sent(&mut rx), 0);

    pm.retry_unconnected_announcements(due);
    assert_eq!(getheaders_sent(&mut rx), 1, "the next pass asks");
}

/// The manager's own loop runs the retries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_manager_loop_retries_an_unconnected_announcement() {
    let (pm, _dir) = mk_pm();
    let mut rx = synced_peer(&pm, 1);
    assert!(
        pm.accept_compact_header(1, &unconnecting_header())
            .is_none()
    );
    assert_eq!(getheaders_sent(&mut rx), 1);
    pm.handle_headers(1, Vec::new());
    let pm_run = pm.clone();
    let run = tokio::spawn(async move { pm_run.run().await });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut asked = 0;
    while asked == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        asked = getheaders_sent(&mut rx);
    }
    run.abort();
    assert_eq!(asked, 1);
}
