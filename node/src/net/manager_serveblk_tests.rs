//! Which blocks are served, and which services are advertised, as Core
//! decides them (`ProcessGetBlockData`, `BlockRequestAllowed`,
//! `g_local_services`): a pruned node is `NODE_NETWORK_LIMITED` and serves
//! nothing deeper, and a block off the active chain is served only if it was
//! validated.

use super::*;
use bitcoin::hashes::Hash;
use bitcoin::p2p::message_blockdata::GetBlocksMessage;

fn mk_pm() -> (Arc<PeerManager>, tempfile::TempDir) {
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
    let pm = PeerManager::new(chain_state, mempool, fee_estimator, shutdown_rx);
    (pm, dir)
}

fn add_peer(pm: &PeerManager, id: PeerId, noban: bool) -> mpsc::Receiver<NetworkMessage> {
    let addr = SocketAddr::from(([10, 0, 0, id as u8], 8333));
    let mut info = PeerInfo::new(id, addr, Direction::Inbound);
    info.state = PeerState::Connected;
    info.permissions.noban = noban;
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
    rx
}

/// Mine `n` blocks on the tip, `tag` in the coinbase so a second branch at
/// the same heights is made of other blocks.
fn mine(pm: &PeerManager, n: usize, tag: u8) -> Vec<bitcoin::BlockHash> {
    let mempool = Mempool::new(1_000_000, 0);
    (0..n)
        .map(|_| {
            let block = crate::mining::miner::build_block_to_script(
                &pm.chain_state,
                &mempool,
                bitcoin::ScriptBuf::new_op_return([tag]),
                None,
            )
            .expect("mine regtest block");
            pm.chain_state.accept_block(&block).expect("accept block");
            block.block_hash()
        })
        .collect()
}

fn drain(rx: &mut mpsc::Receiver<NetworkMessage>) -> Vec<NetworkMessage> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

fn served_blocks(rx: &mut mpsc::Receiver<NetworkMessage>) -> Vec<bitcoin::BlockHash> {
    drain(rx)
        .into_iter()
        .map(|m| match m {
            NetworkMessage::Block(b) => b.block_hash(),
            other => panic!("expected a block, got {other:?}"),
        })
        .collect()
}

/// Core sets `NODE_NETWORK_LIMITED` on every node and `NODE_NETWORK` only on
/// one that keeps the whole chain. satd claimed `NODE_NETWORK` when pruned.
#[test]
fn a_pruned_node_advertises_network_limited_and_not_network() {
    let (pm, _dir) = mk_pm();
    let full = pm.local_services();
    assert!(
        full.has(ServiceFlags::NETWORK) && full.has(ServiceFlags::NETWORK_LIMITED),
        "{full}"
    );
    assert!(full.has(ServiceFlags::WITNESS));

    pm.set_prune_manual(true);
    let pruned = pm.local_services();
    assert!(
        !pruned.has(ServiceFlags::NETWORK),
        "a pruned node cannot promise every block: {pruned}"
    );
    assert!(
        pruned.has(ServiceFlags::NETWORK_LIMITED) && pruned.has(ServiceFlags::WITNESS),
        "{pruned}"
    );

    // Our own address goes out with the same flags.
    pm.external_addrs
        .write()
        .push(SocketAddr::from(([44, 33, 22, 11], 8333)));
    let _r = add_peer(&pm, 9, false);
    let Some(NetworkMessage::Addr(a)) = pm.self_advertise_externals(9) else {
        panic!("a legacy addr")
    };
    assert_eq!(a[0].1.services, pruned);
}

/// A block off the active chain is served only if this node validated it
/// (Core's `BlockRequestAllowed`); anything else is ignored, with no
/// `notfound`, as Core ignores it.
#[test]
fn a_stale_block_is_served_only_if_it_was_validated() {
    let (pm, _dir) = mk_pm();
    let a = mine(&pm, 3, 1);
    // The second block and its child are invalidated, and another branch
    // takes their place.
    pm.chain_state.invalidate_block(a[1]).unwrap();
    let b = mine(&pm, 3, 2);
    assert_eq!(pm.chain_state.tip_hash(), b[2]);
    let mut rx = add_peer(&pm, 1, false);

    pm.handle_getdata(1, vec![Inventory::WitnessBlock(a[2])]);
    assert!(
        drain(&mut rx).is_empty(),
        "an invalidated block is not served, and no notfound is sent"
    );
    assert!(
        pm.peers.read().contains_key(&1),
        "the peer is not disconnected for it"
    );
    pm.handle_getdata(1, vec![Inventory::CompactBlock(a[2])]);
    assert!(drain(&mut rx).is_empty(), "nor as a compact block");

    // Reconsidered, they are side-branch blocks never connected: Core does
    // not serve those either (no `BLOCK_VALID_SCRIPTS`).
    pm.chain_state.reconsider_block(a[1]).unwrap();
    assert_eq!(
        pm.chain_state.tip_hash(),
        b[2],
        "the other branch has more work"
    );
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(a[1])]);
    assert!(
        drain(&mut rx).is_empty(),
        "a block never validated is not served"
    );

    // Connected once and then reorged away, they were validated: Core serves
    // those for a month.
    pm.chain_state.invalidate_block(b[0]).unwrap();
    assert_eq!(pm.chain_state.tip_hash(), a[2]);
    pm.chain_state.reconsider_block(b[0]).unwrap();
    assert_eq!(pm.chain_state.tip_hash(), b[2]);
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(a[1])]);
    assert_eq!(
        served_blocks(&mut rx),
        vec![a[1]],
        "a validated stale block is served"
    );

    // The active chain is served as before.
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(b[0])]);
    assert_eq!(served_blocks(&mut rx), vec![b[0]]);
}

/// A pruned node disconnects a peer that asks for a block more than
/// `NODE_NETWORK_LIMITED_MIN_BLOCKS` + 2 below its tip, so the depth it keeps
/// blocks to cannot be probed; a `noban` peer is still served.
#[test]
fn a_pruned_node_serves_nothing_below_the_limited_depth() {
    let (pm, _dir) = mk_pm();
    let chain = mine(&pm, 300, 1);
    pm.set_prune_manual(true);
    let tip = pm.chain_state.tip_height();
    let at = |height: u32| chain[height as usize - 1];

    let mut rx = add_peer(&pm, 1, false);
    let edge = tip - (NODE_NETWORK_LIMITED_MIN_BLOCKS + 2);
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(at(edge))]);
    assert_eq!(
        served_blocks(&mut rx),
        vec![at(edge)],
        "290 deep is still served"
    );

    let mut whitelisted = add_peer(&pm, 2, true);
    pm.handle_getdata(2, vec![Inventory::WitnessBlock(at(edge - 1))]);
    assert_eq!(
        served_blocks(&mut whitelisted),
        vec![at(edge - 1)],
        "noban is exempt"
    );

    pm.handle_getdata(1, vec![Inventory::WitnessBlock(at(edge - 1))]);
    assert!(drain(&mut rx).is_empty(), "nothing deeper");
    assert!(
        !pm.peers.read().contains_key(&1),
        "and the peer is disconnected"
    );

    // An unpruned node serves the whole chain.
    pm.set_prune_manual(false);
    let mut rx3 = add_peer(&pm, 3, false);
    pm.handle_getdata(3, vec![Inventory::WitnessBlock(at(1))]);
    assert_eq!(served_blocks(&mut rx3), vec![at(1)]);
}

/// A pruned node's `getblocks` answer stops above the depth it may delete
/// within the hour (Core's `nPrunedBlocksLikelyToHave`).
#[test]
fn a_pruned_nodes_getblocks_stops_at_blocks_it_may_not_keep() {
    let (pm, dir) = mk_pm();
    let chain = mine(&pm, 300, 1);
    let tip = pm.chain_state.tip_height();
    let mut rx = add_peer(&pm, 1, false);
    let invd = |rx: &mut mpsc::Receiver<NetworkMessage>| -> Vec<bitcoin::BlockHash> {
        drain(rx)
            .into_iter()
            .flat_map(|m| match m {
                NetworkMessage::Inv(inv) => inv,
                other => panic!("expected an inv, got {other:?}"),
            })
            .map(|i| match i {
                Inventory::Block(h) => h,
                other => panic!("expected a block inv, got {other:?}"),
            })
            .collect()
    };
    let locator = |height: u32| vec![chain[height as usize - 1]];
    let none = bitcoin::BlockHash::from_byte_array([0; 32]);

    pm.handle_getblocks(1, GetBlocksMessage::new(locator(10), none));
    assert_eq!(
        invd(&mut rx).len(),
        290,
        "an unpruned node invs from the fork point on"
    );

    pm.set_prune_manual(true);
    pm.handle_getblocks(1, GetBlocksMessage::new(locator(10), none));
    assert!(
        invd(&mut rx).is_empty(),
        "a pruned node invs nothing it may soon delete"
    );

    let from = tip - PRUNED_BLOCKS_LIKELY_TO_HAVE;
    pm.handle_getblocks(1, GetBlocksMessage::new(locator(from), none));
    let got = invd(&mut rx);
    assert_eq!(
        got.len(),
        PRUNED_BLOCKS_LIKELY_TO_HAVE as usize,
        "{} blocks",
        got.len()
    );
    assert_eq!(got[0], chain[from as usize], "starting just above the cut");

    // Whether a block is still held comes from the block index, not from
    // reading the block: with every block file emptied, the index still
    // says the blocks are there, and the answer is the same.
    for f in std::fs::read_dir(dir.path().join("blocks")).unwrap() {
        let f = f.unwrap().path();
        if f.file_name().unwrap().to_string_lossy().starts_with("blk") {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&f)
                .unwrap()
                .set_len(0)
                .unwrap();
        }
    }
    assert!(
        pm.chain_state.get_block(&chain[from as usize]).is_none(),
        "premise: the block bodies are gone"
    );
    pm.handle_getblocks(1, GetBlocksMessage::new(locator(from), none));
    assert_eq!(
        invd(&mut rx).len(),
        PRUNED_BLOCKS_LIKELY_TO_HAVE as usize,
        "no block is read to answer"
    );
}

/// Core also refuses a validated stale block with 30 days' worth of proof of
/// work on top of it (`GetBlockProofEquivalentTime`), however recent its
/// timestamp: 4320 blocks at the best header's difficulty.
#[test]
fn a_stale_block_buried_under_a_month_of_work_is_not_served() {
    let (pm, _dir) = mk_pm();
    let a = mine(&pm, 2, 1);
    pm.chain_state.invalidate_block(a[1]).unwrap();
    let b = mine(&pm, 2, 2);
    pm.chain_state.reconsider_block(a[1]).unwrap();
    pm.chain_state.invalidate_block(b[0]).unwrap();
    pm.chain_state.reconsider_block(b[0]).unwrap();
    assert_eq!(pm.chain_state.tip_hash(), b[1]);
    let mut rx = add_peer(&pm, 1, false);
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(a[1])]);
    assert_eq!(served_blocks(&mut rx), vec![a[1]], "validated and recent");

    // b[1] already has one block's more work than a[1].
    mine(&pm, 4318, 2);
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(a[1])]);
    assert_eq!(
        served_blocks(&mut rx),
        vec![a[1]],
        "4319 blocks on top: still served"
    );
    mine(&pm, 1, 2);
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(a[1])]);
    assert!(
        drain(&mut rx).is_empty(),
        "4320 blocks on top: a month of work, not served"
    );

    // Whether a requested block is on the active chain comes from the height
    // index alone, never a walk from the tip, which a `getdata` naming an old
    // side block thousands of times would repeat for each entry. Proven by
    // pointing b[0]'s row at a[1]: judged by the index, b[0] is off the chain
    // under a month of work and is not served; a walk would find it and
    // serve it.
    let mut batch = crate::storage::StoreBatch::default();
    batch
        .height_hash_puts
        .push((pm.chain_state.get_block_index(&b[0]).unwrap().height, a[1]));
    pm.chain_state.store_for_test().write_batch(batch).unwrap();
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(b[0])]);
    assert!(
        drain(&mut rx).is_empty(),
        "membership is read from the height index, without a walk"
    );
}

/// A `getheaders` with an empty locator asks for the one header `hashStop`
/// names, and Core answers it only under `BlockRequestAllowed` (v32.1
/// `net_processing.cpp`, `GETHEADERS`, the `locator.IsNull()` branch): not
/// for a block held only as a header, an unknown one, or a stale one never
/// validated. satd answered every one of them with headers from height 1.
#[test]
fn a_null_locator_getheaders_is_answered_only_for_a_block_it_may_serve() {
    use bitcoin::p2p::message_blockdata::GetHeadersMessage;
    let (pm, _dir) = mk_pm();
    let a = mine(&pm, 3, 1);
    let mut rx = add_peer(&pm, 1, false);
    let headers = |rx: &mut mpsc::Receiver<NetworkMessage>| -> Option<Vec<bitcoin::BlockHash>> {
        let mut msgs = drain(rx);
        assert!(msgs.len() <= 1, "{msgs:?}");
        msgs.pop().map(|m| match m {
            NetworkMessage::Headers(hs) => hs.iter().map(|h| h.block_hash()).collect(),
            other => panic!("expected headers, got {other:?}"),
        })
    };

    // An active-chain block: its header alone.
    pm.handle_getheaders(1, GetHeadersMessage::new(vec![], a[1]));
    assert_eq!(
        headers(&mut rx),
        Some(vec![a[1]]),
        "one header, the one named"
    );

    // A block known only as a header: no reply at all.
    let child = crate::mining::miner::build_block_to_script(
        &pm.chain_state,
        &Mempool::new(1_000_000, 0),
        bitcoin::ScriptBuf::new_op_return([9]),
        None,
    )
    .expect("build block");
    pm.chain_state
        .accept_header(&child.header)
        .expect("accept header");
    pm.handle_getheaders(1, GetHeadersMessage::new(vec![], child.block_hash()));
    assert_eq!(
        headers(&mut rx),
        None,
        "a header-only block is not answered"
    );

    // An unknown block: no reply either.
    pm.handle_getheaders(
        1,
        GetHeadersMessage::new(vec![], bitcoin::BlockHash::from_byte_array([7; 32])),
    );
    assert_eq!(headers(&mut rx), None, "an unknown block is not answered");

    // A stale block never validated is withheld; one validated is served.
    pm.chain_state.invalidate_block(a[1]).unwrap();
    let b = mine(&pm, 3, 2);
    pm.chain_state.reconsider_block(a[1]).unwrap();
    assert_eq!(pm.chain_state.tip_hash(), b[2]);
    pm.handle_getheaders(1, GetHeadersMessage::new(vec![], a[2]));
    assert_eq!(
        headers(&mut rx),
        None,
        "a stale block never validated is not answered"
    );
    pm.handle_getheaders(1, GetHeadersMessage::new(vec![], a[0]));
    assert_eq!(
        headers(&mut rx),
        Some(vec![a[0]]),
        "a[0] is still on the active chain"
    );
    pm.chain_state.invalidate_block(b[0]).unwrap();
    pm.chain_state.reconsider_block(b[0]).unwrap();
    assert_eq!(pm.chain_state.tip_hash(), b[2]);
    pm.handle_getheaders(1, GetHeadersMessage::new(vec![], a[2]));
    assert_eq!(
        headers(&mut rx),
        Some(vec![a[2]]),
        "a validated stale block is answered"
    );
    assert!(pm.peers.read().contains_key(&1), "no refusal disconnects");
}

/// The block hashes a peer was told about, by `inv` or `headers`.
fn announced(rx: &mut mpsc::Receiver<NetworkMessage>) -> Vec<bitcoin::BlockHash> {
    drain(rx)
        .into_iter()
        .flat_map(|m| match m {
            NetworkMessage::Inv(inv) => inv
                .into_iter()
                .filter_map(|i| match i {
                    Inventory::Block(h) => Some(h),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            NetworkMessage::Headers(hs) => hs.iter().map(|h| h.block_hash()).collect(),
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

/// A block is not announced to a peer whose chain already has it (Core's
/// `PeerHasHeader` in `SendMessages`, v32.1 `net_processing.cpp`): one that
/// announced the block or a descendant of it, on the active chain or on a
/// side branch. satd skipped only the peer whose last known block was that
/// very block, so a peer that relayed several blocks heard each of them
/// back but the last.
#[test]
fn a_block_is_not_announced_to_a_peer_whose_chain_has_it() {
    let (pm, _dir) = mk_pm();
    let a = mine(&pm, 3, 1);
    // A one-block side branch off a[0], left stale when a[1] comes back.
    pm.chain_state.invalidate_block(a[1]).unwrap();
    let b = mine(&pm, 1, 2);
    pm.chain_state.reconsider_block(a[1]).unwrap();
    assert_eq!(pm.chain_state.tip_hash(), a[2]);

    let mut at_tip = add_peer(&pm, 1, false);
    pm.note_block_availability(1, &a[2]);
    let mut behind = add_peer(&pm, 2, false);
    pm.note_block_availability(2, &a[0]);
    let mut silent = add_peer(&pm, 3, false);
    let mut on_side = add_peer(&pm, 4, false);
    pm.note_block_availability(4, &b[0]);
    // A lower-work block announced later does not replace the best known.
    pm.note_block_availability(1, &a[0]);

    pm.announce_block(a[1]);
    assert_eq!(
        announced(&mut at_tip),
        vec![],
        "a[1] is an ancestor of the peer's a[2]"
    );
    assert_eq!(announced(&mut behind), vec![a[1]]);
    assert_eq!(announced(&mut silent), vec![a[1]]);
    assert_eq!(
        announced(&mut on_side),
        vec![a[1]],
        "a[1] is not on the side branch"
    );

    pm.announce_block(a[0]);
    assert_eq!(announced(&mut at_tip), vec![]);
    assert_eq!(
        announced(&mut behind),
        vec![],
        "the peer announced a[0] itself"
    );
    assert_eq!(
        announced(&mut on_side),
        vec![],
        "a[0] is the side branch's parent"
    );
    assert_eq!(
        announced(&mut silent),
        vec![],
        "announced to it a moment ago"
    );

    pm.announce_block(a[2]);
    assert_eq!(
        announced(&mut at_tip),
        vec![],
        "the peer announced a[2] itself"
    );
    assert_eq!(announced(&mut behind), vec![a[2]]);

    // A block announced by `inv` before its header is known (Core's
    // `hashLastUnknownBlock`) counts once the header arrives from anyone.
    let mut early = add_peer(&pm, 5, false);
    let c = crate::mining::miner::build_block_to_script(
        &pm.chain_state,
        &Mempool::new(1_000_000, 0),
        bitcoin::ScriptBuf::new_op_return([3]),
        None,
    )
    .expect("build block");
    pm.handle_inv(5, vec![Inventory::Block(c.block_hash())]);
    drain(&mut early);
    pm.chain_state.accept_block(&c).expect("accept block");
    pm.announce_block(c.block_hash());
    assert_eq!(
        announced(&mut early),
        vec![],
        "the peer announced c before we had it"
    );
    assert_eq!(announced(&mut behind), vec![c.block_hash()]);
}

/// Peer 1, which asked for high-bandwidth relay, and a block on our tip that
/// has not been connected yet.
fn hb_peer_and_next_block(
    pm: &PeerManager,
) -> (mpsc::Receiver<NetworkMessage>, bitcoin::Block, u32) {
    let rx = add_peer(pm, 1, false);
    {
        let mut peers = pm.peers.write();
        let info = &mut peers.get_mut(&1).unwrap().info;
        info.hb_from = true;
        info.compact_blocks = true;
    }
    let block = crate::mining::miner::build_block_to_script(
        &pm.chain_state,
        &Mempool::new(1_000_000, 0),
        bitcoin::ScriptBuf::new_op_return([5]),
        None,
    )
    .expect("build block");
    let height = pm.chain_state.tip_height() + 1;
    (rx, block, height)
}

fn compact_announced(rx: &mut mpsc::Receiver<NetworkMessage>) -> Vec<bitcoin::BlockHash> {
    drain(rx)
        .into_iter()
        .filter_map(|m| match m {
            NetworkMessage::CmpctBlock(c) => Some(c.compact_block.header.block_hash()),
            _ => None,
        })
        .collect()
}

fn ask_headers(pm: &PeerManager, locator: bitcoin::BlockHash) {
    use bitcoin::p2p::message_blockdata::GetHeadersMessage;
    pm.handle_getheaders(
        1,
        GetHeadersMessage::new(vec![locator], bitcoin::BlockHash::all_zeros()),
    );
}

/// Core's `GETHEADERS` handler sets `pindexBestHeaderSent` to the end of its
/// reply, below a block announced before it was connected, so that block is
/// announced again once it is (#1453). Whether the reply held headers or the
/// peer already had our tip.
#[test]
fn a_block_announced_early_is_announced_again_after_a_reply_without_it() {
    for peer_has_tip in [false, true] {
        let (pm, _dir) = mk_pm();
        let a = mine(&pm, 2, 1);
        let (mut rx, block, height) = hb_peer_and_next_block(&pm);
        let hash = block.block_hash();

        pm.fast_announce(&block, height);
        assert_eq!(compact_announced(&mut rx), vec![hash], "before connecting");
        ask_headers(&pm, if peer_has_tip { a[1] } else { a[0] });
        let reply: Vec<_> = drain(&mut rx)
            .into_iter()
            .filter_map(|m| match m {
                NetworkMessage::Headers(hs) => Some(hs.len()),
                _ => None,
            })
            .collect();
        assert_eq!(reply, vec![if peer_has_tip { 0 } else { 1 }]);

        pm.chain_state.accept_block(&block).expect("connect");
        pm.announce_block(hash);
        assert_eq!(compact_announced(&mut rx), vec![hash], "once connected");
        pm.announce_block(hash);
        assert!(drain(&mut rx).is_empty(), "and only once more");
    }
}

/// Without a `getheaders` in between, or with one answered with the block,
/// nothing is announced twice.
#[test]
fn a_block_announced_early_is_not_announced_again_otherwise() {
    let (pm, _dir) = mk_pm();
    let a = mine(&pm, 2, 1);
    let (mut rx, block, height) = hb_peer_and_next_block(&pm);
    let hash = block.block_hash();

    pm.fast_announce(&block, height);
    assert_eq!(compact_announced(&mut rx), vec![hash]);
    pm.chain_state.accept_block(&block).expect("connect");
    pm.announce_block(hash);
    assert!(drain(&mut rx).is_empty(), "no getheaders came");

    ask_headers(&pm, a[0]);
    drain(&mut rx);
    pm.announce_block(hash);
    assert!(drain(&mut rx).is_empty(), "the reply held the block");
}

/// The tip moves while a reply is being built: the new tip's announcement was
/// held back by the early one, and the reply, which ends at the old tip, then
/// puts the peer back. The reply announces the new tip itself.
#[test]
fn a_reply_overtaken_by_a_new_tip_announces_it() {
    let (pm, _dir) = mk_pm();
    let a = mine(&pm, 2, 1);
    let (mut rx, block, height) = hb_peer_and_next_block(&pm);
    let hash = block.block_hash();
    let old_tip = pm.chain_state.get_block_index(&a[1]).unwrap().header;

    pm.fast_announce(&block, height);
    pm.chain_state.accept_block(&block).expect("connect");
    pm.announce_block(hash);
    assert_eq!(compact_announced(&mut rx), vec![hash], "the early one only");
    pm.send_headers_reply(1, vec![old_tip], Some(a[1]), true);
    let sent = drain(&mut rx);
    assert!(
        matches!(
            sent.as_slice(),
            [NetworkMessage::Headers(_), NetworkMessage::CmpctBlock(_)]
        ),
        "{sent:?}"
    );

    // A reply cut short by its limit or its stop hash is not at the tip, and
    // announces nothing: the peer asks on from there.
    pm.send_headers_reply(1, vec![old_tip], Some(a[1]), false);
    assert_eq!(drain(&mut rx).len(), 1, "the reply alone");
}

/// A reply that could not be queued, the queue being full or the peer gone,
/// tells the peer nothing: what it is taken to have stays as it was, and no
/// announcement goes out on its account.
#[test]
fn a_reply_that_is_not_sent_does_not_move_the_mark() {
    for closed in [false, true] {
        let (pm, _dir) = mk_pm();
        let a = mine(&pm, 2, 1);
        let (mut rx, block, height) = hb_peer_and_next_block(&pm);
        let hash = block.block_hash();
        pm.fast_announce(&block, height);
        let known = |pm: &PeerManager| pm.peers.read()[&1].info.known_block;
        assert_eq!(known(&pm), Some(hash));
        if closed {
            rx.close();
        } else {
            let tx = pm.peers.read()[&1].msg_tx.clone();
            while tx.try_send(NetworkMessage::Ping(0)).is_ok() {}
        }
        ask_headers(&pm, a[0]);
        assert_eq!(known(&pm), Some(hash), "closed={closed}");
    }
}

/// #1422: `MSG_BLOCK` is answered without witness data and
/// `MSG_WITNESS_BLOCK` with it, as Core's `ProcessGetBlockData` serializes
/// them, and `-maxuploadtarget` is charged the bytes sent. Perturbation:
/// serve the stored block as is and the `MSG_BLOCK` answer's coinbase keeps
/// its witness.
#[test]
fn msg_block_is_served_without_the_witness() {
    let (pm, _dir) = mk_pm();
    let hash = mine(&pm, 1, 1)[0];
    let stored = pm.chain_state.get_block(&hash).unwrap();
    assert!(
        stored
            .txdata
            .iter()
            .any(|tx| tx.input.iter().any(|i| !i.witness.is_empty())),
        "premise: the block carries a witness"
    );
    pm.set_max_upload_target(1 << 40);
    let mut rx = add_peer(&pm, 1, false);

    pm.handle_getdata(1, vec![Inventory::Block(hash)]);
    let stripped = match drain(&mut rx).as_slice() {
        [NetworkMessage::Block(b)] => b.clone(),
        other => panic!("expected one block, got {other:?}"),
    };
    assert_eq!(stripped.block_hash(), hash);
    assert!(
        stripped
            .txdata
            .iter()
            .all(|tx| tx.input.iter().all(|i| i.witness.is_empty()))
    );
    let sent = bitcoin::consensus::serialize(&stripped).len() as u64;
    assert!(sent < stored.total_size() as u64);
    assert_eq!(
        pm.upload_bytes.load(Ordering::Relaxed),
        sent,
        "charged the bytes sent"
    );

    pm.handle_getdata(1, vec![Inventory::WitnessBlock(hash)]);
    match drain(&mut rx).as_slice() {
        [NetworkMessage::Block(b)] => assert_eq!(b, &stored, "the witness form"),
        other => panic!("expected one block, got {other:?}"),
    }
}

/// #1424 (2): a `getblocks` answer that stops at its 500-block limit
/// remembers its last block (Core's `m_continuation_block`), and when the
/// peer asks for that block an `inv` of the tip follows it, so a
/// getblocks-driven client asks for the next page. Perturbation: drop the
/// continuation and nothing follows the block.
#[test]
fn getblocks_continues_once_the_last_block_of_a_full_page_is_fetched() {
    let (pm, _dir) = mk_pm();
    let chain = mine(&pm, 510, 1);
    let tip = *chain.last().unwrap();
    let mut rx = add_peer(&pm, 1, false);
    let none = bitcoin::BlockHash::from_byte_array([0; 32]);
    let genesis = pm.chain_state.get_block_hash_by_height(0).unwrap();

    pm.handle_getblocks(1, GetBlocksMessage::new(vec![genesis], none));
    let invd: Vec<Inventory> = drain(&mut rx)
        .into_iter()
        .flat_map(|m| match m {
            NetworkMessage::Inv(inv) => inv,
            other => panic!("expected an inv, got {other:?}"),
        })
        .collect();
    assert_eq!(invd.len(), 500);
    let last = chain[499];
    assert_eq!(invd.last(), Some(&Inventory::Block(last)));

    // Another block of the page: no continuation.
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(chain[10])]);
    assert!(matches!(
        drain(&mut rx).as_slice(),
        [NetworkMessage::Block(_)]
    ));

    // The last one: the block, then the tip.
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(last)]);
    match drain(&mut rx).as_slice() {
        [NetworkMessage::Block(b), NetworkMessage::Inv(inv)] => {
            assert_eq!(b.block_hash(), last);
            assert_eq!(inv, &vec![Inventory::Block(tip)]);
        }
        other => panic!("expected the block and an inv of the tip, got {other:?}"),
    }
    // Once only.
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(last)]);
    assert!(matches!(
        drain(&mut rx).as_slice(),
        [NetworkMessage::Block(_)]
    ));

    // A short page sets none.
    pm.handle_getblocks(1, GetBlocksMessage::new(vec![chain[499]], none));
    drain(&mut rx);
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(tip)]);
    assert!(matches!(
        drain(&mut rx).as_slice(),
        [NetworkMessage::Block(_)]
    ));
}
