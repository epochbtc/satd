//! `getdata` for a block announced before it was connected (#1462): answered
//! when the connect has ended, with the block if it connected and with
//! nothing if it did not.

use super::*;
use crate::net::connecting::MAX_WAITING;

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
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let pm = PeerManager::new(
        chain_state,
        Arc::new(Mempool::new(1_000_000, 0)),
        Arc::new(FeeEstimator::new()),
        Network::Regtest,
        shutdown_rx,
    );
    let first = next_block(&pm, 1);
    pm.chain_state.accept_block(&first).expect("first block");
    (pm, dir)
}

/// A peer; `hb` if it asked for high-bandwidth relay.
fn add_peer(pm: &PeerManager, id: PeerId, hb: bool) -> mpsc::Receiver<NetworkMessage> {
    let addr = SocketAddr::from(([10, 65, 0, id as u8], 8333));
    let mut info = PeerInfo::new(id, addr, Direction::Inbound);
    info.state = PeerState::Connected;
    info.hb_from = hb;
    info.compact_blocks = hb;
    let (tx, rx) = mpsc::channel::<NetworkMessage>(64);
    pm.peers.write().insert(
        id,
        PeerHandle {
            info,
            msg_tx: tx.into(),
            disconnect: Arc::new(tokio::sync::Notify::new()),
            flow: Arc::new(crate::net::flow::PeerFlow::new()),
            last_getheaders_sent: None,
            last_mempool_served: None,
            tx_relay: Default::default(),
            fee_filter_sent: None,
            stats: PeerStats::new(NetTotals::new()),
        },
    );
    rx
}

/// A block on the tip, with `tag` in its coinbase.
fn next_block(pm: &PeerManager, tag: u8) -> bitcoin::Block {
    crate::mining::miner::build_block_to_script(
        &pm.chain_state,
        &Mempool::new(1_000_000, 0),
        bitcoin::ScriptBuf::new_op_return([tag]),
        None,
    )
    .expect("build block")
}

/// [`next_block`], claiming more than the subsidy: it passes everything
/// checked before the connect and fails in it (`bad-cb-amount`).
fn overpaid_block(pm: &PeerManager) -> bitcoin::Block {
    let mut block = next_block(pm, 9);
    let out = &mut block.txdata[0].output[0];
    out.value = bitcoin::Amount::from_sat(out.value.to_sat() + 1);
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    crate::chain::state::tests::grind_test_pow(&mut block);
    block
}

/// Connect `block`, running `during` after it has been announced and before
/// it is stored or connected, on the thread that connects it and under the
/// accept lock. A request that waited for that lock would never return.
fn connect_with(
    pm: &Arc<PeerManager>,
    block: &bitcoin::Block,
    during: impl Fn(&Arc<PeerManager>) + Send + Sync + 'static,
) -> Result<(), String> {
    let weak = Arc::downgrade(pm);
    pm.chain_state
        .set_pow_valid_block_hook(Box::new(move |b, height| {
            let pm = weak.upgrade().expect("the test holds it");
            pm.fast_announce(b, height);
            during(&pm);
        }));
    pm.chain_state
        .accept_block(block)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn backlog(pm: &PeerManager, id: PeerId) -> usize {
    pm.peer_sender(id).unwrap().queue().getdata_backlog()
}

fn drain(rx: &mut mpsc::Receiver<NetworkMessage>) -> Vec<NetworkMessage> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

/// Full, witness and compact, with the header known beforehand (a header
/// announcement) and not (`submitblock`): the request gets no answer while
/// the block is being connected, and the block once it is. Peer 2 asked for
/// high-bandwidth relay and so was told of it; peer 1 was not.
#[test]
fn a_request_during_the_connect_is_answered_after_it() {
    for kind in 0..3 {
        for header_first in [false, true] {
            for asker in [1, 2] {
                let (pm, _dir) = mk_pm();
                let mut rx1 = add_peer(&pm, 1, false);
                let mut rx2 = add_peer(&pm, 2, true);
                let block = next_block(&pm, 2);
                let hash = block.block_hash();
                if header_first {
                    pm.chain_state.accept_header(&block.header).unwrap();
                }
                let inv = [
                    Inventory::Block(hash),
                    Inventory::WitnessBlock(hash),
                    Inventory::CompactBlock(hash),
                ][kind];
                let what = format!("{inv:?} header_first={header_first} peer {asker}");
                connect_with(&pm, &block, move |pm| {
                    assert!(pm.connecting.is(&hash), "{inv:?}");
                    pm.handle_getdata(asker, vec![inv]);
                    assert_eq!(backlog(pm, asker), 1, "kept, not refused");
                    let sender = pm.peer_sender(asker).unwrap();
                    assert!(sender.queue().reading_paused(), "as in Core");
                    assert_eq!(pm.connecting.waiting(), 1);
                    // Looked at again before the end, it waits on.
                    pm.resume_deferred_getdata();
                    pm.resume_getdata(asker);
                    assert_eq!(backlog(pm, asker), 1);
                    assert_eq!(pm.connecting.waiting(), 1, "one place, asked twice");
                })
                .expect("connects");
                assert!(!pm.connecting.is(&hash), "{what}: the connect has ended");

                let announced = drain(&mut rx2);
                assert!(
                    matches!(announced.as_slice(), [NetworkMessage::CmpctBlock(_)]),
                    "{what}: {announced:?}"
                );
                assert!(drain(&mut rx1).is_empty(), "{what}: nothing yet");

                pm.resume_deferred_getdata();
                let rx = if asker == 1 { &mut rx1 } else { &mut rx2 };
                let sent = drain(rx);
                let served = match sent.as_slice() {
                    [NetworkMessage::Block(b)] if kind < 2 => b.block_hash(),
                    [NetworkMessage::CmpctBlock(c)] if kind == 2 => {
                        c.compact_block.header.block_hash()
                    }
                    other => panic!("{what}: {other:?}"),
                };
                assert_eq!(served, hash, "{what}");
                assert_eq!(backlog(&pm, asker), 0);
                assert!(!pm.peer_sender(asker).unwrap().queue().reading_paused());
                pm.resume_deferred_getdata();
                assert!(drain(rx).is_empty(), "{what}: answered once");
            }
        }
    }
}

/// A block that fails to connect is not served to the peers that waited, in
/// any form, and they are not told it is not found: what they got for it
/// before. The peer is read again.
#[test]
fn a_block_that_fails_to_connect_is_not_served() {
    for header_first in [false, true] {
        let (pm, _dir) = mk_pm();
        let mut rx = add_peer(&pm, 1, false);
        let _hb = add_peer(&pm, 2, true);
        let block = overpaid_block(&pm);
        let hash = block.block_hash();
        if header_first {
            pm.chain_state.accept_header(&block.header).unwrap();
        }
        connect_with(&pm, &block, move |pm| {
            pm.handle_getdata(
                1,
                vec![
                    Inventory::WitnessBlock(hash),
                    Inventory::Block(hash),
                    Inventory::CompactBlock(hash),
                ],
            );
            assert_eq!(backlog(pm, 1), 3);
        })
        .expect_err("overpays");
        assert_eq!(
            pm.chain_state.get_block_index(&hash).map(|e| e.status),
            Some(crate::storage::blockindex::BlockStatus::Invalid),
            "fixture: it failed in the connect"
        );
        assert!(!pm.connecting.is(&hash), "a failed connect has ended too");

        pm.resume_deferred_getdata();
        assert!(drain(&mut rx).is_empty(), "header_first={header_first}");
        assert_eq!(backlog(&pm, 1), 0);
        assert!(!pm.peer_sender(1).unwrap().queue().reading_paused());

        // Nor does asking again get anywhere.
        pm.handle_getdata(1, vec![Inventory::WitnessBlock(hash)]);
        assert!(drain(&mut rx).is_empty());
        assert_eq!(backlog(&pm, 1), 0);
    }
}

/// Entries behind the waiting one are answered after it, in order, and one
/// before it is not held up.
#[test]
fn the_order_of_answers_is_kept() {
    let (pm, _dir) = mk_pm();
    let mut rx = add_peer(&pm, 1, false);
    let _hb = add_peer(&pm, 2, true);
    let old = pm.chain_state.tip_hash();
    let block = next_block(&pm, 2);
    let hash = block.block_hash();
    connect_with(&pm, &block, move |pm| {
        pm.handle_getdata(
            1,
            vec![
                Inventory::WitnessBlock(old),
                Inventory::WitnessBlock(hash),
                Inventory::WitnessBlock(old),
            ],
        );
        assert_eq!(backlog(pm, 1), 2);
    })
    .unwrap();
    let hashes = |rx: &mut mpsc::Receiver<NetworkMessage>| -> Vec<_> {
        drain(rx)
            .into_iter()
            .map(|m| match m {
                NetworkMessage::Block(b) => b.block_hash(),
                other => panic!("{other:?}"),
            })
            .collect()
    };
    assert_eq!(hashes(&mut rx), vec![old]);
    pm.resume_deferred_getdata();
    assert_eq!(hashes(&mut rx), vec![hash, old]);
}

/// Nothing is learned of a block that was announced to nobody: a request
/// during its connect is answered as before, at once.
#[test]
fn a_block_announced_to_nobody_does_not_wait() {
    for header_first in [false, true] {
        let (pm, _dir) = mk_pm();
        // No peer asked for high-bandwidth relay.
        let mut rx = add_peer(&pm, 1, false);
        let block = next_block(&pm, 2);
        let hash = block.block_hash();
        if header_first {
            pm.chain_state.accept_header(&block.header).unwrap();
        }
        connect_with(&pm, &block, move |pm| {
            assert!(!pm.connecting.is(&hash));
            pm.handle_getdata(1, vec![Inventory::WitnessBlock(hash)]);
            assert_eq!(backlog(pm, 1), 0);
            assert_eq!(pm.connecting.waiting(), 0);
        })
        .unwrap();
        let sent = drain(&mut rx);
        if header_first {
            assert!(sent.is_empty(), "ignored, as a stale block is: {sent:?}");
        } else {
            assert!(
                matches!(sent.as_slice(), [NetworkMessage::NotFound(_)]),
                "{sent:?}"
            );
        }
    }
}

/// While one block is being connected, a side-branch block, an invalidated
/// one and one known only as a header are still ignored at once.
#[test]
fn other_blocks_off_the_chain_are_still_ignored() {
    let (pm, _dir) = mk_pm();
    let mut rx = add_peer(&pm, 1, false);
    let _hb = add_peer(&pm, 2, true);
    // Invalidated after it connected, and a side-branch block never
    // connected: both at height 2, the tip another block.
    let invalid = next_block(&pm, 3);
    let side = next_block(&pm, 4);
    let tip = next_block(&pm, 5);
    pm.chain_state.accept_block(&invalid).unwrap();
    pm.chain_state
        .invalidate_block(invalid.block_hash())
        .unwrap();
    pm.chain_state.accept_block(&tip).unwrap();
    pm.chain_state.accept_block(&side).unwrap();
    assert_eq!(pm.chain_state.tip_hash(), tip.block_hash());
    let mut header_only = next_block(&pm, 6);
    header_only.header.time += 1;
    crate::chain::state::tests::grind_test_pow(&mut header_only);
    pm.chain_state.accept_header(&header_only.header).unwrap();
    let others = [
        invalid.block_hash(),
        side.block_hash(),
        header_only.block_hash(),
    ];

    let block = next_block(&pm, 7);
    let hash = block.block_hash();
    connect_with(&pm, &block, move |pm| {
        assert!(pm.connecting.is(&hash));
        for other in others {
            for inv in [
                Inventory::Block(other),
                Inventory::WitnessBlock(other),
                Inventory::CompactBlock(other),
            ] {
                pm.handle_getdata(1, vec![inv]);
                assert_eq!(backlog(pm, 1), 0, "{inv:?} does not wait");
            }
        }
        assert_eq!(pm.connecting.waiting(), 0);
    })
    .unwrap();
    pm.resume_deferred_getdata();
    assert!(drain(&mut rx).is_empty());
}

/// A peer that disconnects while it waits is forgotten, by any way out.
#[test]
fn a_waiting_peer_that_disconnects_is_forgotten() {
    for way in 0..4 {
        let (pm, _dir) = mk_pm();
        let _rx = add_peer(&pm, 1, false);
        let _hb = add_peer(&pm, 2, true);
        let block = next_block(&pm, 2);
        let hash = block.block_hash();
        connect_with(&pm, &block, move |pm| {
            pm.handle_getdata(1, vec![Inventory::WitnessBlock(hash)]);
            assert_eq!(pm.connecting.waiting(), 1);
            match way {
                0 => pm.handle_peer_disconnected(1),
                1 => pm.add_ban_score(1, BAN_THRESHOLD, "test"),
                2 => assert!(pm.disconnect_by_id(1)),
                _ => {
                    pm.set_network_active(true);
                    pm.set_network_active(false);
                }
            }
            assert_eq!(pm.connecting.waiting(), 0, "way {way}");
        })
        .unwrap();
        assert!(pm.connecting.take_ready().is_empty());
        pm.resume_deferred_getdata();
    }
}

/// With every place taken, a request is answered as it would be if the block
/// were not being connected.
#[test]
fn a_request_past_the_bound_is_ignored() {
    let (pm, _dir) = mk_pm();
    let mut rx = add_peer(&pm, 1, false);
    let _hb = add_peer(&pm, 2, true);
    let block = next_block(&pm, 2);
    let hash = block.block_hash();
    connect_with(&pm, &block, move |pm| {
        for id in 0..MAX_WAITING as PeerId {
            pm.connecting.defer(1_000_000 + id, &hash);
        }
        pm.handle_getdata(1, vec![Inventory::WitnessBlock(hash)]);
        assert_eq!(backlog(pm, 1), 0);
        assert_eq!(pm.connecting.waiting(), MAX_WAITING);
    })
    .unwrap();
    pm.resume_deferred_getdata();
    assert!(drain(&mut rx).is_empty());
}

/// The connect ends between the check that found it running and the wait:
/// the request is judged again at once, with nobody left to resume it.
#[test]
fn a_connect_that_ends_during_the_check_does_not_lose_the_request() {
    let (pm, _dir) = mk_pm();
    let hash = bitcoin::BlockHash::from_byte_array([7; 32]);
    pm.connecting.begin(hash);
    assert_eq!(
        pm.block_request_refusal(1, &hash),
        Some(BlockRefusal::Connecting)
    );
    // Here the block was never stored, so that is as an unknown one.
    *pm.connecting.before_defer.lock() = Some(|c| c.end_current());
    let mut rx = add_peer(&pm, 1, false);
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(hash)]);
    assert_eq!(backlog(&pm, 1), 0);
    let sent = drain(&mut rx);
    assert!(
        matches!(sent.as_slice(), [NetworkMessage::NotFound(_)]),
        "{sent:?}"
    );
}

/// The end of the connect wakes the P2P loop when somebody waits, and the
/// loop resumes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_of_the_connect_wakes_the_loop() {
    let (pm, _dir) = mk_pm();
    let mut rx = add_peer(&pm, 1, false);
    let _hb = add_peer(&pm, 2, true);
    let block = next_block(&pm, 2);
    let hash = block.block_hash();
    connect_with(&pm, &block, move |pm| {
        pm.handle_getdata(1, vec![Inventory::WitnessBlock(hash)]);
    })
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), pm.drain_now.notified())
        .await
        .expect("the loop is woken");

    let pm_run = pm.clone();
    let run = tokio::spawn(async move { pm_run.run().await });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut sent = Vec::new();
    while sent.is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
        sent = drain(&mut rx);
    }
    run.abort();
    assert!(
        matches!(sent.first(), Some(NetworkMessage::Block(b)) if b.block_hash() == hash),
        "{sent:?}"
    );
}

/// The tip moves a little before the end of `accept_block`: a block that is
/// on the active chain is served then, and does not wait for the rest.
#[test]
fn a_block_already_on_the_chain_does_not_wait() {
    let (pm, _dir) = mk_pm();
    let mut rx = add_peer(&pm, 1, false);
    let tip = pm.chain_state.tip_hash();
    pm.connecting.begin(tip);
    pm.handle_getdata(1, vec![Inventory::WitnessBlock(tip)]);
    assert_eq!(pm.connecting.waiting(), 0);
    let sent = drain(&mut rx);
    assert!(
        matches!(sent.as_slice(), [NetworkMessage::Block(b)] if b.block_hash() == tip),
        "{sent:?}"
    );
}

/// The regression (#1462), through nothing but the manager's own loop: the
/// peer that asked while the block was being connected gets it. It used to
/// get no answer (header known) or `notfound` (header not known).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loop_answers_a_request_made_during_the_connect() {
    for header_first in [true, false] {
        let (pm, _dir) = mk_pm();
        let mut rx = add_peer(&pm, 1, true);
        let block = next_block(&pm, 2);
        let hash = block.block_hash();
        if header_first {
            pm.chain_state.accept_header(&block.header).unwrap();
        }
        connect_with(&pm, &block, move |pm| {
            pm.handle_getdata(1, vec![Inventory::WitnessBlock(hash)]);
        })
        .unwrap();
        let pm_run = pm.clone();
        let run = tokio::spawn(async move { pm_run.run().await });
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut sent = Vec::new();
        let is_block =
            |m: &NetworkMessage| matches!(m, NetworkMessage::Block(b) if b.block_hash() == hash);
        while !sent.iter().any(is_block) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            sent.extend(drain(&mut rx));
        }
        run.abort();
        assert!(
            sent.iter().any(is_block),
            "header_first={header_first}: {sent:?}"
        );
        assert!(
            !sent
                .iter()
                .any(|m| matches!(m, NetworkMessage::NotFound(_))),
            "{sent:?}"
        );
    }
}
