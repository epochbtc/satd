//! What happens to a peer whose misbehaviour reaches the threshold: Core's
//! `MaybeDiscourageAndDisconnect` (`net_processing.cpp`), against a live
//! `PeerManager`.

use super::*;
use crate::net::flow::InFlight;
use bitcoin::Network;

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

/// A connected peer at `addr`.
fn peer(id: PeerId, addr: &str, direction: Direction) -> PeerInfo {
    let mut info = PeerInfo::new(id, addr.parse().unwrap(), direction);
    info.state = PeerState::Connected;
    info
}

fn add_peer(pm: &PeerManager, info: PeerInfo) -> mpsc::Receiver<NetworkMessage> {
    let (tx, rx) = mpsc::channel::<NetworkMessage>(8);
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

/// What became of a peer after it misbehaved.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Still connected, nothing discouraged.
    Kept,
    /// Disconnected, nothing discouraged.
    Disconnected,
    /// Disconnected, and its address discouraged.
    Discouraged,
}

fn outcome(pm: &PeerManager, id: PeerId) -> Outcome {
    let connected = pm.peers.read().contains_key(&id);
    let banned = pm.discouraged_count() > 0;
    match (connected, banned) {
        (true, false) => Outcome::Kept,
        (false, false) => Outcome::Disconnected,
        (false, true) => Outcome::Discouraged,
        (true, true) => panic!("peer {id} is still connected, but something was discouraged"),
    }
}

/// Core's ladder, rung by rung. A `noban` peer and a manual connection are
/// never punished ("Not punishing noban peer", "Not punishing manually
/// connected peer"), whatever their address. A peer on a local address is
/// disconnected but its address is not discouraged, "since that would
/// discourage all peers on the same local address": every inbound onion peer
/// and every local integration shares 127.0.0.1. Anyone else is disconnected
/// and its address punished (satd bans it for `-bantime`).
#[test]
fn misbehaviour_follows_cores_ladder() {
    use crate::net::permissions::NetPermissions;
    let noban = |mut info: PeerInfo| {
        info.permissions = NetPermissions {
            noban: true,
            ..NetPermissions::NONE
        };
        info
    };
    let manual = |mut info: PeerInfo| {
        info.conn_type = ConnType::Manual;
        info
    };
    let onion = |mut info: PeerInfo| {
        info.inbound_onion = true;
        info
    };
    let cases: Vec<(&str, PeerInfo, Outcome)> = vec![
        (
            "an inbound peer",
            peer(1, "10.62.0.1:50000", Direction::Inbound),
            Outcome::Discouraged,
        ),
        (
            "an outbound peer",
            peer(1, "10.62.0.2:8333", Direction::Outbound),
            Outcome::Discouraged,
        ),
        // Private, but not local: Core's `IsLocal` is loopback and 0.0.0.0/8.
        (
            "a peer on a private network",
            peer(1, "192.168.7.5:8333", Direction::Inbound),
            Outcome::Discouraged,
        ),
        (
            "a noban peer",
            noban(peer(1, "10.62.0.3:50000", Direction::Inbound)),
            Outcome::Kept,
        ),
        (
            "a manual peer",
            manual(peer(1, "10.62.0.4:8333", Direction::Outbound)),
            Outcome::Kept,
        ),
        // Manual comes before local in the ladder.
        (
            "a manual peer on loopback",
            manual(peer(1, "127.0.0.1:8333", Direction::Outbound)),
            Outcome::Kept,
        ),
        (
            "a peer on 127.0.0.1",
            peer(1, "127.0.0.1:50000", Direction::Inbound),
            Outcome::Disconnected,
        ),
        (
            "a peer elsewhere in 127.0.0.0/8",
            peer(1, "127.5.6.7:50000", Direction::Inbound),
            Outcome::Disconnected,
        ),
        (
            "a peer on ::1",
            peer(1, "[::1]:50000", Direction::Inbound),
            Outcome::Disconnected,
        ),
        // What a dual-stack listener reports for an IPv4 loopback peer.
        (
            "a peer on ::ffff:127.0.0.1",
            peer(1, "[::ffff:127.0.0.1]:50000", Direction::Inbound),
            Outcome::Disconnected,
        ),
        (
            "an inbound onion peer",
            onion(peer(1, "127.0.0.1:50000", Direction::Inbound)),
            Outcome::Disconnected,
        ),
        // Tor on another host (`-bind=<lan address>:<port>=onion`): the
        // address is the Tor host's, shared by every onion peer, so it is not
        // banned either. See `misbehaviour_action`.
        (
            "an inbound onion peer forwarded from another host",
            onion(peer(1, "192.168.1.20:50000", Direction::Inbound)),
            Outcome::Disconnected,
        ),
        (
            "an outbound peer on loopback",
            peer(1, "127.0.0.1:8333", Direction::Outbound),
            Outcome::Disconnected,
        ),
    ];
    for (case, info, expected) in cases {
        let (pm, _dir) = mk_pm();
        let _rx = add_peer(&pm, info);
        pm.add_ban_score(1, BAN_THRESHOLD, "test");
        assert_eq!(outcome(&pm, 1), expected, "{case}");
    }
}

/// An outbound onion peer's socket address is the `0.0.0.0` placeholder all
/// onion peers share, not its address. Core punishes the onion address
/// itself, which is not a local one; satd discourages that host, and leaves the
/// placeholder alone.
#[test]
fn a_misbehaving_outbound_onion_peer_is_discouraged_by_its_onion_host() {
    let host = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    let (pm, _dir) = mk_pm();
    let mut info = peer(1, "0.0.0.0:8333", Direction::Outbound);
    info.onion_host = Some(host.to_string());
    let _rx = add_peer(&pm, info);
    pm.add_ban_score(1, BAN_THRESHOLD, "test");

    assert!(
        !pm.peers.read().contains_key(&1),
        "the peer is disconnected"
    );
    let now = crate::time::now_secs();
    assert!(
        pm.is_onion_discouraged(host),
        "its onion host is discouraged"
    );
    assert!(
        !pm.ban_list.read().is_onion_banned(host, now),
        "and not banned"
    );
    assert!(
        !pm.is_addr_banned_or_discouraged(&"0.0.0.0:8333".parse().unwrap()),
        "the shared placeholder is not a peer's address"
    );
}

/// Neither a `noban` peer nor a manual one is punished however often it
/// misbehaves, and a score that stays under the threshold punishes no one.
#[test]
fn kept_peers_stay_however_often_they_misbehave() {
    use crate::net::permissions::NetPermissions;
    for case in ["noban", "manual"] {
        let (pm, _dir) = mk_pm();
        let mut info = peer(1, "10.62.0.5:8333", Direction::Outbound);
        match case {
            "noban" => {
                info.permissions = NetPermissions {
                    noban: true,
                    ..NetPermissions::NONE
                }
            }
            _ => info.conn_type = ConnType::Manual,
        }
        let _rx = add_peer(&pm, info);
        for _ in 0..5 {
            pm.add_ban_score(1, BAN_THRESHOLD, "test");
        }
        pm.add_ban_score(1, 1, "test");
        assert_eq!(outcome(&pm, 1), Outcome::Kept, "{case}");
    }

    // The must-succeed half: an ordinary peer is punished once its score
    // reaches the threshold, and not before.
    let (pm, _dir) = mk_pm();
    let _rx = add_peer(&pm, peer(1, "10.62.0.6:8333", Direction::Outbound));
    pm.add_ban_score(1, BAN_THRESHOLD - 1, "test");
    assert_eq!(outcome(&pm, 1), Outcome::Kept, "under the threshold");
    pm.add_ban_score(1, 1, "test");
    assert_eq!(outcome(&pm, 1), Outcome::Discouraged, "at the threshold");
}

/// The case that matters most, through the message handler: a `getblocktxn`
/// naming an index past the end of the block is `Misbehaving` in Core
/// (`SendBlockTransactions`, "getblocktxn with out-of-bounds tx indices").
/// From an inbound onion peer it disconnects that peer and discourages nothing, so
/// the next onion peer still gets in; from an ordinary peer the address is
/// discouraged.
#[test]
fn an_out_of_range_getblocktxn_from_an_inbound_onion_peer_bans_nothing() {
    let (pm, _dir) = mk_pm();
    let mempool = Mempool::new(1_000_000, 0);
    let block = crate::mining::miner::build_block_to_script(
        &pm.chain_state,
        &mempool,
        bitcoin::ScriptBuf::new_op_return([0x2au8; 4]),
        None,
    )
    .expect("mine a regtest block");
    pm.chain_state
        .accept_block(&block)
        .expect("accept the block");
    let request = || {
        NetworkMessage::GetBlockTxn(bitcoin::p2p::message_compact_blocks::GetBlockTxn {
            txs_request: bitcoin::bip152::BlockTransactionsRequest {
                block_hash: block.block_hash(),
                indexes: vec![5],
            },
        })
    };

    let mut onion = peer(1, "127.0.0.1:50000", Direction::Inbound);
    onion.inbound_onion = true;
    let _rx = add_peer(&pm, onion);
    pm.handle_message(1, request(), InFlight::adopt(None));
    assert!(
        !pm.peers.read().contains_key(&1),
        "the onion peer is disconnected"
    );
    assert_eq!(pm.discouraged_count(), 0, "and nothing is discouraged");
    assert!(
        !pm.is_addr_banned_or_discouraged(&"127.0.0.1:50001".parse().unwrap()),
        "the next onion peer is not refused"
    );

    let ordinary: SocketAddr = "10.62.0.7:50000".parse().unwrap();
    let _rx = add_peer(&pm, peer(2, "10.62.0.7:50000", Direction::Inbound));
    pm.handle_message(2, request(), InFlight::adopt(None));
    assert!(
        !pm.peers.read().contains_key(&2),
        "the ordinary peer is disconnected"
    );
    assert!(
        pm.is_addr_discouraged(&ordinary),
        "and its address discouraged"
    );
    assert!(
        pm.list_banned().is_empty(),
        "which listbanned does not show"
    );
}

/// Core #35832: a `getblocktxn` naming no index has no legitimate use, and
/// answering it costs a block read, or for a block deeper than
/// `MAX_BLOCKTXN_DEPTH` a whole block upload, for a 33-byte request. Core
/// disconnects the sender without a misbehaviour score. The must-succeed half:
/// the same block asked for with one index is answered and the peer stays.
#[test]
fn an_empty_getblocktxn_disconnects_without_a_ban_or_a_reply() {
    let (pm, _dir) = mk_pm();
    let mempool = Mempool::new(1_000_000, 0);
    let block = crate::mining::miner::build_block_to_script(
        &pm.chain_state,
        &mempool,
        bitcoin::ScriptBuf::new_op_return([0x2au8; 4]),
        None,
    )
    .expect("mine a regtest block");
    pm.chain_state
        .accept_block(&block)
        .expect("accept the block");
    let request = |indexes: Vec<u64>| {
        NetworkMessage::GetBlockTxn(bitcoin::p2p::message_compact_blocks::GetBlockTxn {
            txs_request: bitcoin::bip152::BlockTransactionsRequest {
                block_hash: block.block_hash(),
                indexes,
            },
        })
    };

    let mut rx = add_peer(&pm, peer(1, "10.62.0.8:50000", Direction::Inbound));
    pm.handle_message(1, request(vec![0]), InFlight::adopt(None));
    assert_eq!(
        outcome(&pm, 1),
        Outcome::Kept,
        "a one-index request keeps the peer"
    );
    assert!(
        matches!(rx.try_recv(), Ok(NetworkMessage::BlockTxn(_))),
        "and is answered with blocktxn"
    );

    pm.handle_message(1, request(vec![]), InFlight::adopt(None));
    assert_eq!(
        outcome(&pm, 1),
        Outcome::Disconnected,
        "an empty request disconnects, bans nothing"
    );
    assert!(
        !matches!(
            rx.try_recv(),
            Ok(NetworkMessage::BlockTxn(_) | NetworkMessage::Block(_))
        ),
        "and is not answered"
    );
}

/// Core's `ConnectedThroughNetwork`: a peer that came in on the onion
/// listener is on the onion network, whatever its socket address, and
/// `getpeerinfo.network` says so (`net.cpp`, `rpc/net.cpp`).
#[test]
fn getpeerinfo_reports_an_inbound_onion_peer_as_onion() {
    let stats = PeerStats::new(NetTotals::new());
    let mut info = peer(1, "127.0.0.1:50000", Direction::Inbound);
    assert_eq!(info.to_rpc_json(&stats)["network"], "not_publicly_routable");
    info.inbound_onion = true;
    assert_eq!(info.to_rpc_json(&stats)["network"], "onion");
}

/// The accept path records which listener a peer came in on.
#[tokio::test]
async fn a_peer_accepted_on_the_onion_listener_is_marked_inbound_onion() {
    use crate::net::permissions::NetPermissions;
    for inbound_onion in [false, true] {
        let (pm, _dir) = mk_pm();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialer = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
        let (dialed, accepted) = tokio::join!(dialer, listener.accept());
        let (_dialed, (accepted, peer_addr)) = (dialed.unwrap(), accepted.unwrap());
        pm.accept_inbound_with_perms(accepted, peer_addr, NetPermissions::NONE, inbound_onion);
        let peers = pm.peers.read();
        let marked: Vec<bool> = peers.values().map(|h| h.info.inbound_onion).collect();
        assert_eq!(
            marked,
            vec![inbound_onion],
            "accepted with inbound_onion = {inbound_onion}"
        );
    }
}

/// A stored block refused as `time-too-new` is not the sender's fault (Core's
/// `MaybePunishNodeForBlock` charges nothing for `BLOCK_TIME_FUTURE`); the
/// other refusals `store_block` returns are. Perturbation: drop the
/// `TimeTooNew` arm and the first assertion fails.
#[test]
fn a_block_ahead_of_the_clock_is_not_charged_to_its_sender() {
    use crate::chain::connect::ConnectError;
    use crate::chain::state::ChainError;
    use crate::validation::ValidationError;
    assert!(!PeerManager::store_error_is_the_blocks(
        &ChainError::Validation(ValidationError::TimeTooNew)
    ));
    assert!(PeerManager::store_error_is_the_blocks(
        &ChainError::Validation(ValidationError::TimeTooOld)
    ));
    assert!(PeerManager::store_error_is_the_blocks(
        &ChainError::Connect(ConnectError::LocktimeNotFinal)
    ));
    assert!(PeerManager::store_error_is_the_blocks(
        &ChainError::Connect(ConnectError::BadCoinbaseHeight)
    ));
    assert!(!PeerManager::store_error_is_the_blocks(
        &ChainError::Connect(ConnectError::Interrupted)
    ));
}

/// The sender of a stored block that fails when the connector reaches it is
/// charged for it, as Core's `BlockChecked` charges `mapBlockSource` (#544).
/// A block that connected is forgotten, so a later failure of the same hash
/// (it cannot happen, but a stale entry would) charges no one.
#[test]
fn the_source_of_a_block_that_fails_to_connect_is_charged() {
    use bitcoin::hashes::Hash as _;
    let (pm, _dir) = mk_pm();
    let _rx = add_peer(&pm, peer(1, "10.62.0.1:50000", Direction::Inbound));
    let _rx2 = add_peer(&pm, peer(2, "10.62.0.2:50000", Direction::Inbound));
    let bad = bitcoin::BlockHash::from_byte_array([1; 32]);
    let good = bitcoin::BlockHash::from_byte_array([2; 32]);
    pm.block_sources.lock().record(bad, 1);
    pm.block_sources.lock().record(good, 2);

    pm.ibd_block_connected(&good);
    pm.punish_block_source(&good, "bad-txns-inputs-missingorspent");
    assert!(
        pm.peers.read().contains_key(&2),
        "a connected block's sender is not charged"
    );

    pm.punish_block_source(&bad, "block-script-verify-flag-failed");
    assert_eq!(outcome(&pm, 1), Outcome::Discouraged);
}

/// Which refusals in the block processor charge the sender: Core's
/// `MaybePunishNodeForBlock`. Verdicts on the block's contents and header
/// rules do; a block ahead of the clock, a mutation (charged before the
/// block reaches the processor), and this node's own storage faults do not.
#[test]
fn block_processor_refusals_charge_the_sender_as_core_does() {
    use crate::chain::connect::ConnectError;
    use crate::chain::state::ChainError;
    use crate::validation::ValidationError;
    let charged = |e: ChainError| PeerManager::block_error_is_the_blocks(&e);
    assert!(charged(ChainError::Connect(ConnectError::LocktimeNotFinal)));
    assert!(charged(ChainError::Connect(
        ConnectError::BadCoinbaseHeight
    )));
    assert!(charged(ChainError::Validation(ValidationError::TimeTooOld)));
    assert!(charged(ChainError::CheckpointMismatch(10)));
    assert!(charged(ChainError::ForkBeforeCheckpoint(10)));
    assert!(!charged(ChainError::Validation(
        ValidationError::TimeTooNew
    )));
    assert!(!charged(ChainError::Validation(
        ValidationError::BadMerkleRoot
    )));
    assert!(!charged(ChainError::Connect(ConnectError::Interrupted)));
    assert!(!charged(ChainError::FlatFile("disk".into())));
}

/// A reorg that fails on a stored ancestor charges the peer that sent the
/// ancestor, not the peer whose block triggered the reorg. Peer A sends a
/// side block that spends a coin that does not exist; it stores fine and
/// fails only when connected. Peer B sends its child, which out-works the
/// tip, so the reorg reconnects A's block and fails there. Perturbation:
/// charge `sender` unconditionally and B is banned, A kept.
#[test]
fn a_reorg_that_fails_on_a_stored_ancestor_charges_that_ancestors_sender() {
    use crate::chain::state::tests::{build_test_block, build_test_block_spending};
    use bitcoin::hashes::Hash as _;
    let (pm, _dir) = mk_pm();
    let _a = add_peer(&pm, peer(1, "10.62.0.1:50000", Direction::Inbound));
    let _b = add_peer(&pm, peer(2, "10.62.0.2:50000", Direction::Inbound));
    let cs = &pm.chain_state;
    let genesis = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
    let t = 1_710_000_000;
    let b1 = build_test_block(genesis, 1, t + 600);
    let b2 = build_test_block(b1.block_hash(), 2, t + 1200);
    cs.accept_block(&b1).unwrap();
    cs.accept_block(&b2).unwrap();

    let missing = bitcoin::OutPoint {
        txid: bitcoin::Txid::from_byte_array([9; 32]),
        vout: 0,
    };
    let s2 = build_test_block_spending(b1.block_hash(), 2, t + 1201, missing);
    assert!(matches!(
        cs.accept_block(&s2),
        Ok(crate::chain::state::BlockAcceptance::Stored(_))
    ));
    pm.block_sources.lock().record(s2.block_hash(), 1);

    let s3 = build_test_block(s2.block_hash(), 3, t + 1800);
    let err = cs.accept_block(&s3).expect_err("the reorg fails on s2");
    assert!(PeerManager::block_error_is_the_blocks(&err), "{err:?}");
    pm.charge_refused_block(&s3, 2, false, &err);

    assert!(
        pm.peers.read().contains_key(&2),
        "the peer whose block triggered the reorg is not charged"
    );
    assert!(
        !pm.peers.read().contains_key(&1),
        "the peer that sent the failing block is"
    );
}

/// When the refused block is the one that failed, its sender is charged,
/// unless it was rebuilt from a compact block.
#[test]
fn a_block_that_fails_itself_charges_its_sender_unless_rebuilt() {
    use crate::chain::state::tests::{build_test_block, build_test_block_spending};
    use bitcoin::hashes::Hash as _;
    let missing = bitcoin::OutPoint {
        txid: bitcoin::Txid::from_byte_array([9; 32]),
        vout: 0,
    };
    for (via_compact, charged) in [(false, true), (true, false)] {
        let (pm, _dir) = mk_pm();
        let _a = add_peer(&pm, peer(1, "10.62.0.1:50000", Direction::Inbound));
        let cs = &pm.chain_state;
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
        let b1 = build_test_block(genesis, 1, 1_710_000_600);
        cs.accept_block(&b1).unwrap();
        let bad = build_test_block_spending(b1.block_hash(), 2, 1_710_001_200, missing);
        let err = cs.accept_block(&bad).expect_err("missing input");
        pm.charge_refused_block(&bad, 1, via_compact, &err);
        assert_eq!(
            !pm.peers.read().contains_key(&1),
            charged,
            "via_compact = {via_compact}"
        );
    }
}

/// A header forking below the last checkpoint in the index
/// (`bad-fork-prior-to-checkpoint`) is `BLOCK_CHECKPOINT`, which Core's
/// `MaybePunishNodeForBlock` answers with `Misbehaving`: the sender is
/// discouraged at once, as for any other invalid header.
/// A peer re-sending the main chain's headers below the checkpoint is not
/// charged at all.
#[test]
fn a_header_forking_below_the_last_checkpoint_bans_its_sender() {
    use crate::chain::checkpoints::Checkpoint;
    use crate::chain::state::tests::build_test_block;
    let (pm, _dir) = {
        use crate::chain::state::AssumeValid;
        use crate::storage::db::InMemoryStore;
        use crate::storage::flatfile::FlatFileManager;
        let dir = tempfile::TempDir::new().unwrap();
        let mut cs = ChainState::new(
            Box::new(InMemoryStore::new()),
            FlatFileManager::new(&dir.path().join("blocks")).unwrap(),
            Chain::Regtest,
            Box::new(crate::validation::script::NoopVerifier),
            AssumeValid::Disabled,
            450,
            4,
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let mut parent = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
        let mut blocks = Vec::new();
        for h in 1..=4 {
            let b = build_test_block(parent, h, 1_707_000_000 + h);
            parent = b.block_hash();
            blocks.push(b);
        }
        cs.set_checkpoints_for_test(vec![Checkpoint {
            height: 4,
            hash: parent,
        }]);
        for b in &blocks {
            cs.accept_block(b).expect("connect fixture block");
        }
        let mempool = Arc::new(Mempool::new(1_000_000, 0));
        let fee_estimator = Arc::new(FeeEstimator::new());
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        (
            PeerManager::new(Arc::new(cs), mempool, fee_estimator, shutdown_rx),
            dir,
        )
    };
    let _rx1 = add_peer(&pm, peer(1, "10.63.0.1:50000", Direction::Inbound));
    let _rx2 = add_peer(&pm, peer(2, "10.63.0.2:50000", Direction::Inbound));
    let h1 = pm
        .chain_state
        .get_block_hash_by_height(1)
        .expect("height 1");
    let h2 = pm
        .chain_state
        .get_block_hash_by_height(2)
        .expect("height 2");

    let known = pm.chain_state.get_block_index(&h2).expect("indexed").header;
    pm.handle_headers(2, vec![known]);
    assert_eq!(
        outcome(&pm, 2),
        Outcome::Kept,
        "a known main-chain header charges nothing"
    );

    let fork = build_test_block(h1, 2, 1_707_100_002);
    pm.handle_headers(1, vec![fork.header]);
    assert!(pm.chain_state.get_block_index(&fork.block_hash()).is_none());
    assert_eq!(outcome(&pm, 1), Outcome::Discouraged);
}

fn v6_peer(id: PeerId, i: u32) -> PeerInfo {
    let mut b = [0u8; 16];
    b[..2].copy_from_slice(&[0x20, 0x01]);
    b[12..].copy_from_slice(&i.to_be_bytes());
    let addr = SocketAddr::new(std::net::IpAddr::from(b), 8333);
    peer(id, &addr.to_string(), Direction::Inbound)
}

/// #1415: a misbehaving peer is discouraged in memory, as in Core, not banned
/// into `banlist.json`. A stream of misbehaving peers from fresh addresses
/// leaves the set at its cap and never writes the file, and `listbanned`
/// (the operator's bans) stays empty. satd banned each address for
/// `-bantime` into an unbounded list and rewrote the file at every one.
#[test]
fn many_misbehaving_peers_stay_at_the_cap_and_never_write_the_banlist() {
    let (pm, dir) = mk_pm();
    let (recreated, _) = pm.load_banlist(dir.path());
    assert!(recreated);
    let path = dir.path().join("banlist.json");
    assert!(path.exists(), "the load writes the empty list");
    std::fs::remove_file(&path).unwrap();

    let n = crate::net::ban::DISCOURAGED_MAX as u32 + 10_000;
    for i in 0..n {
        let id = PeerId::from(i) + 1;
        let _rx = add_peer(&pm, v6_peer(id, i));
        pm.add_ban_score(id, BAN_THRESHOLD, "test");
        assert!(!pm.peers.read().contains_key(&id));
    }
    assert_eq!(pm.discouraged_count(), crate::net::ban::DISCOURAGED_MAX);
    assert!(pm.ban_list.read().is_empty(), "nothing is banned");
    assert!(pm.list_banned().is_empty());
    pm.flush_banlist();
    assert!(!path.exists(), "and banlist.json is never written");

    let newest = v6_peer(0, n - 1).addr;
    let oldest = v6_peer(0, 0).addr;
    assert!(pm.is_addr_discouraged(&newest));
    assert!(!pm.is_addr_discouraged(&oldest), "the oldest is forgotten");
}

/// The operator's `setban` is still persisted and matches every address in
/// the subnet, after a restart too.
#[test]
fn a_manual_ban_persists_and_matches_by_subnet() {
    let (pm, dir) = mk_pm();
    pm.load_banlist(dir.path());
    let now = crate::time::now_secs();
    let target = crate::net::ban::parse_ban_target("10.64.0.0/16").unwrap();
    pm.set_ban_subnet(&target, true, now, now + 3600).unwrap();

    let (pm2, _dir2) = mk_pm();
    let (recreated, _) = pm2.load_banlist(dir.path());
    assert!(!recreated);
    assert_eq!(pm2.list_banned().len(), 1);
    assert!(pm2.is_addr_banned(&"10.64.3.4:8333".parse().unwrap()));
    assert!(!pm2.is_addr_banned(&"10.65.0.1:8333".parse().unwrap()));
    assert!(!pm2.is_addr_discouraged(&"10.64.3.4:8333".parse().unwrap()));
}

/// A discouraged address is not dialled automatically, and its `addr`
/// entries are not learned, as Core skips `IsDiscouraged || IsBanned`.
#[tokio::test]
async fn a_discouraged_address_is_not_dialled() {
    let (pm, _dir) = mk_pm();
    let addr: SocketAddr = "10.66.0.1:8333".parse().unwrap();
    pm.discouraged
        .write()
        .insert(crate::net::ban::DiscourageKey::ip(addr.ip()));
    let err = pm
        .connect_peer_addr_automatic(&PeerAddr::Socket(addr))
        .await
        .expect_err("a discouraged address is not dialled");
    assert!(err.contains("discouraged"), "{err}");
    assert!(pm.is_peer_addr_banned_or_discouraged(&PeerAddr::Socket(addr)));
}

/// Core admits a discouraged inbound peer only while inbound slots are not
/// (almost) full, and marks it to be evicted first (`prefer_evict`).
#[tokio::test]
async fn a_discouraged_inbound_peer_is_admitted_only_with_slots_free() {
    use crate::net::permissions::NetPermissions;
    let (pm, _dir) = mk_pm();
    pm.set_max_connections(pm.max_automatic_outbound() + 2);
    assert_eq!(pm.max_inbound(), 2);
    pm.discouraged
        .write()
        .insert(crate::net::ban::DiscourageKey::ip(
            "127.0.0.1".parse().unwrap(),
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut keep = Vec::new();
    let accept = || async {
        let dialer = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
        let (dialed, accepted) = tokio::join!(dialer, listener.accept());
        let (accepted, peer_addr) = accepted.unwrap();
        pm.accept_inbound_with_perms(accepted, peer_addr, NetPermissions::NONE, false);
        dialed.unwrap()
    };
    keep.push(accept().await);
    {
        let peers = pm.peers.read();
        assert_eq!(peers.len(), 1, "admitted while slots are free");
        assert!(peers.values().all(|h| h.info.prefer_evict));
    }
    keep.push(accept().await);
    assert_eq!(pm.peers.read().len(), 1, "refused with one slot left");

    // The must-succeed half: the same address, not discouraged, takes the
    // last slot.
    *pm.discouraged.write() = crate::net::ban::DiscourageSet::default();
    keep.push(accept().await);
    let peers = pm.peers.read();
    assert_eq!(peers.len(), 2);
    assert_eq!(peers.values().filter(|h| h.info.prefer_evict).count(), 1);
}

/// #1424 (3): an IPv4 peer that reached a dual-stack socket as an
/// IPv4-mapped IPv6 address is the IPv4 peer from accept on, as Core's
/// `AcceptConnection` flips it (`MaybeFlipIPv6toIPv4`): `-whitelist` and
/// `setban` on the IPv4 address match it, and `getpeerinfo` shows the IPv4
/// address. Perturbation: drop the normalization and the banned peer is
/// admitted.
#[tokio::test]
async fn an_ipv4_mapped_inbound_peer_is_its_ipv4_address() {
    use crate::net::permissions::{NetPermissions, WhitelistEntry};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mapped = |port: u16| -> SocketAddr {
        SocketAddr::new(
            IpAddr::V6(std::net::Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped()),
            port,
        )
    };
    let accept = |pm: Arc<PeerManager>| {
        let listener = &listener;
        async move {
            let dialer = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
            let (dialed, accepted) = tokio::join!(dialer, listener.accept());
            let (accepted, peer_addr) = accepted.unwrap();
            pm.accept_inbound_with_perms(
                accepted,
                mapped(peer_addr.port()),
                NetPermissions::NONE,
                false,
            );
            dialed.unwrap()
        }
    };

    // Banned as 10.1.2.3: refused.
    let (pm, _dir) = mk_pm();
    let _ = pm.ban_list.write().add(
        &crate::net::ban::BanTarget::Net(ipnet::IpNet::from("10.1.2.3".parse::<IpAddr>().unwrap())),
        crate::time::now_secs(),
        crate::time::now_secs() + 3_600,
    );
    let _keep = accept(pm.clone()).await;
    assert!(pm.peers.read().is_empty(), "a banned peer is refused");

    // Whitelisted as 10.0.0.0/8: granted, and reported as IPv4.
    let (pm, _dir) = mk_pm();
    pm.set_whitelist(vec![WhitelistEntry::parse("noban@10.0.0.0/8").unwrap()]);
    let _keep = accept(pm.clone()).await;
    let peers = pm.peers.read();
    let h = peers.values().next().expect("admitted");
    assert!(h.info.permissions.noban, "the whitelist matches it");
    assert_eq!(h.info.addr.ip(), IpAddr::from([10, 1, 2, 3]));
    let rpc = h.info.to_rpc_json(&h.stats);
    assert!(
        rpc["addr"].as_str().unwrap().starts_with("10.1.2.3:"),
        "{}",
        rpc["addr"]
    );
}

/// #1424 (3): an IPv6 listener takes IPv6 only (`IPV6_V6ONLY`), as Core's
/// listeners do, so an IPv4 peer cannot reach it as a mapped address.
/// Perturbation: drop `set_only_v6` and the IPv4 dial connects.
#[tokio::test]
async fn an_ipv6_listener_takes_no_ipv4_peers() {
    let Ok(listener) = PeerManager::bind_listener("[::]:0".parse().unwrap()).await else {
        // No IPv6 on this host: nothing to check.
        return;
    };
    let port = listener.local_addr().unwrap().port();
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err(),
        "an IPv4 dial must not reach an IPv6 listener"
    );
}

/// #1424 (4): an invalid header (`BLOCK_INVALID_HEADER`, here
/// time-too-old) or a header on an invalid block (`BLOCK_INVALID_PREV`,
/// bad-prevblk) is `Misbehaving` at once in Core's
/// `MaybePunishNodeForBlock`; a header ahead of the clock
/// (`BLOCK_TIME_FUTURE`) charges nothing. Perturbation: charge 20 points
/// again and the first two peers stay.
#[test]
fn an_invalid_header_discourages_its_sender_at_once() {
    use crate::chain::state::tests::build_test_block;
    let genesis = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
    let now = crate::time::now_secs() as u32;

    // time-too-old: below the median time past of its parent.
    let (pm, _dir) = mk_pm();
    let _rx = add_peer(&pm, peer(1, "10.64.0.1:50000", Direction::Inbound));
    let b1 = build_test_block(genesis, 1, 1_710_000_600);
    let old = build_test_block(b1.block_hash(), 2, 1_000_000_000);
    pm.handle_headers(1, vec![b1.header, old.header]);
    assert!(pm.chain_state.get_block_index(&b1.block_hash()).is_some());
    assert!(pm.chain_state.get_block_index(&old.block_hash()).is_none());
    assert_eq!(outcome(&pm, 1), Outcome::Discouraged, "time-too-old");

    // bad-prevblk: on a block marked invalid.
    let (pm, _dir) = mk_pm();
    let _rx = add_peer(&pm, peer(1, "10.64.0.1:50000", Direction::Inbound));
    pm.chain_state.accept_block(&b1).unwrap();
    pm.chain_state.invalidate_block(b1.block_hash()).unwrap();
    let child = build_test_block(b1.block_hash(), 2, 1_710_001_200);
    pm.handle_headers(1, vec![child.header]);
    assert!(
        pm.chain_state
            .get_block_index(&child.block_hash())
            .is_none()
    );
    assert_eq!(outcome(&pm, 1), Outcome::Discouraged, "bad-prevblk");
    // The single-header path (a `cmpctblock`, an unrequested block) refuses
    // it too, so it never becomes the best header.
    assert!(matches!(
        pm.chain_state.accept_header(&child.header),
        Err(crate::chain::state::ChainError::BadPrevBlock)
    ));
    assert!(
        pm.chain_state
            .get_block_index(&child.block_hash())
            .is_none()
    );

    // time-too-new: not the peer's fault.
    let (pm, _dir) = mk_pm();
    let _rx = add_peer(&pm, peer(1, "10.64.0.1:50000", Direction::Inbound));
    let ahead = build_test_block(genesis, 1, now + 3 * 60 * 60);
    pm.handle_headers(1, vec![ahead.header]);
    assert!(
        pm.chain_state
            .get_block_index(&ahead.block_hash())
            .is_none()
    );
    assert_eq!(outcome(&pm, 1), Outcome::Kept, "time-too-new");
}

/// Log capture for one thread, as text.
#[derive(Clone, Default)]
struct Captured(Arc<parking_lot::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// One host reconnecting past `-maxinboundperip` warns only within a
/// budget; the rest of its refusals are logged at debug, as Core logs its
/// connection drops, so it cannot fill the log at warn (#1430).
/// Perturbation: warn on every refusal and this counts 20.
#[tokio::test]
async fn per_ip_refusals_warn_within_a_budget() {
    use crate::net::permissions::NetPermissions;
    let cap = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(cap.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (pm, _dir) = mk_pm();
    pm.set_max_inbound_per_ip(1);
    // Every socket is presented as the one remote host.
    let host = |port: u16| SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(10, 7, 7, 7)), port);
    let mut keep = Vec::new();
    for _ in 0..21 {
        let dialer = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
        let (dialed, accepted) = tokio::join!(dialer, listener.accept());
        let (accepted, peer_addr) = accepted.unwrap();
        pm.accept_inbound_with_perms(
            accepted,
            host(peer_addr.port()),
            NetPermissions::NONE,
            false,
        );
        keep.push(dialed.unwrap());
    }
    let text = String::from_utf8_lossy(&cap.0.lock()).into_owned();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("Per-IP inbound limit reached"))
        .collect();
    assert_eq!(lines.len(), 20, "every refusal is logged: {text}");
    let warned = lines.iter().filter(|l| l.contains("WARN")).count();
    assert_eq!(warned, 5, "{text}");
}
