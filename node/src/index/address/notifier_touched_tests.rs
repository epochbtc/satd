//! A connected block recomputes only the subscribed scripthashes it
//! touched, once more are subscribed than `-addrindexmaxfullrecompute`.
//!
//! At or below the limit a block recomputes everyone, which also puts right
//! a stale status. Above it, only the scripts its outputs pay and its inputs
//! spend; a disconnect, a reorg, a lagged channel and an unreadable block
//! still recompute everyone.
//!
//! Each test records a status for both subscriptions that no recompute can
//! produce, so a recompute of either one pushes: a push is the evidence the
//! scripthash was recomputed.

use std::sync::Arc;
use std::time::Duration;

use bitcoin::hashes::Hash as _;
use bitcoin::{Block, BlockHash, Network, OutPoint, ScriptBuf};
use tokio::sync::{broadcast, watch};

use super::{ChainPass, limit_crossed, notifier_task, plan_chain_pass};
use crate::chain::events::ChainEvent;
use crate::chain::state::tests::{build_test_block, build_test_block_spending};
use crate::chain::state::{AssumeValid, ChainState};
use crate::index::address::config::AddressIndexConfig;
use crate::index::address::keys::{Scripthash, scripthash_of};
use crate::index::address::lookups::RocksAddressIndex;
use crate::index::address::subscribe::SubscriptionRegistry;
use crate::index::address::types::StatusUpdate;
use crate::mempool::pool::Mempool;
use crate::storage::Store;
use crate::storage::flatfile::FlatFileManager;
use crate::storage::rocksdb_store::RocksDbStore;
use crate::validation::script::NoopVerifier;

const BASE: u32 = 1_707_200_000;
const BOGUS: [u8; 32] = [0xee; 32];

fn script(tag: u8) -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x51, 0x50 + tag])
}

fn chain(dir: &std::path::Path) -> Arc<ChainState> {
    let store = RocksDbStore::open(dir, false, 16, false, -1).unwrap();
    Arc::new(
        ChainState::new(
            Box::new(store),
            FlatFileManager::new(&dir.join("blocks")).unwrap(),
            Network::Regtest,
            Box::new(NoopVerifier),
            AssumeValid::Disabled,
            16,
            2,
            AddressIndexConfig {
                enabled: true,
                ..Default::default()
            },
            Default::default(),
            Default::default(),
        )
        .unwrap(),
    )
}

fn index(chain: &ChainState) -> Arc<RocksAddressIndex> {
    Arc::new(RocksAddressIndex::new(
        chain.store_ref().clone() as Arc<dyn Store>,
        AddressIndexConfig {
            enabled: true,
            ..Default::default()
        },
    ))
}

/// Recompute the merkle root and find a nonce for regtest's target.
fn remine(block: &mut Block) {
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    let target = block.header.target();
    for nonce in 0u32.. {
        block.header.nonce = nonce;
        if block.header.validate_pow(target).is_ok() {
            return;
        }
    }
}

/// Connect a coinbase-only block at `height` on `parent` paying `pays`.
fn connect_paying(cs: &ChainState, parent: BlockHash, height: u32, pays: &ScriptBuf) -> Block {
    let mut b = build_test_block(parent, height, BASE + 600 * height);
    b.txdata[0].output[0].script_pubkey = pays.clone();
    remine(&mut b);
    cs.accept_block(&b).expect("fixture block connects");
    b
}

fn genesis() -> BlockHash {
    bitcoin::constants::genesis_block(Network::Regtest).block_hash()
}

fn connected(b: &Block, height: u32) -> ChainEvent {
    ChainEvent::BlockConnected {
        hash: b.block_hash(),
        height,
    }
}

/// Subscribe to `sh` and record a status no recompute produces, so the
/// next recompute of `sh` pushes.
fn subscribe_dirty(
    registry: &SubscriptionRegistry,
    sh: Scripthash,
) -> broadcast::Receiver<StatusUpdate> {
    let mut rx = registry.subscribe(sh).unwrap();
    make_dirty(registry, &mut rx, sh);
    rx
}

fn make_dirty(
    registry: &SubscriptionRegistry,
    rx: &mut broadcast::Receiver<StatusUpdate>,
    sh: Scripthash,
) {
    registry.maybe_notify(sh, BOGUS);
    while rx.try_recv().is_ok() {}
}

/// A filter that takes every scripthash as subscribed.
fn all(shs: &[Scripthash]) -> Vec<Scripthash> {
    shs.to_vec()
}

/// Whether a status for the subscription arrives within a short wait.
async fn pushed(rx: &mut broadcast::Receiver<StatusUpdate>) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv()).await,
        Ok(Ok(_))
    )
}

/// The plan for a connected block names the scripts it pays and the scripts
/// its inputs spend, and nothing else.
#[test]
fn a_connected_block_plans_the_scripts_it_pays_and_spends() {
    let dir = tempfile::tempdir().unwrap();
    let cs = chain(dir.path());
    let mempool = Mempool::new(8 * 1024 * 1024, 1);
    let (a, b) = (script(1), script(2));
    let b1 = connect_paying(&cs, genesis(), 1, &a);
    let mut parent = connect_paying(&cs, b1.block_hash(), 2, &b).block_hash();
    for h in 3..=101 {
        parent = connect_paying(&cs, parent, h, &ScriptBuf::new()).block_hash();
    }

    match plan_chain_pass(&cs, &mempool, &[connected(&b1, 1)], false, all) {
        ChainPass::Only(touched) => {
            assert!(touched.contains(&scripthash_of(&a)));
            assert!(!touched.contains(&scripthash_of(&b)));
        }
        other => panic!("a readable connected block narrows: {other:?}"),
    }

    // Block 102 spends block 1's coinbase: the spent script is touched.
    let spend = OutPoint {
        txid: b1.txdata[0].compute_txid(),
        vout: 0,
    };
    let b102 = build_test_block_spending(parent, 102, BASE + 600 * 102, spend);
    cs.accept_block(&b102).expect("spend connects");
    match plan_chain_pass(&cs, &mempool, &[connected(&b102, 102)], false, all) {
        ChainPass::Only(touched) => {
            assert!(
                touched.contains(&scripthash_of(&a)),
                "the spent output's script is touched"
            );
            assert!(!touched.contains(&scripthash_of(&b)));
        }
        other => panic!("a readable connected block narrows: {other:?}"),
    }

    // Anything but a run of readable connected blocks is the full pass.
    let unknown = ChainEvent::BlockConnected {
        hash: BlockHash::all_zeros(),
        height: 103,
    };
    assert_eq!(
        plan_chain_pass(&cs, &mempool, &[unknown], false, all),
        ChainPass::All
    );
    assert_eq!(
        plan_chain_pass(&cs, &mempool, &[connected(&b1, 1)], true, all),
        ChainPass::All
    );
    let disconnected = ChainEvent::BlockDisconnected {
        hash: b102.block_hash(),
        height: 102,
    };
    assert_eq!(
        plan_chain_pass(
            &cs,
            &mempool,
            &[connected(&b1, 1), disconnected],
            false,
            all
        ),
        ChainPass::All
    );
}

/// A mempool transaction spending an output of the block goes from height
/// -1 to 0, which changes the status of every script it touches: the one it
/// pays and the one its other input spends, neither of them in the block.
#[test]
fn a_mempool_child_of_the_block_is_touched() {
    let dir = tempfile::tempdir().unwrap();
    let cs = chain(dir.path());
    let mempool = Mempool::new(8 * 1024 * 1024, 1);
    let (a, b, c) = (script(1), script(2), script(3));
    let b1 = connect_paying(&cs, genesis(), 1, &b);
    let b2 = connect_paying(&cs, b1.block_hash(), 2, &a);
    let spend = |block: &Block| bitcoin::TxIn {
        previous_output: OutPoint {
            txid: block.txdata[0].compute_txid(),
            vout: 0,
        },
        ..Default::default()
    };
    let child = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![spend(&b2), spend(&b1)],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: c.clone(),
        }],
    };
    mempool.insert_entry_for_test(child.compute_txid(), child, 1_000);

    let mut want: Vec<_> = [&a, &b, &c].map(|s| scripthash_of(s)).into();
    want.sort_unstable();
    assert_eq!(
        plan_chain_pass(&cs, &mempool, &[connected(&b2, 2)], false, all),
        ChainPass::Only(want)
    );
}

/// A long run of queued blocks narrows like a short one.
#[test]
fn a_long_run_of_queued_blocks_narrows() {
    let dir = tempfile::tempdir().unwrap();
    let cs = chain(dir.path());
    let mempool = Mempool::new(8 * 1024 * 1024, 1);
    let a = script(1);
    let mut parent = genesis();
    let mut events = Vec::new();
    for h in 1..=40 {
        let b = connect_paying(&cs, parent, h, &a);
        parent = b.block_hash();
        events.push(connected(&b, h));
    }
    assert_eq!(
        plan_chain_pass(&cs, &mempool, &events, false, all),
        ChainPass::Only(vec![scripthash_of(&a)])
    );
}

/// Each crossing is reported once, in both directions.
#[test]
fn a_limit_crossing_is_reported_once() {
    let above = std::sync::atomic::AtomicBool::new(false);
    let seen: Vec<_> = [
        (1, 2),
        (2, 2),
        (3, 2),
        (9, 2),
        (2, 2),
        (1, 2),
        (1, 0),
        (0, 0),
    ]
    .map(|(count, limit)| limit_crossed(&above, count, limit))
    .into();
    assert_eq!(
        seen,
        [
            None,
            None,
            Some(true),
            None,
            Some(false),
            None,
            Some(true),
            Some(false)
        ]
    );
}

/// Subscriptions to the scripts A (paid by block 1) and B (paid by block 2),
/// both with a stale status recorded, and a running notifier.
struct Rig {
    cs: Arc<ChainState>,
    registry: Arc<SubscriptionRegistry>,
    rx_a: broadcast::Receiver<StatusUpdate>,
    rx_b: broadcast::Receiver<StatusUpdate>,
    tx: broadcast::Sender<ChainEvent>,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    tip: BlockHash,
    _dir: tempfile::TempDir,
}

impl Rig {
    /// `limit` is `-addrindexmaxfullrecompute`. With `lag`, two events are
    /// sent into a one-slot channel before the notifier first reads it.
    fn start(limit: usize, lag: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cs = chain(dir.path());
        let index = index(&cs);
        let registry = index.subscription_registry();
        registry.set_max_full_recompute(limit);
        let b1 = connect_paying(&cs, genesis(), 1, &script(1));
        let b2 = connect_paying(&cs, b1.block_hash(), 2, &script(2));
        let rx_a = subscribe_dirty(&registry, scripthash_of(&script(1)));
        let rx_b = subscribe_dirty(&registry, scripthash_of(&script(2)));
        let (tx, rx) = broadcast::channel(if lag { 1 } else { 16 });
        if lag {
            tx.send(connected(&b1, 1)).unwrap();
            tx.send(connected(&b1, 1)).unwrap();
        }
        let (shutdown, sd_rx) = watch::channel(false);
        let task = tokio::spawn(notifier_task(
            index,
            registry.clone(),
            cs.clone(),
            Arc::new(Mempool::new(8 * 1024 * 1024, 1)),
            rx,
            sd_rx,
        ));
        Self {
            cs,
            registry,
            rx_a,
            rx_b,
            tx,
            shutdown,
            task,
            tip: b2.block_hash(),
            _dir: dir,
        }
    }

    /// Connect block `height` paying `pays` and report it.
    fn block(&mut self, height: u32, pays: &ScriptBuf) {
        let b = connect_paying(&self.cs, self.tip, height, pays);
        self.tip = b.block_hash();
        self.tx.send(connected(&b, height)).unwrap();
    }

    fn make_both_dirty(&mut self) {
        make_dirty(&self.registry, &mut self.rx_a, scripthash_of(&script(1)));
        make_dirty(&self.registry, &mut self.rx_b, scripthash_of(&script(2)));
    }

    /// Whether A's and B's statuses were pushed.
    async fn pushes(&mut self) -> (bool, bool) {
        (pushed(&mut self.rx_a).await, pushed(&mut self.rx_b).await)
    }

    async fn stop(self) {
        self.shutdown.send(true).unwrap();
        let _ = self.task.await;
    }
}

/// At the limit, a block that touches nothing subscribed still puts right
/// both stale statuses. A second subscriber of the same scripthash does not
/// take the count over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_the_limit_a_block_repairs_a_stale_status() {
    let mut rig = Rig::start(2, false);
    let _again = rig.registry.subscribe(scripthash_of(&script(1))).unwrap();
    rig.block(3, &script(9));
    assert_eq!(rig.pushes().await, (true, true));
    rig.stop().await;
}

/// One above the limit, the same block leaves both alone, and a block paying
/// A pushes only A. Both subscriptions were accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn above_the_limit_a_block_recomputes_only_what_it_touched() {
    let mut rig = Rig::start(1, false);
    rig.block(3, &script(9));
    assert_eq!(rig.pushes().await, (false, false));
    rig.block(4, &script(1));
    assert_eq!(rig.pushes().await, (true, false));
    rig.stop().await;
}

/// A limit of 0 never runs the full pass for a connected block, even for one
/// subscription.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_of_zero_is_always_the_touched_ones() {
    let mut rig = Rig::start(0, false);
    let closed = std::mem::replace(&mut rig.rx_b, broadcast::channel(1).1);
    drop(closed);
    assert_eq!(rig.registry.active_count(), 1);
    rig.block(3, &script(9));
    assert!(!pushed(&mut rig.rx_a).await);
    rig.block(4, &script(1));
    assert!(pushed(&mut rig.rx_a).await);
    rig.stop().await;
}

/// The limit is read on each block, so a reload takes effect on the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_limit_applies_to_the_next_block() {
    let mut rig = Rig::start(1, false);
    rig.block(3, &script(9));
    assert_eq!(rig.pushes().await, (false, false));
    rig.registry.set_max_full_recompute(2);
    rig.block(4, &script(9));
    assert_eq!(rig.pushes().await, (true, true));
    rig.stop().await;
}

/// Above the limit, a real reorg that touches only A, reported by the chain
/// itself, recomputes both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn above_the_limit_a_reorg_recomputes_everyone() {
    let mut rig = Rig::start(1, false);
    let base = rig.tip;
    rig.block(3, &script(1));
    assert_eq!(rig.pushes().await, (true, false));
    rig.make_both_dirty();
    rig.cs.set_chain_event_sender(rig.tx.clone());
    let mut fork = base;
    for h in 3..=4 {
        let mut f = build_test_block(fork, h, BASE + 50_000 + 600 * h);
        f.txdata[0].output[0].script_pubkey = script(1);
        remine(&mut f);
        rig.cs.accept_block(&f).expect("fork block is accepted");
        fork = f.block_hash();
    }
    assert_eq!(rig.cs.tip_hash(), fork, "the fork won");
    assert_eq!(rig.pushes().await, (true, true));
    rig.stop().await;
}

/// Above the limit, a block that cannot be read has no touched set:
/// everyone is recomputed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn above_the_limit_an_unreadable_block_recomputes_everyone() {
    let mut rig = Rig::start(1, false);
    rig.tx
        .send(ChainEvent::BlockConnected {
            hash: BlockHash::all_zeros(),
            height: 3,
        })
        .unwrap();
    assert_eq!(rig.pushes().await, (true, true));
    rig.stop().await;
}

/// Above the limit, a lagged channel lost events, so whatever they touched
/// is unknown: everyone is recomputed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn above_the_limit_a_lagged_channel_recomputes_everyone() {
    let mut rig = Rig::start(1, true);
    assert_eq!(rig.pushes().await, (true, true));
    rig.stop().await;
}
