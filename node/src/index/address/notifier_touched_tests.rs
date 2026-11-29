//! A connected block recomputes only the subscribed scripthashes it
//! touched.
//!
//! The notifier used to recompute every subscribed scripthash on every
//! chain event, reading each history up to its cap whether or not the block
//! touched it. A connected block now narrows the pass to the scripts its
//! outputs pay and its inputs spend; a disconnect, a reorg and a lagged
//! channel still recompute everyone.
//!
//! Each test records a status for both subscriptions that no recompute can
//! produce, so a recompute of either one pushes: a push is the evidence the
//! scripthash was recomputed.

use std::sync::Arc;
use std::time::Duration;

use bitcoin::hashes::Hash as _;
use bitcoin::{Block, BlockHash, Network, OutPoint, ScriptBuf};
use tokio::sync::{broadcast, watch};

use super::{ChainPass, notifier_task, plan_chain_pass};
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

    match plan_chain_pass(&cs, &mempool, &[connected(&b1, 1)], false) {
        ChainPass::Only(touched) => {
            assert!(touched.contains(&scripthash_of(&a)));
            assert!(!touched.contains(&scripthash_of(&b)));
        }
        ChainPass::All => panic!("a readable connected block narrows"),
    }

    // Block 102 spends block 1's coinbase: the spent script is touched.
    let spend = OutPoint {
        txid: b1.txdata[0].compute_txid(),
        vout: 0,
    };
    let b102 = build_test_block_spending(parent, 102, BASE + 600 * 102, spend);
    cs.accept_block(&b102).expect("spend connects");
    match plan_chain_pass(&cs, &mempool, &[connected(&b102, 102)], false) {
        ChainPass::Only(touched) => {
            assert!(
                touched.contains(&scripthash_of(&a)),
                "the spent output's script is touched"
            );
            assert!(!touched.contains(&scripthash_of(&b)));
        }
        ChainPass::All => panic!("a readable connected block narrows"),
    }

    // Anything but a run of readable connected blocks is the full pass.
    let unknown = ChainEvent::BlockConnected {
        hash: BlockHash::all_zeros(),
        height: 103,
    };
    assert_eq!(
        plan_chain_pass(&cs, &mempool, &[unknown], false),
        ChainPass::All
    );
    assert_eq!(
        plan_chain_pass(&cs, &mempool, &[connected(&b1, 1)], true),
        ChainPass::All
    );
    let disconnected = ChainEvent::BlockDisconnected {
        hash: b102.block_hash(),
        height: 102,
    };
    assert_eq!(
        plan_chain_pass(&cs, &mempool, &[connected(&b1, 1), disconnected], false),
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
        plan_chain_pass(&cs, &mempool, &[connected(&b2, 2)], false),
        ChainPass::Only(want)
    );
}

/// Two subscriptions, a block paying one: only that one is recomputed and
/// pushed. A reorg still recomputes both.
///
/// Fails without the fix: the block recomputed both, and the other one was
/// pushed too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_recomputes_only_the_subscriptions_it_touched() {
    let dir = tempfile::tempdir().unwrap();
    let cs = chain(dir.path());
    let index = index(&cs);
    let registry = index.subscription_registry();
    let (a, b) = (script(1), script(2));
    let (sh_a, sh_b) = (scripthash_of(&a), scripthash_of(&b));
    let b1 = connect_paying(&cs, genesis(), 1, &a);
    let b2 = connect_paying(&cs, b1.block_hash(), 2, &b);
    let mut rx_a = subscribe_dirty(&registry, sh_a);
    let mut rx_b = subscribe_dirty(&registry, sh_b);

    let (chain_tx, chain_rx) = broadcast::channel(16);
    let (sd_tx, sd_rx) = watch::channel(false);
    let task = tokio::spawn(notifier_task(
        index.clone(),
        registry.clone(),
        cs.clone(),
        Arc::new(Mempool::new(8 * 1024 * 1024, 1)),
        chain_rx,
        sd_rx,
    ));

    let b3 = connect_paying(&cs, b2.block_hash(), 3, &a);
    chain_tx.send(connected(&b3, 3)).unwrap();
    assert!(pushed(&mut rx_a).await, "the paid subscription is pushed");
    assert!(
        !pushed(&mut rx_b).await,
        "a subscription the block did not touch is not recomputed"
    );

    // A real reorg that touches only A, reported by the chain itself,
    // recomputes both.
    make_dirty(&registry, &mut rx_a, sh_a);
    make_dirty(&registry, &mut rx_b, sh_b);
    cs.set_chain_event_sender(chain_tx);
    let mut fork = b2.block_hash();
    for h in 3..=4 {
        let mut f = build_test_block(fork, h, BASE + 50_000 + 600 * h);
        f.txdata[0].output[0].script_pubkey = a.clone();
        remine(&mut f);
        cs.accept_block(&f).expect("fork block is accepted");
        fork = f.block_hash();
    }
    assert_eq!(cs.tip_hash(), fork, "the fork won");
    assert!(pushed(&mut rx_a).await, "a reorg recomputes the first");
    assert!(pushed(&mut rx_b).await, "a reorg recomputes the second");

    sd_tx.send(true).unwrap();
    let _ = task.await;
}

/// A lagged chain channel lost events, so whatever they touched is
/// unknown: every subscription is recomputed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lagged_channel_recomputes_every_subscription() {
    let dir = tempfile::tempdir().unwrap();
    let cs = chain(dir.path());
    let index = index(&cs);
    let registry = index.subscription_registry();
    let (a, b) = (script(1), script(2));
    let (sh_a, sh_b) = (scripthash_of(&a), scripthash_of(&b));
    let b1 = connect_paying(&cs, genesis(), 1, &a);
    let mut rx_a = subscribe_dirty(&registry, sh_a);
    let mut rx_b = subscribe_dirty(&registry, sh_b);

    // Overrun a one-slot channel before the task reads it.
    let (chain_tx, chain_rx) = broadcast::channel(1);
    chain_tx.send(connected(&b1, 1)).unwrap();
    chain_tx.send(connected(&b1, 1)).unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let task = tokio::spawn(notifier_task(
        index.clone(),
        registry.clone(),
        cs.clone(),
        Arc::new(Mempool::new(8 * 1024 * 1024, 1)),
        chain_rx,
        sd_rx,
    ));

    assert!(
        pushed(&mut rx_a).await,
        "the touched subscription is pushed"
    );
    assert!(
        pushed(&mut rx_b).await,
        "a lagged channel recomputes the untouched one too"
    );
    sd_tx.send(true).unwrap();
    let _ = task.await;
}
