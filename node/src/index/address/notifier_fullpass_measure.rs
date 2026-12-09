//! Times one full status recompute over a real RocksDB-backed address index,
//! and beside it the touched-only pass for a block of `BLOCK_TXS` transactions
//! paying 0, 100 and 2000 of the subscribed scripts.
//!
//! Not a test: `#[ignore]`d, and run by hand, in release, for one point:
//!
//! ```text
//! MEASURE_ADDRESSES=10000 MEASURE_ROWS=20 cargo test --release -p node --lib \
//!     measure_one_full_recompute_pass -- --ignored --nocapture
//! ```
//!
//! `MEASURE_CACHE_MB` (default 450) sizes the RocksDB cache. The data goes
//! under `TMPDIR`, which must not be on `/tmp`, and is deleted at the end;
//! the run stops once it passes `MAX_BYTES`.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use bitcoin::hashes::{Hash as _, sha256d};
use bitcoin::{
    Amount, Block, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid,
};

use super::{
    ChainPass, capped_history_rows, choose_chain_pass, mempool_facts, recompute_all_active,
    recompute_for,
};
use crate::chain::Chain;
use crate::chain::events::ChainEvent;
use crate::chain::state::tests::build_test_block;
use crate::chain::state::{AssumeValid, ChainState};
use crate::index::address::config::AddressIndexConfig;
use crate::index::address::keys::{AddrFundingRowV3, Scripthash, scripthash_of};
use crate::index::address::lookups::RocksAddressIndex;
use crate::mempool::pool::Mempool;
use crate::storage::blockindex::{BlockIndexEntry, BlockStatus};
use crate::storage::coin_cache::CoinCache;
use crate::storage::flatfile::FlatFileManager;
use crate::storage::rocksdb_store::RocksDbStore;
use crate::storage::{Store, StoreBatch};
use crate::validation::script::NoopVerifier;

/// The most rows one run writes, and the most bytes on disk while it does.
const MAX_ROWS: u64 = 12_000_000;
const MAX_BYTES: u64 = 4 << 30;
const TXS_PER_BLOCK: u64 = 2_000;
const BLOCKS_PER_BATCH: u64 = 25;

fn env(name: &str, default: Option<u64>) -> u64 {
    match std::env::var(name) {
        Ok(v) => v
            .parse()
            .unwrap_or_else(|_| panic!("{name}={v}: not a number")),
        Err(_) => default.unwrap_or_else(|| panic!("set {name}")),
    }
}

/// A witness-program-shaped script, distinct per address.
fn script(address: u64) -> ScriptBuf {
    let mut bytes = vec![0x51, 0x20];
    bytes.extend_from_slice(&sha256d::Hash::hash(&address.to_le_bytes()).to_byte_array());
    ScriptBuf::from_bytes(bytes)
}

const BLOCK_TXS: usize = 2_000;
const TOUCHED: [usize; 3] = [0, 100, 2_000];

fn remine(b: &mut Block) {
    b.header.merkle_root = b.compute_merkle_root().unwrap();
    let target = b.header.target();
    while b.header.validate_pow(target).is_err() {
        b.header.nonce += 1;
    }
}

fn tx(spend: OutPoint, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: spend,
            ..Default::default()
        }],
        output,
    }
}

/// A chain of its own holding, for each entry of `TOUCHED`, one block of
/// `BLOCK_TXS` one-input two-output transactions, that many of them paying a
/// subscribed script.
fn blocks(dir: &Path) -> (ChainState, Vec<ChainEvent>) {
    let store = RocksDbStore::open(dir, false, 16, false, -1).unwrap();
    let cs = ChainState::new(
        Box::new(store),
        FlatFileManager::new(&dir.join("blocks")).unwrap(),
        Chain::Regtest,
        Box::new(NoopVerifier),
        AssumeValid::Disabled,
        64,
        2,
        AddressIndexConfig::default(),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let mut tip = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
    let mut height = 0;
    let mut connect = |txs: Vec<Transaction>| {
        height += 1;
        let mut b = build_test_block(tip, height, 1_707_200_000 + 600 * height);
        b.txdata.extend(txs);
        remine(&mut b);
        cs.accept_block(&b).expect("fixture block connects");
        tip = b.block_hash();
        (b, height)
    };
    let out = |sats, script_pubkey| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey,
    };
    let unsubscribed = |n: u64| script(u64::MAX - n);
    let first = connect(vec![]).0.txdata[0].compute_txid();
    for _ in 0..100 {
        connect(vec![]);
    }
    let n = BLOCK_TXS * TOUCHED.len();
    let fan = tx(
        OutPoint::new(first, 0),
        (0..n as u64)
            .map(|i| out(10_000, unsubscribed(i)))
            .collect(),
    );
    let fan_id = fan.compute_txid();
    connect(vec![fan]);
    let mut events = Vec::new();
    for (k, touched) in TOUCHED.into_iter().enumerate() {
        let txs = (0..BLOCK_TXS)
            .map(|i| {
                let pays = if i < touched {
                    script(i as u64)
                } else {
                    unsubscribed((n + i) as u64)
                };
                tx(
                    OutPoint::new(fan_id, (k * BLOCK_TXS + i) as u32),
                    vec![out(4_000, pays), out(4_000, unsubscribed(i as u64))],
                )
            })
            .collect();
        let (b, height) = connect(txs);
        events.push(ChainEvent::BlockConnected {
            hash: b.block_hash(),
            height,
        });
    }
    (cs, events)
}

fn scripthash(address: u64) -> Scripthash {
    scripthash_of(&script(address))
}

fn dir_bytes(dir: &Path) -> u64 {
    let mut total = 0;
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        // RocksDB deletes files underneath the walk: skip what is gone.
        match entry.metadata() {
            Ok(m) if m.is_dir() => total += dir_bytes(&entry.path()),
            Ok(m) => total += m.len(),
            Err(_) => {}
        }
    }
    total
}

/// Write `rows` transactions per address, each paying that address once. The
/// addresses take turns, so one address's transactions are spread over the
/// chain and not adjacent in the ordinal families.
fn seed(store: &RocksDbStore, dir: &Path, addresses: u64, rows: u64) {
    let header = bitcoin::constants::genesis_block(Network::Regtest).header;
    let total = addresses * rows;
    let mut batch = StoreBatch::default();
    for block in 0..total.div_ceil(TXS_PER_BLOCK) {
        let first = block * TXS_PER_BLOCK;
        let last = (first + TXS_PER_BLOCK).min(total);
        let height = u32::try_from(block).unwrap() + 1;
        let hash = BlockHash::from_raw_hash(sha256d::Hash::hash(&block.to_le_bytes()));
        batch.block_index_puts.push((
            hash,
            BlockIndexEntry {
                header,
                height,
                status: BlockStatus::Valid,
                num_tx: (last - first) as u32,
                file_number: 0,
                data_pos: 0,
                chainwork: [0u8; 32],
            },
        ));
        batch.height_hash_puts.push((height, hash));
        batch.txseq_block_puts.push((first, height));
        for seq in first..last {
            let txid = Txid::from_raw_hash(sha256d::Hash::hash(&seq.to_be_bytes()));
            batch.tx_loc_puts.push((txid, seq));
            batch.txseq_txid_puts.push((seq, txid));
            batch.addr_funding_puts.push(AddrFundingRowV3 {
                scripthash: scripthash(seq % addresses),
                txseq: seq,
                vout: 0,
                amount_sat: 1_000,
            });
        }
        if (block + 1) % BLOCKS_PER_BATCH == 0 || last == total {
            store.write_batch(std::mem::take(&mut batch)).unwrap();
            let bytes = dir_bytes(dir);
            assert!(bytes <= MAX_BYTES, "stopped at {bytes} bytes on disk");
        }
    }
}

#[test]
#[ignore = "a measurement, run by hand"]
fn measure_one_full_recompute_pass() {
    let addresses = env("MEASURE_ADDRESSES", None);
    let rows = env("MEASURE_ROWS", None);
    let cache_mb = env("MEASURE_CACHE_MB", Some(450)) as usize;
    let total = addresses.checked_mul(rows).expect("rows overflow");
    assert!(
        total > 0 && total <= MAX_ROWS,
        "{total} rows, at most {MAX_ROWS}"
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap();
    assert!(
        !path.starts_with("/tmp") && !path.starts_with("/dev/shm"),
        "set TMPDIR to a directory on disk"
    );

    let seeding = Instant::now();
    {
        let store = RocksDbStore::open(&path, false, cache_mb, false, -1).unwrap();
        seed(&store, &path, addresses, rows);
    }
    let bytes = dir_bytes(&path);
    println!("seed_s={:.1}", seeding.elapsed().as_secs_f64());

    // Reopened, behind the coin cache, as the node reads it.
    let store = RocksDbStore::open(&path, false, cache_mb, false, -1).unwrap();
    let index = RocksAddressIndex::new(
        Arc::new(CoinCache::new(Box::new(store), cache_mb as u64)) as Arc<dyn Store>,
        AddressIndexConfig {
            max_subscriptions: addresses as usize,
            ..Default::default()
        },
    );
    let registry = index.subscription_registry();
    let mempool = Mempool::new(8 * 1024 * 1024, 1);
    let mut receivers: Vec<_> = (0..addresses)
        .map(|a| registry.subscribe(scripthash(a)).unwrap())
        .collect();

    println!("addresses={addresses} rows_per_address={rows} rows={total} disk_bytes={bytes}");
    // The first pass after the reopen starts with an empty block cache; the
    // operating system's page cache is whatever the seeding left.
    for pass in ["first", "second", "third"] {
        let started = Instant::now();
        recompute_all_active(&index, &registry, &mempool);
        println!(
            "pass={pass} wall_ms={:.1}",
            started.elapsed().as_secs_f64() * 1e3
        );
    }

    // The touched-only pass, over the same warm index: choosing (the block
    // and undo read, hashing, the mempool lookups) and the recompute.
    let chain_dir = tempfile::tempdir().unwrap();
    let (chain, events) = blocks(chain_dir.path());
    registry.set_max_full_recompute(0);
    let above = std::sync::atomic::AtomicBool::new(false);
    for (touched, event) in TOUCHED.into_iter().zip(events) {
        for pass in ["first", "second", "third"] {
            let started = Instant::now();
            let chosen = choose_chain_pass(
                &registry,
                &chain,
                &mempool,
                std::slice::from_ref(&event),
                false,
                &above,
            );
            let planned = started.elapsed();
            let ChainPass::Only(list) = chosen else {
                panic!("touched-only expected, got {chosen:?}");
            };
            recompute_for(&index, &registry, &mempool, &list);
            println!(
                "touched_only block_txs={BLOCK_TXS} touched={} pass={pass} wall_ms={:.2} choose_ms={:.2}",
                list.len(),
                started.elapsed().as_secs_f64() * 1e3,
                planned.as_secs_f64() * 1e3
            );
            assert_eq!(list.len() as u64, (touched as u64).min(addresses));
        }
    }

    // Every address was recomputed, from all of its rows. Counted outside
    // the timed passes. A pass reads each history twice: once as raw rows
    // against the history cap, once resolved.
    let statuses: HashSet<_> = receivers
        .iter_mut()
        .map(|rx| rx.try_recv().expect("the first pass pushed").status_hash)
        .collect();
    assert_eq!(statuses.len() as u64, addresses);
    let cap = index.max_history_entries();
    let read: u64 = (0..addresses)
        .map(|a| {
            capped_history_rows(&index, &scripthash(a), cap, |t| mempool_facts(&mempool, t))
                .unwrap()
                .len() as u64
        })
        .sum();
    assert_eq!(read, total);
    println!("rows_read_per_pass={read} (plus the same rows for the cap check)");
}
