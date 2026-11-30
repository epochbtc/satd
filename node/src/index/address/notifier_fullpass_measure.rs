//! Times one full status recompute over a real RocksDB-backed address index.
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

use bitcoin::hashes::{Hash as _, sha256, sha256d};
use bitcoin::{BlockHash, Network, Txid};

use super::{capped_history_rows, mempool_facts, recompute_all_active};
use crate::index::address::config::AddressIndexConfig;
use crate::index::address::keys::{AddrFundingRowV3, Scripthash};
use crate::index::address::lookups::RocksAddressIndex;
use crate::mempool::pool::Mempool;
use crate::storage::blockindex::{BlockIndexEntry, BlockStatus};
use crate::storage::coin_cache::CoinCache;
use crate::storage::rocksdb_store::RocksDbStore;
use crate::storage::{Store, StoreBatch};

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

fn scripthash(address: u64) -> Scripthash {
    sha256::Hash::hash(&address.to_le_bytes()).to_byte_array()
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

    {
        let store = RocksDbStore::open(&path, false, cache_mb, false, -1).unwrap();
        seed(&store, &path, addresses, rows);
    }
    let bytes = dir_bytes(&path);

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
