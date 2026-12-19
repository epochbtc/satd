//! `FilterIndex` impl backed by the `Store` trait. The `getblockfilter`
//! RPC and the BIP 157 P2P arms (PR-4 / PR-5) hold an
//! `Arc<dyn FilterIndex>` so the protocol-side code never has to know
//! whether the underlying storage is RocksDB or the in-memory test
//! backend — both implement the same `Store` accessors.

use std::sync::Arc;

use bitcoin::hashes::Hash;

use node_filter_index::{FILTER_TYPE_BASIC, FilterIndex, IndexError};

use crate::storage::Store;

/// Maximum number of filters in a single `getcfilters` request, per
/// BIP 157 / Bitcoin Core (`MAX_GETCFILTERS_SIZE = 1000`). Public so
/// the P2P handler arm can short-circuit before calling into the
/// store.
pub const MAX_GETCFILTERS_SIZE: u32 = 1000;

/// Maximum number of filter headers in a single `getcfheaders`
/// request. Bitcoin Core sets this to 2000
/// (`MAX_GETCFHEADERS_SIZE`); BIP 157's "1000 or fewer" applies to
/// `getcfilters` only. The 2026-05-04 review (M1) flagged that
/// reusing the 1000 cap for `getcfheaders` silently dropped valid
/// 1001..=2000 requests from Core-compatible Neutrino clients.
pub const MAX_GETCFHEADERS_SIZE: u32 = 2000;

/// `getcfcheckpt` checkpoint cadence — BIP 157 fixes this at every
/// 1000 blocks regardless of the `getcfilters` / `getcfheaders`
/// per-request caps.
pub const CHECKPOINT_INTERVAL: u32 = 1000;

/// Backwards-compat alias for callers that don't yet distinguish.
/// New code should use the spec-specific constants above.
pub const MAX_FILTER_RANGE: u32 = MAX_GETCFILTERS_SIZE;

pub struct RocksFilterIndex {
    store: Arc<dyn Store>,
    config: node_filter_index::FilterIndexConfig,
}

impl RocksFilterIndex {
    pub fn new(store: Arc<dyn Store>, config: node_filter_index::FilterIndexConfig) -> Self {
        Self { store, config }
    }

    /// Whether the stored filters can be served: the index is complete AND
    /// no backfill is mid-run.
    ///
    /// The marker alone is not enough. It is set once and stays set while a
    /// later `backfillindex blockfilter` runs over the same index, and a run
    /// that stops part-way (a reorg, a cancel, an error) leaves it set too.
    /// The silent-payment index applies the same rule (see its
    /// `is_complete`). `is_complete` also drives the `NODE_COMPACT_FILTERS`
    /// service bit, so the bit follows this as well.
    fn serving(&self) -> bool {
        use node_filter_index::cursor::BackfillState;
        self.store.block_filter_index_complete()
            && matches!(
                self.store.read_filter_backfill_cursor().state,
                BackfillState::Idle | BackfillState::Completed
            )
    }
}

impl FilterIndex for RocksFilterIndex {
    fn filter_at(&self, filter_type: u8, height: u32) -> Result<Vec<u8>, IndexError> {
        if !self.config.enabled {
            return Err(IndexError::Disabled);
        }
        if filter_type != FILTER_TYPE_BASIC {
            return Err(IndexError::NotFound(height));
        }
        if !self.serving() {
            return Err(IndexError::Incomplete);
        }
        self.store
            .get_filter(filter_type, height)
            .ok_or(IndexError::NotFound(height))
    }

    fn header_at(&self, filter_type: u8, height: u32) -> Result<[u8; 32], IndexError> {
        if !self.config.enabled {
            return Err(IndexError::Disabled);
        }
        if filter_type != FILTER_TYPE_BASIC {
            return Err(IndexError::NotFound(height));
        }
        if !self.serving() {
            return Err(IndexError::Incomplete);
        }
        self.store
            .get_filter_header(filter_type, height)
            .ok_or(IndexError::NotFound(height))
    }

    fn headers_range(
        &self,
        filter_type: u8,
        start_height: u32,
        stop_height: u32,
    ) -> Result<Vec<[u8; 32]>, IndexError> {
        if !self.config.enabled {
            return Err(IndexError::Disabled);
        }
        if filter_type != FILTER_TYPE_BASIC {
            return Err(IndexError::InvalidRange {
                start_height,
                stop_height,
            });
        }
        // `headers_range` services `getcfheaders` callers, which Core
        // and BIP 157 cap at 2000 headers — not the 1000 that applies
        // to `getcfilters`. Review 2026-05-04 M1.
        if stop_height < start_height
            || stop_height.saturating_sub(start_height) >= MAX_GETCFHEADERS_SIZE
        {
            return Err(IndexError::InvalidRange {
                start_height,
                stop_height,
            });
        }
        if !self.serving() {
            return Err(IndexError::Incomplete);
        }
        let mut out = Vec::with_capacity((stop_height - start_height + 1) as usize);
        for h in start_height..=stop_height {
            let header = self
                .store
                .get_filter_header(filter_type, h)
                .ok_or(IndexError::NotFound(h))?;
            out.push(header);
        }
        Ok(out)
    }

    fn checkpoints_to(
        &self,
        filter_type: u8,
        stop_height: u32,
    ) -> Result<Vec<[u8; 32]>, IndexError> {
        if !self.config.enabled {
            return Err(IndexError::Disabled);
        }
        if filter_type != FILTER_TYPE_BASIC {
            return Err(IndexError::NotFound(stop_height));
        }
        if !self.serving() {
            return Err(IndexError::Incomplete);
        }
        // BIP 157: filter headers at every 1000-block boundary up to
        // (but not including) the stop height. We return heights
        // 1000, 2000, ... ≤ stop_height. Genesis (height 0) is never
        // a checkpoint per the spec.
        let max_idx = stop_height / CHECKPOINT_INTERVAL;
        let mut out = Vec::with_capacity(max_idx as usize);
        for i in 1..=max_idx {
            let h = i * CHECKPOINT_INTERVAL;
            // A clamp for the strict "< stop_height" rule: the spec
            // says intervals strictly less than the stop. The
            // canonical reading from Bitcoin Core's implementation is
            // ≤ stop_height; we follow that to stay compatible.
            if h > stop_height {
                break;
            }
            let header = self
                .store
                .get_filter_header(filter_type, h)
                .ok_or(IndexError::NotFound(h))?;
            out.push(header);
        }
        Ok(out)
    }

    fn stale_filter(
        &self,
        filter_type: u8,
        block_hash: &[u8; 32],
    ) -> Result<Option<node_filter_index::FilterAndHeader>, IndexError> {
        if !self.config.enabled {
            return Err(IndexError::Disabled);
        }
        if filter_type != FILTER_TYPE_BASIC {
            return Ok(None);
        }
        if !self.serving() {
            return Err(IndexError::Incomplete);
        }
        Ok(self.store.get_filter_by_hash(filter_type, block_hash))
    }

    fn filter_hash(
        &self,
        filter_type: u8,
        block_hash: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, IndexError> {
        if !self.config.enabled {
            return Err(IndexError::Disabled);
        }
        if filter_type != FILTER_TYPE_BASIC {
            return Ok(None);
        }
        if !self.serving() {
            return Err(IndexError::Incomplete);
        }
        Ok(self.store.get_filter_digest(filter_type, block_hash))
    }

    fn store_filter_hashes(
        &self,
        rows: &[node_filter_index::FilterDigestRow],
    ) -> Result<(), IndexError> {
        if !self.config.enabled {
            return Err(IndexError::Disabled);
        }
        self.store
            .put_filter_digests(rows)
            .map_err(|e| IndexError::Storage(e.to_string()))
    }

    fn is_complete(&self) -> bool {
        self.config.enabled && self.serving()
    }
}

/// The filter and filter header of `block_hash` at `height`, whether the
/// block is on the active chain or was once and has been disconnected: Core's
/// `LookupOne` (`index/blockfilterindex.cpp`), which reads the height row if
/// it belongs to the block and the hash row otherwise.
///
/// An active block is read by height and then checked again, so a reorg
/// that displaces it mid-read is answered from the hash row its disconnect
/// wrote, never with another block's filter. `Ok(None)` when neither row
/// exists.
pub fn block_filter(
    chain: &crate::chain::state::ChainState,
    index: &dyn FilterIndex,
    filter_type: u8,
    block_hash: &bitcoin::BlockHash,
    height: u32,
) -> Result<Option<node_filter_index::FilterAndHeader>, IndexError> {
    if chain.active_chain_contains(block_hash, height) {
        let rows = index
            .filter_at(filter_type, height)
            .and_then(|f| index.header_at(filter_type, height).map(|h| (f, h)));
        if chain.active_chain_contains(block_hash, height) {
            return match rows {
                Ok(rows) => Ok(Some(rows)),
                Err(IndexError::NotFound(_)) => Ok(None),
                Err(e) => Err(e),
            };
        }
    }
    index.stale_filter(filter_type, &block_hash.to_byte_array())
}

/// Compute the BIP 158 filter hash (`sha256d(filter_bytes)`) used to
/// build a filter header and sent in `cfheaders`. Stored for each block
/// under its hash (`node_filter_index::DIGEST_KEY_TAG`); computed with
/// this for blocks indexed before that.
pub fn filter_hash(filter_bytes: &[u8]) -> [u8; 32] {
    bitcoin::hashes::sha256d::Hash::hash(filter_bytes).to_byte_array()
}

#[cfg(test)]
#[path = "lookups_indexgate_tests.rs"]
mod indexgate_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::StoreBatch;
    use crate::storage::db::InMemoryStore;
    use node_filter_index::{
        FILTER_TYPE_BASIC, FilterHeaderRow, FilterIndexConfig, FilterKey, FilterRow,
    };

    fn enabled() -> FilterIndexConfig {
        FilterIndexConfig {
            enabled: true,
            peer_serve: false,
        }
    }

    fn write_row(store: &InMemoryStore, height: u32, filter: Vec<u8>, header: [u8; 32]) {
        let key = FilterKey {
            filter_type: FILTER_TYPE_BASIC,
            height,
        };
        let mut batch = StoreBatch::default();
        batch.filter_puts.push(FilterRow { key, filter });
        batch
            .filter_header_puts
            .push(FilterHeaderRow { key, header });
        store.write_batch(batch).unwrap();
    }

    #[test]
    fn test_disabled_returns_disabled() {
        let store = std::sync::Arc::new(InMemoryStore::new());
        let cfg = FilterIndexConfig::default();
        let idx = RocksFilterIndex::new(store, cfg);
        assert!(matches!(
            idx.filter_at(FILTER_TYPE_BASIC, 0),
            Err(IndexError::Disabled)
        ));
        assert!(matches!(
            idx.header_at(FILTER_TYPE_BASIC, 0),
            Err(IndexError::Disabled)
        ));
        assert!(matches!(
            idx.headers_range(FILTER_TYPE_BASIC, 0, 5),
            Err(IndexError::Disabled)
        ));
        assert!(matches!(
            idx.checkpoints_to(FILTER_TYPE_BASIC, 5_000),
            Err(IndexError::Disabled)
        ));
        assert!(!idx.is_complete());
    }

    #[test]
    fn test_invalid_range_rejected() {
        let store = std::sync::Arc::new(InMemoryStore::new());
        let idx = RocksFilterIndex::new(store, enabled());
        // stop < start
        assert!(matches!(
            idx.headers_range(FILTER_TYPE_BASIC, 100, 50),
            Err(IndexError::InvalidRange { .. })
        ));
        // headers_range services `getcfheaders` callers, which
        // Bitcoin Core caps at MAX_GETCFHEADERS_SIZE = 2000 (review
        // 2026-05-04 M1). The range diff must be strictly less than
        // 2000 (i.e. inclusive count <= 2000).
        assert!(matches!(
            idx.headers_range(FILTER_TYPE_BASIC, 0, 2000),
            Err(IndexError::InvalidRange { .. })
        ));
    }

    #[test]
    fn test_filter_at_roundtrip_via_store() {
        let store = std::sync::Arc::new(InMemoryStore::new());
        // Stamp a couple of filter rows directly through StoreBatch.
        let f1: Vec<u8> = vec![0x01, 0x02, 0x03];
        let h1 = [0x42u8; 32];
        let f2: Vec<u8> = vec![0xfe, 0xfd];
        let h2 = [0x99u8; 32];
        write_row(&store, 0, f1.clone(), h1);
        write_row(&store, 1, f2.clone(), h2);
        // InMemoryStore::filter_complete defaults to true.
        let idx = RocksFilterIndex::new(store, enabled());
        assert!(idx.is_complete());
        assert_eq!(idx.filter_at(FILTER_TYPE_BASIC, 0).unwrap(), f1);
        assert_eq!(idx.filter_at(FILTER_TYPE_BASIC, 1).unwrap(), f2);
        assert_eq!(idx.header_at(FILTER_TYPE_BASIC, 0).unwrap(), h1);
        assert_eq!(idx.header_at(FILTER_TYPE_BASIC, 1).unwrap(), h2);
        // Range read of headers.
        let r = idx.headers_range(FILTER_TYPE_BASIC, 0, 1).unwrap();
        assert_eq!(r, vec![h1, h2]);
    }

    #[test]
    fn test_not_found_height_above_tip() {
        let store = std::sync::Arc::new(InMemoryStore::new());
        write_row(&store, 0, vec![0u8; 1], [0u8; 32]);
        let idx = RocksFilterIndex::new(store, enabled());
        assert!(matches!(
            idx.filter_at(FILTER_TYPE_BASIC, 100),
            Err(IndexError::NotFound(100))
        ));
    }

    #[test]
    fn test_checkpoints_to_returns_thousand_block_intervals() {
        let store = std::sync::Arc::new(InMemoryStore::new());
        for i in 0..=2_500u32 {
            // Every 1000th height carries a real header so checkpoints_to works.
            let header = if i.is_multiple_of(MAX_FILTER_RANGE) {
                [(i % 256) as u8; 32]
            } else {
                [0u8; 32]
            };
            write_row(&store, i, vec![0u8; 1], header);
        }
        let idx = RocksFilterIndex::new(store, enabled());
        let checkpoints = idx.checkpoints_to(FILTER_TYPE_BASIC, 2_499).unwrap();
        // BIP 157 returns intervals at 1000, 2000 (genesis is excluded;
        // the next post-stop boundary 3000 is past the stop).
        assert_eq!(checkpoints.len(), 2);
        assert_eq!(checkpoints[0], [(1000u32 % 256) as u8; 32]);
        assert_eq!(checkpoints[1], [(2000u32 % 256) as u8; 32]);
    }

    #[test]
    fn test_filter_hash_helper_matches_bitcoin_sha256d() {
        let payload = b"hello bip 158";
        let got = filter_hash(payload);
        let expected = bitcoin::hashes::sha256d::Hash::hash(payload).to_byte_array();
        assert_eq!(got, expected);
    }
}
