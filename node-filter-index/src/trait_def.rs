//! The `FilterIndex` trait — read-side surface used by the
//! `getblockfilter` RPC and the BIP 157 P2P service handlers.
//!
//! Trait surface is intentionally minimal: callers can ask for one
//! filter, one header, a contiguous range of headers (capped by the
//! BIP 157 1000-block limit), and the 1000-block-interval checkpoints.
//! `is_complete()` is the gate the P2P handlers and RPC consult
//! before serving — when `false`, both refuse, since serving partial
//! filter data would let a downstream client miss outputs and treat
//! addresses as silent on-chain.

use crate::types::{FilterAndHeader, FilterDigestRow, IndexError};

pub trait FilterIndex: Send + Sync {
    /// Get the filter blob for a block at `height`. `filter_type` must
    /// be `FILTER_TYPE_BASIC` (0x00) for v1.
    fn filter_at(&self, filter_type: u8, height: u32) -> Result<Vec<u8>, IndexError>;

    /// Get the filter header for a block at `height`.
    fn header_at(&self, filter_type: u8, height: u32) -> Result<[u8; 32], IndexError>;

    /// Get a contiguous range of filter headers, `[start_height,
    /// stop_height]` inclusive. Returns `Err(InvalidRange)` when
    /// `stop < start` or `stop - start >= 1000` (the BIP 157 cap).
    fn headers_range(
        &self,
        filter_type: u8,
        start_height: u32,
        stop_height: u32,
    ) -> Result<Vec<[u8; 32]>, IndexError>;

    /// Filter headers at every 1000-block boundary up to (but not
    /// including) `stop_height + 1`. `getcfcheckpt` semantics per BIP
    /// 157 ("intervals of 1,000").
    fn checkpoints_to(
        &self,
        filter_type: u8,
        stop_height: u32,
    ) -> Result<Vec<[u8; 32]>, IndexError>;

    /// The filter and filter header of a block that was connected and then
    /// disconnected, kept under its hash (Core's hash index). `Ok(None)`
    /// when there is no such row: the block is on the active chain (read it
    /// by height), was never connected, or was disconnected while the index
    /// was off. The completeness gate applies as for the height reads.
    fn stale_filter(
        &self,
        filter_type: u8,
        block_hash: &[u8; 32],
    ) -> Result<Option<FilterAndHeader>, IndexError> {
        let _ = (filter_type, block_hash);
        Ok(None)
    }

    /// The double SHA-256 of `block_hash`'s filter, when the index holds
    /// it ([`crate::keys::DIGEST_KEY_TAG`]). `Ok(None)` when it does not:
    /// hash the filter instead, and give the result to
    /// [`Self::store_filter_hashes`].
    fn filter_hash(
        &self,
        filter_type: u8,
        block_hash: &[u8; 32],
    ) -> Result<Option<[u8; 32]>, IndexError> {
        let _ = (filter_type, block_hash);
        Ok(None)
    }

    /// Keep filter hashes a reader computed, for rows indexed before the
    /// hashes were stored. Each must be the hash of the filter of the block
    /// it names.
    fn store_filter_hashes(&self, rows: &[FilterDigestRow]) -> Result<(), IndexError> {
        let _ = rows;
        Ok(())
    }

    /// Completeness gate. Both the RPC and the P2P handler arms check
    /// this before serving. Reads `block_filter_index.complete` from
    /// the metadata CF.
    fn is_complete(&self) -> bool;
}
