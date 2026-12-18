//! Address & scripthash handlers (Esplora plan PR 5).
//!
//! Endpoints (each implemented twice — once under `/address/:addr` and
//! once under `/scripthash/:hash` for parallel access):
//!
//! - `GET /address/:addr`                            → chain + mempool stats
//! - `GET /address/:addr/txs[?after_txid=<txid>]`    → up to 50 mempool txs + first 25 confirmed,
//!   or the history after `after_txid`
//! - `GET /address/:addr/txs/chain[/:last_seen_txid]` → 25 confirmed per page (newest first)
//! - `GET /address/:addr/txs/mempool`                → up to 50 mempool txs (no paging)
//! - `GET /address/:addr/txs/summary[/:last_seen_txid]` → the `/txs/chain` page as compact
//!   rows with the script's net value (an extension, in the shape rbitcoin's Esplora serves)
//! - `GET /address/:addr/utxo`                       → live UTXOs with status
//!
//! Wire shapes match upstream Esplora exactly. The `address` field in
//! `/address/:addr` is the literal string the client supplied; under
//! `/scripthash/:hash` it is the hex scripthash. This mirrors
//! blockstream.info / mempool.space.
//!
//! All endpoints require both `--addressindex=1` (the read surface) and
//! `--txindex=1` (to render confirmed tx bodies). The daemon
//! reconciliation in `satd/src/config.rs` auto-enables both when esplora
//! is on, so a misconfiguration would have been caught at startup; the
//! handlers still surface a 503 if either turns out disabled at request
//! time so an operator running a degraded configuration sees a clear
//! signal rather than partial data.
//!
//! Every handler does its index and store reads on the blocking pool
//! ([`crate::blocking`]): a busy script's history is a long synchronous
//! read, and the request timeout could not answer before it ended.

use std::collections::{BTreeSet, HashMap};

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Network, OutPoint, Txid};
use node::storage::Store as _;
use node_index::{HistoryEntry, Scripthash, scripthash_of};
use serde::{Deserialize, Serialize};

use crate::blocking::off_worker;
use crate::chain_tip::Pin;
use crate::error::{EsploraError, EsploraResult};
use crate::handlers::tx::{
    TxJson, TxStatusJson, build_confirmed_tx_json, build_late_tx_json, unconfirmed_status,
};
use crate::state::EsploraState;

/// Esplora's mempool-txs cap. Matches the upstream contract: `/txs`
/// returns "up to 50 mempool transactions plus the first 25 confirmed";
/// `/txs/mempool` returns "up to 50 transactions (no paging)".
const MEMPOOL_TXS_LIMIT: usize = 50;
/// Esplora's confirmed-history page size — used by `/txs/chain` and
/// the confirmed slice of `/txs`.
const CONFIRMED_TXS_PAGE: usize = 25;

// ── JSON shapes ────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct AddressStatsJson {
    pub tx_count: u64,
    pub funded_txo_count: u64,
    pub funded_txo_sum: u64,
    pub spent_txo_count: u64,
    pub spent_txo_sum: u64,
}

#[derive(Debug, Serialize)]
pub struct AddressInfoJson {
    /// The literal address string the client supplied (or the hex
    /// scripthash for the `/scripthash/:hash` family). Matches upstream
    /// Esplora's contract.
    pub address: String,
    pub chain_stats: AddressStatsJson,
    pub mempool_stats: AddressStatsJson,
}

/// Query string of `/address/:addr/txs` and `/scripthash/:hash/txs`.
#[derive(Debug, Default, Deserialize)]
pub struct TxsQuery {
    /// mempool.space's paging cursor: continue the history after this
    /// transaction (see `build_combined_txs`).
    pub after_txid: Option<String>,
}

/// One row of `/txs/summary`: a confirmed transaction and what it did to the
/// script's balance. The shape is that of rbitcoin's Esplora.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TxSummaryJson {
    pub txid: String,
    /// Net sats for the script in this transaction: what its outputs pay the
    /// script, less what its inputs spend from it.
    pub value: i64,
    pub height: u32,
    /// The confirming block's header time; 0 if the header cannot be read.
    pub time: u32,
    /// The transaction's index in its block, the coinbase 0. Left out when
    /// the store cannot place it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_position: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct UtxoJson {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub status: TxStatusJson,
}

// ── Address-string handlers ────────────────────────────────────────

pub async fn address_info(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(addr): Path<String>,
) -> EsploraResult<Json<AddressInfoJson>> {
    let sh = parse_address(&addr, state.network)?;
    Ok(Json(
        off_worker(&state, move |st| build_address_info(st, &pin, &addr, &sh)).await?,
    ))
}

pub async fn address_txs_combined(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(addr): Path<String>,
    Query(query): Query<TxsQuery>,
) -> EsploraResult<Json<Vec<TxJson>>> {
    let sh = parse_address(&addr, state.network)?;
    let after_txid = parse_after_txid(&query)?;
    Ok(Json(
        off_worker(&state, move |st| {
            build_combined_txs(st, &pin, &sh, after_txid)
        })
        .await?,
    ))
}

pub async fn address_txs_chain(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(addr): Path<String>,
) -> EsploraResult<Json<Vec<TxJson>>> {
    let sh = parse_address(&addr, state.network)?;
    Ok(Json(
        off_worker(&state, move |st| build_chain_txs(st, &pin, &sh, None)).await?,
    ))
}

pub async fn address_txs_chain_paged(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path((addr, last_seen)): Path<(String, String)>,
) -> EsploraResult<Json<Vec<TxJson>>> {
    let sh = parse_address(&addr, state.network)?;
    let last_seen = parse_txid(&last_seen)?;
    Ok(Json(
        off_worker(&state, move |st| {
            build_chain_txs(st, &pin, &sh, Some(last_seen))
        })
        .await?,
    ))
}

pub async fn address_txs_summary(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(addr): Path<String>,
    Query(query): Query<TxsQuery>,
) -> EsploraResult<Json<Vec<TxSummaryJson>>> {
    let sh = parse_address(&addr, state.network)?;
    let after = parse_after_txid(&query)?;
    Ok(Json(
        off_worker(&state, move |st| build_summary_txs(st, &pin, &sh, after)).await?,
    ))
}

pub async fn address_txs_summary_paged(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path((addr, last_seen)): Path<(String, String)>,
) -> EsploraResult<Json<Vec<TxSummaryJson>>> {
    let sh = parse_address(&addr, state.network)?;
    let last_seen = parse_txid(&last_seen)?;
    Ok(Json(
        off_worker(&state, move |st| {
            build_summary_txs(st, &pin, &sh, Some(last_seen))
        })
        .await?,
    ))
}

pub async fn address_txs_mempool(
    State(state): State<EsploraState>,
    Path(addr): Path<String>,
) -> EsploraResult<Json<Vec<TxJson>>> {
    let sh = parse_address(&addr, state.network)?;
    Ok(Json(
        off_worker(&state, move |st| build_mempool_txs(st, &sh)).await?,
    ))
}

pub async fn address_utxo(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(addr): Path<String>,
) -> EsploraResult<Json<Vec<UtxoJson>>> {
    let sh = parse_address(&addr, state.network)?;
    Ok(Json(
        off_worker(&state, move |st| build_utxos(st, &pin, &sh)).await?,
    ))
}

// ── Scripthash handlers (parallel set) ─────────────────────────────

pub async fn scripthash_info(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(hash): Path<String>,
) -> EsploraResult<Json<AddressInfoJson>> {
    let sh = parse_scripthash(&hash)?;
    Ok(Json(
        off_worker(&state, move |st| build_address_info(st, &pin, &hash, &sh)).await?,
    ))
}

pub async fn scripthash_txs_combined(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(hash): Path<String>,
    Query(query): Query<TxsQuery>,
) -> EsploraResult<Json<Vec<TxJson>>> {
    let sh = parse_scripthash(&hash)?;
    let after_txid = parse_after_txid(&query)?;
    Ok(Json(
        off_worker(&state, move |st| {
            build_combined_txs(st, &pin, &sh, after_txid)
        })
        .await?,
    ))
}

pub async fn scripthash_txs_chain(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(hash): Path<String>,
) -> EsploraResult<Json<Vec<TxJson>>> {
    let sh = parse_scripthash(&hash)?;
    Ok(Json(
        off_worker(&state, move |st| build_chain_txs(st, &pin, &sh, None)).await?,
    ))
}

pub async fn scripthash_txs_chain_paged(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path((hash, last_seen)): Path<(String, String)>,
) -> EsploraResult<Json<Vec<TxJson>>> {
    let sh = parse_scripthash(&hash)?;
    let last_seen = parse_txid(&last_seen)?;
    Ok(Json(
        off_worker(&state, move |st| {
            build_chain_txs(st, &pin, &sh, Some(last_seen))
        })
        .await?,
    ))
}

pub async fn scripthash_txs_summary(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(hash): Path<String>,
    Query(query): Query<TxsQuery>,
) -> EsploraResult<Json<Vec<TxSummaryJson>>> {
    let sh = parse_scripthash(&hash)?;
    let after = parse_after_txid(&query)?;
    Ok(Json(
        off_worker(&state, move |st| build_summary_txs(st, &pin, &sh, after)).await?,
    ))
}

pub async fn scripthash_txs_summary_paged(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path((hash, last_seen)): Path<(String, String)>,
) -> EsploraResult<Json<Vec<TxSummaryJson>>> {
    let sh = parse_scripthash(&hash)?;
    let last_seen = parse_txid(&last_seen)?;
    Ok(Json(
        off_worker(&state, move |st| {
            build_summary_txs(st, &pin, &sh, Some(last_seen))
        })
        .await?,
    ))
}

pub async fn scripthash_txs_mempool(
    State(state): State<EsploraState>,
    Path(hash): Path<String>,
) -> EsploraResult<Json<Vec<TxJson>>> {
    let sh = parse_scripthash(&hash)?;
    Ok(Json(
        off_worker(&state, move |st| build_mempool_txs(st, &sh)).await?,
    ))
}

pub async fn scripthash_utxo(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(hash): Path<String>,
) -> EsploraResult<Json<Vec<UtxoJson>>> {
    let sh = parse_scripthash(&hash)?;
    Ok(Json(
        off_worker(&state, move |st| build_utxos(st, &pin, &sh)).await?,
    ))
}

#[cfg(test)]
#[path = "address_electrumbounds_tests.rs"]
mod electrumbounds_tests;

// ── Parsing ────────────────────────────────────────────────────────

fn parse_address(s: &str, network: Network) -> EsploraResult<Scripthash> {
    let unchecked: Address<NetworkUnchecked> = s
        .parse()
        .map_err(|e| EsploraError::BadRequest(format!("bad address '{s}': {e}")))?;
    let address = unchecked.require_network(network).map_err(|e| {
        EsploraError::BadRequest(format!("address '{s}' not valid for network: {e}"))
    })?;
    Ok(scripthash_of(&address.script_pubkey()))
}

fn parse_scripthash(s: &str) -> EsploraResult<Scripthash> {
    let bytes =
        hex::decode(s).map_err(|e| EsploraError::BadRequest(format!("bad scripthash hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(EsploraError::BadRequest(format!(
            "scripthash must be 32 bytes (64 hex chars); got {}",
            bytes.len()
        )));
    }
    let mut sh = [0u8; 32];
    sh.copy_from_slice(&bytes);
    Ok(sh)
}

fn parse_txid(s: &str) -> EsploraResult<Txid> {
    s.parse::<Txid>()
        .map_err(|e| EsploraError::BadRequest(format!("bad txid: {e}")))
}

/// `?after_txid=`: absent or empty is no cursor (the first page); anything
/// else must be a txid, or the request is a 400 like a malformed
/// `/txs/chain/:last_seen_txid`.
fn parse_after_txid(query: &TxsQuery) -> EsploraResult<Option<Txid>> {
    match query.after_txid.as_deref() {
        None | Some("") => Ok(None),
        Some(s) => parse_txid(s).map(Some),
    }
}

fn after_txid_not_found() -> EsploraError {
    EsploraError::Unprocessable("after_txid not found".to_string())
}

// ── Stats / info ───────────────────────────────────────────────────

fn build_address_info(
    state: &EsploraState,
    pin: &Pin,
    label: &str,
    sh: &Scripthash,
) -> EsploraResult<AddressInfoJson> {
    let history = capped_history(state, sh)?;
    let (chain_stats, late) = split_stats_at_pin(&history, pin);
    // As of a block (`?asof=`) the answer has no mempool part.
    let mempool_stats = if pin.mempool {
        let mut stats = build_mempool_stats(state, sh, &late);
        add_stats(&mut stats, &late);
        stats
    } else {
        compute_chain_stats_from_history(&[])
    };
    Ok(AddressInfoJson {
        address: label.to_string(),
        chain_stats,
        mempool_stats,
    })
}

/// The whole confirmed history, which the stats sum over. A history over
/// `max_history_entries` transactions is refused (400 `Too many history
/// entries`) by a count that stops at the first transaction past the cap,
/// before the history is read.
fn capped_history(state: &EsploraState, sh: &Scripthash) -> EsploraResult<Vec<HistoryEntry>> {
    state
        .address_index
        .check_history_cap(sh, state.config.max_history_entries)?;
    Ok(state.address_index.confirmed_history(sh)?)
}

/// What a history confirmed above the pinned tip adds to the stats.
struct LateStats {
    stats: AddressStatsJson,
    txids: BTreeSet<Txid>,
}

/// Split the confirmed history at the pin: the chain stats of the rows at
/// or below it, and what the rows above it (confirmed while the request
/// ran, unconfirmed as of the pin) add.
///
/// A spending row spends a funding row at or below its own height, so the
/// rows at or below the pin resolve their own spends, and the late rows'
/// contribution is the whole history's stats less the pinned rows'.
fn split_stats_at_pin(history: &[HistoryEntry], pin: &Pin) -> (AddressStatsJson, LateStats) {
    let pinned: Vec<HistoryEntry> = history
        .iter()
        .filter(|e| pin.covers(e.height()))
        .cloned()
        .collect();
    let chain = compute_chain_stats_from_history(&pinned);
    let all = compute_chain_stats_from_history(history);
    let late = LateStats {
        stats: AddressStatsJson {
            tx_count: all.tx_count - chain.tx_count,
            funded_txo_count: all.funded_txo_count - chain.funded_txo_count,
            funded_txo_sum: all.funded_txo_sum - chain.funded_txo_sum,
            spent_txo_count: all.spent_txo_count - chain.spent_txo_count,
            spent_txo_sum: all.spent_txo_sum - chain.spent_txo_sum,
        },
        txids: history
            .iter()
            .filter(|e| !pin.covers(e.height()))
            .map(|e| e.txid())
            .collect(),
    };
    (chain, late)
}

fn add_stats(stats: &mut AddressStatsJson, late: &LateStats) {
    stats.tx_count = stats.tx_count.saturating_add(late.stats.tx_count);
    stats.funded_txo_count = stats
        .funded_txo_count
        .saturating_add(late.stats.funded_txo_count);
    stats.funded_txo_sum = stats
        .funded_txo_sum
        .saturating_add(late.stats.funded_txo_sum);
    stats.spent_txo_count = stats
        .spent_txo_count
        .saturating_add(late.stats.spent_txo_count);
    stats.spent_txo_sum = stats.spent_txo_sum.saturating_add(late.stats.spent_txo_sum);
}

/// Pure history-reduction helper, exposed so unit tests can hit it
/// with synthetic rows. Two-pass:
///
/// 1. Collect every funding row's amount + counts.
/// 2. Resolve spending rows against the complete funding map.
///
/// The two-pass form is order-independent. A single pass would
/// undercount `spent_txo_sum` for same-block parent/child spends
/// where the child's txid sorts before the parent's — `confirmed_history`
/// orders by `(height, txid_string, is_spending)`, not by topological
/// order within a block (review M1).
fn compute_chain_stats_from_history(history: &[HistoryEntry]) -> AddressStatsJson {
    let mut tx_set: BTreeSet<Txid> = BTreeSet::new();
    let mut funded_txo_count: u64 = 0;
    let mut funded_txo_sum: u64 = 0;
    let mut spent_txo_count: u64 = 0;
    let mut spent_txo_sum: u64 = 0;
    let mut funding_amount: HashMap<(Txid, u32), u64> = HashMap::new();

    // Pass 1: every funding row contributes to funded_* and to the
    // (txid, vout) → amount lookup map.
    for entry in history {
        if let HistoryEntry::Funding {
            txid,
            vout,
            amount_sat,
            ..
        } = entry
        {
            funded_txo_count = funded_txo_count.saturating_add(1);
            funded_txo_sum = funded_txo_sum.saturating_add(*amount_sat);
            funding_amount.insert((*txid, *vout), *amount_sat);
            tx_set.insert(*txid);
        }
    }

    // Pass 2: spending rows count + look up the prev_outpoint's amount.
    // Now safe regardless of intra-block parent/child txid ordering.
    for entry in history {
        if let HistoryEntry::Spending {
            txid,
            prev_outpoint,
            ..
        } = entry
        {
            spent_txo_count = spent_txo_count.saturating_add(1);
            if let Some(&amt) = funding_amount.get(&(prev_outpoint.txid, prev_outpoint.vout)) {
                spent_txo_sum = spent_txo_sum.saturating_add(amt);
            }
            tx_set.insert(*txid);
        }
    }

    AddressStatsJson {
        tx_count: tx_set.len() as u64,
        funded_txo_count,
        funded_txo_sum,
        spent_txo_count,
        spent_txo_sum,
    }
}

#[cfg(test)]
#[path = "address_esplorapaging_tests.rs"]
mod esplorapaging_tests;

#[cfg(test)]
#[path = "address_historycap_tests.rs"]
mod historycap_tests;

#[cfg(test)]
#[path = "address_pin_tests.rs"]
mod pin_tests;

#[cfg(test)]
#[path = "address_race_tests.rs"]
mod race_tests;

#[cfg(test)]
#[path = "address_txssummary_tests.rs"]
mod txssummary_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::OutPoint;

    fn fixture_txid(byte: u8) -> Txid {
        use bitcoin::hashes::Hash as _;
        Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array([byte; 32]))
    }

    /// Review M1: same-block parent funds + child spends. The child's
    /// txid sorts BEFORE the parent's (lower byte). With a naive
    /// single-pass implementation, the spending row would be processed
    /// first and `spent_txo_sum` would miss the funding lookup.
    #[test]
    fn chain_stats_handles_child_spend_before_parent_funding_in_history() {
        let parent = fixture_txid(0x99);
        let child = fixture_txid(0x11);
        // Parent funds the address with 5000 sat. Child spends parent's
        // vout 0 (immediately, same block, height 100). Both rows touch
        // the same scripthash — the parent via funding, the child via
        // spending the outpoint that the parent created.
        let history = vec![
            // Spending row appears first because child txid (0x11) <
            // parent txid (0x99) in lexicographic byte-order.
            HistoryEntry::Spending {
                height: 100,
                txid: child,
                vin: 0,
                prev_outpoint: OutPoint {
                    txid: parent,
                    vout: 0,
                },
            },
            HistoryEntry::Funding {
                height: 100,
                txid: parent,
                vout: 0,
                amount_sat: 5000,
            },
        ];

        let stats = compute_chain_stats_from_history(&history);
        assert_eq!(stats.funded_txo_count, 1);
        assert_eq!(stats.funded_txo_sum, 5000);
        assert_eq!(stats.spent_txo_count, 1);
        assert_eq!(
            stats.spent_txo_sum, 5000,
            "spent_txo_sum must be order-independent (review M1)"
        );
        // tx_count: parent + child = 2 distinct txids.
        assert_eq!(stats.tx_count, 2);
    }

    #[test]
    fn chain_stats_unspent_funding_only() {
        let txid = fixture_txid(0xaa);
        let history = vec![HistoryEntry::Funding {
            height: 1,
            txid,
            vout: 0,
            amount_sat: 1000,
        }];
        let stats = compute_chain_stats_from_history(&history);
        assert_eq!(stats.funded_txo_count, 1);
        assert_eq!(stats.funded_txo_sum, 1000);
        assert_eq!(stats.spent_txo_count, 0);
        assert_eq!(stats.spent_txo_sum, 0);
        assert_eq!(stats.tx_count, 1);
    }

    #[test]
    fn chain_stats_empty_history() {
        let stats = compute_chain_stats_from_history(&[]);
        assert_eq!(stats.funded_txo_count, 0);
        assert_eq!(stats.funded_txo_sum, 0);
        assert_eq!(stats.spent_txo_count, 0);
        assert_eq!(stats.spent_txo_sum, 0);
        assert_eq!(stats.tx_count, 0);
    }
}

/// Mempool stats — derived on demand from the mempool index's tx-set
/// for `sh`. For each tx in that set we re-resolve its outputs (funding
/// against `sh`) and inputs (spending against `sh`) using the chain
/// UTXO set + mempool ancestors, mirroring the address-index's mempool
/// resolver. Bounded by `mempool-txs-touching-sh × tx-input/output-count`.
///
/// A transaction the late rows already count (it confirmed above the pin
/// while the mempool index still listed it) is skipped.
fn build_mempool_stats(
    state: &EsploraState,
    sh: &Scripthash,
    late: &LateStats,
) -> AddressStatsJson {
    let entries = state.address_index.mempool_history(sh);

    let mut tx_count: u64 = 0;
    let mut funded_txo_count: u64 = 0;
    let mut funded_txo_sum: u64 = 0;
    let mut spent_txo_count: u64 = 0;
    let mut spent_txo_sum: u64 = 0;

    for e in entries {
        if late.txids.contains(&e.txid) {
            continue;
        }
        let Some(entry) = state.mempool.get(&e.txid) else {
            continue;
        };
        let mut touched = false;
        for out in &entry.tx.output {
            if &scripthash_of(&out.script_pubkey) == sh {
                funded_txo_count = funded_txo_count.saturating_add(1);
                funded_txo_sum = funded_txo_sum.saturating_add(out.value.to_sat());
                touched = true;
            }
        }
        for input in &entry.tx.input {
            if input.previous_output.is_null() {
                continue;
            }
            if let Some(coin) = state.chain.get_coin(&input.previous_output) {
                if &scripthash_of(&coin.script_pubkey) == sh {
                    spent_txo_count = spent_txo_count.saturating_add(1);
                    spent_txo_sum = spent_txo_sum.saturating_add(coin.amount);
                    touched = true;
                }
            } else if let Some(parent) = state.mempool.get(&input.previous_output.txid)
                && let Some(parent_out) = parent.tx.output.get(input.previous_output.vout as usize)
                && &scripthash_of(&parent_out.script_pubkey) == sh
            {
                spent_txo_count = spent_txo_count.saturating_add(1);
                spent_txo_sum = spent_txo_sum.saturating_add(parent_out.value.to_sat());
                touched = true;
            }
        }
        if touched {
            tx_count = tx_count.saturating_add(1);
        }
    }

    AddressStatsJson {
        tx_count,
        funded_txo_count,
        funded_txo_sum,
        spent_txo_count,
        spent_txo_sum,
    }
}

// ── Tx pagination ──────────────────────────────────────────────────

/// The script's transactions confirmed above the pinned tip, newest first:
/// they confirmed while the request ran, and as of the pin they were
/// unconfirmed. They head the newest-first history, so this reads only
/// until the first transaction at or below the pin, normally one page.
fn late_txs(state: &EsploraState, pin: &Pin, sh: &Scripthash) -> EsploraResult<Vec<(u32, Txid)>> {
    let mut late = Vec::new();
    let mut cursor = None;
    loop {
        let Some(page) = confirmed_page(state, sh, cursor)? else {
            // The cursor left the history: a disconnect, which reruns the
            // request.
            return Ok(late);
        };
        let full = page.len() == CONFIRMED_TXS_PAGE;
        for row in page {
            if pin.covers(row.0) {
                return Ok(late);
            }
            late.push(row);
        }
        if !full {
            return Ok(late);
        }
        cursor = late.last().map(|(_, t)| *t);
    }
}

/// One page of the script's distinct transactions confirmed at or below the
/// pinned tip, newest first, starting after `after`; `None` when `after` is
/// not in the confirmed history.
///
/// Rows above the pin (confirmed while the request ran) head the
/// newest-first history, so only a page read from the top can meet them:
/// they are skipped and the page filled from the rows after them, so a short
/// page still means the history ended.
fn pinned_page(
    state: &EsploraState,
    pin: &Pin,
    sh: &Scripthash,
    after: Option<Txid>,
) -> EsploraResult<Option<Vec<(u32, Txid)>>> {
    let mut cursor = after;
    let mut out = Vec::with_capacity(CONFIRMED_TXS_PAGE);
    let mut first = true;
    loop {
        let Some(page) = confirmed_page(state, sh, cursor)? else {
            // An unknown `after`, or (past the first read) a cursor a
            // disconnect removed, which reruns the request.
            return Ok(if first { None } else { Some(out) });
        };
        first = false;
        let full = page.len() == CONFIRMED_TXS_PAGE;
        cursor = page.last().map(|(_, t)| *t);
        for row in page {
            if pin.covers(row.0) {
                out.push(row);
                if out.len() == CONFIRMED_TXS_PAGE {
                    return Ok(Some(out));
                }
            }
        }
        if !full {
            return Ok(Some(out));
        }
    }
}

/// One page of the script's distinct confirmed transactions, newest first,
/// starting after `after`; `None` when `after` is not in the confirmed
/// history. The index reads the page from the cursor down rather than the
/// whole history (`AddressIndex::confirmed_txs_newest_first`), so walking a
/// long history page by page costs each request its page, not the history.
fn confirmed_page(
    state: &EsploraState,
    sh: &Scripthash,
    after: Option<Txid>,
) -> EsploraResult<Option<Vec<(u32, Txid)>>> {
    Ok(state
        .address_index
        .confirmed_txs_newest_first(sh, after, CONFIRMED_TXS_PAGE)?)
}

/// Whether `txid` is in the script's confirmed history. An empty page after
/// it exists exactly when it is; for a transaction that is not confirmed the
/// index answers from one ordinal lookup.
fn in_confirmed_history(state: &EsploraState, sh: &Scripthash, txid: &Txid) -> EsploraResult<bool> {
    Ok(state
        .address_index
        .confirmed_txs_newest_first(sh, Some(*txid), 0)?
        .is_some())
}

/// The script's mempool txids in the order this node admitted them (oldest
/// first), ties broken by txid. Upstream Esplora keeps a script's mempool
/// history in insertion order and lists it that way. A fixed order is also
/// what lets an `after_txid` cursor that names a mempool transaction
/// continue where the previous page stopped: a transaction admitted later
/// lands after every one already listed. Rows whose transaction has already
/// left the mempool are dropped.
///
/// Only admission times are read here, with no transaction cloned; the
/// caller fetches the at most 50 transactions it serves.
fn mempool_txids_in_admission_order(state: &EsploraState, sh: &Scripthash) -> Vec<Txid> {
    let txids: Vec<Txid> = state
        .address_index
        .mempool_history(sh)
        .into_iter()
        .map(|e| e.txid)
        .collect();
    let mut rows: Vec<(u64, Txid)> = state
        .mempool
        .admission_times(&txids)
        .into_iter()
        .map(|(txid, time)| (time, txid))
        .collect();
    sort_in_admission_order(&mut rows);
    rows.into_iter().map(|(_, txid)| txid).collect()
}

/// Admission time ascending, then txid, so the order is total.
fn sort_in_admission_order(rows: &mut [(u64, Txid)]) {
    rows.sort_unstable();
}

/// Drop from the mempool list every transaction the confirmed history
/// already holds (`is_confirmed`). Between a block connecting and the
/// mempool dropping its transactions both lists can hold one; it is listed
/// once, as confirmed, as Blockstream's electrs does (`rest.rs`
/// `prepare_history`).
fn without_confirmed(
    mempool: Vec<Txid>,
    mut is_confirmed: impl FnMut(&Txid) -> EsploraResult<bool>,
) -> EsploraResult<Vec<Txid>> {
    let mut out = Vec::with_capacity(mempool.len());
    for txid in mempool {
        if !is_confirmed(&txid)? {
            out.push(txid);
        }
    }
    Ok(out)
}

/// Where an `after_txid` cursor continues the combined `/txs` history.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AfterTxid {
    /// The cursor is one of the script's mempool transactions: continue with
    /// the mempool transactions from this index, then the confirmed history
    /// from its start.
    Mempool(usize),
    /// The cursor is confirmed: this is the confirmed page after it.
    Confirmed(Vec<(u32, Txid)>),
}

/// Find `cursor` in the script's confirmed history (`confirmed_after` reads
/// the page after it, `None` when it is not there) or else in its mempool
/// list (in `/txs` order). The confirmed history is searched first: a
/// transaction in both has confirmed, and continuing in the mempool list
/// would restart the confirmed history at its newest entry, the cursor
/// itself. `None` when it is in neither, which `/txs` answers with 422
/// `after_txid not found`.
fn locate_after_txid(
    mempool: &[Txid],
    cursor: &Txid,
    confirmed_after: impl FnOnce(&Txid) -> EsploraResult<Option<Vec<(u32, Txid)>>>,
) -> EsploraResult<Option<AfterTxid>> {
    if let Some(page) = confirmed_after(cursor)? {
        return Ok(Some(AfterTxid::Confirmed(page)));
    }
    Ok(mempool
        .iter()
        .position(|t| t == cursor)
        .map(|i| AfterTxid::Mempool(i + 1)))
}

/// `/address/:addr/txs` and `/scripthash/:hash/txs` — combined: up to 50
/// mempool txs (admission order, see `mempool_txids_in_admission_order`)
/// followed by the first 25 confirmed (newest first).
///
/// `after_txid` (`?after_txid=`, mempool.space's "load more" cursor)
/// continues after a transaction of an earlier page, as mempool.space's
/// electrs does (`rest.rs`, the `address/:addr/txs` route): after a confirmed
/// transaction come the next 25 confirmed, the same page
/// `/txs/chain/:last_seen_txid` returns; after a mempool transaction come the
/// mempool transactions that follow it, then the first 25 confirmed. A cursor
/// that is in neither list is 422 `after_txid not found`. Ignoring the cursor
/// would hand a client paging this way its first page again on every request.
///
/// As of the pinned tip, the transactions confirmed above it were still
/// unconfirmed: they lead the unconfirmed part, oldest first, ahead of the
/// mempool.
fn build_combined_txs(
    state: &EsploraState,
    pin: &Pin,
    sh: &Scripthash,
    after_txid: Option<Txid>,
) -> EsploraResult<Vec<TxJson>> {
    // As of a block (`?asof=`), only the confirmed part.
    if !pin.mempool {
        return match after_txid {
            None => build_chain_txs(state, pin, sh, None),
            Some(cursor) => match pinned_page(state, pin, sh, Some(cursor))? {
                Some(page) => render_confirmed_txs(state, &page),
                None => Err(after_txid_not_found()),
            },
        };
    }
    // Mempool first, then the confirmed history: a transaction that
    // confirms between the two reads is still in at least one of them.
    let mempool = mempool_txids_in_admission_order(state, sh);
    let mempool = without_confirmed(mempool, |txid| in_confirmed_history(state, sh, txid))?;
    let late = late_txs(state, pin, sh)?;
    let late_set: std::collections::HashSet<Txid> = late.iter().map(|(_, t)| *t).collect();
    let mempool: Vec<Txid> = late
        .iter()
        .rev()
        .map(|(_, t)| *t)
        .chain(mempool.into_iter().filter(|t| !late_set.contains(t)))
        .collect();
    let mempool_from = match after_txid {
        None => 0,
        Some(cursor) => {
            // A late cursor is in the unconfirmed part as of the pin.
            match locate_after_txid(&mempool, &cursor, |c| {
                if late_set.contains(c) {
                    return Ok(None);
                }
                pinned_page(state, pin, sh, Some(*c))
            })? {
                Some(AfterTxid::Mempool(i)) => i,
                Some(AfterTxid::Confirmed(page)) => return render_confirmed_txs(state, &page),
                None => return Err(after_txid_not_found()),
            }
        }
    };
    let end = mempool_from
        .saturating_add(MEMPOOL_TXS_LIMIT)
        .min(mempool.len());
    // The confirmed page is read after the membership checks above, so a
    // transaction that confirmed in between is on it: drop it from the
    // mempool part too, so it is listed once, as confirmed.
    let page = pinned_page(state, pin, sh, None)?.unwrap_or_default();
    let on_page: std::collections::HashSet<Txid> = page.iter().map(|(_, t)| *t).collect();
    let served = without_confirmed(mempool[mempool_from..end].to_vec(), |t| {
        Ok(on_page.contains(t))
    })?;
    let mut out = render_unconfirmed_txs(state, &served, &late_set)?;
    out.extend(render_confirmed_txs(state, &page)?);
    Ok(out)
}

/// `/address/:addr/txs/chain[/:last_seen_txid]` — confirmed txs only,
/// newest first, 25 per page. With `last_seen_txid` the page starts
/// strictly after that txid in the descending list — i.e. the next 25
/// confirmed txs older than it. An unknown `last_seen_txid` yields an
/// empty page (the upstream contract: clients use the previous page's
/// final txid; "unknown" only happens if the index changed under them
/// or they hand-crafted a request).
fn build_chain_txs(
    state: &EsploraState,
    pin: &Pin,
    sh: &Scripthash,
    last_seen: Option<Txid>,
) -> EsploraResult<Vec<TxJson>> {
    match pinned_page(state, pin, sh, last_seen)? {
        Some(page) => render_confirmed_txs(state, &page),
        None => Ok(Vec::new()),
    }
}

/// `/address/:addr/txs/summary[/:last_seen_txid]`: the page
/// `/txs/chain[/:last_seen_txid]` lists (the same transactions in the same
/// order, confirmed only, 25 a page, as of the pin), each as a compact row
/// with the script's net value in it. An extension in the shape rbitcoin's
/// Esplora serves.
///
/// A cursor that is not in the script's confirmed history as of the pin is
/// 422 `after_txid not found`, as there, where `/txs/chain` answers an empty
/// page: an empty page here means the history ended.
///
/// The values come from the script's history rows, with no transaction or
/// block read. A spending row names the output it spends and not its amount,
/// which is in that output's funding row, anywhere below it in the history:
/// so the whole history is read, and a script over the history cap is refused
/// as the stats are.
fn build_summary_txs(
    state: &EsploraState,
    pin: &Pin,
    sh: &Scripthash,
    after: Option<Txid>,
) -> EsploraResult<Vec<TxSummaryJson>> {
    state
        .address_index
        .check_history_cap(sh, state.config.max_history_entries)?;
    // A cursor confirmed above the pin was not in the history as of it.
    if let Some(cursor) = &after
        && confirmed_place(state, cursor).is_some_and(|(height, _)| !pin.covers(height))
    {
        return Err(after_txid_not_found());
    }
    let page = pinned_page(state, pin, sh, after)?.ok_or_else(after_txid_not_found)?;
    if page.is_empty() {
        return Ok(Vec::new());
    }
    // Read after the page, so it holds every transaction on it.
    let history = state.address_index.confirmed_history(sh)?;
    let values = net_values(&page, &history);
    let mut out = Vec::with_capacity(page.len());
    for (height, txid) in &page {
        // A page transaction with no row left the chain between the two
        // reads: a disconnect, which reruns the request.
        let value = *values.get(txid).ok_or(EsploraError::ServiceUnavailable)?;
        let time = pin
            .hash_at_height(&state.chain, *height)
            .and_then(|h| state.chain.get_block_index(&h))
            .map_or(0, |entry| entry.header.time);
        out.push(TxSummaryJson {
            txid: txid.to_string(),
            value,
            height: *height,
            time,
            tx_position: confirmed_place(state, txid)
                .and_then(|(at, position)| (at == *height).then_some(position)),
        });
    }
    Ok(out)
}

/// What each transaction of `page` did to the script's balance, from the
/// script's history rows: the amounts of its funding rows, less the amounts
/// of the outputs its spending rows spend. A transaction with no row in
/// `history` has no entry.
///
/// Like the stats (`compute_chain_stats_from_history`), independent of the
/// rows' order, and a spent output with no funding row counts as nothing.
fn net_values(page: &[(u32, Txid)], history: &[HistoryEntry]) -> HashMap<Txid, i64> {
    let on_page: std::collections::HashSet<Txid> = page.iter().map(|(_, t)| *t).collect();
    let sats = |amount: u64| i64::try_from(amount).unwrap_or(i64::MAX);
    let mut values: HashMap<Txid, i64> = HashMap::with_capacity(page.len());
    // The outputs the page's transactions spend, and which one spends each.
    let mut spent_by: HashMap<OutPoint, Txid> = HashMap::new();
    for entry in history {
        if !on_page.contains(&entry.txid()) {
            continue;
        }
        let value = values.entry(entry.txid()).or_insert(0);
        match entry {
            HistoryEntry::Funding { amount_sat, .. } => {
                *value = value.saturating_add(sats(*amount_sat));
            }
            HistoryEntry::Spending {
                txid,
                prev_outpoint,
                ..
            } => {
                spent_by.insert(*prev_outpoint, *txid);
            }
        }
    }
    for entry in history {
        if let HistoryEntry::Funding {
            txid,
            vout,
            amount_sat,
            ..
        } = entry
            && let Some(spender) = spent_by.get(&OutPoint {
                txid: *txid,
                vout: *vout,
            })
            && let Some(value) = values.get_mut(spender)
        {
            *value = value.saturating_sub(sats(*amount_sat));
        }
    }
    values
}

/// Where `txid` confirmed: its block's height and its index in the block,
/// from the chain-order ordinals the address index keeps. No block is read.
fn confirmed_place(state: &EsploraState, txid: &Txid) -> Option<(u32, u32)> {
    let store = state.chain.store_ref();
    let seq = store.get_tx_seq(txid)?;
    let (first, height) = store.block_of_seq(seq)?;
    Some((height, u32::try_from(seq.checked_sub(first)?).ok()?))
}

/// Render confirmed `(height, txid)` transactions in full Esplora shape.
fn render_confirmed_txs(state: &EsploraState, page: &[(u32, Txid)]) -> EsploraResult<Vec<TxJson>> {
    let mut out = Vec::with_capacity(page.len());
    for (height, txid) in page {
        // Render full Esplora-shape tx JSON. Requires txindex (to find
        // the containing block); if disabled, surface as 503 — see
        // module-level note. The reconciliation in `satd/src/config.rs`
        // auto-enables txindex when esplora is on, so this is a defense
        // against operator overrides that won't normally fire.
        let json = build_confirmed_tx_json(state, txid, *height)?;
        out.push(json);
    }
    Ok(out)
}

/// `/address/:addr/txs/mempool` — up to 50 mempool txs, no paging, in the
/// order this node admitted them (see `mempool_txids_in_admission_order`).
fn build_mempool_txs(state: &EsploraState, sh: &Scripthash) -> EsploraResult<Vec<TxJson>> {
    let mut txids = mempool_txids_in_admission_order(state, sh);
    txids.truncate(MEMPOOL_TXS_LIMIT);
    render_mempool_txs(state, &txids)
}

/// Render the unconfirmed part of `/txs`: a `late` transaction (confirmed
/// above the pinned tip) from the txindex, the rest from the mempool, all as
/// unconfirmed.
fn render_unconfirmed_txs(
    state: &EsploraState,
    txids: &[Txid],
    late: &std::collections::HashSet<Txid>,
) -> EsploraResult<Vec<TxJson>> {
    let mut out = Vec::with_capacity(txids.len());
    for txid in txids {
        // A late transaction is confirmed, so the txindex holds it; should it
        // not, the mempool may still.
        if late.contains(txid)
            && let Some(json) = build_late_tx_json(state, txid)?
        {
            out.push(json);
        } else {
            out.extend(render_mempool_txs(state, std::slice::from_ref(txid))?);
        }
    }
    Ok(out)
}

/// Render mempool transactions: no ConfirmedLocation, so each comes out
/// with `confirmed: false`. Only these are fetched (cloned) from the pool;
/// one that left it since its txid was listed is skipped.
fn render_mempool_txs(state: &EsploraState, txids: &[Txid]) -> EsploraResult<Vec<TxJson>> {
    let mut out = Vec::with_capacity(txids.len());
    for txid in txids {
        if let Some(entry) = state.mempool.get(txid) {
            out.push(crate::handlers::tx::build_mempool_tx_json(
                state, &entry.tx,
            )?);
        }
    }
    Ok(out)
}

// ── UTXO list ──────────────────────────────────────────────────────

/// `/address/:addr/utxo` — live UTXOs spendable by this address.
///
/// Three components:
///
/// 1. Confirmed UTXOs from the address index (`AddressIndex::utxos`)
///    that are not also spent by an unconfirmed mempool tx.
/// 2. Mempool funding outputs (this address received a deposit in an
///    unconfirmed tx) that are not themselves spent in the mempool.
///
/// Wallet-correctness: a confirmed UTXO with a mempool spend is NOT
/// listed (review H2). Listing it would let clients double-spend the
/// outpoint by signing a fresh tx against the same input.
///
/// A confirmed UTXO created above the pinned tip was an unconfirmed output
/// as of the pin, and is listed as one.
fn build_utxos(state: &EsploraState, pin: &Pin, sh: &Scripthash) -> EsploraResult<Vec<UtxoJson>> {
    if !pin.mempool {
        return build_utxos_as_of(state, pin, sh);
    }
    // The mempool transactions touching `sh`, read once, before the coin
    // set. A connect commits the coin set before it takes the block's
    // transactions out of the mempool, so a transaction confirming between
    // the two reads is in at least one of them; reading the mempool again
    // after the coin set could find it in neither, and lose its outputs
    // (#1429). One in both is listed once, from the coin set.
    let mempool_txs: Vec<(Txid, bitcoin::Transaction)> = state
        .address_index
        .mempool_history(sh)
        .into_iter()
        .filter_map(|e| state.mempool.get(&e.txid).map(|entry| (e.txid, entry.tx)))
        .collect();
    // The outpoints those transactions spend, to filter both confirmed and
    // mempool-created UTXOs against.
    let mempool_spends: std::collections::HashSet<OutPoint> = mempool_txs
        .iter()
        .flat_map(|(_, tx)| tx.input.iter().map(|i| i.previous_output))
        .filter(|op| !op.is_null())
        .collect();

    // The UTXO walk checks every funding row for a live coin, so its cost
    // follows the history: refuse a history over the cap before it starts.
    state
        .address_index
        .check_history_cap(sh, state.config.max_history_entries)?;
    let utxos = state.address_index.utxos(sh)?;
    let mut out = Vec::with_capacity(utxos.len());
    let mut listed: std::collections::HashSet<OutPoint> =
        std::collections::HashSet::with_capacity(utxos.len());
    for u in utxos {
        let outpoint = OutPoint {
            txid: u.txid,
            vout: u.vout,
        };
        listed.insert(outpoint);
        // Skip confirmed UTXOs already consumed by an unconfirmed
        // mempool tx (review H2).
        if mempool_spends.contains(&outpoint) {
            continue;
        }
        let status = if pin.covers(u.height) {
            let block_hash = pin.hash_at_height(&state.chain, u.height);
            let block_time = block_hash
                .and_then(|h| state.chain.get_block_index(&h))
                .map(|entry| entry.header.time);
            TxStatusJson {
                confirmed: true,
                block_height: Some(u.height),
                block_hash: block_hash.map(|h| h.to_string()),
                block_time,
            }
        } else {
            unconfirmed_status()
        };
        out.push(UtxoJson {
            txid: u.txid.to_string(),
            vout: u.vout,
            value: u.amount_sat,
            status,
        });
    }

    // Mempool funding outputs: scan each captured tx's outputs for ones
    // whose script hashes to sh and whose resulting OutPoint isn't already
    // spent (within the mempool) or listed from the coin set.
    for (txid, tx) in &mempool_txs {
        for (i, output) in tx.output.iter().enumerate() {
            if &scripthash_of(&output.script_pubkey) != sh {
                continue;
            }
            let outpoint = OutPoint {
                txid: *txid,
                vout: i as u32,
            };
            if mempool_spends.contains(&outpoint) || listed.contains(&outpoint) {
                continue;
            }
            out.push(UtxoJson {
                txid: txid.to_string(),
                vout: i as u32,
                value: output.value.to_sat(),
                status: TxStatusJson {
                    confirmed: false,
                    block_height: None,
                    block_hash: None,
                    block_time: None,
                },
            });
        }
    }

    Ok(out)
}

/// `/utxo?asof=`: the outputs funded at or below the pin and not spent at or
/// below it, from the history rows alone. The live coin set cannot answer
/// this: a later spend has removed the coin.
fn build_utxos_as_of(
    state: &EsploraState,
    pin: &Pin,
    sh: &Scripthash,
) -> EsploraResult<Vec<UtxoJson>> {
    let history = capped_history(state, sh)?;
    let spent: std::collections::HashSet<OutPoint> = history
        .iter()
        .filter_map(|e| match e {
            HistoryEntry::Spending {
                height,
                prev_outpoint,
                ..
            } if pin.covers(*height) => Some(*prev_outpoint),
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    for e in &history {
        let HistoryEntry::Funding {
            height,
            txid,
            vout,
            amount_sat,
        } = e
        else {
            continue;
        };
        if !pin.covers(*height)
            || spent.contains(&OutPoint {
                txid: *txid,
                vout: *vout,
            })
        {
            continue;
        }
        let block_hash = pin.hash_at_height(&state.chain, *height);
        let block_time = block_hash
            .and_then(|h| state.chain.get_block_index(&h))
            .map(|entry| entry.header.time);
        out.push(UtxoJson {
            txid: txid.to_string(),
            vout: *vout,
            value: *amount_sat,
            status: TxStatusJson {
                confirmed: true,
                block_height: Some(*height),
                block_hash: block_hash.map(|h| h.to_string()),
                block_time,
            },
        });
    }
    Ok(out)
}
