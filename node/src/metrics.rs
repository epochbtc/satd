//! Prometheus-format metrics and health endpoints for operator monitoring.
//!
//! Exposes three HTTP endpoints on a separate unauthenticated listener:
//! - `GET /metrics`  — Prometheus text-format metrics (scrape target)
//! - `GET /healthz`  — 200 if the process is up (Docker/k8s liveness)
//! - `GET /readyz`   — 200 when the chain is within READY_LAG_BLOCKS of the
//!   known headers tip and the connector is making progress, 503 otherwise
//!   (Docker/k8s readiness)
//!
//! The listener is intentionally unauthenticated: these are operator-only
//! signals, and adding auth would break the Prometheus scrape and k8s probe
//! ecosystems. Bind to loopback or a trusted network; firewall externally.
//! For a network-facing scrape, `--metricstlsbind` serves the same endpoints
//! over TLS on a second listener ([`serve_metrics_https`]), where a client
//! certificate (`--metricsmtls`) is the access control Prometheus supports.
//!
//! The listener answers from the moment the startup RPC does. Until the
//! chain state exists — for hours during a `-reindex-chainstate` — a startup
//! status server ([`serve_startup_http`], [`serve_startup_https`]) serves the
//! same paths from the startup progress: `/healthz` 200, `/readyz` 503, the
//! `satd_startup_*` gauges, and the status page showing the phase. It hands
//! the bound listener to the running node's server, so the port never
//! closes in between.
//!
//! Metric schema: `satd_*` prefix, Prometheus conventions (`_bytes` /
//! `_seconds` / `_total` / `_ratio`). The schema is a stability commitment —
//! once emitted, metric names and label dimensions should not change in
//! incompatible ways.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Instant;

use crate::chain::Chain;
use crate::chain::state::ChainState;
use crate::mempool::pool::Mempool;
use crate::net::manager::PeerManager;
use crate::storage::Store as _;

/// A node is "ready" when its connected tip is within this many blocks of
/// the best headers tip observed from peers.
pub const READY_LAG_BLOCKS: u32 = 6;

/// Everything the metrics handler needs to render its response.
///
/// Cheap to clone (Arcs all the way down).
#[derive(Clone)]
pub struct MetricsContext {
    pub chain_state: Arc<ChainState>,
    pub mempool: Arc<Mempool>,
    pub peer_manager: Arc<PeerManager>,
    pub chain: Chain,
    pub start_time: Instant,
    pub version: &'static str,
    /// Subscription registry handle for active-subscribers gauge.
    /// Optional so test backends without a registry still render.
    pub addr_subs: Option<Arc<crate::index::address::SubscriptionRegistry>>,
    /// Address-index runtime config — exposed as an `enabled` gauge
    /// so operators can confirm at a glance which DB-backed indexes
    /// are live.
    pub addr_enabled: bool,
    /// Silent-payment-index runtime config, exported as an `enabled` gauge for
    /// the same reason as `addr_enabled`: without it, a `0.0` backfill-progress
    /// reading cannot be told apart from the index being switched off.
    pub sp_enabled: bool,
    /// Block-filter-index runtime config (`-blockfilterindex=basic`),
    /// exported as an `enabled` gauge (#558). Plain bool even when the
    /// `block-filter-index` cargo feature is compiled out, so constructors
    /// don't need cfg-gating; the filter metric family itself is only
    /// rendered when the feature is on.
    pub filter_enabled: bool,
    /// Live readings from the health detectors. `None` in test backends and
    /// anywhere the detector task was not spawned, in which case the health
    /// gauges are omitted entirely rather than reported as zeros (a zero
    /// `satd_disk_free_bytes` is exactly the alarm an operator must not be
    /// shown falsely).
    pub health: Option<Arc<crate::health::HealthState>>,
    /// Per-hook webhook delivery counters. `None` (or empty) when no alertfile
    /// is configured, in which case the block renders nothing at all.
    pub webhooks: Option<Arc<WebhookMetrics>>,
    /// Inputs for the status snapshot beyond the ones above. `None` wherever
    /// no status page is served.
    pub status: Option<Arc<crate::status::StatusSources>>,
    /// Where the Stratum server registers once it is bound. The `stratum`
    /// families are rendered only while a server is running, so a node with
    /// `--stratum=0` exports none of them rather than zeros.
    pub listeners: Option<Arc<crate::rpc::server::ServerListenerStatus>>,
    /// The bearer-token store (`-authfile`), for the per-token usage
    /// counters. `None` without an auth file, in which case those families
    /// are absent.
    pub tokens: Option<Arc<satd_auth::TokenStore>>,
}

impl MetricsContext {
    /// Render the `/metrics` response body in Prometheus text format.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        let tip_height = self.chain_state.tip_height();
        let headers_tip = self.chain_state.headers_tip_height().max(tip_height);
        let ibd_active = u64::from(headers_tip.saturating_sub(tip_height) > READY_LAG_BLOCKS);
        let dirty = self.chain_state.cache_dirty_count() as u64;
        let cache_size = self.chain_state.cache_size() as u64;
        let flush_threshold = self.chain_state.flush_threshold() as u64;
        let mempool_info = self.mempool.info();
        let peer_count = self.peer_manager.connection_count() as u64;
        let peer_count_v2 = self.peer_manager.connection_count_v2() as u64;
        let net_totals = self.peer_manager.net_totals();
        let net_bytes_sent = net_totals.bytes_sent();
        let net_bytes_recv = net_totals.bytes_recv();
        let ping_timeouts = net_totals.ping_timeouts();
        let uptime_secs = self.start_time.elapsed().as_secs();
        let network_str = network_label(self.chain);
        let (rss_bytes, vm_bytes) = process_memory().unwrap_or((0, 0));

        // Gauges: current chain state.
        metric(
            &mut out,
            "satd_tip_height",
            "Height of the best fully-validated block in the active chain.",
            "gauge",
            &[],
            u64::from(tip_height),
        );
        metric(
            &mut out,
            "satd_headers_tip_height",
            "Height of the best known header (may exceed tip during IBD).",
            "gauge",
            &[],
            u64::from(headers_tip),
        );
        metric(
            &mut out,
            "satd_ibd_active",
            "1 if the node is currently in Initial Block Download, 0 otherwise.",
            "gauge",
            &[],
            ibd_active,
        );
        metric(
            &mut out,
            "satd_coin_cache_dirty_entries",
            "Dirty UTXO cache entries awaiting flush to RocksDB.",
            "gauge",
            &[],
            dirty,
        );
        metric(
            &mut out,
            "satd_coin_cache_total_entries",
            "Total UTXO cache entries (dirty + clean).",
            "gauge",
            &[],
            cache_size,
        );
        metric(
            &mut out,
            "satd_coin_cache_flush_threshold",
            "Dirty-entry count at which the coin cache is flushed.",
            "gauge",
            &[],
            flush_threshold,
        );
        metric(
            &mut out,
            "satd_mempool_transactions",
            "Number of transactions currently in the mempool.",
            "gauge",
            &[],
            mempool_info.size as u64,
        );
        metric(
            &mut out,
            "satd_mempool_bytes",
            "Total serialized size of mempool transactions in bytes.",
            "gauge",
            &[],
            mempool_info.bytes as u64,
        );
        metric(
            &mut out,
            "satd_mempool_max_bytes",
            "Configured mempool capacity in bytes.",
            "gauge",
            &[],
            mempool_info.max_size as u64,
        );
        let orphanage = self.peer_manager.orphanage();
        metric(
            &mut out,
            "satd_orphan_count",
            "Current number of transactions in the orphan pool (missing parents, awaiting reconsideration).",
            "gauge",
            &[],
            orphanage.len() as u64,
        );
        metric(
            &mut out,
            "satd_orphan_bytes",
            "Total serialized size of orphan transactions in bytes.",
            "gauge",
            &[],
            orphanage.bytes() as u64,
        );
        metric(
            &mut out,
            "satd_mempool_min_fee_rate_sat_per_kvb",
            "Minimum relay fee rate in satoshis per kilo-vbyte.",
            "gauge",
            &[],
            mempool_info.min_fee_rate,
        );
        metric(
            &mut out,
            "satd_peer_connections",
            "Number of currently connected P2P peers.",
            "gauge",
            &[],
            peer_count,
        );
        metric(
            &mut out,
            "satd_peer_connections_v2",
            "Number of connected P2P peers using the BIP 324 v2 transport.",
            "gauge",
            &[],
            peer_count_v2,
        );
        render_peer_flags(&mut out, &self.peer_manager.peer_flag_counts());
        render_peer_survey(&mut out, self.peer_manager.survey_metrics().as_ref());
        render_crawl(&mut out, self.peer_manager.crawl_metrics().as_ref());
        render_alt_slots(&mut out, &self.peer_manager.alt_slot_counts());
        metric(
            &mut out,
            "satd_net_bytes_sent_total",
            "Total P2P bytes sent on the wire across all peers (post-handshake).",
            "counter",
            &[],
            net_bytes_sent,
        );
        metric(
            &mut out,
            "satd_net_bytes_recv_total",
            "Total P2P bytes received on the wire across all peers (post-handshake).",
            "counter",
            &[],
            net_bytes_recv,
        );
        {
            use std::sync::atomic::Ordering::Relaxed;
            let cb = self.peer_manager.compact_block_stats();
            metric_header(
                &mut out,
                "satd_net_compact_block_reconstructions_total",
                "BIP 152 compact blocks received, by outcome: direct (no round trip), round_trip (after getblocktxn), fallback (full block fetched after a merkle mismatch or timeout), invalid (malformed).",
                "counter",
            );
            for (outcome, v) in [
                ("direct", &cb.direct),
                ("round_trip", &cb.round_trip),
                ("fallback", &cb.fallback),
                ("invalid", &cb.invalid),
            ] {
                metric_sample(
                    &mut out,
                    "satd_net_compact_block_reconstructions_total",
                    &[("outcome", outcome)],
                    v.load(Relaxed),
                );
            }
            metric(
                &mut out,
                "satd_net_compact_block_fetched_bytes_total",
                "Transaction bytes received in blocktxn messages that completed a compact block.",
                "counter",
                &[],
                cb.fetched_bytes.load(Relaxed),
            );
            metric_header(
                &mut out,
                "satd_net_compact_block_txs_total",
                "Transactions of reconstructed compact blocks, by where they came from.",
                "counter",
            );
            for (source, v) in [
                ("prefilled", &cb.txs_prefilled),
                ("mempool", &cb.txs_mempool),
                ("extra", &cb.txs_extra),
                ("requested", &cb.txs_requested),
            ] {
                metric_sample(
                    &mut out,
                    "satd_net_compact_block_txs_total",
                    &[("source", source)],
                    v.load(Relaxed),
                );
            }
            metric_header(
                &mut out,
                "satd_net_compact_block_sent_total",
                "BIP 152 cmpctblock messages sent, by kind: announce (a new block pushed to a high-bandwidth peer) or getdata (an answer to MSG_CMPCT_BLOCK).",
                "counter",
            );
            for (kind, v) in [
                ("announce", &cb.sent_announce),
                ("getdata", &cb.sent_getdata),
            ] {
                metric_sample(
                    &mut out,
                    "satd_net_compact_block_sent_total",
                    &[("kind", kind)],
                    v.load(Relaxed),
                );
            }
        }
        if let Some(stratum) = self.listeners.as_ref().and_then(|l| l.stratum_handle()) {
            render_stratum(&mut out, stratum.stats());
        }
        if let Some(zmq) = self.listeners.as_ref().and_then(|l| l.core_zmq()) {
            render_core_zmq(&mut out, &zmq);
        }
        metric(
            &mut out,
            "satd_peer_ping_timeouts_total",
            "Peers disconnected for not answering a keepalive ping.",
            "counter",
            &[],
            ping_timeouts,
        );
        metric(
            &mut out,
            "satd_process_uptime_seconds",
            "Process uptime in seconds since startup.",
            "gauge",
            &[],
            uptime_secs,
        );
        if rss_bytes > 0 {
            metric(
                &mut out,
                "satd_process_memory_rss_bytes",
                "Resident set size of the satd process in bytes.",
                "gauge",
                &[],
                rss_bytes,
            );
        }
        if vm_bytes > 0 {
            metric(
                &mut out,
                "satd_process_memory_virtual_bytes",
                "Virtual memory size of the satd process in bytes.",
                "gauge",
                &[],
                vm_bytes,
            );
        }

        // Build info: a constant gauge of 1 with descriptive labels.
        metric(
            &mut out,
            "satd_build_info",
            "Build metadata. Always 1; inspect labels for version and network.",
            "gauge",
            &[("version", self.version), ("network", network_str)],
            1,
        );

        // Address-history index metrics (M6).
        let addr_stats = crate::index::address::stats::snapshot();
        metric(
            &mut out,
            "satd_addrindex_enabled",
            "1 if the address-history index is enabled at runtime, 0 otherwise.",
            "gauge",
            &[],
            u64::from(self.addr_enabled),
        );
        metric(
            &mut out,
            "satd_addrindex_funding_rows_total",
            "Cumulative count of address-history funding rows committed to RocksDB since process start.",
            "counter",
            &[],
            addr_stats.funding_rows,
        );
        metric(
            &mut out,
            "satd_addrindex_spending_rows_total",
            "Cumulative count of address-history spending rows committed to RocksDB since process start.",
            "counter",
            &[],
            addr_stats.spending_rows,
        );
        metric(
            &mut out,
            "satd_addrindex_funding_removes_total",
            "Cumulative count of address-history funding-row removals committed to RocksDB.",
            "counter",
            &[],
            addr_stats.funding_removes,
        );
        metric(
            &mut out,
            "satd_addrindex_spending_removes_total",
            "Cumulative count of address-history spending-row removals committed to RocksDB.",
            "counter",
            &[],
            addr_stats.spending_removes,
        );
        metric(
            &mut out,
            "satd_addrindex_unresolved_spends_total",
            "Inputs whose funding transaction ordinal could not be resolved at connect time (AssumeUTXO coins spent before background validation reached their block); `backfillindex address` after validation completes fills the gap.",
            "counter",
            &[],
            addr_stats.unresolved_spends,
        );
        if let Some(subs) = &self.addr_subs {
            metric(
                &mut out,
                "satd_addrindex_subscriptions_active",
                "Currently registered per-scripthash status subscriptions.",
                "gauge",
                &[],
                subs.active_count() as u64,
            );
        }

        // Address-index readiness (#558). The `enabled` gauge above reports
        // the config bit; these report whether the address surfaces will
        // actually serve. Same shape as the silent-payment family below
        // (#535/#554): `synced` matches `getindexinfo`'s `address.synced`
        // predicate (enabled AND no backfill mid-flight), and the state
        // family always emits every series so an alert on `state="failed"`
        // can be written before it has ever fired.
        let addr_cursor = self.chain_state.store_ref().read_backfill_cursor();
        let addr_synced = self.addr_enabled
            && matches!(
                addr_cursor.state,
                crate::index::address::cursor::BackfillState::Idle
                    | crate::index::address::cursor::BackfillState::Completed
            );
        metric(
            &mut out,
            "satd_addrindex_synced",
            "1 if the address index is enabled and has no backfill in flight - i.e. the Electrum / Esplora address surfaces will serve. Matches getindexinfo's address.synced.",
            "gauge",
            &[],
            u64::from(addr_synced),
        );
        metric_header(
            &mut out,
            "satd_addrindex_backfill_state",
            "Current state of the address-index deferred backfill: exactly one series is 1, the rest are 0.",
            "gauge",
        );
        for state in crate::index::address::cursor::BackfillState::ALL {
            metric_sample(
                &mut out,
                "satd_addrindex_backfill_state",
                &[("state", state.label())],
                u64::from(state == addr_cursor.state),
            );
        }

        // BIP 158 filter-index readiness (#558). Previously the filter index
        // exported no metric of any kind, so a failed backfill — which takes
        // the BIP 157 P2P service and `getblockfilter` offline — was
        // invisible to Prometheus.
        #[cfg(feature = "block-filter-index")]
        {
            use crate::index::filter::cursor::BackfillState as FilterBackfillState;
            let filter_complete = self.chain_state.store_ref().block_filter_index_complete();
            let filter_cursor = self.chain_state.store_ref().read_filter_backfill_cursor();
            metric(
                &mut out,
                "satd_filterindex_enabled",
                "1 if the BIP 158 block-filter index is enabled at runtime, 0 otherwise.",
                "gauge",
                &[],
                u64::from(self.filter_enabled),
            );
            let filter_synced = self.filter_enabled
                && filter_complete
                && matches!(
                    filter_cursor.state,
                    FilterBackfillState::Idle | FilterBackfillState::Completed
                );
            metric(
                &mut out,
                "satd_filterindex_synced",
                "1 if the block-filter index is enabled, marked complete on disk, and has no backfill in flight - i.e. BIP 157 peers and getblockfilter will be served. Matches getindexinfo's 'basic block filter index'.synced.",
                "gauge",
                &[],
                u64::from(filter_synced),
            );
            metric_header(
                &mut out,
                "satd_filterindex_backfill_state",
                "Current state of the block-filter-index deferred backfill: exactly one series is 1, the rest are 0.",
                "gauge",
            );
            for state in FilterBackfillState::ALL {
                metric_sample(
                    &mut out,
                    "satd_filterindex_backfill_state",
                    &[("state", state.label())],
                    u64::from(state == filter_cursor.state),
                );
            }
        }

        // BIP 352 silent-payment tweak index. Row counters are process-
        // wide and count only rows actually committed to RocksDB.
        let sp_stats = crate::index::silent_payments::stats::snapshot();
        metric(
            &mut out,
            "satd_spindex_rows_total",
            "Cumulative count of silent-payment tweak rows committed to RocksDB since process start (one per block at/above taproot activation).",
            "counter",
            &[],
            sp_stats.rows,
        );
        metric(
            &mut out,
            "satd_spindex_row_removes_total",
            "Cumulative count of silent-payment tweak-row removals committed to RocksDB (reorg disconnects).",
            "counter",
            &[],
            sp_stats.row_removes,
        );
        // Deferred-backfill progress ratio (0.0–1.0), read from the persisted
        // SP-index backfill cursor. A float gauge, so emitted directly rather
        // than via the u64 `metric` helper. Measured from taproot activation,
        // the height the walk actually starts at — from genesis it would sit
        // at ~0.74 on mainnet from the first stamped block onward.
        //
        // 0.0 is deliberately not a "nothing is wrong" signal: it covers an
        // idle cursor, a node whose index was built inline from genesis (and
        // is therefore complete without any backfill having run), and a
        // backfill that has only just started. Never alert on it alone — the
        // `satd_spindex_enabled` / `_synced` / `_backfill_state` gauges below
        // are what distinguish those cases.
        // Read the completeness marker BEFORE the cursor snapshot, and the
        // cursor once for both the ratio and the state gauge.
        //
        // The two live in different writes — `mark_silent_payment_index_complete`
        // is a standalone put, the cursor transition is a `WriteBatch` — so a
        // scrape can still land between them. Ordering the marker first bounds
        // which way that can go: `synced` below requires the cursor to be
        // quiescent, so a straddle can only report `synced 0` for an index
        // that just became complete, never `synced 1` for one that is still
        // walking. Under-claiming readiness for one scrape is safe;
        // over-claiming it is what would make an alert miss.
        let sp_complete = self.chain_state.store_ref().silent_payment_index_complete();
        let sp_cursor = self.chain_state.store_ref().read_sp_backfill_cursor();
        let sp_backfill_ratio =
            sp_cursor.progress_ratio(crate::index::silent_payments::walk_start(self.chain));
        let _ = writeln!(
            out,
            "# HELP satd_spindex_backfill_progress_ratio Fraction of the silent-payment-index deferred backfill completed, over the walked span [taproot activation, snapshot]. 1.0 means a deferred backfill ran to completion; 0.0 means no backfill progress and does NOT imply the index is incomplete (an index built inline from genesis needs no backfill and stays at 0.0) - read satd_spindex_synced and satd_spindex_backfill_state to tell those apart; do not alert on this gauge alone."
        );
        let _ = writeln!(out, "# TYPE satd_spindex_backfill_progress_ratio gauge");
        let _ = writeln!(
            out,
            "satd_spindex_backfill_progress_ratio {sp_backfill_ratio}"
        );

        // The three gauges that make the ratio interpretable (#535).
        //
        // On its own, `satd_spindex_backfill_progress_ratio == 0.0` means five
        // different things: the index is off; it was built inline from a
        // genesis sync and is complete without a backfill ever running; a
        // backfill completed via the below-activation short-circuit; one has
        // just started; or one failed at or near taproot activation. So
        // neither `ratio == 0` nor `ratio < 1` identifies a problem — the
        // first pages on every node with the index disabled, the second on
        // every healthy from-genesis node, forever. There was no expression
        // over the exported set that answered "is the backfill stuck or
        // failed", which is the only question the gauge exists to support.
        //
        // Together these disambiguate all five: `enabled` separates off from
        // on, `synced` separates complete-without-backfill from incomplete,
        // and the state series separates running from failed from idle.
        metric(
            &mut out,
            "satd_spindex_enabled",
            "1 if the silent-payment tweak index is enabled at runtime, 0 otherwise.",
            "gauge",
            &[],
            u64::from(self.sp_enabled),
        );
        // `synced` is the *serving* predicate, not the raw on-disk marker.
        //
        // `ChainState`'s `SpIndex::is_complete()` — the gate the tweak
        // surfaces actually consult — and `getindexinfo`'s
        // `silentpayments.synced` both require enabled AND the marker AND a
        // quiescent cursor, and `is_complete` carries a comment saying it
        // mirrors the status gate "so the serving surface and the
        // `getindexinfo` status can never disagree". Exporting the bare marker
        // here would have made this the third surface that disagrees with the
        // other two: the marker is stamped at open time and outlives a
        // redundant backfill that is mid-walk or failed, so a node refusing to
        // serve tweaks would have reported `satd_spindex_synced 1`. It also
        // reads 1 on a fresh datadir with the index switched off, until the
        // first block connects and clears it.
        let sp_synced = self.sp_enabled
            && sp_complete
            && matches!(
                sp_cursor.state,
                node_sp_index::cursor::BackfillState::Idle
                    | node_sp_index::cursor::BackfillState::Completed
            );
        metric(
            &mut out,
            "satd_spindex_synced",
            "1 if the silent-payment index is enabled, marked complete on disk, and has no backfill in flight — i.e. the tweak-serving surfaces will return data. Matches getindexinfo's silentpayments.synced. A node that built the index inline from a genesis sync reports 1 with a backfill progress ratio of 0.0.",
            "gauge",
            &[],
            u64::from(sp_synced),
        );
        // One series per state, always present — see `BackfillState::ALL`.
        metric_header(
            &mut out,
            "satd_spindex_backfill_state",
            "Current state of the silent-payment-index deferred backfill: exactly one series is 1, the rest are 0.",
            "gauge",
        );
        for state in node_sp_index::cursor::BackfillState::ALL {
            metric_sample(
                &mut out,
                "satd_spindex_backfill_state",
                &[("state", state.label())],
                u64::from(state == sp_cursor.state),
            );
        }

        // OP_RETURN pruning (plan §2.13), only on a node that strips or still
        // holds stripped blocks, so a node that never used it exports none.
        if self.chain_state.opreturn_prune_active() {
            let examined = self
                .chain_state
                .opreturn_strip_meta()
                .map_or(0, |m| m.next_height);
            // On the HTTP task: the totals as last added up, never a CF scan.
            let summary = self.chain_state.opreturn_strip_summary_last();
            metric(
                &mut out,
                "satd_opreturn_strip_examined_height",
                "Every active height below this has been examined by the OP_RETURN strip worker",
                "gauge",
                &[],
                u64::from(examined),
            );
            metric(
                &mut out,
                "satd_opreturn_stripped_bytes_total",
                "OP_RETURN payload bytes zeroed in the stored blocks, over the current strip records",
                "gauge",
                &[],
                summary.bytes_zeroed,
            );
            metric(
                &mut out,
                "satd_opreturn_stripped_blocks_total",
                "Stored blocks with OP_RETURN payloads stripped, over the current strip records",
                "gauge",
                &[],
                summary.blocks,
            );
        }
        // `-restoreopreturns` (plan §11.6), once a restore pass has started.
        if self.chain_state.opreturn_restore_requested()
            && let Some(p) = self.chain_state.opreturn_restore_progress()
        {
            let pending = self.chain_state.opreturn_restore_pending();
            metric(
                &mut out,
                "satd_opreturn_restore_remaining_blocks",
                "Stripped blocks the OP_RETURN restore has left to download",
                "gauge",
                &[],
                if pending { p.remaining_blocks } else { 0 },
            );
            metric(
                &mut out,
                "satd_opreturn_restore_restored_blocks_total",
                "Stripped blocks restored from peers since the node started",
                "counter",
                &[],
                p.restored_blocks,
            );
            metric(
                &mut out,
                "satd_opreturn_restore_downloaded_bytes_total",
                "Bytes of block data the OP_RETURN restore has downloaded since the node started",
                "counter",
                &[],
                p.bytes_downloaded,
            );
        }

        // Node-health gauges, rendered only when the detector task is running.
        render_health_metrics(&mut out, self.health.as_deref());
        render_assumeutxo_metrics(&mut out, &self.chain_state);
        self.chain_state
            .template_validity()
            .render_metrics(&mut out);

        // Webhook delivery counters, rendered only when a hook is configured.
        render_webhook_metrics(&mut out, self.webhooks.as_deref());
        render_token_usage(&mut out, self.tokens.as_deref());

        // Transaction-filtering policy metrics (design §10, PR 7c). Extracted to
        // a free function so the I8-invisibility invariant (a node with no
        // non-empty ruleset renders a byte-identical page) is unit-testable
        // without standing up a full MetricsContext.
        render_policy_metrics(&mut out, &self.mempool);

        out
    }

    /// Render the `/readyz` decision: `Ok` if ready, `Err(reason)` otherwise.
    ///
    /// Note this is readiness, not liveness. `/healthz` stays a plain
    /// process-is-up probe on purpose: a restart loop is a worse answer to a
    /// wedged connector than a node that keeps running and says it is not
    /// ready.
    pub fn is_ready(&self) -> Result<(), String> {
        readiness(
            self.chain_state.warnings(),
            self.chain_state.tip_height(),
            self.chain_state.headers_tip_height(),
        )
        .map_err(|e| e.to_string())
    }
}

/// Why `/readyz` is 503.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotReady {
    /// The block connector has given up.
    Stalled,
    /// The tip trails the best header by more than [`READY_LAG_BLOCKS`].
    Lag { lag: u32 },
    /// The `tip_stall` detector is raised: no block has connected for
    /// `-alerttipstallseconds`. A node that has lost its peers shows no lag,
    /// because it hears of no new headers either.
    TipStall,
    /// The `peer_floor` detector is raised: fewer connected peers than
    /// `-alertpeerfloor`, held for its hysteresis window.
    PeerFloor,
}

impl std::fmt::Display for NotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotReady::Stalled => f.write_str("the block connector cannot make progress"),
            NotReady::Lag { lag } => write!(
                f,
                "chain lag {} blocks exceeds ready threshold {}",
                lag, READY_LAG_BLOCKS
            ),
            NotReady::TipStall => {
                f.write_str("no block has connected for longer than -alerttipstallseconds")
            }
            NotReady::PeerFloor => f.write_str("fewer connected peers than -alertpeerfloor"),
        }
    }
}

/// The `/readyz` decision, separated from the state it reads so it can be
/// tested without standing up a live node. The status page's top line starts
/// from this same function.
pub fn readiness(
    warnings: &crate::warnings::NodeWarnings,
    tip: u32,
    headers_tip: u32,
) -> Result<(), NotReady> {
    // A connector that has given up cannot extend the chain, and lag alone
    // does not always catch that — a node wedged at its own tip has no lag to
    // show, and one wedged mid-IBD stops advancing the headers tip too once
    // its peers run out of new ones. On the node that produced #567 the
    // condition stood for five and a half hours while every health surface
    // said fine.
    let raised = warnings.list();
    let has = |id: &str| raised.iter().any(|w| w.id == id);
    if has(crate::warnings::CONNECT_PERSISTENT_FAILURE) {
        return Err(NotReady::Stalled);
    }
    // A node that has lost every peer passes both the connector check and
    // the lag check: it hears of no new headers, so it shows no lag while
    // its tip ages. The health detectors already watch for that, with their
    // own thresholds, hysteresis and startup grace, so readiness reads their
    // raised state (#979). Either set to 0 leaves readiness as it was.
    use crate::events::status::StatusKind;
    if has(&StatusKind::TipStall.warning_id()) {
        return Err(NotReady::TipStall);
    }
    if has(&StatusKind::PeerFloor.warning_id()) {
        return Err(NotReady::PeerFloor);
    }
    let headers_tip = headers_tip.max(tip);
    let lag = headers_tip.saturating_sub(tip);
    if lag > READY_LAG_BLOCKS {
        Err(NotReady::Lag { lag })
    } else {
        Ok(())
    }
}

/// The Stratum server's counters. Per-miner figures are aggregated: a worker
/// name is chosen by the miner, so a label carrying it would let any miner
/// grow the series count without bound. `getstratuminfo` has the per-miner
/// breakdown.
fn render_stratum(out: &mut String, stats: &crate::stratum::StratumStats) {
    use std::sync::atomic::Ordering::Relaxed;
    metric(
        out,
        "satd_stratum_connections",
        "Open Stratum connections, V1 and V2.",
        "gauge",
        &[],
        stats.connections.load(Relaxed),
    );
    metric(
        out,
        "satd_stratum_miners",
        "Miners connected: authorized Stratum V1 connections plus open Stratum V2 channels.",
        "gauge",
        &[],
        stats.miners.len() as u64,
    );
    metric_header(
        out,
        "satd_stratum_shares_total",
        "Shares submitted to the Stratum server, by result: accepted, rejected, or stale (for a job that is no longer current).",
        "counter",
    );
    for (result, v) in [
        ("accepted", &stats.shares_accepted),
        ("rejected", &stats.shares_rejected),
        ("stale", &stats.shares_stale),
    ] {
        metric_sample(
            out,
            "satd_stratum_shares_total",
            &[("result", result)],
            v.load(Relaxed),
        );
    }
    metric(
        out,
        "satd_stratum_blocks_found_total",
        "Blocks found by Stratum miners that joined the active chain.",
        "counter",
        &[],
        stats.blocks_found.load(Relaxed),
    );
    metric_header(
        out,
        "satd_stratum_hashrate_hashes_per_second",
        "Estimated hashrate of the connected miners, from the difficulty of the shares each had accepted over the last ten minutes.",
        "gauge",
    );
    let _ = writeln!(
        out,
        "satd_stratum_hashrate_hashes_per_second {}",
        stats.miners.hashrate()
    );
}

/// The Core-compatible ZMQ publisher (`-zmqpub*`). Rendered only while it
/// runs, so a node without `-zmqpub*`, or whose bind failed, exports none of
/// these.
fn render_core_zmq(out: &mut String, zmq: &crate::events::core_zmq::CoreZmqStatus) {
    use crate::events::core_zmq::CoreZmqTopic;
    metric_header(
        out,
        "satd_zmq_messages_total",
        "Messages published on the Bitcoin Core-compatible ZMQ topics, by topic. Counts every message a notifier sends, subscribed to or not.",
        "counter",
    );
    for topic in CoreZmqTopic::ALL {
        metric_sample(
            out,
            "satd_zmq_messages_total",
            &[("topic", topic.name())],
            zmq.messages_total(topic),
        );
    }
    metric(
        out,
        "satd_zmq_subscribers",
        "Subscribers connected to the Core-compatible ZMQ sockets.",
        "gauge",
        &[],
        zmq.subscribers(),
    );
    metric(
        out,
        "satd_zmq_subscriber_drops_total",
        "Core-compatible ZMQ messages dropped for a subscriber whose queue was at its high-water mark or its byte cap.",
        "counter",
        &[],
        zmq.subscriber_drops_total(),
    );
    metric(
        out,
        "satd_zmq_events_lagged_total",
        "Node events the Core-compatible ZMQ publisher fell too far behind to read. Each lag shows its subscribers a sequence-number gap.",
        "counter",
        &[],
        zmq.events_lagged_total(),
    );
    metric(
        out,
        "satd_zmq_rawtx_unavailable_total",
        "Admitted transactions whose rawtx message was skipped because the transaction was no longer available.",
        "counter",
        &[],
        zmq.rawtx_unavailable_total(),
    );
    metric(
        out,
        "satd_zmq_block_read_failures_total",
        "Blocks whose hashtx, rawtx and rawblock messages were skipped because the block could not be read.",
        "counter",
        &[],
        zmq.block_read_failures_total(),
    );
}

fn metric(
    out: &mut String,
    name: &str,
    help: &str,
    kind: &str,
    labels: &[(&str, &str)],
    value: u64,
) {
    metric_header(out, name, help, kind);
    metric_sample(out, name, labels, value);
}

/// `satd_peer_flagged{flag}` and `satd_peer_fingerprint{family}`: connected
/// peers per behaviour flag and per observed implementation family, from
/// the last evaluation. Every series is emitted, zeros included, so an
/// alert on one never reads "no data". No addresses.
fn render_peer_flags(out: &mut String, counts: &crate::net::flags::FlagCounts) {
    use crate::net::fingerprint::Family;
    use crate::net::flags::Flag;
    metric_header(
        out,
        "satd_peer_flagged",
        "Connected peers carrying each behaviour flag (C crawler, S spy, F fingerprint mismatch, A addr abuse, H height lie, N notfound pattern, T stalling).",
        "gauge",
    );
    for (flag, n) in Flag::ALL.iter().zip(counts.flagged) {
        let code = flag.code().to_string();
        metric_sample(
            out,
            "satd_peer_flagged",
            &[("flag", code.as_str())],
            n as u64,
        );
    }
    metric_header(
        out,
        "satd_peer_fingerprint",
        "Connected peers by the implementation family their handshake matched; unknown when none matched.",
        "gauge",
    );
    for (family, n) in Family::ALL.iter().zip(counts.families) {
        metric_sample(
            out,
            "satd_peer_fingerprint",
            &[("family", family.name())],
            n as u64,
        );
    }
    metric_sample(
        out,
        "satd_peer_fingerprint",
        &[("family", "unknown")],
        counts.unknown as u64,
    );
    metric_header(
        out,
        "satd_peer_fingerprint_claimed",
        "Connected peers no row matched whose user agent names this family: counted as unknown under satd_peer_fingerprint, never as the family.",
        "gauge",
    );
    for (family, n) in Family::ALL.iter().zip(counts.claimed) {
        metric_sample(
            out,
            "satd_peer_fingerprint_claimed",
            &[("family", family.name())],
            n as u64,
        );
    }
}

/// The network survey (`-peersurvey`): `satd_peer_survey_enabled`, and with
/// the survey on, its records by observed family, claimed family and fake
/// claimed family, the closed-early ones, mismatches and v2, the survey
/// connections and the probe outcomes this run, and with `-countryfile`
/// its records per country. Each record is in one of the family, claimed,
/// fake and closed-early series only. Counts only, no address.
fn render_peer_survey(out: &mut String, m: Option<&crate::net::manager::SurveyMetrics>) {
    use crate::net::fingerprint::Family;
    use crate::net::survey::Probe;
    metric(
        out,
        "satd_peer_survey_enabled",
        "1 when the network survey (-peersurvey) runs.",
        "gauge",
        &[],
        u64::from(m.is_some()),
    );
    let Some(m) = m else {
        return;
    };
    metric(
        out,
        "satd_peer_survey_records",
        "Addresses in the network survey's store (peersurvey.dat).",
        "gauge",
        &[],
        m.records as u64,
    );
    metric_header(
        out,
        "satd_peer_survey_family",
        "Survey records by the implementation family the handshake matched; unknown when none matched and the user agent names none.",
        "gauge",
    );
    for (family, n) in Family::ALL.iter().zip(m.families) {
        metric_sample(
            out,
            "satd_peer_survey_family",
            &[("family", family.name())],
            n as u64,
        );
    }
    metric_sample(
        out,
        "satd_peer_survey_family",
        &[("family", "unknown")],
        m.unknown as u64,
    );
    metric_header(
        out,
        "satd_peer_survey_claimed",
        "Survey records no row matched whose user agent names this family: never counted under satd_peer_survey_family.",
        "gauge",
    );
    for (family, n) in Family::ALL.iter().zip(m.claimed) {
        metric_sample(
            out,
            "satd_peer_survey_claimed",
            &[("family", family.name())],
            n as u64,
        );
    }
    metric_header(
        out,
        "satd_peer_survey_fake",
        "Survey records whose user agent names this family on a session no release of it produces (a Core user agent, version and verack only, silent through the wait): never counted under satd_peer_survey_family or satd_peer_survey_claimed.",
        "gauge",
    );
    for (family, n) in Family::ALL.iter().zip(m.fake) {
        metric_sample(
            out,
            "satd_peer_survey_fake",
            &[("family", family.name())],
            n as u64,
        );
    }
    metric(
        out,
        "satd_peer_survey_closed_early",
        "Survey records whose peer closed the connection before its handshake transcript settled: no fingerprint, counted under no family.",
        "gauge",
        &[],
        m.closed_early as u64,
    );
    metric(
        out,
        "satd_peer_survey_closed_early_retries",
        "Closed-early survey records whose address has a retry scheduled.",
        "gauge",
        &[],
        m.retries_pending as u64,
    );
    metric(
        out,
        "satd_peer_survey_mismatches",
        "Survey records whose user agent names one family and handshake matches another.",
        "gauge",
        &[],
        m.mismatches as u64,
    );
    metric(
        out,
        "satd_peer_survey_v2",
        "Survey records reached over BIP 324.",
        "gauge",
        &[],
        m.v2 as u64,
    );
    // Only with -countryfile, as the crawl's: no series at all without one.
    if let Some(countries) = &m.countries {
        metric_header(
            out,
            "satd_peer_survey_country",
            "Survey records by country under -countryfile: an ISO 3166-1 alpha-2 code, other (every country with fewer than -crawlexportmink), unknown (an IP the file has no country for) or onion.",
            "gauge",
        );
        for (country, n) in countries {
            metric_sample(
                out,
                "satd_peer_survey_country",
                &[("country", country.as_str())],
                *n as u64,
            );
        }
    }
    metric_header(
        out,
        "satd_peer_survey_connections_total",
        "Survey connections since start: completed, or failed at the dial or the handshake.",
        "counter",
    );
    metric_sample(
        out,
        "satd_peer_survey_connections_total",
        &[("result", "completed")],
        m.completed,
    );
    metric_sample(
        out,
        "satd_peer_survey_connections_total",
        &[("result", "failed")],
        m.failed,
    );
    metric_header(
        out,
        "satd_peer_survey_probes_total",
        "Survey probes since start, by probe and outcome (answered, silent, disconnected).",
        "counter",
    );
    for (probe, row) in Probe::ALL.iter().zip(m.probe_outcomes) {
        for (outcome, n) in ["answered", "silent", "disconnected"].iter().zip(row) {
            metric_sample(
                out,
                "satd_peer_survey_probes_total",
                &[("probe", probe.name()), ("outcome", outcome)],
                n,
            );
        }
    }
}

/// The network crawl (`-crawl`): `satd_crawl_enabled`, and with the crawl on
/// whether it runs, its book per network, the reachable addresses per
/// network, transport class, observed family, claimed family and fake
/// claimed family, the closed-early ones, its sessions this run and its own
/// traffic (apart from `satd_net_bytes_*`). Each reachable address is in
/// one of the family, claimed, fake and closed-early series only. Counts
/// only, no address.
fn render_crawl(out: &mut String, m: Option<&crate::net::manager::CrawlMetrics>) {
    use crate::net::crawlbook::Network;
    use crate::net::crawlreport::{DIALLED, Transport};
    use crate::net::fingerprint::Family;
    metric(
        out,
        "satd_crawl_enabled",
        "1 when the network crawl (-crawl) is on.",
        "gauge",
        &[],
        u64::from(m.is_some()),
    );
    let Some(m) = m else {
        return;
    };
    metric(
        out,
        "satd_crawl_running",
        "1 when crawl sessions may start: not held (initial block download, -connect, networking off) and not stopped.",
        "gauge",
        &[],
        u64::from(m.running),
    );
    metric(
        out,
        "satd_crawl_stopped",
        "1 when the crawl stopped after a panic in one of its tasks.",
        "gauge",
        &[],
        u64::from(m.stopped),
    );
    let a = &m.aggregate;
    metric_header(
        out,
        "satd_crawl_book_entries",
        "Addresses in the crawl's book (crawlbook.dat), by network.",
        "gauge",
    );
    for (n, c) in Network::ALL.iter().zip(a.learned) {
        metric_sample(
            out,
            "satd_crawl_book_entries",
            &[("network", n.name())],
            c as u64,
        );
    }
    metric_header(
        out,
        "satd_crawl_reachable",
        "Addresses with a completed crawl handshake within the reachable window (-crawlreachablefor), by network.",
        "gauge",
    );
    for (n, c) in DIALLED.iter().zip(a.reachable) {
        metric_sample(
            out,
            "satd_crawl_reachable",
            &[("network", n.name())],
            c as u64,
        );
    }
    metric_header(
        out,
        "satd_crawl_transport",
        "Reachable addresses by transport: v2_and_v1, v1_only, v1_v2_untried, v2_only, v2_unconfirmed.",
        "gauge",
    );
    for (t, c) in Transport::ALL.iter().zip(a.transport) {
        metric_sample(
            out,
            "satd_crawl_transport",
            &[("class", t.name())],
            c as u64,
        );
    }
    metric(
        out,
        "satd_crawl_v2_advertised",
        "Reachable addresses whose address was advertised with NODE_P2P_V2.",
        "gauge",
        &[],
        a.v2_advertised as u64,
    );
    metric_header(
        out,
        "satd_crawl_family",
        "Reachable addresses by the implementation family the handshake matched; unknown when none matched and the user agent names none.",
        "gauge",
    );
    for (family, n) in Family::ALL.iter().zip(a.families) {
        metric_sample(
            out,
            "satd_crawl_family",
            &[("family", family.name())],
            n as u64,
        );
    }
    metric_sample(
        out,
        "satd_crawl_family",
        &[("family", "unknown")],
        a.unknown as u64,
    );
    metric_header(
        out,
        "satd_crawl_claimed",
        "Reachable addresses whose handshake matched no family but whose user agent names this one: never counted under satd_crawl_family.",
        "gauge",
    );
    for (family, n) in Family::ALL.iter().zip(a.claimed) {
        metric_sample(
            out,
            "satd_crawl_claimed",
            &[("family", family.name())],
            n as u64,
        );
    }
    metric_header(
        out,
        "satd_crawl_fake",
        "Reachable addresses whose last crawl session named this family in its user agent on a session no release of it produces (a Core user agent, version and verack only, silent through the passive wait): never counted under satd_crawl_family or satd_crawl_claimed.",
        "gauge",
    );
    for (family, n) in Family::ALL.iter().zip(a.fake) {
        metric_sample(
            out,
            "satd_crawl_fake",
            &[("family", family.name())],
            n as u64,
        );
    }
    metric(
        out,
        "satd_crawl_closed_early",
        "Reachable addresses whose peer closed the last crawl session before its handshake transcript settled: no fingerprint, counted under no family.",
        "gauge",
        &[],
        a.closed_early as u64,
    );
    metric(
        out,
        "satd_crawl_closed_early_retries",
        "Crawl book addresses whose last session closed early and that have a retry scheduled.",
        "gauge",
        &[],
        a.retries_pending as u64,
    );
    metric(
        out,
        "satd_crawl_mismatches",
        "Reachable addresses whose user agent names one family and handshake matches another.",
        "gauge",
        &[],
        a.mismatches as u64,
    );
    // Only with -countryfile: no series at all without one, rather than
    // series that would read as no nodes anywhere.
    if let Some(countries) = &a.countries {
        metric_header(
            out,
            "satd_crawl_country",
            "Reachable addresses by country under -countryfile: an ISO 3166-1 alpha-2 code, other (every country with fewer than -crawlexportmink), unknown (an IP the file has no country for) or onion.",
            "gauge",
        );
        for (country, n) in countries {
            metric_sample(
                out,
                "satd_crawl_country",
                &[("country", country.as_str())],
                *n as u64,
            );
        }
    }
    metric_header(
        out,
        "satd_crawl_sessions_total",
        "Crawl sessions since start: a handshake completed (reached) or not.",
        "counter",
    );
    metric_sample(
        out,
        "satd_crawl_sessions_total",
        &[("result", "reached")],
        m.reached,
    );
    metric_sample(
        out,
        "satd_crawl_sessions_total",
        &[("result", "unreached")],
        m.unreached,
    );
    metric_header(
        out,
        "satd_crawl_sessions_in_flight",
        "Crawl sessions open, clearnet and Tor.",
        "gauge",
    );
    metric_sample(
        out,
        "satd_crawl_sessions_in_flight",
        &[("network", "clearnet")],
        m.in_flight.0 as u64,
    );
    metric_sample(
        out,
        "satd_crawl_sessions_in_flight",
        &[("network", "tor")],
        m.in_flight.1 as u64,
    );
    metric(
        out,
        "satd_crawl_bytes_sent_total",
        "Bytes the crawl's sessions sent, not counted in satd_net_bytes_sent_total.",
        "counter",
        &[],
        m.bytes_sent,
    );
    metric(
        out,
        "satd_crawl_bytes_recv_total",
        "Bytes the crawl's sessions received, not counted in satd_net_bytes_recv_total.",
        "counter",
        &[],
        m.bytes_recv,
    );
}

/// The alt-slots (`-altslots`): `satd_peer_alt_slots{state}`, matched,
/// fallback and empty. Nothing with `-altslots=0`. Counts only.
fn render_alt_slots(out: &mut String, c: &crate::net::manager::AltSlotCounts) {
    if c.configured == 0 {
        return;
    }
    metric_header(
        out,
        "satd_peer_alt_slots",
        "Alt-slots (-altslots) by state: filled by a peer matching -altprefer, held by an ordinary fallback peer, or empty.",
        "gauge",
    );
    metric_sample(
        out,
        "satd_peer_alt_slots",
        &[("state", "matched")],
        c.matched as u64,
    );
    metric_sample(
        out,
        "satd_peer_alt_slots",
        &[("state", "fallback")],
        c.fallback as u64,
    );
    metric_sample(
        out,
        "satd_peer_alt_slots",
        &[("state", "empty")],
        c.empty as u64,
    );
}

/// Emit the `# HELP` / `# TYPE` pair for a metric family, once.
///
/// The text format permits **one** such pair per family name. [`metric`] writes
/// a header with every sample, which is correct only for a single-series
/// family; calling it in a loop emits repeated headers, and a strict parser
/// (`promtool check metrics`, and the `expfmt` text parser several collectors
/// and relays use) hard-errors on the second `# HELP` and discards the *entire
/// page* — taking every unrelated satd metric down with it. For a multi-series
/// family call this once, then [`metric_sample`] per series.
fn metric_header(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// Emit one sample of an already-headered metric family.
fn metric_sample(out: &mut String, name: &str, labels: &[(&str, &str)], value: u64) {
    if labels.is_empty() {
        let _ = writeln!(out, "{name} {value}");
    } else {
        let mut label_str = String::new();
        for (i, (k, v)) in labels.iter().enumerate() {
            if i > 0 {
                label_str.push(',');
            }
            let _ = write!(label_str, "{k}=\"{}\"", escape_label(v));
        }
        let _ = writeln!(out, "{name}{{{label_str}}} {value}");
    }
}

/// Per-hook webhook delivery counters, written by the alert dispatcher in the
/// `satd` binary and rendered here.
///
/// Lives in `node` rather than beside the dispatcher because `satd-alert`
/// depends on `node` (for the health taxonomy), so the reverse dependency
/// needed to render them from here would be a cycle.
#[derive(Debug, Default)]
pub struct HookCounters {
    pub delivered: std::sync::atomic::AtomicU64,
    /// Failed *attempts*, not failed events: a single event retried five times
    /// before succeeding contributes five. This is the signal that an endpoint
    /// is flaky even while it is ultimately keeping up.
    pub failed_attempts: std::sync::atomic::AtomicU64,
    /// Events never delivered: queue overflow, broadcast lag, or a permanent
    /// 4xx. The dead-letter count.
    pub dropped: std::sync::atomic::AtomicU64,
    pub queue_depth: std::sync::atomic::AtomicU64,
    /// Unix seconds of the last 2xx, or 0 if there has never been one.
    pub last_success_unix: std::sync::atomic::AtomicU64,
}

/// Registry of per-hook counters, keyed by hook id.
///
/// A `BTreeMap` so `/metrics` renders hooks in a stable order (Prometheus does
/// not care, but a diffable scrape is worth the ordering), behind an `RwLock`
/// because a SIGHUP reload can add or remove hooks while the endpoint is being
/// scraped.
#[derive(Debug, Default)]
pub struct WebhookMetrics {
    hooks: parking_lot::RwLock<std::collections::BTreeMap<String, Arc<HookCounters>>>,
}

impl WebhookMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Get or create a hook's counters. Called on hook registration and on
    /// every delivery, so it must not allocate on the hot path — the common
    /// case is a read-lock hit.
    pub fn hook(&self, id: &str) -> Arc<HookCounters> {
        if let Some(c) = self.hooks.read().get(id) {
            return c.clone();
        }
        let mut w = self.hooks.write();
        w.entry(id.to_string()).or_default().clone()
    }

    /// Forget hooks that are no longer configured, so a removed hook's series
    /// stops being exported instead of freezing at its last value forever.
    pub fn retain(&self, ids: &[String]) {
        self.hooks.write().retain(|k, _| ids.iter().any(|i| i == k));
    }

    pub fn is_empty(&self) -> bool {
        self.hooks.read().is_empty()
    }

    fn snapshot(&self) -> Vec<(String, Arc<HookCounters>)> {
        self.hooks
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// Append the webhook dispatcher's per-hook counters — but only when at least
/// one hook is configured, so a node with no alertfile renders a page
/// byte-identical to a build without the dispatcher (the same invisibility
/// property the policy metrics hold).
fn render_webhook_metrics(out: &mut String, metrics: Option<&WebhookMetrics>) {
    use std::sync::atomic::Ordering;
    let Some(metrics) = metrics.filter(|m| !m.is_empty()) else {
        return;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Family headers once, then one labelled sample per hook. Emitting a
    // header per hook (as a per-sample `metric` call in this loop does) is
    // well-formed with a single webhook configured and invalid with two — the
    // kind of bug that passes every test written against one hook and breaks
    // an operator's whole scrape page the day they add a second.
    let snapshot = metrics.snapshot();
    for (name, help, kind) in [
        (
            "satd_alertwebhook_delivered_total",
            "Webhook events acknowledged (2xx) by the receiver.",
            "counter",
        ),
        (
            "satd_alertwebhook_failed_attempts_total",
            "Webhook delivery attempts that failed (retried or dropped).",
            "counter",
        ),
        (
            "satd_alertwebhook_dropped_total",
            "Webhook events never delivered (queue overflow, broadcast lag, or a permanent 4xx).",
            "counter",
        ),
        (
            "satd_alertwebhook_queue_depth",
            "Events currently queued for this webhook.",
            "gauge",
        ),
        // Age rather than a timestamp: an alerting rule wants "no successful
        // delivery in N minutes", which is awkward to express against an
        // absolute epoch value. 0 before the first success, which reads as
        // "fresh" — so pair it with `delivered_total > 0` in a rule.
        (
            "satd_alertwebhook_last_success_age_seconds",
            "Seconds since this webhook's last acknowledged delivery (0 if none yet).",
            "gauge",
        ),
    ] {
        metric_header(out, name, help, kind);
        for (id, c) in &snapshot {
            let labels = [("hook", id.as_str())];
            let last = c.last_success_unix.load(Ordering::Relaxed);
            let value = match name {
                "satd_alertwebhook_delivered_total" => c.delivered.load(Ordering::Relaxed),
                "satd_alertwebhook_failed_attempts_total" => {
                    c.failed_attempts.load(Ordering::Relaxed)
                }
                "satd_alertwebhook_dropped_total" => c.dropped.load(Ordering::Relaxed),
                "satd_alertwebhook_queue_depth" => c.queue_depth.load(Ordering::Relaxed),
                _ if last == 0 => 0,
                _ => now.saturating_sub(last),
            };
            metric_sample(out, name, &labels, value);
        }
    }
}

/// Append the per-token usage counters: requests each bearer token from
/// `-authfile` charged to its rate budget, and how many were shed, by surface.
/// Absent without an auth file. A row appears with a token's first request on
/// a surface, so a family can be present with no samples.
fn render_token_usage(out: &mut String, tokens: Option<&satd_auth::TokenStore>) {
    let Some(usage) = tokens.and_then(|t| t.usage()) else {
        return;
    };
    let rows = usage.snapshot();
    for (name, help) in [
        (
            "satd_token_requests_total",
            "Requests a bearer token charged to its rate budget, by surface; throttled ones included.",
        ),
        (
            "satd_token_throttled_total",
            "Requests from a bearer token shed for being over its rate limit, by surface.",
        ),
    ] {
        metric_header(out, name, help, "counter");
        for r in &rows {
            let labels = [("token", &*r.token), ("surface", r.surface.as_str())];
            let value = if name == "satd_token_requests_total" {
                r.requests
            } else {
                r.throttled
            };
            metric_sample(out, name, &labels, value);
        }
    }
}

/// Append the node-health gauges (§A3): tip age, free disk, and one 0/1 series
/// per standing alert condition.
///
/// `satd_alert_active` is pre-registered for *every* kind, including ones that
/// are not currently raised, so an alerting rule can be written against a series
/// that exists from the first scrape — a gauge that only appears once the
/// condition fires is exactly the gauge you cannot alert on. Edge kinds
/// (`ibd_complete`, `deep_reorg`) have no standing state and are omitted: a
/// permanently-zero series would invite a rule that can never fire.
///
/// Renders nothing at all when no detector task is running (`None`), rather
/// than emitting zeros that would read as real readings.
fn render_health_metrics(out: &mut String, health: Option<&crate::health::HealthState>) {
    let Some(health) = health else {
        return;
    };
    metric(
        out,
        "satd_tip_last_connect_age_seconds",
        "Seconds since the last block was connected to the active chain (since process start if none has been).",
        "gauge",
        &[],
        health.last_connect_age_secs(),
    );
    // Omitted rather than zeroed when the filesystem cannot be interrogated.
    if let Some(free) = health.disk_free_bytes() {
        metric(
            out,
            "satd_disk_free_bytes",
            "Free space available to satd on the watched data/blocks directory.",
            "gauge",
            &[],
            free,
        );
    }
    metric_header(
        out,
        "satd_alert_active",
        "1 while a node-health condition is raised, 0 while it is clear.",
        "gauge",
    );
    for kind in crate::events::StatusKind::ALL {
        if kind.is_edge() {
            continue;
        }
        metric_sample(
            out,
            "satd_alert_active",
            &[("kind", kind.as_str())],
            u64::from(health.is_active(kind)),
        );
    }
}

/// Append the AssumeUTXO background-validation gauges.
///
/// `satd_assumeutxo_background_attached` and `satd_assumeutxo_snapshot_rejected`
/// render on every node, at 0 when no snapshot is loaded, so a rule can be
/// written before one ever is. The two heights only exist while a background
/// chainstate is attached: there is no background tip to report otherwise, and
/// a zero would read as "validation fell back to genesis".
fn render_assumeutxo_metrics(out: &mut String, chain_state: &ChainState) {
    let bg = chain_state.background();
    metric(
        out,
        "satd_assumeutxo_background_attached",
        "1 while an AssumeUTXO snapshot is loaded and its history is being validated in the background.",
        "gauge",
        &[],
        u64::from(bg.is_some()),
    );
    metric(
        out,
        "satd_assumeutxo_snapshot_rejected",
        "1 once background validation has proven the loaded AssumeUTXO snapshot invalid.",
        "gauge",
        &[],
        u64::from(bg.as_ref().is_some_and(|b| b.is_rejected())),
    );
    if let Some(bg) = bg {
        metric(
            out,
            "satd_assumeutxo_background_tip_height",
            "Height the AssumeUTXO background validation has connected up to.",
            "gauge",
            &[],
            u64::from(bg.tip_height()),
        );
        metric(
            out,
            "satd_assumeutxo_snapshot_height",
            "Base height of the loaded AssumeUTXO snapshot, where background validation hands off.",
            "gauge",
            &[],
            u64::from(bg.snapshot_height()),
        );
    }
}

/// Append the transaction-filtering policy metrics to `out` — but ONLY when a
/// non-empty ruleset is active. A node with no policy (or one whose policyfile
/// is just `version 1`) appends nothing, so its `/metrics` page is byte-identical
/// to a build without the engine (I8 invisibility). The `has_policy()` gate is
/// the same `!is_empty()` test the admission hot path uses; gating on
/// `policy_snapshot().is_some()` alone would leak the whole block as zero-valued
/// samples for an empty-but-loaded ruleset.
fn render_policy_metrics(out: &mut String, mempool: &Mempool) {
    let Some(snapshot) = mempool
        .has_policy()
        .then(|| mempool.policy_snapshot())
        .flatten()
    else {
        return;
    };
    let stats = mempool.policy_stats_snapshot();
    let (promoted, demoted, reload_failures) = mempool.policy_transition_totals();
    let template_floor = mempool.min_fee_rate();
    let report = mempool.quarantine_report(template_floor);

    metric(
        out,
        "satd_policy_evaluations_total",
        "Transactions evaluated against the policy ruleset since it loaded.",
        "counter",
        &[],
        stats.evaluations,
    );
    metric(
        out,
        "satd_policy_fuel_exhausted_total",
        "Policy evaluations that hit the fuel backstop (fail-safe full-scope quarantine).",
        "counter",
        &[],
        stats.fuel_exhausted,
    );
    metric(
        out,
        "satd_policy_reload_failures_total",
        "SIGHUP policy reloads that failed to compile (last-good kept).",
        "counter",
        &[],
        reload_failures,
    );
    metric(
        out,
        "satd_policy_promoted_total",
        "Cumulative quarantine->acting moves by the reload re-placement pass.",
        "counter",
        &[],
        promoted,
    );
    metric(
        out,
        "satd_policy_demoted_total",
        "Cumulative acting->quarantine moves by the reload re-placement pass.",
        "counter",
        &[],
        demoted,
    );
    metric(
        out,
        "satd_policy_quarantine_confirmed_total",
        "Quarantined transactions later seen confirmed in a block (confirmed-anyway).",
        "counter",
        &[],
        report.confirmed_anyway,
    );

    // Per-rule match counters. Emit each metric family's HELP/TYPE once, then one
    // labelled sample per rule (multiple HELP/TYPE lines for the same family is
    // invalid Prometheus).
    let _ = writeln!(
        out,
        "# HELP satd_policy_quarantined_total Per-rule count of quarantine matches since load."
    );
    let _ = writeln!(out, "# TYPE satd_policy_quarantined_total counter");
    let _ = writeln!(
        out,
        "# HELP satd_policy_allows_total Per-rule count of allow matches since load."
    );
    let _ = writeln!(out, "# TYPE satd_policy_allows_total counter");
    for r in snapshot.rules() {
        let matched = stats.per_rule.get(&r.name).copied().unwrap_or(0);
        match r.action {
            satd_policy::Action::Quarantine => {
                let _ = writeln!(
                    out,
                    "satd_policy_quarantined_total{{rule=\"{}\",scope=\"{}\"}} {}",
                    escape_label(&r.name),
                    scope_label(r.scope.relay, r.scope.template),
                    matched,
                );
            }
            satd_policy::Action::Allow => {
                let _ = writeln!(
                    out,
                    "satd_policy_allows_total{{rule=\"{}\"}} {}",
                    escape_label(&r.name),
                    matched,
                );
            }
        }
    }

    metric(
        out,
        "satd_policy_quarantine_transactions",
        "Transactions currently held in the quarantine class.",
        "gauge",
        &[],
        report.total_count,
    );
    metric(
        out,
        "satd_policy_quarantine_bytes",
        "Serialized bytes currently held in the quarantine class.",
        "gauge",
        &[],
        report.total_bytes,
    );
    metric(
        out,
        "satd_policy_quarantine_budget_bytes",
        "Configured quarantine-class capacity in bytes.",
        "gauge",
        &[],
        report.budget_bytes,
    );
    metric(
        out,
        "satd_policy_foregone_fees_sat",
        "Sum of fees (sat) of template-withheld quarantined txs above the template floor.",
        "gauge",
        &[],
        report.foregone_fees_sat,
    );
}

fn escape_label(v: &str) -> String {
    let mut s = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            '\n' => s.push_str("\\n"),
            other => s.push(other),
        }
    }
    s
}

fn network_label(chain: Chain) -> &'static str {
    match chain {
        Chain::Main => "mainnet",
        Chain::Testnet3 => "testnet",
        Chain::Testnet4 => "testnet4",
        Chain::Testnet5 => "testnet5",
        Chain::Signet => "signet",
        Chain::Regtest => "regtest",
    }
}

/// Stable label for a quarantine rule's scope (`satd_policy_quarantined_total`).
/// A scope bit set means "withheld from" that path.
fn scope_label(relay: bool, template: bool) -> &'static str {
    match (relay, template) {
        (true, true) => "relay+template",
        (true, false) => "relay",
        (false, true) => "template",
        (false, false) => "none",
    }
}

/// Read RSS and VmSize from `/proc/self/status`. Returns `(rss_bytes, vm_bytes)`
/// or `None` on non-Linux / parse failure.
fn process_memory() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let mut rss = 0u64;
    let mut vm = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = parse_kib_line(rest)?;
        } else if let Some(rest) = line.strip_prefix("VmSize:") {
            vm = parse_kib_line(rest)?;
        }
    }
    Some((rss, vm))
}

fn parse_kib_line(rest: &str) -> Option<u64> {
    let kib: u64 = rest.trim().trim_end_matches(" kB").trim().parse().ok()?;
    Some(kib.saturating_mul(1024))
}

/// What a metrics listener answers from.
#[derive(Clone)]
enum Answerer {
    /// The running node.
    Node(MetricsContext),
    /// The node while it starts: before the chain state exists, and through
    /// a `-reindex` or `-reindex-chainstate` rebuild.
    Startup(Arc<StartupStatus>),
}

impl Answerer {
    /// The startup server's connections carry one request each and end when
    /// it is stopped, so a status page polling through the hand-over reaches
    /// the running node's listener on its next request rather than riding a
    /// kept-alive connection to a server that no longer answers for the node.
    fn one_request_per_connection(&self) -> bool {
        matches!(self, Answerer::Startup(_))
    }
}

/// What the startup status server answers from: the startup progress
/// `getstartupinfo` reads, and the static facts about the node. Nothing
/// else exists yet.
pub struct StartupStatus {
    pub progress: Arc<crate::startup_progress::StartupProgress>,
    pub version: &'static str,
    pub chain: Chain,
    /// `statuspage=1`. Without it `/status`, `/status.json` and `/status.js`
    /// are this listener's 404, as they are the running node's.
    pub status_page: bool,
}

/// Run the metrics HTTP server on `listener` until the shutdown signal
/// fires.
///
/// Uses plain hyper (already in the dependency tree via jsonrpsee) — no new
/// server framework, no Prometheus client library. The endpoints are:
/// - `GET /metrics`  → 200 `text/plain; version=0.0.4`
/// - `GET /healthz`  → 200 `OK`
/// - `GET /readyz`   → 200 `OK` when ready, 503 when not
/// - anything else   → 404
///
/// The listener is bound by the caller — usually the startup status server
/// ([`serve_startup_http`]) has held it while the node started, and hands it
/// over here.
pub async fn serve_metrics_http(
    ctx: MetricsContext,
    listener: tokio::net::TcpListener,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let bind_addr = listener.local_addr()?;
    tracing::info!(%bind_addr, "Metrics/health HTTP server listening");
    accept_http(listener, Answerer::Node(ctx), shutdown_rx).await;
    tracing::info!("Metrics HTTP server shutting down");
    Ok(())
}

/// The metrics listener while the node starts (#841). Serves `/healthz`
/// (200), `/readyz` (503, `not ready: starting: …`), `/metrics` (the
/// `satd_startup_*` gauges) and, with `statuspage=1`, the status page
/// showing the startup phase and its progress.
///
/// Runs until `stop` fires, then returns the listener so the running
/// node's [`serve_metrics_http`] can take it over without the port ever
/// closing: a connection made in between waits in the listen backlog.
pub async fn serve_startup_http(
    status: Arc<StartupStatus>,
    listener: tokio::net::TcpListener,
    stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::net::TcpListener {
    if let Ok(bind_addr) = listener.local_addr() {
        tracing::info!(%bind_addr, "Metrics/health HTTP server answering for startup");
    }
    accept_http(listener, Answerer::Startup(status), stop).await
}

/// Wait for `stop` to read `true` (or for its sender to go away).
/// Wrapped so the non-Send `watch::Ref` is dropped before the caller's
/// select arm runs, keeping the accept loops `Send` (their callers spawn
/// them).
async fn stopped(stop: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|v| *v).await;
}

/// Most connections the plain metrics listener serves at once, the TLS
/// listener's cap. It is loopback by default, but nothing stops an operator
/// binding it wider, and a client holding sockets open must run into a cap
/// rather than the process's file-descriptor limit.
pub const METRICS_HTTP_MAX_CONNECTIONS: usize = 64;

/// The plain listener's accept loop, returning the listener when `stop`
/// fires.
async fn accept_http(
    listener: tokio::net::TcpListener,
    answerer: Answerer,
    stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::net::TcpListener {
    accept_http_limited(
        listener,
        answerer,
        stop,
        METRICS_HTTP_MAX_CONNECTIONS,
        METRICS_HEADER_READ_TIMEOUT,
    )
    .await
}

/// [`accept_http`] with its connection cap and header budget as arguments,
/// so a test can use small ones.
async fn accept_http_limited(
    listener: tokio::net::TcpListener,
    answerer: Answerer,
    mut stop: tokio::sync::watch::Receiver<bool>,
    max_connections: usize,
    header_read_timeout: std::time::Duration,
) -> tokio::net::TcpListener {
    let one_request = answerer.one_request_per_connection();
    let conn_cap = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let at_capacity = crate::warn_budget::WarnBudget::new(5, std::time::Duration::from_secs(60));
    let accept_errors = crate::warn_budget::WarnBudget::new(5, std::time::Duration::from_secs(60));
    loop {
        tokio::select! {
            accept = listener.accept() => {
                let (stream, peer) = match accept {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(suppressed) = accept_errors.tick() {
                            tracing::error!(error = %e, suppressed, "Metrics HTTP accept error");
                        }
                        // Back off so a persistent error (fd exhaustion)
                        // does not busy-loop a runtime worker.
                        tokio::time::sleep(crate::warn_budget::ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                // Taken at accept and held for the connection, so a socket
                // that sends nothing counts.
                let Ok(permit) = conn_cap.clone().try_acquire_owned() else {
                    if let Some(suppressed) = at_capacity.tick() {
                        tracing::warn!(
                            %peer,
                            suppressed,
                            "Metrics HTTP at-capacity rejection ({max_connections} max)",
                        );
                    }
                    continue;
                };
                let answerer = answerer.clone();
                let conn_stop = stop.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    // hyper has no write timer: a client that stops reading
                    // mid-response would hold its slot until it hung up.
                    let stream = crate::http_serve::WriteDeadline::new(
                        stream,
                        Some(crate::http_serve::WRITE_STALL_TIMEOUT),
                    );
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(move |req| {
                        let answerer = answerer.clone();
                        async move { Ok::<_, std::convert::Infallible>(respond(&answerer, req)) }
                    });
                    // The header timer closes a socket that never completes a
                    // request head, and a kept-alive one that sends no next
                    // request; without a timer hyper has neither.
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(header_read_timeout)
                        .keep_alive(!one_request)
                        .serve_connection(io, svc);
                    if let Err(e) = serve_until(conn, one_request, conn_stop).await {
                        tracing::debug!("Metrics HTTP connection error: {}", e);
                    }
                });
            }
            _ = stopped(&mut stop) => break,
        }
    }
    listener
}

/// Serve one connection. A startup-server connection is also dropped when
/// the startup server stops, so nothing it accepted outlives the hand-over.
async fn serve_until<F>(
    conn: F,
    end_at_stop: bool,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), hyper::Error>
where
    F: std::future::Future<Output = Result<(), hyper::Error>>,
{
    if !end_at_stop {
        return conn.await;
    }
    tokio::select! {
        r = conn => r,
        _ = stopped(&mut stop) => Ok(()),
    }
}

/// Most TLS connections the metrics TLS listener serves at once. A scraper
/// holds one; a status page in a browser holds a few. The cap exists because
/// this listener is meant to face a LAN, where a handshake flood must not be
/// able to spawn unbounded tasks on the runtime it shares.
pub const METRICS_TLS_MAX_CONNECTIONS: usize = 64;

/// How long a client gets to finish the TLS handshake.
const METRICS_TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a client gets to send its request headers (on the TLS listener,
/// once the handshake is done). Without it a client dribbling header bytes,
/// or sending none, pins a connection slot.
const METRICS_HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Native TLS for the metrics listener (`--metricstlsbind`). Built once at
/// startup and shared by the startup status server and the running node's
/// listener, so the certificate is loaded, and registered for SIGUSR1
/// reload, once.
pub struct MetricsTls {
    acceptor: tls_config::TlsAcceptor,
    allow: tls_config::ClientAllowList,
    mtls_enabled: bool,
}

impl MetricsTls {
    /// Load the certificate and key, and the client CA when `mtls_client_ca`
    /// is set, so a bad path is a startup error rather than a failure on the
    /// first handshake. The certificate reloads on SIGUSR1 like every other
    /// TLS surface.
    pub fn new(
        cert: &std::path::Path,
        key: &std::path::Path,
        mtls_client_ca: Option<&std::path::Path>,
        mtls_client_allow: impl IntoIterator<Item = String>,
    ) -> Result<Self, tls_config::TlsConfigError> {
        let policy = match mtls_client_ca {
            Some(ca) => tls_config::ClientAuthPolicy::Required {
                ca_path: ca.to_path_buf(),
            },
            None => tls_config::ClientAuthPolicy::Disabled,
        };
        Ok(Self {
            acceptor: tls_config::build_acceptor(cert, key, &policy)?,
            allow: tls_config::ClientAllowList::new(mtls_client_allow),
            mtls_enabled: mtls_client_ca.is_some(),
        })
    }
}

/// Serve the same endpoints as [`serve_metrics_http`] over TLS, on a listener
/// the caller has already bound (so a bind failure is the caller's startup
/// error). Like the plain listener it bounds concurrent connections and the
/// header read, and it bounds the handshake too.
pub async fn serve_metrics_https(
    ctx: MetricsContext,
    listener: tokio::net::TcpListener,
    tls: Arc<MetricsTls>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let bind_addr = listener.local_addr()?;
    tracing::info!(%bind_addr, mtls = tls.mtls_enabled, "Metrics/health HTTPS server listening");
    accept_https(listener, tls, Answerer::Node(ctx), shutdown_rx).await;
    tracing::info!("Metrics HTTPS server shutting down");
    Ok(())
}

/// [`serve_startup_http`] over TLS, with the TLS listener's connection cap,
/// handshake and header-read timeouts and mTLS allowlist.
pub async fn serve_startup_https(
    status: Arc<StartupStatus>,
    listener: tokio::net::TcpListener,
    tls: Arc<MetricsTls>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::net::TcpListener {
    if let Ok(bind_addr) = listener.local_addr() {
        tracing::info!(%bind_addr, mtls = tls.mtls_enabled, "Metrics/health HTTPS server answering for startup");
    }
    accept_https(listener, tls, Answerer::Startup(status), stop).await
}

/// The TLS listener's accept loop, returning the listener when `stop` fires.
async fn accept_https(
    listener: tokio::net::TcpListener,
    tls: Arc<MetricsTls>,
    answerer: Answerer,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::net::TcpListener {
    let one_request = answerer.one_request_per_connection();
    let conn_cap = Arc::new(tokio::sync::Semaphore::new(METRICS_TLS_MAX_CONNECTIONS));
    let accept_errors = crate::warn_budget::WarnBudget::new(5, std::time::Duration::from_secs(60));

    loop {
        tokio::select! {
            accept = listener.accept() => {
                let (stream, peer) = match accept {
                    Ok(v) => v,
                    Err(e) => {
                        // Back off so a persistent error (fd exhaustion)
                        // does not busy-loop a runtime worker.
                        if let Some(suppressed) = accept_errors.tick() {
                            tracing::warn!(error = %e, suppressed, "Metrics HTTPS accept error");
                        }
                        tokio::time::sleep(crate::warn_budget::ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                let Ok(permit) = conn_cap.clone().try_acquire_owned() else {
                    static AT_CAPACITY: crate::warn_budget::WarnBudget =
                        crate::warn_budget::WarnBudget::new(5, std::time::Duration::from_secs(60));
                    if let Some(suppressed) = AT_CAPACITY.tick() {
                        tracing::warn!(
                            %peer,
                            suppressed,
                            "Metrics HTTPS at-capacity rejection ({METRICS_TLS_MAX_CONNECTIONS} max)",
                        );
                    }
                    continue;
                };
                let answerer = answerer.clone();
                let tls = tls.clone();
                let conn_stop = stop.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    // Beneath TLS, as on the other listeners: a stalled write
                    // closes the connection (see `http_serve::WriteDeadline`).
                    let stream = crate::http_serve::WriteDeadline::new(
                        stream,
                        Some(crate::http_serve::WRITE_STALL_TIMEOUT),
                    );
                    let tls_stream = match tokio::time::timeout(
                        METRICS_TLS_HANDSHAKE_TIMEOUT,
                        tls.acceptor.accept(stream),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::debug!(%peer, error = %e, "Metrics TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(%peer, "Metrics TLS handshake timed out");
                            return;
                        }
                    };
                    if tls.mtls_enabled {
                        let (_, server_conn) = tls_stream.get_ref();
                        if let Err(rej) = tls_config::check_peer_allowed(server_conn, &tls.allow) {
                            tracing::warn!(
                                %peer,
                                subject = %rej.subject_label,
                                "Metrics mTLS client rejected by allowlist",
                            );
                            return;
                        }
                    }
                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                    let svc = hyper::service::service_fn(move |req| {
                        let answerer = answerer.clone();
                        async move { Ok::<_, std::convert::Infallible>(respond(&answerer, req)) }
                    });
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(METRICS_HEADER_READ_TIMEOUT)
                        .keep_alive(!one_request)
                        .serve_connection(io, svc);
                    if let Err(e) = serve_until(conn, one_request, conn_stop).await {
                        tracing::debug!("Metrics HTTPS connection error: {}", e);
                    }
                });
            }
            _ = stopped(&mut stop) => break,
        }
    }
    listener
}

fn respond(
    answerer: &Answerer,
    req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<String> {
    if req.method() != hyper::Method::GET {
        return plain_response(405, "method not allowed\n");
    }
    match answerer {
        Answerer::Node(ctx) => node_response(ctx, req.uri().path()),
        Answerer::Startup(status) => startup_response(status, req.uri().path()),
    }
}

fn node_response(ctx: &MetricsContext, path: &str) -> hyper::Response<String> {
    match path {
        "/metrics" => prometheus_response(ctx.render_prometheus()),
        "/status" | "/status.json" | "/status.js" if ctx.status.is_some() => {
            status_response(ctx, path)
        }
        "/healthz" => plain_response(200, "ok\n"),
        "/readyz" => match ctx.is_ready() {
            Ok(()) => plain_response(200, "ok\n"),
            Err(reason) => plain_response(503, &format!("not ready: {}\n", reason)),
        },
        _ => plain_response(404, "not found\n"),
    }
}

/// The startup status server's routes: the running node's paths, answered
/// from the startup progress. `/healthz` is 200 (the process is up and
/// working), `/readyz` is 503 throughout.
fn startup_response(status: &StartupStatus, path: &str) -> hyper::Response<String> {
    let snap = status.progress.snapshot();
    match path {
        "/metrics" => prometheus_response(render_startup_prometheus(status, &snap)),
        "/status" | "/status.json" | "/status.js" if status.status_page => {
            let network = crate::status::network_label(status.chain);
            match path {
                "/status.js" => page_response(
                    "text/javascript; charset=utf-8",
                    crate::status::render::SCRIPT.to_string(),
                ),
                "/status.json" => {
                    let view = crate::status::startup::view(&snap, status.version, network);
                    page_response(
                        "application/json",
                        crate::status::startup::json(&snap, &view),
                    )
                }
                _ => {
                    let view = crate::status::startup::view(&snap, status.version, network);
                    page_response(
                        "text/html; charset=utf-8",
                        crate::status::render::html(&view),
                    )
                }
            }
        }
        "/healthz" => plain_response(200, "ok\n"),
        "/readyz" => plain_response(
            503,
            &format!(
                "not ready: {}\n",
                crate::status::startup::not_ready_reason(&snap)
            ),
        ),
        _ => plain_response(404, "not found\n"),
    }
}

/// `/metrics` while the node starts: the build info every scrape of a
/// running node carries, and the startup phase with its progress. The
/// running node's families appear once it serves them.
fn render_startup_prometheus(
    status: &StartupStatus,
    snap: &crate::startup_progress::StartupSnapshot,
) -> String {
    let mut out = String::with_capacity(1024);
    metric(
        &mut out,
        "satd_build_info",
        "Build metadata. Always 1; inspect labels for version and network.",
        "gauge",
        &[
            ("version", status.version),
            ("network", network_label(status.chain)),
        ],
        1,
    );
    metric(
        &mut out,
        "satd_startup_phase",
        "The startup phase the node is in (1 on the current phase's series). \
         Served only while the node starts, before it answers for the chain.",
        "gauge",
        &[("phase", snap.phase.as_str())],
        1,
    );
    metric(
        &mut out,
        "satd_startup_progress_current",
        "Items done in the current startup phase: blocks, or bytes for a snapshot download.",
        "gauge",
        &[],
        snap.current,
    );
    metric(
        &mut out,
        "satd_startup_progress_total",
        "Items the current startup phase is working towards (the -stopatheight \
         target when one applies); 0 when unknown.",
        "gauge",
        &[],
        snap.target(),
    );
    metric(
        &mut out,
        "satd_startup_elapsed_seconds",
        "Seconds spent in the current startup phase.",
        "gauge",
        &[],
        snap.elapsed_secs,
    );
    if let Some(eta) = snap.eta_secs {
        metric(
            &mut out,
            "satd_startup_eta_seconds",
            "Estimated seconds left in the current startup phase. Absent when unknown.",
            "gauge",
            &[],
            eta,
        );
    }
    out
}

fn prometheus_response(body: String) -> hyper::Response<String> {
    hyper::Response::builder()
        .status(200)
        .header(
            hyper::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(body)
        .unwrap()
}

/// The status page's policy. No external assets, no inline script, and the
/// page's only request is its own `/status.json`. Inline styles are allowed
/// for the stylesheet and the bars' widths. `frame-ancestors` is left unset
/// until the app platforms that embed satd confirm how they frame it.
pub const STATUS_CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; \
     style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

fn status_response(ctx: &MetricsContext, path: &str) -> hyper::Response<String> {
    let Some(sources) = ctx.status.as_deref() else {
        return plain_response(404, "not found\n");
    };
    let (content_type, body) = match path {
        "/status.js" => (
            "text/javascript; charset=utf-8",
            crate::status::render::SCRIPT.to_string(),
        ),
        _ => {
            let snapshot = crate::status::build(ctx, sources);
            let view = crate::status::render::view(&snapshot, crate::time::now_secs());
            if path == "/status.json" {
                (
                    "application/json",
                    crate::status::render::json(&snapshot, &view),
                )
            } else {
                (
                    "text/html; charset=utf-8",
                    crate::status::render::html(&view),
                )
            }
        }
    };
    page_response(content_type, body)
}

/// A status-page response, with the page's security headers.
fn page_response(content_type: &str, body: String) -> hyper::Response<String> {
    hyper::Response::builder()
        .status(200)
        .header(hyper::header::CONTENT_TYPE, content_type)
        .header(hyper::header::CONTENT_SECURITY_POLICY, STATUS_CSP)
        .header(hyper::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .header(hyper::header::REFERRER_POLICY, "no-referrer")
        .body(body)
        .unwrap()
}

fn plain_response(status: u16, body: &str) -> hyper::Response<String> {
    hyper::Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(body.to_string())
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A claimed family is never counted as observed, and a fake or
    /// closed-early address neither: each has a series of its own, and
    /// `satd_crawl_family{family="unknown"}` is what none of them names.
    #[test]
    fn the_crawl_metrics_keep_claimed_apart_from_observed() {
        use crate::net::fingerprint::Family;
        let index = |f: Family| Family::ALL.iter().position(|x| *x == f).unwrap();
        let mut m = crate::net::manager::CrawlMetrics::default();
        m.aggregate.families[index(Family::Btcd)] = 2;
        m.aggregate.unknown = 3;
        m.aggregate.claimed[index(Family::Core)] = 1;
        m.aggregate.fake[index(Family::Core)] = 4;
        m.aggregate.closed_early = 5;
        m.aggregate.retries_pending = 6;
        let mut out = String::new();
        render_crawl(&mut out, Some(&m));
        for line in [
            "satd_crawl_family{family=\"core\"} 0",
            "satd_crawl_family{family=\"btcd\"} 2",
            "satd_crawl_family{family=\"unknown\"} 3",
            "satd_crawl_claimed{family=\"core\"} 1",
            "satd_crawl_claimed{family=\"btcd\"} 0",
            "satd_crawl_fake{family=\"core\"} 4",
            "satd_crawl_fake{family=\"btcd\"} 0",
            "satd_crawl_closed_early 5",
            "satd_crawl_closed_early_retries 6",
            "# TYPE satd_crawl_closed_early_retries gauge",
            "# TYPE satd_crawl_fake gauge",
            "# TYPE satd_crawl_closed_early gauge",
        ] {
            assert!(out.lines().any(|l| l == line), "{line} in:\n{out}");
        }
        assert!(!out.contains("satd_crawl_claimed{family=\"unknown\"}"));
        assert!(!out.contains("satd_crawl_fake{family=\"unknown\"}"));
    }

    /// `satd_peer_survey_country` carries the survey's folded totals, and
    /// is absent without `-countryfile`, as the crawl's series is.
    #[test]
    fn the_survey_country_series_only_with_a_country_file() {
        let mut m = crate::net::manager::SurveyMetrics::default();
        let mut out = String::new();
        render_peer_survey(&mut out, Some(&m));
        assert!(!out.contains("satd_peer_survey_country"), "{out}");
        m.countries = Some(
            [("NL", 11), ("other", 2), ("unknown", 0), ("onion", 5)]
                .into_iter()
                .map(|(k, n)| (k.to_string(), n))
                .collect(),
        );
        let mut out = String::new();
        render_peer_survey(&mut out, Some(&m));
        for line in [
            "# TYPE satd_peer_survey_country gauge",
            "satd_peer_survey_country{country=\"NL\"} 11",
            "satd_peer_survey_country{country=\"other\"} 2",
            "satd_peer_survey_country{country=\"unknown\"} 0",
            "satd_peer_survey_country{country=\"onion\"} 5",
        ] {
            assert!(out.lines().any(|l| l == line), "{line} in:\n{out}");
        }
    }

    /// `satd_crawl_country` carries the aggregate's folded totals, and is
    /// absent without `-countryfile`.
    #[test]
    fn the_crawl_country_series_only_with_a_country_file() {
        let mut m = crate::net::manager::CrawlMetrics::default();
        let mut out = String::new();
        render_crawl(&mut out, Some(&m));
        assert!(!out.contains("satd_crawl_country"), "{out}");
        m.aggregate.countries = Some(
            [("DE", 12), ("other", 3), ("unknown", 1), ("onion", 4)]
                .into_iter()
                .map(|(k, n)| (k.to_string(), n))
                .collect(),
        );
        let mut out = String::new();
        render_crawl(&mut out, Some(&m));
        for line in [
            "# TYPE satd_crawl_country gauge",
            "satd_crawl_country{country=\"DE\"} 12",
            "satd_crawl_country{country=\"other\"} 3",
            "satd_crawl_country{country=\"unknown\"} 1",
            "satd_crawl_country{country=\"onion\"} 4",
        ] {
            assert!(out.lines().any(|l| l == line), "{line} in:\n{out}");
        }
    }

    /// The survey's and the connected peers' metrics keep a claimed
    /// family apart from the observed ones as the crawl's do: the record
    /// or peer is `unknown` under the family series, and only the claimed
    /// series names its family.
    #[test]
    fn the_survey_and_peer_metrics_keep_claimed_apart_from_observed() {
        use crate::net::fingerprint::{Confidence, Family, Fingerprint};
        let index = |f: Family| Family::ALL.iter().position(|x| *x == f).unwrap();
        let mut m = crate::net::manager::SurveyMetrics::default();
        m.families[index(Family::Btcd)] = 2;
        m.unknown = 3;
        m.claimed[index(Family::Core)] = 1;
        m.fake[index(Family::Core)] = 4;
        m.closed_early = 5;
        m.retries_pending = 6;
        let mut out = String::new();
        render_peer_survey(&mut out, Some(&m));
        for line in [
            "satd_peer_survey_family{family=\"core\"} 0",
            "satd_peer_survey_family{family=\"unknown\"} 3",
            "satd_peer_survey_claimed{family=\"core\"} 1",
            "satd_peer_survey_claimed{family=\"btcd\"} 0",
            "satd_peer_survey_fake{family=\"core\"} 4",
            "satd_peer_survey_fake{family=\"btcd\"} 0",
            "satd_peer_survey_closed_early 5",
            "satd_peer_survey_closed_early_retries 6",
            "# TYPE satd_peer_survey_closed_early_retries gauge",
            "# TYPE satd_peer_survey_fake gauge",
            "# TYPE satd_peer_survey_closed_early gauge",
        ] {
            assert!(out.lines().any(|l| l == line), "{line} in:\n{out}");
        }
        assert!(!out.contains("satd_peer_survey_claimed{family=\"unknown\"}"));
        assert!(!out.contains("satd_peer_survey_fake{family=\"unknown\"}"));

        let mut counts = crate::net::flags::FlagCounts::default();
        for fp in [
            Fingerprint::Known(Family::Core, Confidence::Claimed),
            Fingerprint::Known(Family::Core, Confidence::High),
            Fingerprint::Unknown,
        ] {
            counts.add(&crate::net::flags::PeerFlags {
                fingerprint: fp,
                ..Default::default()
            });
        }
        let mut out = String::new();
        render_peer_flags(&mut out, &counts);
        for line in [
            "satd_peer_fingerprint{family=\"core\"} 1",
            "satd_peer_fingerprint{family=\"unknown\"} 2",
            "satd_peer_fingerprint_claimed{family=\"core\"} 1",
            "satd_peer_fingerprint_claimed{family=\"satd\"} 0",
        ] {
            assert!(out.lines().any(|l| l == line), "{line} in:\n{out}");
        }
    }

    #[test]
    fn label_escaping_handles_specials() {
        assert_eq!(escape_label("plain"), "plain");
        assert_eq!(escape_label("with \"quote\""), "with \\\"quote\\\"");
        assert_eq!(escape_label("back\\slash"), "back\\\\slash");
        assert_eq!(escape_label("line\nbreak"), "line\\nbreak");
    }

    /// A node that has lost its peers shows no lag: it hears of no new
    /// headers. The `tip_stall` and `peer_floor` detectors catch it, and
    /// readiness reads their raised state (#979); an unrelated alert does
    /// not affect it. Perturbation: drop either check and its case passes.
    #[test]
    fn a_stalled_tip_or_too_few_peers_is_not_ready() {
        use crate::events::status::StatusKind;
        let warnings = crate::warnings::NodeWarnings::new();
        let raise = |kind: StatusKind| {
            warnings.record(
                &kind.warning_id(),
                crate::warnings::Severity::Error,
                "raised".to_string(),
                serde_json::Value::Null,
            )
        };
        raise(StatusKind::DiskLow);
        assert_eq!(readiness(&warnings, 100, 100), Ok(()), "an unrelated alert");

        raise(StatusKind::TipStall);
        assert_eq!(readiness(&warnings, 100, 100), Err(NotReady::TipStall));
        warnings.clear(&StatusKind::TipStall.warning_id());

        raise(StatusKind::PeerFloor);
        let err = readiness(&warnings, 100, 100).expect_err("too few peers");
        assert_eq!(err, NotReady::PeerFloor);
        assert!(err.to_string().contains("-alertpeerfloor"), "{err}");
        warnings.clear(&StatusKind::PeerFloor.warning_id());
        assert_eq!(readiness(&warnings, 100, 100), Ok(()));
    }

    /// A wedged connector must fail readiness even when the chain lag looks
    /// fine. Lag was the only input, and the mainnet node behind #567 sat at
    /// its own tip failing every connect for five and a half hours while
    /// `/readyz` returned 200 throughout.
    #[test]
    fn a_wedged_connector_is_not_ready() {
        let warnings = crate::warnings::NodeWarnings::new();
        assert_eq!(readiness(&warnings, 100, 100), Ok(()));

        warnings.record(
            crate::warnings::CONNECT_PERSISTENT_FAILURE,
            crate::warnings::Severity::Error,
            "cannot connect block 101".to_string(),
            serde_json::Value::Null,
        );
        let reason = readiness(&warnings, 100, 100)
            .expect_err("not ready while wedged")
            .to_string();
        assert!(reason.contains("connector"), "reason was: {reason}");

        // And recovers when the connector does.
        warnings.clear(crate::warnings::CONNECT_PERSISTENT_FAILURE);
        assert_eq!(readiness(&warnings, 100, 100), Ok(()));
    }

    /// An unrelated standing warning must not hold readiness down — a probe
    /// that fails on anything in the registry is a probe operators turn off.
    #[test]
    fn an_unrelated_warning_does_not_affect_readiness() {
        let warnings = crate::warnings::NodeWarnings::new();
        warnings.record(
            "storage.flush_coin_cache_failed",
            crate::warnings::Severity::Error,
            "transient".to_string(),
            serde_json::Value::Null,
        );
        assert_eq!(readiness(&warnings, 100, 100), Ok(()));
        assert!(readiness(&warnings, 100, 100 + READY_LAG_BLOCKS + 1).is_err());
    }

    #[test]
    fn metric_line_format_matches_prometheus_spec() {
        let mut out = String::new();
        metric(&mut out, "foo_bar", "help text", "gauge", &[], 42);
        assert!(out.contains("# HELP foo_bar help text\n"));
        assert!(out.contains("# TYPE foo_bar gauge\n"));
        assert!(out.contains("foo_bar 42\n"));
    }

    /// The property that makes the SP backfill alertable (#535): every state
    /// gets a series, and exactly one of them is 1.
    ///
    /// Mirrors the emission in `render_prometheus`, which needs a live
    /// `ChainState` and so cannot be driven from a unit test. What is asserted
    /// here is the part that can silently rot — a missing series reads as
    /// "absent" to Prometheus, and an alert on an absent series never fires.
    #[test]
    fn sp_backfill_state_series_is_exhaustive_and_one_hot() {
        use node_sp_index::cursor::BackfillState;

        // Written out rather than derived from `ALL`, deliberately. A test that
        // both emits and asserts over `ALL` uses the thing under test as its
        // own oracle: drop a state and the test stays green because both sides
        // dropped it together. This list is the independent expectation — the
        // set of series an operator's alerting rules are allowed to depend on.
        const EXPECTED: [&str; 7] = [
            "idle",
            "running",
            "paused",
            "completed",
            "cancelled",
            "rejected",
            "failed",
        ];

        for current in BackfillState::ALL {
            let mut out = String::new();
            metric_header(&mut out, "satd_spindex_backfill_state", "help", "gauge");
            for state in BackfillState::ALL {
                metric_sample(
                    &mut out,
                    "satd_spindex_backfill_state",
                    &[("state", state.label())],
                    u64::from(state == current),
                );
            }

            // Exactly one `# HELP`/`# TYPE` pair: a repeated header makes a
            // strict parser discard the entire page, taking every unrelated
            // satd metric down with it.
            assert_eq!(out.matches("# HELP").count(), 1);
            assert_eq!(out.matches("# TYPE").count(), 1);

            for label in EXPECTED {
                let expected = u64::from(label == current.label());
                let line = format!("satd_spindex_backfill_state{{state=\"{label}\"}} {expected}\n");
                assert!(
                    out.contains(&line),
                    "missing or wrong series for state={label:?} while current is {current:?}:\n{out}"
                );
            }
            assert_eq!(
                out.lines().filter(|l| l.starts_with("satd_")).count(),
                EXPECTED.len(),
                "series count must match the expected state set exactly"
            );
            assert_eq!(
                out.lines().filter(|l| l.ends_with(" 1")).count(),
                1,
                "exactly one series must be hot"
            );
        }
    }

    /// Same guarantee as the silent-payment test above, for the address
    /// and filter families added by #558: every state series is always
    /// present (an absent series makes an alert on `state="failed"`
    /// silently never fire), exactly one is hot, and the label set is
    /// asserted against an independent expectation rather than `ALL`.
    #[test]
    fn addr_backfill_state_series_is_exhaustive_and_one_hot() {
        use crate::index::address::cursor::BackfillState;

        const EXPECTED: [&str; 7] = [
            "idle",
            "running",
            "paused",
            "completed",
            "cancelled",
            "rejected",
            "failed",
        ];

        for current in BackfillState::ALL {
            let mut out = String::new();
            metric_header(&mut out, "satd_addrindex_backfill_state", "help", "gauge");
            for state in BackfillState::ALL {
                metric_sample(
                    &mut out,
                    "satd_addrindex_backfill_state",
                    &[("state", state.label())],
                    u64::from(state == current),
                );
            }
            assert_eq!(out.matches("# HELP").count(), 1);
            assert_eq!(out.matches("# TYPE").count(), 1);
            for label in EXPECTED {
                let expected = u64::from(label == current.label());
                let line =
                    format!("satd_addrindex_backfill_state{{state=\"{label}\"}} {expected}\n");
                assert!(
                    out.contains(&line),
                    "missing or wrong series for state={label:?} while current is {current:?}:\n{out}"
                );
            }
            assert_eq!(
                out.lines().filter(|l| l.starts_with("satd_")).count(),
                EXPECTED.len(),
            );
            assert_eq!(out.lines().filter(|l| l.ends_with(" 1")).count(), 1);
        }
    }

    #[cfg(feature = "block-filter-index")]
    #[test]
    fn filter_backfill_state_series_is_exhaustive_and_one_hot() {
        use crate::index::filter::cursor::BackfillState;

        const EXPECTED: [&str; 7] = [
            "idle",
            "running",
            "paused",
            "completed",
            "cancelled",
            "rejected",
            "failed",
        ];

        for current in BackfillState::ALL {
            let mut out = String::new();
            metric_header(&mut out, "satd_filterindex_backfill_state", "help", "gauge");
            for state in BackfillState::ALL {
                metric_sample(
                    &mut out,
                    "satd_filterindex_backfill_state",
                    &[("state", state.label())],
                    u64::from(state == current),
                );
            }
            assert_eq!(out.matches("# HELP").count(), 1);
            assert_eq!(out.matches("# TYPE").count(), 1);
            for label in EXPECTED {
                let expected = u64::from(label == current.label());
                let line =
                    format!("satd_filterindex_backfill_state{{state=\"{label}\"}} {expected}\n");
                assert!(
                    out.contains(&line),
                    "missing or wrong series for state={label:?} while current is {current:?}:\n{out}"
                );
            }
            assert_eq!(
                out.lines().filter(|l| l.starts_with("satd_")).count(),
                EXPECTED.len(),
            );
            assert_eq!(out.lines().filter(|l| l.ends_with(" 1")).count(), 1);
        }
    }

    #[test]
    fn metric_with_labels_orders_and_quotes() {
        let mut out = String::new();
        metric(
            &mut out,
            "build",
            "info",
            "gauge",
            &[("version", "0.1.0"), ("network", "mainnet")],
            1,
        );
        assert!(out.contains("build{version=\"0.1.0\",network=\"mainnet\"} 1\n"));
    }

    #[test]
    fn network_label_covers_all_mainline_networks() {
        assert_eq!(network_label(Chain::Main), "mainnet");
        assert_eq!(network_label(Chain::Testnet3), "testnet");
        assert_eq!(network_label(Chain::Signet), "signet");
        assert_eq!(network_label(Chain::Regtest), "regtest");
    }

    #[test]
    fn parse_kib_line_handles_typical_proc_status() {
        assert_eq!(parse_kib_line("  123456 kB\n"), Some(123_456 * 1024));
        assert_eq!(parse_kib_line("0 kB"), Some(0));
    }

    #[test]
    fn scope_label_covers_every_combination() {
        assert_eq!(scope_label(true, true), "relay+template");
        assert_eq!(scope_label(true, false), "relay");
        assert_eq!(scope_label(false, true), "template");
        assert_eq!(scope_label(false, false), "none");
    }

    #[test]
    fn webhook_metrics_are_valid_exposition_format_with_several_hooks() {
        // Two hooks, because one hook cannot expose this: a header-per-sample
        // renderer is well-formed with a single series and invalid with two.
        // A strict parser rejects the entire page on the duplicate `# HELP`,
        // so an operator adding a second webhook would lose every metric satd
        // exports, not just these.
        let m = WebhookMetrics::default();
        let _ = m.hook("pager");
        let _ = m.hook("deadman");
        let _ = m.hook("relay");
        let mut out = String::new();
        render_webhook_metrics(&mut out, Some(&m));
        assert_one_header_per_family(&out);
        // And every hook is still represented.
        for id in ["pager", "deadman", "relay"] {
            assert!(
                out.contains(&format!(
                    "satd_alertwebhook_delivered_total{{hook=\"{id}\"}}"
                )),
                "missing series for {id}:\n{out}"
            );
        }
    }

    #[test]
    fn stratum_metrics_are_valid_exposition_format() {
        use std::sync::atomic::Ordering;
        let stats = crate::stratum::StratumStats::default();
        stats.shares_accepted.store(7, Ordering::Relaxed);
        stats.shares_stale.store(1, Ordering::Relaxed);
        let peer = "127.0.0.1:4000".parse().unwrap();
        let miner = stats
            .miners
            .register(crate::stratum::miner::MinerRecord::new(
                "v1", peer, None, 1_000,
            ));
        let mut out = String::new();
        render_stratum(&mut out, &stats);
        assert_one_header_per_family(&out);
        assert!(
            out.contains("satd_stratum_shares_total{result=\"accepted\"} 7"),
            "{out}"
        );
        assert!(
            out.contains("satd_stratum_shares_total{result=\"stale\"} 1"),
            "{out}"
        );
        assert!(out.contains("satd_stratum_miners 1"), "{out}");
        assert!(
            out.contains("satd_stratum_hashrate_hashes_per_second 0"),
            "{out}"
        );
        drop(miner);
        let mut out = String::new();
        render_stratum(&mut out, &stats);
        assert!(
            out.contains("satd_stratum_miners 0"),
            "a disconnected miner leaves the gauge: {out}"
        );
    }

    #[test]
    fn core_zmq_metrics_are_valid_exposition_format() {
        use crate::events::core_zmq::{
            CoreZmqNotifier, CoreZmqSocketStats, CoreZmqStatus, CoreZmqTopic,
        };
        struct Socket;
        impl CoreZmqSocketStats for Socket {
            fn subscriber_count(&self) -> usize {
                2
            }
            fn dropped_total(&self) -> u64 {
                5
            }
        }
        let socket: std::sync::Arc<dyn CoreZmqSocketStats> = std::sync::Arc::new(Socket);
        let notifier = CoreZmqNotifier {
            topic: CoreZmqTopic::RawTx,
            address: "tcp://127.0.0.1:28333".into(),
            hwm: 1000,
        };
        let status = CoreZmqStatus::new(vec![notifier], vec![std::sync::Arc::downgrade(&socket)]);
        status.record_message(CoreZmqTopic::RawTx);
        status.record_message(CoreZmqTopic::RawTx);
        status.record_events_lagged(3);
        let mut out = String::new();
        render_core_zmq(&mut out, &status);
        assert_one_header_per_family(&out);
        assert!(
            out.contains("satd_zmq_messages_total{topic=\"rawtx\"} 2"),
            "{out}"
        );
        assert!(
            out.contains("satd_zmq_messages_total{topic=\"hashblock\"} 0"),
            "{out}"
        );
        assert!(out.contains("satd_zmq_subscribers 2"), "{out}");
        assert!(out.contains("satd_zmq_subscriber_drops_total 5"), "{out}");
        assert!(out.contains("satd_zmq_events_lagged_total 3"), "{out}");
        // A closed socket stops counting rather than keeping it alive.
        drop(socket);
        let mut out = String::new();
        render_core_zmq(&mut out, &status);
        assert!(out.contains("satd_zmq_subscribers 0"), "{out}");
    }

    #[test]
    fn webhook_metrics_invisible_until_a_hook_is_configured() {
        use std::sync::atomic::Ordering;
        // No registry, and an empty registry, both render nothing: a node with
        // no alertfile must produce a page byte-identical to one built without
        // the dispatcher.
        let mut out = String::new();
        render_webhook_metrics(&mut out, None);
        assert!(out.is_empty(), "{out}");

        let m = WebhookMetrics::new();
        let mut out = String::new();
        render_webhook_metrics(&mut out, Some(&m));
        assert!(
            out.is_empty(),
            "an empty registry must leak nothing:\n{out}"
        );

        // A registered hook exports its counters, labelled by id.
        let c = m.hook("ops");
        c.delivered.store(7, Ordering::Relaxed);
        c.dropped.store(2, Ordering::Relaxed);
        let mut out = String::new();
        render_webhook_metrics(&mut out, Some(&m));
        assert!(
            out.contains(r#"satd_alertwebhook_delivered_total{hook="ops"} 7"#),
            "{out}"
        );
        assert!(
            out.contains(r#"satd_alertwebhook_dropped_total{hook="ops"} 2"#),
            "{out}"
        );
        assert!(
            out.contains(r#"satd_alertwebhook_queue_depth{hook="ops"} 0"#),
            "{out}"
        );
    }

    #[test]
    fn removed_hooks_stop_being_exported() {
        // Otherwise a hook deleted on SIGHUP would keep exporting its last
        // values forever, and an alerting rule on it could never recover.
        let m = WebhookMetrics::new();
        m.hook("old");
        m.hook("new");
        m.retain(&["new".to_string()]);
        let mut out = String::new();
        render_webhook_metrics(&mut out, Some(&m));
        assert!(out.contains(r#"hook="new""#), "{out}");
        assert!(!out.contains(r#"hook="old""#), "{out}");
    }

    #[test]
    fn last_success_age_is_zero_before_the_first_delivery() {
        use std::sync::atomic::Ordering;
        // An age computed from an unset (0) timestamp would render as ~57 years
        // and read as a catastrophic outage on a node that simply has not
        // delivered anything yet.
        let m = WebhookMetrics::new();
        m.hook("ops");
        let mut out = String::new();
        render_webhook_metrics(&mut out, Some(&m));
        assert!(
            out.contains(r#"satd_alertwebhook_last_success_age_seconds{hook="ops"} 0"#),
            "{out}"
        );

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        m.hook("ops")
            .last_success_unix
            .store(now.saturating_sub(30), Ordering::Relaxed);
        let mut out = String::new();
        render_webhook_metrics(&mut out, Some(&m));
        assert!(
            out.contains(r#"satd_alertwebhook_last_success_age_seconds{hook="ops"} 3"#),
            "expected an age around 30s:\n{out}"
        );
    }

    #[test]
    fn health_metrics_absent_without_a_detector_task() {
        // Rendering zeros here would show a `satd_disk_free_bytes 0` — the
        // exact alarm an operator must not be given falsely.
        let mut out = String::new();
        render_health_metrics(&mut out, None);
        assert!(out.is_empty(), "no detector ⇒ no health metrics:\n{out}");
    }

    /// Assert a rendered page is valid Prometheus text format on the one rule
    /// that is easy to break and fatal when broken: at most one `# HELP` and
    /// one `# TYPE` per family name.
    ///
    /// Strict parsers (`promtool check metrics`, `expfmt.TextParser`) reject
    /// the whole page on a duplicate, so one careless family takes every other
    /// satd metric down with it. Prometheus's own scrape parser is lenient,
    /// which is exactly why this is worth a test rather than a scrape check.
    #[test]
    fn token_usage_is_rendered_per_token_and_surface() {
        use std::io::Write as _;
        // No auth file: no families at all.
        let mut out = String::new();
        render_token_usage(&mut out, None);
        assert!(out.is_empty(), "{out}");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.toml");
        let body = format!(
            "version = 1\n[[token]]\nid = \"site\"\nhash = \"sha256:{}\"\ncapabilities = [\"rpc:read\"]\nrate_limit = \"1/s\"\n",
            hex::encode(satd_auth::token_digest("site-tok"))
        );
        std::fs::File::create(&path)
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let store = satd_auth::TokenStore::load(&path)
            .unwrap()
            .with_accounting(std::sync::Arc::new(satd_auth::LocalAccounting::new()));

        // Families are present before any request, with no samples.
        let mut out = String::new();
        render_token_usage(&mut out, Some(&store));
        assert!(
            out.contains("# TYPE satd_token_requests_total counter"),
            "{out}"
        );
        assert!(!out.contains("satd_token_requests_total{"), "{out}");

        let p = store
            .resolve("site-tok", 0)
            .unwrap()
            .on_surface(satd_auth::Surface::Esplora);
        // A 1/s bucket starts full with one unit: the second call is shed.
        p.check_rate();
        p.check_rate();
        let mut out = String::new();
        render_token_usage(&mut out, Some(&store));
        assert_one_header_per_family(&out);
        assert!(
            out.contains("satd_token_requests_total{token=\"site\",surface=\"esplora\"} 2"),
            "{out}"
        );
        assert!(
            out.contains("satd_token_throttled_total{token=\"site\",surface=\"esplora\"} 1"),
            "{out}"
        );
    }

    fn assert_one_header_per_family(out: &str) {
        use std::collections::HashMap;
        let mut helps: HashMap<&str, usize> = HashMap::new();
        let mut types: HashMap<&str, usize> = HashMap::new();
        for line in out.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                *helps
                    .entry(rest.split(' ').next().unwrap_or(""))
                    .or_default() += 1;
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                *types
                    .entry(rest.split(' ').next().unwrap_or(""))
                    .or_default() += 1;
            }
        }
        for (name, n) in helps {
            assert_eq!(n, 1, "family {name} has {n} `# HELP` lines:\n{out}");
        }
        for (name, n) in types {
            assert_eq!(n, 1, "family {name} has {n} `# TYPE` lines:\n{out}");
        }
    }

    #[test]
    fn health_metrics_are_valid_exposition_format() {
        // `satd_alert_active` is one family with a series per kind, so the
        // header must be emitted once and the samples must follow it.
        let health = crate::health::HealthState::new();
        health.set_disk_free_for_test(Some(1 << 30));
        let mut out = String::new();
        render_health_metrics(&mut out, Some(&health));
        assert_one_header_per_family(&out);
    }

    #[test]
    fn health_metrics_preregister_every_standing_kind() {
        use crate::events::StatusKind;
        let health = crate::health::HealthState::new();
        let mut out = String::new();
        render_health_metrics(&mut out, Some(&health));

        // The tip-age gauge always renders.
        assert!(out.contains("satd_tip_last_connect_age_seconds 0"), "{out}");
        // Disk is omitted until sampled, rather than reported as zero free.
        assert!(
            !out.contains("satd_disk_free_bytes"),
            "an unsampled disk reading must be omitted, not zeroed:\n{out}"
        );
        // Every standing condition has a series from the first scrape, so an
        // alerting rule can reference one before it ever fires.
        for kind in StatusKind::ALL {
            let want = format!("satd_alert_active{{kind=\"{}\"}} 0", kind.as_str());
            if kind.is_edge() {
                assert!(
                    !out.contains(&format!("kind=\"{}\"", kind.as_str())),
                    "edge kind {kind:?} has no standing state to report:\n{out}"
                );
            } else {
                assert!(out.contains(&want), "missing series {want}:\n{out}");
            }
        }
    }

    #[test]
    fn health_metrics_reflect_a_raised_condition() {
        use crate::events::StatusKind;
        let health = crate::health::HealthState::new();
        let mut out = String::new();
        render_health_metrics(&mut out, Some(&health));
        assert!(out.contains("satd_alert_active{kind=\"disk_low\"} 0"));

        // Simulate the detector raising `disk_low` with a real reading.
        health.set_active_for_test(StatusKind::DiskLow, true);
        health.set_disk_free_for_test(Some(4096));
        let mut out = String::new();
        render_health_metrics(&mut out, Some(&health));
        assert!(
            out.contains("satd_alert_active{kind=\"disk_low\"} 1"),
            "{out}"
        );
        assert!(out.contains("satd_disk_free_bytes 4096"), "{out}");
        // Unrelated conditions stay at 0.
        assert!(
            out.contains("satd_alert_active{kind=\"tip_stall\"} 0"),
            "{out}"
        );
    }

    /// The AssumeUTXO gauges: attached/rejected always, the heights only while
    /// a background chainstate validates.
    ///
    /// Perturbation: emptying `render_assumeutxo_metrics` fails every
    /// assertion here. (Dropping its call from `render_prometheus` is caught by
    /// the regtest `/metrics` schema test, which asserts the two always-present
    /// gauges.)
    #[test]
    fn assumeutxo_metrics_follow_the_background_chainstate() {
        let (cs, dir) = crate::chain::state::tests::make_chain_state();
        let mut out = String::new();
        render_assumeutxo_metrics(&mut out, &cs);
        assert!(
            out.contains("satd_assumeutxo_background_attached 0"),
            "{out}"
        );
        assert!(out.contains("satd_assumeutxo_snapshot_rejected 0"), "{out}");
        assert!(
            !out.contains("satd_assumeutxo_background_tip_height"),
            "{out}"
        );
        assert!(!out.contains("satd_assumeutxo_snapshot_height"), "{out}");

        let blocks = crate::chain::state::tests::build_and_connect_chain(&cs, 3);
        cs.attach_background(
            dir.join("chainstate_background"),
            3,
            blocks[2].block_hash(),
            [0x42; 32],
            64,
            -1,
        )
        .unwrap();
        cs.background_connect_block(&blocks[0]).unwrap();
        let mut out = String::new();
        render_assumeutxo_metrics(&mut out, &cs);
        assert_one_header_per_family(&out);
        assert!(
            out.contains("satd_assumeutxo_background_attached 1"),
            "{out}"
        );
        assert!(
            out.contains("satd_assumeutxo_background_tip_height 1"),
            "{out}"
        );
        assert!(out.contains("satd_assumeutxo_snapshot_height 3"), "{out}");
        assert!(out.contains("satd_assumeutxo_snapshot_rejected 0"), "{out}");

        // The wrong anchor makes the handoff prove the snapshot invalid.
        for b in &blocks[1..] {
            let _ = cs.background_connect_block(b);
        }
        let mut out = String::new();
        render_assumeutxo_metrics(&mut out, &cs);
        assert!(out.contains("satd_assumeutxo_snapshot_rejected 1"), "{out}");
        assert!(
            out.contains("satd_assumeutxo_background_tip_height 3"),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_metrics_invisible_until_nonempty_ruleset() {
        use crate::mempool::pool::Mempool;
        let mp = Mempool::new(300_000_000, 1_000);

        // No policy ⇒ no policy metrics (byte-identical to engine-compiled-out).
        let mut out = String::new();
        render_policy_metrics(&mut out, &mp);
        assert!(
            out.is_empty(),
            "no-policy node must emit zero policy metrics"
        );

        // Empty-but-loaded ruleset (`version 1`) is inert (I8): still nothing —
        // this is the deep-review bug (gating on policy_snapshot() leaked it).
        mp.set_policy(std::sync::Arc::new(
            satd_policy::parse_ruleset("version 1").unwrap(),
        ));
        assert!(!mp.has_policy(), "an empty ruleset is inert");
        let mut out2 = String::new();
        render_policy_metrics(&mut out2, &mp);
        assert!(
            out2.is_empty(),
            "empty-but-loaded ruleset must NOT leak the policy block:\n{out2}"
        );

        // A non-empty ruleset DOES emit the block.
        mp.set_policy(std::sync::Arc::new(
            satd_policy::parse_ruleset("version 1\nquarantine spam when tx.version == 2").unwrap(),
        ));
        let mut out3 = String::new();
        render_policy_metrics(&mut out3, &mp);
        assert!(out3.contains("satd_policy_evaluations_total"));
        assert!(
            out3.contains("satd_policy_quarantined_total{rule=\"spam\",scope=\"relay+template\"}")
        );
    }
    /// A rebuilding node's startup status, for the startup listener tests.
    fn startup_status(status_page: bool) -> Arc<StartupStatus> {
        let progress = crate::startup_progress::StartupProgress::new();
        progress.set_phase("reindex_chainstate", "Replaying UTXO set");
        progress.set_total(967_870);
        progress.set_current(412_930);
        Arc::new(StartupStatus {
            progress,
            version: "0.6.0-pre",
            chain: Chain::Main,
            status_page,
        })
    }

    /// One HTTP/1.1 GET on a fresh connection: (status, head, body). Reads to
    /// EOF, which the startup server's one-request connections reach.
    async fn get(addr: std::net::SocketAddr, path: &str) -> (u16, String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: satd\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read_to_end(&mut raw),
        )
        .await
        .expect("the startup server closes its connection after one response")
        .unwrap();
        let raw = String::from_utf8(raw).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status = head[9..12].parse().unwrap();
        (status, head.to_ascii_lowercase(), body.to_string())
    }

    /// The plain listener caps open sockets at accept and closes a socket
    /// that sends no request head within the header budget. It had neither:
    /// a silent socket was held forever, and any number of them were.
    #[tokio::test]
    async fn the_plain_listener_caps_sockets_and_closes_a_silent_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(accept_http_limited(
            listener,
            Answerer::Startup(startup_status(false)),
            stop_rx,
            1,
            std::time::Duration::from_millis(300),
        ));

        // A silent socket takes the one slot.
        let mut silent = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // The next is dropped at accept: no answer, just EOF.
        let mut refused = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = refused
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: satd\r\n\r\n")
            .await;
        let mut raw = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            refused.read_to_end(&mut raw),
        )
        .await
        .expect("a socket over the cap is closed");
        assert!(
            raw.is_empty(),
            "over the cap: {:?}",
            String::from_utf8_lossy(&raw)
        );

        // The silent socket is closed once the header budget runs out...
        let mut buf = [0u8; 16];
        let closed = matches!(
            tokio::time::timeout(std::time::Duration::from_secs(5), silent.read(&mut buf)).await,
            Ok(Ok(0)) | Ok(Err(_))
        );
        assert!(
            closed,
            "a silent socket must be closed after the header budget"
        );
        // ...which frees its slot.
        let (code, _, body) = get(addr, "/healthz").await;
        assert_eq!((code, body.as_str()), (200, "ok\n"));

        stop.send(true).unwrap();
        let _ = task.await;
    }

    #[tokio::test]
    async fn the_startup_listener_serves_status_healthz_readyz_and_metrics() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(serve_startup_http(startup_status(true), listener, stop_rx));

        let (code, _, body) = get(addr, "/healthz").await;
        assert_eq!((code, body.as_str()), (200, "ok\n"));

        let (code, _, body) = get(addr, "/readyz").await;
        assert_eq!(code, 503);
        assert_eq!(body, "not ready: starting: Replaying UTXO set\n");

        let (code, head, body) = get(addr, "/metrics").await;
        assert_eq!(code, 200);
        assert!(
            head.contains("content-type: text/plain; version=0.0.4"),
            "{head}"
        );
        for line in [
            "satd_build_info{version=\"0.6.0-pre\",network=\"mainnet\"} 1",
            "satd_startup_phase{phase=\"reindex_chainstate\"} 1",
            "satd_startup_progress_current 412930",
            "satd_startup_progress_total 967870",
        ] {
            assert!(body.lines().any(|l| l == line), "no `{line}` in:\n{body}");
        }
        assert!(
            body.lines()
                .any(|l| l.starts_with("satd_startup_elapsed_seconds ")),
            "{body}"
        );
        // No ETA is known yet, so the series is absent rather than zero.
        assert!(!body.contains("satd_startup_eta_seconds"), "{body}");
        // One HELP/TYPE pair per family: a strict parser drops the whole page
        // on a repeat.
        for family in body.lines().filter_map(|l| l.strip_prefix("# HELP ")) {
            let name = family.split(' ').next().unwrap();
            assert_eq!(
                body.matches(&format!("# HELP {name} ")).count(),
                1,
                "{name}"
            );
        }

        let (code, head, page) = get(addr, "/status").await;
        assert_eq!(code, 200);
        assert!(head.contains("content-type: text/html"), "{head}");
        assert!(
            head.contains(&format!(
                "content-security-policy: {}",
                STATUS_CSP.to_ascii_lowercase()
            )),
            "{head}"
        );
        assert!(
            head.contains("connection: close"),
            "one request per connection: {head}"
        );
        assert!(page.contains(">rebuilding chainstate<"), "the top line");
        assert!(
            page.contains("412,930 of 967,870 blocks (42.7%)"),
            "the progress"
        );
        assert!(
            page.contains("data-s=\"chain\" hidden"),
            "the chain card is hidden"
        );

        let (code, head, body) = get(addr, "/status.json").await;
        assert_eq!(code, 200);
        assert!(head.contains("content-type: application/json"), "{head}");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(body.get("snapshot").is_none(), "{body}");
        assert_eq!(body["startup"]["phase"], "reindex_chainstate");
        assert_eq!(body["startup"]["current"], 412_930);
        assert_eq!(body["view"]["text"]["phase.label"], "rebuilding chainstate");

        let (code, head, script) = get(addr, "/status.js").await;
        assert_eq!(code, 200);
        assert!(head.contains("content-type: text/javascript"), "{head}");
        assert_eq!(script, crate::status::render::SCRIPT);

        let (code, _, _) = get(addr, "/nope").await;
        assert_eq!(code, 404);

        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// Without `statuspage=1` the page's routes are this listener's 404, as
    /// they are the running node's; the rest of the listener still answers,
    /// so the 404 is the routes being off, not the listener refusing.
    #[tokio::test]
    async fn the_startup_listener_keeps_the_status_page_off_unless_asked() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(serve_startup_http(startup_status(false), listener, stop_rx));
        for path in ["/status", "/status.json", "/status.js"] {
            let (code, _, body) = get(addr, path).await;
            assert_eq!((code, body.as_str()), (404, "not found\n"), "{path}");
        }
        assert_eq!(get(addr, "/healthz").await.0, 200);
        assert_eq!(get(addr, "/metrics").await.0, 200);
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// The hand-over: stopping the startup server returns its listener still
    /// bound, so a client connecting in between is not refused — it waits in
    /// the backlog and is answered by whichever server takes the listener
    /// over. Here a second startup server stands in for the running node's.
    #[tokio::test]
    async fn the_startup_listener_hands_its_port_over_without_closing_it() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let first = tokio::spawn(serve_startup_http(startup_status(true), listener, stop_rx));
        assert_eq!(get(addr, "/healthz").await.0, 200);

        stop.send(true).unwrap();
        let listener = first.await.unwrap();
        assert_eq!(
            listener.local_addr().unwrap(),
            addr,
            "the same socket comes back"
        );

        // Nothing is accepting now; the connection still succeeds.
        let waiting = tokio::spawn(get(addr, "/readyz"));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            !waiting.is_finished(),
            "answered while no server held the listener"
        );

        let next = startup_status(true);
        next.progress
            .set_phase("chain_init", "Initializing chain state...");
        let (stop2, stop_rx2) = tokio::sync::watch::channel(false);
        let second = tokio::spawn(serve_startup_http(next, listener, stop_rx2));
        let (code, _, body) = waiting.await.unwrap();
        assert_eq!(code, 503);
        assert_eq!(
            body, "not ready: starting: Initializing chain state...\n",
            "the new server answered"
        );
        stop2.send(true).unwrap();
        second.await.unwrap();
    }

    /// A connection the startup server accepted but that never sends a
    /// request does not outlive the hand-over.
    #[tokio::test]
    async fn an_idle_startup_connection_ends_at_the_hand_over() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(serve_startup_http(startup_status(true), listener, stop_rx));
        let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
        // Let the server accept it.
        assert_eq!(get(addr, "/healthz").await.0, 200);
        stop.send(true).unwrap();
        let _listener = task.await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), idle.read(&mut buf))
            .await
            .expect("the idle connection was closed at the hand-over")
            .unwrap_or(0);
        assert_eq!(n, 0, "EOF, not a response");
    }
}
