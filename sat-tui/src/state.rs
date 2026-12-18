use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use std::collections::{HashMap, VecDeque};

const HISTORY_CAP: usize = 60;

/// Tracks which data groups have been loaded at least once.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    pub chain_info: bool,
    pub peers: bool,
    pub mempool: bool,
    pub block_stats: bool,
    pub fee_estimates: bool,
    pub utxo: bool,
    pub mining: bool,
    pub tx_stats: bool,
    pub uptime: bool,
    pub ibd_progress: bool,
    pub mempool_dist: bool,
    pub system: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Ibd,
    Steady,
    Mempool,
    Chain,
    /// Offered only while the node has NAP on; see [`AppState::nap_available`].
    Nap,
}

/// One snapshot from getmempoolhistory.
#[derive(Debug, Clone)]
pub struct MempoolSnapshot {
    pub ts_unix_secs: u64,
    pub size: u64,
    pub bytes: u64,
    pub min_fee_rate_sat_per_kvb: u64,
    pub max_fee_rate_sat_per_kvb: u64,
    pub histogram: Vec<HistogramBucket>,
}

#[derive(Debug, Clone)]
pub struct HistogramBucket {
    pub feerate_sat_per_kvb: u64,
    pub weight: u64,
}

/// One vsize bucket of the mempool histogram, as `getmempoolsummary` reports
/// it. The edges come from the node rather than being hardcoded here, so the
/// axis label cannot drift out of step with the counts above it.
#[derive(Debug, Clone)]
pub struct VsizeBucket {
    pub min_vsize: u64,
    /// `None` for the open-ended top bucket.
    pub max_vsize: Option<u64>,
    pub count: u32,
}

/// Top-N mempool entry by ancestor feerate (from getmempoolsummary).
#[derive(Debug, Clone)]
pub struct MempoolTopEntry {
    pub txid: String,
    pub vsize: u64,
    /// sat/vB.
    pub ancestor_feerate: f64,
    pub ancestor_count: u32,
    pub descendant_count: u32,
    pub age_secs: u64,
}

/// The transaction-filtering policy and the quarantine class it holds, from
/// `getpolicyinfo` and `getquarantineinfo`.
///
/// Every other mempool RPC the TUI reads reports the acting class only, so
/// without this a node holding thousands of quarantined transactions looks no
/// different on screen from one that never received them.
#[derive(Debug, Clone, Default)]
pub struct QuarantineView {
    pub version: u64,
    pub rules_count: u64,
    /// Evaluations that ran out of fuel and were quarantined fail-safe.
    pub fuel_exhausted: u64,
    /// Distinct rules that withhold relay of Lightning enforcement shapes.
    /// Non-zero only with `allowdangerousfilters` set.
    pub relay_withholding: u64,
    pub count: u64,
    pub bytes: u64,
    pub budget_bytes: u64,
    /// Quarantine rules from the loaded ruleset with their match counters
    /// since load. Allow rules hold nothing and are left out.
    pub rules: Vec<(String, u64)>,
    /// `None` until the first `getquarantineinfo` answer.
    pub held: Option<QuarantineHeld>,
}

/// The `getquarantineinfo` rollup.
#[derive(Debug, Clone, Default)]
pub struct QuarantineHeld {
    pub confirmed_anyway: u64,
    pub foregone_fees_sat: u64,
    pub per_rule: Vec<QuarantineRuleStat>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct QuarantineRuleStat {
    pub name: String,
    pub count: u64,
    pub bytes: u64,
    /// sat/kvB.
    pub min_fee_rate: u64,
    /// sat/kvB.
    pub max_fee_rate: u64,
}

/// One line of the quarantine panel's rule table.
#[derive(Debug, Clone, PartialEq)]
pub struct QuarantineRuleRow {
    pub stat: QuarantineRuleStat,
    /// Matches since the ruleset loaded. `None` for a name that is not a rule
    /// in the loaded ruleset: the infectious-ancestor marker, or a rule a
    /// reload removed while its transactions were still held.
    pub matched: Option<u64>,
}

/// Distinct rule names among the relay-withholding danger findings.
/// `danger.relay_withholding` counts findings, one per rule and Lightning
/// shape, so a rule that matches two shapes would count twice.
fn relay_withholding_rules(v: &serde_json::Value) -> u64 {
    let mut rules: Vec<&str> = v
        .pointer("/danger/findings")
        .and_then(|f| f.as_array())
        .map(|findings| {
            findings
                .iter()
                .filter(|f| f.get("withholds_relay").and_then(|w| w.as_bool()) == Some(true))
                .filter_map(|f| f.get("rule")?.as_str())
                .collect()
        })
        .unwrap_or_default();
    rules.sort_unstable();
    rules.dedup();
    rules.len() as u64
}

impl QuarantineView {
    /// Rule rows for the panel: every quarantine rule in the ruleset, plus
    /// any other name transactions are held under, largest holding first.
    /// A rule holding nothing still gets a row, with its match count, so a
    /// rule that never fires is visible as such.
    pub fn rule_rows(&self) -> Vec<QuarantineRuleRow> {
        let held: &[QuarantineRuleStat] = self
            .held
            .as_ref()
            .map(|h| h.per_rule.as_slice())
            .unwrap_or(&[]);
        let mut rows: Vec<QuarantineRuleRow> = self
            .rules
            .iter()
            .map(|(name, matched)| QuarantineRuleRow {
                stat: held
                    .iter()
                    .find(|s| &s.name == name)
                    .cloned()
                    .unwrap_or_else(|| QuarantineRuleStat {
                        name: name.clone(),
                        ..Default::default()
                    }),
                matched: Some(*matched),
            })
            .collect();
        for s in held {
            if !self.rules.iter().any(|(name, _)| name == &s.name) {
                rows.push(QuarantineRuleRow {
                    stat: s.clone(),
                    matched: None,
                });
            }
        }
        rows.sort_by(|a, b| {
            b.stat
                .bytes
                .cmp(&a.stat.bytes)
                .then(b.matched.unwrap_or(0).cmp(&a.matched.unwrap_or(0)))
                .then(a.stat.name.cmp(&b.stat.name))
        });
        rows
    }
}

/// One reorg record from getreorghistory.
#[derive(Debug, Clone)]
pub struct ReorgEntry {
    pub ts_unix_secs: u64,
    pub depth: u32,
    pub fork_height: u32,
    pub old_tip: String,
    pub new_tip: String,
    pub disconnected_len: usize,
    pub reconnected_len: usize,
}

/// Active warning surfaced from the node's `getwarnings` RPC.
#[derive(Debug, Clone)]
pub struct NodeWarning {
    pub id: String,
    pub severity: WarningSeverity,
    pub message: String,
    pub first_seen_unix_secs: u64,
    /// Kept for future enrichment; modal currently shows first_seen + count.
    #[allow(dead_code)]
    pub last_seen_unix_secs: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningSeverity {
    Error,
    Warn,
}

/// 4-tier fee summary derived from estimatefees (mempool.space convention).
#[derive(Debug, Clone, Default)]
pub struct FeeSummary {
    /// sat/vB for the 1-block target (the default: the next block
    /// template's 75% point).
    pub high: Option<f64>,
    /// sat/vB for the 1-block target under `conservative`: the next block
    /// template's median, or the recent-blocks estimate when that is
    /// higher; close to mempool.space's "high priority". `None` when the
    /// node gave none.
    pub high_median: Option<f64>,
    /// sat/vB for the 3-block target.
    pub medium: Option<f64>,
    /// sat/vB for the 6-block target.
    pub low: Option<f64>,
    /// sat/vB for economy (min-relay-floor clamp).
    pub none: Option<f64>,
    pub confidence: Option<String>,
    pub mode: Option<String>,
}

impl FeeSummary {
    /// The High tier as text: `5.0 / 6.0` (default / median) when the
    /// node gave the median, the default alone otherwise, `-` with neither.
    pub fn high_text(&self) -> String {
        match (self.high, self.high_median) {
            (Some(h), Some(m)) => format!("{h:.1} / {m:.1}"),
            (Some(h), None) => format!("{h:.1}"),
            (None, Some(m)) => format!("- / {m:.1}"),
            (None, None) => "-".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PeerDownloadStat {
    pub peer_id: u64,
    pub blocks_received: u64,
    pub assigned: usize,
}

#[derive(Debug, Clone)]
pub struct IbdBitmap {
    pub connect_cursor: u32,
    pub target_height: u32,
    pub bitmap_start: u32,
    pub bitmap: Vec<u8>,
    pub downloaded: usize,
    pub in_flight: usize,
    pub pending: usize,
    pub peer_stats: Vec<PeerDownloadStat>,
}

impl IbdBitmap {
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        if !v.get("active")?.as_bool()? {
            return None;
        }
        let bitmap_b64 = v.get("bitmap")?.as_str()?;
        let bitmap = BASE64.decode(bitmap_b64).ok()?;
        let peer_stats = v
            .get("peer_download_stats")?
            .as_array()?
            .iter()
            .filter_map(|p| {
                Some(PeerDownloadStat {
                    peer_id: p.get("peer_id")?.as_u64()?,
                    blocks_received: p.get("blocks_received")?.as_u64()?,
                    assigned: p.get("assigned")?.as_u64()? as usize,
                })
            })
            .collect();

        Some(IbdBitmap {
            connect_cursor: v.get("connect_cursor")?.as_u64()? as u32,
            target_height: v.get("target_height")?.as_u64()? as u32,
            bitmap_start: v.get("bitmap_start")?.as_u64()? as u32,
            bitmap,
            downloaded: v.get("downloaded")?.as_u64()? as usize,
            in_flight: v.get("in_flight")?.as_u64()? as usize,
            pending: v.get("pending")?.as_u64()? as usize,
            peer_stats,
        })
    }
}

/// OP_RETURN pruning, from `getblockchaininfo.opreturn_prune`: present only
/// on a node that strips or still holds stripped blocks, so a node that
/// never used it shows no column.
#[derive(Debug, Clone, PartialEq)]
pub struct OpReturnProgress {
    /// The worker's state: `running`, `ibd`, `reindex`,
    /// `background_validation` or `off` while stripping; under
    /// `-restoreopreturns`, `restoring`, `waiting_for_peers`,
    /// `waiting_for_disk`, `waiting_for_tip` or `restored`. Empty on a
    /// daemon that predates the field.
    pub worker: String,
    /// Stripped blocks, as last added up.
    pub blocks: u64,
    /// The worker's scan: (examined below, target), the target being the
    /// tip less the strip depth and 2, as the daemon's
    /// `examine_target_height`. `None` from a daemon that does not say.
    pub scan: Option<(u64, u64)>,
    /// The `-restoreopreturns` download, when the option is set.
    pub restore: Option<RestoreView>,
}

/// `getblockchaininfo.opreturn_prune.restore`.
#[derive(Debug, Clone, PartialEq)]
pub struct RestoreView {
    pub total_blocks: u64,
    pub remaining_blocks: u64,
    /// Daemon-computed, over the current pass.
    pub progress_ratio: Option<f64>,
    pub estimated_remaining_seconds: Option<u64>,
    /// Connected peers the restore can ask.
    pub peers: u64,
}

impl OpReturnProgress {
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let o = v.get("opreturn_prune")?;
        let u = |v: &serde_json::Value, k: &str| v.get(k).and_then(|n| n.as_u64()).unwrap_or(0);
        Some(OpReturnProgress {
            worker: o
                .get("worker")
                .and_then(|w| w.as_str())
                .unwrap_or("")
                .to_string(),
            blocks: u(o, "blocks"),
            scan: match (
                o.get("examined_below_height").and_then(|n| n.as_u64()),
                o.get("depth").and_then(|n| n.as_u64()),
                v.get("blocks").and_then(|n| n.as_u64()),
            ) {
                (Some(examined), Some(depth), Some(tip)) => {
                    Some((examined, tip.saturating_sub(depth.saturating_add(2))))
                }
                _ => None,
            },
            restore: o.get("restore").map(|r| RestoreView {
                total_blocks: u(r, "total_blocks"),
                remaining_blocks: u(r, "remaining_blocks"),
                progress_ratio: r
                    .get("progress_ratio")
                    .and_then(|x| x.as_f64())
                    .filter(|x| x.is_finite())
                    .map(|x| x.clamp(0.0, 1.0)),
                estimated_remaining_seconds: r
                    .get("estimated_remaining_seconds")
                    .and_then(|s| s.as_u64()),
                peers: u(r, "peers"),
            }),
        })
    }
}

/// Snapshot of the address-index backfill from `getsatdindexinfo`. Only
/// surfaced in the UI when state is one of `running`, `paused`, or
/// `failed` — `idle`, `completed`, `cancelled`, `rejected` are quiet.
#[derive(Debug, Clone)]
pub struct BackfillProgress {
    /// State label as reported by the daemon: `running` | `paused` |
    /// `completed` | `failed` | `cancelled` | `rejected` | `idle`.
    pub state: String,
    pub pass: u8,
    pub cursor_height: u32,
    pub snapshot_height: u32,
    pub estimated_remaining_seconds: u64,
    /// Populated when state == "failed".
    pub last_error: Option<String>,
}

/// Snapshot of the silent-payment index from `getsatdindexinfo`.
///
/// Unlike the address index, whose steady-state flags arrive via
/// `getserverstatus`, everything the services row needs for the
/// silent-payment index comes from `getsatdindexinfo.silentpayments`.
///
/// The backfill is a **single** pass over the taproot era, so there is no
/// `pass` field. Progress must come from the daemon's `progress_ratio`,
/// never be recomputed as cursor/snapshot: the walk starts at taproot
/// activation (709,632 on mainnet), so the genesis-measured ratio those
/// two heights give overstates progress for the entire run — 73.8% at the
/// very first mainnet block.
#[derive(Debug, Clone)]
pub struct SpIndexProgress {
    /// Runtime config bit (`--silentpaymentindex=1`), reported on its own
    /// so "off" is distinguishable from "on but not caught up." `None`
    /// when the daemon predates the field — which is NOT the same as
    /// `Some(false)`: an explicit `false` is authoritative (the daemon
    /// can report an interrupted backfill cursor for an index that is
    /// off), while absence means we genuinely cannot know.
    pub enabled: Option<bool>,
    /// Enabled AND the on-disk marker is set AND no backfill is running.
    pub synced: bool,
    /// `running` | `paused` | `completed` | `failed` | `cancelled` |
    /// `rejected` | `idle`.
    pub state: String,
    pub cursor_height: u32,
    pub snapshot_height: u32,
    /// Daemon-computed, walk-start-based. `None` on a daemon that
    /// predates the field; the renderer then shows counts with no
    /// percentage rather than a genesis-measured wrong one.
    pub progress_ratio: Option<f64>,
    pub estimated_remaining_seconds: u64,
    /// Populated when state == "failed".
    pub last_error: Option<String>,
}

impl SpIndexProgress {
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let sp = v.get("silentpayments")?;
        let bf = sp.get("backfill");
        Some(SpIndexProgress {
            // `None` on a satd older than this field; `is_visible` then
            // falls back to the backfill state. A present value — either
            // way — is taken as authoritative.
            enabled: sp.get("enabled").and_then(|b| b.as_bool()),
            synced: sp.get("synced").and_then(|b| b.as_bool()).unwrap_or(false),
            state: bf
                .and_then(|b| b.get("state"))
                .and_then(|s| s.as_str())
                .unwrap_or("idle")
                .to_string(),
            cursor_height: bf
                .and_then(|b| b.get("cursor_height"))
                .and_then(|h| h.as_u64())
                .unwrap_or(0) as u32,
            snapshot_height: bf
                .and_then(|b| b.get("snapshot_height"))
                .and_then(|h| h.as_u64())
                .unwrap_or(0) as u32,
            progress_ratio: bf
                .and_then(|b| b.get("progress_ratio"))
                .and_then(|r| r.as_f64())
                .filter(|r| r.is_finite()),
            estimated_remaining_seconds: bf
                .and_then(|b| b.get("estimated_remaining_seconds"))
                .and_then(|s| s.as_u64())
                .unwrap_or(0),
            last_error: bf
                .and_then(|b| b.get("last_error"))
                .and_then(|s| s.as_str())
                .map(str::to_string),
        })
    }

    /// True only for backfill states that warrant replacing the
    /// steady-state label with progress detail.
    pub fn backfill_is_visible(&self) -> bool {
        matches!(self.state.as_str(), "running" | "paused" | "failed")
    }

    /// Progress ratio to render (0.0..=1.0), or `None` when the daemon
    /// did not supply one. Always the daemon's walk-start-based number —
    /// deliberately NOT derivable from `cursor_height`/`snapshot_height`
    /// here, because that division measures from genesis and overstates
    /// progress on any chain whose taproot activation is above genesis
    /// (73.8% at the first stamped mainnet block).
    pub fn progress_ratio(&self) -> Option<f64> {
        self.progress_ratio.map(|r| r.clamp(0.0, 1.0))
    }

    /// Whether the services row should carry a silent-payment column at
    /// all. Hidden when the index is off, so nodes not using the feature
    /// keep the previous three-column row instead of growing a
    /// permanently dim placeholder.
    ///
    /// An explicit `enabled` from the daemon is final in both directions:
    /// `false` hides the column even when an interrupted backfill cursor
    /// is still reported (the supervisor will not resume it while the
    /// index is off, so a live-looking green column would be a lie). Only
    /// when the daemon is too old to say — `enabled` absent — is an
    /// active backfill taken as proof the index is on.
    pub fn is_visible(&self) -> bool {
        match self.enabled {
            Some(on) => on,
            None => self.backfill_is_visible(),
        }
    }
}

/// Snapshot of the runtime listener status from `getserverstatus`.
/// Drives the steady-view services row.
///
/// Each listener field is tri-state so the renderer can distinguish
/// "not yet polled / older satd / transient RPC error" from
/// "explicitly not bound." Conflating them silently mislabels a
/// disconnected TUI as "all servers off."
#[derive(Debug, Clone, Default)]
pub struct ServerStatus {
    pub addressindex: ListenerView<AddressIndexStatus>,
    pub esplora: ListenerView<ListenerStatus>,
    pub electrum: ListenerView<ListenerStatus>,
    pub electrum_tls: ListenerView<ListenerStatus>,
}

/// Tri-state view of a listener's runtime status.
///
/// - `Unknown`: getserverstatus has not returned a usable response
///   for this field yet (first poll, transient RPC error, satd build
///   without `getserverstatus`, or a malformed sub-field).
/// - `NotBound`: getserverstatus returned `null` for this listener.
///   The server is not currently bound — either disabled in config
///   or skipped by a runtime gate (e.g. Esplora skipped when
///   `--addressindex=0` is paired with the default `--esplora=1`).
/// - `Bound(t)`: listener is actively serving on the carried address.
#[derive(Debug, Clone, Default)]
pub enum ListenerView<T> {
    #[default]
    Unknown,
    NotBound,
    Bound(T),
}

#[derive(Debug, Clone)]
pub struct AddressIndexStatus {
    pub enabled: bool,
    /// Reflects the on-disk `address_index.complete` marker, which the
    /// Electrum / Esplora servers use as a hard gate. False means a
    /// backfill (or fresh sync) is still required before those servers
    /// can answer history queries safely.
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct ListenerStatus {
    pub bind: String,
}

impl ServerStatus {
    pub fn from_json(v: &serde_json::Value) -> Self {
        Self {
            addressindex: parse_addressindex(v.get("addressindex")),
            esplora: parse_listener_view(v.get("esplora")),
            electrum: electrum_view(v),
            electrum_tls: parse_listener_view(v.get("electrum_tls")),
        }
    }
}

fn parse_addressindex(v: Option<&serde_json::Value>) -> ListenerView<AddressIndexStatus> {
    let v = match v {
        Some(v) if !v.is_null() => v,
        _ => return ListenerView::Unknown,
    };
    match (
        v.get("enabled").and_then(|x| x.as_bool()),
        v.get("complete").and_then(|x| x.as_bool()),
    ) {
        (Some(enabled), Some(complete)) => {
            ListenerView::Bound(AddressIndexStatus { enabled, complete })
        }
        _ => ListenerView::Unknown,
    }
}

/// The plain Electrum listener, or, when only PROXY listeners serve
/// Electrum (`-electrumproxybind` without `-electrumbind`), the first of
/// those marked `(proxy)`, so a serving Electrum never shows as off.
fn electrum_view(v: &serde_json::Value) -> ListenerView<ListenerStatus> {
    let plain = parse_listener_view(v.get("electrum"));
    if !matches!(plain, ListenerView::NotBound) {
        return plain;
    }
    let first_proxy = v
        .get("electrum_proxy")
        .and_then(|p| p.get("binds"))
        .and_then(|b| b.as_array())
        .and_then(|b| b.first())
        .and_then(|b| b.as_str());
    match first_proxy {
        Some(bind) => ListenerView::Bound(ListenerStatus {
            bind: format!("{bind} (proxy)"),
        }),
        None => plain,
    }
}

fn parse_listener_view(v: Option<&serde_json::Value>) -> ListenerView<ListenerStatus> {
    let Some(v) = v else {
        return ListenerView::Unknown;
    };
    if v.is_null() {
        return ListenerView::NotBound;
    }
    match v.get("bind").and_then(|b| b.as_str()) {
        Some(bind) => ListenerView::Bound(ListenerStatus {
            bind: bind.to_string(),
        }),
        // Object present but no usable bind — treat as unknown rather
        // than guessing at "off."
        None => ListenerView::Unknown,
    }
}

impl BackfillProgress {
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let bf = v.get("address")?.get("backfill")?;
        let state = bf.get("state")?.as_str()?.to_string();
        Some(BackfillProgress {
            state,
            pass: bf.get("pass").and_then(|p| p.as_u64()).unwrap_or(0) as u8,
            cursor_height: bf
                .get("cursor_height")
                .and_then(|h| h.as_u64())
                .unwrap_or(0) as u32,
            snapshot_height: bf
                .get("snapshot_height")
                .and_then(|h| h.as_u64())
                .unwrap_or(0) as u32,
            estimated_remaining_seconds: bf
                .get("estimated_remaining_seconds")
                .and_then(|s| s.as_u64())
                .unwrap_or(0),
            last_error: bf
                .get("last_error")
                .and_then(|s| s.as_str())
                .map(str::to_string),
        })
    }

    /// True only for states that warrant rendering a status row.
    pub fn is_visible(&self) -> bool {
        matches!(self.state.as_str(), "running" | "paused" | "failed")
    }

    /// Progress ratio across both passes (0.0..=1.0).
    pub fn progress_ratio(&self) -> f64 {
        if self.snapshot_height == 0 {
            return 0.0;
        }
        let total = 2u64 * self.snapshot_height as u64;
        let done = match self.pass {
            1 => self.cursor_height as u64,
            2 => self.snapshot_height as u64 + self.cursor_height as u64,
            _ => 0,
        };
        (done as f64 / total as f64).clamp(0.0, 1.0)
    }
}

#[derive(Debug, Clone)]
pub struct AppState {
    // From RPCs
    pub chain_name: String,
    pub blocks: u32,
    pub headers: u32,
    /// Highest block height reported by any connected peer (true chain tip).
    pub network_height: u32,
    pub best_block_hash: String,
    pub difficulty: f64,
    pub chain_time: u64,
    pub is_ibd: bool,
    pub verification_progress: f64,
    /// Hex-encoded cumulative chain work (256-bit big-endian).
    pub chainwork_hex: String,

    // Difficulty-epoch anchor — cached header.time at floor(blocks/2016)*2016.
    // Refreshed only when the floor advances (≈ once per fortnight).
    pub epoch_start_height: Option<u32>,
    pub epoch_start_time: Option<u64>,

    pub peers: Vec<serde_json::Value>,
    pub mempool_size: u64,
    pub mempool_bytes: u64,
    pub mempool_min_fee: f64,
    pub connections: usize,

    // Steady-state extras
    pub block_stats_txs: Option<u64>,
    pub block_stats_total_fee: Option<u64>,
    pub block_stats_avg_fee_rate: Option<f64>,
    pub block_stats_size: Option<u64>,
    pub block_stats_weight: Option<u64>,

    pub fees: FeeSummary,
    pub utxo_count: Option<u64>,
    pub utxo_total_amount: Option<f64>,
    pub utxo_age_dist: Option<[u64; 8]>,
    /// `utxo_age_distribution.exact`: whether the four youngest age buckets
    /// are exact counts. `Some(false)` while the node is still building its
    /// per-height window; `None` from a node that predates the field.
    pub utxo_age_exact: Option<bool>,
    pub network_hash_ps: Option<f64>,
    pub tx_rate: Option<f64>,
    pub uptime_secs: Option<u64>,
    pub last_block_secs_ago: Option<u64>,
    pub mempool_size_dist: Option<Vec<VsizeBucket>>,

    // System resources
    pub rss_bytes: Option<u64>,
    pub thread_count: Option<u32>,
    pub cache_dirty: Option<u32>,
    pub cache_clean: Option<usize>,
    /// "clean" | "dirty" — from getsysteminfo.last_shutdown (PR #60).
    pub last_shutdown: Option<String>,

    // Reorg history (from getreorghistory)
    pub reorg_history: Vec<ReorgEntry>,

    // Active node warnings (from getwarnings)
    pub warnings: Vec<NodeWarning>,
    /// Per-id dismissal — keys that the operator has acknowledged for
    /// the current session. Cleared when the id clears server-side.
    pub dismissed_warnings: std::collections::HashSet<String>,

    // Mempool-pane data
    pub mempool_history: Vec<MempoolSnapshot>,
    /// False when the node started without a writable history log.
    pub mempool_history_available: bool,
    pub mempool_top: Vec<MempoolTopEntry>,
    pub selected_mempool_row: usize,
    /// `Some` while a filtering policy is loaded; `None` hides the panel.
    pub quarantine: Option<QuarantineView>,

    // Computed deltas
    pub blocks_per_sec: f64,
    pub headers_per_sec: f64,
    pub dl_blocks_per_sec: f64,
    pub eta_secs: Option<u64>,

    // History (last 60 samples ~ 90 seconds)
    pub bps_history: VecDeque<f64>,
    pub dl_history: VecDeque<f64>,

    // Per-peer block download rate (peer_id → blk/s)
    pub peer_dl_rates: HashMap<u64, f64>,

    // IBD block map
    pub ibd_bitmap: Option<IbdBitmap>,

    // Address-index backfill — None when no backfill cursor exists or
    // when the response shape couldn't be parsed.
    pub backfill: Option<BackfillProgress>,

    /// Silent-payment index status from `getsatdindexinfo`. `None` when the
    /// daemon has not reported a `silentpayments` object at all.
    pub sp_index: Option<SpIndexProgress>,
    /// OP_RETURN pruning or its restore, on a node that uses it.
    pub opreturn: Option<OpReturnProgress>,

    /// Listener and address-index status from `getserverstatus`. Drives
    /// the always-visible services row in the steady view.
    pub server_status: ServerStatus,

    // UI state
    pub mode: ViewMode,
    pub force_mode: Option<ViewMode>,
    pub selected_peer: usize,
    pub show_help: bool,
    pub show_reorgs: bool,

    /// Methods whose most recent poll returned an error, with the message.
    ///
    /// The steady-state batch used to discard these outright (`if let Ok(v)`
    /// with no else), so a panel whose RPC had been failing for weeks went on
    /// rendering the last value it ever got, with nothing on screen to say so.
    /// A monitoring tool showing stale data as though it were live is worse
    /// than one showing an error.
    pub rpc_failures: std::collections::BTreeMap<&'static str, String>,

    /// What the node publishes over NAP (`listnapattestations`).
    pub nap_publisher: crate::nap::Half<Vec<crate::nap::Published>>,
    /// The node's NAP report (`getnapreport`).
    pub nap_report: crate::nap::Half<crate::nap::Report>,
    /// Selected value row in the NAP view, over [`crate::nap::Report::value_rows`].
    pub selected_nap_row: usize,

    /// Each connected peer's behaviour from `getpeerbehavior`, by id.
    /// `None` until the node answers, and for good on a node that does not
    /// serve the method: every behaviour surface is hidden while `None`.
    pub peer_behavior: Option<crate::behavior::BehaviorMap>,
    /// `f`: the peers tables show only flagged peers.
    pub flagged_only: bool,
    /// The peer whose detail overlay is open (`Enter`), by id.
    pub peer_detail: Option<u64>,
    /// The network survey's aggregate from `getpeersurvey`. `None` while
    /// the survey is off, on a node that does not serve the method, and
    /// where the node refuses it: the Chain view's survey row is hidden
    /// while `None`.
    pub peer_survey: Option<crate::survey::Survey>,
    /// The network crawl's state and counts from `getcrawlinfo`. `None`
    /// while the crawl is off, on a node that does not serve the method,
    /// and where the node refuses it: the Chain view's crawl row is hidden
    /// while `None`.
    pub crawl: Option<crate::crawl::Crawl>,

    // Internal tracking
    prev_blocks: u32,
    prev_headers: u32,
    prev_total_downloaded: u64,
    prev_peer_blocks: HashMap<u64, u64>,
    pub connected: bool,
    pub last_poll: Option<std::time::Instant>,
    pub stale: bool,
    pub loaded: Loaded,
    /// Structured startup-progress response from `getstartupinfo`.
    /// `Some` while satd is in pre-RPC startup (opening DB, reindex, etc.);
    /// `None` once the full RPC server is up and `getblockchaininfo` succeeds.
    pub startup_status: Option<StartupStatus>,

    /// Connected daemon's version, parsed from `getnetworkinfo` subversion
    /// (e.g. `/satd:0.2.1/` → `0.2.1`). `None` until first fetched; never
    /// cleared on disconnect (a binary's version is static), so the last
    /// known value stays shown. Distinct from this TUI binary's own version.
    pub server_version: Option<String>,

    /// Last RPC failure observed by the poller. `Some` from the first
    /// failed batch until any RPC in a subsequent batch succeeds. The
    /// failure modal reads this to surface hard errors (auth, connect)
    /// prominently — without it the UI silently sits on "Connecting..."
    /// forever.
    pub last_failure: Option<RpcFailureRecord>,
}

/// Categorised RPC failure for modal display. Mirrors `rpc::RpcError`
/// but lives in state so the UI layer doesn't import rpc types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcFailure {
    /// The RPC cookie file itself can't be read (permission denied,
    /// missing, malformed). Distinct from `AuthFailed`: the credentials
    /// never even left the client, so the fix is on the cookie/filesystem
    /// side, not the password side.
    CookieUnreadable,
    AuthFailed,
    ConnectionFailed,
    Timeout,
    Other,
}

#[derive(Debug, Clone)]
pub struct RpcFailureRecord {
    pub kind: RpcFailure,
    pub message: String,
    pub first_seen: std::time::Instant,
}

/// Structured startup-progress response from `getstartupinfo`.
#[derive(Debug, Clone, Default)]
pub struct StartupStatus {
    pub phase: String,
    pub message: String,
    pub current: u64,
    pub total: u64,
    /// `Some(h)` when the active phase honors `-stopatheight`: reindex
    /// will halt cleanly at height `h` even if the on-disk block files
    /// extend past it (`total > stop_height`).
    pub stop_height: Option<u64>,
    /// Wall-clock seconds in the current phase. Daemon-computed, so it's
    /// correct on the first poll and survives a TUI restart.
    pub elapsed_secs: u64,
    /// Wall-clock seconds since startup began, across all phases.
    pub total_elapsed_secs: u64,
    /// Throughput over the daemon's recent sample window. Units match
    /// `current` (blocks for reindex, bytes for the download).
    pub rate: Option<f64>,
    /// Daemon-computed seconds remaining in the current phase (weight-aware
    /// for reindex, linear for the download). `None` until known.
    pub eta_secs: Option<u64>,
}

impl StartupStatus {
    pub fn from_json(v: &serde_json::Value) -> Self {
        Self {
            phase: v
                .get("phase")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string(),
            message: v
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string(),
            current: v.get("current").and_then(|n| n.as_u64()).unwrap_or(0),
            total: v.get("total").and_then(|n| n.as_u64()).unwrap_or(0),
            stop_height: v.get("stop_height").and_then(|n| n.as_u64()),
            elapsed_secs: v.get("elapsed_secs").and_then(|n| n.as_u64()).unwrap_or(0),
            total_elapsed_secs: v
                .get("total_elapsed_secs")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            rate: v.get("rate").and_then(|n| n.as_f64()),
            eta_secs: v.get("eta_secs").and_then(|n| n.as_u64()),
        }
    }

    /// Human-readable line: "Replaying blocks (phase 2/2) [reindex_connect]:
    /// 234567/945000 (24.8%)". Kept for tests / fallback callers; the
    /// rich panel renders its own layout.
    #[allow(dead_code)]
    pub fn render(&self) -> String {
        let phase_tag = if self.phase.is_empty() {
            String::new()
        } else {
            format!(" [{}]", self.phase)
        };
        if self.total > 0 {
            let pct = (self.current as f64 / self.total as f64) * 100.0;
            format!(
                "{}{}: {}/{} ({:.1}%)",
                self.message, phase_tag, self.current, self.total, pct
            )
        } else if !self.message.is_empty() {
            format!("{}{}", self.message, phase_tag)
        } else {
            "satd is starting...".to_string()
        }
    }
}

/// Compute log2 of a hex-encoded big-endian integer without materializing it.
/// Returns None for empty/all-zero input.
///
/// Strategy: locate the most-significant non-zero hex digit, take it plus the
/// next ~13 hex digits as a u64 mantissa, then add log2(mantissa) to the bit
/// offset of the consumed prefix. Accuracy is well within 0.001 bits.
pub fn chain_work_bits_from_hex(hex_str: &str) -> Option<f64> {
    let s = hex_str.trim_start_matches('0');
    if s.is_empty() {
        return None;
    }
    // Take up to 14 hex digits (56 bits) for the mantissa — fits in a u64
    // with headroom for the f64 conversion to keep all bits significant.
    let take = s.len().min(14);
    let mantissa_hex = &s[..take];
    let mantissa = u64::from_str_radix(mantissa_hex, 16).ok()?;
    if mantissa == 0 {
        return None;
    }
    // Total bits represented by `s` = (s.len() - 1) full nibbles after the
    // leading nibble + the bit-width of the leading nibble itself.
    // log2(value) = log2(mantissa) + 4 * (s.len() - take)
    let tail_nibbles = (s.len() - take) as f64;
    Some((mantissa as f64).log2() + 4.0 * tail_nibbles)
}

impl AppState {
    pub fn new() -> Self {
        Self {
            chain_name: String::new(),
            blocks: 0,
            headers: 0,
            network_height: 0,
            best_block_hash: String::new(),
            difficulty: 0.0,
            chain_time: 0,
            is_ibd: false,
            verification_progress: 0.0,
            chainwork_hex: String::new(),
            epoch_start_height: None,
            epoch_start_time: None,

            peers: Vec::new(),
            mempool_size: 0,
            mempool_bytes: 0,
            mempool_min_fee: 0.0,
            connections: 0,

            block_stats_txs: None,
            block_stats_total_fee: None,
            block_stats_avg_fee_rate: None,
            block_stats_size: None,
            block_stats_weight: None,

            fees: FeeSummary::default(),
            utxo_count: None,
            utxo_total_amount: None,
            utxo_age_dist: None,
            utxo_age_exact: None,
            network_hash_ps: None,
            tx_rate: None,
            uptime_secs: None,
            last_block_secs_ago: None,
            mempool_size_dist: None,

            rss_bytes: None,
            thread_count: None,
            cache_dirty: None,
            cache_clean: None,
            last_shutdown: None,

            reorg_history: Vec::new(),

            warnings: Vec::new(),
            dismissed_warnings: std::collections::HashSet::new(),

            mempool_history: Vec::new(),
            mempool_history_available: true,
            mempool_top: Vec::new(),
            quarantine: None,
            selected_mempool_row: 0,

            blocks_per_sec: 0.0,
            headers_per_sec: 0.0,
            dl_blocks_per_sec: 0.0,
            eta_secs: None,

            bps_history: VecDeque::with_capacity(HISTORY_CAP),
            dl_history: VecDeque::with_capacity(HISTORY_CAP),

            peer_dl_rates: HashMap::new(),

            ibd_bitmap: None,
            backfill: None,
            sp_index: None,
            opreturn: None,
            server_status: ServerStatus::default(),
            server_version: None,

            mode: ViewMode::Steady,
            force_mode: None,
            selected_peer: 0,
            show_help: false,
            show_reorgs: false,

            rpc_failures: std::collections::BTreeMap::new(),

            nap_publisher: crate::nap::Half::Unknown,
            nap_report: crate::nap::Half::Unknown,
            selected_nap_row: 0,
            peer_behavior: None,
            flagged_only: false,
            peer_detail: None,
            peer_survey: None,
            crawl: None,

            prev_blocks: 0,
            prev_headers: 0,
            prev_total_downloaded: 0,
            prev_peer_blocks: HashMap::new(),
            connected: false,
            last_poll: None,
            stale: false,
            loaded: Loaded::default(),
            startup_status: None,
            last_failure: None,
        }
    }

    /// Record an RPC failure observed by the poller. Re-recording the
    /// same kind keeps the original `first_seen` so the failure modal
    /// can display "failing for Ns".
    pub fn record_failure(&mut self, kind: RpcFailure, message: String) {
        match &mut self.last_failure {
            Some(rec) if rec.kind == kind => {
                rec.message = message;
            }
            _ => {
                self.last_failure = Some(RpcFailureRecord {
                    kind,
                    message,
                    first_seen: std::time::Instant::now(),
                });
            }
        }
    }

    /// Clear any tracked failure — called from `mark_poll` when an RPC
    /// succeeds, so the modal dismisses automatically the moment the
    /// connection recovers.
    pub fn clear_failure(&mut self) {
        self.last_failure = None;
    }

    /// Store the latest startup-progress snapshot. Elapsed / rate / ETA are
    /// daemon-computed and arrive inside `status`, so there's nothing to
    /// track client-side.
    pub fn update_startup(&mut self, status: StartupStatus) {
        self.startup_status = Some(status);
    }

    /// Clear startup tracking — called once the full RPC server replies.
    pub fn clear_startup(&mut self) {
        self.startup_status = None;
    }

    /// Update from getblockchaininfo response.
    pub fn update_chain_info(&mut self, v: &serde_json::Value) {
        self.loaded.chain_info = true;
        self.chain_name = v
            .get("chain")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();
        let new_blocks = v.get("blocks").and_then(|b| b.as_u64()).unwrap_or(0) as u32;
        let new_headers = v.get("headers").and_then(|h| h.as_u64()).unwrap_or(0) as u32;
        self.best_block_hash = v
            .get("bestblockhash")
            .and_then(|h| h.as_str())
            .unwrap_or("")
            .to_string();
        self.difficulty = v.get("difficulty").and_then(|d| d.as_f64()).unwrap_or(0.0);
        self.chain_time = v.get("time").and_then(|t| t.as_u64()).unwrap_or(0);
        self.is_ibd = v
            .get("initialblockdownload")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        self.verification_progress = v
            .get("verificationprogress")
            .and_then(|p| p.as_f64())
            .unwrap_or(0.0);
        self.opreturn = OpReturnProgress::from_json(v);
        if let Some(s) = v.get("chainwork").and_then(|c| c.as_str()) {
            self.chainwork_hex = s.to_string();
        }

        // Compute deltas
        if let Some(last) = self.last_poll {
            let dt = last.elapsed().as_secs_f64();
            if dt > 0.1 {
                let raw_bps = (new_blocks.saturating_sub(self.prev_blocks)) as f64 / dt;
                let raw_hps = (new_headers.saturating_sub(self.prev_headers)) as f64 / dt;

                // EMA smoothing (alpha=0.2)
                self.blocks_per_sec = 0.2 * raw_bps + 0.8 * self.blocks_per_sec;
                self.headers_per_sec = 0.2 * raw_hps + 0.8 * self.headers_per_sec;

                // History
                self.bps_history.push_back(self.blocks_per_sec);
                if self.bps_history.len() > HISTORY_CAP {
                    self.bps_history.pop_front();
                }

                // ETA — only set here as a fallback when server-side ETA is
                // not available (non-IBD path or stale IBD progress data).
                // During active IBD, update_ibd_progress() provides a
                // weight-aware ETA from the daemon.
                if self.ibd_bitmap.is_none() {
                    let target = self.network_height.max(new_headers);
                    if self.blocks_per_sec > 0.01 && target > new_blocks {
                        self.eta_secs =
                            Some(((target - new_blocks) as f64 / self.blocks_per_sec) as u64);
                    } else {
                        self.eta_secs = None;
                    }
                }
            }
        }

        self.prev_blocks = new_blocks;
        self.prev_headers = new_headers;
        self.blocks = new_blocks;
        self.headers = new_headers;

        // Compute last_block_secs_ago
        if self.chain_time > 0 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.last_block_secs_ago = Some(now.saturating_sub(self.chain_time));
        }

        // Auto-detect mode
        if self.force_mode.is_none() {
            self.mode = if self.is_ibd {
                ViewMode::Ibd
            } else {
                ViewMode::Steady
            };
        }
    }

    /// Update from getpeerinfo response.
    pub fn update_peers(&mut self, v: &serde_json::Value) {
        self.loaded.peers = true;
        if let Some(arr) = v.as_array() {
            // Track max peer height (true network chain tip)
            let max_height = arr
                .iter()
                .filter_map(|p| p.get("startingheight").and_then(|h| h.as_u64()))
                .max()
                .unwrap_or(0) as u32;
            if max_height > self.network_height {
                self.network_height = max_height;
            }

            self.peers = arr.clone();
            self.clamp_peer_selection();
        }
    }

    /// Update from getmempoolinfo response.
    pub fn update_mempool_info(&mut self, v: &serde_json::Value) {
        self.loaded.mempool = true;
        self.mempool_size = v.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
        self.mempool_bytes = v.get("bytes").and_then(|b| b.as_u64()).unwrap_or(0);
        self.mempool_min_fee = v
            .get("mempoolminfee")
            .and_then(|f| f.as_f64())
            .unwrap_or(0.0);
    }

    /// Update from getconnectioncount response.
    pub fn update_connections(&mut self, v: &serde_json::Value) {
        self.connections = v.as_u64().unwrap_or(0) as usize;
    }

    /// Update from getibdprogress response.
    pub fn update_ibd_progress(&mut self, v: &serde_json::Value) {
        self.loaded.ibd_progress = true;
        self.ibd_bitmap = IbdBitmap::from_json(v);

        if let Some(ref bm) = self.ibd_bitmap {
            if let Some(last) = self.last_poll {
                let dt = last.elapsed().as_secs_f64();
                if dt > 0.1 {
                    // Connect rate (blocks connected / sec)
                    let cursor = bm.connect_cursor;
                    if cursor > self.prev_blocks {
                        let raw_bps = (cursor - self.prev_blocks) as f64 / dt;
                        self.blocks_per_sec = 0.2 * raw_bps + 0.8 * self.blocks_per_sec;
                        self.bps_history.push_back(self.blocks_per_sec);
                        if self.bps_history.len() > HISTORY_CAP {
                            self.bps_history.pop_front();
                        }
                    }

                    // Download rate (blocks downloaded / sec) from total peer blocks_received
                    let total_dl: u64 = bm.peer_stats.iter().map(|s| s.blocks_received).sum();
                    if self.prev_total_downloaded > 0 {
                        let raw_dl =
                            total_dl.saturating_sub(self.prev_total_downloaded) as f64 / dt;
                        self.dl_blocks_per_sec = 0.2 * raw_dl + 0.8 * self.dl_blocks_per_sec;
                        self.dl_history.push_back(self.dl_blocks_per_sec);
                        if self.dl_history.len() > HISTORY_CAP {
                            self.dl_history.pop_front();
                        }
                    }
                    self.prev_total_downloaded = total_dl;

                    // Per-peer download rates (blk/s)
                    for ps in &bm.peer_stats {
                        let prev = self.prev_peer_blocks.get(&ps.peer_id).copied().unwrap_or(0);
                        if prev > 0 {
                            let raw = ps.blocks_received.saturating_sub(prev) as f64 / dt;
                            let old = self.peer_dl_rates.get(&ps.peer_id).copied().unwrap_or(0.0);
                            self.peer_dl_rates.insert(ps.peer_id, 0.3 * raw + 0.7 * old);
                        }
                        self.prev_peer_blocks.insert(ps.peer_id, ps.blocks_received);
                    }
                }
            }

            // Update block count from cursor (more current than getblockchaininfo)
            let cursor = bm.connect_cursor;
            if cursor > self.blocks {
                self.prev_blocks = cursor;
                self.blocks = cursor;
            }

            // ETA from server-side weight-aware estimator (computed in the
            // daemon's connect loop, exposed via getibdprogress RPC).
            // This accounts for the ~50x cost variation across Bitcoin's
            // history, producing a stable, converging ETA.
            if let Some(eta) = v.get("eta_secs").and_then(|e| e.as_u64()) {
                self.eta_secs = if eta > 0 { Some(eta) } else { None };
            }
        }
    }

    /// Update from getblockstats response.
    pub fn update_block_stats(&mut self, v: &serde_json::Value) {
        self.loaded.block_stats = true;
        self.block_stats_txs = v.get("txs").and_then(|t| t.as_u64());
        self.block_stats_total_fee = v.get("totalfee").and_then(|t| t.as_u64());
        self.block_stats_avg_fee_rate = v.get("avgfeerate").and_then(|f| f.as_f64());
        self.block_stats_size = v.get("total_size").and_then(|s| s.as_u64());
        self.block_stats_weight = v.get("total_weight").and_then(|w| w.as_u64());
    }

    /// Update from estimatefees response (PR #65/#67).
    /// Response shape: { targets: { "1": {feerate, confidence}, "3": ..., "6": ... },
    ///                   economy_feerate, mode, ... }
    /// `feerate` is already in sat/vB when `sat_per_vb: true` or BTC/kvB otherwise.
    /// Map targets onto 4-tier mempool.space labels:
    ///   High = target 1, Medium = target 3, Low = target 6, None = economy.
    pub fn update_fee_estimates(&mut self, v: &serde_json::Value) {
        self.loaded.fee_estimates = true;
        let sat_per_vb = v
            .get("sat_per_vb")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);

        let parse_rate = |raw: &serde_json::Value| -> Option<f64> {
            // Values may be strings (new default units=btc path annotates them)
            // or numbers. Accept either.
            let n = raw
                .as_f64()
                .or_else(|| raw.as_str().and_then(|s| s.parse().ok()))?;
            if sat_per_vb {
                Some(n)
            } else {
                // BTC/kvB → sat/vB
                Some(n * 100_000.0)
            }
        };

        let targets = v.get("targets").and_then(|t| t.as_object());
        let tier = |key: &str| -> (Option<f64>, Option<String>) {
            let obj = targets.and_then(|m| m.get(key)).and_then(|o| o.as_object());
            let feerate = obj.and_then(|o| o.get("feerate")).and_then(parse_rate);
            let conf = obj
                .and_then(|o| o.get("confidence"))
                .and_then(|c| c.as_str())
                .map(|s| s.to_string());
            (feerate, conf)
        };

        let (high, high_conf) = tier("1");
        let (medium, _) = tier("3");
        let (low, _) = tier("6");
        let none = v.get("economy_feerate").and_then(parse_rate);

        let high_median = v.get(crate::rpc::HIGH_MEDIAN_KEY).and_then(parse_rate);

        self.fees = FeeSummary {
            high,
            high_median,
            medium,
            low,
            none,
            confidence: high_conf,
            mode: v
                .get("mode")
                .and_then(|m| m.as_str())
                .map(|s| s.to_string()),
        };
    }

    /// Update from gettxoutsetinfo response.
    pub fn update_utxo_info(&mut self, v: &serde_json::Value) {
        self.loaded.utxo = true;
        self.utxo_count = v.get("txouts").and_then(|t| t.as_u64());
        self.utxo_total_amount = v.get("total_amount").and_then(|a| a.as_f64());
        self.utxo_age_dist = v
            .get("utxo_age_distribution")
            .and_then(|d| d.get("counts"))
            .and_then(|c| c.as_array())
            .and_then(|arr| {
                if arr.len() == 8 {
                    let mut dist = [0u64; 8];
                    for (i, v) in arr.iter().enumerate() {
                        dist[i] = v.as_u64().unwrap_or(0);
                    }
                    Some(dist)
                } else {
                    None
                }
            });
        self.utxo_age_exact = v
            .get("utxo_age_distribution")
            .and_then(|d| d.get("exact"))
            .and_then(|e| e.as_bool());
    }

    /// Update from getmininginfo response.
    pub fn update_mining_info(&mut self, v: &serde_json::Value) {
        self.loaded.mining = true;
        self.network_hash_ps = v.get("networkhashps").and_then(|h| h.as_f64());
    }

    /// Update from getchaintxstats response.
    pub fn update_chain_tx_stats(&mut self, v: &serde_json::Value) {
        self.loaded.tx_stats = true;
        self.tx_rate = v.get("txrate").and_then(|r| r.as_f64());
    }

    /// Update from uptime response.
    pub fn update_uptime(&mut self, v: &serde_json::Value) {
        self.loaded.uptime = true;
        self.uptime_secs = v.as_u64();
    }

    /// Update from `getsatdindexinfo` response.
    pub fn update_index_info(&mut self, v: &serde_json::Value) {
        self.backfill = BackfillProgress::from_json(v);
        self.sp_index = SpIndexProgress::from_json(v);
    }

    /// Update from `getserverstatus` response.
    pub fn update_server_status(&mut self, v: &serde_json::Value) {
        self.server_status = ServerStatus::from_json(v);
    }

    /// Update the connected daemon's version from a `getnetworkinfo` response.
    /// `subversion` is `/satd:0.2.1/`; we keep the bit after the first colon.
    /// Only set on a successful parse — never cleared — so the last known
    /// version stays shown across transient RPC failures.
    pub fn update_server_version(&mut self, v: &serde_json::Value) {
        if let Some(sub) = v.get("subversion").and_then(|s| s.as_str())
            && let Some((_, ver)) = sub.trim_matches('/').split_once(':')
            && !ver.is_empty()
        {
            self.server_version = Some(ver.to_string());
        }
    }

    /// Header version tag: the connected daemon's version alongside this TUI
    /// binary's own version. Shows `srv v?` until the daemon version is known.
    /// The two can legitimately differ (a TUI talking to an older/newer node).
    pub fn version_line(&self) -> String {
        let srv = self.server_version.as_deref().unwrap_or("?");
        format!(" srv v{} · tui v{} ", srv, env!("SATD_VERSION"))
    }

    /// Update the mempool size distribution + top-N from a `getmempoolsummary`
    /// response.
    ///
    /// The node does the bucketing and the sort; this reads the result. The
    /// previous version pulled every mempool entry via `getrawmempool verbose`
    /// and did both here, which meant transferring tens of MiB to render a
    /// sparkline and fifty rows.
    pub fn update_mempool_dist(&mut self, v: &serde_json::Value) {
        self.loaded.mempool_dist = true;

        if let Some(buckets) = v.get("vsize_histogram").and_then(|h| h.as_array()) {
            self.mempool_size_dist = Some(
                buckets
                    .iter()
                    .map(|b| VsizeBucket {
                        min_vsize: b.get("min_vsize").and_then(|x| x.as_u64()).unwrap_or(0),
                        // Absent or null both mean the open-ended top bucket.
                        max_vsize: b.get("max_vsize").and_then(|x| x.as_u64()),
                        count: b.get("count").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
                    })
                    .collect(),
            );
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Already ordered by ancestor feerate, descending, and already cut to
        // the requested row count — that ordering is part of the method's
        // contract, so re-sorting here would only hide a node-side break.
        self.mempool_top = v
            .get("top")
            .and_then(|t| t.as_array())
            .map(|rows| {
                rows.iter()
                    .filter_map(|e| {
                        let ancestor_fees = e.get("ancestorfees")?.as_u64()?;
                        let ancestor_size = e.get("ancestorsize")?.as_u64().unwrap_or(0);
                        Some(MempoolTopEntry {
                            txid: e.get("txid")?.as_str()?.to_string(),
                            vsize: e.get("vsize")?.as_u64().unwrap_or(0),
                            ancestor_feerate: if ancestor_size > 0 {
                                ancestor_fees as f64 / ancestor_size as f64
                            } else {
                                0.0
                            },
                            ancestor_count: e
                                .get("ancestorcount")
                                .and_then(|c| c.as_u64())
                                .unwrap_or(1) as u32,
                            descendant_count: e
                                .get("descendantcount")
                                .and_then(|c| c.as_u64())
                                .unwrap_or(1) as u32,
                            age_secs: e
                                .get("time")
                                .and_then(|t| t.as_u64())
                                .map(|t| now.saturating_sub(t))
                                .unwrap_or(0),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        if self.selected_mempool_row >= self.mempool_top.len() {
            self.selected_mempool_row = self.mempool_top.len().saturating_sub(1);
        }
    }

    /// Update from `getpolicyinfo`. `{"loaded": false}` clears the view, so
    /// the panel disappears when the operator removes the ruleset.
    pub fn update_policy_info(&mut self, v: &serde_json::Value) {
        if !v.get("loaded").and_then(|l| l.as_bool()).unwrap_or(false) {
            self.quarantine = None;
            return;
        }
        let u = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        let q = v.get("quarantine").cloned().unwrap_or_default();
        let rules = v
            .get("rules")
            .and_then(|r| r.as_array())
            .map(|rules| {
                rules
                    .iter()
                    .filter(|r| r.get("action").and_then(|a| a.as_str()) == Some("quarantine"))
                    .filter_map(|r| Some((r.get("name")?.as_str()?.to_string(), u(r, "matched"))))
                    .collect()
            })
            .unwrap_or_default();
        // The held rollup comes from a separate call; keep the last one
        // rather than blanking the table for a tick on every refresh.
        let held = self.quarantine.take().and_then(|old| old.held);
        self.quarantine = Some(QuarantineView {
            version: u(v, "version"),
            rules_count: u(v, "rules_count"),
            fuel_exhausted: u(v, "fuel_exhausted"),
            relay_withholding: relay_withholding_rules(v),
            count: u(&q, "count"),
            bytes: u(&q, "bytes"),
            budget_bytes: u(&q, "budget_bytes"),
            rules,
            held,
        });
    }

    /// Update from `getquarantineinfo`. Ignored while no policy is loaded:
    /// `getpolicyinfo` decides whether the panel exists.
    pub fn update_quarantine_info(&mut self, v: &serde_json::Value) {
        let Some(view) = self.quarantine.as_mut() else {
            return;
        };
        let u = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        let per_rule = v
            .get("rules")
            .and_then(|r| r.as_object())
            .map(|rules| {
                rules
                    .iter()
                    .map(|(name, s)| QuarantineRuleStat {
                        name: name.clone(),
                        count: u(s, "count"),
                        bytes: u(s, "bytes"),
                        min_fee_rate: u(s, "min_fee_rate"),
                        max_fee_rate: u(s, "max_fee_rate"),
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Both calls report the class totals; the later reading wins.
        view.count = u(v, "count");
        view.bytes = u(v, "bytes");
        view.budget_bytes = u(v, "budget_bytes");
        view.held = Some(QuarantineHeld {
            confirmed_anyway: u(v, "confirmed_anyway"),
            foregone_fees_sat: u(v, "foregone_fees_sat"),
            per_rule,
        });
    }

    /// Update from getmempoolhistory: { since_secs, available, snapshots: [...] }.
    pub fn update_mempool_history(&mut self, v: &serde_json::Value) {
        self.mempool_history_available = v
            .get("available")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        let Some(snaps) = v.get("snapshots").and_then(|a| a.as_array()) else {
            return;
        };
        let mut out: Vec<MempoolSnapshot> = snaps
            .iter()
            .filter_map(|s| {
                let histogram: Vec<HistogramBucket> = s
                    .get("histogram")
                    .and_then(|h| h.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|b| {
                                Some(HistogramBucket {
                                    feerate_sat_per_kvb: b.get("feerate_sat_per_kvb")?.as_u64()?,
                                    weight: b.get("weight")?.as_u64()?,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Some(MempoolSnapshot {
                    ts_unix_secs: s.get("ts_unix_secs")?.as_u64()?,
                    size: s.get("size")?.as_u64()?,
                    bytes: s.get("bytes")?.as_u64()?,
                    min_fee_rate_sat_per_kvb: s.get("min_fee_rate_sat_per_kvb")?.as_u64()?,
                    max_fee_rate_sat_per_kvb: s.get("max_fee_rate_sat_per_kvb")?.as_u64()?,
                    histogram,
                })
            })
            .collect();
        // Oldest-first for sparkline left-to-right.
        out.sort_by_key(|s| s.ts_unix_secs);
        self.mempool_history = out;
    }

    /// Most recent snapshot delta (net tx and byte flow since previous snapshot).
    /// Returns (delta_tx, delta_bytes, interval_secs).
    pub fn latest_mempool_delta(&self) -> Option<(i64, i64, u64)> {
        let n = self.mempool_history.len();
        if n < 2 {
            return None;
        }
        let cur = &self.mempool_history[n - 1];
        let prev = &self.mempool_history[n - 2];
        Some((
            cur.size as i64 - prev.size as i64,
            cur.bytes as i64 - prev.bytes as i64,
            cur.ts_unix_secs.saturating_sub(prev.ts_unix_secs),
        ))
    }

    /// Update from getsysteminfo response.
    pub fn update_system_info(&mut self, v: &serde_json::Value) {
        self.loaded.system = true;
        self.rss_bytes = v.get("rss_bytes").and_then(|r| r.as_u64());
        self.thread_count = v.get("threads").and_then(|t| t.as_u64()).map(|t| t as u32);
        self.cache_dirty = v
            .get("cache_dirty")
            .and_then(|c| c.as_u64())
            .map(|c| c as u32);
        self.cache_clean = v
            .get("cache_clean")
            .and_then(|c| c.as_u64())
            .map(|c| c as usize);
        self.last_shutdown = v
            .get("last_shutdown")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());
    }

    /// Update from getreorghistory response: { since_secs, records: [ReorgRecord, ...] }.
    pub fn update_reorg_history(&mut self, v: &serde_json::Value) {
        let Some(records) = v.get("records").and_then(|r| r.as_array()) else {
            return;
        };
        self.reorg_history = records
            .iter()
            .filter_map(|r| {
                Some(ReorgEntry {
                    ts_unix_secs: r.get("ts_unix_secs")?.as_u64()?,
                    depth: r.get("depth")?.as_u64()? as u32,
                    fork_height: r.get("fork_height")?.as_u64()? as u32,
                    old_tip: r.get("old_tip")?.as_str()?.to_string(),
                    new_tip: r.get("new_tip")?.as_str()?.to_string(),
                    disconnected_len: r
                        .get("disconnected")
                        .and_then(|a| a.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0),
                    reconnected_len: r
                        .get("reconnected")
                        .and_then(|a| a.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0),
                })
            })
            .collect();
        // Most-recent first for display.
        self.reorg_history
            .sort_by(|a, b| b.ts_unix_secs.cmp(&a.ts_unix_secs));
    }

    /// Cache the difficulty-epoch start anchor (height + header.time).
    /// Caller must have already verified `epoch_height % 2016 == 0`.
    pub fn update_epoch_anchor(&mut self, epoch_height: u32, header: &serde_json::Value) {
        if let Some(t) = header.get("time").and_then(|t| t.as_u64()) {
            self.epoch_start_height = Some(epoch_height);
            self.epoch_start_time = Some(t);
        }
    }

    // ---- Chain & Issuance derivations (pure math) ----

    /// Block subsidy in sats at the current tip (50 BTC halved every 210k).
    /// Saturates to 0 after the 33rd halving.
    pub fn subsidy_sats(&self) -> u64 {
        let halvings = self.blocks / 210_000;
        if halvings >= 64 {
            return 0;
        }
        50_0000_0000u64 >> halvings
    }

    /// Subsidy expected at `tip + 1` — same table, accounting for the case
    /// where the next block is the first of a new halving epoch.
    pub fn next_subsidy_sats(&self) -> u64 {
        let halvings = (self.blocks + 1) / 210_000;
        if halvings >= 64 {
            return 0;
        }
        50_0000_0000u64 >> halvings
    }

    /// Halving epoch index for the current tip (0 = pre-first-halving).
    pub fn subsidy_epoch(&self) -> u32 {
        self.blocks / 210_000
    }

    /// Blocks until the next halving (≥ 1 except in the last epoch).
    pub fn blocks_to_halving(&self) -> u32 {
        210_000 - (self.blocks % 210_000)
    }

    /// Blocks until the next difficulty retarget.
    pub fn blocks_to_retarget(&self) -> u32 {
        2016 - (self.blocks % 2016)
    }

    /// Blocks elapsed in the current difficulty epoch (0..2016).
    pub fn blocks_in_epoch(&self) -> u32 {
        self.blocks % 2016
    }

    /// Average seconds per block within the current difficulty epoch.
    /// Returns None if we don't yet have an anchor or have only just rolled
    /// into a new epoch.
    pub fn epoch_avg_block_secs(&self) -> Option<f64> {
        let start = self.epoch_start_time?;
        let elapsed_blocks = self.blocks_in_epoch();
        if elapsed_blocks == 0 || self.chain_time <= start {
            return None;
        }
        Some((self.chain_time - start) as f64 / elapsed_blocks as f64)
    }

    /// Estimated %-change at next retarget, clamped to ±300%.
    /// Negative = difficulty drops (blocks slower than 10m), positive = up.
    pub fn retarget_change_pct(&self) -> Option<f64> {
        let avg = self.epoch_avg_block_secs()?;
        if avg <= 0.0 {
            return None;
        }
        // Bitcoin Core retargets so the *next* epoch averages 600s/block.
        // %change = 600/avg - 1 (positive when blocks were fast).
        let raw = (600.0 / avg - 1.0) * 100.0;
        Some(raw.clamp(-300.0, 300.0))
    }

    /// Cumulative chain work expressed as bits (≈ log2 of the integer).
    /// Computed in log domain so the 256-bit value never materializes.
    pub fn chain_work_bits(&self) -> Option<f64> {
        chain_work_bits_from_hex(&self.chainwork_hex)
    }

    /// Seconds an attacker at the current network hashrate would need to
    /// reproduce the entire chain work. `chainwork / hashrate`.
    pub fn chain_rewrite_secs(&self) -> Option<f64> {
        let bits = self.chain_work_bits()?;
        let hps = self.network_hash_ps?;
        if hps <= 0.0 {
            return None;
        }
        // 2^bits / hps  =  2^(bits - log2(hps))
        let log_hps = hps.log2();
        Some(2.0_f64.powf(bits - log_hps))
    }

    /// Total issued supply as fraction of 21M (0.0..1.0). Requires UTXO snapshot.
    pub fn supply_pct_issued(&self) -> Option<f64> {
        Some(self.utxo_total_amount? / 21_000_000.0)
    }

    /// Realized annual inflation: subsidy_at_tip × blocks_per_year / supply.
    /// `blocks_per_year` ≈ 144 × 365.25 = 52596.
    pub fn realized_annual_inflation(&self) -> Option<f64> {
        let supply_btc = self.utxo_total_amount?;
        if supply_btc <= 0.0 {
            return None;
        }
        let annual_btc = (self.subsidy_sats() as f64 / 1e8) * 52596.0;
        Some(annual_btc / supply_btc)
    }

    /// Forward annual inflation: subsidy *after* the next halving, applied
    /// against the supply that will exist at that point. Useful as a
    /// "post-halving" preview.
    pub fn forward_annual_inflation(&self) -> Option<f64> {
        let supply_btc = self.utxo_total_amount?;
        if supply_btc <= 0.0 {
            return None;
        }
        let next_halvings = self.subsidy_epoch() + 1;
        if next_halvings >= 64 {
            return Some(0.0);
        }
        let next_subsidy_btc = (50_0000_0000u64 >> next_halvings) as f64 / 1e8;
        // Supply at next halving = current + remaining_subsidy_in_this_epoch.
        let blocks_left = self.blocks_to_halving() as f64;
        let remaining_btc = (self.subsidy_sats() as f64 / 1e8) * blocks_left;
        let supply_at_next = supply_btc + remaining_btc;
        if supply_at_next <= 0.0 {
            return None;
        }
        Some(next_subsidy_btc * 52596.0 / supply_at_next)
    }

    /// Top-N peer subver strings with counts. The `(N+1)`th bucket aggregates
    /// the long tail under "other". Empty subvers are dropped.
    pub fn subver_distribution(&self, top_n: usize) -> Vec<(String, usize)> {
        if self.peers.is_empty() || top_n == 0 {
            return vec![];
        }
        let mut counts: HashMap<String, usize> = HashMap::new();
        for p in &self.peers {
            if let Some(s) = p.get("subver").and_then(|s| s.as_str())
                && !s.is_empty()
            {
                *counts.entry(s.to_string()).or_default() += 1;
            }
        }
        let mut sorted: Vec<(String, usize)> = counts.into_iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        if sorted.len() <= top_n {
            return sorted;
        }
        let (head, tail) = sorted.split_at(top_n);
        let other_total: usize = tail.iter().map(|(_, c)| *c).sum();
        let mut out = head.to_vec();
        if other_total > 0 {
            out.push(("other".to_string(), other_total));
        }
        out
    }

    /// True if we have a healthy, live, steady-state connection.
    pub fn is_healthy(&self) -> bool {
        self.connected && !self.stale && !self.is_ibd
    }

    /// Update from getwarnings: { warnings: [{id,severity,message,...}, ...] }.
    pub fn update_warnings(&mut self, v: &serde_json::Value) {
        let Some(arr) = v.get("warnings").and_then(|a| a.as_array()) else {
            return;
        };
        let parsed: Vec<NodeWarning> = arr
            .iter()
            .filter_map(|w| {
                let severity = match w.get("severity")?.as_str()? {
                    "error" => WarningSeverity::Error,
                    "warn" => WarningSeverity::Warn,
                    _ => return None,
                };
                Some(NodeWarning {
                    id: w.get("id")?.as_str()?.to_string(),
                    severity,
                    message: w.get("message")?.as_str()?.to_string(),
                    first_seen_unix_secs: w.get("first_seen_unix_secs")?.as_u64()?,
                    last_seen_unix_secs: w.get("last_seen_unix_secs")?.as_u64()?,
                    count: w.get("count")?.as_u64()?,
                })
            })
            .collect();
        // Drop dismissals for IDs that no longer appear — once the node
        // clears a warning and it reappears, the operator should see it
        // again.
        let active_ids: std::collections::HashSet<String> =
            parsed.iter().map(|w| w.id.clone()).collect();
        self.dismissed_warnings.retain(|id| active_ids.contains(id));
        self.warnings = parsed;
    }

    /// Warnings the operator hasn't dismissed yet.
    pub fn visible_warnings(&self) -> Vec<&NodeWarning> {
        self.warnings
            .iter()
            .filter(|w| !self.dismissed_warnings.contains(&w.id))
            .collect()
    }

    /// Dismiss all currently-visible warnings for this session.
    pub fn dismiss_visible_warnings(&mut self) {
        for w in &self.warnings {
            self.dismissed_warnings.insert(w.id.clone());
        }
    }

    /// Best known target height: max of headers and peer-reported network height.
    pub fn sync_target(&self) -> u32 {
        self.network_height.max(self.headers)
    }

    /// Mark poll timestamp.
    pub fn mark_poll(&mut self) {
        self.last_poll = Some(std::time::Instant::now());
        self.connected = true;
        self.stale = false;
    }

    /// Toggle force mode.
    pub fn toggle_mode(&mut self, mode: ViewMode) {
        if self.force_mode == Some(mode) {
            self.force_mode = None;
            self.mode = if self.is_ibd {
                ViewMode::Ibd
            } else {
                ViewMode::Steady
            };
        } else {
            self.force_mode = Some(mode);
            self.mode = mode;
        }
    }

    /// Apply one poll of `getpeerbehavior`. A node that does not serve the
    /// method hides every behaviour surface, and its filter and overlay go
    /// with them; any other failure keeps the last answer and is shown in
    /// the title bar like any other method's.
    pub fn update_peer_behavior(&mut self, poll: crate::behavior::Poll) {
        use crate::behavior::Poll;
        match poll {
            Poll::Answered(map) => {
                self.rpc_failures.remove("getpeerbehavior");
                self.peer_behavior = Some(map);
            }
            Poll::NotServed => {
                self.rpc_failures.remove("getpeerbehavior");
                self.peer_behavior = None;
                self.flagged_only = false;
                self.peer_detail = None;
            }
            Poll::Failed(msg) => {
                self.rpc_failures.insert("getpeerbehavior", msg);
            }
        }
        self.clamp_peer_selection();
    }

    /// Apply one poll of `getpeersurvey`. Off, not served or refused hides
    /// the survey row without a failure; any other failure keeps the last
    /// answer and is shown in the title bar like any other method's.
    pub fn update_peer_survey(&mut self, poll: crate::survey::Poll) {
        use crate::survey::Poll;
        match poll {
            Poll::On(s) => {
                self.rpc_failures.remove("getpeersurvey");
                self.peer_survey = Some(*s);
            }
            Poll::Hidden => {
                self.rpc_failures.remove("getpeersurvey");
                self.peer_survey = None;
            }
            Poll::Failed(msg) => {
                self.rpc_failures.insert("getpeersurvey", msg);
            }
        }
    }

    /// Apply one poll of `getcrawlinfo`, as [`Self::update_peer_survey`]
    /// applies `getpeersurvey`'s.
    pub fn update_crawl(&mut self, poll: crate::crawl::Poll) {
        use crate::crawl::Poll;
        match poll {
            Poll::On(c) => {
                self.rpc_failures.remove("getcrawlinfo");
                self.crawl = Some(*c);
            }
            Poll::Hidden => {
                self.rpc_failures.remove("getcrawlinfo");
                self.crawl = None;
            }
            Poll::Failed(msg) => {
                self.rpc_failures.insert("getcrawlinfo", msg);
            }
        }
    }

    /// A peer's behaviour, while the node serves it.
    pub fn behavior_for(&self, id: u64) -> Option<&crate::behavior::PeerBehavior> {
        self.peer_behavior.as_ref()?.get(&id)
    }

    /// Whether the flag filter is in force: on, and the node serves
    /// behaviour data.
    pub fn flag_filter_active(&self) -> bool {
        self.flagged_only && self.peer_behavior.is_some()
    }

    /// The rows of the peers tables: every peer, or with the `f` filter on
    /// only the flagged ones.
    pub fn visible_peers(&self) -> Vec<&serde_json::Value> {
        if !self.flag_filter_active() {
            return self.peers.iter().collect();
        }
        self.peers
            .iter()
            .filter(|p| {
                let id = p.get("id").and_then(|i| i.as_u64());
                id.and_then(|id| self.behavior_for(id))
                    .is_some_and(|b| b.is_flagged())
            })
            .collect()
    }

    fn clamp_peer_selection(&mut self) {
        let n = self.visible_peers().len();
        if self.selected_peer >= n {
            self.selected_peer = n.saturating_sub(1);
        }
    }

    /// Move the highlighted peer row by one.
    pub fn move_peer_selection(&mut self, delta: isize) {
        let n = self.visible_peers().len();
        let next = self.selected_peer.saturating_add_signed(delta);
        if next < n {
            self.selected_peer = next;
        }
    }

    /// Whether a peers table is on screen: the node is answering and the
    /// active view has one.
    fn peers_view(&self) -> bool {
        self.connected && matches!(self.active_mode(), ViewMode::Ibd | ViewMode::Steady)
    }

    /// `f`: toggle the flagged-peers filter. Does nothing without behaviour
    /// data or outside the views with a peers table.
    pub fn toggle_flag_filter(&mut self) {
        if self.peer_behavior.is_none() || !self.peers_view() {
            return;
        }
        self.flagged_only = !self.flagged_only;
        self.selected_peer = 0;
    }

    /// `Enter`: open the detail overlay on the highlighted peer. Does
    /// nothing without behaviour data or outside the views with a peers
    /// table.
    pub fn open_peer_detail(&mut self) {
        if self.peer_behavior.is_none() || !self.peers_view() {
            return;
        }
        self.peer_detail = self
            .visible_peers()
            .get(self.selected_peer)
            .and_then(|p| p.get("id"))
            .and_then(|i| i.as_u64());
    }

    /// The peer detail overlay to draw: open, and with a peers table on
    /// screen. A node that stops serving behaviour data closes it
    /// ([`Self::update_peer_behavior`]).
    pub fn shown_peer_detail(&self) -> Option<u64> {
        if self.peers_view() {
            self.peer_detail
        } else {
            None
        }
    }

    /// Active view mode (respects force override).
    pub fn active_mode(&self) -> ViewMode {
        self.force_mode.unwrap_or(self.mode)
    }

    /// Record the outcome of one polled RPC: an error is remembered against
    /// the method name, a success clears whatever was remembered.
    pub fn record_rpc_result<T, E: std::fmt::Display>(
        &mut self,
        method: &'static str,
        res: &Result<T, E>,
    ) {
        match res {
            Ok(_) => {
                self.rpc_failures.remove(method);
            }
            Err(e) => {
                self.rpc_failures.insert(method, e.to_string());
            }
        }
    }

    /// Apply one `listnapattestations` poll.
    pub fn update_nap_publisher(&mut self, poll: crate::nap::Poll<Vec<crate::nap::Published>>) {
        Self::apply_nap(
            &mut self.rpc_failures,
            "listnapattestations",
            &mut self.nap_publisher,
            poll,
        );
        self.leave_nap_view_if_off();
    }

    /// Apply one `getnapreport` poll.
    pub fn update_nap_report(&mut self, poll: crate::nap::Poll<crate::nap::Report>) {
        Self::apply_nap(
            &mut self.rpc_failures,
            "getnapreport",
            &mut self.nap_report,
            poll,
        );
        let rows = match &self.nap_report {
            crate::nap::Half::On(r) => r.value_rows().len(),
            _ => 0,
        };
        self.selected_nap_row = self.selected_nap_row.min(rows.saturating_sub(1));
        self.leave_nap_view_if_off();
    }

    /// A half that is off is not failing: only other errors are recorded,
    /// and those leave the half as it was.
    fn apply_nap<T>(
        failures: &mut std::collections::BTreeMap<&'static str, String>,
        method: &'static str,
        half: &mut crate::nap::Half<T>,
        poll: crate::nap::Poll<T>,
    ) {
        match poll {
            crate::nap::Poll::On(t) => {
                failures.remove(method);
                *half = crate::nap::Half::On(t);
            }
            crate::nap::Poll::Off => {
                failures.remove(method);
                *half = crate::nap::Half::Off;
            }
            crate::nap::Poll::Failed(e) => {
                failures.insert(method, e);
            }
            crate::nap::Poll::Unanswered => {}
        }
    }

    /// Whether the NAP view is offered: the node has `nap=1`,
    /// `napaggregator=1`, or both.
    pub fn nap_available(&self) -> bool {
        self.nap_publisher.is_on() || self.nap_report.is_on()
    }

    /// Key `5`: toggle the NAP view, which is offered only while the node
    /// has NAP on. Otherwise the key does nothing.
    pub fn press_nap_key(&mut self) {
        if self.nap_available() {
            self.toggle_mode(ViewMode::Nap);
        }
    }

    /// A node restarted with NAP off takes the view away from under a
    /// forced key 5; fall back to automatic.
    fn leave_nap_view_if_off(&mut self) {
        use crate::nap::Half::Off;
        if self.force_mode == Some(ViewMode::Nap)
            && matches!(self.nap_publisher, Off)
            && matches!(self.nap_report, Off)
        {
            self.toggle_mode(ViewMode::Nap);
        }
    }

    /// Move the NAP view's value selection by `delta` rows.
    pub fn move_nap_selection(&mut self, delta: isize) {
        let crate::nap::Half::On(r) = &self.nap_report else {
            return;
        };
        let last = r.value_rows().len().saturating_sub(1);
        self.selected_nap_row = self.selected_nap_row.saturating_add_signed(delta).min(last);
    }

    /// One-line summary of currently-failing methods for the title bar, or
    /// `None` when everything answered.
    pub fn rpc_failure_line(&self) -> Option<String> {
        if self.rpc_failures.is_empty() {
            return None;
        }
        let names: Vec<&str> = self.rpc_failures.keys().copied().collect();
        Some(format!(" rpc failing: {} ", names.join(", ")))
    }

    /// Check if data is stale (>5s since last poll).
    pub fn check_stale(&mut self) {
        if let Some(last) = self.last_poll {
            self.stale = last.elapsed().as_secs() > 5;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn update_then_clear_startup() {
        let mut st = AppState::new();
        st.update_startup(StartupStatus {
            phase: "reindex_connect".into(),
            message: "replay".into(),
            current: 100,
            total: 1000,
            ..Default::default()
        });
        assert!(st.startup_status.is_some());
        st.clear_startup();
        assert!(st.startup_status.is_none());
    }

    #[test]
    fn startup_status_parses_stop_height_when_present() {
        let v = json!({
            "phase": "reindex_chainstate",
            "status": "Replaying UTXO set",
            "current": 12_345,
            "total": 945_000,
            "stop_height": 840_000,
        });
        let s = StartupStatus::from_json(&v);
        assert_eq!(s.stop_height, Some(840_000));
        assert_eq!(s.total, 945_000);
    }

    #[test]
    fn startup_status_parses_daemon_timing_fields() {
        // Elapsed / rate / ETA are now daemon-computed and arrive in the
        // RPC payload; the TUI just deserializes them.
        let v = json!({
            "phase": "reindex_connect",
            "status": "Replaying blocks",
            "current": 234_567,
            "total": 945_000,
            "elapsed_secs": 1_234,
            "total_elapsed_secs": 1_300,
            "rate": 1850.5,
            "eta_secs": 4_200,
        });
        let s = StartupStatus::from_json(&v);
        assert_eq!(s.elapsed_secs, 1_234);
        assert_eq!(s.total_elapsed_secs, 1_300);
        assert_eq!(s.rate, Some(1850.5));
        assert_eq!(s.eta_secs, Some(4_200));
    }

    #[test]
    fn startup_status_timing_fields_default_when_absent() {
        let v = json!({
            "phase": "opening_db",
            "status": "Opening database...",
            "current": 0,
            "total": 0,
        });
        let s = StartupStatus::from_json(&v);
        assert_eq!(s.elapsed_secs, 0);
        assert_eq!(s.total_elapsed_secs, 0);
        assert_eq!(s.rate, None);
        assert_eq!(s.eta_secs, None);
    }

    #[test]
    fn startup_status_omits_stop_height_when_absent_or_null() {
        let v_absent = json!({
            "phase": "reindex_chainstate",
            "status": "Replaying UTXO set",
            "current": 1,
            "total": 100,
        });
        assert_eq!(StartupStatus::from_json(&v_absent).stop_height, None);

        let v_null = json!({
            "phase": "reindex_chainstate",
            "status": "Replaying UTXO set",
            "current": 1,
            "total": 100,
            "stop_height": serde_json::Value::Null,
        });
        assert_eq!(StartupStatus::from_json(&v_null).stop_height, None);
    }

    #[test]
    fn record_failure_then_clear() {
        let mut st = AppState::new();
        assert!(st.last_failure.is_none());

        st.record_failure(RpcFailure::AuthFailed, "401".into());
        let rec = st.last_failure.as_ref().expect("recorded");
        assert_eq!(rec.kind, RpcFailure::AuthFailed);
        assert_eq!(rec.message, "401");
        let first_seen = rec.first_seen;

        // Re-recording the same kind preserves first_seen so the
        // modal can show a stable "failing for Ns" duration.
        st.record_failure(RpcFailure::AuthFailed, "still 401".into());
        let rec = st.last_failure.as_ref().unwrap();
        assert_eq!(rec.first_seen, first_seen);
        assert_eq!(rec.message, "still 401");

        // Recording a different kind resets first_seen.
        st.record_failure(RpcFailure::ConnectionFailed, "econnrefused".into());
        let rec = st.last_failure.as_ref().unwrap();
        assert_eq!(rec.kind, RpcFailure::ConnectionFailed);
        assert!(rec.first_seen >= first_seen);

        st.clear_failure();
        assert!(st.last_failure.is_none());
    }

    #[test]
    fn update_fee_estimates_btc_units() {
        // Default-unit (btc) response: feerate is BTC/kvB as a float.
        let v = json!({
            "targets": {
                "1": {"feerate": 0.00025, "confidence": "high"},
                "3": {"feerate": 0.00018, "confidence": "medium"},
                "6": {"feerate": 0.00010, "confidence": "low"},
            },
            "economy_feerate": 0.00001,
            "mode": "blend",
            "fallback": false,
        });
        let mut st = AppState::new();
        st.update_fee_estimates(&v);
        // BTC/kvB → sat/vB = value * 100_000
        assert_eq!(st.fees.high, Some(25.0));
        assert_eq!(st.fees.medium, Some(18.0));
        assert_eq!(st.fees.low, Some(10.0));
        assert_eq!(st.fees.none, Some(1.0));
        assert_eq!(st.fees.confidence.as_deref(), Some("high"));
        assert_eq!(st.fees.mode.as_deref(), Some("blend"));
        assert!(st.loaded.fee_estimates);
    }

    #[test]
    fn update_fee_estimates_reads_the_median_beside_the_default() {
        let mut v = json!({
            "targets": { "1": {"feerate": 0.00005016, "confidence": "high"} },
            "economy_feerate": 0.0000012,
            "mode": "blend",
        });
        v[crate::rpc::HIGH_MEDIAN_KEY] = json!(0.00006);
        let mut st = AppState::new();
        st.update_fee_estimates(&v);
        assert_eq!(st.fees.high.map(|r| (r * 100.0).round()), Some(502.0));
        assert_eq!(st.fees.high_median, Some(6.0));
        assert_eq!(st.fees.high_text(), "5.0 / 6.0");
        // Without it, the default alone.
        let mut st = AppState::new();
        st.update_fee_estimates(&json!({"targets": {"1": {"feerate": 0.00005}}}));
        assert_eq!(st.fees.high_median, None);
        assert_eq!(st.fees.high_text(), "5.0");
        assert_eq!(FeeSummary::default().high_text(), "-");
    }

    #[test]
    fn update_fee_estimates_sat_per_vb_units() {
        // --rpcdefaultunits=sats path: feerate is a string integer and
        // sat_per_vb: true is present.
        let v = json!({
            "targets": {
                "1": {"feerate": "25", "confidence": "high"},
                "3": {"feerate": "18", "confidence": "medium"},
                "6": {"feerate": "10", "confidence": "low"},
            },
            "economy_feerate": "1",
            "mode": "mempool",
            "fallback": false,
            "sat_per_vb": true,
        });
        let mut st = AppState::new();
        st.update_fee_estimates(&v);
        assert_eq!(st.fees.high, Some(25.0));
        assert_eq!(st.fees.none, Some(1.0));
        assert_eq!(st.fees.mode.as_deref(), Some("mempool"));
    }

    #[test]
    fn update_fee_estimates_missing_targets_leave_tier_none() {
        // Node returns only a subset of targets (e.g., historical mode miss).
        let v = json!({
            "targets": { "1": {"feerate": 0.00025, "confidence": "medium"} },
            "economy_feerate": 0.00001,
            "mode": "historical",
        });
        let mut st = AppState::new();
        st.update_fee_estimates(&v);
        assert_eq!(st.fees.high, Some(25.0));
        assert_eq!(st.fees.medium, None);
        assert_eq!(st.fees.low, None);
        assert_eq!(st.fees.none, Some(1.0));
    }

    #[test]
    fn update_reorg_history_shape_and_sort() {
        let v = json!({
            "since_secs": 86400,
            "records": [
                {
                    "ts_unix_secs": 1_700_000_000,
                    "depth": 1,
                    "fork_height": 100,
                    "old_tip": "aa",
                    "new_tip": "bb",
                    "disconnected": ["aa"],
                    "reconnected": ["bb"],
                },
                {
                    "ts_unix_secs": 1_700_001_000,
                    "depth": 3,
                    "fork_height": 200,
                    "old_tip": "cc",
                    "new_tip": "dd",
                    "disconnected": ["cc","c2","c3"],
                    "reconnected": ["dd","d2"],
                },
            ],
        });
        let mut st = AppState::new();
        st.update_reorg_history(&v);
        // Most-recent first.
        assert_eq!(st.reorg_history.len(), 2);
        assert_eq!(st.reorg_history[0].depth, 3);
        assert_eq!(st.reorg_history[0].disconnected_len, 3);
        assert_eq!(st.reorg_history[0].reconnected_len, 2);
        assert_eq!(st.reorg_history[1].depth, 1);
    }

    #[test]
    fn update_system_info_last_shutdown() {
        let v = json!({
            "pid": 1,
            "rss_bytes": 1_000,
            "threads": 4,
            "cache_dirty": 0,
            "cache_clean": 0,
            "last_shutdown": "dirty",
        });
        let mut st = AppState::new();
        st.update_system_info(&v);
        assert_eq!(st.last_shutdown.as_deref(), Some("dirty"));
    }

    #[test]
    fn update_mempool_history_parses_and_orders() {
        let v = json!({
            "since_secs": 2400,
            "available": true,
            "snapshots": [
                {
                    "ts_unix_secs": 1_700_000_020,
                    "size": 120,
                    "bytes": 50_000,
                    "min_fee_rate_sat_per_kvb": 1_000,
                    "max_fee_rate_sat_per_kvb": 50_000,
                    "histogram": [
                        {"feerate_sat_per_kvb": 2_000, "weight": 4_000},
                        {"feerate_sat_per_kvb": 10_000, "weight": 2_000},
                    ],
                },
                {
                    "ts_unix_secs": 1_700_000_010,
                    "size": 100,
                    "bytes": 40_000,
                    "min_fee_rate_sat_per_kvb": 1_000,
                    "max_fee_rate_sat_per_kvb": 40_000,
                    "histogram": [],
                },
            ],
        });
        let mut st = AppState::new();
        st.update_mempool_history(&v);
        assert!(st.mempool_history_available);
        assert_eq!(st.mempool_history.len(), 2);
        // Oldest-first after sort so sparkline reads left→right chronologically.
        assert_eq!(st.mempool_history[0].ts_unix_secs, 1_700_000_010);
        assert_eq!(st.mempool_history[1].ts_unix_secs, 1_700_000_020);
        assert_eq!(st.mempool_history[1].histogram.len(), 2);
    }

    #[test]
    fn update_mempool_history_available_false() {
        let v = json!({
            "since_secs": 2400,
            "available": false,
            "snapshots": [],
        });
        let mut st = AppState::new();
        st.update_mempool_history(&v);
        assert!(!st.mempool_history_available);
        assert!(st.mempool_history.is_empty());
    }

    #[test]
    fn latest_mempool_delta_tracks_consecutive_snapshots() {
        let mut st = AppState::new();
        assert!(st.latest_mempool_delta().is_none());
        let v = json!({
            "since_secs": 20,
            "available": true,
            "snapshots": [
                {"ts_unix_secs": 100, "size": 10, "bytes": 5_000,
                 "min_fee_rate_sat_per_kvb": 1_000, "max_fee_rate_sat_per_kvb": 5_000,
                 "histogram": []},
                {"ts_unix_secs": 110, "size": 15, "bytes": 7_500,
                 "min_fee_rate_sat_per_kvb": 1_000, "max_fee_rate_sat_per_kvb": 5_000,
                 "histogram": []},
            ],
        });
        st.update_mempool_history(&v);
        let (dtx, dbytes, secs) = st.latest_mempool_delta().expect("delta");
        assert_eq!(dtx, 5);
        assert_eq!(dbytes, 2_500);
        assert_eq!(secs, 10);
    }

    #[test]
    fn update_mempool_dist_reads_the_summary_shape() {
        // Rows arrive already ordered by the node; this asserts they are read
        // in that order and the derived feerate is right, not that the TUI
        // re-sorts them.
        let v = json!({
            "size": 3,
            "bytes": 750,
            "vsize_histogram": [
                {"min_vsize": 0, "max_vsize": 100, "count": 0},
                {"min_vsize": 100, "max_vsize": 250, "count": 1},
                {"min_vsize": 250, "max_vsize": 500, "count": 2},
                {"min_vsize": 500, "max_vsize": null, "count": 0},
            ],
            "top": [
                {"txid": "highest", "vsize": 250, "ancestorfees": 100_000, "ancestorsize": 250,
                 "ancestorcount": 1, "descendantcount": 1, "time": 1_700_000_000},
                {"txid": "cpfp_child", "vsize": 300, "ancestorfees": 50_000, "ancestorsize": 500,
                 "ancestorcount": 2, "descendantcount": 1, "time": 1_700_000_000},
                {"txid": "lowest", "vsize": 200, "ancestorfees": 2_000, "ancestorsize": 200,
                 "ancestorcount": 1, "descendantcount": 1, "time": 1_700_000_000},
            ],
        });
        let mut st = AppState::new();
        st.update_mempool_dist(&v);

        assert_eq!(st.mempool_top.len(), 3);
        // 100_000/250 = 400 sat/vB, 50_000/500 = 100, 2_000/200 = 10.
        assert_eq!(st.mempool_top[0].txid, "highest");
        assert_eq!(st.mempool_top[1].txid, "cpfp_child");
        assert_eq!(st.mempool_top[2].txid, "lowest");
        assert_eq!(st.mempool_top[0].ancestor_feerate, 400.0);
        assert_eq!(st.mempool_top[1].ancestor_feerate, 100.0);
        assert_eq!(st.mempool_top[2].ancestor_count, 1);
        assert!(st.mempool_top[0].age_secs > 0);

        // Bucket edges come from the response, including the open-ended top.
        let dist = st.mempool_size_dist.expect("histogram");
        assert_eq!(dist.len(), 4);
        assert_eq!(dist[1].min_vsize, 100);
        assert_eq!(dist[1].max_vsize, Some(250));
        assert_eq!(dist[1].count, 1);
        assert_eq!(dist[3].max_vsize, None, "top bucket stays open-ended");
    }

    #[test]
    fn update_utxo_info_reads_the_exact_flag_and_tolerates_its_absence() {
        let counts = json!([
            391947, 0, 997122, 2014141, 9811843, 10483379, 70283989, 71216488
        ]);
        let mut st = AppState::new();
        st.update_utxo_info(&json!({
            "txouts": 165_198_909u64,
            "utxo_age_distribution": {"counts": counts, "exact": false},
        }));
        assert_eq!(st.utxo_age_exact, Some(false));
        assert_eq!(st.utxo_age_dist.unwrap()[7], 71_216_488);

        st.update_utxo_info(&json!({
            "utxo_age_distribution": {"counts": counts, "exact": true},
        }));
        assert_eq!(st.utxo_age_exact, Some(true));

        // A node that predates the field: no marker either way, and the
        // counts still read.
        st.update_utxo_info(&json!({"utxo_age_distribution": {"counts": counts}}));
        assert_eq!(st.utxo_age_exact, None);
        assert!(st.utxo_age_dist.is_some());
    }

    #[test]
    fn update_mempool_dist_survives_a_truncated_response() {
        // A row missing the fields the feerate is derived from is dropped
        // rather than rendered as a zero-feerate entry that looks real.
        let v = json!({
            "vsize_histogram": [],
            "top": [
                {"txid": "no_ancestor_fields", "vsize": 200, "time": 1_700_000_000},
                {"txid": "good", "vsize": 200, "ancestorfees": 2_000, "ancestorsize": 200,
                 "ancestorcount": 1, "descendantcount": 1, "time": 1_700_000_000},
            ],
        });
        let mut st = AppState::new();
        st.update_mempool_dist(&v);
        assert_eq!(st.mempool_top.len(), 1);
        assert_eq!(st.mempool_top[0].txid, "good");
    }

    fn policy_info(loaded_rules: serde_json::Value) -> serde_json::Value {
        json!({
            "loaded": true,
            "version": 1,
            "rules_count": 3,
            "fuel_exhausted": 2,
            "rules": loaded_rules,
            "quarantine": {"count": 5, "bytes": 1_500, "budget_bytes": 300_000_000},
            "danger": {"relay_withholding": 3, "findings": [
                {"rule": "bulk", "withholds_relay": true},
                {"rule": "bulk", "withholds_relay": true},
                {"rule": "mine-only", "withholds_relay": false},
            ]},
        })
    }

    #[test]
    fn policy_info_drives_whether_the_quarantine_view_exists() {
        let mut st = AppState::new();
        st.update_policy_info(&json!({"loaded": false, "evaluations": 0}));
        assert!(st.quarantine.is_none(), "no ruleset, no panel");

        st.update_policy_info(&policy_info(json!([
            {"name": "bulk", "action": "quarantine", "matched": 7, "scope": {"relay": true, "template": true}},
            {"name": "friends", "action": "allow", "matched": 3},
        ])));
        let q = st
            .quarantine
            .as_ref()
            .expect("a loaded ruleset shows the panel");
        assert_eq!((q.version, q.rules_count, q.fuel_exhausted), (1, 3, 2));
        assert_eq!((q.count, q.bytes, q.budget_bytes), (5, 1_500, 300_000_000));
        assert_eq!(
            q.relay_withholding, 1,
            "one rule matching two shapes is one rule"
        );
        assert_eq!(
            q.rules,
            vec![("bulk".to_string(), 7)],
            "allow rules hold nothing and are left out"
        );
        assert!(q.held.is_none());

        // Removing the ruleset takes the panel away again.
        st.update_policy_info(&json!({"loaded": false}));
        assert!(st.quarantine.is_none());
    }

    #[test]
    fn quarantine_info_is_ignored_without_a_policy_and_survives_a_policy_refresh() {
        let held = json!({
            "count": 6, "bytes": 2_000, "budget_bytes": 300_000_000,
            "confirmed_anyway": 4, "foregone_fees_sat": 12_345,
            "rules": {"bulk": {"count": 6, "bytes": 2_000, "min_fee_rate": 1_000, "max_fee_rate": 25_500}},
        });
        let mut st = AppState::new();
        st.update_quarantine_info(&held);
        assert!(
            st.quarantine.is_none(),
            "getpolicyinfo, not the rollup, creates the panel"
        );

        st.update_policy_info(&policy_info(
            json!([{"name": "bulk", "action": "quarantine", "matched": 7}]),
        ));
        st.update_quarantine_info(&held);
        let q = st.quarantine.as_ref().unwrap();
        assert_eq!(
            (q.count, q.bytes),
            (6, 2_000),
            "the later reading of the totals wins"
        );
        let h = q.held.as_ref().unwrap();
        assert_eq!((h.confirmed_anyway, h.foregone_fees_sat), (4, 12_345));
        assert_eq!(h.per_rule[0].max_fee_rate, 25_500);

        // The next policy poll keeps the rollup rather than blanking the
        // table until the rollup's own poll lands.
        st.update_policy_info(&policy_info(
            json!([{"name": "bulk", "action": "quarantine", "matched": 8}]),
        ));
        assert!(st.quarantine.as_ref().unwrap().held.is_some());
    }

    #[test]
    fn rule_rows_join_counters_with_holdings_and_keep_unknown_names() {
        let mut st = AppState::new();
        st.update_policy_info(&policy_info(json!([
            {"name": "idle", "action": "quarantine", "matched": 0},
            {"name": "busy", "action": "quarantine", "matched": 50},
            {"name": "small", "action": "quarantine", "matched": 9},
        ])));
        st.update_quarantine_info(&json!({
            "count": 4, "bytes": 1_100,
            "rules": {
                "busy": {"count": 2, "bytes": 800, "min_fee_rate": 1_000, "max_fee_rate": 2_000},
                "small": {"count": 1, "bytes": 100, "min_fee_rate": 3_000, "max_fee_rate": 3_000},
                "(infectious: quarantined ancestor)":
                    {"count": 1, "bytes": 200, "min_fee_rate": 5_000, "max_fee_rate": 5_000},
            },
        }));
        let rows = st.quarantine.as_ref().unwrap().rule_rows();
        let order: Vec<&str> = rows.iter().map(|r| r.stat.name.as_str()).collect();
        assert_eq!(
            order,
            [
                "busy",
                "(infectious: quarantined ancestor)",
                "small",
                "idle"
            ],
            "largest holding first; a rule holding nothing still gets a row",
        );
        assert_eq!(rows[0].matched, Some(50));
        assert_eq!(
            rows[1].matched, None,
            "not a rule in the ruleset, so no counter"
        );
        assert_eq!(rows[3].stat.count, 0);
        assert_eq!(rows[3].matched, Some(0));
    }

    #[test]
    fn update_warnings_parses_severity_and_fields() {
        let v = json!({
            "warnings": [
                {
                    "id": "connect.persistent_failure",
                    "severity": "error",
                    "message": "block 945989 won't connect",
                    "first_seen_unix_secs": 100,
                    "last_seen_unix_secs": 200,
                    "count": 5,
                    "context": {"height": 945989},
                },
                {
                    "id": "storage.flush_slow",
                    "severity": "warn",
                    "message": "flush took 8s",
                    "first_seen_unix_secs": 150,
                    "last_seen_unix_secs": 150,
                    "count": 1,
                    "context": {},
                },
            ],
        });
        let mut st = AppState::new();
        st.update_warnings(&v);
        assert_eq!(st.warnings.len(), 2);
        assert_eq!(st.warnings[0].id, "connect.persistent_failure");
        assert_eq!(st.warnings[0].severity, WarningSeverity::Error);
        assert_eq!(st.warnings[0].count, 5);
        assert_eq!(st.warnings[1].severity, WarningSeverity::Warn);
    }

    #[test]
    fn dismissed_warnings_hidden_until_cleared_or_new() {
        let v = json!({
            "warnings": [{
                "id": "a", "severity": "error", "message": "m",
                "first_seen_unix_secs": 1, "last_seen_unix_secs": 1, "count": 1,
            }],
        });
        let mut st = AppState::new();
        st.update_warnings(&v);
        assert_eq!(st.visible_warnings().len(), 1);

        // Operator acknowledges.
        st.dismiss_visible_warnings();
        assert_eq!(st.visible_warnings().len(), 0);
        assert!(st.dismissed_warnings.contains("a"));

        // Server clears the warning — dismissal also clears so next
        // occurrence of `a` is visible again.
        st.update_warnings(&json!({"warnings": []}));
        assert!(!st.dismissed_warnings.contains("a"));

        // `a` reappears.
        st.update_warnings(&v);
        assert_eq!(st.visible_warnings().len(), 1);
    }

    // ---- Chain & Issuance derivations ----

    #[test]
    fn subsidy_at_known_heights() {
        let mut st = AppState::new();
        st.blocks = 0;
        assert_eq!(st.subsidy_sats(), 50_0000_0000);
        st.blocks = 209_999;
        assert_eq!(st.subsidy_sats(), 50_0000_0000);
        st.blocks = 210_000;
        assert_eq!(st.subsidy_sats(), 25_0000_0000);
        st.blocks = 419_999;
        assert_eq!(st.subsidy_sats(), 25_0000_0000);
        st.blocks = 840_000;
        assert_eq!(st.subsidy_sats(), 3_1250_0000); // 3.125 BTC
        st.blocks = 945_000;
        assert_eq!(st.subsidy_sats(), 3_1250_0000);
    }

    #[test]
    fn next_subsidy_handles_halving_boundary() {
        let mut st = AppState::new();
        st.blocks = 209_999;
        // Tip at 209_999 is still 50; the *next* block (210_000) is the first of epoch 1.
        assert_eq!(st.subsidy_sats(), 50_0000_0000);
        assert_eq!(st.next_subsidy_sats(), 25_0000_0000);
    }

    #[test]
    fn blocks_to_halving_and_retarget() {
        let mut st = AppState::new();
        st.blocks = 0;
        assert_eq!(st.blocks_to_halving(), 210_000);
        assert_eq!(st.blocks_to_retarget(), 2016);

        st.blocks = 209_999;
        assert_eq!(st.blocks_to_halving(), 1);
        st.blocks = 210_000;
        assert_eq!(st.blocks_to_halving(), 210_000);

        st.blocks = 2015;
        assert_eq!(st.blocks_to_retarget(), 1);
        st.blocks = 2016;
        assert_eq!(st.blocks_to_retarget(), 2016);
    }

    #[test]
    fn epoch_avg_block_secs_requires_anchor() {
        let mut st = AppState::new();
        st.blocks = 1_500;
        st.chain_time = 1_700_006_000;
        // No anchor yet.
        assert_eq!(st.epoch_avg_block_secs(), None);
        st.epoch_start_height = Some(0);
        st.epoch_start_time = Some(1_700_000_000);
        // 6000s over 1500 blocks → 4.0s/blk avg.
        let avg = st.epoch_avg_block_secs().expect("avg");
        assert!((avg - 4.0).abs() < 1e-6, "avg = {}", avg);
    }

    #[test]
    fn epoch_avg_returns_none_at_boundary() {
        let mut st = AppState::new();
        st.blocks = 4032; // exact 2016 boundary → blocks_in_epoch == 0
        st.chain_time = 1_700_006_000;
        st.epoch_start_height = Some(4032);
        st.epoch_start_time = Some(1_700_006_000);
        assert_eq!(st.epoch_avg_block_secs(), None);
    }

    #[test]
    fn retarget_change_pct_clamps_extremes() {
        let mut st = AppState::new();
        st.blocks = 1; // fresh epoch, 1 block in
        st.chain_time = 1_700_000_001;
        st.epoch_start_height = Some(0);
        st.epoch_start_time = Some(1_700_000_000);
        // 1s avg → would be huge speedup; clamped to +300%.
        let pct = st.retarget_change_pct().expect("pct");
        assert!((pct - 300.0).abs() < 1e-6, "got {}", pct);

        // 60_000s/blk → very slow → 600/60000 - 1 = -0.99 = -99%.
        // The slow side naturally bounds at -100%, so the clamp never fires
        // in that direction; verify the analytical value rather than the clamp.
        st.chain_time = 1_700_000_000 + 60_000;
        let pct2 = st.retarget_change_pct().expect("pct2");
        assert!((pct2 - (-99.0)).abs() < 0.001, "got {}", pct2);
    }

    #[test]
    fn retarget_change_pct_normal_range() {
        let mut st = AppState::new();
        st.blocks = 1008; // mid-epoch
        st.chain_time = 1_700_000_000 + 1008 * 540; // 9m blocks → faster
        st.epoch_start_height = Some(0);
        st.epoch_start_time = Some(1_700_000_000);
        // avg = 540s → 600/540 - 1 ≈ +11.11%
        let pct = st.retarget_change_pct().expect("pct");
        assert!((pct - 11.111111).abs() < 0.01, "got {}", pct);
    }

    #[test]
    fn chain_work_bits_from_known_hex() {
        // 2^20 = 0x100000 → 20 bits exactly.
        let v = chain_work_bits_from_hex(
            "0000000000000000000000000000000000000000000000000000000000100000",
        )
        .expect("bits");
        assert!((v - 20.0).abs() < 1e-6, "got {}", v);

        // 2^256 - 1 max chainwork ≈ 256 bits.
        let max = chain_work_bits_from_hex(&"f".repeat(64)).expect("bits");
        assert!((max - 256.0).abs() < 0.01, "got {}", max);

        // Empty / all-zero hex → None.
        assert_eq!(chain_work_bits_from_hex(""), None);
        assert_eq!(chain_work_bits_from_hex(&"0".repeat(64)), None);
    }

    #[test]
    fn chain_rewrite_secs_known_inputs() {
        let mut st = AppState::new();
        // chainwork = 2^60, hashrate = 2^30 H/s → rewrite = 2^30 sec.
        st.chainwork_hex = format!("{:0>64}", "1000000000000000"); // 2^60
        st.network_hash_ps = Some((1u64 << 30) as f64);
        let secs = st.chain_rewrite_secs().expect("secs");
        let expected = (1u64 << 30) as f64;
        assert!(
            (secs / expected - 1.0).abs() < 1e-3,
            "got {} expected {}",
            secs,
            expected
        );
    }

    #[test]
    fn supply_pct_and_inflation() {
        let mut st = AppState::new();
        st.blocks = 945_000;
        st.utxo_total_amount = Some(19_712_500.0);
        let pct = st.supply_pct_issued().expect("pct");
        assert!((pct - 0.93869).abs() < 0.001, "got {}", pct);

        // Subsidy at 945k = 3.125 BTC; annual = 3.125 * 52596 ≈ 164_362.5 BTC.
        // realized ≈ 164_362.5 / 19_712_500 ≈ 0.00834 (0.834%).
        let realized = st.realized_annual_inflation().expect("realized");
        assert!((realized - 0.00834).abs() < 0.001, "got {}", realized);

        // Forward: next-epoch subsidy = 1.5625, supply at next ≈ supply + 3.125 * (210000 - 945000%210000).
        let forward = st.forward_annual_inflation().expect("forward");
        assert!(
            forward < realized,
            "forward {} should be < realized {}",
            forward,
            realized
        );
        assert!(forward > 0.0);
    }

    #[test]
    fn subver_distribution_top_n_with_other_bucket() {
        let mut st = AppState::new();
        st.peers = vec![
            json!({"subver": "/Satoshi:25.0.0/"}),
            json!({"subver": "/Satoshi:25.0.0/"}),
            json!({"subver": "/Satoshi:25.0.0/"}),
            json!({"subver": "/Satoshi:24.0.1/"}),
            json!({"subver": "/Satoshi:24.0.1/"}),
            json!({"subver": "/knots:24.1.0/"}),
            json!({"subver": "/btcd:0.23.0/"}),
            json!({"subver": "/SuchPeer:1.0/"}),
        ];
        let dist = st.subver_distribution(2);
        // Top-2 keeps Satoshi:25 (3) and Satoshi:24 (2); other bucket folds knots+btcd+SuchPeer (3).
        assert_eq!(dist.len(), 3);
        assert_eq!(dist[0].0, "/Satoshi:25.0.0/");
        assert_eq!(dist[0].1, 3);
        assert_eq!(dist[1].0, "/Satoshi:24.0.1/");
        assert_eq!(dist[1].1, 2);
        assert_eq!(dist[2].0, "other");
        assert_eq!(dist[2].1, 3);

        // Empty subver dropped.
        st.peers.push(json!({"subver": ""}));
        let dist2 = st.subver_distribution(10);
        let total: usize = dist2.iter().map(|(_, c)| c).sum();
        assert_eq!(total, 8); // unchanged — empty was filtered out
    }

    /// A steady-state view with four peers from `getpeerinfo` and their
    /// behaviour (ids 3 F, 7 C, 9 ST, 11 none).
    fn behaviour_state() -> AppState {
        let mut st = AppState::new();
        st.connected = true;
        st.force_mode = Some(ViewMode::Steady);
        st.peers = [3, 7, 9, 11]
            .iter()
            .map(|id| json!({"id": id, "subver": "/Satoshi:27.0.0/", "transport_protocol_type": "v2"}))
            .collect();
        st.update_peer_behavior(crate::behavior::classify(Ok(
            crate::behavior::tests::reply(),
        )));
        st
    }

    fn mnf() -> crate::behavior::Poll {
        crate::behavior::classify(Err(crate::rpc::RpcError::Rpc {
            code: crate::rpc::JSONRPC_METHOD_NOT_FOUND,
            message: "Method not found".into(),
        }))
    }

    fn visible_ids(st: &AppState) -> Vec<u64> {
        st.visible_peers()
            .iter()
            .filter_map(|p| p["id"].as_u64())
            .collect()
    }

    #[test]
    fn flag_filter_shows_only_flagged_peers() {
        let mut st = behaviour_state();
        assert_eq!(visible_ids(&st), [3, 7, 9, 11]);
        st.selected_peer = 3;
        st.toggle_flag_filter();
        assert!(st.flag_filter_active());
        assert_eq!(visible_ids(&st), [3, 7, 9], "peer 11 has no flag");
        assert_eq!(st.selected_peer, 0, "the selection restarts at the top");
        st.move_peer_selection(1);
        st.move_peer_selection(1);
        st.move_peer_selection(1);
        assert_eq!(
            st.selected_peer, 2,
            "the selection stays inside the filtered rows"
        );
        st.toggle_flag_filter();
        assert_eq!(visible_ids(&st), [3, 7, 9, 11]);

        // Outside the peers views `f` does nothing.
        st.force_mode = Some(ViewMode::Mempool);
        st.toggle_flag_filter();
        assert!(!st.flagged_only);
    }

    #[test]
    fn enter_opens_the_detail_of_the_highlighted_peer() {
        let mut st = behaviour_state();
        st.toggle_flag_filter();
        st.move_peer_selection(1);
        st.open_peer_detail();
        assert_eq!(
            st.shown_peer_detail(),
            Some(7),
            "the second flagged row is peer 7"
        );
        // Another view hides it; coming back shows it again.
        st.force_mode = Some(ViewMode::Chain);
        assert_eq!(st.shown_peer_detail(), None);
        st.force_mode = Some(ViewMode::Steady);
        assert_eq!(st.shown_peer_detail(), Some(7));

        // While the node is unreachable no peers table is drawn: the
        // overlay is not shown (so `q` quits), and `Enter` and `f` do
        // nothing. It comes back with the connection.
        st.connected = false;
        assert_eq!(st.shown_peer_detail(), None);
        st.peer_detail = None;
        st.open_peer_detail();
        st.toggle_flag_filter();
        assert_eq!(st.peer_detail, None);
        assert!(st.flagged_only, "the filter set before is untouched");
        st.connected = true;
        st.open_peer_detail();
        assert!(st.shown_peer_detail().is_some());
    }

    /// A node without `getpeerbehavior` answers "method not found": the
    /// filter, the overlay and every behaviour surface go, and nothing is
    /// recorded as failing. Any other failure keeps the last answer.
    #[test]
    fn method_not_found_hides_peer_behaviour() {
        let mut st = behaviour_state();
        st.toggle_flag_filter();
        st.open_peer_detail();
        assert!(st.shown_peer_detail().is_some());

        st.update_peer_behavior(crate::behavior::Poll::Failed("timed out".into()));
        assert!(
            st.peer_behavior.is_some(),
            "a failure keeps the last answer"
        );
        assert!(st.rpc_failures.contains_key("getpeerbehavior"));

        st.update_peer_behavior(mnf());
        assert!(st.peer_behavior.is_none());
        assert!(!st.rpc_failures.contains_key("getpeerbehavior"));
        assert!(!st.flag_filter_active());
        assert_eq!(st.shown_peer_detail(), None);
        assert_eq!(visible_ids(&st), [3, 7, 9, 11]);

        // With no data, `f` and `Enter` do nothing.
        st.toggle_flag_filter();
        st.open_peer_detail();
        assert!(!st.flagged_only);
        assert_eq!(st.peer_detail, None);

        // A node that never served it: same, from the start.
        let mut fresh = AppState::new();
        fresh.connected = true;
        fresh.force_mode = Some(ViewMode::Steady);
        fresh.peers = vec![json!({"id": 1})];
        fresh.update_peer_behavior(mnf());
        fresh.open_peer_detail();
        assert_eq!(fresh.shown_peer_detail(), None);
    }

    /// The survey row's data: an answer from a node running the survey is
    /// kept; the survey off, a node without the method and a refusal all
    /// clear it with nothing recorded as failing; any other failure keeps
    /// the last answer and shows.
    #[test]
    fn survey_poll_shows_or_hides_the_row() {
        use crate::survey::{classify, tests::reply};
        let mut st = AppState::new();
        st.update_peer_survey(classify(Ok(reply())));
        assert_eq!(st.peer_survey.as_ref().map(|s| s.addresses), Some(1204));

        st.update_peer_survey(crate::survey::Poll::Failed("timed out".into()));
        assert!(st.peer_survey.is_some(), "a failure keeps the last answer");
        assert!(st.rpc_failures.contains_key("getpeersurvey"));

        let mut off = reply();
        off["enabled"] = json!(false);
        st.update_peer_survey(classify(Ok(off)));
        assert!(st.peer_survey.is_none(), "survey off");
        assert!(!st.rpc_failures.contains_key("getpeersurvey"));

        for code in [
            crate::rpc::JSONRPC_METHOD_NOT_FOUND,
            crate::survey::READONLY_REJECT_CODE,
            crate::survey::CAPABILITY_DENIED_CODE,
        ] {
            st.update_peer_survey(classify(Ok(reply())));
            st.update_peer_survey(classify(Err(crate::rpc::RpcError::Rpc {
                code,
                message: "no".into(),
            })));
            assert!(st.peer_survey.is_none(), "{code}");
            assert!(st.rpc_failures.is_empty(), "{code}: not an error");
        }
    }

    /// The crawl row's data, as the survey row's: kept while the crawl is
    /// on; the crawl off, a node without the method and a refusal clear it
    /// with nothing failing; any other failure keeps the last answer.
    #[test]
    fn crawl_poll_shows_or_hides_the_row() {
        use crate::crawl::{
            classify,
            tests::{off_reply, reply},
        };
        let mut st = AppState::new();
        st.update_crawl(classify(Ok(reply())));
        assert_eq!(st.crawl.as_ref().map(|c| c.reachable), Some(21000));

        st.update_crawl(crate::crawl::Poll::Failed("timed out".into()));
        assert!(st.crawl.is_some(), "a failure keeps the last answer");
        assert!(st.rpc_failures.contains_key("getcrawlinfo"));

        st.update_crawl(classify(Ok(off_reply())));
        assert!(st.crawl.is_none(), "crawl off");
        assert!(!st.rpc_failures.contains_key("getcrawlinfo"));

        for code in [
            crate::rpc::JSONRPC_METHOD_NOT_FOUND,
            crate::survey::READONLY_REJECT_CODE,
            crate::survey::CAPABILITY_DENIED_CODE,
        ] {
            st.update_crawl(classify(Ok(reply())));
            st.update_crawl(classify(Err(crate::rpc::RpcError::Rpc {
                code,
                message: "no".into(),
            })));
            assert!(st.crawl.is_none(), "{code}");
            assert!(st.rpc_failures.is_empty(), "{code}: not an error");
        }
    }

    #[test]
    fn subver_distribution_no_peers() {
        let st = AppState::new();
        assert!(st.subver_distribution(5).is_empty());
    }

    #[test]
    fn update_epoch_anchor_caches_height_and_time() {
        let mut st = AppState::new();
        st.blocks = 945_312;
        let header = json!({"time": 1_714_389_222});
        st.update_epoch_anchor(944_352, &header);
        assert_eq!(st.epoch_start_height, Some(944_352));
        assert_eq!(st.epoch_start_time, Some(1_714_389_222));
    }

    #[test]
    fn opreturn_progress_parses_a_restore_and_is_absent_otherwise() {
        assert_eq!(
            OpReturnProgress::from_json(&json!({"blocks": 5})),
            None,
            "a node that never stripped"
        );
        let v = json!({"opreturn_prune": {
            "worker": "restoring", "blocks": 40,
            "restore": {"total_blocks": 123, "remaining_blocks": 40, "progress_ratio": 0.675,
                        "estimated_remaining_seconds": 240, "peers": 3}
        }});
        let p = OpReturnProgress::from_json(&v).expect("present");
        assert_eq!(p.worker, "restoring");
        let r = p.restore.expect("restore");
        assert_eq!((r.total_blocks, r.remaining_blocks, r.peers), (123, 40, 3));
        assert_eq!(
            (r.progress_ratio, r.estimated_remaining_seconds),
            (Some(0.675), Some(240))
        );
        let stripping = OpReturnProgress::from_json(
            &json!({"opreturn_prune": {"worker": "running", "blocks": 7}}),
        )
        .unwrap();
        assert_eq!(
            (stripping.blocks, stripping.restore, stripping.scan),
            (7, None, None)
        );
        let scanning = json!({"blocks": 973_593, "opreturn_prune": {
            "worker": "running", "blocks": 4, "depth": 288, "examined_below_height": 262_640}});
        assert_eq!(
            OpReturnProgress::from_json(&scanning).unwrap().scan,
            Some((262_640, 973_303)),
            "the daemon's target"
        );
        let hostile_depth = json!({"blocks": 10, "opreturn_prune": {"depth": u64::MAX, "examined_below_height": 0}});
        assert_eq!(
            OpReturnProgress::from_json(&hostile_depth).unwrap().scan,
            Some((0, 0)),
            "no overflow"
        );
        let hostile = json!({"opreturn_prune": {"restore": {"progress_ratio": 7.5}}});
        assert_eq!(
            OpReturnProgress::from_json(&hostile)
                .unwrap()
                .restore
                .unwrap()
                .progress_ratio,
            Some(1.0)
        );
    }

    #[test]
    fn update_chain_info_captures_chainwork() {
        let v = json!({
            "chain": "main",
            "blocks": 1,
            "headers": 1,
            "bestblockhash": "aa",
            "difficulty": 1.0,
            "time": 0,
            "initialblockdownload": false,
            "verificationprogress": 1.0,
            "chainwork": "0000000000000000000000000000000000000000000000000000000000100000",
        });
        let mut st = AppState::new();
        st.update_chain_info(&v);
        assert_eq!(
            st.chainwork_hex,
            "0000000000000000000000000000000000000000000000000000000000100000"
        );
        assert!((st.chain_work_bits().unwrap() - 20.0).abs() < 1e-6);
    }

    #[test]
    fn health_dot_transitions() {
        let mut st = AppState::new();
        assert!(!st.is_healthy()); // fresh: not connected
        st.connected = true;
        st.is_ibd = true;
        assert!(!st.is_healthy()); // ibd
        st.is_ibd = false;
        st.stale = true;
        assert!(!st.is_healthy()); // stale
        st.stale = false;
        assert!(st.is_healthy());
    }

    #[test]
    fn sp_index_parses_running_backfill() {
        let v = json!({
            "silentpayments": {
                "enabled": true,
                "synced": false,
                "best_block_height": 962_151,
                "backfill": {
                    "active": true,
                    "state": "running",
                    "cursor_height": 800_000,
                    "snapshot_height": 962_151,
                    "progress_ratio": 0.357_868_683,
                    "estimated_remaining_seconds": 7_200,
                }
            }
        });
        let sp = SpIndexProgress::from_json(&v).expect("silentpayments object present");
        assert_eq!(sp.enabled, Some(true));
        assert!(!sp.synced);
        assert_eq!(sp.state, "running");
        assert_eq!(sp.cursor_height, 800_000);
        assert_eq!(sp.snapshot_height, 962_151);
        assert_eq!(sp.estimated_remaining_seconds, 7_200);
        assert!(sp.backfill_is_visible());
        assert!(sp.is_visible());
        // The ratio is the daemon's walk-start-based number, taken
        // verbatim. On this mainnet shape (walk start 709,632) the true
        // ratio is ~0.358; recomputing cursor/snapshot here would give
        // 0.831 — measured from genesis, the exact overstatement the
        // daemon-side `BackfillCursor::progress_ratio` doc documents as
        // a past bug.
        let ratio = sp.progress_ratio().expect("daemon supplied a ratio");
        assert!((ratio - 0.357_868_683).abs() < 1e-9);
        let genesis_measured = 800_000.0 / 962_151.0;
        assert!(
            (ratio - genesis_measured).abs() > 0.1,
            "ratio must not be reconstructed as cursor/snapshot"
        );
    }

    #[test]
    fn sp_index_ratio_absent_on_old_daemon_yields_none() {
        // A daemon that predates `progress_ratio` gets no percentage at
        // all — rendering cursor/snapshot instead would show 83.1% for
        // a walk that is really ~35.8% done.
        let v = json!({
            "silentpayments": {
                "synced": false,
                "backfill": { "state": "running",
                              "cursor_height": 800_000, "snapshot_height": 962_151 }
            }
        });
        let sp = SpIndexProgress::from_json(&v).expect("present");
        assert_eq!(sp.progress_ratio(), None);
    }

    #[test]
    fn sp_index_ratio_is_clamped() {
        let v = json!({
            "silentpayments": {
                "enabled": true, "synced": false,
                "backfill": { "state": "running", "progress_ratio": 1.7 }
            }
        });
        let sp = SpIndexProgress::from_json(&v).expect("present");
        assert_eq!(sp.progress_ratio(), Some(1.0));
    }

    #[test]
    fn sp_index_backfill_visibility_filters_quiet_states() {
        for state in ["idle", "completed", "cancelled", "rejected"] {
            let v = json!({
                "silentpayments": { "enabled": true, "synced": true,
                                    "backfill": { "state": state } }
            });
            let sp = SpIndexProgress::from_json(&v).expect("present");
            assert!(!sp.backfill_is_visible(), "{state} should be quiet");
            // Quiet does not mean hidden: an enabled index still shows a
            // steady-state column.
            assert!(sp.is_visible(), "{state} should still render a column");
        }
    }

    #[test]
    fn sp_index_column_hidden_when_index_is_off() {
        let v = json!({
            "silentpayments": {
                "enabled": false,
                "synced": false,
                "backfill": { "state": "idle" }
            }
        });
        let sp = SpIndexProgress::from_json(&v).expect("present");
        assert_eq!(sp.enabled, Some(false));
        assert!(!sp.is_visible(), "a disabled index must not take a column");
    }

    #[test]
    fn sp_index_hidden_when_disabled_despite_active_cursor() {
        // Reachable state: a backfill was interrupted, then the daemon
        // restarted with `silentpaymentindex=0`. The persisted cursor
        // still reads `running`, but the supervisor will not resume it
        // while the index is off. An explicit `enabled: false` must win
        // over the backfill state, or the row shows a live green
        // backfill column forever for an index that is off.
        for state in ["running", "paused", "failed"] {
            let v = json!({
                "silentpayments": {
                    "enabled": false, "synced": false,
                    "backfill": { "state": state,
                                  "cursor_height": 800_000, "snapshot_height": 962_151 }
                }
            });
            let sp = SpIndexProgress::from_json(&v).expect("present");
            assert!(sp.backfill_is_visible());
            assert!(
                !sp.is_visible(),
                "explicit enabled=false must hide the column even mid-{state}"
            );
        }
    }

    #[test]
    fn sp_index_column_hidden_on_daemon_without_enabled_field() {
        // satd older than the `enabled` field: synced=false is
        // indistinguishable from "off", so stay hidden rather than
        // labelling a disabled index as syncing.
        let v = json!({
            "silentpayments": { "synced": false, "backfill": { "state": "idle" } }
        });
        let sp = SpIndexProgress::from_json(&v).expect("present");
        assert_eq!(sp.enabled, None);
        assert!(!sp.is_visible());
    }

    #[test]
    fn sp_index_running_backfill_shows_even_if_enabled_is_absent() {
        // Old daemon, no `enabled` field: a backfill in flight is the
        // only evidence available that the index is on, so the column
        // appears. This fallback applies ONLY when the field is absent —
        // an explicit `false` wins (see
        // `sp_index_hidden_when_disabled_despite_active_cursor`).
        let v = json!({
            "silentpayments": {
                "synced": false,
                "backfill": { "state": "running", "cursor_height": 1, "snapshot_height": 2 }
            }
        });
        let sp = SpIndexProgress::from_json(&v).expect("present");
        assert_eq!(sp.enabled, None);
        assert!(sp.is_visible());
    }

    #[test]
    fn sp_index_failed_carries_last_error() {
        let v = json!({
            "silentpayments": {
                "enabled": true, "synced": false,
                "backfill": { "state": "failed", "last_error": "disk full" }
            }
        });
        let sp = SpIndexProgress::from_json(&v).expect("present");
        assert_eq!(sp.last_error.as_deref(), Some("disk full"));
        assert!(sp.backfill_is_visible());
    }

    #[test]
    fn sp_index_absent_object_yields_none() {
        let v = json!({ "address": { "synced": true } });
        assert!(SpIndexProgress::from_json(&v).is_none());
    }

    #[test]
    fn sp_index_hostile_ratio_values_stay_sane() {
        // Wrong-typed or out-of-range ratios from a daemon we don't
        // control must degrade, never panic or render garbage.
        for (ratio, want) in [
            (json!("0.5"), None),      // wrong type
            (json!(-0.25), Some(0.0)), // clamped
            (json!(1e308), Some(1.0)), // clamped
            (json!(null), None),
        ] {
            let v = json!({
                "silentpayments": { "enabled": true, "synced": false,
                                    "backfill": { "state": "running",
                                                  "progress_ratio": ratio } }
            });
            let sp = SpIndexProgress::from_json(&v).expect("present");
            assert_eq!(sp.progress_ratio(), want);
        }
    }

    #[test]
    fn backfill_progress_parses_running_shape() {
        let v = json!({
            "address": {
                "synced": false,
                "best_block_height": 947_498,
                "backfill": {
                    "active": true,
                    "state": "running",
                    "pass": 1,
                    "cursor_height": 100_000,
                    "snapshot_height": 947_498,
                    "estimated_remaining_seconds": 360,
                }
            }
        });
        let bf = BackfillProgress::from_json(&v).expect("backfill subobject present");
        assert_eq!(bf.state, "running");
        assert_eq!(bf.pass, 1);
        assert_eq!(bf.cursor_height, 100_000);
        assert_eq!(bf.snapshot_height, 947_498);
        assert_eq!(bf.estimated_remaining_seconds, 360);
        assert!(bf.last_error.is_none());
        assert!(bf.is_visible());
        // Pass 1 contributes cursor / (2 * snapshot) ≈ 5.28%
        assert!((bf.progress_ratio() - 100_000.0 / (2.0 * 947_498.0)).abs() < 1e-9);
    }

    #[test]
    fn backfill_progress_visibility_filters_quiet_states() {
        for state in ["idle", "completed", "cancelled", "rejected"] {
            let v = json!({
                "address": { "backfill": { "state": state } }
            });
            let bf = BackfillProgress::from_json(&v).unwrap();
            assert!(!bf.is_visible(), "{state} should not be visible");
        }
        for state in ["running", "paused", "failed"] {
            let v = json!({
                "address": { "backfill": { "state": state } }
            });
            let bf = BackfillProgress::from_json(&v).unwrap();
            assert!(bf.is_visible(), "{state} should be visible");
        }
    }

    #[test]
    fn backfill_progress_pass_two_advances_past_halfway() {
        let v = json!({
            "address": { "backfill": {
                "state": "running",
                "pass": 2,
                "cursor_height": 947_498,
                "snapshot_height": 947_498,
            }}
        });
        let bf = BackfillProgress::from_json(&v).unwrap();
        // End of pass 2 == 100% across both passes.
        assert!((bf.progress_ratio() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn backfill_progress_failed_carries_last_error() {
        let v = json!({
            "address": { "backfill": {
                "state": "failed",
                "pass": 1,
                "cursor_height": 50_000,
                "snapshot_height": 947_498,
                "last_error": "snapshot tip no longer on active chain",
            }}
        });
        let bf = BackfillProgress::from_json(&v).unwrap();
        assert_eq!(
            bf.last_error.as_deref(),
            Some("snapshot tip no longer on active chain")
        );
        assert!(bf.is_visible());
    }

    #[test]
    fn backfill_progress_returns_none_when_no_backfill_subobject() {
        let v = json!({ "address": { "synced": true } });
        assert!(BackfillProgress::from_json(&v).is_none());
    }

    fn unwrap_bound<T: Clone>(v: &ListenerView<T>) -> T {
        match v {
            ListenerView::Bound(t) => t.clone(),
            other => panic!("expected Bound, got {:?}", std::mem::discriminant(other)),
        }
    }

    #[test]
    fn server_status_parses_all_listeners_bound() {
        // New wire shape: each listener is `null` (not bound) or
        // `{bind: "..."}`. addressindex is its own shape.
        let v = json!({
            "addressindex": { "enabled": true, "complete": true },
            "esplora": { "bind": "127.0.0.1:3000" },
            "electrum": { "bind": "127.0.0.1:50001" },
            "electrum_tls": { "bind": "127.0.0.1:50002" },
        });
        let s = ServerStatus::from_json(&v);
        let ai = unwrap_bound(&s.addressindex);
        assert!(ai.enabled);
        assert!(ai.complete);
        assert_eq!(unwrap_bound(&s.esplora).bind, "127.0.0.1:3000");
        assert_eq!(unwrap_bound(&s.electrum).bind, "127.0.0.1:50001");
        assert_eq!(unwrap_bound(&s.electrum_tls).bind, "127.0.0.1:50002");
    }

    #[test]
    fn server_status_listener_null_becomes_not_bound() {
        let v = json!({
            "addressindex": { "enabled": false, "complete": false },
            "esplora": null,
            "electrum": null,
            "electrum_tls": null,
        });
        let s = ServerStatus::from_json(&v);
        assert!(matches!(s.esplora, ListenerView::NotBound));
        assert!(matches!(s.electrum, ListenerView::NotBound));
        assert!(matches!(s.electrum_tls, ListenerView::NotBound));
        let ai = unwrap_bound(&s.addressindex);
        assert!(!ai.enabled);
    }

    #[test]
    fn server_status_proxy_only_electrum_is_bound() {
        let v = json!({
            "esplora": { "bind": "127.0.0.1:3000" },
            "electrum": null,
            "electrum_proxy": { "binds": ["127.0.0.1:50010", "127.0.0.1:50011"] },
            "electrum_tls": null,
        });
        let s = ServerStatus::from_json(&v);
        assert_eq!(unwrap_bound(&s.electrum).bind, "127.0.0.1:50010 (proxy)");
        // A plain listener still wins.
        let v = json!({
            "electrum": { "bind": "127.0.0.1:50001" },
            "electrum_proxy": { "binds": ["127.0.0.1:50010"] },
        });
        let s = ServerStatus::from_json(&v);
        assert_eq!(unwrap_bound(&s.electrum).bind, "127.0.0.1:50001");
    }

    #[test]
    fn server_status_missing_field_becomes_unknown() {
        // Round-trip against an older satd that doesn't emit the new
        // top-level keys. Empty object → all Unknown.
        let v = json!({});
        let s = ServerStatus::from_json(&v);
        assert!(matches!(s.addressindex, ListenerView::Unknown));
        assert!(matches!(s.esplora, ListenerView::Unknown));
        assert!(matches!(s.electrum, ListenerView::Unknown));
        assert!(matches!(s.electrum_tls, ListenerView::Unknown));
    }

    #[test]
    fn server_status_default_is_unknown() {
        // The pre-poll default must render as Unknown (dim "-"), not
        // NotBound ("off"). This is the regression PR #127's reviewer
        // flagged.
        let s = ServerStatus::default();
        assert!(matches!(s.addressindex, ListenerView::Unknown));
        assert!(matches!(s.esplora, ListenerView::Unknown));
        assert!(matches!(s.electrum, ListenerView::Unknown));
        assert!(matches!(s.electrum_tls, ListenerView::Unknown));
    }

    #[test]
    fn server_status_partial_addressindex_is_unknown() {
        // Object present but flags missing — older satd that emits a
        // skeleton but not the live fields. Don't guess.
        let v = json!({
            "addressindex": { "enabled": true },
            "esplora": null,
            "electrum": null,
            "electrum_tls": null,
        });
        let s = ServerStatus::from_json(&v);
        assert!(
            matches!(s.addressindex, ListenerView::Unknown),
            "partial addressindex must render as Unknown"
        );
    }
}
