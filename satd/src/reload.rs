//! SIGHUP-triggered live config reload.
//!
//! Bitcoin Core uses `SIGHUP` to reopen `debug.log` for logrotate. satd has no
//! `debug.log` — it logs to stdout and delegates rotation to systemd/journald —
//! so `SIGHUP` is repurposed here for **live config reload**: an operator edits
//! `bitcoin.conf` and sends `kill -HUP <pid>` (or `systemctl reload satd`) to
//! apply changes without restarting. This is an intentional difference from
//! Core, documented in `CORE_DIFFERENCES.md`.
//!
//! ## Model
//!
//! On `SIGHUP`, [`reload_from_sighup`] re-runs [`Config::from_cli`] with the
//! **same CLI args captured at startup** (CLI stays authoritative; only the
//! config file is re-read from disk), then diffs the new config against the
//! running one. Every changed key is classified by the [`field_specs`] table as
//! either:
//!
//! - **applied live** — pushed to the running component via an existing setter
//!   (atomics / `RwLock` / a global setter), so the change takes effect
//!   immediately; or
//! - **restart required** — reported via a warning; the value is held in
//!   long-lived state that was wired at startup and cannot be safely swapped.
//!
//! A changed key is **never silently ignored**: the [`coverage`](#tests) test
//! asserts every key in [`config::KNOWN_CONFIG_KEYS`] is covered by exactly one
//! `FieldSpec` or listed in [`LOAD_ONLY_KEYS`]. A reload-time parse error (e.g.
//! a typo'd or unknown key, which hard-errors at load) does **not** crash the
//! daemon: it is logged and the running config is kept.

use crate::config::{self, Config};
use node::chain::state::ChainState;
use node::events::core_zmq::CoreZmqTopic;
use node::index::address::SubscriptionRegistry;
use node::mempool::pool::{Mempool, MempoolConfig, PolicyReloadKind};
use node::net::manager::PeerManager;
use node::rpc::auth::{RpcAuth, RpcAuthCredential, UserPassCredential};
use parking_lot::RwLock;
use std::sync::Arc;
use tracing_subscriber::{EnvFilter, Registry};

/// Handle to the reloadable tracing env-filter layer.
///
/// Only the `EnvFilter` is wrapped in a `reload::Layer` (the fmt layer stays
/// static), so changing `-debug`/`-debugexclude`/log level on `SIGHUP` takes
/// effect live while `-logformat` (json vs text) remains restart-only.
#[derive(Clone)]
pub struct LogReloadHandle {
    handle: tracing_subscriber::reload::Handle<EnvFilter, Registry>,
}

impl LogReloadHandle {
    pub fn new(handle: tracing_subscriber::reload::Handle<EnvFilter, Registry>) -> Self {
        Self { handle }
    }

    /// Rebuild the env-filter from `config` and swap it in live. `EnvFilter` is
    /// not `Clone`, so a fresh one is built via the same
    /// [`config::build_env_filter`] used at startup (single source of truth, no
    /// drift). Errors only if the subscriber was dropped (impossible while the
    /// process runs) — logged and ignored.
    pub fn reload(&self, config: &Config) {
        let filter = config::build_env_filter(config);
        if let Err(e) = self.handle.reload(filter) {
            tracing::error!(error = %e, "failed to reload log filter");
        }
    }
}

/// Reorg-webhook target the dispatcher reads per record. Held behind a
/// [`SharedWebhook`] so a SIGHUP reload can change the URL/secret — or turn the
/// webhook on/off — without restarting the dispatcher task. `None` means "no
/// webhook configured"; the dispatcher then drains and drops records.
#[derive(Clone)]
pub struct WebhookTarget {
    pub url: String,
    pub secret: Option<String>,
}

/// `secret` is the webhook's HMAC key; `Debug` says only whether one is set.
impl std::fmt::Debug for WebhookTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookTarget")
            .field("url", &self.url)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Shared, reloadable reorg-webhook target. The dispatcher (spawned once at
/// startup regardless of whether a webhook is configured) snapshots this per
/// record; the reload path swaps its contents.
pub type SharedWebhook = Arc<RwLock<Option<WebhookTarget>>>;

/// Build a [`WebhookTarget`] from a config, or `None` if no URL is set.
pub fn webhook_target_from(c: &Config) -> Option<WebhookTarget> {
    c.reorg_webhook.clone().map(|url| WebhookTarget {
        url,
        secret: c.reorg_webhook_secret.clone(),
    })
}

/// No-op live apply for keys whose only consumer reads them from the reloaded
/// `Config` snapshot at a later point — there is no separate running copy to
/// push into. `main` reassigns its `config` local from `reload_from_sighup`'s
/// return value, so the shutdown path (`-persistmempool`, `-maxshutdownsecs`)
/// already sees the new value; classifying these as live (not restart-required)
/// reflects that they take effect without a restart.
fn consumed_from_reloaded_config(_c: &Config, _h: &ReloadHandles) {}

/// Push `-maxoutboundfullrelay` and the alt-slot settings to the peer
/// manager.
fn apply_outbound_slots(c: &Config, h: &ReloadHandles) {
    h.peer_manager
        .set_max_outbound_full_relay(c.maxoutboundfullrelay);
    h.peer_manager.set_alt_slots(c.alt_slot_config());
}

/// The entries of a peer list present in `new` but not in `old`. Only these
/// act on a reload: existing peers are left alone, so a reload that merely
/// appends a peer doesn't churn live connections. Removing an entry from the
/// file does NOT disconnect that peer, nor remove an added node (use
/// `disconnectnode` and `addnode remove` for those).
fn added_entries(old: &[String], new: &[String]) -> Vec<String> {
    new.iter().filter(|a| !old.contains(a)).cloned().collect()
}

/// `-addnode` reload: register the added entries exactly as startup does
/// (`register_config_addnodes`), then dial them (#879). Each is an added node,
/// listed by `getaddednodeinfo` and removable with `addnode remove`, and a
/// name that does not resolve yet is kept and looked up again rather than
/// dropped. Runs inside the tokio runtime (the reload is driven from the main
/// select loop), so `tokio::spawn` is valid here.
fn register_added_addnodes(old: &[String], new: &[String], pm: &Arc<PeerManager>) {
    let added = added_entries(old, new);
    if added.is_empty() {
        return;
    }
    // One task per address: a single loop would serialise the dials, and N
    // unreachable entries would hold the N-th behind (N-1) connect timeouts
    // — the startup path dials them concurrently, and a reload should not be
    // slower than a restart.
    for addr in pm.register_config_addnodes(&added) {
        let pm = pm.clone();
        tokio::spawn(async move {
            if let Err(e) = pm.connect_peer_addr(&addr).await {
                tracing::warn!(addr = %addr, "addnode reload connect failed: {e}");
            }
        });
    }
    if added.iter().any(|a| node::net::dns::is_name_target(a)) {
        tokio::spawn(pm.clone().refresh_manual_targets());
    }
}

/// `-connect` reload: register the added entries exactly as startup does
/// (`register_connect_target`), then dial them (#879). A name is tracked so
/// that it is looked up again, and one that does not resolve yet is kept
/// rather than dropped. Registration looks the name up, so each entry gets
/// its own task, for the reason given at [`register_added_addnodes`].
fn register_added_connects(old: &[String], new: &[String], pm: &Arc<PeerManager>) {
    for target in added_entries(old, new) {
        let pm = pm.clone();
        tokio::spawn(async move {
            if let Some(addr) = pm.register_connect_target(&target).await
                && let Err(e) = pm.connect_peer_addr(&addr).await
            {
                tracing::warn!(addr = %addr, "connect reload connect failed: {e}");
            }
        });
    }
}

/// `-seednode` reload: resolve + dial the entries added since the last config.
/// Seednodes need DNS/Tor resolution (async), so the whole add-set is resolved
/// in one spawned task — same resolver and semantics as the startup path.
fn dial_added_seednodes(old: &Config, new: &Config, h: &ReloadHandles) {
    let added: Vec<String> = new
        .seednode
        .iter()
        .filter(|s| !old.seednode.contains(s))
        .cloned()
        .collect();
    if added.is_empty() {
        return;
    }
    let pm = h.peer_manager.clone();
    let chain = new.chain;
    let proxy = new.proxy.clone();
    // As at startup: under -proxy a host name is opened by name, as an
    // `addr-fetch` the proxy resolves, and none under -connect.
    if proxy.is_some() {
        for (host, port) in node::net::dns::operator_seed_names(&added, chain) {
            if new.automatic_outbound {
                pm.add_addr_fetch(host, port);
            } else {
                tracing::warn!(
                    "-seednode {host} is not used: under -proxy a seed host name is fetched \
                     through the proxy as an addr-fetch connection, and -connect uses none"
                );
            }
        }
    }
    tokio::spawn(async move {
        let seed_addrs =
            node::net::dns::resolve_operator_seeds(&added, chain, proxy.as_deref()).await;
        for addr in seed_addrs {
            pm.add_peer_addr(addr.clone());
            let pm = pm.clone();
            tokio::spawn(async move {
                if let Err(e) = pm.connect_peer_addr(&addr).await {
                    tracing::warn!(addr = %addr, "seednode reload connection failed: {e}");
                }
            });
        }
    });
}

/// Long-lived component handles the reload path pushes live changes into.
/// Constructed once before the signal loop; holds cheap `Arc`/handle clones.
pub struct ReloadHandles {
    /// CLI args captured at startup — re-used verbatim on every reload so CLI
    /// flags stay authoritative and only the config file can change.
    pub cli: config::CliArgs,
    pub mempool: Arc<Mempool>,
    pub peer_manager: Arc<PeerManager>,
    /// Chain state — the policy re-placement pass ([`Mempool::reapply_policy`])
    /// re-resolves each entry's prevouts against it on a `policyfile` reload (§8).
    pub chain_state: Arc<ChainState>,
    /// The `logging` RPC's live state, which owns the filter-reload handle.
    ///
    /// There is deliberately no separate `log_filter` here. While both
    /// existed, a SIGHUP could rebuild the filter without telling the RPC,
    /// leaving it reporting the categories it had last set while the node
    /// logged through something else — the drift the RPC was fixed to
    /// eliminate. One owner, one path. A reload re-derives verbosity from the
    /// config file, so it has to go through this rather than straight to
    /// `log_filter` — otherwise the RPC would keep reporting the categories it
    /// last set while the node logged through the reloaded filter, which is
    /// the drift the RPC was fixed to eliminate.
    pub log_control: Arc<crate::logcontrol::LiveLogControl>,
    /// Address-index subscription registry — its cap is reloadable.
    pub addr_sub_registry: Arc<SubscriptionRegistry>,
    /// Reloadable reorg-webhook target read by the dispatcher. `None` when the
    /// reorg log failed to open at startup (no dispatcher exists), in which
    /// case a webhook config change cannot take effect — `apply_webhook` warns
    /// rather than letting the generic "applied live" line mislead the operator.
    pub webhook: Option<SharedWebhook>,
    /// RPC auth handle — its `-rpcuser`/`-rpcpassword`/`-rpcauth` credentials
    /// are rotatable live (the cookie is preserved). Shared with every RPC
    /// listener surface, so a reload covers all of them at once.
    pub rpc_auth: Arc<RpcAuth>,
    /// Alertfile dispatcher, present only when `alertfile=` is set. Re-read on
    /// every SIGHUP independently of the rest of the config, so editing a hook
    /// in place takes effect — the `TokenStore` precedent.
    pub alert_reloader: Option<Arc<crate::alert::AlertReloader>>,
    /// Health-detector raise thresholds. Always present (the detector task is
    /// always configured, even when every threshold is 0), so a threshold
    /// change always has somewhere to land.
    pub alert_thresholds: Arc<node::health::AlertThresholds>,
    /// The startup file-descriptor budget; a reloaded `maxconnections` is
    /// fitted into it ([`crate::fd_budget`]).
    pub fd_budget: crate::fd_budget::FdBudget,
    /// The caps the startup budget shrank; a reload gives them back to any
    /// that are still at their defaults ([`crate::fd_budget::apply`]).
    pub fd_fitted: Vec<crate::fd_budget::FittedCap>,
    /// Unified-auth bearer-token store, present only when `authfile=` is set.
    /// Re-read on every SIGHUP independently of the rest of the config so that
    /// removing a `[[token]]` revokes it live; a re-read error keeps the
    /// last-good table (never strands the node without auth). The `authfile`
    /// *path* itself is restart-only (the store binds to a path at startup).
    pub token_store: Option<Arc<satd_auth::TokenStore>>,
}

/// Apply a reorg-webhook config change to the running dispatcher. Shared by the
/// `reorgwebhook` and `reorgwebhooksecret` specs. When the reorg log failed to
/// open at startup there is no dispatcher to feed, so the change cannot take
/// effect; warn explicitly instead of silently claiming success.
fn apply_webhook(c: &Config, h: &ReloadHandles) {
    match &h.webhook {
        Some(target) => *target.write() = webhook_target_from(c),
        None => tracing::warn!(
            "reorg-webhook config changed, but reorg logging is unavailable \
             (the reorg log failed to open at startup) — the change has no \
             effect until the daemon is restarted"
        ),
    }
}

/// Rebuild the live-rotatable RPC credentials (userpass + rpcauth) from a
/// config. Mirrors the startup construction in `main`: a userpass credential
/// exists only when BOTH `-rpcuser` and `-rpcpassword` are set; each `-rpcauth`
/// line becomes one HMAC credential. The cookie is NOT rebuilt here — it is
/// generated once at startup and preserved across reloads.
fn rebuild_rpc_credentials(c: &Config) -> (Vec<UserPassCredential>, Vec<RpcAuthCredential>) {
    let userpass = match (&c.rpcuser, &c.rpcpassword) {
        (Some(user), Some(pass)) => vec![UserPassCredential {
            username: user.clone(),
            password: pass.clone(),
        }],
        _ => vec![],
    };
    let rpcauth = c
        .rpcauth
        .iter()
        .map(|e| RpcAuthCredential {
            username: e.username.clone(),
            salt: e.salt.clone(),
            hash: e.hash.clone(),
        })
        .collect();
    (userpass, rpcauth)
}

/// Apply the RPC credential set from `c` to the running auth handle. Shared by
/// the `rpcuser`/`rpcpassword`/`rpcauth` specs (any one changing rebuilds the
/// whole set — idempotent).
fn apply_rpc_credentials(c: &Config, h: &ReloadHandles) {
    let (userpass, rpcauth) = rebuild_rpc_credentials(c);
    h.rpc_auth.reload_credentials(userpass, rpcauth);
}

/// Map a `Config` to the mempool's `MempoolConfig`. Single source of truth for
/// both startup (`main`) and SIGHUP reload, so the two cannot drift.
pub fn mempool_config_from(c: &Config) -> MempoolConfig {
    MempoolConfig {
        // Saturating: a pathological `maxmempool`/`mempoolexpiry` in the config
        // must not overflow-panic (overflow-checks abort the process in debug/
        // test builds; release would silently wrap to a tiny/garbage policy).
        // This runs on the main task on every SIGHUP, so a panic here would
        // crash the daemon — exactly the "never crash on a bad reload" case.
        max_size_bytes: c.maxmempool.saturating_mul(1_000_000),
        min_fee_rate: c.minrelaytxfee,
        incremental_relay_fee: c.incrementalrelayfee,
        full_rbf: c.mempoolfullrbf,
        dust_relay_fee: c.dustrelayfee,
        data_carrier: c.datacarrier,
        data_carrier_size: c.datacarriersize,
        // Core v31 gates admission on the cluster limits, not on the
        // deprecated ancestor/descendant settings (which it keeps only for
        // wallet coin selection).
        max_cluster_count: c.limitclustercount,
        max_cluster_vsize: c.limitclustersize.saturating_mul(1_000),
        expiry_secs: c.mempoolexpiry.saturating_mul(3600),
        permit_bare_multisig: c.permitbaremultisig,
        accept_non_std_txn: c.acceptnonstdtxn,
        // Byte budget for the quarantine class (`quarantinemempool`, MB).
        // Saturating, same rationale as `maxmempool` above. Inert until a
        // `policyfile` quarantines something.
        quarantine_max_bytes: c.quarantinemempool.saturating_mul(1_000_000),
        allow_dangerous_filters: c.allowdangerousfilters,
        prevout_meta: c.stream_prevout_meta,
    }
}

/// Re-read and re-apply the transaction-filtering `policyfile` on SIGHUP (§8).
/// Runs unconditionally (the `TokenStore` precedent — see [`HANDLER_RELOAD_KEYS`]):
///
/// - **`policyfile=` set:** re-read + recompile + swap. A no-op (identical
///   contents) skips the re-placement walk; a changed ruleset triggers a lossless
///   re-placement pass (I9) and enqueues the promoted txs for bounded
///   re-announcement. A compile error keeps the last-good ruleset (I7).
/// - **`policyfile=` removed:** drop the engine and promote everything held —
///   behavior reverts to baseline (G4/I9).
fn apply_policyfile_reload(new: &Config, h: &ReloadHandles) {
    match &new.policyfile {
        Some(path) => match h.mempool.reload_policy_file(path) {
            Ok(PolicyReloadKind::Unchanged) => {
                tracing::debug!(path = %path.display(), "policy file reloaded: no change");
            }
            Ok(PolicyReloadKind::Changed(load)) => {
                tracing::info!(
                    path = %path.display(),
                    rules = load.rules,
                    total_cost = load.total_cost,
                    sha256 = %load.sha256,
                    "policy file reloaded — re-placing mempool"
                );
                let t = h.mempool.reapply_policy(&h.chain_state);
                let promoted = t.promoted.len();
                h.peer_manager.enqueue_promotions(t.promoted);
                tracing::info!(
                    promoted,
                    demoted = t.demoted.len(),
                    evicted = t.evicted.len(),
                    "policy re-placement complete"
                );
            }
            Err(e) => tracing::error!(
                error = %e,
                path = %path.display(),
                "policy file reload failed — keeping the last-good ruleset"
            ),
        },
        // No `policyfile=`: if a ruleset is loaded, drop it and promote
        // everything (engine reverts to baseline, I9). `policy_snapshot` is
        // `Some` for any loaded ruleset, including an (inert) empty one.
        None => {
            if h.mempool.policy_snapshot().is_some() {
                h.mempool.clear_policy();
                let t = h.mempool.reapply_policy(&h.chain_state);
                let promoted = t.promoted.len();
                h.peer_manager.enqueue_promotions(t.promoted);
                tracing::info!(
                    promoted,
                    "policyfile removed — engine dropped, quarantine promoted to acting"
                );
            }
        }
    }

    // Final safety reconciliation — runs after *every* path above. The loaded
    // policy must satisfy the danger gate under the current `allowdangerousfilters`.
    // This catches two cases the reload itself misses:
    //   1. the flag tightened against an unchanged file (the sha-dedup returns
    //      `Unchanged` before the load gate runs), and
    //   2. a refused or uncompilable reload that kept a last-good policy which was
    //      originally loaded under the opt-out (the `Err` arm keeps last-good).
    // In both, a relay-withholding policy could otherwise stay live while strict
    // mode is reported on. Eject it fail-safe (drop + promote), like a removal.
    if let Err(e) = h.mempool.recheck_loaded_danger_gate() {
        tracing::error!(
            error = %e,
            "loaded policy violates the danger gate under the current \
             allowdangerousfilters — dropping it"
        );
        h.mempool.clear_policy();
        let t = h.mempool.reapply_policy(&h.chain_state);
        let promoted = t.promoted.len();
        h.peer_manager.enqueue_promotions(t.promoted);
        tracing::info!(
            promoted,
            "dangerous policy dropped — quarantine promoted to acting"
        );
    }
}

/// How a live field is pushed into the running node.
enum Apply {
    /// Apply from the new config alone: `f(new, handles)`. The common case —
    /// the value is absolute (a fee rate, a flag), not a delta.
    Whole(fn(&Config, &ReloadHandles)),
    /// Apply from the (old, new) delta: `f(old, new, handles)`. For list-valued
    /// keys where only the *added* entries should act (e.g. dialing newly-added
    /// `-addnode` peers without re-dialing existing ones).
    Delta(fn(&Config, &Config, &ReloadHandles)),
}

/// One config field's reload disposition.
struct FieldSpec {
    /// The `bitcoin.conf` key name (matches [`config::KNOWN_CONFIG_KEYS`]).
    key: &'static str,
    /// Returns `Some((old, new))` (Debug-formatted) iff the field differs.
    /// Debug-format comparison is uniform across all field types and needs no
    /// `PartialEq` impl on the field (e.g. `WhitelistEntry` has none).
    diff: fn(&Config, &Config) -> Option<(String, String)>,
    /// `None` => restart-required (report only). `Some(_)` => live path that
    /// pushes the value into the running node.
    apply: Option<Apply>,
    /// When true, the field holds secret material (passwords, auth hashes,
    /// HMAC secrets). The reload report still records that the key *changed*,
    /// but the old/new values are redacted so secrets never reach the log
    /// (stdout/journald has a broader trust boundary than `bitcoin.conf`).
    sensitive: bool,
}

/// Config-file keys with no per-field reload disposition: consumed only at load
/// time, or aliases whose effect is captured by another field's diff.
///
/// - `conf`/`includeconf` — locate/extend the config file; meaningless to
///   "reload" since they govern the reload input itself.
/// - `profile` — a meta-key resolved into other fields at load; a profile
///   change is still caught field-by-field by the individual specs.
/// - `regtest`/`testnet`/`testnet4`/`testnet5`/`signet` — network-selection
///   aliases; a resulting network change is reported by the `chain` spec
///   (which diffs `network`).
/// - `par` — script-verification thread count; no `Config` field.
///
/// Referenced by the coverage test; `#[allow(dead_code)]` because release
/// builds compile out the test that reads it.
#[allow(dead_code)]
const LOAD_ONLY_KEYS: &[&str] = &[
    // Read at load only to validate `rpcallowip` (Core refuses fc00::/8 under it).
    "cjdnsreachable",
    "conf",
    "includeconf",
    "allowignoredconf",
    "profile",
    "regtest",
    "testnet",
    "testnet4",
    "testnet5",
    "signet",
    "par",
];

/// Keys whose external file is re-read by a **dedicated handler** at the end of
/// `reload_from_sighup`, not via a `FieldSpec` — the `TokenStore` precedent (§8):
/// the file's *contents* are picked up on every SIGHUP even when the config value
/// (the path) is unchanged, which a path-diff `FieldSpec` would miss. Classified
/// here so the anti-drift coverage test still accounts for them.
///
/// `policyfile`: the transaction-filtering ruleset — re-read, recompiled, swapped,
/// and re-placed live (path change, in-place content edit, and removal all live).
///
/// `alertfile` is deliberately NOT here: like `authfile`, its *contents* are
/// re-read by a handler on every SIGHUP while its *path* is restart-only, and
/// that split is expressed by giving it a `restart!` spec — the path diff is
/// then reported as restart-required instead of being silently applied to the
/// old file. Being listed here as well would satisfy the coverage test without
/// anyone noticing the path was going unreported, which is how #494 happened.
#[allow(dead_code)]
const HANDLER_RELOAD_KEYS: &[&str] = &["policyfile"];

/// How the alertfile the dispatcher is actually running relates to the path
/// `alertfile=` names after a reload.
#[derive(Debug, PartialEq, Eq)]
enum AlertfilePath {
    /// The reloaded contents came from the configured path. The ordinary case.
    InEffect,
    /// `alertfile=` now names a different file. The dispatcher bound its path at
    /// startup, so the contents that just went live came from the *old* one.
    Changed,
    /// `alertfile=` was removed. The dispatcher keeps running the file it
    /// started with until restart.
    Unconfigured,
}

/// Classify a SIGHUP's alertfile situation.
///
/// Split out from the log site so the three cases can be pinned by a test: the
/// residual harm in #494 was not the reload itself but the *line* it printed —
/// `alertfile reloaded` naming a path that was no longer configured reads as
/// success, and an operator who has just moved the file has no reason to doubt
/// it. The `restart!` spec reports the path change; this stops the reload line
/// contradicting it.
fn alertfile_disposition(
    configured: Option<&std::path::Path>,
    running: &std::path::Path,
) -> AlertfilePath {
    match configured {
        None => AlertfilePath::Unconfigured,
        Some(p) if p == running => AlertfilePath::InEffect,
        Some(_) => AlertfilePath::Changed,
    }
}

/// Build the field-disposition table. Constructed at call time (once per
/// reload) so the non-capturing `diff`/`apply` closures coerce to `fn`
/// pointers without const-context constraints.
fn field_specs() -> Vec<FieldSpec> {
    // restart-required: report if changed, never applied live.
    macro_rules! restart {
        ($key:expr, $field:ident) => {
            FieldSpec {
                key: $key,
                diff: |old, new| {
                    let o = format!("{:?}", old.$field);
                    let n = format!("{:?}", new.$field);
                    if o != n { Some((o, n)) } else { None }
                },
                apply: None,
                sensitive: false,
            }
        };
    }
    // restart-required, for a key that resolves to two fields (a per-client
    // limit's value on the ordinary listeners and on the PROXY binds).
    macro_rules! restart_pair {
        ($key:expr, $a:ident, $b:ident) => {
            FieldSpec {
                key: $key,
                diff: |old, new| {
                    let o = format!("{:?}", (&old.$a, &old.$b));
                    let n = format!("{:?}", (&new.$a, &new.$b));
                    if o != n { Some((o, n)) } else { None }
                },
                apply: None,
                sensitive: false,
            }
        };
    }
    // restart-required AND secret: report the change but redact the values.
    macro_rules! restart_secret {
        ($key:expr, $field:ident) => {
            FieldSpec {
                key: $key,
                diff: |old, new| {
                    let o = format!("{:?}", old.$field);
                    let n = format!("{:?}", new.$field);
                    if o != n { Some((o, n)) } else { None }
                },
                apply: None,
                sensitive: true,
            }
        };
    }
    // restart-required, for one topic's share of the `-zmqpub*` fields:
    // its addresses, or its high-water mark. One key changing reports only
    // that key, though the five topics share `zmq_pub`.
    macro_rules! restart_zmqpub {
        ($key:expr, $topic:expr) => {
            FieldSpec {
                key: $key,
                diff: |old, new| {
                    let pick = |c: &Config| -> Vec<String> {
                        c.zmq_pub
                            .iter()
                            .filter(|(t, _)| *t == $topic)
                            .map(|(_, a)| a.clone())
                            .collect()
                    };
                    let o = format!("{:?}", pick(old));
                    let n = format!("{:?}", pick(new));
                    if o != n { Some((o, n)) } else { None }
                },
                apply: None,
                sensitive: false,
            }
        };
    }
    macro_rules! restart_zmqpubhwm {
        ($key:expr, $topic:expr) => {
            FieldSpec {
                key: $key,
                diff: |old, new| {
                    let o = old.zmq_hwm[$topic.index()].to_string();
                    let n = new.zmq_hwm[$topic.index()].to_string();
                    if o != n { Some((o, n)) } else { None }
                },
                apply: None,
                sensitive: false,
            }
        };
    }
    // live: report if changed AND push to the running node via `$apply`
    // (`fn(&Config, &ReloadHandles)`).
    macro_rules! live {
        ($key:expr, $field:ident, $apply:expr) => {
            FieldSpec {
                key: $key,
                diff: |old, new| {
                    let o = format!("{:?}", old.$field);
                    let n = format!("{:?}", new.$field);
                    if o != n { Some((o, n)) } else { None }
                },
                apply: Some(Apply::Whole($apply)),
                sensitive: false,
            }
        };
    }
    // live AND secret: applied live, but old/new values redacted in the report.
    macro_rules! live_secret {
        ($key:expr, $field:ident, $apply:expr) => {
            FieldSpec {
                key: $key,
                diff: |old, new| {
                    let o = format!("{:?}", old.$field);
                    let n = format!("{:?}", new.$field);
                    if o != n { Some((o, n)) } else { None }
                },
                apply: Some(Apply::Whole($apply)),
                sensitive: true,
            }
        };
    }
    // live, delta-aware: `$apply` is `fn(&Config /*old*/, &Config /*new*/,
    // &ReloadHandles)` so it can act on only the entries added since the last
    // config (e.g. dial newly-added peers without churning existing ones).
    macro_rules! live_delta {
        ($key:expr, $field:ident, $apply:expr) => {
            FieldSpec {
                key: $key,
                diff: |old, new| {
                    let o = format!("{:?}", old.$field);
                    let n = format!("{:?}", new.$field);
                    if o != n { Some((o, n)) } else { None }
                },
                apply: Some(Apply::Delta($apply)),
                sensitive: false,
            }
        };
    }

    vec![
        // ---- Network / chain (one spec diffing the chain; aliases load-only) ----
        // Reported under rust-bitcoin's network names, as before the chain
        // had a type of its own.
        FieldSpec {
            key: "chain",
            diff: |old, new| {
                let o = format!("{:?}", old.chain.network());
                let n = format!("{:?}", new.chain.network());
                if o != n { Some((o, n)) } else { None }
            },
            apply: None,
            sensitive: false,
        },
        // ---- Filesystem ----
        restart!("datadir", datadir),
        restart!("blocksdir", blocksdir),
        restart!("pid", pid),
        // ---- Daemon control ----
        restart!("daemon", daemon),
        restart!("server", server),
        restart!("logformat", log_format), // only verbosity hot-reloads, not format
        // The fmt layer (timestamps / thread-names / source-locations) is
        // built once at startup alongside the format, so these are restart-only.
        restart!("logtimestamps", log_timestamps),
        restart!("logthreadnames", log_thread_names),
        restart!("logsourcelocations", log_source_locations),
        // -checkpoints is consumed once at ChainState construction.
        restart!("checkpoints", enforce_checkpoints),
        live!(
            "maxshutdownsecs",
            max_shutdown_secs,
            consumed_from_reloaded_config
        ),
        live!("debug", debug, |c, h| h.log_control.reset_to(c)),
        live!("debugexclude", debugexclude, |c, h| h
            .log_control
            .reset_to(c)),
        live!("loglevel", log_level, |c, h| h.log_control.reset_to(c)),
        // ---- RPC server ----
        restart!("rpcport", rpcport),
        restart!("rpcbind", rpcbind),
        restart!("rpcallowip", rpcallowip),
        // RPC admission budget is fixed at server-build time (the
        // AdmissionState is constructed in rpc::server::start), so changing
        // it requires a restart.
        restart!("rpcthreads", rpc_threads),
        restart!("rpcworkqueue", rpc_workqueue),
        restart!("rpcservertimeout", rpc_server_timeout),
        // The token store binds to a fixed path when it is loaded at startup
        // and is shared (as an `Arc`) with the surfaces. Changing WHERE the
        // file lives therefore requires a restart; changing its CONTENTS (token
        // edits / revocations) is picked up live by the independent
        // `token_store.reload()` at the end of `reload_from_sighup`.
        restart!("authfile", authfile),
        // Exactly the `authfile` situation, and fixed the same way (#494). The
        // `AlertReloader` binds its path when it is built at startup, so a
        // changed `alertfile=` reloaded the OLD file and logged success naming
        // a path that is no longer configured — the accept-and-ignore failure
        // the config layer's whole posture exists to prevent, and worse than a
        // rejected key because it looks like it worked. Changing WHERE the
        // file lives needs a restart; changing its CONTENTS (adding, editing
        // or removing a hook) stays live via the reloader at the end of
        // `reload_from_sighup`, which is the point of the feature.
        restart!("alertfile", alertfile),
        // Whether a listener installs the bearer carrier + capability filter is
        // decided when the listener is built at startup, so toggling it requires
        // a restart. (Token edits/revocations are live — see authfile.)
        restart!("rpcauthbearer", rpc_auth_bearer),
        // The allowlists ride on the listeners' shared auth handle, built once
        // at startup; the credentials on it rotate live, the allowlists do not.
        restart!("rpcwhitelist", rpc_whitelist),
        restart!("rpcwhitelistdefault", rpc_whitelist),
        // The API runtime's worker count is fixed when the runtime is built
        // at startup; changing it requires a restart.
        restart!("apithreads", api_threads),
        // The opt-in read-only listener is bound and its admission budget +
        // method filter wired at server-build time, so every read-only knob
        // is restart-only.
        restart!("rpcreadonlybind", rpc_readonly_bind),
        restart!("rpcreadonlyport", rpc_readonly_port),
        restart!("rpcreadonlyallowip", rpc_readonly_allowip),
        restart!("rpcreadonlythreads", rpc_readonly_threads),
        restart!("rpcreadonlyworkqueue", rpc_readonly_workqueue),
        // Read-only TLS surface: bound + acceptor built at startup. The cert/
        // key themselves hot-reload via SIGUSR1 (tls_config registry), but
        // the bind/mTLS-policy wiring is restart-only, like the main RPC TLS.
        restart!("rpcreadonlytlsbind", rpc_readonly_tls_bind),
        restart!("rpcreadonlytlscert", rpc_readonly_tls_cert),
        restart!("rpcreadonlytlskey", rpc_readonly_tls_key),
        restart!("rpcreadonlymtls", rpc_readonly_mtls),
        restart!("rpcreadonlymtlsclientca", rpc_readonly_mtls_client_ca),
        restart!("rpcreadonlymtlsclientallow", rpc_readonly_mtls_client_allow),
        live_secret!("rpcuser", rpcuser, apply_rpc_credentials),
        live_secret!("rpcpassword", rpcpassword, apply_rpc_credentials),
        live_secret!("rpcauth", rpcauth, apply_rpc_credentials),
        restart!("rpccookiefile", rpc_cookie_file),
        restart!("rpccookieperms", rpc_cookie_perms),
        restart!("rpcdisableauth", rpc_disable_auth),
        live!("rpcdefaultunits", rpc_default_units, |c, _h| {
            node::rpc::amounts::set_default(c.rpc_default_units)
        }),
        live!("rpcextendederrors", rpc_extended_errors, |c, _h| {
            node::rpc::error::set_extended_enabled(c.rpc_extended_errors)
        }),
        // ---- RPC TLS ----
        restart!("rpctlsbind", rpc_tls_bind),
        restart!("rpctlscert", rpc_tls_cert),
        restart!("rpctlskey", rpc_tls_key),
        restart!("rpctlshandshaketimeout", rpc_tls_handshake_timeout),
        restart!("rpcmtls", rpc_mtls),
        restart!("rpcmtlsclientca", rpc_mtls_client_ca),
        restart!("rpcmtlsclientallow", rpc_mtls_client_allow),
        // ---- P2P ----
        restart!("listen", listen),
        live!("blocksonly", blocksonly, |c, h| {
            h.peer_manager.set_blocksonly(c.blocksonly)
        }),
        live!("v2transport", v2transport, |c, h| {
            h.peer_manager.set_v2transport(c.v2transport || c.v2only)
        }),
        live!("v2only", v2only, |c, h| {
            // v2only implies v2transport; keep them consistent regardless of
            // which key changed.
            h.peer_manager.set_v2only(c.v2only);
            h.peer_manager.set_v2transport(c.v2transport || c.v2only);
        }),
        live!("externalip", externalip, |c, h| {
            h.peer_manager.set_external_addrs(c.externalip.clone())
        }),
        live!("whitelist", whitelist, |c, h| {
            h.peer_manager.set_whitelist(c.whitelist.clone())
        }),
        // The global relay-permission defaults are baked into the rebuilt
        // whitelist entries, so re-pushing the whitelist applies a change.
        live!("whitelistrelay", whitelist_relay, |c, h| {
            h.peer_manager.set_whitelist(c.whitelist.clone())
        }),
        live!("whitelistforcerelay", whitelist_force_relay, |c, h| {
            h.peer_manager.set_whitelist(c.whitelist.clone())
        }),
        restart!("whitebind", whitebind),
        restart!("asmap", asmap),
        restart!("countryfile", countryfile),
        restart!("port", port),
        // The user agent rides in the version message, which is sent once per
        // connection at handshake time. A live change would apply only to
        // peers connected afterwards, leaving two different advertised
        // identities on one node.
        restart!("uacomment", user_agent),
        restart!("bind", binds),
        // Not `live_delta!`: `-connect=0` -- Core's spelling for "open no
        // outbound connections" -- resolves to an *empty* `connect` list, so
        // diffing the vector alone cannot tell it from no `-connect` at all
        // and a SIGHUP adding `connect=0` was reported as "no changes
        // detected". The disposition that actually changed is
        // `automatic_outbound`, so diff and apply that alongside the list.
        FieldSpec {
            key: "connect",
            diff: |old, new| {
                let render = |c: &Config| {
                    format!(
                        "{:?} (automatic outbound: {})",
                        c.connect, c.automatic_outbound
                    )
                };
                let (o, n) = (render(old), render(new));
                if o != n { Some((o, n)) } else { None }
            },
            apply: Some(Apply::Delta(|old, new, h| {
                // Applying only the dial list left the manager still dialling
                // gossiped addresses after an operator pinned the node to
                // specific peers -- and still refusing to after they removed
                // the pin.
                h.peer_manager
                    .set_automatic_outbound(new.automatic_outbound);
                register_added_connects(&old.connect, &new.connect, &h.peer_manager);
            })),
            sensitive: false,
        },
        live_delta!("addnode", addnode, |old, new, h| register_added_addnodes(
            &old.addnode,
            &new.addnode,
            &h.peer_manager
        )),
        live_delta!("seednode", seednode, dial_added_seednodes),
        // Fitted into the descriptors left at startup, as the startup value
        // was: the limit is not raised again on a reload.
        live!("maxconnections", maxconnections, |c, h| {
            let (n, note) = h.fd_budget.fit(c.maxconnections);
            if let Some(note) = note {
                tracing::warn!("{note}");
            }
            h.peer_manager.set_max_connections(n)
        }),
        // `-maxoutboundfullrelay` and the alt-slots. Each apply pushes all of
        // them, so the order the keys change in does not matter. A value
        // past its limits fails `Config::from_cli`, and the whole reload is
        // refused with the running values kept. Lowering either disconnects
        // no peer: surplus full-relay peers go one at a time, as after IBD,
        // and peers past a lowered `-altslots` become ordinary outbounds.
        live!("maxoutboundfullrelay", maxoutboundfullrelay, |c, h| {
            for w in node::net::altslots::outbound_limit_warnings(c.maxoutboundfullrelay, 0) {
                tracing::warn!("{w}");
            }
            apply_outbound_slots(c, h)
        }),
        live!(
            "enable-dangerously-large-outbound-peer-limit",
            dangerous_outbound_limit,
            consumed_from_reloaded_config
        ),
        live!("altslots", altslots, |c, h| {
            for w in node::net::altslots::outbound_limit_warnings(0, c.altslots) {
                tracing::warn!("{w}");
            }
            apply_outbound_slots(c, h)
        }),
        live!("altprefer", altprefer, apply_outbound_slots),
        live!("altuatrust", altuatrust, apply_outbound_slots),
        live!("altfillwait", altfillwait, apply_outbound_slots),
        live!("altrotate", altrotate, apply_outbound_slots),
        live!("maxinboundperip", maxinboundperip, |c, h| {
            h.peer_manager.set_max_inbound_per_ip(c.maxinboundperip)
        }),
        live!("inboundrelaypercent", inboundrelaypercent, |c, h| {
            h.peer_manager
                .set_inbound_relay_percent(c.inboundrelaypercent)
        }),
        // Sizes a ring the peer manager allocates once; a resize would have to
        // decide which of the kept transactions to drop.
        restart!("blockreconstructionextratxn", blockreconstructionextratxn),
        // Read when a block is first announced; flipping it mid-flight would
        // announce one block both ways.
        restart!("cmpctblockprefill", cmpctblockprefill),
        restart!("cmpctblockprefillbytes", cmpctblockprefillbytes),
        live!("maxuploadtarget", max_upload_target, |c, h| {
            h.peer_manager.set_max_upload_target(c.max_upload_target)
        }),
        restart!("dns", dns),
        restart!("dnsseed", dnsseed),
        live!("discover", discover, |c, h| {
            h.peer_manager.set_discover(c.discover)
        }),
        restart!("forcednsseed", forcednsseed),
        restart!("fixedseeds", fixedseeds),
        live!("bantime", bantime, |c, h| {
            h.peer_manager.set_ban_duration_secs(c.bantime)
        }),
        live!("timeout", timeout, |c, h| {
            h.peer_manager.set_connect_timeout_ms(c.timeout)
        }),
        // Both are re-read from PeerManager atomics at each use (the
        // interval at the top of every rebroadcast pass, the threshold per
        // witness check), so a live push applies cleanly. An interval
        // change takes effect once the in-flight sleep completes.
        live!("rebroadcastinterval", rebroadcastinterval, |c, h| {
            h.peer_manager
                .set_rebroadcast_config(c.rebroadcastinterval, c.broadcastconfirmpeers)
        }),
        live!("broadcastconfirmpeers", broadcastconfirmpeers, |c, h| {
            h.peer_manager
                .set_rebroadcast_config(c.rebroadcastinterval, c.broadcastconfirmpeers)
        }),
        // Read at every flush, so it applies from the next one.
        live!("txannouncedelay", txannouncedelay, |c, h| {
            h.peer_manager.set_tx_announce_delay(c.txannouncedelay)
        }),
        restart!("onlynet", onlynet),
        restart!("deprecatedrpc", deprecatedrpc),
        restart!("signetseednode", signet_seed_nodes),
        restart!("signetchallenge", signet_challenge),
        restart!("maxtipage", maxtipage),
        restart!("minimumchainwork", minimumchainwork),
        restart!("peertimeout", peertimeout),
        // ---- Proxy / Tor ----
        restart!("proxy", proxy),
        restart!("proxyrandomize", proxyrandomize),
        restart!("privatebroadcast", privatebroadcast),
        restart!("onion", onion),
        restart!("torcontrol", torcontrol),
        restart_secret!("torpassword", torpassword),
        restart!("listenonion", listenonion),
        // ---- Consensus ----
        restart!("assumevalid", assumevalid),
        restart!("assumevalidage", assumevalidage),
        restart!("stopatheight", stopatheight),
        restart!("testactivationheight", test_activation_overrides),
        restart!("vbparams", vbparams_testdummy),
        // `-test` carries all four switches; any changing needs a restart.
        FieldSpec {
            key: "test",
            diff: |old, new| {
                let o = format!(
                    "{:?}",
                    (
                        old.regtest_bip94,
                        old.regtest_bip54,
                        old.regtest_checksigmux,
                        old.test_addrman
                    )
                );
                let n = format!(
                    "{:?}",
                    (
                        new.regtest_bip94,
                        new.regtest_bip54,
                        new.regtest_checksigmux,
                        new.test_addrman
                    )
                );
                if o != n { Some((o, n)) } else { None }
            },
            apply: None,
            sensitive: false,
        },
        restart!("checksigmuxrelay", checksigmux_relay),
        restart!("mocktime", mocktime),
        restart!("consensus", consensus),
        // ---- Indexing ----
        restart!("txindex", txindex),
        restart!("addressindex", addressindex),
        restart!("silentpaymentindex", silentpaymentindex),
        live!("addrindexsubscriptions", addrindexsubscriptions, |c, h| h
            .addr_sub_registry
            .set_max_subs(c.addrindexsubscriptions)),
        live!(
            "addrindexmaxfullrecompute",
            addrindexmaxfullrecompute,
            |c, h| h
                .addr_sub_registry
                .set_max_full_recompute(c.addrindexmaxfullrecompute)
        ),
        live!(
            "addrindexfullrecomputebudget",
            addrindexfullrecomputebudget,
            |c, h| h
                .addr_sub_registry
                .set_full_recompute_budget_ms(c.addrindexfullrecomputebudget)
        ),
        restart!("blockfilterindex", blockfilterindex),
        restart!("coinstatsindex", coinstatsindex),
        restart!("txospenderindex", txospenderindex),
        live!("peerblockfilters", peerblockfilters, |c, h| h
            .peer_manager
            .set_peer_serve_filters(c.peerblockfilters)),
        // ---- Mempool / relay policy ----
        // All map into a single `MempoolConfig` swapped atomically via
        // `reload_policy`; `accept_transaction` snapshots the policy at entry,
        // so the change governs subsequent admissions (admitted entries are not
        // re-evaluated). They share one apply that rebuilds the whole policy.
        live!("mempoolfullrbf", mempoolfullrbf, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("maxmempool", maxmempool, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        // Set once at startup: every mempool entry's adjusted size and the
        // fee-rate index are computed with it.
        restart!("bytespersigop", bytespersigop),
        live!("minrelaytxfee", minrelaytxfee, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("dustrelayfee", dustrelayfee, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("datacarrier", datacarrier, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("datacarriersize", datacarriersize, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("limitancestorcount", limitancestorcount, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("limitdescendantcount", limitdescendantcount, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("limitclustercount", limitclustercount, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("limitclustersize", limitclustersize, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("mempoolexpiry", mempoolexpiry, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        // `persistmempool` only governs save-on-shutdown behavior, which reads
        // the (reassigned) running config at exit — report rather than apply.
        live!(
            "persistmempool",
            persistmempool,
            consumed_from_reloaded_config
        ),
        live!("permitbaremultisig", permitbaremultisig, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        live!("acceptnonstdtxn", acceptnonstdtxn, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        // Quarantine-class byte budget — folded into the same MempoolConfig
        // reload as the other mempool knobs.
        live!("quarantinemempool", quarantinemempool, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        // The danger-gate opt-out. Updating MempoolConfig governs the gate, which
        // `apply_policyfile_reload` (running after this in the same SIGHUP) then
        // applies: flipping it *on* loads a previously-refused ruleset, and
        // flipping it *off* ejects a now-disallowed loaded policy even when the
        // file is unchanged (the handler re-checks the loaded ruleset, so the
        // sha-dedup can't strand a relay-withholding policy in strict mode).
        live!("allowdangerousfilters", allowdangerousfilters, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        // The publisher, its store and its RPCs exist from startup or not at all.
        restart!("nap", nap),
        restart!("napstorerecover", napstorerecover),
        restart!("napmaxattestations", napmaxattestations),
        // The aggregator likewise.
        restart!("napaggregator", napaggregator),
        restart!("napaggregatormax", napaggregatormax),
        // The survey's loop and store exist from startup or not at all.
        restart!("peersurvey", peersurvey),
        restart!("peersurveyinterval", peersurveyinterval),
        restart!("peersurveyprobes", peersurveyprobes),
        // The crawl's loop, book and limits exist from startup or not at
        // all.
        restart!("crawl", crawl),
        restart!("crawlconcurrency", crawlconcurrency),
        restart!("crawltorconcurrency", crawltorconcurrency),
        restart!("crawlrate", crawlrate),
        restart!("crawlliveness", crawlliveness),
        restart!("crawlmaxage", crawlmaxage),
        restart!("crawlnet", crawlnet),
        restart!("crawlbind", crawlbind),
        restart!("crawlproxy", crawlproxy),
        restart!("crawlseed", crawlseed),
        restart!("crawluacomment", crawluacomment),
        restart!("crawlprobes", crawlprobes),
        restart!("crawlexportkeyfile", crawlexportkeyfile),
        restart!("crawlexportmink", crawlexportmink),
        // Read once at startup, like every option outside the alt-slot set.
        restart!("peerflagpolicy", peerflagpolicy),
        // NOTE: `policyfile` is intentionally NOT a FieldSpec. Like the
        // `authfile` token store, its external file's *contents* are re-read on
        // every SIGHUP — even when the path is unchanged — by a dedicated handler
        // at the end of `reload_from_sighup` (the `TokenStore` precedent, §8). A
        // path-diff spec would miss in-place edits to the same file, so the whole
        // policy reload (path change, content change, and removal) lives there.
        // Streaming watch matcher prevout-metadata retention. Lives in the
        // mempool policy (captured at admission), so a SIGHUP change governs
        // subsequent admissions; entries already in the pool keep whatever they
        // were admitted with (mempool spend-side matching is best-effort).
        live!("streamprevoutmeta", stream_prevout_meta, |c, h| {
            h.mempool.reload_policy(mempool_config_from(c))
        }),
        // `-networkactive`: toggle P2P networking live (same effect as the
        // `setnetworkactive` RPC). Disabling disconnects all peers.
        live!("networkactive", networkactive, |c, h| {
            h.peer_manager.set_network_active(c.networkactive)
        }),
        // ---- Esplora ----
        restart!("esplora", esplora),
        restart!("esplorabind", esplora_bind),
        restart!("esploratlsbind", esplora_tls_bind),
        restart!("esploratlscert", esplora_tls_cert),
        restart!("esploratlskey", esplora_tls_key),
        restart!("esploramtls", esplora_mtls),
        restart!("esploramtlsclientca", esplora_mtls_client_ca),
        restart!("esploramtlsclientallow", esplora_mtls_client_allow),
        restart!("esploraprefix", esplora_prefix),
        restart!("esploracors", esplora_cors),
        restart!("esplorarequesttimeout", esplora_request_timeout),
        restart!("esploramaxconns", esplora_max_conns),
        restart!("esplorasseconns", esplora_sse_max_conns),
        restart!("esploramaxsockets", esplora_max_sockets),
        restart!("esploraproxyprotocol", esplora_proxy_protocol),
        // Each per-client limit resolves to two values, one for the PROXY
        // binds; a change to either needs a restart.
        restart_pair!(
            "esploraratelimit",
            esplora_rate_limit,
            esplora_proxy_bind_rate_limit
        ),
        restart_pair!(
            "esploramaxinflightperclient",
            esplora_max_inflight_per_client,
            esplora_proxy_bind_max_inflight_per_client
        ),
        restart_pair!(
            "esploramaxsseperclient",
            esplora_max_sse_per_client,
            esplora_proxy_bind_max_sse_per_client
        ),
        restart!("esploraproxybind", esplora_proxy_binds),
        restart!("esploraproxyauth", esplora_proxy_auth),
        restart!("broadcastratelimit", broadcast_rate_limit),
        restart!("broadcastratelimittotal", broadcast_rate_limit_total),
        restart!("esploraauth", esplora_auth),
        restart!("esploraauthbearer", esplora_auth_bearer),
        restart!("esploracookiefile", esplora_cookie_file),
        restart_secret!("esplorauserpass", esplora_userpass),
        // ---- Electrum ----
        restart!("electrum", electrum),
        restart!("electrumbind", electrum_bind),
        restart!("electrumtlsbind", electrum_tls_bind),
        restart!("electrumtlscert", electrum_tls_cert),
        restart!("electrumtlskey", electrum_tls_key),
        restart!("electrummtls", electrum_mtls),
        restart!("electrummtlsclientca", electrum_mtls_client_ca),
        restart!("electrummtlsclientallow", electrum_mtls_client_allow),
        restart!("addrindexmaxhistory", addrindexmaxhistory),
        restart!("electrummaxconns", electrum_max_conns),
        restart!("electrummaxconnsperip", electrum_max_conns_per_ip),
        restart!("electrumproxyprotocol", electrum_proxy_protocol),
        restart_pair!(
            "electrumratelimit",
            electrum_rate_limit,
            electrum_proxy_bind_rate_limit
        ),
        restart_pair!(
            "electrummaxsubsperclient",
            electrum_max_subs_per_client,
            electrum_proxy_bind_max_subs_per_client
        ),
        restart!("electrumproxybind", electrum_proxy_binds),
        restart!("electrummaxsubsperconn", electrum_max_subs_per_conn),
        restart!("electrumrequesttimeout", electrum_request_timeout),
        restart!("electrumidletimeout", electrum_idle_timeout),
        restart!("electrummaxbatchrequests", electrum_max_batch_requests),
        restart!("electrummaxreplybytes", electrum_max_reply_bytes),
        restart!(
            "electrummaxbroadcastpackagetxs",
            electrum_max_broadcast_package_txs
        ),
        restart!("electrumfeehistogramttl", electrum_fee_histogram_ttl),
        restart!("electrumbanner", electrum_banner),
        restart!("electrumservername", electrum_server_name),
        // ---- Stratum ----
        restart!("stratum", stratum),
        restart!("stratumbind", stratum_bind),
        restart!("stratumtlsbind", stratum_tls_bind),
        restart!("stratumtlscert", stratum_tls_cert),
        restart!("stratumtlskey", stratum_tls_key),
        restart!("stratummtls", stratum_mtls),
        restart!("stratummtlsclientca", stratum_mtls_client_ca),
        restart!("stratummtlsclientallow", stratum_mtls_client_allow),
        restart!("stratumaddress", stratum_address),
        restart!("stratumdifficulty", stratum_difficulty),
        restart!("stratummaxconns", stratum_max_conns),
        restart!(
            "stratumallowplaintextremote",
            stratum_allow_plaintext_remote
        ),
        restart!("stratumv2bind", stratum_v2_bind),
        restart!("stratumv2key", stratum_v2_key),
        restart!("stratumv2maxchannels", stratum_v2_max_channels),
        restart!("stratumv2jd", stratum_v2_jd),
        // ---- Storage / pruning / reindex ----
        // Not `restart!("prune", prune)`: `-prune=1` is manual mode, which
        // leaves the budget at 0, so comparing the budget alone would read a
        // switch between `-prune=0` and `-prune=1` as no change at all.
        FieldSpec {
            key: "prune",
            diff: |old, new| {
                let spelled = |c: &Config| {
                    if c.prune_manual {
                        "1".to_string()
                    } else {
                        c.prune.to_string()
                    }
                };
                let (o, n) = (spelled(old), spelled(new));
                if o != n { Some((o, n)) } else { None }
            },
            apply: None,
            sensitive: false,
        },
        restart!("pruneopreturn", opreturn_prune_depth),
        restart!("pruneopreturnsize", opreturn_prune_size),
        restart!("pruneopreturnpeers", opreturn_prune_peers),
        restart!("restoreopreturns", restore_opreturns),
        restart!("fastprune", fastprune),
        restart!("reindex", reindex),
        restart!("reindexchainstate", reindex_chainstate),
        restart!("upgradechainstate", upgradechainstate),
        restart!("checkblockindex", check_block_index),
        restart!("blocksxor", blocksxor),
        restart!("dbcache", dbcache),
        restart!("storageprofile", storage_profile),
        restart!("prefetchworkers", prefetch_workers),
        restart!("maxahead", max_ahead),
        restart!("maxopenfiles", max_open_files),
        restart!("rocksdbbackgroundjobs", rocksdb_background_jobs),
        restart!("rocksdbsubcompactions", rocksdb_subcompactions),
        restart!("rocksdbwalmb", rocksdb_wal_mb),
        restart!("compactiondiagintervalsecs", compaction_diag_interval_secs),
        restart!("compactionintervalsecs", compaction_interval_secs),
        restart!("compactionl0at", compaction_l0_at),
        restart!("ibdl0pauseat", ibd_l0_pause_at),
        restart!("stallwatchdogsecs", stall_watchdog_secs),
        restart!("stallabortsecs", stall_abort_secs),
        restart!("shadowqueuesize", shadow_queue_size),
        restart!("shadowqueuemb", shadow_queue_mb),
        restart!("shadowworkers", shadow_workers),
        // ---- Mining ----
        restart!("blockmaxweight", blockmaxweight),
        restart!("blockmintxfee", blockmintxfee),
        restart!("blockversion", blockversion),
        // ---- Events ----
        restart!("eventsnodeid", events_node_id),
        restart!("eventsregion", events_region),
        restart!("eventsgrpcbind", events_grpc_bind),
        restart!("eventsgrpclocalbind", events_grpc_local_binds),
        restart!("eventsgrpcallowremote", events_grpc_allow_remote),
        restart!("eventsgrpcauth", events_grpc_auth),
        // gRPC admission caps are applied when the sink is built at
        // startup; changing them requires a restart.
        restart!("eventsgrpcmaxconns", events_grpc_max_conns),
        restart!("eventsgrpcmaxsubscriptions", events_grpc_max_subscriptions),
        // events gRPC TLS: the acceptor is built when the sink binds at startup,
        // so changing any of these requires a restart (matches the RPC TLS keys).
        restart!("eventsgrpctlscert", events_grpc_tls_cert),
        restart!("eventsgrpctlskey", events_grpc_tls_key),
        restart!("eventsgrpcmtls", events_grpc_mtls),
        restart!("eventsgrpcmtlsclientca", events_grpc_mtls_client_ca),
        restart!("eventsgrpcmtlsclientallow", events_grpc_mtls_client_allow),
        restart!(
            "eventsgrpctlshandshaketimeout",
            events_grpc_tls_handshake_timeout
        ),
        restart!("eventszmqbind", events_zmq_bind),
        restart!("eventszmqhashtx", events_zmq_hashtx),
        restart!("eventszmqhashblock", events_zmq_hashblock),
        restart!("eventszmqmpevict", events_zmq_mpevict),
        restart!("eventszmqmpreplace", events_zmq_mpreplace),
        restart!("eventszmqmpconfirm", events_zmq_mpconfirm),
        restart!("eventszmqnodeevent", events_zmq_nodeevent),
        restart_zmqpub!("zmqpubhashblock", CoreZmqTopic::HashBlock),
        restart_zmqpub!("zmqpubhashtx", CoreZmqTopic::HashTx),
        restart_zmqpub!("zmqpubrawblock", CoreZmqTopic::RawBlock),
        restart_zmqpub!("zmqpubrawtx", CoreZmqTopic::RawTx),
        restart_zmqpub!("zmqpubsequence", CoreZmqTopic::Sequence),
        restart_zmqpubhwm!("zmqpubhashblockhwm", CoreZmqTopic::HashBlock),
        restart_zmqpubhwm!("zmqpubhashtxhwm", CoreZmqTopic::HashTx),
        restart_zmqpubhwm!("zmqpubrawblockhwm", CoreZmqTopic::RawBlock),
        restart_zmqpubhwm!("zmqpubrawtxhwm", CoreZmqTopic::RawTx),
        restart_zmqpubhwm!("zmqpubsequencehwm", CoreZmqTopic::Sequence),
        // Streaming WS/SSE transport: the listener is bound on the API
        // runtime at startup; changing the bind/auth posture requires a
        // restart (same disposition as the events-grpc listener).
        restart!("streamws", streamws_bind),
        restart!("streamwsallowremote", streamws_allow_remote),
        restart!("streamwsauth", streamws_auth),
        // Listener caps are bound at WsStreamServer construction (startup), so a
        // change takes effect on restart.
        restart!("streamwsmaxconns", streamws_max_conns),
        restart!("streamwsmaxsockets", streamws_max_sockets),
        restart!("streamwsmaxsubscriptions", streamws_max_subscriptions),
        restart!("streamwsmaxmessagebytes", streamws_max_message_bytes),
        // The matcher captures this cap when spawned at startup, so a change
        // takes effect on restart (same disposition as the listener caps).
        restart!("streammaxresyncblocks", stream_max_resync_blocks),
        // Prefix-watch granularity bounds bind at listener construction (startup).
        restart!("streamprefixminbits", stream_prefix_min_bits),
        restart!("streamprefixmaxbits", stream_prefix_max_bits),
        // ---- Webhooks / notifications ----
        // The notify shell-hooks are wired once at startup (only when a
        // command is configured), mirroring Core — changing one needs a
        // restart. startup/shutdown fire once per process lifetime.
        restart!("blocknotify", block_notify),
        restart!("alertnotify", alert_notify),
        restart!("startupnotify", startup_notify),
        restart!("shutdownnotify", shutdown_notify),
        live!("reorgwebhook", reorg_webhook, apply_webhook),
        live_secret!("reorgwebhooksecret", reorg_webhook_secret, apply_webhook),
        // ---- Health-alert thresholds (A3) ----
        // Retuning an alert must not need a restart: the operator is usually
        // retuning it *because* it is firing, and taking the node down to
        // silence a pager is the wrong trade. Each pushes into the shared
        // atomics the detector task reads on its next poll.
        live!("alerttipstallseconds", alert_tip_stall_seconds, |c, h| h
            .alert_thresholds
            .set_tip_stall_secs(c.alert_tip_stall_seconds)),
        live!("alertdiskfreemb", alert_disk_free_mb, |c, h| h
            .alert_thresholds
            .set_disk_free_mb(c.alert_disk_free_mb)),
        live!("alertmempoolfullpct", alert_mempool_full_pct, |c, h| h
            .alert_thresholds
            .set_mempool_full_pct(c.alert_mempool_full_pct)),
        live!("alertpeerfloor", alert_peer_floor, |c, h| h
            .alert_thresholds
            .set_peer_floor(c.alert_peer_floor)),
        live!("alertreorgdepth", alert_reorg_depth, |c, h| h
            .alert_thresholds
            .set_reorg_depth(c.alert_reorg_depth)),
        // ---- MCP ----
        restart!("mcp", mcp),
        restart!("mcpport", mcp_port),
        restart!("mcpbind", mcp_bind),
        restart!("mcpcert", mcp_tls_cert),
        restart!("mcpkey", mcp_tls_key),
        restart!("mcpmtls", mcp_mtls),
        restart!("mcpmtlsclientca", mcp_mtls_client_ca),
        restart!("mcpmtlsclientallow", mcp_mtls_client_allow),
        restart!("mcpauth", mcp_auth),
        restart!("mcpallowremote", mcp_allow_remote),
        // The allowlist is baked into the transport's config when the service
        // is constructed, so it moves with a restart like the rest of them.
        restart!("mcpallowedhost", mcp_allowed_hosts),
        // ---- Metrics / health ----
        restart!("metricsport", metricsport),
        restart!("metricsbind", metricsbind),
        restart!("metricstlsbind", metrics_tls_bind),
        restart!("metricstlscert", metrics_tls_cert),
        restart!("metricstlskey", metrics_tls_key),
        restart!("metricsmtls", metrics_mtls),
        restart!("metricsmtlsclientca", metrics_mtls_client_ca),
        restart!("metricsmtlsclientallow", metrics_mtls_client_allow),
        restart!("statuspage", statuspage),
        restart!("statusadvertise", statusadvertise),
    ]
}

/// Re-read the config file (CLI fixed) and apply/report each changed key.
///
/// Returns the new live `Config` (the caller swaps its running snapshot so the
/// next reload diffs against current state). On a parse/validation error the
/// running config is kept and an error is logged — the daemon never crashes on
/// a bad reload.
pub fn reload_from_sighup(handles: &ReloadHandles, running: &Config) -> Config {
    let mut new = match Config::from_cli(handles.cli.clone()) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(
                error = %e,
                "SIGHUP config reload failed — keeping running config"
            );
            return running.clone();
        }
    };
    // The startup descriptor split: caps still at their defaults run at the
    // values the budget fitted, so they are not reported as changed.
    crate::fd_budget::apply(&mut new, &handles.fd_fitted);

    let mut applied = 0usize;
    let mut restart_required = 0usize;
    for spec in field_specs() {
        if let Some((old, newv)) = (spec.diff)(running, &new) {
            // Redact secret material: report that the key changed, never the
            // value. The diff itself still ran, so the change is detected.
            let (old, newv) = if spec.sensitive {
                ("<redacted>".to_string(), "<redacted>".to_string())
            } else {
                (old, newv)
            };
            match spec.apply {
                Some(apply) => {
                    match apply {
                        Apply::Whole(f) => f(&new, handles),
                        Apply::Delta(f) => f(running, &new, handles),
                    }
                    applied += 1;
                    tracing::info!(
                        key = spec.key,
                        old = %old,
                        new = %newv,
                        "config reloaded: applied live"
                    );
                }
                None => {
                    restart_required += 1;
                    tracing::warn!(
                        key = spec.key,
                        old = %old,
                        new = %newv,
                        "config changed in file — restart required to take effect"
                    );
                }
            }
        }
    }

    // Independently re-read the unified-auth token file (if configured). This
    // is intentionally decoupled from the network/consensus config diff above:
    // a SIGHUP must pick up token edits — above all, revocations — even when no
    // `bitcoin.conf` key changed. A re-read error keeps the last-good table.
    if let Some(store) = &handles.token_store {
        match store.reload() {
            Ok(delta) => {
                if !delta.removed.is_empty() {
                    tracing::warn!(
                        revoked = ?delta.removed,
                        "auth token(s) revoked on reload"
                    );
                }
                if !delta.added.is_empty() {
                    tracing::info!(added = ?delta.added, "auth token(s) added on reload");
                }
                if delta.added.is_empty() && delta.removed.is_empty() {
                    tracing::debug!("auth token file reloaded: no token changes");
                }
            }
            Err(e) => tracing::error!(
                error = %e,
                path = %store.path().display(),
                "auth token file reload failed — keeping the last-good token table"
            ),
        }
    }

    // Outbound alert webhooks, same precedent: re-read the file's *contents*
    // on every SIGHUP, even when the path is unchanged. A failure keeps the
    // last-good dispatcher — an operator whose edit did not apply reads it in
    // the log, whereas an operator whose alerting silently stopped finds out
    // the next time something breaks.
    if let Some(reloader) = &handles.alert_reloader {
        // Which file this actually re-read. The reloader bound its path at
        // startup, so if `alertfile=` now names a different one, the contents
        // that just went live came from the OLD path. Saying "alertfile
        // reloaded" and naming that path is how #494 read as success: the
        // operator moved the file, got a line reporting a reload, and never
        // learned their new file was not the one in effect. The `restart!`
        // spec reports the path change separately; this makes the reload line
        // itself stop implying otherwise.
        let disposition = alertfile_disposition(new.alertfile.as_deref(), reloader.path());
        match reloader.apply() {
            Ok(hooks) => match disposition {
                AlertfilePath::InEffect => tracing::info!(
                    hooks,
                    path = %reloader.path().display(),
                    "alertfile reloaded"
                ),
                AlertfilePath::Changed => tracing::warn!(
                    hooks,
                    reloaded = %reloader.path().display(),
                    configured = %new.alertfile.as_deref().unwrap_or(reloader.path()).display(),
                    "alertfile contents reloaded from the path this node started with — the \
                     newly configured path needs a restart to take effect"
                ),
                AlertfilePath::Unconfigured => tracing::warn!(
                    hooks,
                    reloaded = %reloader.path().display(),
                    "alertfile contents reloaded, but alertfile= is no longer configured — the \
                     dispatcher this node started with keeps running until restart"
                ),
            },
            Err(e) => tracing::error!(
                error = %e,
                path = %reloader.path().display(),
                "alertfile reload failed — keeping the last-good webhook set"
            ),
        }
    }

    // Transaction-filtering policy file (§8), the `TokenStore` precedent:
    // re-read the external file's *contents* on every SIGHUP — even when the
    // path is unchanged — recompile, swap, and run the lossless re-placement
    // pass (I9). A compile error keeps the last-good ruleset; removing
    // `policyfile=` drops the engine and promotes everything held. Promotions
    // are announced through the bounded drain queue so a mass promotion never
    // bursts peers.
    apply_policyfile_reload(&new, handles);

    // Surface any reconciliation notes produced by re-reading the file
    // (e.g. Esplora ↔ txindex, prune auto-disable).
    for note in new.take_pending_notes() {
        match note.level {
            config::NoteLevel::Info => tracing::info!("{}", note.message),
            config::NoteLevel::Warn => tracing::warn!("{}", note.message),
        }
    }

    if applied == 0 && restart_required == 0 {
        tracing::info!("SIGHUP config reload: no changes detected");
    } else {
        tracing::info!(applied, restart_required, "SIGHUP config reload complete");
    }
    new
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Build a deterministic `Config` for tests: regtest, isolated empty
    /// datadir (so no `bitcoin.conf` is read), all other values at defaults.
    ///
    /// The `TempDir` is returned rather than dropped here because the `Config`
    /// keeps the datadir path: dropping it would hand back a config pointing at
    /// a directory that no longer exists. Callers bind it (`_dir`) to hold it
    /// open for the test. It used to be a `satd-reload-test-{pid}` directory
    /// that was never removed (#550).
    fn test_config() -> (Config, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli = config::parse_cli([
            "satd",
            "--regtest",
            "--datadir",
            dir.path().to_str().unwrap(),
        ])
        .expect("parse test CLI");
        (Config::from_cli(cli).expect("build test config"), dir)
    }

    /// Anti-drift guard: every known config-file key must have exactly one
    /// reload disposition (a `FieldSpec` or a `LOAD_ONLY_KEYS` entry). A new
    /// config key added without classification fails here, upholding the
    /// "never silently ignored" contract at the reload layer.
    #[test]
    fn every_config_key_is_classified() {
        let specs = field_specs();
        let spec_keys: HashSet<&str> = specs.iter().map(|s| s.key).collect();
        assert_eq!(
            spec_keys.len(),
            specs.len(),
            "duplicate key in field_specs()"
        );
        let load_only: HashSet<&str> = LOAD_ONLY_KEYS.iter().copied().collect();
        let handler_reload: HashSet<&str> = HANDLER_RELOAD_KEYS.iter().copied().collect();

        for key in config::KNOWN_CONFIG_KEYS {
            let covered =
                spec_keys.contains(key) || load_only.contains(key) || handler_reload.contains(key);
            assert!(
                covered,
                "config key {key:?} has no reload disposition — add it to \
                 field_specs() (restart!/live!), LOAD_ONLY_KEYS, or HANDLER_RELOAD_KEYS"
            );
        }
        // No stray keys: every classified key must be a real config key.
        let known: HashSet<&str> = config::KNOWN_CONFIG_KEYS.iter().copied().collect();
        for k in spec_keys
            .iter()
            .chain(load_only.iter())
            .chain(handler_reload.iter())
        {
            assert!(
                known.contains(k),
                "{k:?} is classified but is not in KNOWN_CONFIG_KEYS"
            );
        }
    }

    /// `live!` and `restart!` entries are correctly tagged.
    #[test]
    fn dispositions_are_tagged() {
        let specs = field_specs();
        let find = |k: &str| specs.iter().find(|s| s.key == k).unwrap();
        // A representative live key and a representative restart-only key.
        assert!(find("debug").apply.is_some(), "debug should be live");
        assert!(find("timeout").apply.is_some(), "timeout should be live");
        assert!(
            find("dbcache").apply.is_none(),
            "dbcache should be restart-only"
        );
        assert!(
            find("rpcport").apply.is_none(),
            "rpcport should be restart-only"
        );
    }

    /// `-crawlproxy` is read once, into the crawl's config at startup: a
    /// changed value is restart-required, never applied in place.
    #[test]
    fn crawlproxy_is_restart_only() {
        let specs = field_specs();
        let spec = specs
            .iter()
            .find(|s| s.key == "crawlproxy")
            .expect("crawlproxy has a FieldSpec");
        assert!(spec.apply.is_none(), "crawlproxy is restart-only");
    }

    /// An external-file key whose handler binds the path at startup must have a
    /// `restart!` spec, so a *path* change is reported rather than silently
    /// applied to the old file (#494).
    ///
    /// `alertfile` had a handler and no spec: changing `alertfile=` and sending
    /// SIGHUP re-read the previous file and logged "alertfile reloaded" naming
    /// a path that was no longer configured. That is the accept-and-ignore
    /// failure the config layer rejects unknown keys to prevent — and worse,
    /// because it reports success.
    #[test]
    fn path_bound_file_keys_report_a_path_change_as_restart_required() {
        let specs = field_specs();
        for key in ["authfile", "alertfile"] {
            let spec = specs.iter().find(|s| s.key == key).unwrap_or_else(|| {
                panic!("{key} must have a FieldSpec, not a handler entry alone")
            });
            assert!(
                spec.apply.is_none(),
                "{key} binds its path at startup, so a path change is restart-required"
            );
        }
        // Being in HANDLER_RELOAD_KEYS instead would satisfy the coverage test
        // while leaving the path change unreported — the exact hole in #494.
        assert!(
            !HANDLER_RELOAD_KEYS.contains(&"alertfile"),
            "alertfile is classified by its FieldSpec; listing it here too would \
             let a future removal of that spec pass the coverage test silently"
        );
        // `policyfile` genuinely is fully live, path included: its handler
        // matches on `new.policyfile`, so it reads whatever path the reloaded
        // config names. It correctly has no spec.
        assert!(
            HANDLER_RELOAD_KEYS.contains(&"policyfile"),
            "policyfile is handler-reloaded end to end"
        );
        assert!(
            !specs.iter().any(|s| s.key == "policyfile"),
            "policyfile must not also be restart-classified"
        );
    }

    /// The reload line must not claim a file is in effect when it isn't.
    ///
    /// Classifying `alertfile` as restart-required tells the operator the path
    /// change needs a restart, but the dispatcher's own log line still ran
    /// unconditionally: it said `alertfile reloaded` and named the path bound at
    /// startup. To an operator who has just edited `alertfile=`, that reads as
    /// the new file having taken effect — the same accept-and-ignore reading
    /// #494 was filed about, one layer down.
    #[test]
    fn the_alertfile_reload_line_distinguishes_the_running_file_from_the_configured_one() {
        use std::path::Path;
        let running = Path::new("/etc/satd/alerts.toml");

        assert_eq!(
            alertfile_disposition(Some(running), running),
            AlertfilePath::InEffect,
            "the ordinary case: contents re-read from the configured path"
        );
        assert_eq!(
            alertfile_disposition(Some(Path::new("/etc/satd/alerts-v2.toml")), running),
            AlertfilePath::Changed,
            "a moved file must not be reported as reloaded"
        );
        assert_eq!(
            alertfile_disposition(None, running),
            AlertfilePath::Unconfigured,
            "removing alertfile= leaves the dispatcher running until restart, \
             which the operator has to be told"
        );
    }

    /// The settings promoted to hot-reloadable in this change are all live.
    /// Guards against a refactor silently dropping one back to restart-only.
    #[test]
    fn tier1_keys_are_live() {
        let specs = field_specs();
        let find = |k: &str| specs.iter().find(|s| s.key == k).unwrap();
        for key in [
            "connect",
            "addnode",
            "seednode",
            "peerblockfilters",
            "addrindexsubscriptions",
            "addrindexmaxfullrecompute",
            "addrindexfullrecomputebudget",
            "persistmempool",
            "maxshutdownsecs",
            "reorgwebhook",
            "reorgwebhooksecret",
            // Retuning an alert must not require a restart — the operator is
            // usually retuning it because it is firing.
            "alerttipstallseconds",
            "alertdiskfreemb",
            "alertmempoolfullpct",
            "alertpeerfloor",
            "alertreorgdepth",
        ] {
            assert!(
                find(key).apply.is_some(),
                "{key:?} should be hot-reloadable (live)"
            );
        }
        // The peer-list keys act on the (old, new) delta, not the new value
        // alone — verify they use the delta apply path.
        for key in ["connect", "addnode", "seednode"] {
            assert!(
                matches!(find(key).apply, Some(Apply::Delta(_))),
                "{key:?} should use the delta apply (dial only added peers)"
            );
        }
    }

    /// The cluster limits reach the mempool, `-limitclustersize` from kvB
    /// to vbytes, and both are live.
    #[test]
    fn cluster_limits_reach_the_mempool_config() {
        let (mut c, _dir) = test_config();
        c.limitclustercount = 7;
        c.limitclustersize = 10;
        let m = mempool_config_from(&c);
        assert_eq!(m.max_cluster_count, 7);
        assert_eq!(m.max_cluster_vsize, 10_000);
        let specs = field_specs();
        for key in ["limitclustercount", "limitclustersize"] {
            assert!(
                specs.iter().find(|s| s.key == key).unwrap().apply.is_some(),
                "{key} is live"
            );
        }
    }

    /// `webhook_target_from` mirrors the config: `None` with no URL, else the
    /// URL plus optional secret. This is what the reload apply stores into the
    /// shared target the dispatcher reads.
    #[test]
    fn webhook_target_tracks_config() {
        let (mut c, _dir) = test_config();
        c.reorg_webhook = None;
        c.reorg_webhook_secret = None;
        assert!(webhook_target_from(&c).is_none(), "no URL => no target");

        c.reorg_webhook = Some("https://example.com/hook".to_string());
        c.reorg_webhook_secret = Some("s3cret".to_string());
        let t = webhook_target_from(&c).expect("target built");
        assert_eq!(t.url, "https://example.com/hook");
        assert_eq!(t.secret.as_deref(), Some("s3cret"));

        // URL without a secret => unsigned webhook.
        c.reorg_webhook_secret = None;
        assert!(webhook_target_from(&c).unwrap().secret.is_none());
    }

    /// The `diff` closures detect a change and report Debug-formatted values,
    /// across several field types (numeric, bool, Option, Vec, enum).
    #[test]
    fn diff_detects_changes() {
        let (base, _dir) = test_config();

        let mut changed = base.clone();
        changed.dbcache = base.dbcache + 64;
        let specs = field_specs();
        let dbcache = specs.iter().find(|s| s.key == "dbcache").unwrap();
        assert!(
            (dbcache.diff)(&base, &base).is_none(),
            "identical configs must not diff"
        );
        let (old, new) = (dbcache.diff)(&base, &changed).expect("dbcache change detected");
        assert_ne!(old, new);

        let mut bo = base.clone();
        bo.blocksonly = !base.blocksonly;
        let blocksonly = specs.iter().find(|s| s.key == "blocksonly").unwrap();
        assert!((blocksonly.diff)(&base, &bo).is_some());
    }

    /// Comparing a config to its own clone must yield NO changes for ANY spec.
    /// Guards against a field whose `Debug` output is non-deterministic (e.g. a
    /// future `HashMap`/`HashSet` config field), which would otherwise report
    /// "changed" on every reload and spam the log forever.
    #[test]
    fn identical_config_yields_no_changes() {
        let (c, _dir) = test_config();
        let same = c.clone();
        for spec in field_specs() {
            assert!(
                (spec.diff)(&c, &same).is_none(),
                "spec {:?} reported a change comparing a config to its own clone \
                 — likely a non-deterministic Debug field",
                spec.key
            );
        }
    }

    /// Secret-bearing keys must stay marked `sensitive` so the reload report
    /// redacts their values. Guards against a refactor that downgrades one of
    /// these to a plain `restart!` and leaks credentials into the log.
    #[test]
    fn secret_fields_are_marked_sensitive() {
        let specs = field_specs();
        let find = |key: &str| {
            specs
                .iter()
                .find(|s| s.key == key)
                .unwrap_or_else(|| panic!("secret key {key:?} missing from field_specs()"))
        };
        // Every secret-bearing key must redact its value in the report,
        // whether or not it is applied live.
        for key in [
            "rpcuser",
            "rpcpassword",
            "rpcauth",
            "torpassword",
            "esplorauserpass",
            "reorgwebhooksecret",
        ] {
            assert!(
                find(key).sensitive,
                "{key:?} holds secret material and must be marked sensitive \
                 (redacted in the reload report)"
            );
        }
        // Secrets wired into long-lived startup state stay restart-only.
        for key in ["torpassword", "esplorauserpass"] {
            assert!(find(key).apply.is_none(), "{key:?} must be restart-only");
        }
        // Live-rotatable secrets: applied live but still redacted in the
        // report. RPC credentials rotate via the shared auth handle; the
        // reorg-webhook secret via the shared dispatcher target.
        for key in ["rpcuser", "rpcpassword", "rpcauth", "reorgwebhooksecret"] {
            assert!(
                find(key).apply.is_some(),
                "{key:?} should be live (rotatable without restart)"
            );
        }
    }
}
