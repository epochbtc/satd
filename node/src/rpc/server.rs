use crate::chain::Chain;
use crate::chain::state::ChainState;
use crate::http_serve::serve_http_connection;
use crate::index::address::{AddressIndex, BackfillCommand, BackfillHandle};
use crate::mempool::fee::FeeEstimator;
use crate::mempool::history::MempoolHistory;
use crate::mempool::pool::Mempool;
use crate::net::manager::PeerManager;
use crate::rpc::admission::{AdmissionLayer, AdmissionState};
use crate::rpc::amounts::{
    annotate_units, default_unit, format_amount, format_feerate_sat_per_kvb,
};
use crate::rpc::auth::{AuthLayer, RpcAuth};
use crate::rpc::capability::{BatchRateLayer, CapabilityLayer, TokenRecheckLayer};
use crate::rpc::compat::{CoreHttpPreludeLayer, JsonRpcCompatLayer};
use crate::rpc::named_params::NamedParamsLayer;
use crate::warn_budget::WarnBudget;

use crate::rpc::params::{Args, core_int};
use crate::rpc::readonly::ReadOnlyLayer;
use crate::rpc::{access, address, blockchain, indexes, mining, network, psbt, rawtx, util};
use crate::storage::Store;
use jsonrpsee::server::middleware::rpc::RpcServiceBuilder;
use jsonrpsee::server::{
    Methods, RpcModule, ServerBuilder, ServerConfig, ServerHandle, stop_channel,
};
use jsonrpsee::types::ErrorObjectOwned;
use parking_lot::RwLock;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// The categories `help` prints, in order. `rpc_help.py::test_categories`
/// asserts exactly this list and this order.
const HELP_CATEGORIES: [&str; 7] = [
    "Blockchain",
    "Control",
    "Mining",
    "Network",
    "Rawtransactions",
    "Util",
    "Zmq",
];

/// The `help` listing: every registered method, in exactly one category.
///
/// This is the listing, not the set of answerable commands -- `help
/// <command>` asks the argument table instead, so a hidden method is
/// answerable without being advertised, as in Core. Everything registered
/// belongs here: an operator who cannot find a method in `help` has no way to
/// learn it exists. satd-only methods take the category of their closest Core
/// analogue, since Core has none to copy.
/// `help checkcrawlnode`: satd cannot verify `requester`, so the help says
/// who may hold the capability.
const CHECKCRAWLNODE_HELP: &str = "checkcrawlnode \"address\" ( \"requester\" )

Dial one address under the crawl's rules and report what the dial saw:
reachable, transport (v2 or v1), family. A node v1 does not reach is tried
once over BIP 324, so a v2-only node is reported reachable. Only when \"requester\" is given
and equals the address's IP, the answer also carries the crawl book's
record of the address, with the node ID the keyed crawl export gives it.
Writes nothing to the crawl book and counts toward no crawl metric.
At most 4 checks at once node-wide, and one check per IP every 10 minutes
(any port; an onion: per host).

Arguments:
1. address      (string, required) ip:port, an IP (the network's port), or
                host.onion[:port]
2. requester    (string, optional) the IP of the visitor the caller acts for

The node cannot verify \"requester\": it trusts the caller, so whoever can
call this RPC can learn the node ID of any clearnet address by naming its
IP. Grant crawl:check only to a site gateway's server-side token, never to
a browser or a third party, and treat that token like the export key. The
gateway must take the visitor's address from its own socket or from a
trusted proxy's header, never from a header the client can set.
";

const HELP_METHODS: &[(&str, &str)] = &[
    // == Blockchain ==
    ("dumptxoutset", "Blockchain"),
    ("getaddressbalance", "Blockchain"),
    ("getaddresshistory", "Blockchain"),
    ("getaddressutxos", "Blockchain"),
    ("getbestblockhash", "Blockchain"),
    ("getblock", "Blockchain"),
    ("getblockchaininfo", "Blockchain"),
    ("getblockcount", "Blockchain"),
    ("getblockfileaudit", "Blockchain"),
    ("getopreturnpruneinfo", "Blockchain"),
    ("getblockfilter", "Blockchain"),
    ("getblockfrompeer", "Blockchain"),
    ("getblockhash", "Blockchain"),
    ("getblockheader", "Blockchain"),
    ("getblockstats", "Blockchain"),
    ("getchainstates", "Blockchain"),
    ("getchaintips", "Blockchain"),
    ("getchaintxstats", "Blockchain"),
    ("getdeploymentinfo", "Blockchain"),
    ("getdifficulty", "Blockchain"),
    ("getibdprogress", "Blockchain"),
    ("getmempoolancestors", "Blockchain"),
    ("getmempoolcluster", "Blockchain"),
    ("getmempooldescendants", "Blockchain"),
    ("getmempoolentry", "Blockchain"),
    ("getmempoolhistory", "Blockchain"),
    ("getmempoolinfo", "Blockchain"),
    ("getmempoolsummary", "Blockchain"),
    ("getpolicyinfo", "Blockchain"),
    ("getquarantineentry", "Blockchain"),
    ("getquarantineinfo", "Blockchain"),
    ("getrawmempool", "Blockchain"),
    ("getreorghistory", "Blockchain"),
    ("getsilentpaymentblockdata", "Blockchain"),
    ("getstoragefootprint", "Blockchain"),
    ("gettxout", "Blockchain"),
    ("gettxoutproof", "Blockchain"),
    ("gettxoutsetinfo", "Blockchain"),
    ("gettxspendingprevout", "Blockchain"),
    ("invalidateblock", "Blockchain"),
    ("listquarantine", "Blockchain"),
    ("loadtxoutset", "Blockchain"),
    ("preciousblock", "Blockchain"),
    ("pruneblockchain", "Blockchain"),
    ("reconsiderblock", "Blockchain"),
    ("savemempool", "Blockchain"),
    ("scantxoutset", "Blockchain"),
    ("subscribemempool", "Blockchain"),
    ("unsubscribemempool", "Blockchain"),
    ("verifychain", "Blockchain"),
    ("verifytxoutproof", "Blockchain"),
    ("waitforblock", "Blockchain"),
    ("waitforblockheight", "Blockchain"),
    ("waitfornewblock", "Blockchain"),
    // == Control ==
    ("echo", "Control"),
    ("echoipc", "Control"),
    ("echojson", "Control"),
    ("getconfig", "Control"),
    ("getmemoryinfo", "Control"),
    ("getrpcinfo", "Control"),
    ("getserverstatus", "Control"),
    ("getsysteminfo", "Control"),
    ("getwarnings", "Control"),
    ("help", "Control"),
    ("logging", "Control"),
    ("setmocktime", "Control"),
    ("stop", "Control"),
    ("syncwithvalidationinterfacequeue", "Control"),
    ("uptime", "Control"),
    // == Mining ==
    ("estimatefees", "Mining"),
    ("generateblock", "Mining"),
    ("generatetoaddress", "Mining"),
    ("generatetodescriptor", "Mining"),
    ("getblocktemplate", "Mining"),
    ("getmininginfo", "Mining"),
    ("getnetworkhashps", "Mining"),
    ("getprioritisedtransactions", "Mining"),
    ("getstratuminfo", "Mining"),
    ("prioritisetransaction", "Mining"),
    ("submitblock", "Mining"),
    ("submitheader", "Mining"),
    // == Network ==
    ("addnode", "Network"),
    ("clearbanned", "Network"),
    ("disconnectnode", "Network"),
    ("getaddednodeinfo", "Network"),
    ("getaddrmaninfo", "Network"),
    ("getconnectioncount", "Network"),
    ("getcrawlinfo", "Network"),
    ("getcrawlnodes", "Network"),
    ("getcrawluseragents", "Network"),
    ("checkcrawlnode", "Network"),
    ("fingerprintnode", "Network"),
    ("dumpcrawlsnapshot", "Network"),
    ("getnettotals", "Network"),
    ("getnetworkinfo", "Network"),
    ("getnodeaddresses", "Network"),
    ("getorphaninfo", "Network"),
    ("getpeerbehavior", "Network"),
    ("getpeersurvey", "Network"),
    ("getpeersurveyuseragents", "Network"),
    ("getpeerinfo", "Network"),
    ("listbanned", "Network"),
    ("ping", "Network"),
    ("setban", "Network"),
    ("setnetworkactive", "Network"),
    // == Rawtransactions ==
    ("abortprivatebroadcast", "Rawtransactions"),
    ("analyzepsbt", "Rawtransactions"),
    ("combinepsbt", "Rawtransactions"),
    ("combinerawtransaction", "Rawtransactions"),
    ("converttopsbt", "Rawtransactions"),
    ("createpsbt", "Rawtransactions"),
    ("createrawtransaction", "Rawtransactions"),
    ("decodepsbt", "Rawtransactions"),
    ("decoderawtransaction", "Rawtransactions"),
    ("decodescript", "Rawtransactions"),
    ("finalizepsbt", "Rawtransactions"),
    ("getprivatebroadcastinfo", "Rawtransactions"),
    ("getrawtransaction", "Rawtransactions"),
    ("joinpsbts", "Rawtransactions"),
    ("policytest", "Rawtransactions"),
    ("sendrawtransaction", "Rawtransactions"),
    ("signrawtransactionwithkey", "Rawtransactions"),
    ("submitpackage", "Rawtransactions"),
    ("testmempoolaccept", "Rawtransactions"),
    ("utxoupdatepsbt", "Rawtransactions"),
    // == Util ==
    ("backfillindex", "Util"),
    ("cancelindex", "Util"),
    ("createnapattestation", "Util"),
    ("deriveaddresses", "Util"),
    ("estimaterawfee", "Util"),
    ("estimatesmartfee", "Util"),
    ("exportnapsnapshot", "Util"),
    ("getdescriptorinfo", "Util"),
    ("getindexinfo", "Util"),
    ("getnapreport", "Util"),
    ("getsatdindexinfo", "Util"),
    ("listnapaggregate", "Util"),
    ("listnapattestations", "Util"),
    ("pauseindex", "Util"),
    ("removenapattestation", "Util"),
    ("replaynapsnapshot", "Util"),
    ("resumeindex", "Util"),
    ("signmessagewithprivkey", "Util"),
    ("submitnapattestation", "Util"),
    ("validateaddress", "Util"),
    ("verifybip322", "Util"),
    ("verifymessage", "Util"),
    // == Zmq ==
    ("getzmqnotifications", "Zmq"),
    // == hidden ==
    // Core's own category for a command `help` answers for but never
    // advertises. The listing walks HELP_CATEGORIES, which does not
    // include this one, so a row here is excluded by construction rather
    // than by a filter someone has to remember.
    ("addconnection", "hidden"),
    ("sendmsgtopeer", "hidden"),
    ("generate", "hidden"),
    ("unsubscribemempool", "hidden"),
    ("addpeeraddress", "hidden"),
    ("getrawaddrman", "hidden"),
    ("getorphantxs", "hidden"),
    ("getmempoolfeeratediagram", "hidden"),
    // satd's test-only strip tool; registered only with `-allowteststrip`
    // on regtest.
    ("stripopreturns", "hidden"),
];

/// Core's `GetNetworkNames()`: every network `getaddrmaninfo` reports and
/// `getnodeaddresses` accepts, in Core's order.
const CORE_NETWORK_NAMES: [&str; 5] = ["ipv4", "ipv6", "onion", "i2p", "cjdns"];

/// Core's `ParseNetwork` (`src/netbase.cpp`), case-insensitive. `None` is
/// Core's `NET_UNROUTABLE`, which the RPCs report as "not recognized".
/// Core 31.0 removed the deprecated `tor` alias for `onion`; earlier
/// releases accept it with a warning.
fn parse_network_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    CORE_NETWORK_NAMES.into_iter().find(|n| *n == lower)
}

/// Max concurrent RPC connections per listener. Mirrors jsonrpsee's own
/// `ServerConfig` default (100). Used both as the inner `ConnectionGuard`
/// limit and as the plain-HTTP accept-level semaphore size, so the two
/// bounds can't drift. Also passed to the startup-status RPC.
pub const RPC_MAX_CONNECTIONS: u32 = 100;

/// Default number of `getmempoolsummary` top-by-ancestor-feerate rows.
/// Matches what the bundled TUI renders.
const DEFAULT_MEMPOOL_SUMMARY_TOP_N: u64 = 50;

/// Ceiling on `getmempoolsummary`'s `top_n`. Keeps the reply bounded by the
/// method's own contract rather than by the transport's body cap: 1000 rows
/// is on the order of 200 KB, whatever the mempool is doing.
const MAX_MEMPOOL_SUMMARY_TOP_N: u64 = 1_000;

/// Standard transaction version range — matches Core's `TX_MIN_STANDARD_VERSION`
/// and `TX_MAX_STANDARD_VERSION` (src/policy/policy.h).
const TX_VERSION_MIN: u32 = 1;
const TX_VERSION_MAX: u32 = 3;

/// Shared, mutable record of which optional listeners actually bound
/// at startup. Updated by the listener wiring after each successful
/// bind; read by `getserverstatus` to report runtime — not config —
/// status.
///
/// Why this exists: config intent and runtime reality diverge in two
/// cases the operator cares about. (1) The Esplora startup gate
/// silently skips binding when `--addressindex=0` is set with the
/// default `--esplora=1`; the daemon keeps running with no Esplora
/// listener. (2) The Electrum / Esplora completeness-marker gates can
/// fail in production datadirs even after the daemon comes up. A
/// status RPC that reads from `effective_config` would lie about both.
#[derive(Default)]
pub struct ServerListenerStatus {
    inner: RwLock<ServerListenerStatusInner>,
    /// The Stratum server, once bound; `getstratuminfo` reads it.
    stratum: RwLock<Option<crate::stratum::StratumHandle>>,
    /// The Core-compatible ZMQ publisher, once every `-zmqpub*` address is
    /// bound; `getzmqnotifications` and `/metrics` read it.
    core_zmq: RwLock<Option<Arc<crate::events::core_zmq::CoreZmqStatus>>>,
}

#[derive(Default, Clone)]
struct ServerListenerStatusInner {
    esplora: Option<String>,
    electrum: Option<String>,
    electrum_tls: Option<String>,
    /// `-esploraproxybind` / `-electrumproxybind` listeners, once bound.
    esplora_proxy: Option<Vec<String>>,
    electrum_proxy: Option<Vec<String>>,
    stratum: Option<String>,
    stratum_tls: Option<String>,
    stratum_v2: Option<String>,
    rpc_tls: Option<String>,
    events_grpc: Option<String>,
    /// `--events-grpc-local-bind` listeners, once bound.
    events_grpc_local: Option<Vec<String>>,
    streamws: Option<String>,
}

impl ServerListenerStatus {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    pub fn set_esplora(&self, bind: String) {
        self.inner.write().esplora = Some(bind);
    }
    pub fn set_electrum(&self, bind: String) {
        self.inner.write().electrum = Some(bind);
    }
    pub fn set_electrum_tls(&self, bind: String) {
        self.inner.write().electrum_tls = Some(bind);
    }
    pub fn set_esplora_proxy(&self, binds: Vec<String>) {
        self.inner.write().esplora_proxy = Some(binds);
    }
    pub fn set_electrum_proxy(&self, binds: Vec<String>) {
        self.inner.write().electrum_proxy = Some(binds);
    }
    pub fn set_stratum(&self, bind: String) {
        self.inner.write().stratum = Some(bind);
    }
    pub fn set_stratum_tls(&self, bind: String) {
        self.inner.write().stratum_tls = Some(bind);
    }
    pub fn set_stratum_handle(&self, handle: crate::stratum::StratumHandle) {
        *self.stratum.write() = Some(handle);
    }
    /// The Stratum server, once bound.
    pub fn stratum_handle(&self) -> Option<crate::stratum::StratumHandle> {
        self.stratum.read().clone()
    }
    pub fn set_core_zmq(&self, status: Arc<crate::events::core_zmq::CoreZmqStatus>) {
        *self.core_zmq.write() = Some(status);
    }
    /// The Core-compatible ZMQ publisher, if it is running.
    pub fn core_zmq(&self) -> Option<Arc<crate::events::core_zmq::CoreZmqStatus>> {
        self.core_zmq.read().clone()
    }
    pub fn set_stratum_v2(&self, bind: String) {
        self.inner.write().stratum_v2 = Some(bind);
    }
    pub fn set_rpc_tls(&self, bind: String) {
        self.inner.write().rpc_tls = Some(bind);
    }
    pub fn set_events_grpc(&self, bind: String) {
        self.inner.write().events_grpc = Some(bind);
    }
    pub fn set_events_grpc_local(&self, binds: Vec<String>) {
        self.inner.write().events_grpc_local = Some(binds);
    }
    pub fn set_streamws(&self, bind: String) {
        self.inner.write().streamws = Some(bind);
    }
    fn snapshot(&self) -> ServerListenerStatusInner {
        self.inner.read().clone()
    }
    /// The TLS RPC listener's bound address, once bound. A caller that
    /// bound port 0 reads the port the OS assigned from here.
    pub fn rpc_tls(&self) -> Option<String> {
        self.inner.read().rpc_tls.clone()
    }
    /// Whether Esplora is bound and serving.
    pub fn esplora_serving(&self) -> bool {
        self.inner.read().esplora.is_some()
    }
    /// Whether the Electrum server is bound, on its plain, TLS or PROXY
    /// listeners.
    pub fn electrum_serving(&self) -> bool {
        let inner = self.inner.read();
        inner.electrum.is_some() || inner.electrum_tls.is_some() || inner.electrum_proxy.is_some()
    }
}

/// TLS settings for the JSON-RPC server.
///
/// Operator-supplied PEM cert + key paths. Bitcoin Core's RPC is
/// HTTP-only; this is a satd-specific addition for operators who want
/// native TLS without a reverse proxy. Mirrors the Electrum / Esplora
/// TLS surfaces for ergonomic consistency.
///
/// `mtls_enabled` opts in to mutual TLS on this surface. When `true`,
/// `mtls_client_ca` MUST be `Some`; the rustls verifier rejects any
/// client without a CA-signed cert at handshake time. The mTLS path
/// is strictly additive — the existing HTTP Basic auth keeps running
/// on top unless the operator separately passes `--rpcdisableauth=1`
/// (which only takes effect on this TLS surface; the plain-HTTP
/// surface always keeps full auth).
#[derive(Debug, Clone)]
pub struct RpcTlsConfig {
    pub bind_addr: SocketAddr,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub mtls_enabled: bool,
    pub mtls_client_ca: Option<PathBuf>,
    pub mtls_client_allow: Vec<String>,
    /// Per-handshake wall-clock cap. Defaults to 10s (set by satd
    /// when constructing this struct); shorter than Electrum/Esplora
    /// (30s) because JSON-RPC clients are typically local or
    /// short-haul and a slow handshake is more likely a probe than a
    /// real client. Configurable via `--rpctlshandshaketimeout` so an
    /// operator behind a high-latency link can raise it.
    pub handshake_timeout: Duration,
    /// Hard cap on concurrent TLS connections (held until the
    /// connection closes). Defaults to 100, matching jsonrpsee's
    /// `ServerConfig::max_connections` so the TLS surface doesn't
    /// silently lose the cap the plain-HTTP path enforces via
    /// jsonrpsee's own Server::start path. (Review C1.)
    pub max_connections: usize,
}

/// Composite handle that stops every plain-HTTP listener and the
/// optional TLS surface. Returned by [`start`] so callers see a single
/// `.stop()` call regardless of how many plain-HTTP binds were
/// requested or whether TLS is enabled. Mirrors the shutdown
/// semantics of the plain-HTTP [`ServerHandle`] (i.e. an already-
/// stopped surface is not an error).
#[derive(Clone)]
pub struct RpcServerHandle {
    /// One handle per `--rpcbind` value. All share the same Methods +
    /// auth middleware; per-bind listeners exist purely so a node can
    /// bind several interfaces (the Bitcoin Core convention).
    plain: Vec<ServerHandle>,
    tls: Option<ServerHandle>,
    /// Handles for the opt-in read-only listener(s) (`-rpcreadonlybind`),
    /// one per bind. These run the same `Methods` behind the
    /// [`ReadOnlyLayer`] method filter, on the bounded API runtime rather
    /// than the consensus core. Empty when the read-only listener is not
    /// configured.
    readonly: Vec<ServerHandle>,
}

impl RpcServerHandle {
    /// Tell every plain-HTTP listener, the optional TLS surface, and any
    /// read-only listener to stop. Ignores `AlreadyStopped` errors so a
    /// previously-fired bridge or test teardown does not propagate to the
    /// caller.
    pub fn stop(&self) -> Result<(), jsonrpsee::server::AlreadyStoppedError> {
        if let Some(tls) = &self.tls {
            let _ = tls.stop();
        }
        // Stop every plain listener, ignoring `AlreadyStopped`. Each
        // plain surface has a bridge task that stops it as soon as the
        // process-wide shutdown watch fires (so it quits accepting
        // before the flush phase), which means by the time main's
        // explicit `stop()` runs the handle is usually already stopped.
        // `AlreadyStoppedError` is the only error this can yield and it
        // means the desired end state (stopped) already holds, so
        // swallowing it keeps `stop()` idempotent — callers `.expect()`
        // success here during shutdown.
        for h in &self.plain {
            let _ = h.stop();
        }
        // Read-only listeners get the same idempotent stop. They also
        // carry a shutdown-watch bridge, so they are usually already
        // stopped by the time this runs.
        for h in &self.readonly {
            let _ = h.stop();
        }
        Ok(())
    }

    /// Resolves once every listener has stopped and every call it accepted
    /// has been answered. A stopped listener accepts nothing new, but a call
    /// already running goes on: a `sendrawtransaction` admitting into the
    /// mempool, a `generatetoaddress` connecting blocks. jsonrpsee resolves
    /// `ServerHandle::stopped` when the last `StopHandle` is dropped, and the
    /// accept loop, each open connection and the service it calls all hold
    /// one. Core's `StopHTTPServer` waits for its worker threads the same
    /// way before `Shutdown()` dumps the mempool and flushes the chainstate.
    pub async fn stopped(&self) {
        // In turn: done once the slowest is, so the order costs nothing.
        for h in self.plain.iter().chain(&self.tls).chain(&self.readonly) {
            h.clone().stopped().await;
        }
    }
}

/// Configuration for the opt-in read-only JSON-RPC listener.
///
/// When `Some(..)` is passed to [`start`], satd binds one additional
/// listener per `bind_addr` that serves the **same** `Methods` as the main
/// listener but behind the [`ReadOnlyLayer`] method filter — only read and
/// mempool-submit methods are dispatched (see [`crate::rpc::access`]). These
/// listeners run on `api_handle` (the bounded API runtime) rather than the
/// consensus core, so a flood of consumer read traffic cannot starve block
/// connection. They reuse the main listener's auth (same credentials) and
/// have their own admission budget.
pub struct ReadOnlyListener {
    /// Bind addresses (`-rpcreadonlybind`). Non-empty enables the listener.
    pub bind_addrs: Vec<SocketAddr>,
    /// Source-address allowlist (`-rpcreadonlyallowip`), independent of the
    /// main listener's `-rpcallowip`.
    pub allowip: Vec<crate::rpc::allowip::IpAllowEntry>,
    /// Admission concurrency / backlog for this listener
    /// (`-rpcreadonlythreads` / `-rpcreadonlyworkqueue`), independent of the
    /// main listener's `-rpcthreads`/`-rpcworkqueue` budget.
    pub rpc_threads: usize,
    pub rpc_workqueue: usize,
    /// Optional TLS surface for the read-only listener (`-rpcreadonlytls*` /
    /// `-rpcreadonlymtls*`). `None` = plain-HTTP only. Serves the same
    /// read-only-filtered methods over TLS (and optional mTLS) on the API
    /// runtime, mirroring the main listener's TLS surface.
    pub tls: Option<RpcTlsConfig>,
    /// Handle to the bounded API runtime the listener's accept loop and
    /// per-connection tasks run on.
    pub api_handle: tokio::runtime::Handle,
}

// Core-compatible JSON type name for error messages, and the non-poisoning
// positional-argument reader every handler uses. See `crate::rpc::params`.
use crate::rpc::params::json_type_name;

/// Read the `outputs` argument out of the raw JSON params, preserving key
/// order *and* duplicate keys, as a list of one-key objects.
///
/// `serde_json::Map` silently collapses duplicate keys; Core's `UniValue`
/// keeps them (`pushKVEnd`) and `ParseOutputs` walks `getKeys()` in order. So
/// the duplicate has to be recovered before serde sees it — but recovering it
/// as an ordered *sequence* rather than as a "duplicate found" verdict is what
/// lets `parse_outputs` apply Core's checks, in Core's order, to the object
/// form and the array form alike.
///
/// Reporting the duplicate here instead put the dedup check *first*, ahead of
/// the address decode and the amount parse that Core runs before it — so a
/// repeated invalid address came back as `duplicated address` where Core says
/// `Invalid Bitcoin address`, and a repeated address with a bad amount hid the
/// amount error. It also left `createpsbt`, which had no such scan, with no
/// duplicate detection at all.
///
/// Returns `None` when the element is absent or is not an object, in which
/// case the ordinarily-parsed value is used unchanged.
fn raw_outputs_sequence(raw_params: &str, index: usize) -> Option<Vec<serde_json::Value>> {
    // The params are a JSON array: [inputs, outputs, ...].
    // We need to extract the second element as raw JSON.
    let trimmed = raw_params.trim();
    if !trimmed.starts_with('[') {
        return None;
    }

    // Use serde_json's streaming deserializer to walk the array without
    // collapsing duplicate keys: parse each element as a RawValue.
    let elements: Vec<&serde_json::value::RawValue> = serde_json::from_str(trimmed).ok()?;
    let outputs_raw = elements.get(index)?;
    let outputs_str = outputs_raw.get();

    // Only objects; an array already carries its own order and duplicates.
    if !outputs_str.trim_start().starts_with('{') {
        return None;
    }

    // Collect every key/value pair in source order. Linear in the input --
    // the previous version compared each key against a `Vec` of the ones
    // before it, which is quadratic, and `createrawtransaction` is reachable
    // on the read-only listener with a body limit measured in megabytes.
    struct OrderedPairs;

    impl<'de> serde::de::Visitor<'de> for OrderedPairs {
        type Value = Vec<serde_json::Value>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "a JSON object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                let value: serde_json::Value = map.next_value()?;
                let mut one = serde_json::Map::with_capacity(1);
                one.insert(key, value);
                out.push(serde_json::Value::Object(one));
            }
            Ok(out)
        }
    }

    let mut de = serde_json::Deserializer::from_str(outputs_str);
    serde::Deserializer::deserialize_any(&mut de, OrderedPairs).ok()
}

/// Shared state for RPC handlers.
/// The network data directory (Core's `GetDataDirNet`), from the effective
/// config. `None` when the config carries no datadir — embedded uses only.
/// Core's `AmountFromValue` (`rpc/util.cpp`): a number or a decimal string in
/// BTC, converted to satoshis and bounded by `MoneyRange`. Absent or JSON null
/// takes the default.
fn parse_btc_amount_arg(
    raw: Option<&serde_json::Value>,
    default_sat: u64,
) -> Result<u64, ErrorObjectOwned> {
    const MAX_MONEY_SAT: f64 = 21_000_000.0 * 100_000_000.0;
    let btc = match raw {
        None | Some(serde_json::Value::Null) => return Ok(default_sat),
        Some(serde_json::Value::Number(n)) => n.as_f64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<f64>().ok(),
        Some(_) => {
            return Err(ErrorObjectOwned::owned(
                -3,
                "Amount is not a number or string",
                None::<()>,
            ));
        }
    };
    let Some(btc) = btc.filter(|v| v.is_finite()) else {
        return Err(ErrorObjectOwned::owned(-3, "Invalid amount", None::<()>));
    };
    let sat = (btc * 100_000_000.0).round();
    if !(0.0..=MAX_MONEY_SAT).contains(&sat) {
        return Err(ErrorObjectOwned::owned(
            -3,
            "Amount out of range",
            None::<()>,
        ));
    }
    Ok(sat as u64)
}

/// `submitpackage`'s refusal under `-privatebroadcast`, naming the option.
pub const PACKAGES_REFUSED_UNDER_PRIVATE_BROADCAST: &str = "Package submission is not available with -privatebroadcast: satd broadcasts single transactions privately but has no private package broadcast, and does not announce a package to every peer instead. Submit the transactions one at a time, or restart without -privatebroadcast.";

/// `getprivatebroadcastinfo` and `abortprivatebroadcast` with
/// `-privatebroadcast` off: Core v32.1's method-not-found error, its text
/// naming satd in place of Bitcoin Core.
pub const PRIVATE_BROADCAST_NOT_ENABLED: &str =
    "Private broadcast is not enabled. Ensure you're running satd with -privatebroadcast=1.";

fn private_broadcast_method_not_found() -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32601, PRIVATE_BROADCAST_NOT_ENABLED, None::<()>)
}

/// Core's `ParseFeeRate` (`rpc/util.cpp`): `AmountFromValue`, then a hard
/// ceiling — a rate of one whole BTC per kvB or more is refused outright,
/// because at that point the caller has almost certainly confused the units.
fn parse_fee_rate_arg(
    raw: Option<&serde_json::Value>,
    default_sat_per_kvb: u64,
) -> Result<u64, ErrorObjectOwned> {
    let rate = parse_btc_amount_arg(raw, default_sat_per_kvb)?;
    if rate >= 100_000_000 {
        return Err(ErrorObjectOwned::owned(
            -8,
            "Fee rates larger than or equal to 1BTC/kvB are not accepted",
            None::<()>,
        ));
    }
    Ok(rate)
}

fn net_datadir_from(ctx: &RpcContext) -> Option<std::path::PathBuf> {
    let base = ctx
        .effective_config
        .get("datadir")
        .and_then(|v| v.as_str())
        .map(std::path::PathBuf::from)?;
    let chain = ctx.chain_state.chain;
    Some(match chain {
        Chain::Main => base,
        Chain::Testnet3 | Chain::Testnet4 | Chain::Testnet5 | Chain::Regtest => {
            base.join(chain.datadir_name().expect("not mainnet"))
        }
        // A custom signet's own directory (#1271), as satd's config names it.
        Chain::Signet => base.join(crate::validation::signet::signet_data_dir(
            ctx.chain_state.signet_challenge(),
        )),
    })
}

/// `path` as `dumptxoutset` resolves it: an absolute path as given, a
/// relative one against the network datadir.
fn resolve_datadir_path(
    ctx: &RpcContext,
    path: &str,
) -> Result<std::path::PathBuf, ErrorObjectOwned> {
    let p = std::path::Path::new(path);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    net_datadir_from(ctx)
        .map(|d| d.join(p))
        .ok_or_else(|| ErrorObjectOwned::owned(-1, "datadir not available in config", None::<()>))
}

/// How the node prunes, from the effective config. Read by
/// `getblockchaininfo` and `pruneblockchain`.
fn prune_mode_from(ctx: &RpcContext) -> blockchain::PruneMode {
    if ctx
        .effective_config
        .get("prune_manual")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return blockchain::PruneMode::Manual;
    }
    match ctx.effective_config.get("prune").and_then(|v| v.as_u64()) {
        Some(mb) if mb > 0 => blockchain::PruneMode::Automatic(mb),
        _ => blockchain::PruneMode::Off,
    }
}

pub struct RpcContext {
    pub chain_state: Arc<ChainState>,
    pub mempool: Arc<Mempool>,
    pub peer_manager: Arc<PeerManager>,
    pub fee_estimator: Arc<FeeEstimator>,
    pub shutdown_tx: watch::Sender<bool>,
    pub start_time: std::time::Instant,
    /// Observed at startup from the clean-shutdown marker. `true` if the
    /// previous process wrote the marker during a successful flush; `false`
    /// on first boot or after a crash / timed-out shutdown.
    pub last_shutdown_clean: bool,
    /// Live log-category control for the `logging` RPC. `None` in embedded
    /// uses and tests that do not install a subscriber, where the RPC reports
    /// an empty category set rather than inventing one.
    pub log_control: Option<Arc<dyn crate::rpc::logging::LogControl>>,
    /// Pre-rendered effective-config view for the `getconfig` RPC.
    /// Computed once at startup (the server does not hot-reload config).
    /// Secret fields (passwords) are already redacted by the producer.
    pub effective_config: serde_json::Value,
    /// Ring of periodic mempool snapshots for `getmempoolhistory`.
    /// `None` when the history log failed to open at startup — in that
    /// case the RPC returns an empty snapshot list rather than lying
    /// with a synthetic fallback store.
    pub mempool_history: Option<Arc<MempoolHistory>>,
    /// Address-history index. Read surface for the `getaddress*` RPCs
    /// and (in M+1 milestones) the Electrum / Esplora handlers.
    pub address_index: Arc<dyn AddressIndex>,
    /// Whether the address-history index is enabled at runtime —
    /// used by `getindexinfo` to populate the `enabled` field.
    pub address_index_enabled: bool,
    /// Optional handle to the deferred-backfill task (M7). Drives
    /// `getindexinfo`, `backfillindex`, `pause/resume/cancel`. Tests
    /// without a backfill thread skip wiring; the RPCs return
    /// "not initialized" errors in that case.
    pub backfill: Option<Arc<BackfillHandle>>,
    /// Channel to the backfill supervisor task. `Some` when the
    /// supervisor is running; `None` when the binary was built without
    /// the supervisor wired (tests, embedded uses).
    pub backfill_cmd_tx: Option<tokio::sync::mpsc::Sender<BackfillCommand>>,
    /// Whether the BIP 352 silent-payment index is enabled at runtime —
    /// used by `getindexinfo` and `backfillindex` to populate the
    /// `silentpayments.enabled` field and gate backfill requests.
    pub sp_index_enabled: bool,
    /// SP-index backfill handle. `Some` when the SP-index supervisor is
    /// wired (default in production); `None` for tests without a backfill
    /// thread. Always compiled — the SP index follows the address-index
    /// model, not a cargo feature.
    pub sp_backfill: Option<Arc<crate::index::silent_payments::BackfillHandle>>,
    /// Channel to the SP-index backfill supervisor task.
    pub sp_backfill_cmd_tx:
        Option<tokio::sync::mpsc::Sender<crate::index::silent_payments::BackfillCommand>>,
    /// Whether `-txindex` was explicitly enabled at runtime. Used by
    /// `getindexinfo` to decide whether to include the `"txindex"`
    /// entry in the Core-compatible response.
    pub txindex_enabled: bool,
    /// Whether `-coinstatsindex` was explicitly enabled at runtime.
    /// satd does not implement this index; the flag is accepted so a Core
    /// `bitcoin.conf` drops in unchanged, and `getindexinfo` reports it
    /// **never synced** — telling a client following Core's poll-then-query
    /// pattern that the data is ready would hand it answers satd computes for
    /// the tip only. See `rpc::indexes`.
    pub coinstatsindex_enabled: bool,
    /// Whether `-txospenderindex` was explicitly enabled at runtime.
    /// `getindexinfo` reports its real completeness, read from the store's
    /// `spent_complete` marker — not a constant. See `rpc::indexes`.
    pub txospenderindex_enabled: bool,
    /// Runtime listener status — read by `getserverstatus`. Mutated by
    /// the satd binary after each optional listener (Esplora,
    /// Electrum, Electrum TLS) successfully binds.
    pub listener_status: Arc<ServerListenerStatus>,
    /// Whether the BIP 158 filter index is enabled at runtime — used
    /// by `getindexinfo` and `getserverstatus` to populate the
    /// `block_filter_index.enabled` field.
    #[cfg(feature = "block-filter-index")]
    pub blockfilterindex_enabled: bool,
    /// Read-side handle for the BIP 158 compact-block-filter index.
    /// `getblockfilter` reads through this. `None` when the binary
    /// was constructed without the filter index wired.
    #[cfg(feature = "block-filter-index")]
    pub filter_index: Option<Arc<dyn node_filter_index::FilterIndex>>,
    /// Filter-index backfill handle. `Some` when the filter-index
    /// supervisor is wired (default in production); `None` for tests
    /// without a backfill thread.
    #[cfg(feature = "block-filter-index")]
    pub filter_backfill: Option<Arc<crate::index::filter::BackfillHandle>>,
    /// Channel to the filter-index backfill supervisor task.
    #[cfg(feature = "block-filter-index")]
    pub filter_backfill_cmd_tx:
        Option<tokio::sync::mpsc::Sender<crate::index::filter::BackfillCommand>>,
    /// Single-flight guard for `getblockfileaudit`. The audit performs a
    /// full `block_index` scan plus an 8-byte seek+read per indexed
    /// block — ~minute-scale on mainnet — so concurrent invocations
    /// would multiply the disk pressure and tie up `spawn_blocking`
    /// workers. Set to `true` while an audit is in flight; released by
    /// the RAII guard `AuditInflightGuard`.
    pub blockfile_audit_running: Arc<std::sync::atomic::AtomicBool>,
    /// The NAP publisher, `Some` with `-nap=1`. The NAP RPCs answer an
    /// error without it.
    pub nap: Option<Arc<crate::nap::Publisher>>,
    /// The NAP aggregator's pulls and set, `Some` with `-napaggregator=1`.
    pub nap_aggregator: Option<Arc<crate::nap::pull::Puller>>,
}

/// RAII guard that releases the [`RpcContext::blockfile_audit_running`]
/// flag on drop. Acquire via
/// [`try_acquire_blockfile_audit`]; the only correct way to release the
/// flag is letting the guard drop, so a panic mid-audit doesn't strand
/// the flag in `true` (which would lock out the RPC for the lifetime
/// of the process).
struct AuditInflightGuard {
    flag: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for AuditInflightGuard {
    fn drop(&mut self) {
        self.flag.store(false, std::sync::atomic::Ordering::Release);
    }
}

fn try_acquire_blockfile_audit(
    flag: &Arc<std::sync::atomic::AtomicBool>,
) -> Option<AuditInflightGuard> {
    flag.compare_exchange(
        false,
        true,
        std::sync::atomic::Ordering::AcqRel,
        std::sync::atomic::Ordering::Acquire,
    )
    .ok()
    .map(|_| AuditInflightGuard { flag: flag.clone() })
}

/// The estimator mode enum lives in the node library now, shared by every
/// fee surface (RPC, MCP, Esplora, Electrum). Re-exported here so existing
/// `EstimateMode` references in this module keep resolving.
pub use crate::mempool::estimate::EstimateMode;

/// `estimatesmartfee`'s `options` argument (Core 32.1).
struct EstimateSmartFeeOptions {
    fee_rate_estimator: crate::mempool::estimate::FeeRateEstimator,
    verbosity: i64,
}

/// Parse `estimatesmartfee`'s `options` with Core 32.1's type checks
/// (`rpc/fees.cpp`): an object or null, `fee_rate_estimator` a string and
/// `verbosity` an integer. satd is more lenient than Core in two ways
/// (`CORE_DIFFERENCES.md`): an unknown `fee_rate_estimator` value means
/// `auto` rather than `-8`, and an unknown key is ignored rather than
/// refused with `-3 Unexpected key`.
fn parse_estimatesmartfee_options(
    arg: Option<&serde_json::Value>,
) -> Result<EstimateSmartFeeOptions, ErrorObjectOwned> {
    let mut out = EstimateSmartFeeOptions {
        fee_rate_estimator: crate::mempool::estimate::FeeRateEstimator::Auto,
        verbosity: 1,
    };
    let obj = match arg {
        None | Some(serde_json::Value::Null) => return Ok(out),
        Some(serde_json::Value::Object(obj)) => obj,
        Some(other) => {
            return Err(ErrorObjectOwned::owned(
                -3,
                format!(
                    "JSON value of type {} is not of expected type object",
                    json_type_name(other),
                ),
                None::<()>,
            ));
        }
    };
    let field_type_error = |field: &str, value: &serde_json::Value, want: &str| {
        ErrorObjectOwned::owned(
            -3,
            format!(
                "JSON value of type {} for field {field} is not of expected type {want}",
                json_type_name(value),
            ),
            None::<()>,
        )
    };
    match obj.get("fee_rate_estimator") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(s)) => {
            out.fee_rate_estimator = crate::mempool::estimate::FeeRateEstimator::parse(Some(s));
        }
        Some(other) => return Err(field_type_error("fee_rate_estimator", other, "string")),
    }
    match obj.get("verbosity") {
        None | Some(serde_json::Value::Null) => {}
        Some(v @ serde_json::Value::Number(n)) => {
            out.verbosity = n
                .as_i64()
                .ok_or_else(|| field_type_error("verbosity", v, "integer"))?;
        }
        Some(other) => return Err(field_type_error("verbosity", other, "number")),
    }
    // Any other key is ignored. Core refuses it (`Unexpected key`); satd
    // treats it as it treats an unknown `fee_rate_estimator` value, and
    // answers (CORE_DIFFERENCES.md).
    Ok(out)
}

/// Start the JSON-RPC HTTP server with authentication.
///
/// `bind_addrs` is the list of plain-HTTP bind addresses (one or more,
/// per `--rpcbind`). Each gets its own listener task; all share the
/// same auth + Methods (Arc-backed, cheap to clone). When `tls` is
/// `Some`, also binds a parallel HTTPS listener using the supplied
/// PEM cert + key. The plain-HTTP path is unchanged from the no-TLS
/// configuration; TLS is purely additive. The returned
/// [`RpcServerHandle`] stops every plain listener AND the TLS surface
/// on `.stop()`.
///
/// `allowip` is the parsed `-rpcallowip` source-address allowlist and is
/// ENFORCED per request: each plain-HTTP listener runs a manual accept
/// loop (jsonrpsee's high-level `Server::start()` never surfaces the
/// peer `SocketAddr` to the HTTP middleware, so a tower layer can't see
/// it). A connection whose source IP is neither loopback nor inside a
/// listed CIDR is closed without a reply, as Core v32 does, and never
/// reaches the RPC methods. An empty allowlist means loopback-only; the static
/// "must allowlist before exposing" check in `Config::load` keeps a
/// non-loopback bind from ever running without an allowlist.
#[allow(clippy::too_many_arguments)]
pub async fn start(
    // One per `-rpcbind`. A bind the startup listener hands over carries its
    // socket, still bound, so the port never closes between the two (#1503).
    binds: Vec<RpcBind>,
    allowip: Vec<crate::rpc::allowip::IpAllowEntry>,
    tls: Option<RpcTlsConfig>,
    auth: Arc<RpcAuth>,
    // `tls_auth` is applied to the TLS surface only. `None` (the
    // common case) means "same as `auth`". `Some(Arc::new(RpcAuth::
    // Disabled))` is the mTLS escape hatch: clients prove identity
    // via the rustls handshake and the AuthLayer becomes a pass-
    // through. The plain-HTTP surface always uses `auth` unchanged —
    // disabling on plain HTTP would open a no-auth port. satd's
    // config-load validation enforces "Disabled requires mTLS"; this
    // layer accepts whatever the caller passes.
    tls_auth: Option<Arc<RpcAuth>>,
    // Unified-auth bearer-token store, `Some` only when `-rpcauthbearer` is set
    // (which requires `authfile`). When present, the full read/write listeners
    // (plain + TLS) additionally accept `Authorization: Bearer <token>` and
    // enforce per-method capabilities; the operator credential keeps full
    // access. `None` is today's behavior (operator-only, no capability filter).
    bearer: Option<Arc<satd_auth::TokenStore>>,
    // RPC admission control (Bitcoin Core `-rpcthreads` / `-rpcworkqueue`).
    // Bounds concurrent in-flight method calls and the backlog allowed to
    // wait before shedding with HTTP 429. Shared across the plain-HTTP and
    // TLS surfaces as a single node-wide RPC work budget.
    rpc_threads: usize,
    rpc_workqueue: usize,
    // Per-connection request timeout (Bitcoin Core `-rpcservertimeout`).
    // `None` disables. `Some(dur)` is the budget a client gets to deliver a
    // complete request — head (hyper's `header_read_timeout`) and body (the
    // compat layer's collect) — and to sit idle between keep-alive requests.
    header_read_timeout: Option<Duration>,
    chain_state: Arc<ChainState>,
    mempool: Arc<Mempool>,
    peer_manager: Arc<PeerManager>,
    fee_estimator: Arc<FeeEstimator>,
    shutdown_tx: watch::Sender<bool>,
    last_shutdown_clean: bool,
    effective_config: serde_json::Value,
    mempool_history: Option<Arc<MempoolHistory>>,
    address_index: Arc<dyn AddressIndex>,
    address_index_enabled: bool,
    backfill: Option<Arc<BackfillHandle>>,
    backfill_cmd_tx: Option<tokio::sync::mpsc::Sender<BackfillCommand>>,
    sp_index_enabled: bool,
    sp_backfill: Option<Arc<crate::index::silent_payments::BackfillHandle>>,
    sp_backfill_cmd_tx: Option<
        tokio::sync::mpsc::Sender<crate::index::silent_payments::BackfillCommand>,
    >,
    txindex_enabled: bool,
    coinstatsindex_enabled: bool,
    txospenderindex_enabled: bool,
    listener_status: Arc<ServerListenerStatus>,
    // Live log-category control for the `logging` RPC. The filter-reload
    // handle lives in the binary, so the RPC reaches it through a trait.
    log_control: Option<Arc<dyn crate::rpc::logging::LogControl>>,
    #[cfg(feature = "block-filter-index")] blockfilterindex_enabled: bool,
    #[cfg(feature = "block-filter-index")] filter_index: Option<
        Arc<dyn node_filter_index::FilterIndex>,
    >,
    #[cfg(feature = "block-filter-index")] filter_backfill: Option<
        Arc<crate::index::filter::BackfillHandle>,
    >,
    #[cfg(feature = "block-filter-index")] filter_backfill_cmd_tx: Option<
        tokio::sync::mpsc::Sender<crate::index::filter::BackfillCommand>,
    >,
    // Opt-in read-only listener (`-rpcreadonlybind`). `None` (the default)
    // means only the full read/write listener on the consensus runtime is
    // served — the Core-compatible single-listener behavior.
    readonly: Option<ReadOnlyListener>,
    // The NAP publisher (`-nap=1`), or `None`.
    nap: Option<Arc<crate::nap::Publisher>>,
    nap_aggregator: Option<Arc<crate::nap::pull::Puller>>,
) -> Result<RpcServerHandle, Box<dyn std::error::Error + Send + Sync>> {
    // Listener-status + shutdown_tx are needed both inside the RPC
    // context (so the `stop` RPC + `getserverstatus` can use them) AND
    // by the TLS surface wiring below. Clone the Arcs / watch::Sender
    // here so the eventual `RpcModule::new(ctx)` consumption below
    // doesn't strand us without a handle to those values.
    let listener_status_outer = listener_status.clone();
    let shutdown_tx_outer = shutdown_tx.clone();

    let ctx = Arc::new(RpcContext {
        chain_state,
        mempool,
        peer_manager,
        fee_estimator,
        shutdown_tx,
        start_time: std::time::Instant::now(),
        last_shutdown_clean,
        effective_config,
        log_control,
        mempool_history,
        address_index,
        address_index_enabled,
        backfill,
        backfill_cmd_tx,
        sp_index_enabled,
        sp_backfill,
        sp_backfill_cmd_tx,
        txindex_enabled,
        coinstatsindex_enabled,
        txospenderindex_enabled,
        listener_status,
        #[cfg(feature = "block-filter-index")]
        blockfilterindex_enabled,
        #[cfg(feature = "block-filter-index")]
        filter_index,
        #[cfg(feature = "block-filter-index")]
        filter_backfill,
        #[cfg(feature = "block-filter-index")]
        filter_backfill_cmd_tx,
        blockfile_audit_running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        nap,
        nap_aggregator,
    });

    // `stripopreturns` exists only on a regtest node started with
    // `-allowteststrip`; see its registration below.
    let test_strip = ctx.chain_state.test_strip_allowed();
    let mut module = RpcModule::new(ctx);

    // --- Blockchain RPCs ---

    module.register_method("getblockchaininfo", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(blockchain::get_blockchain_info(
            &ctx.chain_state,
            prune_mode_from(ctx),
        ))
    })?;

    module.register_method("getdeploymentinfo", |params, ctx, _extensions| {
        // Core: `blockhash` is optional and defaults to the chain tip.
        let mut args = Args::new(&params);
        let blockhash: Option<String> = args.optional("blockhash")?;
        args.check()?;
        blockchain::get_deployment_info(&ctx.chain_state, blockhash.as_deref())
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("getnetworkinfo", |_params, ctx, _extensions| {
        // The mempool's own view of the floors, which is what
        // `getmempoolinfo` reports -- so the two RPCs cannot disagree.
        let mempool_info = ctx.mempool.info();
        Ok::<_, ErrorObjectOwned>(network::get_network_info(
            &ctx.peer_manager,
            mempool_info.min_fee_rate,
            mempool_info.incremental_relay_fee,
            ctx.chain_state.warnings().as_strings(),
        ))
    })?;

    module.register_method("getbestblockhash", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(blockchain::get_best_block_hash(&ctx.chain_state))
    })?;

    module.register_method("getblockcount", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(blockchain::get_block_count(&ctx.chain_state))
    })?;

    module.register_method("getstoragefootprint", |_params, ctx, _extensions| {
        // Per-CF disk accounting. Reads RocksDB properties and LSM
        // metadata only — no iteration, so it is safe on a live node
        // under IBD, unlike `getblockfileaudit`.
        Ok::<_, ErrorObjectOwned>(blockchain::get_storage_footprint(&ctx.chain_state))
    })?;

    module.register_method("getblockhash", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        // Core: `getInt<int>`, then "Block height out of range" for a
        // negative height as for one past the tip (rpc/blockchain.cpp).
        let height: i32 = args.required("height")?;
        args.check()?;
        let tip = ctx.chain_state.tip_height();
        let found = match u32::try_from(height) {
            Ok(h) => blockchain::get_block_hash(&ctx.chain_state, h),
            Err(_) => Err("Block height out of range".to_string()),
        };
        found.map_err(|e| {
            crate::rpc::error::RpcError::new(-8, "rpc.input.range", e)
                .with_suggestion(format!(
                    "Chain tip is at height {}. Request a height in [0, {}].",
                    tip, tip
                ))
                .with_debug(serde_json::json!({"requested_height": height, "tip_height": tip}))
                .into_error_object()
        })
    })?;

    module.register_method("getblock", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hash: String = args.required("blockhash")?;
        // Core defaults this to 1 and accepts a bool, where `false` means 0 --
        // a hex string, not an object. Any `int` is accepted: at or below 0
        // is the hex string and 3 or more is verbosity 3 (rpc/blockchain.cpp
        // `getblock`).
        let verbosity = args.verbosity("verbosity", 1)?.max(0) as u32;
        args.check()?;
        blockchain::get_block(&ctx.chain_state, &hash, verbosity).map_err(|e| {
            // "Block not available (...)" errors use RPC_MISC_ERROR (-1),
            // matching Bitcoin Core; all others (e.g. "Block not found",
            // "Invalid block hash") use RPC_INVALID_ADDRESS_OR_KEY (-5).
            // Unusable undo data is RPC_INTERNAL_ERROR, as in Core.
            let code = if e.starts_with("Block not available") {
                -1
            } else if e == crate::rpc::rawtx::UNDO_UNREADABLE {
                -32603
            } else {
                -5
            };
            ErrorObjectOwned::owned(code, e, None::<()>)
        })
    })?;

    module.register_method("getblockheader", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hash: String = args.required("blockhash")?;
        let verbose: bool = args.optional_or("verbose", true)?;
        args.check()?;
        blockchain::get_block_header(&ctx.chain_state, &hash, verbose)
            .map_err(|e| ErrorObjectOwned::owned(-5, e, None::<()>))
    })?;

    module.register_method("getblockfrompeer", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hash: String = args.required("blockhash")?;
        // Read `peer_id` raw: Core reads it with `getInt<int64_t>`, so a
        // negative number maps to no peer and is rejected in the lookup
        // ("Peer does not exist", -1), while one that is not an `int64_t` is
        // "JSON integer out of range". A non-number is the type error (-3).
        let peer_id: Option<crate::net::peer::PeerId> = match args.raw("peer_id")? {
            None => None,
            Some(serde_json::Value::Number(n)) => {
                Some(u64::try_from(core_int::<i64>(&n)?).unwrap_or(u64::MAX))
            }
            Some(other) => {
                return Err(ErrorObjectOwned::owned(
                    -3,
                    format!(
                        "JSON value of type {} is not of expected type number",
                        json_type_name(&other)
                    ),
                    None::<()>,
                ));
            }
        };
        args.check()?;
        network::get_block_from_peer(&ctx.chain_state, &ctx.peer_manager, &hash, peer_id)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("getdifficulty", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(blockchain::get_difficulty(&ctx.chain_state))
    })?;

    module.register_method("getblockstats", |params, ctx, _extensions| {
        // Core declares `hash_or_height` with `skip_type_check` and a
        // `type_str` of "string or numeric" -- `getblockstats 1000` is its own
        // help example. Reading it through `Params::one::<String>()` rejected
        // the numeric form outright, and, being a fixed-length array, rejected
        // the `stats` filter with it.
        let mut args = Args::new(&params);
        let hash_or_height = match args.raw("hash_or_height")? {
            Some(v @ (serde_json::Value::String(_) | serde_json::Value::Number(_))) => v,
            Some(other) => {
                return Err(ErrorObjectOwned::owned(
                    -1,
                    format!(
                        "JSON value of type {} for field hash_or_height is not of expected type string or numeric",
                        crate::rpc::params::json_type_name(&other)
                    ),
                    None::<()>,
                ));
            }
            None => {
                return Err(ErrorObjectOwned::owned(
                    -1,
                    "Missing required argument hash_or_height",
                    None::<()>,
                ));
            }
        };
        let stats: Option<Vec<String>> = args.optional("stats")?;
        args.check()?;
        // A number is a height, read as Core's `ParseHashOrHeight` reads it:
        // `getInt<int>`, then "Target block height N is negative" or "...
        // after current tip". A string keeps its existing path.
        let hash_or_height = match hash_or_height {
            serde_json::Value::Number(_) => {
                blockchain::parse_hash_or_height(&ctx.chain_state, &hash_or_height)
                    .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))?
                    .to_string()
            }
            serde_json::Value::String(s) => s,
            _ => unreachable!("only a string or a number gets past the match above"),
        };

        let all = blockchain::get_block_stats(&ctx.chain_state, &hash_or_height).map_err(|e| {
            ErrorObjectOwned::owned(blockchain::get_block_stats_error_code(&e), e, None::<()>)
        })?;
        // Core returns only the selected statistics, and names an unknown one
        // rather than quietly omitting it. An *empty* selection is not "no
        // statistics" but the default: Core computes `do_all = stats.size()
        // == 0` (`rpc/blockchain.cpp`) and returns everything. A client
        // passing its own empty default filter otherwise got `{}` back and
        // silently lost the whole result.
        let Some(stats) = stats.filter(|s| !s.is_empty()) else { return Ok(all) };
        let mut out = serde_json::Map::new();
        for stat in stats {
            let Some(v) = all.get(&stat) else {
                return Err(ErrorObjectOwned::owned(
                    -8,
                    format!("Invalid selected statistic '{stat}'"),
                    None::<()>,
                ));
            };
            out.insert(stat, v.clone());
        }
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Object(out))
    })?;

    module.register_method("getchaintips", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(blockchain::get_chain_tips(&ctx.chain_state))
    })?;

    module.register_method("getchainstates", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(blockchain::get_chain_states(&ctx.chain_state))
    })?;

    module.register_method("getchaintxstats", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        // Core: `getInt<int>`; a negative count, or one reaching the final
        // block's height, is `RPC_INVALID_PARAMETER` (rpc/blockchain.cpp).
        let nblocks: Option<i32> = args.optional("nblocks")?;
        // Core's optional second arg: the block that ends the window.
        let blockhash_str: Option<String> = args.optional("blockhash")?;
        args.check()?;
        let final_blockhash = match blockhash_str {
            Some(s) => Some(s.parse::<bitcoin::BlockHash>().map_err(|e| {
                ErrorObjectOwned::owned(-8, format!("invalid blockhash: {e}"), None::<()>)
            })?),
            None => None,
        };
        blockchain::get_chain_tx_stats(&ctx.chain_state, nblocks, final_blockhash).map_err(|e| {
            let code = if e == blockchain::INVALID_BLOCK_COUNT {
                -8
            } else {
                -1
            };
            ErrorObjectOwned::owned(code, e, None::<()>)
        })
    })?;

    module.register_method("getmempoolancestors", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let txid: String = args.required("txid")?;
        let verbose: bool = args.optional_or("verbose", false)?;
        args.check()?;
        blockchain::get_mempool_ancestors(&ctx.mempool, &txid, verbose)
            .map_err(|e| ErrorObjectOwned::owned(-5, e, None::<()>))
    })?;

    module.register_method("getmempooldescendants", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let txid: String = args.required("txid")?;
        let verbose: bool = args.optional_or("verbose", false)?;
        args.check()?;
        blockchain::get_mempool_descendants(&ctx.mempool, &txid, verbose)
            .map_err(|e| ErrorObjectOwned::owned(-5, e, None::<()>))
    })?;

    module.register_method("getmempoolcluster", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let txid: String = args.required("txid")?;
        args.check()?;
        blockchain::get_mempool_cluster(&ctx.mempool, &txid)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("getmempoolfeeratediagram", |params, ctx, _extensions| {
        Args::new(&params).check()?;
        Ok::<_, ErrorObjectOwned>(blockchain::get_mempool_feerate_diagram(&ctx.mempool))
    })?;

    module.register_method("getmempoolentry", |params, ctx, _extensions| {
        // Accepts either a single txid string (Core-compat) or an array
        // of txids (bulk). On bulk, returns a map of txid → entry | null.
        let mut args = Args::new(&params);
        // Either shape is legitimate here, so the slot is read raw.
        let first: serde_json::Value = args.raw("txid")?.ok_or_else(|| {
            ErrorObjectOwned::owned(-1, "Missing required argument txid", None::<()>)
        })?;
        args.check()?;
        match first {
            serde_json::Value::Array(arr) => {
                let mut txids: Vec<String> = Vec::with_capacity(arr.len());
                for v in arr {
                    match v {
                        serde_json::Value::String(s) => txids.push(s),
                        other => {
                            return Err(ErrorObjectOwned::owned(
                                -1,
                                format!("expected string txid, got {}", other),
                                None::<()>,
                            ));
                        }
                    }
                }
                Ok::<_, ErrorObjectOwned>(blockchain::get_mempool_entries_bulk(
                    &ctx.mempool,
                    &txids,
                ))
            }
            serde_json::Value::String(s) => blockchain::get_mempool_entry(&ctx.mempool, &s)
                .map_err(|e| ErrorObjectOwned::owned(-5, e, None::<()>)),
            other => Err(ErrorObjectOwned::owned(
                -1,
                format!("expected string txid or array of txids, got {}", other),
                None::<()>,
            )),
        }
    })?;

    // --- Transaction-filtering policy observability (design §10, PR 7b) ---
    // The only RPCs that expose the quarantine class; all read-only.

    module.register_method("getpolicyinfo", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(crate::rpc::policy::get_policy_info(&ctx.mempool))
    })?;

    module.register_method("getquarantineinfo", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(crate::rpc::policy::get_quarantine_info(&ctx.mempool))
    })?;

    module.register_method("listquarantine", |params, ctx, _extensions| {
        // `listquarantine [rule] [count] [skip]` — all optional.
        let mut args = Args::new(&params);
        let rule: Option<String> = args.optional("rule")?;
        let count: usize = args.optional_or("count", 0)?;
        let skip: usize = args.optional_or("skip", 0)?;
        args.check()?;
        Ok::<_, ErrorObjectOwned>(crate::rpc::policy::list_quarantine(
            &ctx.mempool,
            rule.as_deref(),
            count,
            skip,
        ))
    })?;

    module.register_method("getquarantineentry", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let txid: String = args.required("txid")?;
        args.check()?;
        crate::rpc::policy::get_quarantine_entry(&ctx.mempool, &txid)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("policytest", |params, ctx, _extensions| {
        // `policytest <rawtx-hex>` — dry-run against the loaded ruleset.
        let mut args = Args::new(&params);
        let rawtx: String = args.required("rawtx")?;
        args.check()?;
        crate::rpc::policy::policy_test(&ctx.chain_state, &ctx.mempool, &rawtx)
            .map_err(|e| ErrorObjectOwned::owned(-8, e, None::<()>))
    })?;

    module.register_method("preciousblock", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hash: String = args.required("blockhash")?;
        args.check()?;
        blockchain::precious_block(&ctx.chain_state, &hash)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("pruneblockchain", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        // Core takes a signed height so it can name the two out-of-range
        // cases apart: a negative height is "Negative block height", while a
        // value past the tip is "Blockchain is shorter...". Reading it as
        // unsigned would collapse both into a parse error. The type is
        // checked here, but the `getInt<int>` conversion comes after Core's
        // prune-mode check, so `prune_blockchain` does it.
        let height: serde_json::Number = args.required("height")?;
        args.check()?;
        blockchain::prune_blockchain(&ctx.chain_state, prune_mode_from(ctx), &height)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("invalidateblock", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hash: String = args.required("blockhash")?;
        args.check()?;
        blockchain::invalidate_block(&ctx.chain_state, &hash)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("reconsiderblock", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hash: String = args.required("blockhash")?;
        args.check()?;
        blockchain::reconsider_block(&ctx.chain_state, &hash)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("verifychain", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        // Core reads both with `getInt<int>`, and `VerifyDB` clamps rather
        // than refuses: the level to [0, 4], and a depth at or below 0 (or
        // past the tip) to the whole chain (validation.cpp).
        let check_level: i32 = args.optional_or("checklevel", 3)?;
        let nblocks: i32 = args.optional_or("nblocks", 6)?;
        args.check()?;
        Ok::<_, ErrorObjectOwned>(blockchain::verify_chain(
            &ctx.chain_state,
            check_level.clamp(0, 4) as u32,
            nblocks.max(0) as u32,
        ))
    })?;

    module.register_method("savemempool", |_params, ctx, _extensions| {
        let net_datadir = net_datadir_from(ctx).ok_or_else(|| {
            ErrorObjectOwned::owned(-1, "datadir not available in config", None::<()>)
        })?;
        blockchain::save_mempool(&ctx.mempool, &net_datadir)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("dumptxoutset", |params, ctx, _extensions| {
        // Core takes `(path, type, options)`. satd read the slot with
        // `params.one()`, which accepts exactly one argument, so every
        // Core-shaped call -- the framework's `dumptxoutset(path, "latest")`
        // included -- came back as a JSON parse error.
        let mut args = Args::new(&params);
        let path: String = args.required("path")?;
        // Core v31 has no default here -- an omitted `type` falls into its
        // final `else` and is rejected as an invalid snapshot type. satd
        // defaults it to "latest", its only mode, so callers that predate the
        // argument keep working; every Core-shaped call is still accepted, and
        // a *wrong* type is still Core's error. Catalogued in
        // CORE_DIFFERENCES.md.
        let snapshot_type: String = args.optional_or("type", "latest".to_string())?;
        let options = args
            .optional::<serde_json::Map<String, serde_json::Value>>("options")?
            .unwrap_or_default();
        args.check()?;

        // Core's branch order (`src/rpc/blockchain.cpp`), with satd's one
        // honest divergence: it has no temporary rollback, so `rollback`
        // is refused by name rather than silently answered with the tip.
        if options.contains_key("rollback") || snapshot_type == "rollback" {
            return Err(ErrorObjectOwned::owned(
                -8,
                "satd's dumptxoutset does not implement \"rollback\" snapshots; \
                 only \"latest\" is supported",
                None::<()>,
            ));
        }
        if snapshot_type != "latest" {
            return Err(ErrorObjectOwned::owned(
                -8,
                format!(
                    "Invalid snapshot type \"{snapshot_type}\" specified. \
                     Please specify \"rollback\" or \"latest\""
                ),
                None::<()>,
            ));
        }
        // Core: `AbsPathJoin(args.GetDataDirNet(), path)` -- a relative path
        // is resolved against the *network* datadir, not the process's
        // working directory, and the reported `path` is absolute.
        let resolved = {
            let p = std::path::Path::new(&path);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                // One mapping, not a copy per call site: `savemempool` writes
                // the file the node reads back at startup, and a subdirectory
                // the two disagreed about would be a `savemempool` that
                // reported success into a directory nothing ever reads.
                net_datadir_from(ctx)
                    .ok_or_else(|| {
                        ErrorObjectOwned::owned(-1, "datadir not available in config", None::<()>)
                    })?
                    .join(p)
            }
        };
        blockchain::dump_txout_set(&ctx.chain_state, &resolved.to_string_lossy())
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("loadtxoutset", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let path: String = args.required("path")?;
        args.check()?;
        // Network datadir (parent of chainstate/) and prune target from
        // the effective config. For mainnet — the only network with
        // AssumeUTXO anchors — the network datadir is the base datadir.
        let datadir = ctx
            .effective_config
            .get("datadir")
            .and_then(|v| v.as_str())
            .map(std::path::PathBuf::from)
            .ok_or_else(|| {
                ErrorObjectOwned::owned(-1, "datadir not available in config", None::<()>)
            })?;
        let prune_target = ctx
            .effective_config
            .get("prune")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        // Background coins-DB cache: honor the operator's configured
        // dbcache (the background is transient and dropped at handoff),
        // falling back to a modest default.
        let dbcache_mb = ctx
            .effective_config
            .get("dbcache")
            .and_then(|v| v.as_u64())
            .unwrap_or(256);
        blockchain::load_txout_set(&ctx.chain_state, &datadir, prune_target, dbcache_mb, &path)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    // --- Address-history index RPCs (M3) ---

    module.register_method("getaddressbalance", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let v = args.raw("address")?.ok_or_else(|| {
            ErrorObjectOwned::owned(-1, "Missing required argument address", None::<()>)
        })?;
        args.check()?;
        address::get_address_balance(&ctx.address_index, &v, ctx.chain_state.network())
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("getaddresshistory", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let v = args.raw("address")?.ok_or_else(|| {
            ErrorObjectOwned::owned(-1, "Missing required argument address", None::<()>)
        })?;
        args.check()?;
        address::get_address_history(&ctx.address_index, &v, ctx.chain_state.network())
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("getaddressutxos", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let v = args.raw("address")?.ok_or_else(|| {
            ErrorObjectOwned::owned(-1, "Missing required argument address", None::<()>)
        })?;
        args.check()?;
        address::get_address_utxos(&ctx.address_index, &v, ctx.chain_state.network())
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    // --- Index control RPCs (M7) ---

    #[cfg(feature = "block-filter-index")]
    module.register_method("getblockfilter", |params, ctx, _extensions| {
        // `getblockfilter <blockhash> [filtertype]`. Bitcoin-Core-compatible.
        let mut args = Args::new(&params);
        let block_hash: String = args.required("blockhash")?;
        let filter_type: Option<String> = args.optional("filtertype")?;
        args.check()?;
        indexes::get_block_filter(
            &ctx.chain_state,
            ctx.filter_index.as_ref(),
            ctx.blockfilterindex_enabled,
            &block_hash,
            filter_type.as_deref(),
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    // JSON-RPC fallback for the streaming `tweaks` category: serves the same
    // per-block BIP 352 tweak data the firehose does. Not feature-gated — the
    // silent-payment index is always compiled (runtime `silentpaymentindex=1`).
    module.register_method("getsilentpaymentblockdata", |params, ctx, _extensions| {
        // `getsilentpaymentblockdata <blockhash> [verbosity] [dust_limit]`.
        let mut args = Args::new(&params);
        let block_hash: String = args.required("blockhash")?;
        let verbosity: Option<u32> = args.optional("verbosity")?;
        let dust_limit: Option<u64> = args.optional("dust_limit")?;
        args.check()?;
        indexes::get_silent_payment_block_data(&ctx.chain_state, &block_hash, verbosity, dust_limit)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("getindexinfo", |params, ctx, _extensions| {
        // Core-compatible getindexinfo: only report indexes that were
        // explicitly requested via CLI flags, matching Bitcoin Core's
        // behavior. Optional index_name parameter filters the response.
        let mut args = Args::new(&params);
        // Core's `RPCHelpMan` argument loop rejects a wrongly-typed argument
        // with RPC_TYPE_ERROR (-3) rather than ignoring it. Swallowing the
        // error here would answer `getindexinfo(5)` with the full index list.
        let index_name: Option<String> = args.optional("index_name")?;
        args.check()?;
        #[cfg(feature = "block-filter-index")]
        let bfi_enabled = ctx.blockfilterindex_enabled;
        #[cfg(not(feature = "block-filter-index"))]
        let bfi_enabled = false;
        Ok::<_, ErrorObjectOwned>(indexes::get_index_info_core_compat(
            &ctx.chain_state,
            indexes::CoreIndexFlags {
                txindex_enabled: ctx.txindex_enabled,
                blockfilterindex_enabled: bfi_enabled,
                coinstatsindex_enabled: ctx.coinstatsindex_enabled,
                txospenderindex_enabled: ctx.txospenderindex_enabled,
            },
            ctx.chain_state.tip_height(),
            #[cfg(feature = "block-filter-index")]
            ctx.filter_backfill.as_ref(),
            index_name.as_deref(),
        ))
    })?;

    // satd-specific index info: address-index backfill, SP-index status,
    // block-filter-index backfill. Preserves the detailed satd-native
    // shape that sat-tui and operators rely on; `getindexinfo` above is
    // the Core-compatible surface.
    module.register_method("getsatdindexinfo", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(indexes::get_index_info(
            ctx.backfill.as_ref(),
            &ctx.chain_state,
            ctx.address_index_enabled,
            ctx.chain_state.tip_height(),
            ctx.sp_index_enabled,
            ctx.sp_backfill.as_ref(),
            #[cfg(feature = "block-filter-index")]
            ctx.blockfilterindex_enabled,
            #[cfg(feature = "block-filter-index")]
            ctx.filter_backfill.as_ref(),
        ))
    })?;

    module.register_method("backfillindex", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let target: String = args.required("index_name")?;
        args.check()?;
        indexes::backfill_index(
            ctx.backfill.as_ref(),
            ctx.backfill_cmd_tx.as_ref(),
            &ctx.chain_state,
            ctx.address_index_enabled,
            &target,
            ctx.sp_backfill.as_ref(),
            ctx.sp_backfill_cmd_tx.as_ref(),
            ctx.sp_index_enabled,
            #[cfg(feature = "block-filter-index")]
            ctx.filter_backfill.as_ref(),
            #[cfg(feature = "block-filter-index")]
            ctx.filter_backfill_cmd_tx.as_ref(),
            #[cfg(feature = "block-filter-index")]
            ctx.blockfilterindex_enabled,
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("pauseindex", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let target: String = args.required("index_name")?;
        args.check()?;
        indexes::pause_index(
            ctx.backfill.as_ref(),
            &target,
            ctx.sp_backfill.as_ref(),
            #[cfg(feature = "block-filter-index")]
            ctx.filter_backfill.as_ref(),
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("resumeindex", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let target: String = args.required("index_name")?;
        args.check()?;
        indexes::resume_index(
            ctx.backfill.as_ref(),
            &target,
            ctx.sp_backfill.as_ref(),
            #[cfg(feature = "block-filter-index")]
            ctx.filter_backfill.as_ref(),
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("cancelindex", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let target: String = args.required("index_name")?;
        args.check()?;
        indexes::cancel_index(
            ctx.backfill.as_ref(),
            &target,
            ctx.sp_backfill.as_ref(),
            #[cfg(feature = "block-filter-index")]
            ctx.filter_backfill.as_ref(),
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    // --- Mining RPCs ---

    module.register_method("submitblock", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hex_block: String = args.required("hexdata")?;
        args.check()?;
        mining::submit_block(&ctx.chain_state, &ctx.mempool, &hex_block)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    // The generate calls build their blocks from templates, whose assembly
    // may wait seconds for a reorg to settle (#1506), and grind the nonce:
    // both on a blocking thread, not on a runtime worker.
    module.register_blocking_method("generatetoaddress", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        // Core: `getInt<int>` for both, and a count at or below 0 mines
        // nothing (rpc/mining.cpp `generatetoaddress`).
        let nblocks: i32 = args.required("nblocks")?;
        let address: String = args.required("address")?;
        // Core's third argument. satd used to read two and drop whatever came
        // third, so `generatetoaddress 1 <addr> "notanumber"` mined a block
        // where Core answers -3 -- and the nonce loop it bounds had no bound
        // at all (#688).
        let max_tries: Option<i32> = args.optional("maxtries")?;
        args.check()?;
        // `static_cast<uint64_t>` of Core's `int`: a negative count wraps to
        // a huge budget, as `as` sign-extends.
        let max_tries = max_tries.map_or(crate::mining::miner::DEFAULT_MAX_TRIES, |t| t as u64);
        let nblocks = nblocks.max(0) as u32;
        // A call still mining when the node shuts down stops at the next
        // block, so main's wait for the RPC server to drain ends.
        let stopping = || *ctx.shutdown_tx.borrow();
        mining::generate_to_address(
            &ctx.chain_state,
            &ctx.mempool,
            nblocks,
            &address,
            max_tries,
            &stopping,
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_blocking_method("generatetodescriptor", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        // Core: `Arg<int>` for the count (at or below 0 mines nothing) and
        // `Arg<uint64_t>` for the budget (rpc/mining.cpp).
        let nblocks: i32 = args.required("num_blocks")?;
        let descriptor: String = args.required("descriptor")?;
        let max_tries: u64 =
            args.optional_or("maxtries", crate::mining::miner::DEFAULT_MAX_TRIES)?;
        args.check()?;
        let nblocks = nblocks.max(0) as u32;
        let stopping = || *ctx.shutdown_tx.borrow();
        mining::generate_to_descriptor(
            &ctx.chain_state,
            &ctx.mempool,
            nblocks,
            &descriptor,
            max_tries,
            &stopping,
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_blocking_method("generateblock", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let output: String = args.required("output")?;
        let raw_txs: Option<Vec<serde_json::Value>> = args.optional("transactions")?;
        let submit: bool = args.optional_or("submit", true)?;
        // #672: without this, a mistyped `transactions` poisoned the sequence
        // and `submit` silently reverted to its `true` default -- the caller
        // asked for a block back without touching the chain and got a new tip.
        args.check()?;

        // Core's `getScriptFromDescriptor`: `output` is either an address or a
        // full output descriptor. A string containing `(` is a descriptor, and
        // its own error must reach the caller — `rpc_generate.py` asserts on
        // `-8 Ranged descriptor not accepted...` and `-5 Cannot derive script
        // without private keys`, both of which the resolver already produces.
        // Only a string that is not a descriptor at all falls through to the
        // address parser; otherwise a descriptor failure was reported as a
        // base58 error for something that was never an address.
        let coinbase_script = if output.contains('(') {
            crate::rpc::descriptor::descriptor_to_coinbase_script(
                &output,
                ctx.chain_state.network(),
            )
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))?
        } else {
            let addr: bitcoin::Address<bitcoin::address::NetworkUnchecked> =
                output.parse().map_err(|e| {
                    ErrorObjectOwned::owned(
                        -5,
                        format!("Invalid address or descriptor: {e}"),
                        None::<()>,
                    )
                })?;
            addr.require_network(ctx.chain_state.network())
                .map_err(|e| {
                    ErrorObjectOwned::owned(
                        -5,
                        format!("Invalid address or descriptor: {e}"),
                        None::<()>,
                    )
                })?
                .script_pubkey()
        };

        let explicit_txs = if let Some(raw) = raw_txs {
            let mut txs = Vec::new();
            for item in &raw {
                let hex = item.as_str().ok_or_else(|| {
                    ErrorObjectOwned::owned(-1, "transaction must be a string", None::<()>)
                })?;
                if hex.len() == 64 {
                    let txid: bitcoin::Txid = hex.parse().map_err(|_| {
                        ErrorObjectOwned::owned(
                            -5,
                            format!("Transaction {hex} not in mempool."),
                            None::<()>,
                        )
                    })?;
                    let entry = ctx.mempool.get(&txid).ok_or_else(|| {
                        ErrorObjectOwned::owned(
                            -5,
                            format!("Transaction {txid} not in mempool."),
                            None::<()>,
                        )
                    })?;
                    txs.push(entry.tx.clone());
                } else {
                    // Core's `DecodeHexTx` with its defaults, the extended
                    // reading only, and its message (`generateblock`,
                    // src/rpc/mining.cpp).
                    let decode_failed = || {
                        ErrorObjectOwned::owned(
                            -22,
                            format!(
                                "Transaction decode failed for {hex}. {}",
                                rawtx::AT_LEAST_ONE_INPUT
                            ),
                            None::<()>,
                        )
                    };
                    let tx: bitcoin::Transaction = hex::decode(hex)
                        .ok()
                        .and_then(|bytes| rawtx::decode_hex_tx(&bytes))
                        .ok_or_else(decode_failed)?;
                    txs.push(tx);
                }
            }
            Some(txs)
        } else {
            None
        };

        // Build and submit under the same lock the other mining RPCs hold:
        // two concurrent callers reading the same tip would otherwise build
        // byte-identical blocks and the second would be rejected as
        // `duplicate` (rpc_generate.py mines from six threads at once).
        let _mining_guard = crate::mining::miner::MINING_SUBMIT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        // Core's `generateblock` runs `TestBlockValidity` itself and answers
        // a failure with RPC_VERIFY_ERROR (-25, `rpc/mining.cpp`); the check
        // now runs while the block is built, so keep that code for it.
        let block = crate::mining::miner::build_block_to_script(
            &ctx.chain_state,
            &ctx.mempool,
            coinbase_script,
            explicit_txs,
        )
        .map_err(|e| {
            let code = if matches!(e, crate::mining::miner::MineError::TemplateInvalid(_)) {
                -25
            } else {
                -1
            };
            ErrorObjectOwned::owned(code, e.to_string(), None::<()>)
        })?;

        let hash = block.block_hash().to_string();

        if submit {
            let acceptance = ctx.chain_state.accept_block(&block).map_err(|e| {
                ErrorObjectOwned::owned(-25, format!("TestBlockValidity failed: {e}"), None::<()>)
            })?;
            if let Some(height) = ctx.chain_state.connected_height(&acceptance) {
                ctx.mempool.remove_for_block(&block, height);
            }
            Ok::<_, ErrorObjectOwned>(serde_json::json!({ "hash": hash }))
        } else {
            let hex = hex::encode(bitcoin::consensus::serialize(&block));
            Ok(serde_json::json!({ "hash": hash, "hex": hex }))
        }
    })?;

    module.register_async_method("getblocktemplate", |params, ctx, _extensions| async move {
        // The optional first positional argument is the template_request
        // object. When it contains `"mode": "proposal"` and `"data"`, run
        // proposal-mode validation instead of returning a new template.
        let mut args = Args::new(&params);
        let request: Option<serde_json::Value> = args
            .optional::<serde_json::Map<String, serde_json::Value>>("template_request")?
            .map(serde_json::Value::Object);
        args.check()?;
        // Core (`rpc/mining.cpp`): `mode` absent or JSON null means "template";
        // a present-but-non-string `mode`, or any string other than
        // "template"/"proposal", is `-8 Invalid mode`. Reading a non-string as
        // "not proposal" silently mined a template for a caller who asked for
        // something else.
        let mode = match request.as_ref().and_then(|r| r.get("mode")) {
            None | Some(serde_json::Value::Null) => "template",
            Some(serde_json::Value::String(m)) => m.as_str(),
            Some(_) => {
                return Err(ErrorObjectOwned::owned(-8, "Invalid mode", None::<()>));
            }
        };
        if mode == "proposal" {
            // Core throws `RPC_TYPE_ERROR` (-3), not `-8`, when `data` is
            // missing or not a string.
            let data = request
                .as_ref()
                .and_then(|r| r.get("data"))
                .and_then(|d| d.as_str())
                .ok_or_else(|| {
                    ErrorObjectOwned::owned(-3, "Missing data String key for proposal", None::<()>)
                })?;
            return mining::get_block_template_proposal(&ctx.chain_state, data)
                .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>));
        }
        if mode != "template" {
            return Err(ErrorObjectOwned::owned(-8, "Invalid mode", None::<()>));
        }
        mining::template_gate(
            ctx.chain_state.chain,
            ctx.peer_manager.connection_count(),
            ctx.chain_state.is_initial_block_download(),
        )
        .map_err(|(code, message)| ErrorObjectOwned::owned(code, message, None::<()>))?;
        if let Some(lpval) = request.as_ref().and_then(|r| r.get("longpollid")) {
            wait_for_longpoll(&ctx, lpval).await?;
        }
        // The client's `rules`: the strings of the array, as Core's
        // `setClientRules`.
        let client_rules: Vec<&str> = request
            .as_ref()
            .and_then(|r| r.get("rules"))
            .and_then(|r| r.as_array())
            .map(|rules| rules.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        mining::check_client_rules(ctx.chain_state.chain, &client_rules)
            .map_err(|(code, message)| ErrorObjectOwned::owned(code, message, None::<()>))?;
        // On a blocking thread: assembly may wait seconds for a reorg to
        // settle (#1506), which must not hold up a runtime worker.
        let (chain_state, mempool) = (ctx.chain_state.clone(), ctx.mempool.clone());
        tokio::task::spawn_blocking(move || mining::get_block_template(&chain_state, &mempool))
            .await
            .map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("block template task failed: {e}"),
                    None::<()>,
                )
            })?
            .map_err(|(code, message)| ErrorObjectOwned::owned(code, message, None::<()>))
    })?;

    module.register_method("getmininginfo", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(mining::get_mining_info(&ctx.chain_state, &ctx.mempool))
    })?;

    module.register_method("getnetworkhashps", |params, ctx, _extensions| {
        // Core declares both arguments `NUM` and gives `height` a default of
        // -1: `-1` means "the tip" for `height` and "since the last
        // difficulty change" for `nblocks`, so neither can be read as an
        // unsigned type without rejecting a documented value.
        let mut args = Args::new(&params);
        // Both are `Arg<int>` in Core: past `int` is "JSON integer out of
        // range".
        let nblocks: i32 = args.optional_or("nblocks", 120)?;
        let height: i32 = args.optional_or("height", -1)?;
        args.check()?;
        mining::get_network_hash_ps(&ctx.chain_state, nblocks.into(), height.into())
            // A double, printed as Core's `UniValue::setFloat` prints it.
            .map(crate::rpc::util::univalue_double)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("submitheader", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hex_header: String = args.required("hexdata")?;
        args.check()?;
        mining::submit_header(&ctx.chain_state, &hex_header)
            .map_err(|e| ErrorObjectOwned::owned(-1, e, None::<()>))
    })?;

    // --- Transaction / Mempool RPCs ---

    module.register_method("sendrawtransaction", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hex_tx: String = args.required("hexstring").map_err(|e| {
            if e.code() == -1 {
                crate::rpc::error::RpcError::new(-1, "rpc.input.parse", e.message().to_string())
                    .with_suggestion(
                        "Pass the raw transaction as a hex string in the first argument.",
                    )
                    .into_error_object()
            } else {
                e
            }
        })?;
        // Core's second arg is `maxfeerate` (AMOUNT: numeric or string,
        // BTC/kvB, default 0.10), so it has no single expected JSON type and
        // is read raw. We also accept a bool for satd's `allowquarantined`
        // extension — a numeric value sets maxfeerate and leaves quarantine
        // off.
        let maxfeerate_raw: Option<serde_json::Value> = args.raw("maxfeerate")?;
        let allow_quarantined = matches!(maxfeerate_raw, Some(serde_json::Value::Bool(true)));
        // Core's third arg is `maxburnamount` (AMOUNT: numeric or string,
        // BTC, default 0).
        let maxburnamount_raw: Option<serde_json::Value> = args.raw("maxburnamount")?;
        args.check()?;
        // Both limits are read as Core reads them (`AmountFromValue`,
        // `ParseFeeRate`), in Core's order: the burn limit, the decode, the
        // burn check, then the fee rate. The old parser turned a negative
        // value into 0 (no limit at all), anything it could not read into
        // the default, and let a rate of 1 BTC/kvB or more through: a caller
        // who passes a limit to be protected got none, and no error.
        let maxburnamount_sat = parse_btc_amount_arg(maxburnamount_raw.as_ref(), 0)?;

        // Decode the transaction for pre-submit checks.
        // Core's `DecodeHexTx` with its defaults, the extended reading only,
        // and its message (`sendrawtransaction`, src/rpc/mempool.cpp).
        let tx: bitcoin::Transaction = hex::decode(&hex_tx)
            .ok()
            .and_then(|bytes| rawtx::decode_hex_tx(&bytes))
            .ok_or_else(|| ErrorObjectOwned::owned(-22, rawtx::send_decode_failed(), None::<()>))?;

        // maxburnamount check: Core checks each output individually — any
        // single unspendable output whose value exceeds maxburnamount is
        // rejected.
        rawtx::check_max_burn_amount(&tx, maxburnamount_sat)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))?;

        // The bool is satd's `allowquarantined` in the `maxfeerate` slot, and
        // leaves the fee rate at its default.
        let maxfeerate_sat_per_kvb = match &maxfeerate_raw {
            Some(serde_json::Value::Bool(_)) => rawtx::DEFAULT_MAX_RAW_TX_FEE_RATE_SAT_PER_KVB,
            other => parse_fee_rate_arg(
                other.as_ref(),
                rawtx::DEFAULT_MAX_RAW_TX_FEE_RATE_SAT_PER_KVB,
            )?,
        };

        // `-privatebroadcast` with no private network to send through: Core
        // refuses here, after reading the fee rate and before its checks.
        if ctx.peer_manager.private_broadcast_enabled()
            && !ctx.peer_manager.private_broadcast_reachable()
        {
            return Err(ErrorObjectOwned::owned(
                -1,
                crate::net::manager::PRIVATE_BROADCAST_UNREACHABLE,
                None::<()>,
            ));
        }

        // Already confirmed (`-27`), and the `maxfeerate` cap.
        rawtx::send_raw_transaction_preflight(
            &ctx.chain_state,
            &ctx.mempool,
            &tx,
            maxfeerate_sat_per_kvb,
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))?;

        // Actually submit and broadcast.
        let result = ctx
            .peer_manager
            .broadcast_transaction(
                &hex_tx,
                crate::mempool::pool::TxSource::Rpc,
                allow_quarantined,
            )
            .map_err(|(code, msg)| {
                // Classify the mempool error by its code (Core taxonomy):
                // -22 = decode failed; -25 (RPC_TRANSACTION_ERROR, in
                // practice missing inputs) and -26
                // (RPC_TRANSACTION_REJECTED, every other invalid-or-rejected
                // verdict) are both mempool acceptance failures and want the
                // same operator advice.
                let (category, suggestion) = match code {
                    -22 => ("rpc.input.parse", "Transaction hex failed to decode."),
                    -25 | -26 => ("mempool.rejected", "Mempool rejected the tx."),
                    _ => ("rpc.unknown", ""),
                };
                let mut err = crate::rpc::error::RpcError::new(code, category, msg);
                if !suggestion.is_empty() {
                    err = err.with_suggestion(suggestion);
                }
                err.into_error_object()
            })?;
        Ok::<_, ErrorObjectOwned>(result)
    })?;

    module.register_method("getmempoolinfo", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(rawtx::get_mempool_info(&ctx.mempool))
    })?;

    // satd's own: the orphanage's size against Core v30's limits. Every
    // orphan has a latency score of at least 1, so `max_size` (kept from
    // the count limit it used to report) still bounds `size`.
    module.register_method("getorphaninfo", |_params, ctx, _extensions| {
        let orphanage = ctx.peer_manager.orphanage();
        Ok::<_, ErrorObjectOwned>(serde_json::json!({
            "size": orphanage.len(),
            "bytes": orphanage.bytes(),
            "max_size": orphanage.max_latency_score(),
            "announcements": orphanage.announcements(),
            "latency_score": orphanage.latency_score(),
            "max_latency_score": orphanage.max_latency_score(),
            "weight": orphanage.weight(),
            "max_weight": orphanage.max_weight(),
        }))
    })?;

    // Core v32.1's `getprivatebroadcastinfo` (`src/rpc/mempool.cpp`): the
    // transactions tracked for private broadcast that have not come back
    // from the network, when each was added, the send attempts it has
    // left, and the peers it went to. One that has used up its attempts
    // stays listed with none left. Method not found with
    // `-privatebroadcast` off.
    module.register_method("getprivatebroadcastinfo", |params, ctx, _extensions| {
        if !ctx.peer_manager.private_broadcast_enabled() {
            return Err(private_broadcast_method_not_found());
        }
        let mut args = Args::new(&params);
        args.check()?;
        let transactions: Vec<serde_json::Value> = ctx
            .peer_manager
            .private_broadcast_info()
            .into_iter()
            .map(|info| {
                let peers: Vec<serde_json::Value> = info
                    .peers
                    .iter()
                    .map(|p| {
                        let mut o = serde_json::json!({
                            "address": p.addr.to_string(),
                            "sent": p.sent / 1_000_000,
                        });
                        if let Some(received) = p.received {
                            o["received"] = serde_json::json!(received / 1_000_000);
                        }
                        o
                    })
                    .collect();
                serde_json::json!({
                    "txid": info.txid.to_string(),
                    "wtxid": info.wtxid.to_string(),
                    "hex": bitcoin::consensus::encode::serialize_hex(info.tx.as_ref()),
                    "time_added": info.time_added / 1_000_000,
                    "attempts_remaining": info.attempts_remaining,
                    "peers": peers,
                })
            })
            .collect();
        Ok::<_, ErrorObjectOwned>(serde_json::json!({ "transactions": transactions }))
    })?;

    // Core's `abortprivatebroadcast`: stop broadcasting every queued
    // transaction whose txid or wtxid is `id`.
    module.register_method("abortprivatebroadcast", |params, ctx, _extensions| {
        if !ctx.peer_manager.private_broadcast_enabled() {
            return Err(private_broadcast_method_not_found());
        }
        let mut args = Args::new(&params);
        let id: String = args.required("id")?;
        args.check()?;
        let id: bitcoin::Txid = crate::rpc::util::parse_hash_v(&id, "id")
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))?;
        use bitcoin::hashes::Hash as _;
        let removed = ctx.peer_manager.private_broadcast_abort(id.as_byte_array());
        if removed.is_empty() {
            return Err(ErrorObjectOwned::owned(
                -5,
                "Transaction not in private broadcast queue. Check getprivatebroadcastinfo.",
                None::<()>,
            ));
        }
        let removed: Vec<serde_json::Value> = removed
            .iter()
            .map(|tx| {
                serde_json::json!({
                    "txid": tx.compute_txid().to_string(),
                    "wtxid": crate::validation::decode::wtxid(tx).to_string(),
                    "hex": bitcoin::consensus::encode::serialize_hex(tx.as_ref()),
                })
            })
            .collect();
        Ok::<_, ErrorObjectOwned>(serde_json::json!({ "removed_transactions": removed }))
    })?;

    // Core's hidden `getorphantxs` (`src/rpc/mempool.cpp`): the orphanage,
    // oldest first, with the peers that announced each orphan.
    module.register_method("getorphantxs", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let verbosity = args.int_verbosity("verbosity", 0)?;
        args.check()?;
        if !(0..=2).contains(&verbosity) {
            return Err(ErrorObjectOwned::owned(
                -8,
                format!("Invalid verbosity value {verbosity}"),
                None::<()>,
            ));
        }
        let orphans = ctx.peer_manager.orphanage().orphans();
        let out: Vec<serde_json::Value> = orphans
            .into_iter()
            .map(|(tx, from)| orphan_to_json(&tx, &from, verbosity))
            .collect();
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Array(out))
    })?;

    module.register_method("getrawmempool", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let verbose: bool = args.optional_or("verbose", false)?;
        let mempool_sequence: bool = args.optional_or("mempool_sequence", false)?;
        args.check()?;
        if mempool_sequence {
            if verbose {
                return Err(ErrorObjectOwned::owned(
                    -8,
                    "Verbose results cannot contain mempool sequence values.",
                    None::<()>,
                ));
            }
            let (txids, sequence) = ctx.mempool.acting_txids_with_sequence();
            let txids: Vec<String> = txids.iter().map(|t| t.to_string()).collect();
            return Ok(serde_json::json!({ "txids": txids, "mempool_sequence": sequence }));
        }
        Ok::<_, ErrorObjectOwned>(rawtx::get_raw_mempool(&ctx.mempool, verbose))
    })?;

    module.register_method("getrawtransaction", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let txid: String = args.required("txid")?;
        // Core declares this NUM with a 0 default and accepts a bool for it.
        // Any `int` is accepted: at or below 0 is the hex string, and 2 or
        // more is verbosity 2 (rpc/rawtransaction.cpp `getrawtransaction`).
        let verbosity = args.verbosity("verbose", 0)?.clamp(0, 2) as u32;
        let blockhash: Option<String> = args.optional("blockhash")?;
        args.check()?;
        let verbose = verbosity >= 1;
        rawtx::get_raw_transaction(
            &ctx.chain_state,
            &ctx.mempool,
            &txid,
            verbose,
            verbosity,
            blockhash.as_deref(),
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("decoderawtransaction", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hex_tx: String = args.required("hexstring")?;
        let iswitness: Option<bool> = args.optional("iswitness")?;
        args.check()?;
        rawtx::decode_raw_transaction(&hex_tx, iswitness, ctx.chain_state.network())
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("createrawtransaction", |params, ctx, _extensions| {
        // Grab the raw JSON before the sequence parser touches it.
        // We need this to detect duplicate keys in the outputs object,
        // since serde_json silently deduplicates.
        let raw_params_json = params.as_str().unwrap_or("").to_string();
        let mut args = Args::new(&params);
        let inputs_raw: serde_json::Value = args.raw("inputs")?.unwrap_or(serde_json::Value::Null);
        let inputs: Vec<serde_json::Value> = match inputs_raw {
            serde_json::Value::Array(arr) => {
                // Validate each element is an object.
                for item in &arr {
                    if !item.is_object() {
                        let type_name = match item {
                            serde_json::Value::String(_) => "string",
                            serde_json::Value::Number(_) => "number",
                            serde_json::Value::Bool(_) => "bool",
                            serde_json::Value::Array(_) => "array",
                            serde_json::Value::Null => "null",
                            _ => "unknown",
                        };
                        return Err(ErrorObjectOwned::owned(
                            -3,
                            format!("JSON value of type {type_name} is not of expected type object"),
                            None::<()>,
                        ));
                    }
                }
                arr
            }
            other => {
                let type_name = match &other {
                    serde_json::Value::String(_) => "string",
                    serde_json::Value::Number(_) => "number",
                    serde_json::Value::Bool(_) => "bool",
                    serde_json::Value::Object(_) => "object",
                    serde_json::Value::Null => "null",
                    _ => "unknown",
                };
                return Err(ErrorObjectOwned::owned(
                    -3,
                    format!("JSON value of type {type_name} is not of expected type array"),
                    None::<()>,
                ));
            }
        };
        // `raw_or_null`, not `raw`: Core declares `outputs` with
        // `skip_type_check`, so an explicit `null` reaches the handler and is
        // answered by `NormalizeOutputs` ("Invalid parameter, output argument
        // must be non-null"), not by the missing-argument path. Collapsing it
        // to `None` here made that refusal unreachable over the wire.
        let outputs: serde_json::Value = args
            .raw_or_null("outputs")?
            .ok_or_else(|| ErrorObjectOwned::owned(-1, "createrawtransaction", None::<()>))?;
        // Recover the object's source order and its duplicate keys, which
        // serde collapsed, and hand `parse_outputs` the sequence Core's
        // `getKeys()` walks. Every check -- duplicate address, duplicate
        // `data`, the outputs type -- then happens in the one place that
        // applies them in Core's order, for both this RPC and `createpsbt`.
        let outputs = match raw_outputs_sequence(&raw_params_json, 1) {
            Some(pairs) => serde_json::Value::Array(pairs),
            None => outputs,
        };
        let locktime: Option<serde_json::Value> = args.raw("locktime")?;
        let replaceable: Option<serde_json::Value> = args.raw("replaceable")?;
        let version: Option<serde_json::Value> = args.raw("version")?;
        // A surplus argument is rejected before dispatch now, for every
        // method, by `named_params::check_arity` (#688) -- this handler no
        // longer has to be the only one that looks.
        args.check()?;
        // Parse locktime.
        let locktime_val: Option<u32> = match &locktime {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Number(n)) => {
                // `ConstructTransaction` (rpc/rawtransaction_util.cpp):
                // `getInt<int64_t>`, then the range check.
                let v = core_int::<i64>(n)?;
                if !(0..=0xFFFF_FFFF_i64).contains(&v) {
                    return Err(ErrorObjectOwned::owned(
                        -8, "Invalid parameter, locktime out of range", None::<()>,
                    ));
                }
                Some(v as u32)
            }
            Some(_) => return Err(ErrorObjectOwned::owned(
                -3, "JSON value of type string is not of expected type number", None::<()>,
            )),
        };
        // Parse replaceable (bool).
        let replaceable_val: Option<bool> = match &replaceable {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Bool(b)) => Some(*b),
            Some(_) => return Err(ErrorObjectOwned::owned(
                -3, "JSON value of type string is not of expected type bool", None::<()>,
            )),
        };
        // Parse version.
        let version_val: Option<u32> = match &version {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Number(n)) => {
                // `Arg<uint32_t>("version")`: a value that is not a `uint32_t`
                // is "JSON integer out of range" before the 1~3 check.
                let v32 = core_int::<u32>(n)?;
                if !(TX_VERSION_MIN..=TX_VERSION_MAX).contains(&v32) {
                    return Err(ErrorObjectOwned::owned(
                        -8, format!("Invalid parameter, version out of range({TX_VERSION_MIN}~{TX_VERSION_MAX})"), None::<()>,
                    ));
                }
                Some(v32)
            }
            Some(_) => return Err(ErrorObjectOwned::owned(
                -8, format!("Invalid parameter, version out of range({TX_VERSION_MIN}~{TX_VERSION_MAX})"), None::<()>,
            )),
        };
        rawtx::create_raw_transaction(
            &inputs,
            &outputs,
            locktime_val,
            replaceable_val,
            version_val,
            ctx.chain_state.network(),
        )
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("combinerawtransaction", |params, _ctx, _extensions| {
        let mut args = Args::new(&params);
        let hex_txs: Vec<String> = args.required("txs")?;
        args.check()?;
        rawtx::combine_raw_transaction(&hex_txs)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("decodescript", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hex_script: String = args.required("hexstring")?;
        args.check()?;
        rawtx::decode_script(&hex_script, ctx.chain_state.network())
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("signrawtransactionwithkey", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hex_tx: String = args.required("hexstring")?;
        let privkeys: Vec<String> = args.required("privkeys")?;
        let prevtxs: Option<Vec<serde_json::Value>> = args.optional("prevtxs")?;
        let sighash_type: Option<String> = args.optional("sighashtype")?;
        args.check()?;
        rawtx::sign_raw_transaction_with_key(
            &ctx.chain_state,
            &hex_tx,
            &privkeys,
            prevtxs.as_deref(),
            sighash_type.as_deref(),
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("testmempoolaccept", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let rawtxs: Vec<String> = args.required("rawtxs")?;
        // Optional maxfeerate (AMOUNT: numeric or string, BTC/kvB, default 0.10).
        let maxfeerate_raw: Option<serde_json::Value> = args.raw("maxfeerate")?;
        args.check()?;
        // Core (`rpc/mempool.cpp`) bounds the array before decoding anything,
        // and before parsing `maxfeerate`: an empty array was accepted and
        // answered with `[]`, and 26 became a package-level error instead of
        // an argument error.
        if rawtxs.is_empty() || rawtxs.len() > crate::mempool::pool::MAX_PACKAGE_COUNT {
            return Err(ErrorObjectOwned::owned(
                -8,
                format!(
                    "Array must contain between 1 and {} transactions.",
                    crate::mempool::pool::MAX_PACKAGE_COUNT
                ),
                None::<()>,
            ));
        }
        // Core's `ParseFeeRate`. The old parser silently substituted the
        // default for anything it could not read, so a negative rate, a rate
        // above Core's 1 BTC/kvB ceiling, and a typo all became 0.10 —
        // exactly the values a caller passes `maxfeerate` to be protected
        // from.
        let maxfeerate_sat_per_kvb = parse_fee_rate_arg(maxfeerate_raw.as_ref(), 10_000_000)?;

        let mut decoded: Vec<bitcoin::Transaction> = Vec::with_capacity(rawtxs.len());
        for hex_tx in &rawtxs {
            // Core's `DecodeHexTx` with its defaults, and its message, which
            // quotes the hex (src/rpc/mempool.cpp).
            let tx: bitcoin::Transaction = hex::decode(hex_tx)
                .ok()
                .and_then(|bytes| rawtx::decode_hex_tx(&bytes))
                .ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        -22,
                        format!("TX decode failed: {hex_tx} {}", rawtx::AT_LEAST_ONE_INPUT),
                        None::<()>,
                    )
                })?;
            decoded.push(tx);
        }

        // Package-level well-formedness, from the one implementation the
        // mempool uses (`check_well_formed_package`): duplicates, the weight
        // cap, parents-before-children, and two members spending one outpoint.
        // The inline check here saw only duplicates, so an out-of-order or
        // self-conflicting package was answered per-transaction with a reason
        // that described a consequence.
        if decoded.len() > 1
            && let Err(reason) = crate::mempool::pool::check_well_formed_package(&decoded)
        {
            let results: Vec<serde_json::Value> = decoded
                .iter()
                .map(|tx| {
                    serde_json::json!({
                        "txid": tx.compute_txid().to_string(),
                        "wtxid": crate::validation::decode::wtxid(tx).to_string(),
                        "package-error": reason,
                    })
                })
                .collect();
            return Ok(serde_json::json!(results));
        }

        // One result, Core's shape: `allowed` with `vsize` and `fees`, or a
        // refusal. `max-fee-exceeded` is the caller's own limit, checked here
        // as Core's RPC checks it; it returns true when the rest of a package
        // is left unjudged.
        let render = |tx: &bitcoin::Transaction,
                      judged: &Result<(usize, u64), crate::mempool::pool::MempoolError>,
                      entry: &mut serde_json::Value|
         -> bool {
            match judged {
                Ok((vsize, fees)) => {
                    let (vsize, fees) = (*vsize, *fees);
                    let wtxid = crate::validation::decode::wtxid(tx);
                    let feerate_sat_per_kvb = fees.saturating_mul(1000) / (vsize as u64).max(1);
                    if maxfeerate_sat_per_kvb > 0 && feerate_sat_per_kvb > maxfeerate_sat_per_kvb {
                        entry["allowed"] = false.into();
                        entry["reject-reason"] = "max-fee-exceeded".into();
                        return true;
                    }
                    // Core reports what it judged the transaction by, not
                    // just its base fee: for a transaction judged alone the
                    // effective feerate is its own modified feerate and
                    // `effective-includes` is its own wtxid.
                    entry["allowed"] = true.into();
                    // Core's `testmempoolaccept`: `vsize` and
                    // `vsize_adjusted` are the sigop-adjusted size,
                    // `vsize_bip141` the BIP 141 one.
                    entry["vsize_adjusted"] = vsize.into();
                    entry["vsize"] = vsize.into();
                    entry["vsize_bip141"] =
                        crate::mempool::policy::weight_to_vsize(tx.weight().to_wu()).into();
                    entry["fees"] = serde_json::json!({
                        "base": format_amount(fees, default_unit()),
                        "effective-feerate": format_amount(feerate_sat_per_kvb, default_unit()),
                        "effective-includes": [wtxid.to_string()],
                    });
                }
                Err(e) => {
                    entry["allowed"] = false.into();
                    // Core (`rpc/mempool.cpp`) reports a missing input as
                    // `missing-inputs`, not by the reject reason the mempool
                    // recorded, and gives it no `reject-details`: it is the
                    // one refusal that says nothing about the transaction
                    // itself, only about what the node has not seen yet.
                    if matches!(e, crate::mempool::pool::MempoolError::MissingInputs) {
                        entry["reject-reason"] = "missing-inputs".into();
                    } else {
                        entry["reject-reason"] = e.reject_reason().into();
                        // Core pushes `state.ToString()` for every rejection.
                        entry["reject-details"] = e.state_string().into();
                    }
                }
            }
            false
        };
        let base = |tx: &bitcoin::Transaction| {
            // `wtxid` is on *every* Core result, including the refusals.
            serde_json::json!({
                "txid": tx.compute_txid().to_string(),
                "wtxid": crate::validation::decode::wtxid(tx).to_string(),
            })
        };
        // Core (`validation.cpp`) reports `txn-already-known` only when one
        // of *this* transaction's outputs is still an unspent coin. satd
        // looked at output 0 alone, and also at the txindex, which finds a
        // confirmed transaction forever.
        let already_known =
            |tx: &bitcoin::Transaction| rawtx::has_output_in_utxo_set(&ctx.chain_state, tx);

        let mut results = Vec::new();
        if decoded.len() == 1 {
            let tx = &decoded[0];
            let judged = if already_known(tx) {
                Err(crate::mempool::pool::MempoolError::AlreadyKnown)
            } else {
                ctx.mempool
                    .test_accept(tx, &ctx.chain_state, ctx.chain_state.script_verifier())
                    .map(|(_, vsize, fee)| (vsize, fee))
            };
            let mut entry = base(tx);
            render(tx, &judged, &mut entry);
            results.push(entry);
        } else {
            // Core's `ProcessNewPackage` with `test_accept`: the transactions
            // are judged together (`AcceptMultipleTransactions`). A
            // package-wide refusal is every member's `package-error`; a
            // member left unjudged has only its ids.
            let package = ctx.mempool.test_accept_package(
                &decoded,
                &ctx.chain_state,
                ctx.chain_state.script_verifier(),
                &already_known,
            );
            let mut exit_early = false;
            for tx in &decoded {
                let mut entry = base(tx);
                if let Some(e) = &package.package_error {
                    entry["package-error"] = e.clone().into();
                }
                if let Some(judged) = package.results.get(&crate::validation::decode::wtxid(tx))
                    && !exit_early
                {
                    exit_early = render(tx, judged, &mut entry);
                }
                results.push(entry);
            }
        }
        Ok::<_, ErrorObjectOwned>(serde_json::json!(results))
    })?;

    // --- submitpackage RPC ---
    module.register_method("submitpackage", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let rawtxs: Vec<String> = args.required("package")?;
        // Core's `maxfeerate` (default 0.10 BTC/kvB, `0` meaning no check) and
        // `maxburnamount` (default 0) are the caller's own safety limits.
        let maxfeerate_raw: Option<serde_json::Value> = args.raw("maxfeerate")?;
        let maxburnamount_raw: Option<serde_json::Value> = args.raw("maxburnamount")?;
        args.check()?;
        // satd has no private package broadcast, and a node that promised
        // private broadcast does not announce a package to every peer.
        if ctx.peer_manager.private_broadcast_enabled() {
            return Err(ErrorObjectOwned::owned(
                -1,
                PACKAGES_REFUSED_UNDER_PRIVATE_BROADCAST,
                None::<()>,
            ));
        }
        // Core bounds the array before decoding anything, and before parsing
        // `maxfeerate` and `maxburnamount`.
        if rawtxs.is_empty() || rawtxs.len() > crate::mempool::pool::MAX_PACKAGE_COUNT {
            return Err(ErrorObjectOwned::owned(
                -8,
                format!(
                    "Array must contain between 1 and {} transactions.",
                    crate::mempool::pool::MAX_PACKAGE_COUNT
                ),
                None::<()>,
            ));
        }
        let maxfeerate_sat_per_kvb = parse_fee_rate_arg(maxfeerate_raw.as_ref(), 10_000_000)?;
        let maxburnamount_sat = parse_btc_amount_arg(maxburnamount_raw.as_ref(), 0)?;

        // Decode all transactions, applying `maxburnamount` per output as
        // Core does at decode time — an unspendable output above the ceiling
        // is an RPC error, not a per-transaction result.
        let mut txs = Vec::with_capacity(rawtxs.len());
        for hex_tx in &rawtxs {
            // Core's `DecodeHexTx` with its defaults, and its message, which
            // quotes the hex (src/rpc/mempool.cpp).
            let tx: bitcoin::Transaction = hex::decode(hex_tx)
                .ok()
                .and_then(|bytes| rawtx::decode_hex_tx(&bytes))
                .ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        -22,
                        format!("TX decode failed: {hex_tx} {}", rawtx::AT_LEAST_ONE_INPUT),
                        None::<()>,
                    )
                })?;
            rawtx::check_max_burn_amount(&tx, maxburnamount_sat)
                .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))?;
            txs.push(tx);
        }

        // Core's `IsChildWithParentsTree`: a package is one child and its
        // direct parents, and no parent may spend another. Without this a
        // package of unrelated transactions was accepted and judged
        // member by member, which is not what package acceptance means.
        if txs.len() > 1 && !crate::mempool::pool::is_child_with_parents_tree(&txs) {
            return Err(ErrorObjectOwned::owned(
                -25,
                "package topology disallowed. not child-with-parents or parents \
                 depend on each other.",
                None::<()>,
            ));
        }

        let result = ctx.mempool.accept_package_with(
            txs,
            &ctx.chain_state,
            ctx.chain_state.script_verifier(),
            Some(maxfeerate_sat_per_kvb),
        );

        // Announce any newly-accepted transactions to peers.
        for txid in result.newly_accepted() {
            ctx.peer_manager.announce_tx(txid);
        }

        Ok::<_, ErrorObjectOwned>(result.submitpackage_json())
    })?;

    // --- PSBT RPCs ---

    module.register_method("createpsbt", |params, ctx, _extensions| {
        // Grabbed before the sequence parser touches it, for the same reason
        // `createrawtransaction` does: serde collapses duplicate output keys.
        let raw_params_json = params.as_str().unwrap_or("").to_string();
        let mut args = Args::new(&params);
        let inputs: Vec<serde_json::Value> = args.required("inputs")?;
        // See `createrawtransaction`: an explicit `null` is the handler's to
        // refuse, by name, not an omission.
        let outputs: serde_json::Value = args.raw_or_null("outputs")?.ok_or_else(|| {
            ErrorObjectOwned::owned(-1, "Missing required argument outputs", None::<()>)
        })?;
        // `ConstructTransaction` reads the locktime with `getInt<int64_t>`
        // and refuses one outside `uint32_t` by name, -8.
        let locktime: Option<i64> = args.optional("locktime")?;
        // Core's trailing pair. satd has never honoured either here, and this
        // does not start: they are read only so that the satd argument after
        // them lands in the slot a Core-shaped positional call leaves free.
        // `version` is still read as Core's `Arg<uint32_t>`, so a value that
        // is not one is refused as Core refuses it.
        let _replaceable: Option<serde_json::Value> = args.raw("replaceable")?;
        let _version: Option<u32> = args.optional("version")?;
        // satd extension: `psbt_version=2` emits a BIP 370 version 2 PSBT,
        // which is what a silent payment recipient needs. It goes *after*
        // Core's arguments so that a positional call written against Core
        // keeps meaning what it meant.
        let psbt_version: Option<u32> = args.optional("psbt_version")?;
        args.check()?;
        let locktime = match locktime {
            None => None,
            Some(v) => Some(u32::try_from(v).map_err(|_| {
                ErrorObjectOwned::owned(-8, "Invalid parameter, locktime out of range", None::<()>)
            })?),
        };
        // Same duplicate-preserving read as `createrawtransaction`: Core
        // reaches one `ParseOutputs` from both, so both must see the same
        // sequence. `createpsbt` had no duplicate detection at all.
        let outputs = match raw_outputs_sequence(&raw_params_json, 1) {
            Some(pairs) => serde_json::Value::Array(pairs),
            None => outputs,
        };
        psbt::create_psbt(
            &inputs,
            &outputs,
            locktime,
            ctx.chain_state.network(),
            psbt_version,
            Some(&ctx.chain_state),
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("decodepsbt", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let psbt_b64: String = args.required("psbt")?;
        args.check()?;
        // The chain state is read only for the network, so that a silent
        // payment output can be shown as the `sp1…` address it names.
        psbt::decode_psbt(&psbt_b64, Some(&ctx.chain_state))
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("analyzepsbt", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let psbt_b64: String = args.required("psbt")?;
        args.check()?;
        // The chain state is used only to cross-check a version 2 PSBT's
        // previous outputs against the UTXO set; the version 0 path answers
        // exactly as it did before.
        psbt::analyze_psbt(&psbt_b64, Some(&ctx.chain_state))
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("combinepsbt", |params, _ctx, _extensions| {
        let mut args = Args::new(&params);
        let psbt_b64s: Vec<String> = args.required("txs")?;
        args.check()?;
        psbt::combine_psbt(&psbt_b64s)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("finalizepsbt", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let psbt_b64: String = args.required("psbt")?;
        let extract: bool = args.optional_or("extract", true)?;
        args.check()?;
        psbt::finalize_psbt(&psbt_b64, extract, Some(&ctx.chain_state))
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("converttopsbt", |params, _ctx, _extensions| {
        let mut args = Args::new(&params);
        let hex_tx: String = args.required("hexstring")?;
        // Core defaults `permitsigdata` to *false* and refuses a transaction
        // carrying signatures rather than discarding them silently
        // (`rawtransaction.cpp`). satd discarded them unconditionally, so a
        // caller could lose signature data by asking for a format
        // conversion.
        let permit_sigdata: bool = args.optional_or("permitsigdata", false)?;
        let iswitness: Option<bool> = args.optional("iswitness")?;
        // Core v32 added `psbt_version` here, defaulting to 2. satd converts
        // to a version 0 PSBT only, so it refuses any other version by name
        // rather than answering a version 2 request with a version 0 PSBT.
        let psbt_version: Option<u32> = args.optional("psbt_version")?;
        args.check()?;
        match psbt_version {
            None | Some(0) => {}
            Some(2) => {
                return Err(ErrorObjectOwned::owned(
                    -8,
                    "converttopsbt does not create version 2 PSBTs; use createpsbt psbt_version=2",
                    None::<()>,
                ));
            }
            Some(other) => {
                return Err(ErrorObjectOwned::owned(
                    -8,
                    format!("psbt_version must be 0 or 2, not {other}"),
                    None::<()>,
                ));
            }
        }
        psbt::convert_to_psbt(&hex_tx, permit_sigdata, iswitness)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("joinpsbts", |params, _ctx, _extensions| {
        let mut args = Args::new(&params);
        let psbt_b64s: Vec<String> = args.required("txs")?;
        args.check()?;
        psbt::join_psbts(&psbt_b64s)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("utxoupdatepsbt", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let psbt_b64: String = args.required("psbt")?;
        // Core's `descriptors` supplies output descriptors used to fill in
        // key origin data. satd fills the UTXOs only, so an empty list is a
        // faithful no-op and a populated one is refused rather than ignored.
        let descriptors: Option<Vec<serde_json::Value>> = args.optional("descriptors")?;
        args.check()?;
        if descriptors.is_some_and(|d| !d.is_empty()) {
            return Err(ErrorObjectOwned::owned(
                -8,
                "descriptors are not supported by this node; utxoupdatepsbt \
                 fills in UTXOs only",
                None::<()>,
            ));
        }
        psbt::utxo_update_psbt(&ctx.chain_state, &psbt_b64)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    // --- UTXO / Chain RPCs ---

    module.register_method("gettxout", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let txid: String = args.required("txid")?;
        let vout: u32 = args.required("n")?;
        // Core's `include_mempool`, default true.
        let include_mempool: Option<bool> = args.optional("include_mempool")?;
        args.check()?;
        let mempool = include_mempool
            .unwrap_or(true)
            .then_some(ctx.mempool.as_ref());
        blockchain::get_tx_out_view(&ctx.chain_state, mempool, &txid, vout)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("gettxspendingprevout", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let outputs: Vec<serde_json::Value> = args.required("outputs")?;
        let options: Option<serde_json::Map<String, serde_json::Value>> =
            args.optional("options")?;
        args.check()?;
        // `-txospenderindex` is served by the address index's spend rows;
        // config refuses the flag without that index.
        let index = (ctx.txospenderindex_enabled && ctx.address_index_enabled).then(|| {
            crate::index::outpoint_spend::lookups::RocksSpendIndex::new(
                ctx.chain_state.store_ref().clone(),
                Arc::new(crate::index::address::AddressIndexConfig {
                    enabled: true,
                    ..Default::default()
                }),
            )
        });
        crate::rpc::txospender::get_tx_spending_prevout(
            &ctx.chain_state,
            &ctx.mempool,
            index.as_ref().map(|i| i as &dyn node_index::SpendIndex),
            outputs,
            options,
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("gettxoutsetinfo", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let hash_type: Option<String> = args.optional("hash_type")?;
        let hash_or_height = args.raw("hash_or_height")?;
        let use_index: Option<bool> = args.optional("use_index")?;
        args.check()?;
        let args = blockchain::TxOutSetInfoArgs {
            hash_type,
            hash_or_height,
            use_index,
        };
        blockchain::get_tx_out_set_info_with(&ctx.chain_state, &args)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("gettxoutproof", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let txids: Vec<String> = args.required("txids")?;
        let blockhash: Option<String> = args.optional("blockhash")?;
        args.check()?;
        rawtx::get_tx_out_proof(&ctx.chain_state, &txids, blockhash.as_deref())
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("verifytxoutproof", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let proof_hex: String = args.required("proof")?;
        args.check()?;
        rawtx::verify_tx_out_proof(&ctx.chain_state, &proof_hex)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    // Core runs the scan on the RPC thread and answers `status`/`abort` from
    // other threads meanwhile. satd registers it async and puts the scan on a
    // blocking thread for the same reason: a full pass is minute-scale on
    // mainnet, and an `abort` that queued behind it could never land.
    module.register_async_method("scantxoutset", |params, ctx, _extensions| async move {
        let mut args = Args::new(&params);
        let action: String = args.required("action")?;
        match action.as_str() {
            "status" => {
                args.check()?;
                Ok(blockchain::scan_tx_out_set_status())
            }
            "abort" => {
                args.check()?;
                Ok(blockchain::scan_tx_out_set_abort())
            }
            "start" => {
                let scanobjects: serde_json::Value = args.raw("scanobjects")?.ok_or_else(|| {
                    ErrorObjectOwned::owned(
                        -1,
                        "scanobjects argument is required for the start action",
                        None::<()>,
                    )
                })?;
                args.check()?;
                let chain_state = std::sync::Arc::clone(&ctx.chain_state);
                let shutdown = ctx.shutdown_tx.subscribe();
                tokio::task::spawn_blocking(move || {
                    blockchain::scan_tx_out_set_start(&chain_state, &scanobjects, &|| {
                        *shutdown.borrow()
                    })
                })
                .await
                .map_err(|e| {
                    ErrorObjectOwned::owned(-32603, format!("scan task failed: {e}"), None::<()>)
                })?
                .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
            }
            other => Err(ErrorObjectOwned::owned(
                -8,
                format!("Invalid action '{other}'"),
                None::<()>,
            )),
        }
    })?;

    /// Core's `ParseConfirmTarget` (src/rpc/util.cpp): `getInt<int>`, so a
    /// fraction or a value past `int` is -1 "JSON integer out of range", then
    /// one range error, -8, for anything below 1 or above the highest target
    /// the estimator tracks -- negative targets included.
    fn parse_confirm_target(
        n: &serde_json::Number,
        max_target: u32,
    ) -> Result<u32, ErrorObjectOwned> {
        let target = core_int::<i32>(n)?;
        match u32::try_from(target) {
            Ok(t) if (1..=max_target).contains(&t) => Ok(t),
            _ => Err(ErrorObjectOwned::owned(
                -8,
                format!("Invalid conf_target, must be between 1 and {max_target}"),
                None::<()>,
            )),
        }
    }

    module.register_method("estimatesmartfee", |params, ctx, _extensions| {
        // Parse as raw Values for Core-compatible arg-count and type checking.
        let args: Vec<serde_json::Value> = params.parse().unwrap_or_default();
        if args.is_empty() {
            return Err(ErrorObjectOwned::owned(
                -1,
                "estimatesmartfee conf_target ( \"estimate_mode\" options )\n\nEstimates the approximate fee per kilobyte needed for a transaction.\n",
                None::<()>,
            ));
        }
        // Type check arg 0: must be number
        // The value is converted after the other arguments' types are
        // checked, as Core's `ParseConfirmTarget` runs after `RPCHelpMan`'s
        // type checks.
        let conf_target = match &args[0] {
            serde_json::Value::Number(n) => n.clone(),
            other => {
                return Err(ErrorObjectOwned::owned(
                    -3,
                    format!(
                        "JSON value of type {} is not of expected type number",
                        json_type_name(other),
                    ),
                    None::<()>,
                ));
            }
        };
        // Type check arg 1 (optional): must be string or null
        let mode_str: Option<String> = if args.len() > 1 {
            match &args[1] {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Null => None,
                other => {
                    return Err(ErrorObjectOwned::owned(
                        -3,
                        format!(
                            "JSON value of type {} is not of expected type string",
                            json_type_name(other),
                        ),
                        None::<()>,
                    ));
                }
            }
        } else {
            None
        };
        // Arg 2 (optional): Core 32.1's `options`. Its type is checked with
        // the other arguments', its contents after `conf_target` and
        // `estimate_mode`, in Core's order.
        if let Some(other) = args.get(2).filter(|v| !v.is_object() && !v.is_null()) {
            return Err(ErrorObjectOwned::owned(
                -3,
                format!(
                    "JSON value of type {} is not of expected type object",
                    json_type_name(other),
                ),
                None::<()>,
            ));
        }

        // Core parses the target before the mode (rpc/fees.cpp).
        let conf_target = parse_confirm_target(&conf_target, 1008)?;

        // Validate estimate_mode if provided
        if let Some(ref mode) = mode_str
            && EstimateMode::parse(Some(mode.as_str())).is_none()
        {
            return Err(ErrorObjectOwned::owned(
                -8,
                "Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\", \"mempool\"",
                None::<()>,
            ));
        }

        let options = parse_estimatesmartfee_options(args.get(2))?;
        let mode = EstimateMode::parse(mode_str.as_deref()).unwrap_or(EstimateMode::Blend);

        let unit = default_unit();
        let estimate = crate::mempool::estimate::estimate_smart_fee(
            &ctx.mempool,
            &ctx.fee_estimator,
            conf_target,
            mode,
            options.fee_rate_estimator,
            // Core's `FeeModeFromString`: only `conservative` is
            // conservative; `unset` and `economical` (the default) are not.
            mode_str.as_deref().is_some_and(|m| m.trim().eq_ignore_ascii_case("conservative")),
        );
        // Core's field order: `feerate` or `errors`, then `estimator`, then
        // `blocks`. `errors` appears only when there is one, and `estimator`
        // only with a feerate.
        let mut response = serde_json::Map::new();
        let blocks = match estimate {
            Ok(answer) => {
                response.insert(
                    "feerate".into(),
                    format_feerate_sat_per_kvb(answer.feerate_sat_per_kvb, unit),
                );
                response.insert("estimator".into(), answer.estimator.as_str().into());
                answer.blocks
            }
            Err(err) => {
                response.insert("errors".into(), serde_json::json!([err.reason.as_str()]));
                err.blocks
            }
        };
        response.insert("blocks".into(), blocks.into());
        if options.verbosity >= 2 {
            // Core's per-block mempool health statistics, newest first,
            // and satd's verdict over them beside the list.
            let stats: Vec<serde_json::Value> = ctx
                .mempool
                .health_blocks()
                .iter()
                .rev()
                .map(|b| {
                    serde_json::json!({
                        "block_height": b.height,
                        "block_weight": b.block_weight,
                        "mempool_txs_weight": b.mempool_txs_weight,
                    })
                })
                .collect();
            response.insert("mempool_health_statistics".into(), serde_json::Value::Array(stats));
            response.insert(
                "mempool_health".into(),
                ctx.mempool.mempool_health().as_str().into(),
            );
        }
        let mut response = serde_json::Value::Object(response);
        annotate_units(&mut response, unit);
        Ok::<_, ErrorObjectOwned>(response)
    })?;

    module.register_method("estimaterawfee", |params, ctx, _extensions| {
        // Parse as raw Values for Core-compatible arg-count and type checking.
        let args: Vec<serde_json::Value> = params.parse().unwrap_or_default();
        if args.is_empty() {
            return Err(ErrorObjectOwned::owned(
                -1,
                "estimaterawfee conf_target ( threshold )\n\nEstimates the approximate fee per kilobyte.\n",
                None::<()>,
            ));
        }
        // Type check arg 0: must be number
        // The value is converted after the other arguments' types are
        // checked, as Core's `ParseConfirmTarget` runs after `RPCHelpMan`'s
        // type checks.
        let conf_target = match &args[0] {
            serde_json::Value::Number(n) => n.clone(),
            other => {
                return Err(ErrorObjectOwned::owned(
                    -3,
                    format!(
                        "JSON value of type {} is not of expected type number",
                        json_type_name(other),
                    ),
                    None::<()>,
                ));
            }
        };
        // Type check arg 1 (optional): must be number or null
        let threshold: Option<f64> = if args.len() > 1 {
            match &args[1] {
                serde_json::Value::Number(n) => n.as_f64(),
                serde_json::Value::Null => None,
                other => {
                    return Err(ErrorObjectOwned::owned(
                        -3,
                        format!(
                            "JSON value of type {} is not of expected type number",
                            json_type_name(other),
                        ),
                        None::<()>,
                    ));
                }
            }
        } else {
            None
        };

        let conf_target = parse_confirm_target(&conf_target, 1008)?;

        // Core validates the threshold it is given; satd used to bind it to
        // `_threshold` and drop it, so an out-of-range value was accepted in
        // silence.
        if let Some(t) = threshold
            && !(0.0..=1.0).contains(&t)
        {
            return Err(ErrorObjectOwned::owned(-8, "Invalid threshold", None::<()>));
        }

        // Core's `HighestTargetTracked` per horizon (`policy/fees.h`): a
        // horizon that does not track `conf_target` is omitted from the
        // result entirely, rather than answered with a number it cannot
        // support. satd keeps the same gate, so `estimaterawfee 500` returns
        // only `long` here as it does in Core.
        const HORIZONS: [(&str, u32); 3] = [("short", 12), ("medium", 48), ("long", 1008)];

        // Deliberately not floored to `minrelaytxfee` the way
        // `estimatesmartfee` is: `estimaterawfee` reports what the *estimator*
        // has, and a node with fewer than ten fee samples has nothing. Core
        // says so in the same words rather than quoting the relay floor.
        let unit = default_unit();
        let estimate = ctx.fee_estimator.estimate_fee(conf_target);

        // satd's estimator is not Core's: it keeps no per-horizon bucket
        // statistics, so there is no `decay`, no `scale`, and no `pass` /
        // `fail` bucket to report. Those five fields used to be emitted as
        // zeros -- and `decay: 0` is not a value Core's estimator can ever
        // produce, so a client reading it was reading an impossibility. They
        // are omitted now, which is what Core itself does with a field it has
        // no data for. See CORE_DIFFERENCES.md.
        let mut response = serde_json::Map::new();
        for (name, highest_tracked) in HORIZONS {
            if conf_target > highest_tracked {
                continue;
            }
            let horizon = match estimate {
                Some(sat_per_kvb) => serde_json::json!({
                    "feerate": format_feerate_sat_per_kvb(sat_per_kvb, unit),
                }),
                // Core's shape for a horizon with nothing to say.
                None => serde_json::json!({
                    "errors": ["Insufficient data or no feerate found which meets threshold"],
                }),
            };
            response.insert(name.to_string(), horizon);
        }
        let mut response = serde_json::Value::Object(response);
        annotate_units(&mut response, unit);
        Ok::<_, ErrorObjectOwned>(response)
    })?;

    module.register_method("estimatefees", |params, ctx, _extensions| {
        // `estimatefees [targets] [mode]` — both optional.
        // `targets`: array of confirmation targets in blocks. Default
        // `[1, 3, 6, 12, 24]`. `mode` (default "blend") selects the data
        // source.
        let mut fee_args = Args::new(&params);
        let targets: Vec<u32> = fee_args
            .optional("targets")?
            .unwrap_or_else(|| vec![1u32, 3, 6, 12, 24]);
        let mode_str: Option<String> = fee_args.optional("mode")?;
        fee_args.check()?;
        let mode = EstimateMode::parse(mode_str.as_deref()).unwrap_or(EstimateMode::Blend);
        // Core's `conservative` asks the default for its conservative side.
        let conservative = mode_str
            .as_deref()
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("conservative"));

        let unit = default_unit();
        let floor_sat_per_kvb = ctx.mempool.fee_estimate_floor();
        // Single source of truth: blend/mempool/historical selection,
        // monotonicity clamp, and economy tier all happen in `smart_fees`,
        // shared with MCP / Esplora / Electrum.
        let sf = crate::mempool::estimate::smart_fees(
            // Template consumer (design §2.4): `on template` quarantine must not
            // inflate the fee quote — same view the block template selects from.
            ctx.mempool.get_template_entries(),
            &ctx.fee_estimator,
            // The mempool side is read only by `blend`.
            (mode == EstimateMode::Blend)
                .then(|| {
                    crate::mempool::estimate::near_rate(
                        &ctx.mempool,
                        &ctx.fee_estimator,
                        conservative,
                    )
                })
                .flatten(),
            &targets,
            mode,
            conservative,
            floor_sat_per_kvb,
        );

        let mut targets_obj = serde_json::Map::new();
        for tf in &sf.targets {
            targets_obj.insert(
                tf.target.to_string(),
                serde_json::json!({
                    "feerate": format_feerate_sat_per_kvb(tf.feerate_sat_per_kvb, unit),
                    "confidence": tf.confidence.as_str(),
                }),
            );
        }

        let histogram: Vec<serde_json::Value> = sf
            .histogram
            .iter()
            .map(|b| {
                serde_json::json!({
                    "feerate": format_feerate_sat_per_kvb(b.feerate_sat_per_kvb, unit),
                    "weight": b.weight,
                })
            })
            .collect();

        let mut response = serde_json::json!({
            "targets": targets_obj,
            "histogram": histogram,
            "mode": sf.mode.as_str(),
            "fallback": sf.fallback,
            "mempool_weight": sf.mempool_weight,
            "thin_block": sf.thin_block,
        });
        // Left out when there is no economy estimate (0 under a zero floor).
        if let Some(economy) = sf.economy_feerate_sat_per_kvb {
            response["economy_feerate"] = format_feerate_sat_per_kvb(economy, unit);
        }
        annotate_units(&mut response, unit);
        Ok::<_, ErrorObjectOwned>(response)
    })?;

    // --- P2P RPCs ---

    module.register_method("getpeerinfo", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(serde_json::json!(ctx.peer_manager.get_peer_info()))
    })?;

    // satd: each peer's behaviour record, fingerprint and flags, by id. No
    // address; `getpeerinfo` is unchanged.
    module.register_method("getpeerbehavior", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let peer_id: Option<u64> = args.optional("peer_id")?;
        args.check()?;
        ctx.peer_manager
            .get_peer_behavior(peer_id)
            .map(serde_json::Value::from)
            .ok_or_else(|| {
                ErrorObjectOwned::owned(
                    -8,
                    format!("peer_id {} not found", peer_id.unwrap_or_default()),
                    None::<()>,
                )
            })
    })?;

    // satd: the network survey (`-peersurvey`): the aggregate, and with
    // `verbose` a row per surveyed address.
    module.register_method("getpeersurvey", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let verbose: Option<bool> = args.optional("verbose")?;
        args.check()?;
        Ok::<_, ErrorObjectOwned>(ctx.peer_manager.get_peer_survey(verbose.unwrap_or(false)))
    })?;

    // satd: the user agents of the survey's unknown records, the `count`
    // most common (default 10). Peer text, so the operator's, as
    // `getpeersurvey verbose` is; never in `getpeersurvey`'s aggregate.
    module.register_method("getpeersurveyuseragents", |params, ctx, _extensions| {
        use crate::net::survey::MAX_USER_AGENTS;
        let mut args = Args::new(&params);
        let count: u64 = args.optional_or("count", 10)?;
        args.check()?;
        if count > MAX_USER_AGENTS as u64 {
            return Err(ErrorObjectOwned::owned(
                -8,
                format!("count out of range (0-{MAX_USER_AGENTS})"),
                None::<()>,
            ));
        }
        Ok(ctx.peer_manager.get_peer_survey_user_agents(count as usize))
    })?;

    // satd: the network crawl (`-crawl`): its state and aggregate, counts
    // only.
    module.register_method("getcrawlinfo", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(ctx.peer_manager.get_crawl_info())
    })?;

    // satd: the crawl's book, a row per address, raw addresses included;
    // with `verbose` every field.
    module.register_method("getcrawlnodes", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let verbose: Option<bool> = args.optional("verbose")?;
        args.check()?;
        Ok::<_, ErrorObjectOwned>(ctx.peer_manager.get_crawl_nodes(verbose.unwrap_or(false)))
    })?;

    // satd: the user agents of the crawl's reachable unknown addresses, the
    // `count` most common (default 10). Peer text, so the operator's, as
    // `getcrawlnodes` is.
    module.register_method("getcrawluseragents", |params, ctx, _extensions| {
        use crate::net::crawlreport::MAX_USER_AGENTS;
        let mut args = Args::new(&params);
        let count: u64 = args.optional_or("count", 10)?;
        args.check()?;
        if count > MAX_USER_AGENTS as u64 {
            // Refused rather than clamped, as `getmempoolsummary`'s `top_n`.
            return Err(ErrorObjectOwned::owned(
                -8,
                format!("count out of range (0-{MAX_USER_AGENTS})"),
                None::<()>,
            ));
        }
        Ok(ctx.peer_manager.get_crawl_user_agents(count as usize))
    })?;

    // satd: a live dial of one address under the crawl's rules, and only
    // for the requester's own address the crawl book's record and keyed
    // node ID (`crawl:check`; see `net::crawlcheck`). Neither address is
    // logged. `requester` is the caller's word: see CHECKCRAWLNODE_HELP.
    module.register_async_method("checkcrawlnode", |params, ctx, _extensions| async move {
        use crate::net::crawlcheck::CheckError;
        let mut args = Args::new(&params);
        let address: String = args.required("address")?;
        let requester: Option<String> = args.optional("requester")?;
        args.check()?;
        let requester = match requester {
            Some(r) => Some(r.trim().parse::<std::net::IpAddr>().map_err(|_| {
                ErrorObjectOwned::owned(-8, "requester is not an IP address", None::<()>)
            })?),
            None => None,
        };
        ctx.peer_manager
            .check_crawl_node(&address, requester)
            .await
            .map_err(|e| match e {
                CheckError::InvalidParameter(m) => ErrorObjectOwned::owned(-8, m, None::<()>),
                CheckError::Refused(m) => ErrorObjectOwned::owned(-1, m, None::<()>),
                CheckError::TooSoon { retry_after_secs } => ErrorObjectOwned::owned(
                    -1,
                    format!("This address was checked recently: try again in {retry_after_secs} s"),
                    Some(serde_json::json!({ "retry_after_secs": retry_after_secs })),
                ),
            })
    })?;

    // satd: one crawl session to the node at `address`, returned as a
    // capture in the `contrib/peer-fingerprint/fixtures/crawl` format with
    // the verdict beside it. Dials an address the caller chooses, so the
    // operator's, as `addnode` is.
    module.register_async_method("fingerprintnode", |params, ctx, _extensions| async move {
        use crate::net::manager::FingerprintRefused;
        let mut args = Args::new(&params);
        let address: String = args.required("address")?;
        args.check()?;
        ctx.peer_manager
            .fingerprint_node(&address)
            .await
            .map_err(|e| match e {
                FingerprintRefused::BadAddress(e) => {
                    ErrorObjectOwned::owned(-30, format!("Invalid address: {e}"), None::<()>)
                }
                FingerprintRefused::Off => ErrorObjectOwned::owned(
                    -1,
                    "fingerprintnode is off: the node cannot dial as the crawl does",
                    None::<()>,
                ),
                FingerprintRefused::NotDialled(why) => ErrorObjectOwned::owned(
                    -1,
                    format!("The crawl would not dial this address: {why}"),
                    None::<()>,
                ),
                FingerprintRefused::InFlight => ErrorObjectOwned::owned(
                    -1,
                    "A session to this address is under way",
                    None::<()>,
                ),
                FingerprintRefused::Busy => ErrorObjectOwned::owned(
                    -1,
                    format!(
                        "{} fingerprintnode sessions are under way; try again when one ends",
                        crate::net::manager::MAX_FINGERPRINT_SESSIONS
                    ),
                    None::<()>,
                ),
            })
    })?;

    // satd: the crawl's reachable set now, shaped as a Bitnodes snapshot:
    // keyed node IDs unless `raw`. The method takes `crawl:export`; `raw`,
    // which lists addresses, takes `rpc:write` (checked here, where the
    // parameter is read, after the arguments parse).
    module.register_method("dumpcrawlsnapshot", |params, ctx, extensions| {
        let mut args = Args::new(&params);
        let raw: Option<bool> = args.optional("raw")?;
        args.check()?;
        let raw = raw.unwrap_or(false);
        if raw {
            crate::rpc::capability::raw_export_allowed(extensions)?;
        }
        ctx.peer_manager
            .dump_crawl_snapshot(raw)
            .map_err(|e| ErrorObjectOwned::owned(-1, e, None::<()>))
    })?;

    module.register_method("getconnectioncount", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(serde_json::json!(ctx.peer_manager.connection_count()))
    })?;

    module.register_method("getibdprogress", |_params, ctx, _extensions| {
        match ctx.peer_manager.get_ibd_progress() {
            Some(progress) => Ok::<_, ErrorObjectOwned>(progress),
            None => Ok::<_, ErrorObjectOwned>(serde_json::json!({"active": false})),
        }
    })?;

    module.register_async_method("addnode", |params, ctx, _extensions| async move {
        let mut args = Args::new(&params);
        let addr_str: String = args.required("node").map_err(|e| {
            ErrorObjectOwned::owned(
                e.code(),
                format!("addnode \"node\" \"command\"\n\n{}", e.message()),
                None::<()>,
            )
        })?;
        let command: String = args.optional_or("command", "onetry".to_string())?;
        let v2transport: Option<bool> = args.optional("v2transport")?;
        args.check()?;
        // Core #35787 (`rpc/net.cpp`): checked after the command, before
        // anything else. An empty node never resolves, and under `add` it
        // was retried for the life of the process.
        if matches!(command.as_str(), "add" | "remove" | "onetry") && addr_str.trim().is_empty() {
            return Err(ErrorObjectOwned::owned(
                -8,
                "Error: Node address cannot be empty",
                None::<()>,
            ));
        }
        if v2transport == Some(true) && !ctx.peer_manager.v2_transport_enabled() {
            return Err(ErrorObjectOwned::owned(
                -8,
                "Error: v2transport requested but not enabled (see -v2transport)",
                None::<()>,
            ));
        }

        // Parse via PeerAddr so `.onion:port` targets are accepted, not just
        // `SocketAddr`s — Bitcoin Core's addnode takes onion addresses, and a
        // SocketAddr can't represent a hostname. Onion peers are dialed through
        // the configured SOCKS proxy by `connect_peer_addr`.
        match command.as_str() {
            "add" => {
                // Register for auto-reconnect and return immediately, matching
                // Core (and the `-addnode` config path): `add` records the peer;
                // the reconnect loop dials it. Blocking here would stall the RPC
                // for the whole connect timeout — up to the 20s onion floor — and
                // wrongly report a transient dial failure as an addnode error.
                //
                // A name that does not resolve yet is still added, as Core
                // does (`CConnman::AddNode` never looks a name up): it is
                // listed at once and dialled when it resolves. Only a target
                // that can never resolve here (malformed, `-dns=0`,
                // `-proxy`) is an error.
                let resolved = match ctx.peer_manager
                    .resolve_target_classified(&addr_str, crate::net::peer::default_p2p_port(ctx.chain_state.chain))
                    .await
                {
                    Ok(addr) => Some(addr),
                    Err(crate::net::dns::PeerTargetError::Lookup(_)) => None,
                    Err(e) => return Err(ErrorObjectOwned::owned(-1, e.to_string(), None::<()>)),
                };
                let added = match &resolved {
                    Some(addr) => ctx.peer_manager.addnode_add(&addr_str, addr.clone()),
                    None => ctx.peer_manager.addnode_add_unresolved(&addr_str),
                };
                // -23 = RPC_CLIENT_NODE_ALREADY_ADDED in Core.
                if !added {
                    return Err(ErrorObjectOwned::owned(
                        -23,
                        "Error: Node already added",
                        None::<()>,
                    ));
                }
                let pm = ctx.peer_manager.clone();
                match resolved {
                    Some(addr) => {
                        tokio::spawn(async move {
                            if let Err(e) = pm.connect_peer_addr_with(&addr, v2transport).await {
                                tracing::debug!(%addr, "addnode add: initial dial failed: {e}");
                            }
                        });
                    }
                    None => {
                        tokio::spawn(pm.refresh_manual_targets());
                    }
                }
            }
            "onetry" => {
                // A single, un-remembered attempt — block on it and surface a
                // failed dial, as satd always has (now onion-capable). Like
                // Core's, it is outside the outbound limits, and a peer
                // already connected answers null.
                let addr = ctx.peer_manager
                    .resolve_peer_target(&addr_str, crate::net::peer::default_p2p_port(ctx.chain_state.chain))
                    .await
                    .map_err(|e| ErrorObjectOwned::owned(-1, e, None::<()>))?;
                ctx.peer_manager
                    .connect_peer_addr_onetry(&addr, v2transport)
                    .await
                    .map_err(|e| ErrorObjectOwned::owned(-1, e, None::<()>))?;
            }
            "remove" => {
                // By the string the node was added with, as Core's
                // `RemoveAddedNode` does -- which is the only way to name an
                // added node that has not resolved -- then by resolved
                // address, the form satd has always accepted.
                let addr = ctx.peer_manager
                    .resolve_peer_target(&addr_str, crate::net::peer::default_p2p_port(ctx.chain_state.chain))
                    .await
                    .ok();
                // -24 = RPC_CLIENT_NODE_NOT_ADDED in Core.
                if !ctx.peer_manager.addnode_remove_target(&addr_str, addr.as_ref()) {
                    return Err(ErrorObjectOwned::owned(
                        -24,
                        "Error: Node could not be removed. It has not been added previously.",
                        None::<()>,
                    ));
                }
            }
            other => {
                return Err(ErrorObjectOwned::owned(
                    -1,
                    format!("addnode \"node\" \"command\"\n\naddnode: unknown command '{other}' (expected add/onetry/remove)"),
                    None::<()>,
                ));
            }
        }
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Null)
    })?;

    module.register_method("getaddednodeinfo", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let filter_node: Option<String> = args.optional("node")?;
        args.check()?;
        let all_info = ctx.peer_manager.get_added_node_info();
        if let Some(ref node) = filter_node {
            let filtered: Vec<_> = all_info
                .into_iter()
                .filter(|entry| {
                    entry.get("addednode").and_then(|v| v.as_str()) == Some(node.as_str())
                })
                .collect();
            if filtered.is_empty() {
                // -24 = RPC_CLIENT_NODE_NOT_ADDED. Core's exact message.
                return Err(ErrorObjectOwned::owned(
                    -24,
                    "Node has not been added",
                    None::<()>,
                ));
            }
            Ok::<_, ErrorObjectOwned>(serde_json::json!(filtered))
        } else {
            Ok::<_, ErrorObjectOwned>(serde_json::json!(all_info))
        }
    })?;

    module.register_method("getnettotals", |_params, ctx, _extensions| {
        let totals = ctx.peer_manager.net_totals();
        Ok::<_, ErrorObjectOwned>(serde_json::json!({
            "totalbytesrecv": totals.bytes_recv(),
            "totalbytessent": totals.bytes_sent(),
            "timemillis": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        }))
    })?;

    module.register_method("listbanned", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(serde_json::json!(ctx.peer_manager.list_banned()))
    })?;

    module.register_method("setban", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let subnet_str: String = args.required("subnet")?;
        let command: String = args.required("command")?;
        // Core: `getInt<int64_t>`.
        let bantime: Option<i64> = args.optional("bantime")?;
        let absolute: Option<bool> = args.optional("absolute")?;
        args.check()?;

        let target = crate::net::ban::parse_ban_target(&subnet_str)
            .map_err(|e| ErrorObjectOwned::owned(-30, e, None::<()>))?;
        // Core keys the duplicate check off the *notation* the operator used,
        // not the normalised form: `isSubnet = str.find('/') != npos`.
        let is_subnet = subnet_str.contains('/');

        match command.as_str() {
            "add" => {
                let now = crate::time::now_secs();
                let default_duration = ctx.peer_manager.default_ban_duration_secs();
                if ctx.peer_manager.is_already_banned(&target, is_subnet) {
                    return Err(ErrorObjectOwned::owned(
                        -23,
                        "IP/Subnet already banned",
                        None::<()>,
                    ));
                }
                let (ban_created, banned_until) = if absolute.unwrap_or(false) {
                    // bantime is an absolute Unix timestamp. Core's guard is
                    // `banTime < GetTime()`, so a timestamp of exactly now is
                    // accepted (and expires immediately).
                    let abs = bantime.unwrap_or_else(|| {
                        i64::try_from(now.saturating_add(default_duration)).unwrap_or(i64::MAX)
                    });
                    let Ok(abs) = u64::try_from(abs) else {
                        return Err(ErrorObjectOwned::owned(
                            -8,
                            "Error: Absolute timestamp is in the past",
                            None::<()>,
                        ));
                    };
                    if abs < now {
                        return Err(ErrorObjectOwned::owned(
                            -8,
                            "Error: Absolute timestamp is in the past",
                            None::<()>,
                        ));
                    }
                    (now, abs)
                } else {
                    // bantime is a relative duration in seconds. Core's
                    // `BanMan::Ban` takes one at or below 0 as the default.
                    // Saturating: `bantime` is operator-supplied and `i64::MAX`
                    // would otherwise overflow.
                    let duration = match bantime {
                        Some(d) if d > 0 => d as u64,
                        _ => default_duration,
                    };
                    (now, now.saturating_add(duration))
                };
                ctx.peer_manager
                    .set_ban_subnet(&target, true, ban_created, banned_until)
                    .map_err(|e| ErrorObjectOwned::owned(-23, e, None::<()>))?;
            }
            "remove" => {
                ctx.peer_manager
                    .set_ban_subnet(&target, false, 0, 0)
                    .map_err(|e| ErrorObjectOwned::owned(-30, e, None::<()>))?;
            }
            _ => return Err(ErrorObjectOwned::owned(-1, "Invalid command", None::<()>)),
        }
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Null)
    })?;

    module.register_method("clearbanned", |_params, ctx, _extensions| {
        ctx.peer_manager.clear_banned();
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Null)
    })?;

    module.register_method("ping", |_params, ctx, _extensions| {
        ctx.peer_manager.ping_all();
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Null)
    })?;

    module.register_method("setnetworkactive", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let active: bool = args.required("state")?;
        args.check()?;
        ctx.peer_manager.set_network_active(active);
        // Core returns the resulting state.
        Ok::<_, ErrorObjectOwned>(serde_json::json!(ctx.peer_manager.is_network_active()))
    })?;

    module.register_method("prioritisetransaction", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let txid_str: String = args.required("txid")?;
        let _dummy: Option<f64> = args.optional("dummy")?; // ignored (Core compat)
        let fee_delta: i64 = args.required("fee_delta")?;
        args.check()?;
        let txid: bitcoin::Txid = txid_str
            .parse()
            .map_err(|_| ErrorObjectOwned::owned(-8, "Invalid txid", None::<()>))?;
        match ctx.mempool.prioritise_transaction(&txid, fee_delta) {
            Ok(_) => Ok::<_, ErrorObjectOwned>(serde_json::json!(true)),
            Err(e) => Err(ErrorObjectOwned::owned(-8, e.to_string(), None::<()>)),
        }
    })?;

    module.register_method("getprioritisedtransactions", |_params, ctx, _extensions| {
        let prioritised = ctx.mempool.get_prioritised_transactions();
        let mut result = serde_json::Map::new();
        for (txid, (fee_delta, in_mempool, modified_fee)) in &prioritised {
            let mut row = serde_json::json!({
                "fee_delta": fee_delta,
                "in_mempool": in_mempool,
            });
            if let Some(modified_fee) = modified_fee {
                row["modified_fee"] = serde_json::json!(modified_fee);
            }
            result.insert(txid.to_string(), row);
        }
        Ok::<_, ErrorObjectOwned>(serde_json::json!(result))
    })?;

    // `addconnection` is one of Core's hidden RPCs: it is registered but not
    // listed by `help`, because it exists for the functional-test framework
    // rather than for operators. `add_outbound_p2p_connection` calls it to
    // make the node dial a test listener with a chosen connection type, which
    // is the only way a test can exercise satd's *outbound* peer behaviour.
    //
    // Regtest-gated exactly as Core gates it: on any other chain a caller with
    // RPC access could otherwise force the node to open arbitrary outbound
    // connections of arbitrary type.
    // `stripopreturns <blockhash> <threshold>`: strip one block's OP_RETURN
    // payloads at or above `threshold` bytes, now, whatever its depth. A test
    // tool, so the consumers of stripped blocks can be tested before the
    // strip worker exists. Registered only on regtest with the hidden
    // `-allowteststrip`, so on any other node it is method-not-found, and
    // never advertised by `help`.
    if test_strip {
        module.register_async_method("stripopreturns", |params, ctx, _extensions| async move {
            let mut args = Args::new(&params);
            let hash: String = args.required("blockhash")?;
            let threshold: u64 = args.required("threshold")?;
            args.check()?;
            let hash = hash.parse::<bitcoin::BlockHash>().map_err(|e| {
                ErrorObjectOwned::owned(
                    -8,
                    format!("blockhash must be a block hash: {e}"),
                    None::<()>,
                )
            })?;
            let chain_state = ctx.chain_state.clone();
            let outcome =
                tokio::task::spawn_blocking(move || chain_state.strip_block(&hash, threshold))
                    .await
                    .map_err(|e| {
                        ErrorObjectOwned::owned(
                            -32603,
                            format!("strip task join error: {e}"),
                            None::<()>,
                        )
                    })?;
            use crate::chain::state::{StripError, StripOutcome};
            let (name, stats) = match outcome {
                Ok(StripOutcome::NothingEligible) => ("nothing_eligible", Default::default()),
                Ok(StripOutcome::Stripped(s)) => ("stripped", s),
                Ok(StripOutcome::Redone(s)) => ("redone", s),
                Ok(StripOutcome::Extended(s)) => ("extended", s),
                Ok(StripOutcome::Raced) => ("raced", Default::default()),
                Err(e) => {
                    let code = match e {
                        StripError::UnknownBlock(_) => -5,
                        StripError::NotQuiet(_) => -10,
                        StripError::NotActive(_) | StripError::NotValid { .. } => -8,
                        _ => -1,
                    };
                    return Err(ErrorObjectOwned::owned(code, e.to_string(), None::<()>));
                }
            };
            let stats: crate::chain::state::StripStats = stats;
            Ok::<_, ErrorObjectOwned>(serde_json::json!({
                "outcome": name,
                "txs": stats.txs,
                "outputs": stats.outputs,
                "span_bytes": stats.span_bytes,
                "freed_bytes": stats.freed_bytes,
            }))
        })?;
    }

    module.register_async_method("addconnection", |params, ctx, _extensions| async move {
        if ctx.chain_state.chain != Chain::Regtest {
            // Core throws a bare `std::runtime_error` here, which its
            // dispatcher reports as RPC_MISC_ERROR (-1).
            return Err(ErrorObjectOwned::owned(
                -1,
                "addconnection is for regression testing (-regtest mode) only.",
                None::<()>,
            ));
        }
        let mut args = Args::new(&params);
        let address: String = args.required("address")?;
        let conn_type_in: String = args.required("connection_type")?;
        let v2transport: bool = args.required("v2transport")?;
        args.check()?;

        let conn_type_in = conn_type_in.trim().to_string();
        let Some(conn_type) = crate::net::peer::ConnType::from_addconnection_str(&conn_type_in)
        else {
            return Err(ErrorObjectOwned::owned(
                -8,
                "addconnection \"address\" \"connection_type\" v2transport\n\n\
                 connection_type must be one of \"outbound-full-relay\", \
                 \"block-relay-only\", \"addr-fetch\" or \"feeler\"",
                None::<()>,
            ));
        };

        if v2transport && !ctx.peer_manager.v2_transport_enabled() {
            return Err(ErrorObjectOwned::owned(
                -8,
                "Error: Adding v2transport connections requires -v2transport init flag to be set.",
                None::<()>,
            ));
        }

        // -34 = RPC_CLIENT_NODE_CAPACITY_REACHED. Core capacity-checks before
        // dialling and reports that code; every other failure here is a plain
        // misc error, as Core's OpenNetworkConnection failures are.
        //
        // Neither the dial nor the name lookup is awaited. Core hands the
        // operator's string to `OpenNetworkConnection` and returns once the
        // socket is connected, never waiting for the peer's `version`, and its
        // `Lookup` runs on the dial thread — so a target that does not resolve
        // is a successful `addconnection` with a line in the log, exactly like
        // a dial that was refused. Waiting here for either instead deadlocks
        // against the functional-test framework, which binds a listener, calls
        // this, and only then accepts.
        ctx.peer_manager
            .add_connection(
                &address,
                crate::net::peer::default_p2p_port(ctx.chain_state.chain),
                conn_type,
                v2transport,
            )
            .map_err(|e| {
                let code = if e.starts_with("Error: Already at capacity") {
                    -34
                } else {
                    -1
                };
                ErrorObjectOwned::owned(code, e, None::<()>)
            })?;

        Ok::<_, ErrorObjectOwned>(serde_json::json!({
            "address": address,
            "connection_type": conn_type_in,
        }))
    })?;

    // Core's hidden `sendmsgtopeer`: push an arbitrary message to a peer. The
    // functional tests use it to send types the node does not know.
    module.register_method("sendmsgtopeer", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        // Core: `getInt<int64_t>`; a negative id is a peer that does not
        // exist, refused by the send below.
        let peer_id: i64 = args.required("peer_id")?;
        let msg_type: String = args.required("msg_type")?;
        let msg: String = args.required("msg")?;
        args.check()?;
        // CMessageHeader::MESSAGE_TYPE_SIZE.
        if msg_type.len() > 12 {
            return Err(ErrorObjectOwned::owned(
                -8,
                "Error: msg_type too long, max length is 12",
                None::<()>,
            ));
        }
        let payload = hex::decode(&msg)
            .map_err(|_| ErrorObjectOwned::owned(-8, "Error parsing input for msg", None::<()>))?;
        let peer_id = u64::try_from(peer_id).unwrap_or(u64::MAX);
        if !ctx
            .peer_manager
            .send_raw_message(peer_id, &msg_type, payload)
        {
            return Err(ErrorObjectOwned::owned(
                -1,
                "Error: Could not send message to peer",
                None::<()>,
            ));
        }
        Ok::<_, ErrorObjectOwned>(serde_json::json!({}))
    })?;

    // --- Address manager (Core's rpc/net.cpp) ---

    // `getnodeaddresses [count=1] [network]`: a shuffled sample of the
    // address book. satd's book holds socket addresses only, so `onion`,
    // `i2p` and `cjdns` are valid networks that are always empty.
    module.register_method("getnodeaddresses", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        // Core: `getInt<int>`.
        let count: Option<i32> = args.optional("count")?;
        let network: Option<String> = args.optional("network")?;
        args.check()?;
        let count = count.unwrap_or(1);
        if count < 0 {
            return Err(ErrorObjectOwned::owned(
                -8,
                "Address count out of range",
                None::<()>,
            ));
        }
        let network = match network {
            None => None,
            Some(n) => match parse_network_name(&n) {
                Some(net) => Some(net),
                None => {
                    return Err(ErrorObjectOwned::owned(
                        -8,
                        format!("Network not recognized: {n}"),
                        None::<()>,
                    ));
                }
            },
        };
        let mut entries: Vec<_> = ctx
            .peer_manager
            .addrman_snapshot()
            .into_iter()
            .filter(|e| {
                network.is_none_or(|n| crate::net::addrman::peer_network_name(&e.addr) == n)
            })
            .collect();
        {
            use rand::seq::SliceRandom;
            entries.shuffle(&mut rand::thread_rng());
        }
        if count > 0 {
            entries.truncate(count as usize);
        }
        let out: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "time": e.last_seen,
                    "services": e.services,
                    "address": crate::net::addrman::peer_addr_string(&e.addr),
                    "port": e.addr.port(),
                    "network": crate::net::addrman::peer_network_name(&e.addr),
                })
            })
            .collect();
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Array(out))
    })?;

    // `getaddrmaninfo`: new/tried/total per network plus `all_networks`.
    module.register_method("getaddrmaninfo", |_params, ctx, _extensions| {
        let counts = ctx.peer_manager.addrman_counts();
        let mut out = serde_json::Map::new();
        let mut all = crate::net::addrman::TableCounts::default();
        for net in CORE_NETWORK_NAMES {
            let c = counts.get(net).copied().unwrap_or_default();
            all.new += c.new;
            all.tried += c.tried;
            out.insert(
                net.to_string(),
                serde_json::json!({"new": c.new, "tried": c.tried, "total": c.total()}),
            );
        }
        out.insert(
            "all_networks".to_string(),
            serde_json::json!({"new": all.new, "tried": all.tried, "total": all.total()}),
        );
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Object(out))
    })?;

    // Core's hidden `addpeeraddress`: put an address in the book by hand,
    // for tests. Touches the book only; nothing is dialled.
    module.register_method("addpeeraddress", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let address: String = args.required("address")?;
        let port: i64 = args.required("port")?;
        let tried: bool = args.optional_or("tried", false)?;
        args.check()?;
        // Core reads the port with `getInt<uint16_t>`, whose range failure
        // is a bare `std::runtime_error` (-1).
        let port = u16::try_from(port)
            .map_err(|_| ErrorObjectOwned::owned(-1, "JSON integer out of range", None::<()>))?;
        // `LookupHost(addr, /*fAllowLookup=*/false)`: a literal IP, or a
        // v3 onion (`CNetAddr::SetSpecial`), never a name lookup.
        let addr = if let Ok(ip) = address.parse::<std::net::IpAddr>() {
            crate::net::peer::PeerAddr::Socket(std::net::SocketAddr::new(ip, port))
        } else if address.to_ascii_lowercase().ends_with(".onion")
            && crate::net::peer::onion_host_to_torv3_pubkey(&address.to_ascii_lowercase()).is_some()
        {
            crate::net::peer::PeerAddr::Onion {
                host: address.to_ascii_lowercase(),
                port,
            }
        } else {
            return Err(ErrorObjectOwned::owned(
                -30,
                "Invalid IP address",
                None::<()>,
            ));
        };
        let mut out = serde_json::Map::new();
        let success = match ctx.peer_manager.addrman_add_manual(addr, tried) {
            Ok(()) => true,
            Err(e) => {
                out.insert("error".to_string(), serde_json::json!(e));
                false
            }
        };
        out.insert("success".to_string(), serde_json::json!(success));
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Object(out))
    })?;

    // Core's hidden `getrawaddrman`: every entry keyed by `bucket/position`.
    // satd's slots are derived, not stored (see `net::addrman`).
    module.register_method("getrawaddrman", |_params, ctx, _extensions| {
        let mut new = serde_json::Map::new();
        let mut tried = serde_json::Map::new();
        for (slot, e) in ctx.peer_manager.addrman_positions() {
            let entry = serde_json::json!({
                "address": crate::net::addrman::peer_addr_string(&e.addr),
                "port": e.addr.port(),
                "services": e.services,
                "time": e.last_seen,
                "network": crate::net::addrman::peer_network_name(&e.addr),
                "source": e.source.addr_string(),
                "source_network": e.source.network_name(),
            });
            let key = format!("{}/{}", slot.bucket, slot.position);
            if slot.tried {
                tried.insert(key, entry);
            } else {
                new.insert(key, entry);
            }
        }
        Ok::<_, ErrorObjectOwned>(serde_json::json!({"new": new, "tried": tried}))
    })?;

    module.register_method("disconnectnode", |params, ctx, _extensions| {
        // Core takes the peer either by address or by id, and requires
        // exactly one of the two -- `disconnectnode "" 3` is how its own test
        // framework disconnects, so the address slot is present but empty.
        let mut args = Args::new(&params);
        let addr_str: Option<String> = args.optional("address")?;
        // Core: `getInt<int64_t>`. A negative id names no peer, so it is
        // "Node not found" below rather than a parse error.
        let node_id: Option<i64> = args.optional("nodeid")?;
        args.check()?;
        let node_id = node_id.map(|id| u64::try_from(id).unwrap_or(u64::MAX));

        // Core's branch conditions verbatim (rpc/net.cpp): an address that was
        // supplied at all -- including as the empty string -- takes the
        // by-address path unless a nodeid came with it, and the "only one"
        // error covers *neither* as well as both, because both guards fail.
        let disconnected = match (&addr_str, node_id) {
            (Some(addr), None) => ctx.peer_manager.disconnect_by_addr(addr),
            (_, Some(id)) if addr_str.as_deref().unwrap_or("").is_empty() => {
                ctx.peer_manager.disconnect_on_request(id)
            }
            _ => {
                return Err(ErrorObjectOwned::owned(
                    -32602,
                    "Only one of address and nodeid should be provided.",
                    None::<()>,
                ));
            }
        };

        // Core reports a peer it could not find rather than returning success
        // for a disconnect that did not happen.
        if !disconnected {
            return Err(ErrorObjectOwned::owned(
                -29,
                "Node not found in connected nodes",
                None::<()>,
            ));
        }
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Null)
    })?;

    // --- Control RPCs ---

    module.register_method("generate", |_params, _ctx, _extensions| {
        Err::<serde_json::Value, _>(ErrorObjectOwned::owned(
            -32601,
            "generate\n\nhas been replaced by the -generate cli option. Refer to -help for more information.\n",
            None::<()>,
        ))
    })?;

    module.register_method("echo", |params, _ctx, _extensions| {
        let args: Vec<serde_json::Value> = params.parse().unwrap_or_default();
        if args.len() >= 10
            && let Some(serde_json::Value::String(s)) = args.last()
            && s == "trigger_internal_bug"
        {
            let msg =
                "Internal bug detected: request.params[9].get_str() != \"trigger_internal_bug\"";
            return Err(ErrorObjectOwned::owned(-1, msg, None::<()>));
        }
        Ok::<_, ErrorObjectOwned>(serde_json::json!(args))
    })?;

    module.register_method("echojson", |params, _ctx, _extensions| {
        let args: Vec<serde_json::Value> = params.parse().unwrap_or_default();
        Ok::<_, ErrorObjectOwned>(serde_json::json!(args))
    })?;

    module.register_method("echoipc", |params, _ctx, _extensions| {
        let args: Vec<serde_json::Value> = params.parse().unwrap_or_default();
        match args.into_iter().next() {
            Some(v) => Ok::<_, ErrorObjectOwned>(v),
            None => Ok(serde_json::Value::Null),
        }
    })?;

    module.register_method("help", |params, _ctx, _extensions| {
        // Read the argument as a raw Value for type checking (Core returns
        // -3 for non-string types like numbers).
        let args: Vec<serde_json::Value> = params.parse().unwrap_or_default();
        if args.len() > 1 {
            return Err(ErrorObjectOwned::owned(
                -1,
                "help \"command\"\n\nList all commands, or get help for a specified command.\n",
                None::<()>,
            ));
        }
        let command: Option<String> = if let Some(v) = args.first() {
            match v {
                serde_json::Value::Null => None,
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(_) => {
                    return Err(ErrorObjectOwned::owned(
                        -3,
                        "JSON value of type number is not of expected type string",
                        None::<()>,
                    ));
                }
                serde_json::Value::Bool(_) => {
                    return Err(ErrorObjectOwned::owned(
                        -3,
                        "JSON value of type bool is not of expected type string",
                        None::<()>,
                    ));
                }
                _ => {
                    return Err(ErrorObjectOwned::owned(
                        -3,
                        format!(
                            "JSON value of type {} is not of expected type string",
                            json_type_name(v),
                        ),
                        None::<()>,
                    ));
                }
            }
        } else {
            None
        };


        if let Some(cmd) = command {
            if cmd == "dump_all_command_conversions" {
                let entries = crate::rpc::named_params::dump_all_command_conversions();
                let json_entries: Vec<serde_json::Value> = entries
                    .into_iter()
                    .map(|(m, i, n, s)| serde_json::json!([m, i, n, s]))
                    .collect();
                return Ok::<_, ErrorObjectOwned>(serde_json::json!(json_entries));
            }
            if cmd == "generate" {
                return Ok::<_, ErrorObjectOwned>(serde_json::json!(
                    "generate\n\nhas been replaced by the -generate cli option. Refer to -help for more information.\n"
                ));
            }
            if cmd == "checkcrawlnode" {
                return Ok::<_, ErrorObjectOwned>(serde_json::json!(CHECKCRAWLNODE_HELP));
            }
            if cmd == "logging" {
                // The help text for `logging` must include the sorted list
                // of valid categories (rpc_misc.py checks for it).
                let cats = [
                    "addrman", "bench", "blockstorage", "cmpctblock", "coindb",
                    "estimatefee", "http", "i2p", "ipc", "leveldb", "libevent",
                    "lock", "mempool", "mempoolrej", "net", "proxy", "prune",
                    "qt", "rand", "reindex", "rpc", "scan", "selectcoins",
                    "tor", "txpackages", "txreconciliation", "util", "validation",
                    "walletdb", "zmq",
                ];
                let cats_str = cats.join(", ");
                return Ok::<_, ErrorObjectOwned>(serde_json::json!(format!(
                    "logging ( <include> <exclude> )\n\nGets and sets the logging configuration.\nvalid logging categories are: {cats_str}\n"
                )));
            }
            // Core's `hidden` category suppresses a command from the
            // *listing* only: `help <hidden command>` still returns its full
            // help (`CRPCTable::help`, `src/rpc/server.cpp`, where the skip is
            // guarded by `strMethod != strCommand`). satd asked its listing
            // table, so every registered method missing from that table --
            // `addconnection` and the PSBT builders alike -- answered "unknown
            // command" as though it did not exist. Ask the argument table,
            // which is the one the startup audit holds to the registered set;
            // what gets *advertised* is still `HELP_METHODS`.
            if cmd.is_empty() || crate::rpc::named_params::arg_names(&cmd).is_some() {
                return Ok::<_, ErrorObjectOwned>(serde_json::json!(format!("{cmd}\n")));
            }
            // Unknown command: Core returns a successful result with this
            // string (not an error), so rpc_help.py can assert_equal on it.
            return Ok::<_, ErrorObjectOwned>(serde_json::json!(format!(
                "help: unknown command: {cmd}"
            )));
        }

        // Build the categorized help listing. `hidden` is deliberately not one
        // of these, which is what keeps a hidden command out of it.
        let categories = HELP_CATEGORIES;
        let mut output = String::new();
        for cat in &categories {
            output.push_str(&format!("== {} ==\n", cat));
            for &(name, method_cat) in HELP_METHODS {
                if method_cat == *cat {
                    output.push_str(name);
                    output.push('\n');
                }
            }
        }
        // Remove the trailing newline for clean formatting.
        let trimmed = output.trim_end().to_string();
        Ok::<_, ErrorObjectOwned>(serde_json::json!(trimmed))
    })?;

    // Core's version blocks until its serialized validation-callback queue has
    // drained past everything pending on entry; its test framework calls it
    // from `sync_all()` so assertions do not race a callback. satd writes
    // indexes inline during block connection and updates the mempool under its
    // own lock, so RPC-visible state is already settled when the RPC that
    // changed it returns; what is genuinely asynchronous here is outbound
    // event delivery, so that is what this drains. See `events::drain`.
    //
    // Scope, so callers do not over-read it: this waits for events to reach the
    // `NodeEvent` bus, not for any particular subscriber to have received one.
    // The gRPC/WebSocket/ZMQ sinks consume the bus as independent tasks and are
    // not counted, and neither are the other consumers of the chain-event
    // broadcast (the address-index status notifier, the P2P block-announcement
    // task, `-stopatheight`, `-blocknotify`). Core's drain does cover its
    // equivalents, so a test that needs one of those settled needs more than
    // this. Unlike `setmocktime` below, this is not chain-gated -- Core's is
    // not either.
    module.register_async_method(
        "syncwithvalidationinterfacequeue",
        |_params, _ctx, _extensions| async move {
            if crate::events::drain::wait_for_drain().await {
                Ok::<_, ErrorObjectOwned>(serde_json::Value::Null)
            } else {
                // Better to say the queue is wedged than to return as though
                // it drained and let a caller assert against stale state.
                Err(ErrorObjectOwned::owned(
                    -32603,
                    "timed out waiting for the event queue to drain",
                    None::<()>,
                ))
            }
        },
    )?;

    // Core gates this to a "mockable chain", which in Core is regtest alone --
    // mainnet, testnet3, testnet4 and signet all set m_is_mockable_chain
    // false. satd matches that, with Core's message, so a node off regtest
    // behaves exactly as bitcoind would. satd adds one further restriction on
    // top: `test:clock` is not implied by `rpc:write`, so a delegated bearer
    // token cannot move the clock even on regtest unless the authfile grants
    // it. The cookie/rpcauth operator has every capability, which is what lets
    // the test harness drive it.
    module.register_method("setmocktime", |params, ctx, _extensions| {
        if !crate::time::clock_is_mockable(ctx.chain_state.chain) {
            // -1 (RPC_MISC_ERROR), not -8: Core throws a bare
            // `std::runtime_error` here, which its dispatcher converts to
            // RPC_MISC_ERROR. Only the range check below is
            // RPC_INVALID_PARAMETER. A Core-derived test asserting -1 would
            // otherwise fail against satd for the wrong reason.
            return Err(ErrorObjectOwned::owned(
                -1,
                "setmocktime is for regression testing (-regtest mode) only",
                None::<()>,
            ));
        }
        let mut args = Args::new(&params);
        // Core: `getInt<int64_t>`; a type error is Core's -3 and a value past
        // `int64_t` its -1, neither rewrapped.
        let timestamp: i64 = args.required("timestamp")?;
        args.check()?;
        // Core v32.1's bound (rpc/node.cpp): block timestamps are `uint32_t`.
        const MAX_MOCK_TIME: i64 = u32::MAX as i64;
        if !(0..=MAX_MOCK_TIME).contains(&timestamp) {
            return Err(ErrorObjectOwned::owned(
                -8,
                format!("Mocktime must be in the range [0, {MAX_MOCK_TIME}], not {timestamp}."),
                None::<()>,
            ));
        }
        let before = crate::time::now_secs();
        // Core spells "stop mocking" as timestamp 0.
        crate::time::set_mock_time(if timestamp == 0 {
            None
        } else {
            Some(timestamp as u64)
        });
        // Core's `SendMessages` sees the new time on its next pass, within
        // milliseconds; the P2P manager's timers (header-download, chain-sync)
        // would otherwise wait for its next tick.
        ctx.peer_manager
            .clock_moved(crate::time::now_secs().saturating_sub(before));
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Null)
    })?;

    module.register_method("uptime", |_params, ctx, _extensions| {
        let uptime = ctx.start_time.elapsed().as_secs();
        Ok::<_, ErrorObjectOwned>(serde_json::json!(uptime))
    })?;

    module.register_method("getconfig", |_params, ctx, _extensions| {
        // Effective node configuration — computed at startup. Passwords
        // and cookie values are redacted. This is advisory, not a
        // machine-consumable API: field names track satd internals.
        Ok::<_, ErrorObjectOwned>(ctx.effective_config.clone())
    })?;

    module.register_method("getserverstatus", |_params, ctx, _extensions| {
        // Compact runtime listener status for monitoring (sat-tui).
        // Reads the live `ServerListenerStatus` populated as each
        // optional server binds during startup — not the operator's
        // configuration — so silent skips (e.g. Esplora skipped when
        // `--addressindex=0` is paired with the default `--esplora=1`)
        // surface accurately as `null`.
        //
        // Wire shape: each listener is either `null` (not bound) or
        // `{"bind": "..."}` (bound and serving). `addressindex` rides
        // its own shape because it is an in-process index, not a
        // listener: `enabled` reflects the configured runtime, and
        // `complete` reflects the on-disk completeness marker the
        // wallet servers gate their bind on.
        let snap = ctx.listener_status.snapshot();
        let listener = |bind: Option<String>| -> serde_json::Value {
            match bind {
                Some(b) => serde_json::json!({ "bind": b }),
                None => serde_json::Value::Null,
            }
        };
        // Build the response with optional blockfilterindex sibling.
        // The BIP 158 filter index rides the same shape as the
        // address-index (an in-process index, not a listener) so a
        // future sat-tui `bf-idx` column matches the existing
        // `addr-idx` rendering.
        let mut resp = serde_json::Map::new();
        resp.insert(
            "addressindex".into(),
            serde_json::json!({
                "enabled": ctx.address_index_enabled,
                "complete": ctx.chain_state.store_ref().address_index_complete(),
            }),
        );
        resp.insert("esplora".into(), listener(snap.esplora));
        resp.insert("electrum".into(), listener(snap.electrum));
        resp.insert("electrum_tls".into(), listener(snap.electrum_tls));
        // The PROXY listeners: `null`, or `{"binds": [...]}`.
        let proxy_listeners = |binds: Option<Vec<String>>| -> serde_json::Value {
            match binds {
                Some(b) => serde_json::json!({ "binds": b }),
                None => serde_json::Value::Null,
            }
        };
        resp.insert("esplora_proxy".into(), proxy_listeners(snap.esplora_proxy));
        resp.insert(
            "electrum_proxy".into(),
            proxy_listeners(snap.electrum_proxy),
        );
        resp.insert("stratum".into(), listener(snap.stratum));
        resp.insert("stratum_tls".into(), listener(snap.stratum_tls));
        resp.insert("stratum_v2".into(), listener(snap.stratum_v2));
        resp.insert("rpc_tls".into(), listener(snap.rpc_tls));
        // Streaming Consumption API listeners — same `null | {"bind": ...}`
        // shape as the wallet servers above. Reports the runtime-bound
        // address (so an OS-assigned `:0` port surfaces concretely), which
        // also lets the streaming E2E harness discover the port without a
        // fixed-port TOCTOU.
        resp.insert("events_grpc".into(), listener(snap.events_grpc));
        // The plain loopback listeners beside it: `null`, or
        // `{"binds": [...]}` like the PROXY listeners above.
        resp.insert(
            "events_grpc_local".into(),
            proxy_listeners(snap.events_grpc_local),
        );
        resp.insert("streamws".into(), listener(snap.streamws));
        #[cfg(feature = "block-filter-index")]
        {
            let state_label = ctx
                .filter_backfill
                .as_ref()
                .map(|h| h.cursor().state.label().to_string())
                .unwrap_or_else(|| "idle".to_string());
            resp.insert(
                "blockfilterindex".into(),
                serde_json::json!({
                    "enabled": ctx.blockfilterindex_enabled,
                    "complete": ctx.chain_state.store_ref().block_filter_index_complete(),
                    "backfill_state": state_label,
                }),
            );
        }
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Object(resp))
    })?;

    // satd extension: the Stratum server's listeners, counters and current
    // job. Answers with `enabled: false` and zeroed counters when the server
    // is off, so a monitor can poll it unconditionally.
    module.register_method("getstratuminfo", |_params, ctx, _extensions| {
        let handle = ctx.listener_status.stratum.read().clone();
        Ok::<_, ErrorObjectOwned>(match handle {
            Some(h) => h.info(),
            None => crate::stratum::StratumHandle::disabled_info(),
        })
    })?;

    // Core's `getzmqnotifications` (`src/zmq/zmqrpc.cpp`): one object per
    // `-zmqpub*` notifier, or `[]` when none is configured or binding failed,
    // which leaves ZMQ off as in Core.
    module.register_method("getzmqnotifications", |_params, ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(match ctx.listener_status.core_zmq() {
            Some(status) => status.notifications_json(),
            None => serde_json::json!([]),
        })
    })?;

    module.register_method("getwarnings", |_params, ctx, _extensions| {
        // Active operational warnings: connect failures, storage issues,
        // shadow-verifier mismatches, etc. Each entry is an active
        // condition keyed by a stable `id`; same-id repeats increment
        // `count`. Warnings clear when the emitting site detects the
        // condition resolved.
        let warnings: Vec<serde_json::Value> = ctx
            .chain_state
            .warnings()
            .list()
            .into_iter()
            .map(|w| serde_json::to_value(w).unwrap_or(serde_json::Value::Null))
            .collect();
        Ok::<_, ErrorObjectOwned>(serde_json::json!({
            "warnings": warnings,
        }))
    })?;

    // `getopreturnpruneinfo` (satd extension, plan §2.13): OP_RETURN pruning
    // in full. Off the async workers: it stats the block files.
    module.register_async_method(
        "getopreturnpruneinfo",
        |params, ctx, _extensions| async move {
            Args::new(&params).check()?;
            let chain_state = ctx.chain_state.clone();
            tokio::task::spawn_blocking(move || {
                crate::rpc::blockchain::opreturn_prune_json(&chain_state, true)
            })
            .await
            .map_err(|e| {
                ErrorObjectOwned::owned(-32603, format!("task join error: {e}"), None::<()>)
            })
        },
    )?;

    module.register_async_method(
        "getblockfileaudit",
        |_params, ctx, _extensions| async move {
            // Slack audit: compares every `block_index` reference against
            // the actual on-disk size of `blk*.dat` files. Read-only
            // diagnostic, safe to run on a live node, but expensive —
            // ~minute on mainnet for the 8-byte-header reads per indexed
            // block. Two operational hardening points relative to the
            // initial implementation (review findings from 2026-05-15):
            //   1. The work runs on the blocking pool via
            //      `tokio::task::spawn_blocking` so it doesn't tie up a
            //      Tokio worker thread that other RPCs share.
            //   2. A single-flight `AtomicBool` guard prevents concurrent
            //      invocations from multiplying disk pressure. A second
            //      caller sees a deterministic BUSY error rather than
            //      queueing behind another minute-scale scan.
            let guard =
                try_acquire_blockfile_audit(&ctx.blockfile_audit_running).ok_or_else(|| {
                    ErrorObjectOwned::owned(-32000, "blockfile audit already running", None::<()>)
                })?;
            let chain_state = ctx.chain_state.clone();
            let report = tokio::task::spawn_blocking(move || {
                let r = chain_state.audit_block_files();
                drop(guard); // explicit: release flag once the work returns
                r
            })
            .await
            .map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("blockfile audit task join error: {}", e),
                    None::<()>,
                )
            })?
            .map_err(|e| {
                ErrorObjectOwned::owned(
                    -32000,
                    format!("blockfile audit failed: {}", e),
                    None::<()>,
                )
            })?;
            let value = serde_json::to_value(&report).map_err(|e| {
                ErrorObjectOwned::owned(
                    -32603,
                    format!("blockfile audit serialization failed: {}", e),
                    None::<()>,
                )
            })?;
            Ok::<_, ErrorObjectOwned>(value)
        },
    )?;

    module.register_method("getreorghistory", |params, ctx, _extensions| {
        // `getreorghistory [since_secs]` — default 86400 (24 h).
        let mut args = Args::new(&params);
        let since_secs: u64 = args.optional_or("since_secs", 86_400)?;
        args.check()?;
        let records = match ctx.chain_state.reorg_log() {
            Some(log) => log.history(since_secs),
            None => Vec::new(),
        };
        let arr: Vec<serde_json::Value> = records
            .into_iter()
            .map(|r| serde_json::to_value(r).unwrap_or(serde_json::Value::Null))
            .collect();
        Ok::<_, ErrorObjectOwned>(serde_json::json!({
            "since_secs": since_secs,
            "records": arr,
        }))
    })?;

    module.register_method("getmempoolhistory", |params, ctx, _extensions| {
        // `getmempoolhistory [since_secs]` — default 3600 (1 h).
        // Returns `available: false` with an empty list when the history
        // log failed to open at startup, so operators can tell a
        // temporarily-empty ring apart from a disabled feature.
        let mut args = Args::new(&params);
        let since_secs: u64 = args.optional_or("since_secs", 3_600)?;
        args.check()?;
        let (snapshots, available) = match &ctx.mempool_history {
            Some(h) => (h.history(since_secs), true),
            None => (Vec::new(), false),
        };
        let arr: Vec<serde_json::Value> = snapshots
            .into_iter()
            .map(|s| serde_json::to_value(s).unwrap_or(serde_json::Value::Null))
            .collect();
        Ok::<_, ErrorObjectOwned>(serde_json::json!({
            "since_secs": since_secs,
            "available": available,
            "snapshots": arr,
        }))
    })?;

    module.register_method("getmempoolsummary", |params, ctx, _extensions| {
        // `getmempoolsummary [top_n]` — the bounded aggregate a dashboard
        // actually needs: a vsize histogram over the whole acting mempool,
        // plus the `top_n` transactions by ancestor feerate.
        //
        // The reply is bounded by `top_n` rather than by mempool size, which
        // is the whole point. Reconstructing this from `getrawmempool
        // verbose` costs a reply of tens of MiB and seconds of CPU at a
        // mainnet-sized mempool, of which a caller drawing a histogram keeps
        // a few hundred bytes.
        let mut args = Args::new(&params);
        let top_n: u64 = args.optional_or("top_n", DEFAULT_MEMPOOL_SUMMARY_TOP_N)?;
        args.check()?;
        if top_n > MAX_MEMPOOL_SUMMARY_TOP_N {
            // Refuse rather than clamp: a caller that asked for more than it
            // can have should learn that, not be handed a short list it may
            // read as the whole answer.
            return Err(ErrorObjectOwned::owned(
                -8,
                format!("top_n out of range (0-{MAX_MEMPOOL_SUMMARY_TOP_N})"),
                None::<()>,
            ));
        }
        let summary = ctx.mempool.summary(top_n as usize);
        serde_json::to_value(summary)
            .map_err(|e| ErrorObjectOwned::owned(-32603, e.to_string(), None::<()>))
    })?;

    module.register_subscription(
        "subscribemempool",
        "mempoolevent",
        "unsubscribemempool",
        |_params, pending, ctx, ext| async move {
            use jsonrpsee::core::SubscriptionError;
            // A subscription opened with a bearer token ends once the token
            // is removed or expires (#821): the socket's frames are
            // rechecked by `TokenRecheckLayer`, and the events it pushes are
            // rechecked here, before each one.
            let session = ext.get::<crate::rpc::auth::BearerSession>().cloned();
            // Reject the subscription cleanly if the mempool wasn't
            // wired with an event sender (tests / startup race).
            let Some(mut rx) = ctx.mempool.subscribe_events() else {
                pending
                    .reject(ErrorObjectOwned::owned(
                        -32603,
                        "mempool event channel not wired",
                        None::<()>,
                    ))
                    .await;
                return Ok::<(), SubscriptionError>(());
            };
            let sink = pending.accept().await.map_err(SubscriptionError::from)?;
            loop {
                match rx.recv().await {
                    Ok(event) => {
                        if session.as_ref().is_some_and(|s| s.current().is_none()) {
                            break;
                        }
                        let raw = jsonrpsee::core::to_json_raw_value(&event)
                            .map_err(SubscriptionError::from)?;
                        if sink.send(raw).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // Subscriber fell behind; skip ahead — the
                        // docs advertise best-effort semantics.
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            Ok(())
        },
    )?;

    module.register_method("getsysteminfo", |_params, ctx, _extensions| {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let rss_bytes = status
            .lines()
            .find(|l| l.starts_with("VmRSS:"))
            .and_then(|l| {
                l.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .unwrap_or(0)
            * 1024;
        let threads = status
            .lines()
            .find(|l| l.starts_with("Threads:"))
            .and_then(|l| {
                l.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u32>().ok())
            })
            .unwrap_or(0);
        let uptime = ctx.start_time.elapsed().as_secs();
        let cache_dirty = ctx.chain_state.cache_dirty_count();
        let cache_clean = ctx
            .chain_state
            .cache_size()
            .saturating_sub(cache_dirty as usize);
        let pid = std::process::id();
        let dbcache_bytes = ctx.chain_state.store_ref().block_cache_capacity_bytes();
        Ok::<_, ErrorObjectOwned>(serde_json::json!({
            "pid": pid,
            "rss_bytes": rss_bytes,
            "threads": threads,
            "uptime": uptime,
            "cache_dirty": cache_dirty,
            "cache_clean": cache_clean,
            "last_shutdown": if ctx.last_shutdown_clean { "clean" } else { "dirty" },
            "dbcache_rocksdb_bytes": dbcache_bytes,
        }))
    })?;

    module.register_method("getmemoryinfo", |params, _ctx, _extensions| {
        let mut args = Args::new(&params);
        let mode: Option<String> = args.optional("mode")?;
        args.check()?;
        let mode_str = mode.as_deref().unwrap_or("stats");
        match mode_str {
            "stats" => {
                // Core's `locked` object is not process memory: it describes
                // the *secure allocator* arena (`LockedPoolManager`), the
                // mlock'd pool the wallet keeps private keys in. satd has no
                // secure allocator and no wallet, so the pool is genuinely
                // empty and every field is genuinely zero.
                //
                // This used to report the process RSS as `used` with `free`,
                // `total` and both `chunks_*` invented around it — the comment
                // said outright that the values were chosen to satisfy a
                // test's assertions. A caller reading `used` got a number that
                // described something else entirely, on the one RPC whose
                // whole purpose is to say how much of that pool is in use.
                Ok::<_, ErrorObjectOwned>(serde_json::json!({
                    "locked": {
                        "used": 0,
                        "free": 0,
                        "total": 0,
                        "locked": 0,
                        "chunks_used": 0,
                        "chunks_free": 0,
                    }
                }))
            }
            "mallocinfo" => Err(ErrorObjectOwned::owned(
                -8,
                "mallocinfo mode not available",
                None::<()>,
            )),
            other => Err(ErrorObjectOwned::owned(
                -8,
                format!("unknown mode {other}"),
                None::<()>,
            )),
        }
    })?;

    module.register_method("getrpcinfo", |_params, _ctx, _extensions| {
        Ok::<_, ErrorObjectOwned>(serde_json::json!({
            // Core's `g_rpc_server_info.active_commands`, including this call
            // — see `crate::rpc::active_commands`. A constant `[]` read as
            // "nothing is running", which is the opposite of the answer an
            // operator is asking for when the node is unresponsive.
            "active_commands": crate::rpc::active_commands::as_json(),
            // Deliberately empty, and not a plausible-looking path. satd has
            // no `debug.log`: it logs to stdout and delegates rotation to
            // journald or the container runtime, which is why
            // `-debuglogfile` / `-shrinkdebugfile` / `-printtoconsole` are
            // recognised-and-refused with that message. Naming a file that
            // does not exist is the class of defect #702 is about.
            "logpath": "",
        }))
    })?;

    module.register_method("logging", |params, ctx, _extensions| {
        // Core reads and writes the logger's own category mask here, so the
        // answer is the state that decides whether a line is emitted. satd's
        // verbosity is a `tracing_subscriber` EnvFilter owned by the binary,
        // reached through `LogControl`.
        //
        // This used to answer from a static map initialised to "everything
        // on", which nothing else in the process read: toggling a category
        // flipped a bit nobody consulted, and a node running with no `-debug`
        // reported 30 categories enabled. The RPC exists to answer exactly the
        // question it was getting wrong.
        let mut args = Args::new(&params);
        let include: Option<Vec<String>> = args.optional("include")?;
        let exclude: Option<Vec<String>> = args.optional("exclude")?;
        args.check()?;

        let Some(control) = ctx.log_control.as_ref() else {
            // No subscriber installed (embedded uses, some tests). Report no
            // categories rather than a set this process cannot act on.
            return Ok::<_, ErrorObjectOwned>(serde_json::Value::Object(Default::default()));
        };

        if include.is_some() || exclude.is_some() {
            control
                .update(
                    include.as_deref().unwrap_or(&[]),
                    exclude.as_deref().unwrap_or(&[]),
                )
                .map_err(|unknown| {
                    // Core's `EnableOrDisableLogCategories`.
                    ErrorObjectOwned::owned(
                        -8,
                        format!("unknown logging category {unknown}"),
                        None::<()>,
                    )
                })?;
        }

        // Core returns the categories in alphabetical order; `rpc_misc.py`
        // asserts it, and a `BTreeMap` is what gives it here.
        let obj: serde_json::Map<String, serde_json::Value> = control
            .categories()
            .into_iter()
            .map(|(name, on)| (name.to_string(), serde_json::json!(on)))
            .collect::<std::collections::BTreeMap<_, _>>()
            .into_iter()
            .collect();
        Ok::<_, ErrorObjectOwned>(serde_json::Value::Object(obj))
    })?;

    module.register_method("validateaddress", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let address: String = args.required("address").map_err(|e| {
            if e.code() == -1 {
                // Core answers a missing required argument with the help text.
                ErrorObjectOwned::owned(
                    -1,
                    "validateaddress \"address\"\n\n\
                     Return information about the given bitcoin address.\n\n\
                     Arguments:\n\
                     1. address    (string, required) The bitcoin address to validate\n",
                    None::<()>,
                )
            } else {
                e
            }
        })?;
        args.check()?;
        Ok::<_, ErrorObjectOwned>(util::validate_address(&address, ctx.chain_state.network()))
    })?;

    module.register_method("getdescriptorinfo", |params, _ctx, _extensions| {
        let mut args = Args::new(&params);
        // Core returns -3 for a type error and its help text for a missing
        // argument; `required` already answers -3 for the former.
        let descriptor: String = args.required("descriptor").map_err(|e| {
            if e.code() == -1 {
                ErrorObjectOwned::owned(
                    -1,
                    "getdescriptorinfo \"descriptor\"\n\n\
                     Analyses a descriptor.\n\n\
                     Arguments:\n\
                     1. descriptor    (string, required) The descriptor.\n",
                    None::<()>,
                )
            } else {
                e
            }
        })?;
        args.check()?;
        crate::rpc::descriptor::get_descriptor_info(&descriptor)
            .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("deriveaddresses", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let descriptor: String = args.required("descriptor")?;
        // Core declares `range` as RANGE (numeric or array), so it has no
        // single expected JSON type and is validated downstream.
        let range: Option<serde_json::Value> = args.raw("range")?;
        args.check()?;
        crate::rpc::descriptor::derive_addresses(
            &descriptor,
            range.as_ref(),
            ctx.chain_state.network(),
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    module.register_method("verifymessage", |params, ctx, _extensions| {
        use crate::rpc::signmessage::{MessageVerificationResult as R, message_verify};
        let mut args = Args::new(&params);
        let help = |e: ErrorObjectOwned| {
            if e.code() == -1 {
                // Core answers a missing required argument with the help text.
                ErrorObjectOwned::owned(
                    -1,
                    "verifymessage \"address\" \"signature\" \"message\"\n\n\
                     Verify a signed message.\n\n\
                     Arguments:\n\
                     1. address      (string, required) The bitcoin address to use for the signature.\n\
                     2. signature    (string, required) The signature provided by the signer in base 64 encoding (see signmessage).\n\
                     3. message      (string, required) The message that was signed.\n",
                    None::<()>,
                )
            } else {
                e
            }
        };
        let address: String = args.required("address").map_err(help)?;
        let signature: String = args.required("signature").map_err(help)?;
        let message: String = args.required("message").map_err(help)?;
        args.check()?;
        let err = |code: i32, msg: &str| Err(ErrorObjectOwned::owned(code, msg.to_string(), None::<()>));
        match message_verify(&address, &signature, &message, ctx.chain_state.network()) {
            R::InvalidAddress => err(-5, "Invalid address"),
            R::AddressNoKey => err(-3, "Address does not refer to key"),
            R::MalformedSignature => err(-3, "Malformed base64 encoding"),
            R::PubkeyNotRecovered | R::NotSigned => Ok(false),
            R::Ok => Ok(true),
        }
    })?;

    module.register_method("verifybip322", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let address: String = args.required("address")?;
        let signature: String = args.required("signature")?;
        let message: String = args.required("message")?;
        args.check()?;
        crate::rpc::signmessage::verify_bip322(
            &address,
            &signature,
            &message,
            ctx.chain_state.network(),
        )
        .map_err(|(code, msg)| ErrorObjectOwned::owned(code, msg, None::<()>))
    })?;

    // --- NAP publisher (satd's own; `-nap=1`) ---

    module.register_method("createnapattestation", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let outpoint: String = args.required("outpoint")?;
        let key: String = args.required("key")?;
        let value: String = args.required("value")?;
        let descriptor: Option<String> = args.optional("descriptor")?;
        args.check()?;
        let nap = crate::rpc::nap::enabled(ctx.nap.as_deref())?;
        crate::rpc::nap::create(
            nap,
            &ctx.chain_state,
            &outpoint,
            &key,
            &value,
            descriptor.as_deref(),
        )
    })?;

    module.register_method("submitnapattestation", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let message: String = args.required("message")?;
        let signature: String = args.required("signature")?;
        args.check()?;
        let nap = crate::rpc::nap::enabled(ctx.nap.as_deref())?;
        crate::rpc::nap::submit(
            nap,
            ctx.nap_aggregator.as_deref(),
            &ctx.chain_state,
            &message,
            &signature,
        )
    })?;

    module.register_method("listnapattestations", |params, ctx, _extensions| {
        Args::new(&params).check()?;
        let nap = crate::rpc::nap::enabled(ctx.nap.as_deref())?;
        Ok::<_, ErrorObjectOwned>(crate::rpc::nap::list(nap, &ctx.chain_state))
    })?;

    module.register_method("listnapaggregate", |params, ctx, _extensions| {
        Args::new(&params).check()?;
        let aggregator = crate::rpc::nap::aggregator_enabled(ctx.nap_aggregator.as_deref())?;
        Ok::<_, ErrorObjectOwned>(crate::rpc::nap::list_aggregate(
            aggregator,
            &ctx.chain_state,
        ))
    })?;

    // A report judges every attestation held at the tip, once per tip and
    // set, and a replay verifies every signature in a file: off the RPC
    // threads, as `scantxoutset` is.
    module.register_async_method("getnapreport", |params, ctx, _extensions| async move {
        Args::new(&params).check()?;
        let aggregator = ctx.nap_aggregator.clone();
        crate::rpc::nap::aggregator_enabled(aggregator.as_deref())?;
        let chain = std::sync::Arc::clone(&ctx.chain_state);
        tokio::task::spawn_blocking(move || {
            crate::rpc::nap::report(aggregator.as_deref().expect("checked above"), &chain)
        })
        .await
        .map_err(|e| {
            ErrorObjectOwned::owned(-32603, format!("report task failed: {e}"), None::<()>)
        })?
    })?;

    module.register_async_method("replaynapsnapshot", |params, ctx, _extensions| async move {
        let mut args = Args::new(&params);
        let path: String = args.required("path")?;
        args.check()?;
        let path = resolve_datadir_path(&ctx, &path)?;
        let chain = std::sync::Arc::clone(&ctx.chain_state);
        // A replay takes as many attestations as this node's own set may
        // hold, or the default if it aggregates nothing.
        let max = ctx
            .nap_aggregator
            .as_deref()
            .map_or(crate::nap::aggregate::DEFAULT_MAX_ATTESTATIONS, |p| {
                p.collector().aggregate().max_attestations()
            });
        tokio::task::spawn_blocking(move || crate::rpc::nap::report_snapshot(&chain, &path, max))
            .await
            .map_err(|e| {
                ErrorObjectOwned::owned(-32603, format!("replay task failed: {e}"), None::<()>)
            })?
    })?;

    module.register_async_method("exportnapsnapshot", |params, ctx, _extensions| async move {
        let mut args = Args::new(&params);
        let path: String = args.required("path")?;
        args.check()?;
        let aggregator = ctx.nap_aggregator.clone();
        crate::rpc::nap::aggregator_enabled(aggregator.as_deref())?;
        let path = resolve_datadir_path(&ctx, &path)?;
        let chain = std::sync::Arc::clone(&ctx.chain_state);
        tokio::task::spawn_blocking(move || {
            crate::rpc::nap::export_snapshot(
                aggregator.as_deref().expect("checked above"),
                &chain,
                &path,
            )
        })
        .await
        .map_err(|e| {
            ErrorObjectOwned::owned(-32603, format!("export task failed: {e}"), None::<()>)
        })?
    })?;

    module.register_method("removenapattestation", |params, ctx, _extensions| {
        let mut args = Args::new(&params);
        let outpoint: String = args.required("outpoint")?;
        let key: String = args.required("key")?;
        args.check()?;
        let nap = crate::rpc::nap::enabled(ctx.nap.as_deref())?;
        crate::rpc::nap::remove(
            nap,
            ctx.nap_aggregator.as_deref(),
            &ctx.chain_state,
            &outpoint,
            &key,
        )
    })?;

    module.register_method("signmessagewithprivkey", |params, ctx, _extensions| {
        use crate::rpc::signmessage::{decode_secret, message_sign};
        let mut args = Args::new(&params);
        let help = |e: ErrorObjectOwned| {
            if e.code() == -1 {
                ErrorObjectOwned::owned(
                    -1,
                    "signmessagewithprivkey \"privkey\" \"message\"\n\n\
                     Sign a message with the private key of an address\n\n\
                     Arguments:\n\
                     1. privkey    (string, required) The private key to sign the message with.\n\
                     2. message    (string, required) The message to create a signature of.\n",
                    None::<()>,
                )
            } else {
                e
            }
        };
        let privkey: String = args.required("privkey").map_err(help)?;
        let message: String = args.required("message").map_err(help)?;
        args.check()?;
        let Some(key) = decode_secret(&privkey, ctx.chain_state.network()) else {
            return Err(ErrorObjectOwned::owned(
                -5,
                "Invalid private key",
                None::<()>,
            ));
        };
        Ok::<_, ErrorObjectOwned>(message_sign(&key, &message))
    })?;

    // --- Long-polling RPCs ---

    /// The `timeout` of Core's `waitfor*` calls (rpc/blockchain.cpp): an
    /// `int` of milliseconds, and a negative one is -1 "Negative timeout".
    fn wait_timeout_ms(timeout: i32) -> Result<u64, ErrorObjectOwned> {
        u64::try_from(timeout)
            .map_err(|_| ErrorObjectOwned::owned(-1, "Negative timeout", None::<()>))
    }

    module.register_async_method(
        "waitforblockheight",
        |params, ctx, _extensions| async move {
            let mut args = Args::new(&params);
            // Core: `getInt<int>` for both. A height at or below the tip --
            // any negative one included -- answers with the tip at once.
            let target_height: i32 = args.required("height")?;
            let timeout_ms = wait_timeout_ms(args.optional_or("timeout", 0)?)?;
            args.check()?;
            let timeout = if timeout_ms > 0 {
                std::time::Duration::from_millis(timeout_ms)
            } else {
                std::time::Duration::from_secs(300) // default 5 min
            };
            let deadline = std::time::Instant::now() + timeout;

            loop {
                let height = ctx.chain_state.tip_height();
                if i64::from(height) >= i64::from(target_height) {
                    let hash = ctx.chain_state.tip_hash();
                    return Ok::<_, ErrorObjectOwned>(serde_json::json!({
                        "hash": hash.to_string(),
                        "height": height,
                    }));
                }
                // Core answers with the tip it has once shutdown begins, so
                // the call does not hold up the node's wait for RPC to drain.
                if std::time::Instant::now() >= deadline || *ctx.shutdown_tx.borrow() {
                    let hash = ctx.chain_state.tip_hash();
                    return Ok(serde_json::json!({
                        "hash": hash.to_string(),
                        "height": height,
                    }));
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        },
    )?;

    module.register_async_method("waitfornewblock", |params, ctx, _extensions| async move {
        let mut args = Args::new(&params);
        let timeout_ms = wait_timeout_ms(args.optional_or("timeout", 0)?)?;
        args.check()?;
        let timeout = if timeout_ms > 0 {
            std::time::Duration::from_millis(timeout_ms)
        } else {
            std::time::Duration::from_secs(300)
        };
        let deadline = std::time::Instant::now() + timeout;
        let initial_hash = ctx.chain_state.tip_hash();

        loop {
            let current_hash = ctx.chain_state.tip_hash();
            if current_hash != initial_hash {
                let height = ctx.chain_state.tip_height();
                return Ok::<_, ErrorObjectOwned>(serde_json::json!({
                    "hash": current_hash.to_string(),
                    "height": height,
                }));
            }
            if std::time::Instant::now() >= deadline || *ctx.shutdown_tx.borrow() {
                let height = ctx.chain_state.tip_height();
                return Ok(serde_json::json!({
                    "hash": current_hash.to_string(),
                    "height": height,
                }));
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })?;

    module.register_async_method("waitforblock", |params, ctx, _extensions| async move {
        let mut args = Args::new(&params);
        let blockhash: String = args.required("blockhash")?;
        let timeout_ms = wait_timeout_ms(args.optional_or("timeout", 0)?)?;
        args.check()?;
        let target_hash: bitcoin::BlockHash = blockhash
            .parse()
            .map_err(|_| ErrorObjectOwned::owned(-1, "Invalid block hash", None::<()>))?;
        let timeout = if timeout_ms > 0 {
            std::time::Duration::from_millis(timeout_ms)
        } else {
            std::time::Duration::from_secs(300)
        };
        let deadline = std::time::Instant::now() + timeout;

        loop {
            if let Some(entry) = ctx.chain_state.get_block_index(&target_hash) {
                return Ok::<_, ErrorObjectOwned>(serde_json::json!({
                    "hash": target_hash.to_string(),
                    "height": entry.height,
                }));
            }
            if std::time::Instant::now() >= deadline || *ctx.shutdown_tx.borrow() {
                let height = ctx.chain_state.tip_height();
                return Ok(serde_json::json!({
                    "hash": ctx.chain_state.tip_hash().to_string(),
                    "height": height,
                }));
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })?;

    module.register_async_method("stop", |_params, ctx, _extensions| async move {
        tracing::info!("Received stop RPC, shutting down");
        let _ = ctx.shutdown_tx.send(true);
        Ok::<_, ErrorObjectOwned>(serde_json::Value::String("satd stopping".to_string()))
    })?;

    // Plain-HTTP server. AuthLayer wraps the RPC stack at the tower
    // layer, so TLS (when enabled) inherits the same auth transparently
    // — the auth middleware runs after HTTP parsing, not at the socket.
    //
    // `server_cfg` is built once and shared with the TLS path below so
    // both surfaces enforce the same jsonrpsee core limits (connection
    // cap, request/response size, batch config, etc.). We set
    // `max_connections` explicitly to [`RPC_MAX_CONNECTIONS`] so the
    // plain path's accept-level semaphore (which bounds raw sockets,
    // including denied/idle ones, before the per-request ConnectionGuard
    // is reached) is provably the same number rather than coupled to
    // jsonrpsee's library default.
    let server_cfg = ServerConfig::builder()
        .max_connections(RPC_MAX_CONNECTIONS)
        .max_request_body_size(crate::rpc::RPC_MAX_BODY_SIZE as u32)
        .max_response_body_size(crate::rpc::RPC_MAX_RESPONSE_SIZE as u32)
        .build();
    // Methods is Arc-backed and cheap to clone — one copy feeds each
    // listener's per-connection service builder below (plain and TLS
    // alike run their own accept loop; see `spawn_plain_surface`).
    let methods: Methods = module.into();

    // Completeness audit for the named-parameter table. A method missing from
    // it is not rejected -- it simply keeps failing on object `params` the way
    // the whole surface used to -- so nothing here is load-bearing for safety.
    // But a gap is a silent Core-compatibility regression for that method, and
    // the table is generated from Core's declarations rather than maintained
    // by hand, so a newly registered RPC is exactly the case that slips
    // through. `debug_assert` makes the test suite the place that catches it.
    let unnamed: Vec<&str> = methods
        .method_names()
        .filter(|m| crate::rpc::named_params::arg_names(m).is_none())
        .collect();
    if !unnamed.is_empty() {
        tracing::warn!(
            methods = ?unnamed,
            "registered RPC methods missing from the named-parameter table in \
             rpc::named_params; they will reject object `params` that Bitcoin Core accepts"
        );
        debug_assert!(
            unnamed.is_empty(),
            "RPC methods missing from rpc::named_params::arg_names: {unnamed:?}"
        );
    }

    // The same audit for `ALL_METHODS`, which is the *enumerable* copy of that
    // table -- hand-maintained, because a `match` cannot be iterated. Nothing
    // checked it, and it had drifted by nine methods: `help
    // dump_all_command_conversions` under-reported them to `rpc_help.py`, and
    // anything else reading the list saw a surface with holes in it. The
    // audit above could not catch that, since it only asks whether a *row*
    // exists.
    let unenumerated: Vec<&str> = methods
        .method_names()
        .filter(|m| !crate::rpc::named_params::ALL_METHODS.contains(m))
        .collect();
    if !unenumerated.is_empty() {
        tracing::warn!(
            methods = ?unenumerated,
            "registered RPC methods missing from rpc::named_params::ALL_METHODS; \
             they will be absent from `help dump_all_command_conversions`"
        );
        debug_assert!(
            unenumerated.is_empty(),
            "RPC methods missing from rpc::named_params::ALL_METHODS: {unenumerated:?}"
        );
    }
    if binds.is_empty() {
        return Err("rpc::server::start: binds is empty".into());
    }
    // `-rpcallowip` is enforced at the TCP accept boundary, so the
    // plain-HTTP path uses a manual accept loop (one per bind) rather
    // than jsonrpsee's `Server::start()`: the high-level flow never
    // exposes the peer `SocketAddr` to the HTTP middleware. The
    // allowlist is shared (read-only) across every listener task.
    let allowip = Arc::new(allowip);
    // One shared admission budget (`-rpcthreads` / `-rpcworkqueue`) across
    // every plain-HTTP and TLS surface: a single node-wide RPC work queue.
    let admission = AdmissionState::new(rpc_threads, rpc_workqueue);
    let mut plain_handles: Vec<ServerHandle> = Vec::with_capacity(binds.len());
    for bind in binds {
        let surface = spawn_plain_surface(
            bind,
            server_cfg.clone(),
            auth.clone(),
            allowip.clone(),
            methods.clone(),
            Some(shutdown_tx_outer.subscribe()),
            RPC_MAX_CONNECTIONS as usize,
            admission.clone(),
            bearer.clone(),
            None,
            // Not the startup listener: this is the full RPC server.
            None,
            header_read_timeout,
        )
        .await?;
        plain_handles.push(surface.into_handle());
    }

    let tls_handle = if let Some(tls_cfg) = tls {
        let mut shutdown_rx_for_tls = shutdown_tx_outer.subscribe();
        // Caller-supplied TLS-only auth lets the satd binary opt the
        // TLS surface into auth-disabled mode behind mTLS without
        // affecting the plain-HTTP path. Defaults to the same auth
        // as plain when not specified.
        let surface_auth = tls_auth.unwrap_or_else(|| auth.clone());
        Some(
            spawn_tls_surface(
                tls_cfg,
                server_cfg.clone(),
                surface_auth,
                methods.clone(),
                listener_status_outer,
                &mut shutdown_rx_for_tls,
                admission.clone(),
                bearer.clone(),
                None,
                header_read_timeout,
                allowip.clone(),
            )
            .await?,
        )
    } else {
        None
    };

    // Opt-in read-only listener(s). Same `Methods`, on the bounded API
    // runtime, behind the read-only method filter, with their own admission
    // budget and source-address allowlist.
    let readonly_handles = if let Some(ro) = readonly {
        spawn_readonly_listeners(
            ro,
            &server_cfg,
            &auth,
            &methods,
            &shutdown_tx_outer,
            header_read_timeout,
        )
        .await?
    } else {
        Vec::new()
    };

    Ok(RpcServerHandle {
        plain: plain_handles,
        tls: tls_handle,
        readonly: readonly_handles,
    })
}

/// Bind the opt-in read-only listener(s) on the API runtime.
///
/// Each bind runs the same `Methods` as the main listener but behind the
/// [`ReadOnlyLayer`] method filter and with its own admission budget. The
/// accept loop and all per-connection tasks must run on the **API runtime**,
/// not the consensus core: we therefore drive each `spawn_plain_surface`
/// from inside an `api_handle.spawn(..)` task and recover the resulting
/// `ServerHandle` over a oneshot. A bind failure (e.g. port conflict) is
/// surfaced as a startup-fatal error, matching the main listener.
async fn spawn_readonly_listeners(
    ro: ReadOnlyListener,
    server_cfg: &ServerConfig,
    auth: &Arc<RpcAuth>,
    methods: &Methods,
    shutdown_tx: &watch::Sender<bool>,
    header_read_timeout: Option<Duration>,
) -> Result<Vec<ServerHandle>, Box<dyn std::error::Error + Send + Sync>> {
    // Fail-closed completeness audit: every registered method must be
    // classified in `rpc::access`, otherwise it would be silently rejected
    // on the read-only listener. The filter is safe either way (unclassified
    // → rejected), but an unclassified *read* would be an unintended feature
    // gap, so flag it. `debug_assert` turns this into a hard gate in the test
    // suite (which runs debug builds with the read-only listener enabled).
    let unclassified: Vec<&str> = methods
        .method_names()
        .filter(|m| access::classify(m).is_none())
        .collect();
    if !unclassified.is_empty() {
        tracing::warn!(
            ?unclassified,
            "read-only RPC listener enabled but these registered methods are unclassified in \
             rpc::access; they will be REJECTED on the read-only listener (fail-closed). Classify \
             them to expose them."
        );
        debug_assert!(
            unclassified.is_empty(),
            "unclassified RPC methods (classify in rpc::access): {unclassified:?}"
        );
    }

    let allowip = Arc::new(ro.allowip);
    // Independent admission budget so read-only load is bounded separately
    // from the main listener's `-rpcthreads`/`-rpcworkqueue`.
    let admission = AdmissionState::new(ro.rpc_threads, ro.rpc_workqueue);
    let mut handles: Vec<ServerHandle> = Vec::with_capacity(ro.bind_addrs.len());
    for bind_addr in ro.bind_addrs {
        let server_cfg = server_cfg.clone();
        let auth = auth.clone();
        let allowip = allowip.clone();
        let methods = methods.clone();
        let admission = admission.clone();
        let shutdown_rx = shutdown_tx.subscribe();
        // Run the bind + accept loop on the API runtime: the inner
        // `tokio::spawn` calls in `spawn_plain_surface` inherit whichever
        // runtime drives this task.
        let (tx, rx) = tokio::sync::oneshot::channel();
        ro.api_handle.spawn(async move {
            let res = spawn_plain_surface(
                RpcBind::from(bind_addr),
                server_cfg,
                auth,
                allowip,
                methods,
                Some(shutdown_rx),
                RPC_MAX_CONNECTIONS as usize,
                admission,
                // The read-only listener does not honor bearer tokens (it is a
                // read-scoped surface already); operator auth only.
                None,
                Some(ReadOnlyLayer::new()),
                // Not the startup listener.
                None,
                header_read_timeout,
            )
            .await
            .map(PlainSurface::into_handle);
            let _ = tx.send(res);
        });
        let handle = rx
            .await
            .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> {
                "read-only RPC listener task cancelled before bind".into()
            })??;
        tracing::info!(%bind_addr, "read-only RPC listener bound");
        handles.push(handle);
    }

    // Optional read-only TLS surface (`-rpcreadonlytls*` / `-rpcreadonlymtls*`).
    // Same Methods + read-only filter + admission budget as the plain
    // read-only surface, just over TLS (with optional mTLS), on the API
    // runtime. Reuses the main listener's HTTP auth.
    if let Some(tls_cfg) = ro.tls {
        let bind_addr = tls_cfg.bind_addr;
        let server_cfg = server_cfg.clone();
        let auth = auth.clone();
        let methods = methods.clone();
        let admission = admission.clone();
        // Throwaway status: the read-only TLS surface reports via the log
        // below rather than the main `getserverstatus` `rpc_tls` slot, which
        // it must not clobber. (getserverstatus visibility for the read-only
        // listener is a follow-up.)
        let status = Arc::new(ServerListenerStatus::default());
        let mut shutdown_rx = shutdown_tx.subscribe();
        let (tx, rx) = tokio::sync::oneshot::channel();
        ro.api_handle.spawn(async move {
            let res = spawn_tls_surface(
                tls_cfg,
                server_cfg,
                auth,
                methods,
                status,
                &mut shutdown_rx,
                admission,
                None,
                Some(ReadOnlyLayer::new()),
                header_read_timeout,
                allowip,
            )
            .await;
            let _ = tx.send(res);
        });
        let handle = rx
            .await
            .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> {
                "read-only RPC TLS listener task cancelled before bind".into()
            })??;
        tracing::info!(%bind_addr, "read-only RPC TLS listener bound");
        handles.push(handle);
    }

    Ok(handles)
}

/// Bind the TLS listener and spawn the per-connection accept loop.
///
/// `allowip` is the surface's source-address allowlist. A TLS bind
/// enforces it only when the operator configured one; see
/// [`crate::rpc::allowip::tls_listener_denies`]. A denied peer is dropped
/// at accept, before the handshake and before a connection-cap permit is
/// taken, so it costs the listener nothing and holds no slot. (The plain
/// surface does the same, as Core v32 does.)
///
/// The accept loop terminates when the returned [`ServerHandle`] is
/// stopped — either by the composite [`RpcServerHandle::stop`] call
/// from main shutdown, or by a bridge task wired here that forwards
/// the global `shutdown_tx` watch into the TLS stop handle so a
/// process-level shutdown also terminates this surface.
#[allow(clippy::too_many_arguments)]
async fn spawn_tls_surface(
    cfg: RpcTlsConfig,
    server_cfg: ServerConfig,
    auth: Arc<RpcAuth>,
    methods: Methods,
    listener_status: Arc<ServerListenerStatus>,
    shutdown_rx: &mut watch::Receiver<bool>,
    admission: Arc<AdmissionState>,
    // `Some` only on a bearer-enabled surface: the AuthLayer also accepts
    // `Authorization: Bearer` and a capability filter is installed at the RPC
    // layer. `None` is operator-only (no capability filter, zero cost).
    bearer: Option<Arc<satd_auth::TokenStore>>,
    // `Some` only for a read-only TLS listener. `None` keeps this a zero-cost
    // identity, matching `spawn_plain_surface`.
    rpc_filter: Option<ReadOnlyLayer>,
    header_read_timeout: Option<Duration>,
    // The surface's `-rpcallowip` (or `-rpcreadonlyallowip`) list. Enforced
    // at accept, but only when it is non-empty — see
    // `allowip::tls_listener_denies` for why an empty list is not
    // loopback-only on a TLS bind.
    allowip: Arc<Vec<crate::rpc::allowip::IpAllowEntry>>,
) -> Result<ServerHandle, Box<dyn std::error::Error + Send + Sync>> {
    // mTLS policy: `Required` when the operator opted in via
    // `--rpcmtls=1`; otherwise `Disabled` (plain server-auth TLS).
    // The startup validation in satd/main.rs already enforced that a
    // CA path is set whenever mTLS is on, but be defensive here too.
    let policy = match (cfg.mtls_enabled, cfg.mtls_client_ca.as_ref()) {
        (true, Some(ca)) => tls_config::ClientAuthPolicy::Required {
            ca_path: ca.clone(),
        },
        (true, None) => return Err("rpc mtls enabled without CA path".into()),
        (false, _) => tls_config::ClientAuthPolicy::Disabled,
    };
    let acceptor = tls_config::build_acceptor(&cfg.cert_path, &cfg.key_path, &policy)?;
    let allow = tls_config::ClientAllowList::new(cfg.mtls_client_allow.iter().cloned());
    // Bind synchronously so a port conflict becomes a startup-fatal
    // error rather than a silently-dropped tokio task that never
    // accepts a connection.
    let tcp = tokio::net::TcpListener::bind(cfg.bind_addr).await?;
    let bound = tcp.local_addr()?;
    listener_status.set_rpc_tls(bound.to_string());

    // jsonrpsee's stop_channel lets us drive the manual accept loop
    // and per-connection `serve_with_graceful_shutdown` with the same
    // shutdown future. The returned ServerHandle is what composite
    // shutdown will use.
    let (stop_handle, server_handle) = stop_channel();

    // Per-connection tower service. AuthLayer holds Arc<RpcAuth> so
    // cloning it is cheap; we hand a fresh ServiceBuilder to this
    // surface so the plain-HTTP path's middleware chain stays isolated.
    // We build the `TowerService` here (once) and clone it per
    // connection — this mirrors jsonrpsee's own test helper (see
    // `jsonrpsee-server/src/tests/helpers.rs::ws_server_with_stats`).
    // Building once side-steps an HRTB inference quirk that bites if
    // you defer the `.build()` call into the per-connection `async`
    // block.
    // CoreHttpPreludeLayer is outermost: the Core-compatible checks that
    // need only the request head (404 for non-root paths, 400 for long
    // URIs, Content-Type injection) run before auth, matching Core's
    // libevent httpserver, which answers those unauthenticated.
    // AdmissionLayer is next so an over-budget request is shed (429)
    // before any auth work. AuthLayer follows, and JsonRpcCompatLayer is
    // innermost — deliberately: it is the layer that buffers and JSON-parses
    // the request body, and an unauthenticated caller must never be able to
    // make us do that. When the surface honors bearer tokens,
    // install the capability filter at the RPC layer so scoped
    // tokens are gated per method; the operator principal has all
    // capabilities, so this is a no-op for legacy clients.
    let capability_filter = bearer.as_ref().map(|_| CapabilityLayer::new());
    // Charges a batch per call against the token's rate limit; must sit
    // outside every layer that splits a batch (see `BatchRateLayer`).
    let batch_rate = bearer.as_ref().map(|_| BatchRateLayer::new());
    // Resolves a WebSocket's bearer token again per frame (#821); ahead of
    // the rate charge and the capability filter, which read its principal.
    let token_recheck = bearer.as_ref().map(|_| TokenRecheckLayer::new());
    let tls_middleware = tower::ServiceBuilder::new()
        .layer(CoreHttpPreludeLayer::new())
        .layer(AdmissionLayer::new(admission))
        .layer(AuthLayer::new(auth, bearer))
        // The same `-rpcservertimeout` budget hyper applies to the request
        // head: this layer is the only place satd reads a request *body*, so
        // it is the only place the body phase can be bounded.
        .layer(JsonRpcCompatLayer::new(header_read_timeout));
    let rpc_svc = ServerBuilder::new()
        .set_config(server_cfg)
        .set_http_middleware(tls_middleware)
        .set_rpc_middleware(
            RpcServiceBuilder::new()
                // Only on a bearer surface: a socket's token, checked
                // against the current authfile for every frame.
                .option_layer(token_recheck)
                // Next, and only on a bearer surface: the per-call rate
                // charge for a batch, which has to see the batch whole.
                .option_layer(batch_rate)
                // The method filters come before anything reads the
                // parameters, as Core's `-rpcwhitelist` check does: a caller
                // that may not use a method is told so, not that it named a
                // parameter wrongly. They read only the method name, and
                // each gates a batch entry by entry.
                .option_layer(rpc_filter)
                .option_layer(capability_filter)
                // Object `params` becomes positional `params` before any
                // handler sees them, so every handler reads one shape.
                // Answers a batch by splitting it into single calls on the
                // layers beneath.
                .layer(NamedParamsLayer::new())
                // Inside the filters and the rewrite: a request that is
                // *rejected* is not executing, so it has no business
                // appearing in `getrpcinfo`; one that is dispatched is
                // tracked for exactly as long as its handler runs.
                .layer(crate::rpc::active_commands::ActiveCommandsLayer::new()),
        )
        .to_service_builder()
        .build(methods, stop_handle.clone());

    // Bridge: when the process-wide `shutdown_tx` fires (Ctrl-C,
    // SIGTERM, or the `stop` RPC), also stop this surface. main.rs
    // additionally calls `RpcServerHandle::stop()` before the flush
    // phase, and waits on `stopped()`, which idempotently re-fires the
    // same stop — both paths are safe (AlreadyStopped is ignored).
    let bridge_handle = server_handle.clone();
    let mut bridge_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = bridge_rx.changed().await;
        let _ = bridge_handle.stop();
    });

    // Per-handshake timeout from the cfg (review H2). Matches the
    // shape Electrum/Esplora use, just with a tighter default.
    let handshake_timeout = cfg.handshake_timeout;
    // Connection cap (review C1). jsonrpsee's `ServerConfig::max_connections`
    // is a per-*request* guard inside the service; it never bounds raw
    // sockets. Both accept loops (this one and `spawn_plain_surface`)
    // therefore take a permit from a tokio Semaphore of the same size at
    // accept time. The permit is handed to a task that lives as long as
    // the connection (see the spawn below), so the cap covers the
    // handshake and steady-state serving, idle keepalive included.
    let conn_cap = std::sync::Arc::new(tokio::sync::Semaphore::new(cfg.max_connections.max(1)));
    let max_connections = cfg.max_connections;
    // One warning budget per listener, not per function: this function
    // serves several binds, and a `static` here would let a flood on one
    // silence the others' reports.
    let at_capacity = WarnBudget::new(5, Duration::from_secs(60));
    let denied = WarnBudget::new(5, Duration::from_secs(60));
    let accept_errors = WarnBudget::new(5, Duration::from_secs(60));
    let handshake_timeouts = Arc::new(WarnBudget::new(5, Duration::from_secs(60)));
    // A write that makes no progress for `-rpcservertimeout` closes the
    // connection, as libevent's write timeout does in Core; with the option
    // at 0 a stalled write still gets a fixed budget, so a client that stops
    // reading cannot keep its slot.
    let write_timeout = header_read_timeout.unwrap_or(crate::http_serve::WRITE_STALL_TIMEOUT);
    let accept_stop = stop_handle.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = tokio::select! {
                res = tcp.accept() => match res {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(suppressed) = accept_errors.tick() {
                            tracing::warn!(error = %e, suppressed, "RPC TLS accept error");
                        }
                        // Match esplora/electrum: brief sleep on
                        // transient accept errors so an EMFILE storm
                        // doesn't busy-loop.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                _ = accept_stop.clone().shutdown() => break,
            };

            // One allow/deny decision per connection, taken BEFORE the
            // permit: refusing is a source-IP comparison and a close, so a
            // denied flood costs nothing and must not be able to occupy the
            // connection cap. (The plain surface takes its permit first
            // because it answers 403 over a real HTTP connection.) Only a
            // configured allowlist denies here — see
            // `allowip::tls_listener_denies`.
            if crate::rpc::allowip::tls_listener_denies(peer.ip(), &allowip) {
                if let Some(suppressed) = denied.tick() {
                    tracing::warn!(
                        peer = %peer,
                        suppressed,
                        "RPC TLS connection rejected: source IP not in the listener's allowlist",
                    );
                }
                drop(stream);
                continue;
            }

            // try_acquire_owned: if the semaphore is at capacity,
            // drop the connection here (pre-handshake, so we can't
            // even send a JSON-RPC error body — TLS hasn't started).
            // The client will see a TCP-level connection reset.
            let permit = match conn_cap.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    if let Some(suppressed) = at_capacity.tick() {
                        tracing::warn!(
                            peer = %peer,
                            suppressed,
                            "RPC TLS at-capacity rejection ({} max)",
                            max_connections,
                        );
                    }
                    drop(stream);
                    continue;
                }
            };

            // The permit rides with the socket for its whole life: the
            // handshake, the HTTP connection, and a WebSocket upgrade that
            // outlives both (see `http_serve::Permitted`). An early `return`
            // below drops the socket and so releases it.
            let stream = crate::http_serve::Permitted::new(
                crate::http_serve::WriteDeadline::new(stream, Some(write_timeout)),
                permit,
            );
            let acceptor = acceptor.clone();
            let handshake_timeouts = handshake_timeouts.clone();
            let rpc_svc = rpc_svc.clone();
            let conn_stop = accept_stop.clone();
            let allow = allow.clone();
            let mtls_enabled = cfg.mtls_enabled;
            tokio::spawn(async move {
                let tls_stream =
                    match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::debug!(
                                peer = %peer,
                                error = %e,
                                "RPC TLS handshake failed",
                            );
                            return;
                        }
                        Err(_) => {
                            // Budgeted: a client can drive this line at the
                            // cap ÷ handshake budget, one per silent socket.
                            if let Some(suppressed) = handshake_timeouts.tick() {
                                tracing::warn!(
                                    peer = %peer,
                                    timeout_secs = handshake_timeout.as_secs(),
                                    suppressed,
                                    "RPC TLS handshake timed out — closing connection",
                                );
                            }
                            return;
                        }
                    };
                // mTLS post-handshake hooks (audit log + allowlist
                // check) only run when mTLS is enabled (review C2).
                // Without an mTLS handshake there is no peer cert; a
                // non-empty allowlist would reject every connection.
                // Config-load validation (review C3) refuses that
                // combination, but this gate is also defense-in-depth.
                if mtls_enabled {
                    let (_, server_conn) = tls_stream.get_ref();
                    if let Some(subject) = tls_config::peer_subject_label(server_conn) {
                        tracing::info!(
                            peer = %peer,
                            subject = %subject,
                            "RPC mTLS client accepted",
                        );
                    }
                    if let Err(rej) = tls_config::check_peer_allowed(server_conn, &allow) {
                        tracing::warn!(
                            peer = %peer,
                            subject = %rej.subject_label,
                            "RPC mTLS client rejected by allowlist",
                        );
                        return;
                    }
                }

                // service_fn returns a `Box::pin`-ed future explicitly
                // so the spawn site sees a `Send + 'static` future and
                // sidesteps the HRTB-inference quirk that bites if you
                // return `async move { ... }` directly.
                let svc = tower::service_fn(
                    move |mut req: jsonrpsee::server::HttpRequest<hyper::body::Incoming>| {
                        // See the plain accept loop: the peer, for the auth log.
                        req.extensions_mut()
                            .insert(crate::rpc::auth::RpcPeerAddr(peer));
                        let mut rpc_svc = rpc_svc.clone();
                        Box::pin(async move {
                            tower::Service::<
                                jsonrpsee::server::HttpRequest<hyper::body::Incoming>,
                            >::call(&mut rpc_svc, req)
                            .await
                        })
                            as std::pin::Pin<
                                Box<
                                    dyn std::future::Future<
                                            Output = Result<
                                                jsonrpsee::server::HttpResponse<
                                                    jsonrpsee::server::HttpBody,
                                                >,
                                                tower::BoxError,
                                            >,
                                        > + Send,
                                >,
                            >
                    },
                );

                // The same connection server the plain surface uses, so
                // `-rpcservertimeout` applies here too. jsonrpsee's
                // `serve_with_graceful_shutdown` takes no timeout, which is
                // why a TLS connection had none.
                //
                // Spawned directly (see the plain accept loop on the HRTB
                // quirk). The permit is inside `tls_stream`, so it is held
                // until the socket closes -- a task awaiting this serve
                // future would release it when hyper hands a WebSocket
                // upgrade the socket, which is when that future completes.
                tokio::spawn(serve_http_connection(
                    tls_stream,
                    svc,
                    conn_stop.shutdown(),
                    header_read_timeout,
                ));
            });
        }
    });

    Ok(server_handle)
}

/// Refusals a plain RPC listener writes at once to peers outside its
/// allowlist. A peer past this is dropped at accept.
pub const DENIED_IN_FLIGHT: usize = 16;

/// What a plain RPC listener does with an accepted socket.
enum PlainAdmit {
    /// Allowlisted: serve it under a slot of the connection cap.
    Serve(tokio::sync::OwnedSemaphorePermit),
    /// Outside the allowlist: close it under a refusal slot.
    Refuse(tokio::sync::OwnedSemaphorePermit),
    /// No slot free in the pool the socket needed.
    Drop { denied: bool },
}

/// Decide on a plain RPC socket from its source IP. The allowlist is
/// checked first, and a denied peer draws only on `denied_cap`, so no
/// number of denied peers can exhaust `conn_cap`.
fn admit_plain(
    ip: std::net::IpAddr,
    allowip: &[crate::rpc::allowip::IpAllowEntry],
    conn_cap: &Arc<tokio::sync::Semaphore>,
    denied_cap: &Arc<tokio::sync::Semaphore>,
) -> PlainAdmit {
    if crate::rpc::allowip::is_allowed(ip, allowip) {
        match conn_cap.clone().try_acquire_owned() {
            Ok(p) => PlainAdmit::Serve(p),
            Err(_) => PlainAdmit::Drop { denied: false },
        }
    } else {
        match denied_cap.clone().try_acquire_owned() {
            Ok(p) => PlainAdmit::Refuse(p),
            Err(_) => PlainAdmit::Drop { denied: true },
        }
    }
}

/// Close the connection of a peer outside the allowlist without a reply.
/// Core v32 aborts such a connection at accept, before any HTTP is
/// exchanged (`HTTPServer::...` in `src/httpserver.cpp:847-853` at v32.1:
/// "Socket destroyed, connection aborted"); Core up to v31 answered `403`.
async fn refuse_denied<S>(stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    drop(stream);
}

/// Bind one plain-HTTP RPC listener and spawn its accept loop, enforcing
/// the `-rpcallowip` source-address allowlist at accept time.
///
/// We do NOT use jsonrpsee's high-level `Server::start()` here because it
/// never surfaces the peer `SocketAddr` to the HTTP middleware (it only
/// inserts `ConnectionId`/`ConnectionGuard` into the request extensions),
/// so a tower layer cannot make an allow/deny decision on the source IP.
/// Instead we mirror the TLS surface's manual loop: accept the TCP
/// connection (where the peer addr IS known), decide allow/deny once for
/// the whole connection, and either serve the real RPC stack or close the
/// connection without a reply, as Core v32 does (see [`admit_plain`] and
/// [`refuse_denied`]).
///
/// Batch limits, WebSocket upgrades and graceful shutdown are preserved
/// because the per-connection service is the same `to_service_builder()
/// .build()` stack jsonrpsee uses internally. That stack's inner
/// `ConnectionGuard` only acquires a permit per *request*, though, so it
/// does NOT bound raw sockets that are idle or slow before a request is
/// dispatched. We add an accept-level `Semaphore` (sized `max_connections`,
/// mirroring the TLS surface): the permit is taken at accept, before any
/// serve task is spawned, and held for the whole connection, so a flood of
/// idle connections can't exhaust fds/tasks. At capacity the socket is
/// dropped. A denied peer never draws on that pool: the allowlist is
/// decided first, and a denied connection is closed without a reply under a
/// small pool of its own ([`DENIED_IN_FLIGHT`]), so peers outside the
/// allowlist cannot fill the slots allowlisted clients and `sat-cli` need.
///
/// `max_connections` MUST match `server_cfg`'s connection cap; callers
/// pass [`RPC_MAX_CONNECTIONS`], which `server_cfg` is also built from.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_plain_surface(
    bind: RpcBind,
    server_cfg: ServerConfig,
    auth: Arc<RpcAuth>,
    allowip: Arc<Vec<crate::rpc::allowip::IpAllowEntry>>,
    methods: Methods,
    shutdown_rx: Option<watch::Receiver<bool>>,
    max_connections: usize,
    admission: Arc<AdmissionState>,
    // `Some` only on a bearer-enabled surface: the AuthLayer also accepts
    // `Authorization: Bearer` and a capability filter is installed at the RPC
    // layer. `None` is operator-only (no capability filter, zero cost).
    bearer: Option<Arc<satd_auth::TokenStore>>,
    // `Some` only for read-only listeners: an RPC-layer method filter that
    // rejects non-read methods before dispatch. `None` (the default
    // read/write listener) is a zero-cost identity in the middleware chain.
    rpc_filter: Option<ReadOnlyLayer>,
    // `Some` only on the startup listener, which serves progress while the
    // node comes up: answers every other method with Core's `-28 RPC in
    // warmup` instead of `-32601 Method not found`. `None` elsewhere.
    warmup: Option<crate::rpc::warmup::WarmupLayer>,
    // Per-connection request timeout (`-rpcservertimeout`), the satd
    // equivalent of Core's `evhttp_set_timeout`. `None` disables. When set,
    // hyper closes any connection whose client does not complete a request
    // head within the window, and the compat layer closes one whose body does
    // not arrive within it.
    header_read_timeout: Option<Duration>,
) -> Result<PlainSurface, Box<dyn std::error::Error + Send + Sync>> {
    let RpcBind {
        addr: bind_addr,
        listener,
    } = bind;
    let tcp = match listener {
        // Handed over by the startup listener, still bound: a connection
        // queued on it is accepted here, and none is ever refused.
        Some(tcp) => tcp,
        // Bind synchronously so a port conflict is a startup-fatal error
        // rather than a silently-dropped task that never accepts.
        None => tokio::net::TcpListener::bind(bind_addr).await.map_err(
            |e| -> Box<dyn std::error::Error + Send + Sync> {
                format!("failed to bind RPC server on {bind_addr}: {e}").into()
            },
        )?,
    };
    Ok(serve_plain_listener(
        bind_addr,
        tcp,
        server_cfg,
        auth,
        allowip,
        methods,
        shutdown_rx,
        max_connections,
        admission,
        bearer,
        rpc_filter,
        warmup,
        header_read_timeout,
    ))
}

/// [`spawn_plain_surface`] on a listener that is already bound.
///
/// The startup listener (the one with a `warmup` layer) is stopped while the
/// node keeps running, on the hand-off to the full server, so a client may
/// have just connected to it and be about to send its request: Core's
/// functional-test framework, for one, polls with a new connection each try.
/// Closing such a connection unanswered makes the client's write fail with a
/// broken pipe, which Core's `wait_for_rpc_connection` does not retry; Core
/// never closes one, since its HTTP server outlives the warmup. So a stop
/// does not close the startup listener's connections: each answers its next
/// request, `-28` as before, with `Connection: close`, and a connection that
/// sends nothing is closed by `-rpcservertimeout`. Every other listener
/// closes idle connections as soon as it stops.
///
/// Nor does the stop close the listening socket: the accept loop gives it
/// back, still bound, and [`PlainSurface::hand_off`] passes it to the full
/// server, so a connection still in the listen queue is answered by the full
/// server rather than reset, and none is refused in between (#1503).
#[allow(clippy::too_many_arguments)]
fn serve_plain_listener(
    bind_addr: SocketAddr,
    tcp: tokio::net::TcpListener,
    server_cfg: ServerConfig,
    auth: Arc<RpcAuth>,
    allowip: Arc<Vec<crate::rpc::allowip::IpAllowEntry>>,
    methods: Methods,
    shutdown_rx: Option<watch::Receiver<bool>>,
    max_connections: usize,
    admission: Arc<AdmissionState>,
    bearer: Option<Arc<satd_auth::TokenStore>>,
    rpc_filter: Option<ReadOnlyLayer>,
    warmup: Option<crate::rpc::warmup::WarmupLayer>,
    header_read_timeout: Option<Duration>,
) -> PlainSurface {
    let (stop_handle, server_handle) = stop_channel();
    // Set once the startup listener is stopped; see above.
    let answer_then_close = warmup.is_some();
    let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if answer_then_close {
        let stopped = stopped.clone();
        let on_stop = stop_handle.clone();
        tokio::spawn(async move {
            on_stop.shutdown().await;
            stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        });
    }

    let capability_filter = bearer.as_ref().map(|_| CapabilityLayer::new());
    // Charges a batch per call against the token's rate limit; must sit
    // outside every layer that splits a batch (see `BatchRateLayer`).
    let batch_rate = bearer.as_ref().map(|_| BatchRateLayer::new());
    // Resolves a WebSocket's bearer token again per frame (#821); ahead of
    // the rate charge and the capability filter, which read its principal.
    let token_recheck = bearer.as_ref().map(|_| TokenRecheckLayer::new());
    let plain_middleware = tower::ServiceBuilder::new()
        .layer(CoreHttpPreludeLayer::new())
        .layer(AdmissionLayer::new(admission))
        .layer(AuthLayer::new(auth, bearer))
        // See the TLS builder above: the body phase of `-rpcservertimeout`.
        .layer(JsonRpcCompatLayer::new(header_read_timeout));
    let rpc_svc = ServerBuilder::new()
        .set_config(server_cfg)
        .set_http_middleware(plain_middleware)
        // `option_layer(None)` is `Identity` — the read/write listener pays
        // nothing; the read-only listener gets the method filter, and a
        // bearer-enabled listener gets the capability filter, at the RPC layer
        // (after jsonrpsee has parsed the method + split batches).
        .set_rpc_middleware(
            RpcServiceBuilder::new()
                // Only on a bearer surface: a socket's token, checked
                // against the current authfile for every frame.
                .option_layer(token_recheck)
                // Next, and only on a bearer surface: the per-call rate
                // charge for a batch, which has to see the batch whole.
                .option_layer(batch_rate)
                // See the TLS builder above for the placement of the
                // filters, the parameter rewrite and the tracker. The warmup
                // answer comes first, as Core's `-28` does, ahead of the
                // whitelist and the named-parameter transform.
                .option_layer(warmup)
                .option_layer(rpc_filter)
                .option_layer(capability_filter)
                .layer(NamedParamsLayer::new())
                .layer(crate::rpc::active_commands::ActiveCommandsLayer::new()),
        )
        .to_service_builder()
        .build(methods, stop_handle.clone());

    // Optionally bridge the process-wide shutdown watch into this
    // surface's stop handle, mirroring the TLS path: the listener quits
    // accepting as soon as shutdown fires rather than waiting for the
    // owner's explicit `stop()`. Callers whose handle is stopped
    // directly (e.g. the startup RPC, torn down on the IBD→full
    // transition) pass `None`.
    if let Some(mut bridge_rx) = shutdown_rx {
        let bridge_handle = server_handle.clone();
        tokio::spawn(async move {
            let _ = bridge_rx.changed().await;
            let _ = bridge_handle.stop();
        });
    }

    // Accept-level connection cap (covers denied/idle/slow sockets that
    // never reach the per-request ConnectionGuard). Permit is acquired at
    // accept and held for the connection's lifetime.
    let conn_cap = std::sync::Arc::new(tokio::sync::Semaphore::new(max_connections.max(1)));
    // Refusals in flight for peers outside the allowlist; separate from
    // `conn_cap` so they never take an allowlisted client's slot.
    let denied_cap = std::sync::Arc::new(tokio::sync::Semaphore::new(DENIED_IN_FLIGHT));

    // One warning budget per listener, not per function: this function
    // serves several binds, and a `static` here would let a flood on one
    // silence the others' reports.
    let at_capacity = WarnBudget::new(5, Duration::from_secs(60));
    let denied = WarnBudget::new(5, Duration::from_secs(60));
    let accept_errors = WarnBudget::new(5, Duration::from_secs(60));
    // See the TLS surface: `-rpcservertimeout` bounds a stalled write too.
    let write_timeout = header_read_timeout.unwrap_or(crate::http_serve::WRITE_STALL_TIMEOUT);
    let accept_stop = stop_handle.clone();
    let accept = tokio::spawn(async move {
        loop {
            let (stream, peer) = tokio::select! {
                res = tcp.accept() => match res {
                    Ok(v) => v,
                    Err(e) => {
                        if let Some(suppressed) = accept_errors.tick() {
                            tracing::warn!(error = %e, suppressed, "RPC accept error");
                        }
                        // Brief backoff so an EMFILE storm can't busy-loop.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                _ = accept_stop.clone().shutdown() => break,
            };

            // One allow/deny decision per connection — the source IP is
            // fixed for the connection's lifetime. Loopback is always
            // allowed (keeps sat-cli working); otherwise the IP must fall
            // inside a configured CIDR. Decided before a slot is taken, so
            // a denied peer never holds one.
            let permit = match admit_plain(peer.ip(), &allowip, &conn_cap, &denied_cap) {
                PlainAdmit::Serve(p) => p,
                PlainAdmit::Refuse(p) => {
                    if let Some(suppressed) = denied.tick() {
                        tracing::warn!(
                            peer = %peer,
                            suppressed,
                            "RPC connection rejected: source IP not in the listener's allowlist",
                        );
                    }
                    tokio::spawn(async move {
                        let _permit = p;
                        refuse_denied(stream).await;
                    });
                    continue;
                }
                PlainAdmit::Drop { denied: false } => {
                    if let Some(suppressed) = at_capacity.tick() {
                        tracing::warn!(
                            peer = %peer,
                            suppressed,
                            "RPC at-capacity rejection ({} max connections)",
                            max_connections,
                        );
                    }
                    drop(stream);
                    continue;
                }
                PlainAdmit::Drop { denied: true } => {
                    if let Some(suppressed) = denied.tick() {
                        tracing::warn!(
                            peer = %peer,
                            suppressed,
                            "RPC connection dropped: source IP not in the listener's allowlist \
                             and {DENIED_IN_FLIGHT} refusals already in flight",
                        );
                    }
                    drop(stream);
                    continue;
                }
            };

            let rpc_svc = rpc_svc.clone();
            let conn_stop = accept_stop.clone();
            let conn_stopped = stopped.clone();
            // `service_fn` returns an explicitly boxed future so the
            // spawn site sees a `Send + 'static` future (sidesteps the
            // HRTB-inference quirk the TLS path documents).
            let svc = tower::service_fn(
                move |mut req: jsonrpsee::server::HttpRequest<hyper::body::Incoming>| {
                    // The auth layer names the peer when it logs a failed
                    // credential, as Core does.
                    req.extensions_mut()
                        .insert(crate::rpc::auth::RpcPeerAddr(peer));
                    let mut rpc_svc = rpc_svc.clone();
                    let conn_stopped = conn_stopped.clone();
                    Box::pin(async move {
                        let mut resp = tower::Service::<
                            jsonrpsee::server::HttpRequest<hyper::body::Incoming>,
                        >::call(&mut rpc_svc, req)
                        .await?;
                        // Only ever set on the startup listener: the answer
                        // to a request made after the stop ends the
                        // connection, so the client's next one reaches the
                        // full server.
                        if conn_stopped.load(std::sync::atomic::Ordering::SeqCst) {
                            resp.headers_mut().insert(
                                hyper::header::CONNECTION,
                                hyper::header::HeaderValue::from_static("close"),
                            );
                        }
                        Ok(resp)
                    })
                        as std::pin::Pin<
                            Box<
                                dyn std::future::Future<
                                        Output = Result<
                                            jsonrpsee::server::HttpResponse<
                                                jsonrpsee::server::HttpBody,
                                            >,
                                            tower::BoxError,
                                        >,
                                    > + Send,
                            >,
                        >
                },
            );

            // Spawn the serve future DIRECTLY (no wrapping async block) —
            // wrapping it bites an HRTB-inference quirk on the service's
            // request lifetime (the TLS path documents the same). The
            // connection permit travels inside the socket
            // (`http_serve::Permitted`), so it is held until the socket
            // closes, including after a WebSocket upgrade, when this serve
            // future has already completed.
            let io = crate::http_serve::Permitted::new(
                crate::http_serve::WriteDeadline::new(stream, Some(write_timeout)),
                permit,
            );
            if answer_then_close {
                tokio::spawn(serve_http_connection(
                    io,
                    svc,
                    std::future::pending::<()>(),
                    header_read_timeout,
                ));
            } else {
                tokio::spawn(serve_http_connection(
                    io,
                    svc,
                    conn_stop.shutdown(),
                    header_read_timeout,
                ));
            }
        }
        // Stopped: the socket goes back to the owner, still bound.
        tcp
    });

    PlainSurface {
        addr: bind_addr,
        handle: server_handle,
        accept,
    }
}

/// One plain-HTTP RPC bind (`-rpcbind`): its address and, when the startup
/// listener hands it over, the socket already bound to it. `None` binds the
/// address afresh.
pub struct RpcBind {
    pub addr: SocketAddr,
    pub listener: Option<tokio::net::TcpListener>,
}

impl From<SocketAddr> for RpcBind {
    fn from(addr: SocketAddr) -> Self {
        Self {
            addr,
            listener: None,
        }
    }
}

/// A running plain-HTTP RPC listener: its stop handle, and its accept loop,
/// which gives the listening socket back when it stops.
pub struct PlainSurface {
    addr: SocketAddr,
    handle: ServerHandle,
    accept: tokio::task::JoinHandle<tokio::net::TcpListener>,
}

impl PlainSurface {
    /// The handle that stops the listener; its socket closes with the accept
    /// loop.
    pub fn into_handle(self) -> ServerHandle {
        self.handle
    }

    /// Stop the listener and take its socket back, still bound, for the next
    /// server on the same address: the startup listener's hand-off to the
    /// full server (#1503). Until that server accepts, a new connection waits
    /// in the listen queue rather than being refused, and one already queued
    /// is not reset. A listener whose accept loop panicked comes back
    /// without a socket, and the next server binds the address again.
    pub async fn hand_off(self) -> RpcBind {
        let _ = self.handle.stop();
        let listener = match self.accept.await {
            Ok(tcp) => Some(tcp),
            Err(e) => {
                tracing::warn!(addr = %self.addr, error = %e, "RPC accept loop ended without its listener; binding again");
                None
            }
        };
        RpcBind {
            addr: self.addr,
            listener,
        }
    }
}

/// Core's `getblocktemplate` long poll: hold the call until the tip moves
/// from the one in `longpollid`, or, from a minute in and then every ten
/// seconds, until the mempool has changed since it. A `longpollid` that is not
/// a `<tip hash><counter>` string watches the current tip and counter, as
/// Core's does for testing.
async fn wait_for_longpoll(
    ctx: &RpcContext,
    lpval: &serde_json::Value,
) -> Result<(), ErrorObjectOwned> {
    let (watched, seq) = match lpval.as_str() {
        Some(s) => {
            let hash = s.get(..64).unwrap_or(s);
            let watched: bitcoin::BlockHash = hash.parse().map_err(|_| {
                ErrorObjectOwned::owned(
                    -8,
                    format!(
                        "longpollid must be of length 64 (not {}, for '{hash}')",
                        hash.len()
                    ),
                    None::<()>,
                )
            })?;
            (
                watched,
                s.get(64..).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0),
            )
        }
        None => (ctx.chain_state.tip_hash(), ctx.mempool.mempool_sequence()),
    };
    let started = std::time::Instant::now();
    let mut check_txs_at = std::time::Duration::from_secs(60);
    loop {
        if ctx.chain_state.tip_hash() != watched {
            return Ok(());
        }
        // Core's `getblocktemplate` ends a long poll at shutdown with
        // `RPC_CLIENT_NOT_CONNECTED` "Shutting down".
        if *ctx.shutdown_tx.borrow() {
            return Err(ErrorObjectOwned::owned(-9, "Shutting down", None::<()>));
        }
        if started.elapsed() >= check_txs_at {
            if ctx.mempool.mempool_sequence() != seq {
                return Ok(());
            }
            check_txs_at += std::time::Duration::from_secs(10);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Core's `OrphanToJSON` (src/rpc/mempool.cpp), at `getorphantxs`'s
/// verbosity: the txid alone at 0, the object at 1, and its hex beside it
/// at 2.
fn orphan_to_json<F: serde::Serialize>(
    tx: &bitcoin::Transaction,
    from: &F,
    verbosity: i32,
) -> serde_json::Value {
    if verbosity == 0 {
        return serde_json::json!(tx.compute_txid().to_string());
    }
    let mut o = serde_json::json!({
        "txid": tx.compute_txid().to_string(),
        "wtxid": crate::validation::decode::wtxid(tx).to_string(),
        "bytes": tx.total_size(),
        // Both are the BIP 141 vsize in Core; `vsize` is the deprecated one.
        "vsize": tx.vsize(),
        "vsize_bip141": tx.vsize(),
        "weight": tx.weight().to_wu(),
        "from": from,
    });
    if verbosity == 2 {
        o["hex"] = serde_json::json!(bitcoin::consensus::encode::serialize_hex(tx));
    }
    o
}

#[cfg(test)]
mod orphan_json_tests {
    use super::orphan_to_json;

    /// Core v32.1's `getorphantxs` carries `vsize_bip141` beside `vsize`,
    /// both by weight alone: this spend weighs 583, so 146 vbytes, though
    /// its 3941 sigops would make it 19705 in the mempool.
    #[test]
    fn an_orphan_reports_its_bip141_vsize_twice() {
        // The heavy spend from the Core v32.1 regtest run behind
        // `pool_sigopsize_tests`.
        let hex = format!(
            "{}{}{}",
            concat!(
                "0200000000010171cd876495f687031e323cdcac490f72a54fef709e8a2b4b9c1a9845397b90ab0000000000fdffffff",
                "01c0d3f205000000002200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc3326001cb006351",
            ),
            "ae".repeat(198),
            "685100000000",
        );
        let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(&hex).unwrap();
        let o = orphan_to_json(&tx, &[7u64], 1);
        let sizes = (&o["vsize"], &o["vsize_bip141"], &o["weight"]);
        assert_eq!(
            sizes,
            (
                &serde_json::json!(146),
                &serde_json::json!(146),
                &serde_json::json!(583)
            ),
            "{o}"
        );
        assert!(o.get("vsize_adjusted").is_none(), "{o}");
        assert!(o.get("hex").is_none());
        assert!(orphan_to_json(&tx, &[7u64], 2)["hex"].is_string());
    }
}

#[cfg(test)]
mod raw_outputs_tests {
    use super::raw_outputs_sequence;

    /// serde collapses duplicate object keys before any handler sees them, so
    /// the outputs object has to be re-read from the raw body. The sequence
    /// this produces is what lets `parse_outputs` apply Core's checks in
    /// Core's order to the object form.
    #[test]
    fn duplicate_keys_survive_in_source_order() {
        let raw = r#"[[],{"a":0.01,"a":0.02,"data":"aa"}]"#;
        let pairs = raw_outputs_sequence(raw, 1).expect("an object yields a sequence");
        let keys: Vec<String> = pairs
            .iter()
            .map(|p| p.as_object().unwrap().keys().next().unwrap().clone())
            .collect();
        assert_eq!(keys, ["a", "a", "data"]);
        assert_eq!(pairs[0]["a"], serde_json::json!(0.01));
        assert_eq!(pairs[1]["a"], serde_json::json!(0.02));
    }

    /// Anything that is not an object keeps its ordinarily-parsed value.
    #[test]
    fn non_objects_are_left_alone() {
        assert!(
            raw_outputs_sequence(r#"[[],[{"a":1}]]"#, 1).is_none(),
            "array"
        );
        assert!(
            raw_outputs_sequence(r#"[[],"hello"]"#, 1).is_none(),
            "string"
        );
        assert!(raw_outputs_sequence(r#"[[]]"#, 1).is_none(), "absent");
        assert!(raw_outputs_sequence("not json", 1).is_none(), "garbage");
        assert!(raw_outputs_sequence("", 1).is_none(), "empty");
    }
}

#[cfg(test)]
mod help_listing_tests {
    use super::{HELP_CATEGORIES, HELP_METHODS};
    use crate::rpc::named_params::ALL_METHODS;

    /// A method an operator cannot find in `help` may as well not exist, so
    /// leaving one out has to be a decision someone made rather than an
    /// omission nobody saw. Fifteen methods Core lists and fifteen of satd's
    /// own were missing from this table before the test existed, and
    /// `help <name>` answered "unknown command" for every one of them.
    #[test]
    fn every_registered_method_has_a_help_category() {
        let listed: Vec<&str> = HELP_METHODS.iter().map(|(n, _)| *n).collect();
        let missing: Vec<&&str> = ALL_METHODS.iter().filter(|m| !listed.contains(m)).collect();
        assert!(
            missing.is_empty(),
            "registered but absent from the help table: {missing:?}"
        );
    }

    /// The other direction: the table must not name a method that is not
    /// registered, which would send an operator from `help` to a
    /// method-not-found.
    #[test]
    fn the_help_table_names_nothing_unregistered() {
        let stray: Vec<&str> = HELP_METHODS
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| !ALL_METHODS.contains(n))
            .collect();
        assert!(
            stray.is_empty(),
            "in the help table but not registered: {stray:?}"
        );
    }

    /// A category that is neither printed nor `hidden` silently drops its
    /// methods from the listing -- the same failure as omitting them, with a
    /// row present to suggest otherwise.
    #[test]
    fn every_category_is_printed_or_deliberately_hidden() {
        for (name, cat) in HELP_METHODS {
            assert!(
                HELP_CATEGORIES.contains(cat) || *cat == "hidden",
                "{name} has category {cat:?}, which `help` never prints"
            );
        }
    }

    /// Core hides these, and satd's regtest suite asserts `addconnection`
    /// stays out of the listing. Naming them keeps a later re-categorisation
    /// from quietly advertising a test-only dial or raw-send RPC.
    #[test]
    fn the_hidden_commands_are_the_expected_nine() {
        let hidden: Vec<&str> = HELP_METHODS
            .iter()
            .filter(|(_, c)| *c == "hidden")
            .map(|(n, _)| *n)
            .collect();
        assert_eq!(
            hidden,
            [
                "addconnection",
                "sendmsgtopeer",
                "generate",
                "unsubscribemempool",
                "addpeeraddress",
                "getrawaddrman",
                "getorphantxs",
                "getmempoolfeeratediagram",
                "stripopreturns",
            ]
        );
    }
}

#[cfg(test)]
mod tls_surface_tests {
    use super::*;
    use tokio_rustls::rustls;

    /// Complete a TLS handshake against `addr`, trusting `cert_der`. The
    /// returned stream carries no HTTP yet; see [`probe_http`] for turning it
    /// into an established, idle keepalive connection.
    async fn tls_connect(
        addr: SocketAddr,
        cert_der: &rustls::pki_types::CertificateDer<'static>,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        tokio::time::timeout(Duration::from_secs(5), connector.connect(name, tcp))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake timed out"))?
    }

    /// Send one request on an established connection and read the reply,
    /// which proves the server's serve task is running on it, then leave
    /// the connection idle — the shape a keepalive flood presents. The
    /// request carries no credential, so the auth layer answers `401`
    /// without touching a method, and keeps the connection open.
    async fn probe_http<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(stream: &mut S) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream
            .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .expect("reply within 5s")
                .unwrap();
            assert!(n > 0, "server closed the connection instead of replying");
            buf.extend_from_slice(&chunk[..n]);
            let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
            assert!(
                head.starts_with("http/1.1 401"),
                "unexpected reply head: {head}"
            );
            let body_len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            if buf.len() >= head_end + 4 + body_len {
                break;
            }
        }
    }

    /// The connection cap counts established connections, not just
    /// in-flight handshakes: with the cap full of idle connections a new
    /// one is refused, and closing one lets the next through.
    #[tokio::test]
    async fn tls_connection_cap_counts_established_connections() {
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        let cert_der = cert.cert.der().clone();

        // Port 0: the surface binds synchronously and reports the port the
        // OS assigned through the listener status, so there is no
        // probe-then-rebind window for another process to take the port.
        let cfg = RpcTlsConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cert_path,
            key_path,
            mtls_enabled: false,
            mtls_client_ca: None,
            mtls_client_allow: vec![],
            handshake_timeout: Duration::from_secs(5),
            max_connections: 2,
        };
        let auth = Arc::new(RpcAuth::from_user_pass("u".into(), "p".into()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let listener_status = ServerListenerStatus::new();
        let handle = spawn_tls_surface(
            cfg,
            ServerConfig::default(),
            auth,
            Methods::new(),
            listener_status.clone(),
            &mut shutdown_rx,
            AdmissionState::new(4, 16),
            None,
            None,
            None,
            Arc::new(Vec::new()),
        )
        .await
        .expect("tls surface");
        let bind_addr: SocketAddr = listener_status
            .rpc_tls()
            .expect("surface reports its bound address")
            .parse()
            .unwrap();

        // Two established connections fill the cap. Each has served a
        // request, so its serve task — the thing that holds the permit —
        // is provably running before the third connection is attempted;
        // without this the refusal could depend on which of the two
        // server-side handshakes the scheduler finished first.
        let mut c1 = tls_connect(bind_addr, &cert_der)
            .await
            .expect("first connection");
        probe_http(&mut c1).await;
        let mut c2 = tls_connect(bind_addr, &cert_der)
            .await
            .expect("second connection");
        probe_http(&mut c2).await;

        // A third is dropped pre-handshake: the client sees the socket
        // close mid-handshake, not a timeout (a stalled accept loop would
        // also fail the connect, so a timeout must not count as refusal).
        match tls_connect(bind_addr, &cert_der).await {
            Ok(_) => panic!("third connection must be refused while two are established"),
            Err(e) => assert_ne!(
                e.kind(),
                std::io::ErrorKind::TimedOut,
                "refusal must be a closed socket, not a timeout: {e}"
            ),
        }

        // Closing one releases its permit; the next connection gets through.
        drop(c1);
        let mut admitted = false;
        for _ in 0..100 {
            if tls_connect(bind_addr, &cert_der).await.is_ok() {
                admitted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            admitted,
            "permit must be released when the connection closes"
        );

        let _ = shutdown_tx.send(true);
        let _ = handle.stop();
    }

    /// A WebSocket upgrade on a JSON-RPC listener holds its connection slot
    /// for as long as the socket lives. jsonrpsee serves WebSocket as well as
    /// HTTP by default, and hyper's connection future completes when it hands
    /// the socket to the upgrade, so a permit tied to that future went back to
    /// the pool while the WebSocket stayed open, uncounted.
    #[tokio::test]
    async fn tls_connection_cap_counts_upgraded_websockets() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        let cert_der = cert.cert.der().clone();
        let cfg = RpcTlsConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cert_path,
            key_path,
            mtls_enabled: false,
            mtls_client_ca: None,
            mtls_client_allow: vec![],
            handshake_timeout: Duration::from_secs(5),
            max_connections: 1,
        };
        let auth = Arc::new(RpcAuth::from_user_pass("u".into(), "p".into()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let listener_status = ServerListenerStatus::new();
        let handle = spawn_tls_surface(
            cfg,
            ServerConfig::default(),
            auth,
            Methods::new(),
            listener_status.clone(),
            &mut shutdown_rx,
            AdmissionState::new(4, 16),
            None,
            None,
            None,
            Arc::new(Vec::new()),
        )
        .await
        .expect("tls surface");
        let bind_addr: SocketAddr = listener_status.rpc_tls().unwrap().parse().unwrap();

        // "u:p" in Basic auth; a fixed RFC 6455 sample key.
        const UPGRADE: &[u8] =
            b"GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dTpw\r\n\
            Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        let mut ws = tls_connect(bind_addr, &cert_der)
            .await
            .expect("first connection");
        ws.write_all(UPGRADE).await.unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .expect("upgrade reply within 5s")
            .unwrap();
        let head = String::from_utf8_lossy(&buf[..n]);
        assert!(
            head.starts_with("HTTP/1.1 101"),
            "the RPC listener upgrades: {head}"
        );
        // Give hyper the moment it takes to hand the socket over and finish
        // the connection future -- the point at which a permit tied to that
        // future used to be released.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The open WebSocket holds the only slot: a second connection is
        // dropped at accept, so its handshake fails.
        assert!(
            tls_connect(bind_addr, &cert_der).await.is_err(),
            "an open WebSocket must hold its connection slot"
        );

        drop(ws);
        let mut admitted = false;
        for _ in 0..100 {
            if tls_connect(bind_addr, &cert_der).await.is_ok() {
                admitted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(admitted, "closing the WebSocket must release its slot");

        let _ = shutdown_tx.send(true);
        let _ = handle.stop();
    }

    /// The TLS accept loop consults `-rpcallowip`, and its loopback
    /// exemption survives: a listener carrying an allowlist that names only
    /// a remote CIDR still serves `sat-cli` on the same host. The refusal
    /// half of the rule cannot be driven through a socket here — every peer
    /// a test can present from is loopback, which is allowed
    /// unconditionally — so it is covered by
    /// `allowip::tests::a_tls_listener_with_an_allowlist_enforces_it`. What
    /// this test rules out is the accept loop mistaking "an allowlist
    /// exists" for "deny", which would shut the operator out of their own
    /// node the moment they set one.
    /// Peers outside the allowlist draw on the refusal pool, never on the
    /// connection cap: however many arrive, an allowlisted client still
    /// gets a slot, and past the refusal pool a denied peer is dropped.
    #[test]
    fn denied_peers_never_take_a_connection_slot() {
        use crate::rpc::allowip::IpAllowEntry;
        let allow = vec![IpAllowEntry::parse("10.0.0.0/8").unwrap()];
        let outside: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let inside: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let conn_cap = Arc::new(tokio::sync::Semaphore::new(1));
        let denied_cap = Arc::new(tokio::sync::Semaphore::new(DENIED_IN_FLIGHT));

        let mut refused = Vec::new();
        for _ in 0..DENIED_IN_FLIGHT {
            match admit_plain(outside, &allow, &conn_cap, &denied_cap) {
                PlainAdmit::Refuse(p) => refused.push(p),
                _ => panic!("a denied peer is refused while the refusal pool has room"),
            }
        }
        assert!(matches!(
            admit_plain(outside, &allow, &conn_cap, &denied_cap),
            PlainAdmit::Drop { denied: true }
        ));
        assert_eq!(
            conn_cap.available_permits(),
            1,
            "no denied peer took the slot"
        );
        let served = match admit_plain(inside, &allow, &conn_cap, &denied_cap) {
            PlainAdmit::Serve(p) => p,
            _ => panic!("the allowlisted client gets the slot"),
        };
        assert!(matches!(
            admit_plain("127.0.0.1".parse().unwrap(), &allow, &conn_cap, &denied_cap),
            PlainAdmit::Drop { denied: false }
        ));
        drop((served, refused));
    }

    /// A refused peer's connection is closed without a reply, as Core v32
    /// aborts it at accept; it is not answered `403` as before.
    #[tokio::test]
    async fn a_refused_peer_is_closed_without_a_reply() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(8192);
        let task = tokio::spawn(refuse_denied(server));
        let _ = client
            .write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
            .await;
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        task.await.unwrap();
        assert!(
            reply.is_empty(),
            "no reply is written: {:?}",
            String::from_utf8_lossy(&reply)
        );
    }

    #[tokio::test]
    async fn a_tls_listener_with_an_allowlist_still_serves_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        let cert_der = cert.cert.der().clone();

        let cfg = RpcTlsConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            cert_path,
            key_path,
            mtls_enabled: false,
            mtls_client_ca: None,
            mtls_client_allow: vec![],
            handshake_timeout: Duration::from_secs(5),
            max_connections: 2,
        };
        let auth = Arc::new(RpcAuth::from_user_pass("u".into(), "p".into()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let listener_status = ServerListenerStatus::new();
        // An allowlist that does not name loopback, which is the ordinary
        // case: the operator lists the remote clients and relies on the
        // loopback exemption for their own CLI.
        let allowip = Arc::new(vec![
            crate::rpc::allowip::IpAllowEntry::parse("10.0.0.0/8").unwrap(),
        ]);
        let handle = spawn_tls_surface(
            cfg,
            ServerConfig::default(),
            auth,
            Methods::new(),
            listener_status.clone(),
            &mut shutdown_rx,
            AdmissionState::new(4, 16),
            None,
            None,
            None,
            allowip,
        )
        .await
        .expect("tls surface");
        let bind_addr: SocketAddr = listener_status
            .rpc_tls()
            .expect("surface reports its bound address")
            .parse()
            .unwrap();

        let mut c = tls_connect(bind_addr, &cert_der)
            .await
            .expect("loopback must complete the handshake");
        // Replies (401 from the auth layer) rather than being dropped.
        probe_http(&mut c).await;

        let _ = shutdown_tx.send(true);
        let _ = handle.stop();
    }
}

#[cfg(test)]
mod startup_handoff_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    struct Loading;
    impl crate::rpc::warmup::WarmupStatus for Loading {
        fn message(&self) -> String {
            "Loading block index...".to_string()
        }
    }

    /// `getblockcount` as Core's framework sends it, credentials `u:p`.
    async fn send_request(stream: &mut TcpStream) {
        let body = r#"{"version":"1.1","method":"getblockcount","params":[],"id":0}"#;
        let head = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dTpw\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
    }

    /// One reply: its lower-cased head and its body.
    async fn read_reply(stream: &mut TcpStream) -> (String, String) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                .await
                .expect("a reply within 5s")
                .expect("a reply, not a reset");
            assert!(n > 0, "the connection was closed without a reply");
            buf.extend_from_slice(&chunk[..n]);
            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            if buf.len() >= end + 4 + len {
                let body = String::from_utf8_lossy(&buf[end + 4..end + 4 + len]).into_owned();
                return (head, body);
            }
        }
    }

    /// A client that has connected to the startup listener when it is stopped
    /// for the hand-off to the full server is answered, not cut off: Core's
    /// functional-test framework polls with a new connection each try and
    /// does not retry a broken pipe. Both a fresh connection and an idle one
    /// that has already been answered get the `-28` for their next request,
    /// with `Connection: close`, and then the server closes them.
    #[tokio::test]
    async fn the_startup_listener_answers_its_connections_after_it_stops() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let handle = serve_plain_listener(
            addr,
            tcp,
            ServerConfig::default(),
            Arc::new(RpcAuth::from_user_pass("u".into(), "p".into())),
            Arc::new(Vec::new()),
            Methods::new(),
            None,
            8,
            AdmissionState::new(4, 16),
            None,
            None,
            Some(crate::rpc::warmup::WarmupLayer::new(Arc::new(Loading))),
            Some(Duration::from_secs(30)),
        )
        .into_handle();

        // Answered once, then idle on keep-alive.
        let mut used = TcpStream::connect(addr).await.unwrap();
        send_request(&mut used).await;
        let (head, body) = read_reply(&mut used).await;
        assert!(body.contains("-28"), "{head}\n{body}");
        assert!(!head.contains("connection: close"), "{head}");
        // Connected, nothing sent yet. One accept loop takes connections off
        // the listen backlog in order, so once a connection made after this
        // one is answered, this one has been accepted too.
        let mut fresh = TcpStream::connect(addr).await.unwrap();
        let mut later = TcpStream::connect(addr).await.unwrap();
        send_request(&mut later).await;
        read_reply(&mut later).await;
        drop(later);

        handle.stop().unwrap();

        // The stop reaches the connections through a task of its own, so
        // `used` may be answered once more without the close first; every
        // answer is `-28`, and one with the close ends it.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            send_request(&mut used).await;
            let (head, body) = read_reply(&mut used).await;
            assert!(body.contains("-28"), "used: {head}\n{body}");
            if head.contains("connection: close") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "used: no close 10 s after the stop"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // From here on the stop is seen, so `fresh` is answered with the
        // close on its first request.
        send_request(&mut fresh).await;
        let (head, body) = read_reply(&mut fresh).await;
        assert!(body.contains("-28"), "fresh: {head}\n{body}");
        assert!(head.contains("connection: close"), "fresh: {head}");
        for (name, stream) in [("fresh", &mut fresh), ("used", &mut used)] {
            let mut rest = [0u8; 16];
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut rest))
                .await
                .expect("closed within 5s")
                .unwrap_or(0);
            assert_eq!(n, 0, "{name}: closed after the reply");
        }
        // The listener itself goes once the accept loop sees the stop.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(addr).await.is_ok() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the listener still accepts 10 s after the stop"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A JSON-RPC 1.1 `getblockcount` reply's result from the full server.
    const FULL_ANSWER: &str = r#""result":7"#;

    /// The startup listener on `tcp`: `-28` for everything.
    fn startup_surface(tcp: tokio::net::TcpListener) -> PlainSurface {
        let addr = tcp.local_addr().unwrap();
        serve_plain_listener(
            addr,
            tcp,
            ServerConfig::default(),
            Arc::new(RpcAuth::from_user_pass("u".into(), "p".into())),
            Arc::new(Vec::new()),
            Methods::new(),
            None,
            8,
            AdmissionState::new(4, 16),
            None,
            None,
            Some(crate::rpc::warmup::WarmupLayer::new(Arc::new(Loading))),
            Some(Duration::from_secs(30)),
        )
    }

    /// The full server on `bind`, answering `getblockcount` with 7.
    async fn full_surface(bind: RpcBind) -> PlainSurface {
        let mut module = RpcModule::new(());
        module
            .register_method("getblockcount", |_params, _ctx, _extensions| {
                Ok::<_, ErrorObjectOwned>(7u64)
            })
            .unwrap();
        spawn_plain_surface(
            bind,
            ServerConfig::default(),
            Arc::new(RpcAuth::from_user_pass("u".into(), "p".into())),
            Arc::new(Vec::new()),
            module.into(),
            None,
            8,
            AdmissionState::new(4, 16),
            None,
            None,
            None,
            Some(Duration::from_secs(30)),
        )
        .await
        .expect("the full server starts")
    }

    /// The loopback binds this host has: IPv4 always, IPv6 where it exists,
    /// as `-rpcbind`'s defaults are.
    async fn loopback_listeners() -> Vec<tokio::net::TcpListener> {
        let mut listeners = vec![tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap()];
        if let Ok(v6) = tokio::net::TcpListener::bind("[::1]:0").await {
            listeners.push(v6);
        }
        listeners
    }

    /// A connection that reaches the port during the hand-off, with nothing
    /// accepting it, waits in the listen queue of the socket the startup
    /// listener hands over, and the full server answers it: it is neither
    /// reset when the startup listener stops nor refused before the full
    /// server binds (#1503). Every bind, IPv4 and IPv6, is handed over.
    #[tokio::test]
    async fn a_connection_queued_at_the_hand_off_is_answered_by_the_full_server() {
        let mut queued = Vec::new();
        let mut binds = Vec::new();
        for tcp in loopback_listeners().await {
            let addr = tcp.local_addr().unwrap();
            let startup = startup_surface(tcp);
            let mut early = TcpStream::connect(addr).await.unwrap();
            send_request(&mut early).await;
            let (head, body) = read_reply(&mut early).await;
            assert!(body.contains("-28"), "{addr}: warmup first: {head}\n{body}");

            let bind = startup.hand_off().await;
            // Nothing accepts now: the connection sits in the listen queue.
            let mut stream = TcpStream::connect(addr)
                .await
                .unwrap_or_else(|e| panic!("{addr}: refused during the hand-off: {e}"));
            send_request(&mut stream).await;
            queued.push((addr, stream));
            binds.push(bind);
        }
        // The node's remaining setup before the full server starts.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut full = Vec::new();
        for bind in binds {
            full.push(full_surface(bind).await);
        }
        for (addr, mut stream) in queued {
            let (head, body) = read_reply(&mut stream).await;
            assert!(body.contains(FULL_ANSWER), "{addr}: {head}\n{body}");
        }
        for surface in full {
            let _ = surface.into_handle().stop();
        }
    }

    /// A client connecting again and again across the hand-off is never
    /// refused, and every connection it makes is answered: `-28` by the
    /// startup listener, then the full server's answer (#1503).
    #[tokio::test]
    async fn connections_across_the_hand_off_are_never_refused() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let startup = startup_surface(tcp);

        let prober = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            let (mut refused, mut warmup, mut full) = (0u32, 0u32, 0u32);
            while full < 5 && tokio::time::Instant::now() < deadline {
                match TcpStream::connect(addr).await {
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => refused += 1,
                    // A reset is the other failure the hand-off must not cause.
                    Err(e) => panic!("connect failed: {e}"),
                    Ok(mut stream) => {
                        send_request(&mut stream).await;
                        let (head, body) = read_reply(&mut stream).await;
                        if body.contains(FULL_ANSWER) {
                            full += 1;
                        } else {
                            assert!(body.contains("-28"), "{head}\n{body}");
                            warmup += 1;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            (refused, warmup, full)
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        let bind = startup.hand_off().await;
        // The node's remaining setup before the full server starts.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let full_server = full_surface(bind).await;

        let (refused, warmup, full) = prober.await.unwrap();
        assert!(warmup > 0, "the startup listener answered first");
        assert_eq!(full, 5, "the full server answered");
        assert_eq!(refused, 0, "a connection was refused during the hand-off");
        let _ = full_server.into_handle().stop();
    }
}
