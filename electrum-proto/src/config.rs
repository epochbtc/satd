//! Resolved Electrum-server configuration. Mirrors the `--electrum*`
//! CLI flags from `satd::config`. Populated by the daemon at startup
//! and frozen for the server's lifetime.
//!
//! Transport-related fields (`bind`, `tls_*`, `max_conns`,
//! `request_timeout`) land in PR-3 / PR-5 along with the actual
//! listener. Static-data fields used by handlers (banner,
//! per-method limits) are defined here so PR-2 can wire them through.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Defaults align with `romanz/electrs` where possible:
/// - `MAX_HISTORY_ENTRIES`: cap on the transactions in a scripthash's
///   history that `blockchain.scripthash.get_history`, `get_balance`,
///   `listunspent` and `subscribe` will serve, so a pathological
///   scripthash doesn't OOM the server; above it they answer
///   `history too large` (code 2) after reading at most `cap + 1`
///   transactions' rows. Same value as
///   [`node_index::DEFAULT_MAX_HISTORY_ENTRIES`], which the
///   subscription notifier applies.
/// - `MAX_HEADERS_PER_REQUEST`: max headers `blockchain.block.headers`
///   will return in a single call. electrs uses 2016 (one retarget
///   period).
pub const MAX_HISTORY_ENTRIES: usize = node_index::DEFAULT_MAX_HISTORY_ENTRIES;
pub const MAX_HEADERS_PER_REQUEST: u32 = 2016;
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
/// How long a connection may go without sending a request before it is
/// closed: ElectrumX's `SESSION_TIMEOUT` default.
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;
pub const DEFAULT_MAX_CONNS: usize = 64;
/// Connections one IPv4 address or IPv6 /64 may hold at once: Fulcrum's
/// `max_clients_per_ip` default.
pub const DEFAULT_MAX_CONNS_PER_IP: usize = 12;
/// Per-connection scripthash subscription cap. A desktop wallet
/// subscribes, on one connection, to every address it has ever used plus
/// the gap-limit window on both chains, for every wallet it has open, so a
/// wallet with a few hundred transactions of history, or a few accounts
/// open together, passes 1000 (the old default, which made such a sync
/// fail partway, #1121). 10,000 covers a large single-user wallet.
///
/// One subscription costs about 4.6 KB (the registry's broadcast channel
/// and status entry, this connection's forwarding task and map entry) and
/// a history read on every block, so a connection at this cap holds about
/// 46 MB. The server-wide registry
/// ([`node_index::config::DEFAULT_MAX_SUBSCRIPTIONS`]) is sized to five
/// connections at this cap; the two defaults move together.
pub const DEFAULT_MAX_SUBS_PER_CONN: usize = 10_000;
/// Max requests in a single JSON-RPC batch. Real wallets batch far more
/// than a handful at scan time, and a refused batch is dropped whole with a
/// single error. Sparrow pages its batches at 100 requests, and its
/// `blockchain.transaction.get_merkle` batches at 250, so a cap below 250
/// fails transaction verification for a wallet with more than that many
/// confirmed transactions. 345 is Fulcrum's `max_batch` default: it clears
/// Sparrow's largest page and still bounds the work one line can schedule.
pub const DEFAULT_MAX_BATCH_REQUESTS: usize = 345;
/// Most bytes a batch reply may hold. The batch's answers are serialized
/// one at a time, and once their total passes this the server stops
/// dispatching and answers the batch with one `response too large` error,
/// as ElectrumX answers a reply over its `MAX_SEND`. Without it one line
/// of 345 `blockchain.transaction.get` calls for a multi-megabyte
/// transaction made the server build gigabytes of hex.
///
/// 16 MiB clears the largest pages a wallet sends with room to spare: a
/// `blockchain.transaction.get_merkle` answer is about 1 KB (a dozen
/// 32-byte hashes in hex), so Sparrow's page of 250 is about 250 KB; a
/// page of 100 history or transaction answers for an ordinary wallet is
/// well under 1 MB, which is ElectrumX's default `MAX_SEND`. It also
/// clears twice over a batch carrying the hex of one transaction of the
/// largest possible size (4 MB, 8 MB in hex). A connection then holds at
/// most this much plus the one answer that crossed it.
pub const DEFAULT_MAX_REPLY_BYTES: usize = 16 * 1024 * 1024;
/// Max txs in a single `blockchain.transaction.broadcast_package`
/// call. electrs accepts up to ~25 (matching Bitcoin Core's
/// `MAX_PACKAGE_COUNT`).
pub const DEFAULT_MAX_BROADCAST_PACKAGE_TXS: usize = 25;
/// Default TTL for the `mempool.get_fee_histogram` cache. electrs
/// uses 10 seconds. Wallets that poll this every 10s naturally
/// see one rebuild per poll cycle.
pub const DEFAULT_FEE_HISTOGRAM_TTL_SECS: u64 = 10;
/// `-electrumratelimit`'s default with `-electrumproxyprotocol=1`: requests
/// a second one client key may send, each request in a batch counted. A
/// wallet's first sync sends a few thousand requests; the bucket holds
/// [`RATE_BURST_SECS`] seconds' worth (2,000), so a sync of that size runs
/// at full speed and one larger is held to 100 a second. `0` (the default
/// without PROXY protocol) turns it off.
pub const DEFAULT_PROXY_RATE_LIMIT: u32 = 100;
/// How many seconds' worth of `-electrumratelimit` a client may send at once.
pub const RATE_BURST_SECS: u32 = 20;
/// `-electrummaxsubsperclient`'s default with `-electrumproxyprotocol=1`:
/// scripthash subscriptions one client key may hold across all its
/// connections. One connection's cap (`-electrummaxsubsperconn`), so one
/// large wallet still loads, but a client opening more connections gets no
/// more of the server-wide registry (`-addrindexsubscriptions`). `0` (the
/// default without PROXY protocol) turns it off.
pub const DEFAULT_PROXY_MAX_SUBS_PER_CLIENT: usize = DEFAULT_MAX_SUBS_PER_CONN;

/// Configuration available to method handlers + transport.
///
/// PR-5 adds the TLS fields. This struct is intentionally
/// `Clone`-cheap so per-connection state can hold a snapshot without
/// reaching back through an `Arc`.
#[derive(Debug, Clone)]
pub struct ElectrumConfig {
    /// `host:port` to bind the plain-TCP listener. Defaults to loopback on
    /// the standard Electrum plain-TCP port (50001). `None` opens no plain
    /// listener: the daemon leaves it out when `-electrumproxybind` is given
    /// without `-electrumbind`, so only the PROXY listeners (and the TLS
    /// one, if any) are open.
    pub bind: Option<SocketAddr>,
    /// Server name reported by `server.version` and
    /// `server.features.server_version`. `None` reports
    /// `satd-electrs-electrumx-compatible/<version>`.
    /// Configurable because Cake Wallet gates its silent-payment probe on the
    /// substring `electrs` appearing here; see the Electrum manual chapter.
    pub server_name: Option<String>,
    /// Optional TLS bind. When `Some`, both `tls_cert_path` and
    /// `tls_key_path` MUST also be `Some`; the server validates this
    /// at construction time.
    pub tls_bind: Option<SocketAddr>,
    /// Path to the TLS server certificate (PEM). Read once at server
    /// start and held in memory.
    pub tls_cert_path: Option<PathBuf>,
    /// Path to the TLS server private key (PEM). Read once at
    /// server start and held in memory.
    pub tls_key_path: Option<PathBuf>,
    /// Whether to require mutual TLS on the TLS listener. Only
    /// meaningful when `tls_bind` is set. When `true`, `mtls_client_ca`
    /// MUST also be `Some` and the handshake will refuse any client
    /// that does not present a cert validly signed by the supplied CA.
    /// mTLS is strictly additive: Electrum has no application auth
    /// today, so when this is enabled the handshake is the only gate.
    pub mtls_enabled: bool,
    /// Path to the PEM CA bundle used to verify client certificates
    /// when `mtls_enabled` is `true`. Loaded once at server start; the
    /// trust anchor set is held in memory.
    pub mtls_client_ca: Option<PathBuf>,
    /// Optional allowlist of accepted client-cert subject identities
    /// (CN and DNS-SAN values, case-insensitive). Empty = no further
    /// filter beyond the CA. Operators who want a narrow set of
    /// principals supply `--electrummtlsclientallow=alice,bob`.
    pub mtls_client_allow: Vec<String>,
    /// Banner string returned by `server.banner`. `None` falls back to
    /// a default constructed at server start (`format!("powered by
    /// satd {}", version)`).
    pub banner: Option<String>,
    /// Donation address returned by `server.donation_address`. Empty
    /// string is the documented "no donations" sentinel.
    pub donation_address: String,
    /// Most transactions a scripthash's history may hold for
    /// `get_history`, `get_balance`, `listunspent` and `subscribe` to be
    /// served; above it they error with `history_too_large`.
    pub max_history_entries: usize,
    /// Max headers per `blockchain.block.headers` response.
    pub max_headers_per_request: u32,
    /// Hard cap on simultaneously-open connections. Excess
    /// connections are accepted then immediately closed with a
    /// `subscription_cap`-style JSON-RPC error so the client knows
    /// to retry — same shape `romanz/electrs` uses.
    pub max_conns: usize,
    /// Most connections one IPv4 address or IPv6 /64 may hold at once, over
    /// the plain and TLS listeners together, as Fulcrum's
    /// `max_clients_per_ip` (which counts single addresses; IPv6 is grouped
    /// by /64 here, as ElectrumX groups sessions by subnet). A
    /// connection past it is closed at accept and takes no `max_conns`
    /// slot. Loopback is exempt (Fulcrum's default exclusion), since onion
    /// clients all arrive from the local Tor daemon. `0` disables it.
    pub max_conns_per_ip: usize,
    /// Per-connection scripthash subscription cap (PR-4 enforces).
    pub max_subs_per_conn: usize,
    /// Wall-clock timeout per inbound request. The request runs on the
    /// blocking pool; past the timeout the client gets an error and the
    /// connection is closed. The handler's work cannot be interrupted, so
    /// the connection keeps its slot (`max_conns`) until that work ends
    /// (review-round-1 M2).
    pub request_timeout: Duration,
    /// How long a connection may go without completing a request line
    /// before the server closes it, as ElectrumX's `SESSION_TIMEOUT`. A
    /// subscription notification sent to the client does not count, nor does
    /// part of a line, so neither a silent client nor one that trickles bytes
    /// keeps its `max_conns` slot. `None` leaves idle connections open.
    pub idle_timeout: Option<Duration>,
    /// Max requests in a single JSON-RPC batch. Excess batches are
    /// rejected with `bad_request` (review-round-1 M5).
    pub max_batch_requests: usize,
    /// Most bytes one batch reply may hold. A batch whose answers pass it
    /// stops being dispatched and is answered with one
    /// `response too large` error instead (#1413).
    pub max_reply_bytes: usize,
    /// Max txs in a single `blockchain.transaction.broadcast_package`
    /// call. Excess packages are rejected (review-round-1 M5).
    pub max_broadcast_package_txs: usize,
    /// TTL for the `mempool.get_fee_histogram` cache (review-round-1
    /// M5). The first call after expiry rebuilds; subsequent calls
    /// within the window return the cached JSON.
    pub fee_histogram_ttl: Duration,
    /// `-electrumproxyprotocol`: read a PROXY protocol header (v1 or v2)
    /// at the start of every connection on both listeners, before TLS, and
    /// key the per-client limits on the client it names. Only a loopback
    /// peer may connect; one that sends no valid header within
    /// [`node::proxy_protocol::HEADER_TIMEOUT`] is closed. With it on,
    /// `max_conns_per_ip` counts the header's client and nothing is exempt.
    pub proxy_protocol: bool,
    /// `-electrumratelimit`: requests a second one client key may send
    /// (each request in a batch counted), with [`RATE_BURST_SECS`] seconds'
    /// worth at once. A request past it is answered with an error and not
    /// run. Local clients (loopback, not through a PROXY listener) are
    /// exempt. `0` disables.
    pub rate_limit: u32,
    /// `-electrummaxsubsperclient`: scripthash subscriptions one client key
    /// may hold across its connections. Local clients are exempt. `0`
    /// disables.
    pub max_subs_per_client: usize,
    /// `-electrumproxybind`: extra plain-TCP listeners that require a PROXY
    /// protocol header on every connection, whatever `proxy_protocol` says,
    /// with the same rules (loopback peers only, the header within
    /// [`node::proxy_protocol::HEADER_TIMEOUT`], `max_conns_per_ip` counting
    /// the header's client). The other listeners are unchanged by them.
    pub proxy_binds: Vec<SocketAddr>,
    /// `-electrumratelimit` on the `proxy_binds` listeners: the explicit
    /// value, else [`DEFAULT_PROXY_RATE_LIMIT`].
    pub proxy_bind_rate_limit: u32,
    /// `-electrummaxsubsperclient` on the `proxy_binds` listeners: the
    /// explicit value, else [`DEFAULT_PROXY_MAX_SUBS_PER_CLIENT`].
    pub proxy_bind_max_subs_per_client: usize,
    /// The broadcast limit Electrum shares with Esplora
    /// (`-broadcastratelimit`, `-broadcastratelimittotal`). `None` disables.
    pub broadcast_limiter: Option<std::sync::Arc<node::client_limits::BroadcastLimiter>>,
}

impl Default for ElectrumConfig {
    fn default() -> Self {
        Self {
            bind: Some("127.0.0.1:50001".parse().unwrap()),
            tls_bind: None,
            tls_cert_path: None,
            tls_key_path: None,
            mtls_enabled: false,
            mtls_client_ca: None,
            mtls_client_allow: Vec::new(),
            banner: None,
            server_name: None,
            donation_address: String::new(),
            max_history_entries: MAX_HISTORY_ENTRIES,
            max_headers_per_request: MAX_HEADERS_PER_REQUEST,
            max_conns: DEFAULT_MAX_CONNS,
            max_conns_per_ip: DEFAULT_MAX_CONNS_PER_IP,
            max_subs_per_conn: DEFAULT_MAX_SUBS_PER_CONN,
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
            idle_timeout: Some(Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS)),
            max_batch_requests: DEFAULT_MAX_BATCH_REQUESTS,
            max_reply_bytes: DEFAULT_MAX_REPLY_BYTES,
            max_broadcast_package_txs: DEFAULT_MAX_BROADCAST_PACKAGE_TXS,
            fee_histogram_ttl: Duration::from_secs(DEFAULT_FEE_HISTOGRAM_TTL_SECS),
            proxy_protocol: false,
            rate_limit: 0,
            max_subs_per_client: 0,
            proxy_binds: Vec::new(),
            proxy_bind_rate_limit: DEFAULT_PROXY_RATE_LIMIT,
            proxy_bind_max_subs_per_client: DEFAULT_PROXY_MAX_SUBS_PER_CLIENT,
            broadcast_limiter: None,
        }
    }
}

/// How many connections, each holding `max_subs_per_conn` scripthash
/// subscriptions, fill a server-wide registry of `registry_cap`
/// scripthashes (`--addrindexsubscriptions`), when that takes fewer than
/// `max_conns` connections. Past that point every other client's subscribe
/// is refused, though connection slots are still free. `None` when only
/// all `max_conns` connections together can fill it (or no subscription is
/// allowed at all), so the per-connection cap or the connection cap binds
/// first.
pub fn connections_to_fill_registry(
    max_subs_per_conn: usize,
    max_conns: usize,
    registry_cap: usize,
) -> Option<usize> {
    if max_subs_per_conn == 0 {
        return None;
    }
    let n = registry_cap.div_ceil(max_subs_per_conn);
    (n < max_conns).then_some(n)
}

#[cfg(test)]
mod electrumbounds_tests {
    use super::*;

    /// The two defaults move together (#1121): five connections at the
    /// per-connection cap of 10,000 fit in the registry of 50,000. Ten
    /// filled it when the caps were 1,000 and 10,000.
    #[test]
    fn the_defaults_fit_five_connections_at_their_cap_in_the_registry() {
        assert_eq!(DEFAULT_MAX_SUBS_PER_CONN, 10_000);
        assert_eq!(node_index::config::DEFAULT_MAX_SUBSCRIPTIONS, 50_000);
        assert_eq!(
            connections_to_fill_registry(
                DEFAULT_MAX_SUBS_PER_CONN,
                DEFAULT_MAX_CONNS,
                node_index::config::DEFAULT_MAX_SUBSCRIPTIONS,
            ),
            Some(5)
        );
    }

    #[test]
    fn a_registry_sized_for_every_connection_is_never_filled_first() {
        assert_eq!(connections_to_fill_registry(1_000, 64, 64_000), None);
        assert_eq!(connections_to_fill_registry(1_000, 64, 63_001), None);
        assert_eq!(connections_to_fill_registry(1_000, 64, 63_000), Some(63));
        assert_eq!(connections_to_fill_registry(1_000, 64, 1), Some(1));
        assert_eq!(connections_to_fill_registry(0, 64, 10_000), None);
    }
}
