//! Resolved Esplora handler configuration. Mirrors the `-esplora*`
//! CLI flags from `satd::config`. Populated by the daemon at startup
//! and frozen for the server's lifetime.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct EsploraConfig {
    /// Whether the Esplora HTTP server should run at all. When false
    /// the daemon never spawns the listener.
    pub enabled: bool,
    /// `host:port` to bind. Defaults to `127.0.0.1:3000`.
    pub bind: String,
    /// Optional TLS bind. When `Some`, both `tls_cert_path` and
    /// `tls_key_path` MUST also be `Some`; the server validates this
    /// at construction time. Mirrors the Electrum-server shape so a
    /// single operator mental model covers both surfaces.
    pub tls_bind: Option<String>,
    /// Path to the TLS server certificate (PEM). Read once at server
    /// start and held in memory.
    pub tls_cert_path: Option<PathBuf>,
    /// Path to the TLS server private key (PEM). Read once at
    /// server start and held in memory.
    pub tls_key_path: Option<PathBuf>,
    /// Require mutual TLS on the Esplora TLS listener. Off by default
    /// (backwards-compatible with public-Esplora deployments). When
    /// `true`, both `tls_bind` and `mtls_client_ca` MUST be set; the
    /// server refuses any client without a cert validly signed by the
    /// configured CA. Strictly additive — the existing `auth` layer
    /// (None / Cookie / UserPass) keeps running on top of the mTLS
    /// handshake. Operators who want "mTLS is the only auth" set
    /// `auth = EsploraAuth::None`.
    pub mtls_enabled: bool,
    /// PEM CA bundle used to verify client certificates when
    /// `mtls_enabled` is `true`.
    pub mtls_client_ca: Option<PathBuf>,
    /// Optional allowlist of accepted client-cert subject identities
    /// (CN / DNS-SAN, case-insensitive). Empty means "any CA-signed
    /// cert is accepted"; non-empty narrows further.
    pub mtls_client_allow: Vec<String>,
    /// URL prefix to mount the API under. Defaults to `/`. Set to
    /// `/api` for `blockstream.info`-style deployments.
    pub prefix: String,
    /// Allowed CORS origins. Empty = no CORS (browser cross-origin
    /// requests will fail). Use `["*"]` to allow any origin.
    pub cors_origins: Vec<String>,
    /// Per-request handler-side timeout. Includes time to assemble
    /// the response body but excludes long-running streaming blocks
    /// (which apply their own bounded read).
    pub request_timeout: Duration,
    /// Hard cap on concurrent in-flight requests. Excess are queued
    /// briefly then 503'd. 0 disables the limit (not recommended in
    /// production).
    pub max_concurrency: usize,
    /// Hard cap on simultaneously-open SSE streams. Each open stream
    /// holds a permit for the lifetime of the socket; the next
    /// connection past the cap is rejected with 503. `0` disables.
    /// Separate from `max_concurrency` because tower's
    /// `ConcurrencyLimitLayer` only bounds request handling until the
    /// `Sse` response is constructed — long-lived streaming bodies
    /// outlive that permit (review M2).
    pub max_sse_conns: usize,
    /// Authentication scheme. Default `None` matches public-Esplora
    /// deployments; operators on a flat LAN flip to `Cookie`.
    pub auth: EsploraAuth,
    /// Unified-auth bearer-token store, `Some` only when `-esploraauthbearer`
    /// is set (which requires `authfile`). When present, the Esplora surface
    /// additionally accepts `Authorization: Bearer <token>` for tokens holding
    /// the `esplora:read` capability, on top of (or instead of) the legacy
    /// `auth` credential. `None` is today's behavior.
    pub auth_bearer: Option<Arc<satd_auth::TokenStore>>,
    /// Most transactions a script's history may hold for the address
    /// stats (`GET /address/:addr`, `GET /scripthash/:hash`) and the UTXO
    /// list (`.../utxo`) to be served: both cost reads in proportion to
    /// the whole history. Above it they answer 400 `Too many history
    /// entries`, after reading at most `cap + 1` transactions' rows. The
    /// paged `/txs` routes read one page and are not capped. Defaults to
    /// [`node_index::DEFAULT_MAX_HISTORY_ENTRIES`], the Electrum cap.
    pub max_history_entries: usize,
    /// `-esploraproxyprotocol`: read a PROXY protocol header (v1 or v2) at
    /// the start of every connection on both listeners, before TLS, and key
    /// the per-client limits on the client it names. Only a loopback peer
    /// may connect; one that sends no valid header within
    /// [`node::proxy_protocol::HEADER_TIMEOUT`] is closed.
    pub proxy_protocol: bool,
    /// `-esploraratelimit`: requests a second one client key may send, with
    /// [`RATE_BURST_SECS`] seconds' worth at once. Past it: 429 with
    /// `Retry-After`. Local clients (loopback, not through a PROXY
    /// listener) are exempt. `0` disables.
    pub rate_limit: u32,
    /// `-esploramaxinflightperclient`: requests one client key may have in
    /// flight at once. Past it: 429. Local clients are exempt. `0` disables.
    pub max_inflight_per_client: usize,
    /// `-esploramaxsseperclient`: SSE streams one client key may hold open.
    /// Past it: 429. Local clients are exempt. `0` disables.
    pub max_sse_per_client: usize,
    /// `-esploraproxyauth`: the auth the `-esploraproxybind` listeners
    /// apply. [`ProxyBindAuth::Inherit`] (the default) is `auth` and
    /// `auth_bearer`, as on the other listeners; [`ProxyBindAuth::None`]
    /// serves those listeners without credentials.
    pub proxy_bind_auth: ProxyBindAuth,
    /// `-esploraratelimit` on the `-esploraproxybind` listeners: the
    /// explicit value, else [`DEFAULT_PROXY_RATE_LIMIT`].
    pub proxy_bind_rate_limit: u32,
    /// `-esploramaxinflightperclient` on the `-esploraproxybind` listeners:
    /// the explicit value, else [`DEFAULT_PROXY_MAX_INFLIGHT_PER_CLIENT`].
    pub proxy_bind_max_inflight_per_client: usize,
    /// `-esploramaxsseperclient` on the `-esploraproxybind` listeners: the
    /// explicit value, else [`DEFAULT_PROXY_MAX_SSE_PER_CLIENT`].
    pub proxy_bind_max_sse_per_client: usize,
    /// The broadcast limit `POST /tx` shares with Electrum
    /// (`-broadcastratelimit`, `-broadcastratelimittotal`). `None` disables.
    pub broadcast_limiter: Option<Arc<node::client_limits::BroadcastLimiter>>,
}

/// `-esploraratelimit`'s default with `-esploraproxyprotocol=1`: requests a
/// second per client key. A browser page or a wallet scan sends a few
/// hundred requests at once; the bucket holds [`RATE_BURST_SECS`] seconds'
/// worth (1,000). `0` (the default without PROXY protocol) turns it off.
pub const DEFAULT_PROXY_RATE_LIMIT: u32 = 50;
/// How many seconds' worth of `-esploraratelimit` a client may send at once.
pub const RATE_BURST_SECS: u32 = 20;
/// `-esploramaxinflightperclient`'s default with `-esploraproxyprotocol=1`.
/// A browser opens six connections to a host and a wallet library runs a
/// handful of requests in parallel, so 16 leaves room for both. `0` (the
/// default without PROXY protocol) turns it off.
pub const DEFAULT_PROXY_MAX_INFLIGHT_PER_CLIENT: usize = 16;
/// `-esploramaxsseperclient`'s default with `-esploraproxyprotocol=1`: a
/// page watching the tip and a few addresses. `0` (the default without
/// PROXY protocol) turns it off.
pub const DEFAULT_PROXY_MAX_SSE_PER_CLIENT: usize = 8;

impl Default for EsploraConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "127.0.0.1:3000".to_string(),
            tls_bind: None,
            tls_cert_path: None,
            tls_key_path: None,
            mtls_enabled: false,
            mtls_client_ca: None,
            mtls_client_allow: Vec::new(),
            prefix: "/".to_string(),
            cors_origins: Vec::new(),
            request_timeout: Duration::from_secs(30),
            max_concurrency: 256,
            // SSE streams are inherently long-lived. The default cap
            // (256) matches `max_concurrency` so a default-config
            // operator can't accidentally accumulate more open SSE
            // sockets than they sized their non-streaming endpoints
            // for. Bump explicitly via --esplorasseconns.
            max_sse_conns: 256,
            auth: EsploraAuth::None,
            auth_bearer: None,
            max_history_entries: node_index::DEFAULT_MAX_HISTORY_ENTRIES,
            proxy_protocol: false,
            rate_limit: 0,
            max_inflight_per_client: 0,
            max_sse_per_client: 0,
            proxy_bind_auth: ProxyBindAuth::Inherit,
            proxy_bind_rate_limit: DEFAULT_PROXY_RATE_LIMIT,
            proxy_bind_max_inflight_per_client: DEFAULT_PROXY_MAX_INFLIGHT_PER_CLIENT,
            proxy_bind_max_sse_per_client: DEFAULT_PROXY_MAX_SSE_PER_CLIENT,
            broadcast_limiter: None,
        }
    }
}

/// `-esploraproxyauth`: the auth on the `-esploraproxybind` listeners.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProxyBindAuth {
    /// The server's auth (`-esploraauth`, `-esploraauthbearer`), as on the
    /// other listeners.
    #[default]
    Inherit,
    /// No credentials: for a wallet behind an onion service, which sends
    /// none. The other listeners keep the server's auth.
    None,
}

impl std::str::FromStr for ProxyBindAuth {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "inherit" => Ok(Self::Inherit),
            "none" => Ok(Self::None),
            other => Err(format!("expected inherit or none, got {other:?}")),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EsploraAuth {
    /// Wide-open. Default for public-Esplora deployments.
    #[default]
    None,
    /// Shared `__cookie__:<hex-token>` file. Same shape as the
    /// JSON-RPC cookie; `path` defaults to the same `.cookie` file the
    /// JSON-RPC server writes so a single credential covers both.
    Cookie { path: PathBuf },
    /// Static user/pass Basic Auth.
    UserPass { username: String, password: String },
}

impl EsploraAuth {
    pub fn is_enabled(&self) -> bool {
        !matches!(self, EsploraAuth::None)
    }
}
