//! Build the axum `Router` for the Esplora server. Wires handler
//! routes + middleware (CORS, timeout, concurrency limit, optional
//! auth).
//!
//! All endpoints from later PRs (block, tx, address, mempool,
//! outspend, fee, root) plug into this router — keep the structure
//! flat so adding routes is a single `route(...)` line.

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use tower::limit::ConcurrencyLimitLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::auth::AuthExpectation;
use crate::config::EsploraConfig;
use crate::handlers::{address, block, chain, mempool, outspend, sse, tx};
use crate::state::EsploraState;

#[derive(Debug, thiserror::Error)]
pub enum RouterBuildError {
    #[error("esplora auth init failed: {0}")]
    Auth(String),
    #[error("esplora cors: invalid origin {origin:?}: {detail}")]
    InvalidCors { origin: String, detail: String },
    #[error("esplora prefix must start with '/' (got {0:?})")]
    InvalidPrefix(String),
}

/// `-esplorarequesttimeout`: a request still unanswered after `timeout` is
/// answered `503` with a plain-text body naming the timeout, as every other
/// Esplora error names its cause. tower-http's `TimeoutLayer` answered with
/// an empty body, so a client could not tell a request that ran too long (an
/// address with a large history, say) from a server that was down.
///
/// The timer is checked before the request, as `TimeoutLayer` checks it, so
/// the status and the timing are unchanged; only the body is new. Dropping
/// the request's future does not stop work already on the blocking pool
/// (see [`crate::blocking`]).
async fn request_timeout(
    axum::extract::State(timeout): axum::extract::State<std::time::Duration>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;

    let path = req.uri().path().to_owned();
    tokio::select! {
        biased;
        () = tokio::time::sleep(timeout) => {
            static TIMEOUTS: node::warn_budget::WarnBudget =
                node::warn_budget::WarnBudget::new(5, std::time::Duration::from_secs(60));
            if let Some(suppressed) = TIMEOUTS.tick() {
                tracing::warn!(
                    target: "esplora::error",
                    path = %path,
                    timeout_secs = timeout.as_secs(),
                    suppressed,
                    "esplora request timed out",
                );
            }
            (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                format!("Request timed out after {timeout:?}"),
            )
                .into_response()
        }
        resp = next.run(req) => resp,
    }
}

/// Construct the `Router` with all routes mounted under the configured
/// prefix. Returns `Err` if auth or CORS / prefix configuration is
/// invalid — callers (the daemon) MUST treat this as a hard startup
/// error rather than running an unauthenticated listener (review H1).
pub fn build_router(state: EsploraState) -> Result<Router, RouterBuildError> {
    Ok(build_routers(state)?.main)
}

/// The routers for the Esplora listeners: `main` for the plain and TLS
/// listeners, `proxy` for the `-esploraproxybind` listeners.
///
/// Both serve the same routes through the same server-wide caps (the
/// concurrency limit, the body budget, the SSE and work permits), and both
/// carry the server's CORS and prefix. They differ in two things only: the
/// `proxy` router's auth is `-esploraproxyauth` (the server's, or none),
/// and its per-client limits take their PROXY-on defaults. Where those
/// limits come to the same values as `main`'s, one set of counters serves
/// both.
#[derive(Clone)]
pub struct EsploraRouters {
    pub main: Router,
    pub proxy: Router,
}

/// Build [`EsploraRouters`]; see [`build_router`] for the errors.
pub fn build_routers(state: EsploraState) -> Result<EsploraRouters, RouterBuildError> {
    let cfg = state.config.clone();

    // Build the route table first; auth, CORS, and prefix nesting are
    // applied around it. Routes that read the chain go through
    // `stamp_chain_tip` (see `crate::chain_tip`), which pins each request to
    // a block; those in `asof_routes` also take `?asof=<blockhash>`. The
    // mempool, fee, broadcast and streaming routes are not pinned, and refuse
    // `?asof=`.
    let pinned = |asof| {
        axum::middleware::from_fn_with_state(
            crate::chain_tip::PinnedRoutes {
                state: state.clone(),
                asof,
            },
            crate::chain_tip::stamp_chain_tip,
        )
    };
    let asof_routes = Router::new()
        .route("/tx/{txid}/status", get(tx::tx_status))
        .route("/tx/{txid}/outspend/{vout}", get(outspend::tx_outspend))
        .route("/tx/{txid}/outspends", get(outspend::tx_outspends))
        // The same answer for up to 50 txids, as rbitcoin's Esplora serves it.
        .route("/txs/outspends", get(outspend::txs_outspends))
        // Address-string family (Esplora plan PR 5).
        .route("/address/{addr}", get(address::address_info))
        .route("/address/{addr}/txs", get(address::address_txs_combined))
        .route("/address/{addr}/txs/chain", get(address::address_txs_chain))
        .route(
            "/address/{addr}/txs/chain/{last_seen_txid}",
            get(address::address_txs_chain_paged),
        )
        // Compact history rows, as rbitcoin's Esplora serves them.
        .route(
            "/address/{addr}/txs/summary",
            get(address::address_txs_summary),
        )
        .route(
            "/address/{addr}/txs/summary/{last_seen_txid}",
            get(address::address_txs_summary_paged),
        )
        .route("/address/{addr}/utxo", get(address::address_utxo))
        // Scripthash family — parallel set; same handlers branched on
        // a different parser.
        .route("/scripthash/{hash}", get(address::scripthash_info))
        .route(
            "/scripthash/{hash}/txs",
            get(address::scripthash_txs_combined),
        )
        .route(
            "/scripthash/{hash}/txs/chain",
            get(address::scripthash_txs_chain),
        )
        .route(
            "/scripthash/{hash}/txs/chain/{last_seen_txid}",
            get(address::scripthash_txs_chain_paged),
        )
        .route(
            "/scripthash/{hash}/txs/summary",
            get(address::scripthash_txs_summary),
        )
        .route(
            "/scripthash/{hash}/txs/summary/{last_seen_txid}",
            get(address::scripthash_txs_summary_paged),
        )
        .route("/scripthash/{hash}/utxo", get(address::scripthash_utxo))
        .layer(pinned(crate::chain_tip::AsOf::Accepted));

    let chain_routes = Router::new()
        .route("/", get(mempool::root))
        .route("/blocks/tip/hash", get(chain::tip_hash))
        .route("/blocks/tip/height", get(chain::tip_height))
        .route("/blocks", get(chain::blocks_recent))
        .route("/blocks/{start_height}", get(chain::blocks_at_or_below))
        .route("/block-height/{height}", get(chain::block_height))
        .route("/block/{hash}", get(block::block_detail))
        .route("/block/{hash}/header", get(block::block_header))
        .route("/block/{hash}/raw", get(block::block_raw))
        .route("/block/{hash}/status", get(block::block_status))
        .route("/block/{hash}/txs", get(block::block_txs))
        // A static segment, so it wins over `/txs/{start_index}`.
        .route("/block/{hash}/txs/summary", get(block::block_txs_summary))
        .route(
            "/block/{hash}/txs/{start_index}",
            get(block::block_txs_page),
        )
        .route(
            "/block/{hash}/txid/{index}",
            get(block::block_txid_at_index),
        )
        .route("/block/{hash}/txids", get(block::block_txids))
        .route("/tx/{txid}", get(tx::tx_detail))
        .route("/tx/{txid}/hex", get(tx::tx_hex))
        .route("/tx/{txid}/raw", get(tx::tx_raw))
        // Merkle-proof endpoints (Esplora plan PR 6).
        .route("/tx/{txid}/merkle-proof", get(outspend::tx_merkle_proof))
        .route(
            "/tx/{txid}/merkleblock-proof",
            get(outspend::tx_merkleblock_proof),
        )
        .layer(pinned(crate::chain_tip::AsOf::Refused));

    let routes = Router::new()
        // Body cap for broadcast (see `MAX_REQUEST_BODY`). The body has
        // already been read, to the same cap, by `read_body_first`.
        .route(
            "/tx",
            post(tx::tx_broadcast).layer(DefaultBodyLimit::max(
                crate::body_deadline::MAX_REQUEST_BODY,
            )),
        )
        .route(
            "/address/{addr}/txs/mempool",
            get(address::address_txs_mempool),
        )
        .route(
            "/scripthash/{hash}/txs/mempool",
            get(address::scripthash_txs_mempool),
        )
        // Mempool / fee (Esplora plan PR 7).
        .route("/mempool", get(mempool::mempool_summary))
        .route("/mempool/txids", get(mempool::mempool_txids))
        .route("/mempool/recent", get(mempool::mempool_recent))
        .route("/fee-estimates", get(mempool::fee_estimates))
        // Server-Sent Events live updates (Esplora plan PR 9).
        .route("/blocks/sse", get(sse::blocks_sse))
        .route("/address/{addr}/sse", get(sse::address_sse))
        .route("/scripthash/{hash}/sse", get(sse::scripthash_sse))
        .layer(axum::middleware::from_fn(crate::chain_tip::refuse_asof))
        .merge(asof_routes)
        .merge(chain_routes)
        .with_state(state);

    // Outermost to innermost: CORS, the per-client limits, auth, the body read, the concurrency
    // limit, the timeout, then the routes. Auth runs before anything reads a
    // body, and the body is read before the request takes a concurrency
    // slot (see `crate::body_deadline`), so a client that trickles a body
    // holds none of the slots every other request needs (#1433).
    let routes =
        routes
            .layer(TraceLayer::new_for_http())
            .layer(axum::middleware::from_fn_with_state(
                cfg.request_timeout,
                request_timeout,
            ));

    let routes = if cfg.max_concurrency > 0 {
        routes.layer(ConcurrencyLimitLayer::new(node::http_serve::clamp_cap(
            cfg.max_concurrency,
        )))
    } else {
        routes
    };

    let routes = routes.layer(axum::middleware::from_fn_with_state(
        Arc::new(crate::body_deadline::BodyBudget::new(
            cfg.max_concurrency,
            cfg.request_timeout,
        )),
        crate::body_deadline::read_body_first,
    ));

    // Auth is active when either the legacy operator credential (cookie /
    // userpass) is configured OR bearer tokens are enabled (`-esploraauthbearer`).
    let expected = AuthExpectation::build(&cfg.auth, cfg.auth_bearer.clone())
        .map_err(RouterBuildError::Auth)?;
    let expected = expected.is_enabled().then(|| Arc::new(expected));
    let main_limits = Arc::new(crate::client_limits::ClientLimits::from_config(&cfg));
    let proxy_limits = if cfg.proxy_bind_rate_limit == cfg.rate_limit
        && cfg.proxy_bind_max_inflight_per_client == cfg.max_inflight_per_client
        && cfg.proxy_bind_max_sse_per_client == cfg.max_sse_per_client
    {
        Arc::clone(&main_limits)
    } else {
        Arc::new(crate::client_limits::ClientLimits::for_proxy_binds(&cfg))
    };
    let proxy_auth = match cfg.proxy_bind_auth {
        crate::config::ProxyBindAuth::Inherit => expected.clone(),
        crate::config::ProxyBindAuth::None => None,
    };
    // The routes and the layers above are cloned into both routers, and a
    // clone shares its layers' state, so the server-wide caps hold over
    // both, as they do over the plain and TLS listeners.
    Ok(EsploraRouters {
        main: wrap_listener(routes.clone(), &cfg, expected, main_limits)?,
        proxy: wrap_listener(routes, &cfg, proxy_auth, proxy_limits)?,
    })
}

/// Apply one listener kind's auth and per-client limits around `routes`,
/// then the server's CORS and prefix.
fn wrap_listener(
    routes: Router,
    cfg: &EsploraConfig,
    expected: Option<Arc<AuthExpectation>>,
    client_limits: Arc<crate::client_limits::ClientLimits>,
) -> Result<Router, RouterBuildError> {
    let routes = match expected {
        Some(expected) => routes.layer(axum::middleware::from_fn_with_state(
            expected,
            crate::auth::require_auth,
        )),
        None => routes,
    };

    // Per-client limits, outside auth (so a client guessing credentials is
    // rate limited too) and inside CORS (so a browser can read the 429).
    let routes = if client_limits.is_active() {
        routes.layer(axum::middleware::from_fn_with_state(
            client_limits,
            crate::client_limits::enforce,
        ))
    } else {
        routes
    };

    let routes = if !cfg.cors_origins.is_empty() {
        routes.layer(build_cors_layer(cfg)?)
    } else {
        routes
    };

    // Mount under the configured prefix. `/` is a no-op; non-root
    // prefixes use `Router::nest` so `/api/blocks/tip/hash` resolves
    // (review H2).
    let prefix = cfg.prefix.trim_end_matches('/');
    if prefix.is_empty() {
        Ok(routes)
    } else if prefix.starts_with('/') {
        Ok(Router::new().nest(prefix, routes))
    } else {
        Err(RouterBuildError::InvalidPrefix(cfg.prefix.clone()))
    }
}

fn build_cors_layer(cfg: &EsploraConfig) -> Result<CorsLayer, RouterBuildError> {
    let layer = CorsLayer::new()
        .allow_methods([axum::http::Method::GET, axum::http::Method::POST])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
        ])
        // A browser client can only read the chain-tip headers if they are
        // exposed.
        .expose_headers([
            crate::chain_tip::CHAIN_TIP_HEADER,
            crate::chain_tip::CHAIN_TIP_HEIGHT_HEADER,
        ]);
    if cfg.cors_origins.iter().any(|o| o == "*") {
        return Ok(layer.allow_origin(AllowOrigin::any()));
    }
    // Validate every origin so a typo doesn't silently produce an
    // empty allowlist (review L2).
    let mut origins: Vec<axum::http::HeaderValue> = Vec::with_capacity(cfg.cors_origins.len());
    for raw in &cfg.cors_origins {
        let parsed =
            raw.parse::<axum::http::HeaderValue>()
                .map_err(|e| RouterBuildError::InvalidCors {
                    origin: raw.clone(),
                    detail: e.to_string(),
                })?;
        origins.push(parsed);
    }
    Ok(layer.allow_origin(origins))
}
