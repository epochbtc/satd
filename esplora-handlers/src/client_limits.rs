//! Per-client limits on the Esplora server: a request rate, requests in
//! flight and SSE streams per client key, and the broadcast limit `POST /tx`
//! shares with Electrum.
//!
//! The client comes from the [`ClientAddr`] the listener puts on every
//! request ([`node::http_serve::serve_http_listener_with`]): the PROXY
//! header's client behind `-esploraproxyprotocol=1`, the TCP peer otherwise.
//! A local client (loopback, not through a PROXY listener) is exempt from
//! all of them, as is a request with no [`ClientAddr`] (one built in a test,
//! not served by a listener).
//!
//! A refusal is `429 Too Many Requests` with `Retry-After` in seconds.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use node::client_limits::{BroadcastLimiter, KeyedCount, KeyedRate, RateSpec, retry_secs};
use node::proxy_protocol::ClientAddr;

use crate::config::{EsploraConfig, RATE_BURST_SECS};

/// The limits, built once from the config.
#[derive(Debug, Default)]
pub struct ClientLimits {
    rate: Option<KeyedRate>,
    in_flight: Option<Arc<KeyedCount>>,
    sse: Option<Arc<KeyedCount>>,
    broadcast: Option<Arc<BroadcastLimiter>>,
}

impl ClientLimits {
    pub fn from_config(cfg: &EsploraConfig) -> Self {
        Self {
            rate: RateSpec::per_second(cfg.rate_limit, RATE_BURST_SECS).map(KeyedRate::new),
            in_flight: KeyedCount::new(cfg.max_inflight_per_client),
            sse: KeyedCount::new(cfg.max_sse_per_client),
            broadcast: cfg.broadcast_limiter.clone(),
        }
    }

    /// The limits on the `-esploraproxybind` listeners: their PROXY-on
    /// defaults unless set explicitly (see [`EsploraConfig`]'s
    /// `proxy_bind_*` fields). The broadcast limit is the one shared.
    pub fn for_proxy_binds(cfg: &EsploraConfig) -> Self {
        Self {
            rate: RateSpec::per_second(cfg.proxy_bind_rate_limit, RATE_BURST_SECS)
                .map(KeyedRate::new),
            in_flight: KeyedCount::new(cfg.proxy_bind_max_inflight_per_client),
            sse: KeyedCount::new(cfg.proxy_bind_max_sse_per_client),
            broadcast: cfg.broadcast_limiter.clone(),
        }
    }

    /// Whether any limit is on; the router leaves the layer out otherwise.
    pub fn is_active(&self) -> bool {
        self.rate.is_some()
            || self.in_flight.is_some()
            || self.sse.is_some()
            || self.broadcast.is_some()
    }
}

fn too_many(what: &str, retry_after: Duration) -> Response {
    let secs = retry_secs(retry_after).max(1);
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        format!("Too many requests: {what}; retry in {secs}s"),
    )
        .into_response();
    resp.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_str(&secs.to_string()).expect("digits are a valid header value"),
    );
    resp
}

/// Whether `req` opens an SSE stream: `GET .../sse` (`/blocks/sse`,
/// `/address/{addr}/sse`, `/scripthash/{hash}/sse`).
fn is_sse(req: &Request) -> bool {
    req.method() == Method::GET && req.uri().path().ends_with("/sse")
}

/// Whether `req` is a broadcast: `POST .../tx`.
fn is_broadcast(req: &Request) -> bool {
    req.method() == Method::POST && req.uri().path().ends_with("/tx")
}

/// The middleware: rate, then in flight, then SSE streams, then broadcast.
/// The in-flight slot is held until the response's head is ready; an SSE
/// slot rides in the response body, so it is held as long as the stream.
pub async fn enforce(
    State(limits): State<Arc<ClientLimits>>,
    req: Request,
    next: Next,
) -> Response {
    let Some(client) = req.extensions().get::<ClientAddr>().copied() else {
        return next.run(req).await;
    };
    if client.is_local() {
        return next.run(req).await;
    }
    let key = client.key();
    if let Some(rate) = &limits.rate
        && let Err(wait) = rate.try_take(key, 1.0)
    {
        return too_many("request rate limit", wait);
    }
    let in_flight = match &limits.in_flight {
        Some(count) => match count.try_take(key) {
            Some(slot) => Some(slot),
            None => return too_many("requests in flight", Duration::from_secs(1)),
        },
        None => None,
    };
    let sse = match &limits.sse {
        Some(count) if is_sse(&req) => match count.try_take(key) {
            Some(slot) => Some(slot),
            None => return too_many("SSE streams", Duration::from_secs(1)),
        },
        _ => None,
    };
    if let Some(limiter) = &limits.broadcast
        && is_broadcast(&req)
        && let Err(r) = limiter.check(&client, 1)
    {
        return too_many(
            if r.total {
                "broadcast limit for all clients"
            } else {
                "broadcast limit"
            },
            r.retry_after,
        );
    }
    let resp = next.run(req).await;
    drop(in_flight);
    match sse {
        Some(slot) if resp.status().is_success() => {
            let (parts, body) = resp.into_parts();
            let body = body.map_frame(move |frame| {
                // Owned by the body: given back when the stream is dropped.
                let _ = &slot;
                frame
            });
            Response::from_parts(parts, axum::body::Body::new(body))
        }
        _ => resp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::{get, post};
    use std::net::IpAddr;
    use tower::ServiceExt;

    fn router(cfg: &EsploraConfig, gate: Arc<tokio::sync::Notify>) -> Router {
        let limits = Arc::new(ClientLimits::from_config(cfg));
        Router::new()
            .route("/ping", get(|| async { "pong" }))
            .route(
                "/slow",
                get(move || {
                    let gate = gate.clone();
                    async move {
                        gate.notified().await;
                        "done"
                    }
                }),
            )
            .route("/blocks/sse", get(|| async { "stream" }))
            .route("/tx", post(|| async { "txid" }))
            .layer(axum::middleware::from_fn_with_state(limits, enforce))
    }

    fn req(method: Method, path: &str, client: Option<ClientAddr>) -> Request {
        let mut r = Request::builder()
            .method(method)
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap();
        if let Some(c) = client {
            r.extensions_mut().insert(c);
        }
        r
    }

    fn proxied(ip: &str) -> ClientAddr {
        ClientAddr::proxied(
            &node::proxy_protocol::ProxyHeader {
                source: Some(std::net::SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 1)),
            },
            "127.0.0.1".parse().unwrap(),
        )
    }

    /// Past the rate: 429 with a Retry-After; another client is unaffected,
    /// and a local client is never limited.
    #[tokio::test]
    async fn the_request_rate_is_per_client() {
        let cfg = EsploraConfig {
            rate_limit: 1,
            ..Default::default()
        };
        let app = router(&cfg, Default::default());
        let a = proxied("fc00:dead:beef:4dad::1");
        let burst = RATE_BURST_SECS as usize;
        for _ in 0..burst {
            let r = app
                .clone()
                .oneshot(req(Method::GET, "/ping", Some(a)))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        let r = app
            .clone()
            .oneshot(req(Method::GET, "/ping", Some(a)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[header::RETRY_AFTER], "1");
        // The next circuit is another client.
        let b = proxied("fc00:dead:beef:4dad::2");
        let r = app
            .clone()
            .oneshot(req(Method::GET, "/ping", Some(b)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        // A local client, and a request no listener tagged, are not limited.
        let local = ClientAddr::direct("127.0.0.1".parse().unwrap());
        for _ in 0..burst + 5 {
            let r = app
                .clone()
                .oneshot(req(Method::GET, "/ping", Some(local)))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let r = app
                .clone()
                .oneshot(req(Method::GET, "/ping", None))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
    }

    /// A client with `max_inflight_per_client` requests running is refused
    /// another until one finishes.
    #[tokio::test]
    async fn requests_in_flight_are_capped_per_client() {
        let cfg = EsploraConfig {
            max_inflight_per_client: 1,
            ..Default::default()
        };
        let gate = Arc::new(tokio::sync::Notify::new());
        let app = router(&cfg, gate.clone());
        let a = proxied("192.0.2.1");
        let slow = tokio::spawn(app.clone().oneshot(req(Method::GET, "/slow", Some(a))));
        // Wait until the slow request holds its slot.
        let mut refused = false;
        for _ in 0..100 {
            let r = app
                .clone()
                .oneshot(req(Method::GET, "/ping", Some(a)))
                .await
                .unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                refused = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(refused, "a second request in flight is refused");
        let r = app
            .clone()
            .oneshot(req(Method::GET, "/ping", Some(proxied("192.0.2.2"))))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "another client is not");
        gate.notify_one();
        assert_eq!(slow.await.unwrap().unwrap().status(), StatusCode::OK);
        let r = app
            .clone()
            .oneshot(req(Method::GET, "/ping", Some(a)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "the slot came back");
    }

    /// An SSE slot is held for as long as the response body.
    #[tokio::test]
    async fn sse_streams_are_capped_per_client_for_the_life_of_the_body() {
        let cfg = EsploraConfig {
            max_sse_per_client: 1,
            ..Default::default()
        };
        let app = router(&cfg, Default::default());
        let a = proxied("192.0.2.1");
        let open = app
            .clone()
            .oneshot(req(Method::GET, "/blocks/sse", Some(a)))
            .await
            .unwrap();
        assert_eq!(open.status(), StatusCode::OK);
        let r = app
            .clone()
            .oneshot(req(Method::GET, "/blocks/sse", Some(a)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        // Other routes are not streams.
        let r = app
            .clone()
            .oneshot(req(Method::GET, "/ping", Some(a)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        drop(open);
        let r = app
            .clone()
            .oneshot(req(Method::GET, "/blocks/sse", Some(a)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    /// `POST /tx` draws on the broadcast limit; other requests do not.
    #[tokio::test]
    async fn broadcasts_draw_on_the_shared_limit() {
        let limiter = BroadcastLimiter::new(2, 0);
        let cfg = EsploraConfig {
            broadcast_limiter: limiter.clone(),
            ..Default::default()
        };
        let app = router(&cfg, Default::default());
        let a = proxied("192.0.2.1");
        for _ in 0..2 {
            let r = app
                .clone()
                .oneshot(req(Method::POST, "/tx", Some(a)))
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        let r = app
            .clone()
            .oneshot(req(Method::POST, "/tx", Some(a)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[header::RETRY_AFTER], "30");
        let r = app
            .clone()
            .oneshot(req(Method::GET, "/ping", Some(a)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        // The same limiter refuses the client on Electrum too.
        assert!(limiter.unwrap().check(&a, 1).is_err());
    }

    #[test]
    fn nothing_is_active_by_default() {
        assert!(!ClientLimits::from_config(&EsploraConfig::default()).is_active());
    }
}
