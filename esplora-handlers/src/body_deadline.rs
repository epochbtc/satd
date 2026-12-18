//! Read a request body before the request takes a concurrency slot, under a
//! deadline.
//!
//! `--esploramaxconns` is a per-request concurrency limit, and `POST /tx`
//! used to read its body inside it: the handler's body extractor ran after
//! the limit's permit was taken. A client that sent a request head and then
//! trickled the body, or sent none, held one of those permits until
//! `--esplorarequesttimeout` ran out, and enough such clients locked every
//! other request out (#1433).
//!
//! This layer sits outside the concurrency limit. A request with a body has
//! it read here, whole, within the request timeout, and only then goes on to
//! queue for a slot; a body that does not arrive in time is answered `408`
//! and the connection closed. That is the half of Core's `-rpcservertimeout`
//! hyper's header timer does not cover (Core's libevent read timeout bounds
//! the head and the body alike; satd's JSON-RPC applies the same budget in
//! its compat layer).
//!
//! Bodies being read or waiting for a slot are capped at the same count as
//! the concurrency limit, each at [`MAX_REQUEST_BODY`], so the memory they
//! can hold is what it was when they were read inside the limit; a request
//! with a body past the cap is answered `503` at once. A request without a
//! body (every route but `POST /tx`) is passed straight through.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hyper::body::Body as _;
use tokio::sync::Semaphore;

/// The largest request body any route accepts: `POST /tx`'s.
///
/// `MAX_STANDARD_TX_WEIGHT` is 400,000 weight units; a witness-heavy
/// standard transaction can serialize to around 400 KB, so hex-encoded the
/// body can approach 800 KB. 1 MiB covers that with margin.
pub const MAX_REQUEST_BODY: usize = 1024 * 1024;

/// The budget [`read_body_first`] works under.
#[derive(Clone, Debug)]
pub struct BodyBudget {
    /// Bodies being read or waiting for a concurrency slot. `None` is
    /// unlimited, as `--esploramaxconns=0` leaves requests unlimited.
    permits: Option<Arc<Semaphore>>,
    /// How long a body may take to arrive once the head has. `None` waits
    /// as long as the client likes (`--esplorarequesttimeout=0`).
    deadline: Option<Duration>,
}

impl BodyBudget {
    /// `max_bodies` of `0` is unlimited; `deadline` of zero is none.
    pub fn new(max_bodies: usize, deadline: Duration) -> Self {
        let max_bodies = node::http_serve::clamp_cap(max_bodies);
        Self {
            permits: (max_bodies > 0).then(|| Arc::new(Semaphore::new(max_bodies))),
            deadline: (!deadline.is_zero()).then(|| node::http_serve::clamp_timeout(deadline)),
        }
    }
}

/// The middleware: see the module documentation.
pub async fn read_body_first(
    State(budget): State<Arc<BodyBudget>>,
    req: Request,
    next: Next,
) -> Response {
    if req.body().is_end_stream() {
        return next.run(req).await;
    }
    // A declared length over the cap is refused before a byte is read.
    if req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|len| len > MAX_REQUEST_BODY as u64)
    {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large");
    }
    // Held until the request is answered: the body it read lives that long.
    let permit = match &budget.permits {
        Some(permits) => match Arc::clone(permits).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "Server busy"),
        },
        None => None,
    };
    let (parts, body) = req.into_parts();
    let read = axum::body::to_bytes(body, MAX_REQUEST_BODY);
    let bytes = match budget.deadline {
        Some(deadline) => match tokio::time::timeout(deadline, read).await {
            Ok(read) => read,
            Err(_) => {
                tracing::debug!(
                    target: "esplora",
                    "request body did not arrive within --esplorarequesttimeout; closing"
                );
                return refuse(StatusCode::REQUEST_TIMEOUT, "Request body timed out");
            }
        },
        None => read.await,
    };
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(e) if is_length_limit(&e) => {
            return refuse(StatusCode::PAYLOAD_TOO_LARGE, "Request body too large");
        }
        Err(_) => return refuse(StatusCode::BAD_REQUEST, "Request body unreadable"),
    };
    let response = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    drop(permit);
    response
}

/// Whether reading the body stopped at [`MAX_REQUEST_BODY`].
fn is_length_limit(e: &axum::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        if err.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        source = err.source();
    }
    false
}

/// An error answer that closes the connection: the body it refused may be
/// partly unread, so the connection cannot carry another request.
fn refuse(status: StatusCode, msg: &'static str) -> Response {
    (status, [(header::CONNECTION, "close")], msg).into_response()
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Instant;

    use node::http_serve::{ListenerLimits, SocketCap};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::config::EsploraConfig;

    /// An Esplora listener over a genesis-only regtest chain, one request at
    /// a time, served the way satd serves it.
    async fn serve(request_timeout: Duration) -> (SocketAddr, tempfile::TempDir) {
        let (mut state, dir) = crate::test_support::regtest_state();
        state.config = Arc::new(EsploraConfig {
            request_timeout,
            max_concurrency: 1,
            ..Default::default()
        });
        let router = crate::router::build_router(state).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _keep = sd_tx;
            crate::serve::serve_plain(
                listener,
                router,
                ListenerLimits {
                    sockets: SocketCap::new(0),
                    idle_timeout: Some(request_timeout),
                    write_timeout: None,
                },
                node::http_serve::ConnOptions::default(),
                sd_rx,
            )
            .await
        });
        (addr, dir)
    }

    /// Everything the server sends until it closes the connection.
    async fn read_to_close(stream: &mut TcpStream) -> String {
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    /// A client that sends `POST /tx`'s head and then trickles its body
    /// holds no concurrency slot: with the limit at one request, another
    /// client is answered at once, and the trickler is answered `408` once
    /// the request timeout has passed and its connection closed. Read inside
    /// the limit, the body held the one slot until the request timed out.
    #[tokio::test]
    async fn a_trickled_body_holds_no_request_slot() {
        let timeout = Duration::from_secs(2);
        let (addr, _dir) = serve(timeout).await;

        let mut trickler = TcpStream::connect(addr).await.unwrap();
        trickler
            .write_all(b"POST /tx HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\n00")
            .await
            .unwrap();
        let started = Instant::now();
        let dripping = tokio::spawn(async move {
            for _ in 0..40 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if trickler.write_all(b"0").await.is_err() {
                    break;
                }
            }
            read_to_close(&mut trickler).await
        });
        tokio::time::sleep(Duration::from_millis(200)).await;

        let asked = Instant::now();
        let mut other = TcpStream::connect(addr).await.unwrap();
        other
            .write_all(b"GET /blocks/tip/height HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let answer = read_to_close(&mut other).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "got {answer:?}");
        assert!(
            asked.elapsed() < Duration::from_secs(1),
            "answered while the body trickled, not after: {:?}",
            asked.elapsed()
        );

        let refused = dripping.await.unwrap();
        assert!(refused.starts_with("HTTP/1.1 408"), "got {refused:?}");
        let took = started.elapsed();
        assert!(
            took >= timeout && took < timeout + Duration::from_secs(2),
            "the body's deadline is the request timeout: {took:?}"
        );
    }

    /// A body that arrives in time is passed on whole: the handler sees it
    /// (here, refuses it as bad hex) rather than an empty one.
    #[tokio::test]
    async fn a_body_that_arrives_is_passed_on() {
        let (addr, _dir) = serve(Duration::from_secs(5)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(
            b"POST /tx HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 4\r\n\r\nzz",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        c.write_all(b"zz").await.unwrap();
        let answer = read_to_close(&mut c).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "got {answer:?}");
        assert!(answer.contains("bad hex"), "got {answer:?}");
    }

    /// A declared length over the cap is refused without reading the body.
    #[tokio::test]
    async fn an_oversized_body_is_refused_up_front() {
        let (addr, _dir) = serve(Duration::from_secs(5)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /tx HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\n\r\n",
            MAX_REQUEST_BODY + 1
        );
        c.write_all(head.as_bytes()).await.unwrap();
        let answer = read_to_close(&mut c).await;
        assert!(answer.starts_with("HTTP/1.1 413"), "got {answer:?}");
    }
}
