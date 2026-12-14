//! Error type for the streaming client.

use std::time::Duration;

/// An error from the streaming client.
///
/// `Lagged` is deliberately **not** here — a slow-consumer lag notice is a
/// normal [`Event`](crate::Event), recoverable and carrying a resume cursor.
/// Variants here are conditions that stop forward progress on a call.
///
/// The variants that wrap a [`tonic::Status`] keep it boxed so the server's
/// message and details survive classification; use [`is_retryable`](Self::is_retryable)
/// to decide whether to back off and retry versus give up.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StreamError {
    /// An unclassified transport or RPC status from the server.
    #[error("rpc error: {0}")]
    Transport(#[source] Box<tonic::Status>),

    /// Failed to establish the underlying transport channel.
    #[error("connect error: {0}")]
    Connect(#[source] tonic::transport::Error),

    /// The endpoint string could not be parsed.
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),

    /// The supplied bearer token is not a valid HTTP header value.
    #[error("invalid bearer token: not a valid header value")]
    InvalidToken,

    /// A bearer token was configured against an endpoint that is not encrypted,
    /// so the token — and, on a scan-key watch, the BIP 352 scan secrets that
    /// share the stream — would cross the network in cleartext.
    ///
    /// Use an `https://` endpoint with [`tls`](crate::StreamClientBuilder::tls)
    /// or [`tls_ca_pem`](crate::StreamClientBuilder::tls_ca_pem). For loopback
    /// or a test harness, name the risk with
    /// [`insecure_bearer_token`](crate::StreamClientBuilder::insecure_bearer_token).
    #[error(
        "refusing to send a bearer token over an unencrypted endpoint: {0}. \
         Encrypt the connection (an https:// endpoint plus tls()/tls_ca_pem(), \
         both of which need this crate's `tls` feature), or call \
         insecure_bearer_token() instead of bearer_token() to accept the risk."
    )]
    InsecureCredential(String),

    /// The bearer token was missing, malformed, or rejected (gRPC
    /// `UNAUTHENTICATED`). Potentially fixable by presenting a valid token.
    #[error("unauthenticated: {0}")]
    Unauthenticated(#[source] Box<tonic::Status>),

    /// The principal is authenticated but lacks the required capability
    /// (`stream:subscribe` to open, `stream:watch` to add watches) — gRPC
    /// `PERMISSION_DENIED`. A permanent configuration error, not retryable.
    #[error("permission denied: {0}")]
    PermissionDenied(#[source] Box<tonic::Status>),

    /// The server's subscription cap or a per-principal rate limit was hit when
    /// the stream was opened (gRPC `RESOURCE_EXHAUSTED`). Both are transient:
    /// back off and retry. A full watch quota never surfaces here; a refused
    /// add arrives as [`Event::WatchAddRejected`](crate::Event::WatchAddRejected).
    #[error("resource exhausted: {0}")]
    QuotaExhausted(#[source] Box<tonic::Status>),

    /// A `RESOURCE_EXHAUSTED` status that carries a `retry-after` metadata value
    /// (whole seconds): the server, or a gateway in front of it, said how long to
    /// wait. Without that value the same status is
    /// [`QuotaExhausted`](Self::QuotaExhausted). The resilient helpers wait at
    /// least `retry_after` before reconnecting. (The server answers an over-rate
    /// `SetCursor` re-anchor in-band, as
    /// [`Event::CursorRejected`](crate::Event::CursorRejected) with
    /// [`CursorRejectReason::RateLimited`](crate::CursorRejectReason::RateLimited),
    /// not with a status.)
    #[error("rate limited")]
    RateLimited {
        /// Suggested backoff before retrying, if known.
        retry_after: Option<Duration>,
    },

    /// Reserved. `from_cursor` replay against a server with no block source is a
    /// silent server-side fallback to forward-only (no status), so this is not
    /// produced from the wire yet; the resilience layer detects the degraded
    /// case from the event stream.
    #[error("cursor replay unavailable: server has no block source")]
    ReplayUnavailable,

    /// A prefix watch was rejected because `bits` is outside the server's
    /// configured `[streamprefixminbits, streamprefixmaxbits]` range.
    #[error("prefix bits {got} out of server range [{min}, {max}]")]
    PrefixBitsOutOfRange {
        /// The `bits` value that was rejected.
        got: u32,
        /// Server minimum.
        min: u32,
        /// Server maximum.
        max: u32,
    },

    /// A client-side argument was rejected before reaching the wire (e.g. a
    /// prefix whose byte length does not match its `bits`).
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// A received message could not be decoded into a typed value.
    #[error("decode error: {0}")]
    Decode(String),

    /// The control channel was closed before the message could be sent (the
    /// watch stream has been torn down).
    #[error("control channel closed")]
    ControlClosed,

    /// A user-supplied watch-set loader (see
    /// [`ResilientWatchConfig::watch_set_loader`](crate::ResilientWatchConfig::watch_set_loader))
    /// returned an error while rebuilding the watch-set on (re)connect. Treated
    /// by [`ResilientWatch`](crate::ResilientWatch) as a transient
    /// reconnect-level condition: the loader is retried after a backoff on the
    /// next connect rather than surfaced, so a momentary failure of the
    /// integrator's source-of-truth does not crash the consumer.
    #[error("watch-set loader failed: {0}")]
    WatchSetLoader(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// The node is two or more minor versions (or a major version) older than
    /// this SDK. Features the SDK was built against may be missing and request
    /// fields the node does not recognise would be silently ignored, so the
    /// stream is refused. Upgrade the node, or accept the risk with
    /// [`allow_old_node`](crate::StreamClientBuilder::allow_old_node), which turns
    /// this into a logged warning. Not retryable.
    #[error(
        "satd node {node} is too old for this SDK ({sdk}): two or more minor versions \
         behind. Upgrade the node, or opt in with allow_old_node()"
    )]
    NodeTooOld {
        /// The node's advertised version, or a note that it sent none.
        node: String,
        /// This SDK's version.
        sdk: &'static str,
    },

    /// The node speaks a different event schema version than this SDK. Always
    /// refused, whatever the versions; `allow_old_node` does not apply. Not
    /// retryable.
    #[error("satd node event schema {node} does not match this SDK's schema {sdk}")]
    SchemaMismatch {
        /// The node's schema version (`0` if it sent an unparseable value).
        node: u32,
        /// The schema version this SDK was built for.
        sdk: u32,
    },
}

impl StreamError {
    /// Classify a tonic [`Status`](tonic::Status) into a typed variant, keeping
    /// the original status (boxed) so its message and details are preserved.
    pub(crate) fn from_status(status: tonic::Status) -> Self {
        use tonic::Code;
        match status.code() {
            Code::Unauthenticated => StreamError::Unauthenticated(Box::new(status)),
            Code::PermissionDenied => StreamError::PermissionDenied(Box::new(status)),
            Code::ResourceExhausted => match retry_after_secs(&status) {
                Some(secs) => StreamError::RateLimited {
                    retry_after: Some(Duration::from_secs(secs)),
                },
                None => StreamError::QuotaExhausted(Box::new(status)),
            },
            _ => StreamError::Transport(Box::new(status)),
        }
    }

    /// Whether retrying the operation (after a backoff) could plausibly succeed.
    ///
    /// `true` for transport failures the gRPC layer marks transient
    /// (`UNAVAILABLE`, `DEADLINE_EXCEEDED`, `ABORTED`, `CANCELLED`,
    /// `RESOURCE_EXHAUSTED`), for connection failures, for
    /// `RateLimited`, and for a connection dropped under a live stream (an h2,
    /// hyper or I/O error, which tonic reports as `UNKNOWN`). `false` for
    /// permanent conditions — bad endpoint/token,
    /// `PERMISSION_DENIED`, client-side argument errors. `Unauthenticated` is
    /// reported non-retryable: a blind retry with the same token will not help;
    /// the caller should re-auth and reconnect deliberately. `NodeTooOld` and
    /// `SchemaMismatch` are non-retryable: reconnecting to the same node gives
    /// the same answer.
    pub fn is_retryable(&self) -> bool {
        use tonic::Code;
        match self {
            StreamError::Connect(_) => true,
            StreamError::RateLimited { .. } => true,
            StreamError::QuotaExhausted(_) => true,
            StreamError::Transport(s) => {
                matches!(
                    s.code(),
                    Code::Unavailable
                        | Code::DeadlineExceeded
                        | Code::Aborted
                        | Code::Cancelled
                        | Code::ResourceExhausted
                ) || is_connection_drop(s)
            }
            _ => false,
        }
    }

    /// A bare `Unknown` or `Internal` status. tonic also builds these locally
    /// with no source (a stream truncated mid-frame, a proxy's bare HTTP 500),
    /// so on its own the status cannot tell a deliberate server error from a
    /// broken path. The resilient helpers treat one as a drop only on a stream
    /// that had already delivered an event.
    pub(crate) fn is_unclassified_status(&self) -> bool {
        matches!(self, StreamError::Transport(s)
            if matches!(s.code(), tonic::Code::Unknown | tonic::Code::Internal))
    }

    /// The wait before retrying that the server (or a gateway in front of it)
    /// asked for, capped at five minutes: the hint on
    /// [`RateLimited`](Self::RateLimited), or a numeric `retry-after` on an
    /// `UNAVAILABLE` status (a gateway's HTTP 503 with `Retry-After`). The
    /// resilient helpers use it as a floor on their backoff.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            StreamError::RateLimited { retry_after } => retry_after.map(|d| d.min(MAX_RETRY_AFTER)),
            StreamError::Transport(s) if s.code() == tonic::Code::Unavailable => {
                retry_after_secs(s).map(|n| Duration::from_secs(n).min(MAX_RETRY_AFTER))
            }
            _ => None,
        }
    }
}

/// Longest `retry-after` the resilient helpers will honour.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

fn retry_after_secs(status: &tonic::Status) -> Option<u64> {
    status
        .metadata()
        .get("retry-after")?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Whether `status` is the client's own report of a connection that went away
/// (an h2, hyper or I/O error) rather than an answer from the server.
///
/// tonic reports an abrupt close mid-stream as `Unknown` ("h2 protocol error:
/// error reading a body from connection"), or `Internal` for an h2 reset, where
/// the Go SDK sees `Unavailable`. A status decoded from the wire never has a
/// `source`; one built from a local transport error always does, which is what
/// tells a dropped connection from an `Unknown` the server sent on purpose
/// (that one must not be retried forever).
fn is_connection_drop(status: &tonic::Status) -> bool {
    use std::error::Error;
    matches!(status.code(), tonic::Code::Unknown | tonic::Code::Internal)
        && status.source().is_some()
}

impl From<tonic::Status> for StreamError {
    fn from(s: tonic::Status) -> Self {
        StreamError::from_status(s)
    }
}

impl From<tonic::transport::Error> for StreamError {
    fn from(e: tonic::transport::Error) -> Self {
        StreamError::Connect(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::{Code, Status};

    fn with_retry_after(code: Code, value: &str) -> Status {
        let mut s = Status::new(code, "slow down");
        s.metadata_mut()
            .insert("retry-after", value.parse().unwrap());
        s
    }

    #[test]
    fn resource_exhausted_with_retry_after_is_rate_limited() {
        let e = StreamError::from_status(with_retry_after(Code::ResourceExhausted, "7"));
        assert!(
            matches!(e, StreamError::RateLimited { retry_after: Some(d) } if d == Duration::from_secs(7)),
            "{e:?}"
        );
        assert!(e.is_retryable());
        assert_eq!(e.retry_after(), Some(Duration::from_secs(7)));
    }

    #[test]
    fn unavailable_with_retry_after_gives_a_hint_but_stays_transport() {
        let e = StreamError::from_status(with_retry_after(Code::Unavailable, "9"));
        assert!(matches!(e, StreamError::Transport(_)), "{e:?}");
        assert_eq!(e.retry_after(), Some(Duration::from_secs(9)));
        let e = StreamError::from_status(Status::unavailable("x"));
        assert_eq!(e.retry_after(), None);
    }

    #[test]
    fn retry_after_is_capped_and_needs_a_number() {
        let e = StreamError::from_status(with_retry_after(Code::ResourceExhausted, "999999"));
        assert_eq!(e.retry_after(), Some(MAX_RETRY_AFTER));
        // Not seconds (an HTTP date, say): stay a plain quota error.
        let e = StreamError::from_status(with_retry_after(
            Code::ResourceExhausted,
            "Wed, 21 Oct 2026 07:28:00 GMT",
        ));
        assert!(matches!(e, StreamError::QuotaExhausted(_)), "{e:?}");
        let e = StreamError::from_status(Status::resource_exhausted("full"));
        assert!(matches!(e, StreamError::QuotaExhausted(_)), "{e:?}");
        assert_eq!(e.retry_after(), None);
    }

    #[test]
    fn a_local_transport_drop_is_retryable_but_a_server_unknown_is_not() {
        // What tonic builds when the connection dies under a stream.
        let io = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        let dropped = Status::from_error(Box::new(io));
        assert_eq!(dropped.code(), Code::Unknown);
        assert!(StreamError::from_status(dropped).is_retryable());

        // An `Unknown` (or `Internal`) the server sent has no local source.
        assert!(!StreamError::from_status(Status::unknown("boom")).is_retryable());
        assert!(!StreamError::from_status(Status::internal("boom")).is_retryable());
    }
}
