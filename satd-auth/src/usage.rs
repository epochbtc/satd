//! Per-token usage counters: how many requests each bearer token has charged
//! against its rate budget, and how many of them were shed, by surface.
//!
//! The counters live in the shared [`Accounting`](crate::Accounting) backend,
//! so every connection of a token adds to the same row. They are monotonic for
//! the life of the process (a Prometheus counter): a token removed by a reload
//! keeps its row until restart, and the set of rows is bounded by the token
//! ids the auth file has named.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;

/// The API surface a token principal was resolved on. Set by the carrier with
/// [`Principal::on_surface`](crate::Principal::on_surface); a principal no
/// carrier tagged counts under [`Other`](Surface::Other), so a request is
/// never dropped from the counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Surface {
    /// JSON-RPC over HTTP or WebSocket.
    Rpc,
    /// The Esplora REST API.
    Esplora,
    /// The MCP server.
    Mcp,
    /// The events gRPC service.
    Grpc,
    /// The events WebSocket / SSE transport (`-streamws`).
    Ws,
    /// A principal no carrier tagged.
    Other,
}

impl Surface {
    /// Every surface, in label order.
    pub const ALL: [Surface; 6] = [
        Surface::Rpc,
        Surface::Esplora,
        Surface::Mcp,
        Surface::Grpc,
        Surface::Ws,
        Surface::Other,
    ];

    /// The `surface` label value.
    pub fn as_str(self) -> &'static str {
        match self {
            Surface::Rpc => "rpc",
            Surface::Esplora => "esplora",
            Surface::Mcp => "mcp",
            Surface::Grpc => "grpc",
            Surface::Ws => "ws",
            Surface::Other => "other",
        }
    }
}

#[derive(Default)]
struct Counts {
    requests: AtomicU64,
    throttled: AtomicU64,
}

/// One row of [`UsageCounters::snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageSample {
    /// The token's `id` from the auth file (never the secret).
    pub token: Arc<str>,
    /// Where the requests arrived.
    pub surface: Surface,
    /// Requests charged to the token's rate budget, throttled ones included.
    pub requests: u64,
    /// Of those, the ones shed for being over budget.
    pub throttled: u64,
}

/// Per-token, per-surface request and throttle counts.
#[derive(Default)]
pub struct UsageCounters {
    rows: DashMap<(Arc<str>, Surface), Counts>,
}

impl UsageCounters {
    /// An empty set of counters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Count one request from `token` on `surface`, and whether it was shed.
    pub fn record(&self, token: &Arc<str>, surface: Surface, throttled: bool) {
        let key = (token.clone(), surface);
        // The common case, a row that exists, takes only a shard read lock.
        if let Some(c) = self.rows.get(&key) {
            bump(&c, throttled);
            return;
        }
        bump(&self.rows.entry(key).or_default(), throttled);
    }

    /// Every row, sorted by token then surface, for a stable `/metrics` page.
    pub fn snapshot(&self) -> Vec<UsageSample> {
        let mut out: Vec<UsageSample> = self
            .rows
            .iter()
            .map(|r| UsageSample {
                token: r.key().0.clone(),
                surface: r.key().1,
                requests: r.value().requests.load(Ordering::Relaxed),
                throttled: r.value().throttled.load(Ordering::Relaxed),
            })
            .collect();
        out.sort_by(|a, b| (&a.token, a.surface).cmp(&(&b.token, b.surface)));
        out
    }
}

fn bump(c: &Counts, throttled: bool) {
    c.requests.fetch_add(1, Ordering::Relaxed);
    if throttled {
        c.throttled.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_kept_per_token_and_surface() {
        let u = UsageCounters::new();
        let a: Arc<str> = Arc::from("site");
        let b: Arc<str> = Arc::from("alice");
        u.record(&a, Surface::Rpc, false);
        u.record(&a, Surface::Rpc, true);
        u.record(&a, Surface::Esplora, false);
        u.record(&b, Surface::Rpc, false);
        let snap = u.snapshot();
        let row = |t: &str, s: Surface| {
            snap.iter()
                .find(|r| &*r.token == t && r.surface == s)
                .map(|r| (r.requests, r.throttled))
        };
        assert_eq!(row("site", Surface::Rpc), Some((2, 1)));
        assert_eq!(row("site", Surface::Esplora), Some((1, 0)));
        assert_eq!(row("alice", Surface::Rpc), Some((1, 0)));
        assert_eq!(row("alice", Surface::Esplora), None);
        // Sorted by token, then surface.
        let order: Vec<(&str, &str)> = snap
            .iter()
            .map(|r| (&*r.token, r.surface.as_str()))
            .collect();
        assert_eq!(
            order,
            [("alice", "rpc"), ("site", "rpc"), ("site", "esplora")]
        );
    }
}
