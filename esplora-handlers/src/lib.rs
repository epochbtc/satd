//! Native Esplora REST handlers, sharing satd's chainstate.
//!
//! Compatible with the `blockstream.info` / `mempool.space` HTTP API.
//! See the "Native Protocol Architecture" chapter of the operator manual
//! (`docs/manual/src/native-protocol-surfaces.md`) for the architectural
//! rationale (one RocksDB instance, atomic reorg consistency,
//! sub-millisecond index lookups). This crate ships the handlers; `satd` mounts them on a
//! configurable port behind optional cookie / userpass auth.
//!
//! Scope by milestone (per the Esplora plan):
//! - PR 2 (this PR): scaffolding + `/blocks/tip/hash`, `/blocks/tip/height`,
//!   `/blocks[/:start_height]`, `/block-height/:h`. Auth, CORS, timeout,
//!   concurrency-limit middleware.
//! - PR 3-7: block / tx / address / outspend / mempool / fee endpoints.
//! - PR 9: SSE live updates (`/blocks/sse`, `/address/:addr/sse`,
//!   `/scripthash/:hash/sse`). WebSocket transport is intentionally
//!   not implemented — known consumers (BDK, mempool.space SDK)
//!   accept SSE.

pub mod auth;
pub mod blocking;
pub mod body_deadline;
pub mod chain_tip;
pub mod client_limits;
pub mod config;
pub mod encode;
pub mod error;
pub mod handlers;
#[cfg(test)]
mod proxy_bind_tests;
pub mod router;
pub mod serve;
pub mod state;
#[cfg(test)]
mod test_support;

pub use blocking::work_permits_for;
pub use config::{EsploraAuth, EsploraConfig, ProxyBindAuth};
pub use error::EsploraError;
pub use router::{EsploraRouters, RouterBuildError, build_router, build_routers};
pub use serve::{serve_plain, serve_proxy, serve_tls, tls_handshake_timeout};
pub use state::EsploraState;
// Re-export the shared TLS-config surface so callers that already
// depend on this crate (e.g. `satd/main.rs`) don't also need a direct
// `tls-config` dep to spell `build_acceptor`.
pub use tls_config::{ClientAllowList, ClientAuthPolicy, TlsConfigError, build_acceptor};
