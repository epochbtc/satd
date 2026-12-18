//! Electrum TCP server: accept loop, per-connection task, graceful
//! shutdown. TLS lands in PR-5.
//!
//! Lifecycle (matches the events stack and Esplora wiring):
//! 1. [`ElectrumServer::bind`] — pre-binds the [`TcpListener`] so a
//!    bind failure becomes a startup-fatal error rather than a logged
//!    warning in a detached task.
//! 2. [`ElectrumServer::serve`] — accepts connections, spawns one
//!    task per connection. Bounded by an [`Arc<Semaphore>`] sized
//!    from `config.max_conns`; a connection past the cap is rejected
//!    by writing one `JsonRpcError` and closing.
//! 3. Shutdown: a `watch::Receiver<bool>` flip to `true` closes the
//!    accept loop and signals every per-connection task to drain its
//!    in-flight request and exit.
//!
//! Per-connection state (subscriptions + notification fan-in) lives
//! in a [`ConnectionFactory`] callback that the server invokes once
//! per accepted connection. Production wires the factory in
//! [`Self::bind`] from an [`ElectrumState`]; tests pass an arbitrary
//! factory via [`Self::bind_with_factory`].

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use node::client_limits::{BroadcastLimiter, KeyedCount, KeyedRate, RateSpec, retry_secs};
use node::proxy_protocol::ClientAddr;
use node::warn_budget::WarnBudget;
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;

use crate::config::ElectrumConfig;
use crate::dispatch::{Notification, Request, Requests, Response, dispatch_session};
use crate::error::JsonRpcError;
use crate::rpc::{FramingError, MAX_LINE_BYTES, read_line_bounded, write_line};
use crate::state::ElectrumState;
use crate::subscribe::{NOTIFY_CHANNEL_CAP, Subscriptions};
use crate::version::Session;
use tls_config::{ClientAuthPolicy, TlsConfigError, build_acceptor};

#[derive(Debug, Error)]
pub enum ElectrumServerError {
    #[error("bind to {addr}: {source}")]
    Bind { addr: SocketAddr, source: io::Error },
    #[error("tls config: {0}")]
    Tls(#[from] TlsConfigError),
    #[error("tls misconfigured: tls_bind set without tls_cert_path / tls_key_path")]
    TlsMissingPaths,
    #[error("mtls misconfigured: mtls_enabled set without tls_bind")]
    MtlsWithoutTls,
    #[error("mtls misconfigured: mtls_enabled set without mtls_client_ca")]
    MtlsMissingCa,
    #[error("no listener: no plain bind, no TLS bind and no PROXY bind")]
    NoListener,
    #[error("PROXY bind {0} is not a loopback address")]
    ProxyBindNotLoopback(SocketAddr),
}

/// Boxed sync dispatcher owned by a single connection. `FnMut` so the
/// closure can hold mutable per-connection state ([`Subscriptions`]).
pub type BoxedDispatch = Box<dyn FnMut(Request) -> Response + Send + 'static>;

/// What the server knows about a connection when it builds the
/// connection's dispatch.
#[derive(Clone, Debug)]
pub struct ConnContext {
    /// `-electrummaxsubsperconn`.
    pub max_subs_per_conn: usize,
    /// Who the connection is: its PROXY header's client, or its peer.
    pub client: ClientAddr,
    /// `-electrummaxsubsperclient`'s count, shared by every connection;
    /// `None` when off or the client is local.
    pub client_subs: Option<Arc<KeyedCount>>,
}

impl ConnContext {
    /// A local connection with no per-client budget, for tests.
    pub fn local(max_subs_per_conn: usize) -> Self {
        Self {
            max_subs_per_conn,
            client: ClientAddr::direct(std::net::Ipv4Addr::LOCALHOST.into()),
            client_subs: None,
        }
    }
}

/// Factory invoked once per accepted connection. Returns a fresh
/// dispatch closure plus the receiver end of the connection's
/// notification fan-in (subscription-pushed JSON lines).
pub type ConnectionFactory =
    Arc<dyn Fn(ConnContext) -> (BoxedDispatch, mpsc::Receiver<String>) + Send + Sync + 'static>;

/// Production [`ConnectionFactory`]: wraps an [`ElectrumState`] in
/// per-connection [`Subscriptions`] and protocol [`Session`] + the
/// session-aware dispatcher.
pub fn state_connection_factory(state: Arc<ElectrumState>) -> ConnectionFactory {
    Arc::new(move |ctx: ConnContext| {
        let (notify_tx, notify_rx) = mpsc::channel(NOTIFY_CHANNEL_CAP);
        let mut subs = Subscriptions::new(notify_tx, ctx.max_subs_per_conn)
            .with_client_budget(ctx.client_subs, ctx.client.key());
        let mut session = Session::new();
        let st = state.clone();
        let chain = state.chain.clone();
        let extras = state.electrum_extras.clone();
        let dispatch: BoxedDispatch = Box::new(move |req: Request| {
            dispatch_session(
                &st,
                &mut session,
                &mut subs,
                chain.as_ref(),
                extras.clone(),
                req,
            )
        });
        (dispatch, notify_rx)
    })
}

/// Pre-bound Electrum TCP server. Construct via [`Self::bind`]; run
/// via [`Self::serve`] until the supplied shutdown watch flips.
///
/// Holds up to three kinds of listener — `listener` for plain TCP
/// (absent when only PROXY listeners were asked for), `tls` for the
/// rustls-wrapped variant, and `proxy_listeners` (`-electrumproxybind`),
/// plain TCP listeners that require a PROXY header. All share the same
/// connection cap, dispatch factory, and shutdown watch.
pub struct ElectrumServer {
    listener: Option<TcpListener>,
    tls: Option<(TcpListener, TlsAcceptor)>,
    /// `-electrumproxybind`: every connection starts with a PROXY header.
    proxy_listeners: Vec<TcpListener>,
    /// Compiled allowlist applied after a successful mTLS handshake.
    /// `is_empty()` short-circuits to "any CA-signed cert is accepted".
    /// Held alongside the acceptor so `handle_tls_accept` doesn't have
    /// to reach back into the config on every connection.
    allow: tls_config::ClientAllowList,
    factory: ConnectionFactory,
    config: Arc<ElectrumConfig>,
    semaphore: Arc<Semaphore>,
    per_ip: Arc<PerIpConns>,
    /// `-electrumratelimit`, keyed per client.
    rate: Option<Arc<KeyedRate>>,
    /// `-electrummaxsubsperclient`.
    client_subs: Option<Arc<KeyedCount>>,
    /// `-electrumratelimit` on the PROXY listeners (`proxy_bind_rate_limit`);
    /// the same limiter as `rate` when the two values agree.
    proxy_rate: Option<Arc<KeyedRate>>,
    /// `-electrummaxsubsperclient` on the PROXY listeners; the same count as
    /// `client_subs` when the two values agree.
    proxy_client_subs: Option<Arc<KeyedCount>>,
}

/// Connections held per IPv4 address or IPv6 /64, for `max_conns_per_ip`,
/// shared by the plain and TLS listeners.
///
/// An IPv6 host is usually given a whole /64, so counting single IPv6
/// addresses would let one client rotate through its /64 for slot after
/// slot. ElectrumX groups sessions by subnet too (`SESSION_GROUP_BY_SUBNET_IPV6`,
/// default 48, in `src/electrumx/server/env.py`, used by
/// `SessionManager._ip_addr_group_name`), though only to share cost
/// throttling; for a hard cap /64, the conventional one-host boundary, is
/// the narrower choice. IPv4 stays per address: a /24 hard cap would lock
/// out users behind a shared NAT.
///
/// Keyed by peer-controlled addresses, so a std `HashMap` (randomly keyed
/// SipHash). An entry lives only while its address holds a connection, so
/// the map is no larger than `max_conns`.
#[derive(Debug)]
struct PerIpConns {
    max: usize,
    /// Always true but in tests, whose clients all connect from loopback.
    exempt_loopback: bool,
    held: parking_lot::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
}

impl PerIpConns {
    fn new(max: usize) -> Self {
        Self {
            max,
            exempt_loopback: true,
            held: Default::default(),
        }
    }

    /// The key a direct client from `ip` is counted under: the address for
    /// IPv4 (an IPv4-mapped IPv6 address counting as the IPv4 address it
    /// maps), its /64 for IPv6 (see [`node::proxy_protocol::client_key`]).
    #[cfg(test)]
    fn group(ip: std::net::IpAddr) -> std::net::IpAddr {
        node::proxy_protocol::client_key(ip, false)
    }

    /// A slot for a connection from `client`, or `None` when its address
    /// (IPv4) or /64 (IPv6) is at the cap. A local client (loopback, not
    /// through a PROXY listener), and every client with the cap at `0`,
    /// needs no slot and gets an empty guard.
    fn try_take(self: &Arc<Self>, client: &ClientAddr) -> Option<PerIpGuard> {
        // Loopback is judged before grouping: `::1`'s /64 is `::`.
        if self.max == 0 || (self.exempt_loopback && client.is_local()) {
            return Some(PerIpGuard(None));
        }
        let ip = client.key();
        let mut held = self.held.lock();
        let n = held.entry(ip).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(PerIpGuard(Some((Arc::clone(self), ip))))
    }

    #[cfg(test)]
    fn held_by(&self, ip: std::net::IpAddr) -> usize {
        self.held.lock().get(&Self::group(ip)).copied().unwrap_or(0)
    }
}

/// One connection's per-IP slot, given back on drop: however the
/// connection's task ends, a panic included.
struct PerIpGuard(Option<(Arc<PerIpConns>, std::net::IpAddr)>);

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        if let Some((conns, ip)) = self.0.take() {
            let mut held = conns.held.lock();
            if let Some(n) = held.get_mut(&ip) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    held.remove(&ip);
                }
            }
        }
    }
}

/// Log a refusal for `max_conns_per_ip`, at most 5 lines a minute.
fn warn_per_ip_refusal(peer: SocketAddr, max: usize, tls: bool) {
    static REFUSED: WarnBudget = WarnBudget::new(5, Duration::from_secs(60));
    if let Some(suppressed) = REFUSED.tick() {
        tracing::warn!(
            peer = %peer,
            tls,
            suppressed,
            "Electrum per-IP rejection ({max} connections from one address)",
        );
    }
}

impl ElectrumServer {
    /// Convenience: bind + wire production state-backed dispatch +
    /// per-connection subscriptions.
    pub async fn bind(
        config: ElectrumConfig,
        state: Arc<ElectrumState>,
    ) -> Result<Self, ElectrumServerError> {
        let factory = state_connection_factory(state);
        Self::bind_with_factory(config, factory).await
    }

    /// Bind with an explicit per-connection factory. Used by tests
    /// that don't have a real `ElectrumState`.
    pub async fn bind_with_factory(
        config: ElectrumConfig,
        factory: ConnectionFactory,
    ) -> Result<Self, ElectrumServerError> {
        if config.bind.is_none() && config.tls_bind.is_none() && config.proxy_binds.is_empty() {
            return Err(ElectrumServerError::NoListener);
        }
        // A PROXY listener admits only loopback peers, so one bound to any
        // other address could serve nobody but would look open.
        if let Some(addr) = config
            .proxy_binds
            .iter()
            .find(|a| !node::proxy_protocol::trusted_peer(a.ip()))
        {
            return Err(ElectrumServerError::ProxyBindNotLoopback(*addr));
        }
        let listener = match config.bind {
            Some(addr) => Some(
                TcpListener::bind(addr)
                    .await
                    .map_err(|source| ElectrumServerError::Bind { addr, source })?,
            ),
            None => None,
        };

        // Validate mTLS configuration up front so a misconfiguration
        // becomes a startup-fatal error rather than per-handshake
        // failures later. mTLS is meaningful only on the TLS surface;
        // requiring it without a TLS bind is operator confusion we
        // refuse to paper over.
        if config.mtls_enabled && config.tls_bind.is_none() {
            return Err(ElectrumServerError::MtlsWithoutTls);
        }
        if config.mtls_enabled && config.mtls_client_ca.is_none() {
            return Err(ElectrumServerError::MtlsMissingCa);
        }

        // If a TLS bind is configured, ALL of (tls_bind, tls_cert_path,
        // tls_key_path) must be set; partial configuration is a hard
        // startup error rather than silently ignored.
        let tls = match (
            config.tls_bind,
            config.tls_cert_path.as_ref(),
            config.tls_key_path.as_ref(),
        ) {
            (None, _, _) => None,
            (Some(_), None, _) | (Some(_), _, None) => {
                return Err(ElectrumServerError::TlsMissingPaths);
            }
            (Some(addr), Some(cert), Some(key)) => {
                // mTLS picks the client-auth policy. When disabled,
                // we keep the historical "any client" handshake; when
                // enabled, the operator's CA is the trust anchor and
                // unsigned clients are rejected at the rustls layer.
                let policy = match (config.mtls_enabled, config.mtls_client_ca.as_ref()) {
                    (true, Some(ca)) => ClientAuthPolicy::Required {
                        ca_path: ca.clone(),
                    },
                    (true, None) => unreachable!("mTLS validation above guarantees CA path"),
                    (false, _) => ClientAuthPolicy::Disabled,
                };
                let acceptor = build_acceptor(cert, key, &policy)?;
                let tls_listener = TcpListener::bind(addr)
                    .await
                    .map_err(|source| ElectrumServerError::Bind { addr, source })?;
                Some((tls_listener, acceptor))
            }
        };

        let mut proxy_listeners = Vec::with_capacity(config.proxy_binds.len());
        for &addr in &config.proxy_binds {
            proxy_listeners.push(
                TcpListener::bind(addr)
                    .await
                    .map_err(|source| ElectrumServerError::Bind { addr, source })?,
            );
        }

        let allow = tls_config::ClientAllowList::new(config.mtls_client_allow.iter().cloned());

        let semaphore = Arc::new(Semaphore::new(
            node::http_serve::clamp_cap(config.max_conns).max(1),
        ));
        let per_ip = Arc::new(PerIpConns::new(config.max_conns_per_ip));
        let rate = RateSpec::per_second(config.rate_limit, crate::config::RATE_BURST_SECS)
            .map(|spec| Arc::new(KeyedRate::new(spec)));
        let client_subs = KeyedCount::new(config.max_subs_per_client);
        // The PROXY listeners' limits take their PROXY-on defaults. Where
        // they come to the same value as the other listeners' (an explicit
        // setting, or `-electrumproxyprotocol=1`), one limiter serves both,
        // so a client is one client whichever listener it uses.
        let proxy_rate = if config.proxy_bind_rate_limit == config.rate_limit {
            rate.clone()
        } else {
            RateSpec::per_second(config.proxy_bind_rate_limit, crate::config::RATE_BURST_SECS)
                .map(|spec| Arc::new(KeyedRate::new(spec)))
        };
        let proxy_client_subs =
            if config.proxy_bind_max_subs_per_client == config.max_subs_per_client {
                client_subs.clone()
            } else {
                KeyedCount::new(config.proxy_bind_max_subs_per_client)
            };
        Ok(Self {
            listener,
            tls,
            proxy_listeners,
            allow,
            factory,
            config: Arc::new(config),
            semaphore,
            per_ip,
            rate,
            client_subs,
            proxy_rate,
            proxy_client_subs,
        })
    }

    /// Hold loopback clients to `max_conns_per_ip` too, so a test can.
    #[cfg(test)]
    pub(crate) fn count_loopback_per_ip(&mut self) {
        let mut per_ip = PerIpConns::new(self.config.max_conns_per_ip);
        per_ip.exempt_loopback = false;
        self.per_ip = Arc::new(per_ip);
    }

    /// Connections `ip` holds under `max_conns_per_ip`, for tests.
    #[cfg(test)]
    pub(crate) fn per_ip_handle(&self) -> impl Fn(std::net::IpAddr) -> usize + use<> {
        let per_ip = Arc::clone(&self.per_ip);
        move |ip| per_ip.held_by(ip)
    }

    /// Returns the plain-TCP bound address. Useful in tests where
    /// `bind` was `127.0.0.1:0` and the OS picked the port. An error of
    /// kind `NotFound` when there is no plain listener.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.listener {
            Some(l) => l.local_addr(),
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no plain Electrum listener",
            )),
        }
    }

    /// The PROXY listeners' bound addresses (`-electrumproxybind`), in the
    /// order given.
    pub fn local_proxy_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.proxy_listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect()
    }

    /// Returns the TLS bound address if TLS is configured.
    pub fn local_tls_addr(&self) -> Option<io::Result<SocketAddr>> {
        self.tls.as_ref().map(|(l, _)| l.local_addr())
    }

    /// Run the accept loop until `shutdown` flips to `true`. Spawns
    /// one task per connection; per-connection tasks observe the
    /// same shutdown watch and exit cleanly. When TLS is configured,
    /// both listeners run in parallel — connections route to the
    /// same per-conn handler regardless of transport.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) {
        tracing::info!(
            bind = ?self.config.bind,
            tls_bind = ?self.config.tls_bind,
            proxy_binds = ?self.config.proxy_binds,
            max_conns = self.config.max_conns,
            "Electrum server listening"
        );
        loop {
            let plain_accept = async {
                match &self.listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            };
            // Match shape lets us conditionally enable the TLS arm
            // without blocking on a never-ready future when TLS isn't
            // configured.
            let tls_accept = async {
                match &self.tls {
                    Some((listener, _)) => listener.accept().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                _ = shutdown.changed() => {
                    tracing::info!("Electrum server shutdown signal received");
                    return;
                }
                accept = plain_accept => {
                    if !self.handle_plain_accept(accept, &shutdown) {
                        // Brief backoff on a failed accept (EMFILE), so the
                        // loop does not spin.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                accept = tls_accept => {
                    if !self.handle_tls_accept(accept, &shutdown) {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                accept = accept_any(&self.proxy_listeners) => {
                    if !self.handle_proxy_accept(accept, &shutdown) {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    /// Handle one accept on a PROXY listener (`-electrumproxybind`); see
    /// [`Self::handle_plain_accept`].
    fn handle_proxy_accept(
        &self,
        accept: io::Result<(TcpStream, SocketAddr)>,
        shutdown: &watch::Receiver<bool>,
    ) -> bool {
        let (stream, peer) = match accept {
            Ok(v) => v,
            Err(e) => {
                static ACCEPT_ERRORS: WarnBudget = WarnBudget::new(5, Duration::from_secs(60));
                if let Some(suppressed) = ACCEPT_ERRORS.tick() {
                    tracing::warn!(error = %e, suppressed, "Electrum PROXY listener accept error");
                }
                return false;
            }
        };
        self.admit(stream, peer, None, true, shutdown);
        true
    }

    /// Handle one accept on the plain listener. `false` means the accept
    /// itself failed, and the loop should back off.
    fn handle_plain_accept(
        &self,
        accept: io::Result<(TcpStream, SocketAddr)>,
        shutdown: &watch::Receiver<bool>,
    ) -> bool {
        let (stream, peer) = match accept {
            Ok(v) => v,
            Err(e) => {
                // This function serves the one plain listener, so a `static`
                // budget is that listener's.
                static ACCEPT_ERRORS: WarnBudget = WarnBudget::new(5, Duration::from_secs(60));
                if let Some(suppressed) = ACCEPT_ERRORS.tick() {
                    tracing::warn!(error = %e, suppressed, "Electrum accept error");
                }
                return false;
            }
        };
        self.admit(stream, peer, None, false, shutdown);
        true
    }

    /// Handle one accept on the TLS listener; see [`Self::handle_plain_accept`].
    fn handle_tls_accept(
        &self,
        accept: io::Result<(TcpStream, SocketAddr)>,
        shutdown: &watch::Receiver<bool>,
    ) -> bool {
        let (stream, peer) = match accept {
            Ok(v) => v,
            Err(e) => {
                static ACCEPT_ERRORS: WarnBudget = WarnBudget::new(5, Duration::from_secs(60));
                if let Some(suppressed) = ACCEPT_ERRORS.tick() {
                    tracing::warn!(error = %e, suppressed, "Electrum TLS accept error");
                }
                return false;
            }
        };
        let acceptor = match &self.tls {
            Some((_, a)) => a.clone(),
            None => return true, // unreachable when accept arm is gated
        };
        self.admit(stream, peer, Some(acceptor), false, shutdown);
        true
    }

    /// Admit one accepted connection, from any listener (`tls` is the
    /// TLS listener's acceptor; `proxy_listener` marks a `-electrumproxybind`
    /// listener), and spawn its task.
    ///
    /// Without PROXY protocol the per-IP slot is taken here, before the
    /// `max_conns` slot, so a refused address takes none. With it (on every
    /// listener with `-electrumproxyprotocol=1`, on a PROXY listener always),
    /// only a loopback peer is admitted; the connection takes a `max_conns`
    /// slot, its task reads the header (before any TLS), and the per-IP slot
    /// is taken for the header's client.
    fn admit(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        tls: Option<TlsAcceptor>,
        proxy_listener: bool,
        shutdown: &watch::Receiver<bool>,
    ) {
        let is_tls = tls.is_some();
        let per_ip = if self.config.proxy_protocol || proxy_listener {
            if !node::proxy_protocol::trusted_peer(peer.ip()) {
                warn_proxy_refusal(peer, "peer is not loopback");
                drop(stream);
                return;
            }
            None
        } else {
            match self.per_ip.try_take(&ClientAddr::direct(peer.ip())) {
                Some(guard) => Some(guard),
                None => {
                    warn_per_ip_refusal(peer, self.config.max_conns_per_ip, is_tls);
                    drop(stream);
                    return;
                }
            }
        };
        let permit = match self.semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                static AT_CAPACITY: WarnBudget = WarnBudget::new(5, Duration::from_secs(60));
                static TLS_AT_CAPACITY: WarnBudget = WarnBudget::new(5, Duration::from_secs(60));
                let budget = if is_tls {
                    &TLS_AT_CAPACITY
                } else {
                    &AT_CAPACITY
                };
                if let Some(suppressed) = budget.tick() {
                    tracing::warn!(
                        peer = %peer,
                        suppressed,
                        "Electrum{} at-capacity rejection ({} max)",
                        if is_tls { " TLS" } else { "" },
                        self.config.max_conns
                    );
                }
                // Over TLS too the rejection is a plain-JSON line: the
                // client hasn't completed the handshake, so there's no
                // encryption context to use.
                tokio::spawn(async move {
                    let _ = reject_overflow(stream).await;
                });
                return;
            }
        };
        tracing::debug!(peer = %peer, tls = is_tls, "Electrum connection accepted");
        let factory = self.factory.clone();
        let config = self.config.clone();
        let conn_shutdown = shutdown.clone();
        let allow = self.allow.clone();
        let per_ip_conns = Arc::clone(&self.per_ip);
        // A PROXY listener's own limits (their PROXY-on defaults); the
        // others keep the server's.
        let (rate, client_subs) = if proxy_listener {
            (self.proxy_rate.clone(), self.proxy_client_subs.clone())
        } else {
            (self.rate.clone(), self.client_subs.clone())
        };
        tokio::spawn(async move {
            let _permit = permit;
            let mut stream = stream;
            let (client, _per_ip) = match per_ip {
                Some(guard) => (ClientAddr::direct(peer.ip()), guard),
                None => {
                    let header = match node::proxy_protocol::read_header(&mut stream).await {
                        Ok(h) => h,
                        Err(e) => {
                            warn_proxy_refusal(peer, &e.to_string());
                            return;
                        }
                    };
                    let client = ClientAddr::proxied(&header, peer.ip());
                    match per_ip_conns.try_take(&client) {
                        Some(guard) => (client, guard),
                        None => {
                            warn_per_ip_refusal(peer, config.max_conns_per_ip, is_tls);
                            // Plain JSON before any TLS, as the at-capacity
                            // rejection.
                            let err = JsonRpcError::rate_limited(
                                &format!(
                                    "this client holds {} connections already",
                                    config.max_conns_per_ip
                                ),
                                1,
                            );
                            let _ = reject_with(stream, err).await;
                            return;
                        }
                    }
                }
            };
            let limits = ConnLimits {
                client,
                rate: rate.filter(|_| !client.is_local()),
                broadcast: config.broadcast_limiter.clone(),
                max_package: config.max_broadcast_package_txs,
            };
            let ctx = ConnContext {
                max_subs_per_conn: config.max_subs_per_conn,
                client,
                client_subs: client_subs.filter(|_| !client.is_local()),
            };
            let Some(acceptor) = tls else {
                let (dispatch, notify_rx) = factory(ctx);
                if let Err(e) =
                    handle_connection(stream, dispatch, notify_rx, config, limits, conn_shutdown)
                        .await
                {
                    tracing::debug!(peer = %peer, error = %e, "Electrum connection ended");
                }
                return;
            };
            // Bound the TLS handshake so a half-open client can't sit on a
            // connection permit forever (review-round-1 M2).
            let handshake_timeout = config.request_timeout;
            let tls_stream =
                match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!(peer = %peer, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_elapsed) => {
                        // One line per silent socket is a client's to
                        // drive, so it is budgeted.
                        static TIMEOUTS: WarnBudget = WarnBudget::new(5, Duration::from_secs(60));
                        if let Some(suppressed) = TIMEOUTS.tick() {
                            tracing::warn!(
                                target = "electrum::server",
                                peer = %peer,
                                timeout_secs = handshake_timeout.as_secs(),
                                suppressed,
                                "TLS handshake timed out — closing connection",
                            );
                        }
                        return;
                    }
                };
            // mTLS post-handshake hooks (audit log + allowlist check) only
            // run when mTLS is enabled. On a plain-TLS surface there is no
            // peer cert, so `check_peer_allowed` against any non-empty
            // allowlist would reject every connection — review C2.
            // Config-load validation (review C3) already refuses a non-empty
            // allowlist without mTLS, so this gate is also defense-in-depth.
            if config.mtls_enabled {
                let (_, server_conn) = tls_stream.get_ref();
                if let Some(subject) = tls_config::peer_subject_label(server_conn) {
                    tracing::info!(
                        peer = %peer,
                        subject = %subject,
                        "Electrum mTLS client accepted",
                    );
                }
                if let Err(rej) = tls_config::check_peer_allowed(server_conn, &allow) {
                    tracing::warn!(
                        peer = %peer,
                        subject = %rej.subject_label,
                        "Electrum mTLS client rejected by allowlist",
                    );
                    return;
                }
            }
            let (dispatch, notify_rx) = factory(ctx);
            if let Err(e) = handle_connection(
                tls_stream,
                dispatch,
                notify_rx,
                config,
                limits,
                conn_shutdown,
            )
            .await
            {
                tracing::debug!(peer = %peer, error = %e, "Electrum TLS connection ended");
            }
        });
    }
}

/// Accept on whichever of `listeners` has a connection first; never ready
/// when there are none.
async fn accept_any(listeners: &[TcpListener]) -> io::Result<(TcpStream, SocketAddr)> {
    if listeners.is_empty() {
        return std::future::pending().await;
    }
    std::future::poll_fn(|cx| {
        for listener in listeners {
            if let std::task::Poll::Ready(accept) = listener.poll_accept(cx) {
                return std::task::Poll::Ready(accept);
            }
        }
        std::task::Poll::Pending
    })
    .await
}

/// Log a connection a PROXY protocol listener refused, at most 5 lines a
/// minute.
fn warn_proxy_refusal(peer: SocketAddr, why: &str) {
    static REFUSED: WarnBudget = WarnBudget::new(5, Duration::from_secs(60));
    if let Some(suppressed) = REFUSED.tick() {
        tracing::warn!(
            peer = %peer,
            suppressed,
            "Electrum PROXY protocol listener refused a connection: {why}",
        );
    }
}

/// A connection's per-client limits, applied to each request before it is
/// dispatched.
#[derive(Clone, Debug)]
pub(crate) struct ConnLimits {
    pub(crate) client: ClientAddr,
    /// `-electrumratelimit`; `None` when off or the client is local.
    pub(crate) rate: Option<Arc<KeyedRate>>,
    /// The broadcast limit shared with Esplora.
    pub(crate) broadcast: Option<Arc<BroadcastLimiter>>,
    /// `-electrummaxbroadcastpackagetxs`: a package is charged at most this
    /// many transactions, since a longer one is refused unbroadcast.
    pub(crate) max_package: usize,
}

impl ConnLimits {
    /// No limits, for tests.
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self {
            client: ClientAddr::direct(std::net::Ipv4Addr::LOCALHOST.into()),
            rate: None,
            broadcast: None,
            max_package: crate::config::DEFAULT_MAX_BROADCAST_PACKAGE_TXS,
        }
    }

    /// Admit `req`, or the error to answer it with instead. A request is one
    /// token of `-electrumratelimit`; a broadcast is also one transaction of
    /// the broadcast limit, a package one per transaction.
    fn admit(&self, req: &Request) -> Result<(), JsonRpcError> {
        if let Some(rate) = &self.rate {
            rate.try_take(self.client.key(), 1.0).map_err(|wait| {
                JsonRpcError::rate_limited("request rate limit", retry_secs(wait))
            })?;
        }
        if let Some(limiter) = &self.broadcast
            && let Some(n) = broadcast_count(req, self.max_package)
        {
            limiter.check(&self.client, n).map_err(|r| {
                JsonRpcError::rate_limited(
                    if r.total {
                        "broadcast limit for all clients"
                    } else {
                        "broadcast limit"
                    },
                    retry_secs(r.retry_after),
                )
            })?;
        }
        Ok(())
    }
}

/// The transactions `req` would broadcast, or `None` when it is not a
/// broadcast. A package's count is its array's length, at least 1 and at
/// most `max_package`.
fn broadcast_count(req: &Request, max_package: usize) -> Option<usize> {
    match req.method.as_str() {
        "blockchain.transaction.broadcast" => Some(1),
        "blockchain.transaction.broadcast_package" => {
            let n = req
                .params
                .as_ref()
                .and_then(|p| p.get(0))
                .and_then(Value::as_array)
                .map_or(1, Vec::len);
            Some(n.clamp(1, max_package.max(1)))
        }
        _ => None,
    }
}

/// Handle a single connection until EOF, error, or shutdown.
///
/// Read loop is bounded:
/// - per-line size: [`MAX_LINE_BYTES`] (1 MiB)
/// - per-server connection count: enforced by the caller's semaphore
///   permit (not visible inside this fn)
///
/// Three select arms:
/// - `shutdown` — flipped from outside, returns immediately.
/// - `notify_rx` — subscription forwarders push notification JSON
///   lines here; we write them straight to the wire.
/// - `read_line_bounded` — inbound request from the client; parse,
///   dispatch, write response.
async fn handle_connection<S>(
    stream: S,
    dispatch: BoxedDispatch,
    mut notify_rx: mpsc::Receiver<String>,
    config: Arc<ElectrumConfig>,
    limits: ConnLimits,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), FramingError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let request_timeout = config.request_timeout;
    let max_batch = config.max_batch_requests;
    let max_reply = config.max_reply_bytes;
    // Out only while a request runs on the blocking pool.
    let mut dispatch = Some(dispatch);
    // Moved on by each complete request line only: a notification written
    // to the client, or part of a line, leaves it where it is.
    let idle_timeout = config.idle_timeout.map(node::http_serve::clamp_timeout);
    let idle = tokio::time::sleep(idle_timeout.unwrap_or_default());
    tokio::pin!(idle);

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => return Ok(()),
            () = &mut idle, if idle_timeout.is_some() => {
                tracing::debug!(
                    target = "electrum::server",
                    timeout_secs = idle_timeout.unwrap_or_default().as_secs(),
                    "no request within the idle timeout — closing connection",
                );
                let _ = tokio::time::timeout(request_timeout, write_half.shutdown()).await;
                return Ok(());
            }
            Some(notif_json) = notify_rx.recv() => {
                // Bound the write so a stuck reader can't pin the
                // task indefinitely (review-round-1 M2).
                match tokio::time::timeout(
                    request_timeout,
                    write_line(&mut write_half, &notif_json),
                ).await {
                    Ok(res) => res?,
                    Err(_elapsed) => {
                        tracing::warn!(
                            target = "electrum::server",
                            timeout_secs = request_timeout.as_secs(),
                            "notification write timed out — closing connection",
                        );
                        return Ok(());
                    }
                }
            }
            line = read_line_bounded(&mut reader, &mut buf, MAX_LINE_BYTES) => {
                // The read has no deadline of its own: the idle timeout
                // above closes a connection that completes no line in time,
                // however many bytes of one it sends (#1433).
                let line = match line {
                    Ok(s) => s.to_string(),
                    Err(FramingError::Closed) => return Ok(()),
                    Err(e) => return Err(e),
                };
                // `read_line_bounded` deliberately does not clear `buf` on
                // entry: it is where a partially-read line survives this
                // `select!` cancelling the read arm mid-line. Now that the line
                // has been copied out, and only now, reset it for the next one.
                buf.clear();
                // The handlers are synchronous (RocksDB and flat-file
                // reads), so the request runs on the blocking pool, not on
                // this task: on the task it held an API-runtime worker for
                // as long as it took, and the timeout around it could never
                // fire because the dispatch finished on its first poll.
                let mut owned = dispatch.take().expect("the dispatch comes back after every request");
                let job_limits = limits.clone();
                // Shared with the job, so a request that fails or times out
                // can still be answered under its own id.
                let line: Arc<str> = Arc::from(line);
                let job_line = Arc::clone(&line);
                let mut job = tokio::task::spawn_blocking(move || {
                    let resp = process_request_limited(&mut owned, &job_line, max_batch, max_reply, &job_limits);
                    (owned, resp)
                });
                let response = match tokio::time::timeout(request_timeout, &mut job).await {
                    Ok(Ok((owned, resp))) => {
                        dispatch = Some(owned);
                        resp
                    }
                    Ok(Err(e)) => {
                        // A panicking handler takes the connection's state
                        // (its subscriptions) with it. The client is still
                        // told, under its request's id, before the close.
                        tracing::warn!(
                            target = "electrum::server",
                            error = %e,
                            "request handler failed — closing connection",
                        );
                        if let Some(resp_json) = failed_reply(
                            &line,
                            max_batch,
                            &JsonRpcError::internal("request handler failed"),
                        ) {
                            let _ = tokio::time::timeout(request_timeout, async {
                                write_line(&mut write_half, &resp_json).await?;
                                write_half.shutdown().await.map_err(FramingError::from)
                            })
                            .await;
                        }
                        return Ok(());
                    }
                    Err(_elapsed) => {
                        let err = JsonRpcError::bad_request(format!(
                            "request timed out after {}s", request_timeout.as_secs()
                        ));
                        // Under the request's own id (each request's, for a
                        // batch): an error with a null id matches no request,
                        // so a client drops it as an unsolicited line and
                        // sees only the close.
                        let resp_json = failed_reply(&line, max_batch, &err).unwrap_or_default();
                        tracing::warn!(
                            target = "electrum::server",
                            timeout_secs = request_timeout.as_secs(),
                            "request timed out — closing connection",
                        );
                        // The work cannot be interrupted and the connection's
                        // state is inside it, so answer, close the stream, and
                        // keep this task (and its connection slot) until the
                        // work ends. A client that reconnects after every
                        // timeout therefore cannot run more handlers at once
                        // than `--electrummaxconns`.
                        let _ = tokio::time::timeout(request_timeout, async {
                            if !resp_json.is_empty() {
                                write_line(&mut write_half, &resp_json).await?;
                            }
                            write_half.shutdown().await.map_err(FramingError::from)
                        })
                        .await;
                        loop {
                            tokio::select! {
                                _ = &mut job => return Ok(()),
                                changed = shutdown.changed() => {
                                    if changed.is_err() || *shutdown.borrow() {
                                        return Ok(());
                                    }
                                }
                            }
                        }
                    }
                };
                if let Some(timeout) = idle_timeout {
                    idle.as_mut().reset(tokio::time::Instant::now() + timeout);
                }
                let Processed { reply, close } = response;
                if let Some(resp_json) = reply {
                    match tokio::time::timeout(
                        request_timeout,
                        write_line(&mut write_half, &resp_json),
                    ).await {
                        Ok(res) => res?,
                        Err(_elapsed) => {
                            tracing::warn!(
                                target = "electrum::server",
                                timeout_secs = request_timeout.as_secs(),
                                "response write timed out — closing connection",
                            );
                            return Ok(());
                        }
                    }
                }
                if close {
                    // `server.version` found no version in common: the spec
                    // says the server closes the connection.
                    let _ = tokio::time::timeout(request_timeout, write_half.shutdown()).await;
                    return Ok(());
                }
            }
        }
    }
}

/// Parse + dispatch + serialize. The reply is `None` for notifications
/// (requests with no `id`) since the spec says we don't reply, and
/// also `None` when a batch contained ONLY notifications. Handles
/// both single requests and batch arrays per JSON-RPC 2.0 §6.
///
/// A notification is not dispatched at all. Electrum clients never send
/// one, and running its handler only to drop the reply let a client that
/// never reads keep the server busy: no reply is ever written, so the
/// write backpressure that holds back a client that stops reading never
/// applies, and each batch line could carry `max_batch_requests` handler
/// calls of work.
///
/// `max_batch_requests` rejects oversized batches before dispatching
/// any element, preventing a single 1 MiB line from forcing the
/// server through thousands of method calls (review-round-1 M5). The
/// batch is counted as it is parsed, so an over-long one is refused
/// before it is built (#1419).
///
/// `max_reply_bytes` bounds a batch's reply. Each answer is serialized as
/// soon as it is produced and its value dropped, and once the reply passes
/// the budget the rest of the batch is not dispatched and the batch is
/// answered with one `response too large` error (#1413). A single request
/// is not held to it: its one answer is the largest thing it can make.
///
/// `limits` admits each request before it is dispatched (see
/// [`ConnLimits::admit`]); a refused one is answered with the error and not
/// run, and in a batch the requests beside it still are.
fn process_request_limited(
    dispatch: &mut BoxedDispatch,
    line: &str,
    max_batch_requests: usize,
    max_reply_bytes: usize,
    limits: &ConnLimits,
) -> Processed {
    let mut run = |req: Request| match limits.admit(&req) {
        Ok(()) => dispatch(req),
        Err(err) => Response::error(req.id.clone().unwrap_or(Value::Null), err),
    };
    match Requests::parse(line, max_batch_requests) {
        Ok(Requests::Single(req)) => {
            // A notification: not dispatched, not answered.
            if req.id.is_none() {
                return Processed::default();
            }
            let resp = run(req);
            Processed {
                reply: serde_json::to_string(&resp).ok(),
                close: resp.close,
            }
        }
        Ok(Requests::Batch(reqs)) => {
            // Dispatch each request; a notification gets neither a
            // response nor a dispatch. If the batch contained only
            // notifications, return None (no response written). A
            // response that closes the connection ends the batch: the
            // requests after it are not run.
            let mut reply = String::from("[");
            let mut answered = 0usize;
            let mut close = false;
            for req in reqs {
                if req.id.is_none() {
                    continue;
                }
                let resp = run(req);
                close = resp.close;
                let Ok(part) = serde_json::to_string(&resp) else {
                    return Processed { reply: None, close };
                };
                drop(resp);
                // The separator before it and the closing bracket.
                if reply.len() + part.len() + 2 > max_reply_bytes {
                    let resp = Response::error(
                        Value::Null,
                        JsonRpcError::response_too_large(max_reply_bytes),
                    );
                    // A closing answer still closes the connection,
                    // even when its reply is replaced by the error.
                    return Processed {
                        reply: serde_json::to_string(&resp).ok(),
                        close,
                    };
                }
                if answered > 0 {
                    reply.push(',');
                }
                reply.push_str(&part);
                answered += 1;
                if close {
                    break;
                }
            }
            Processed {
                reply: (answered > 0).then(|| {
                    reply.push(']');
                    reply
                }),
                close,
            }
        }
        Err(err) => {
            let resp = Response::error(Value::Null, err);
            Processed {
                reply: serde_json::to_string(&resp).ok(),
                close: false,
            }
        }
    }
}

/// The answer to a line whose requests were not answered because their
/// work failed or ran past the request timeout: `err` under each request's
/// own id, as the line would have been answered. A single request gets one
/// error object, a batch an array of one error per request in it, and a
/// line of notifications only gets nothing. A line that does not parse
/// cannot get here (its parse error is answered at once), so the null-id
/// error for it is only a fallback.
///
/// The ids are read again from the line rather than kept from the job, so a
/// request that runs inside its timeout costs nothing extra.
fn failed_reply(line: &str, max_batch: usize, err: &JsonRpcError) -> Option<String> {
    match Requests::parse(line, max_batch) {
        Ok(Requests::Single(req)) => {
            let id = req.id?;
            serde_json::to_string(&Response::error(id, err.clone())).ok()
        }
        Ok(Requests::Batch(reqs)) => {
            let answers: Vec<Response> = reqs
                .into_iter()
                .filter_map(|req| req.id)
                .map(|id| Response::error(id, err.clone()))
                .collect();
            if answers.is_empty() {
                return None;
            }
            serde_json::to_string(&answers).ok()
        }
        Err(_) => serde_json::to_string(&Response::error(Value::Null, err.clone())).ok(),
    }
}

/// What one inbound line produced: the line to write back, if any, and
/// whether the connection closes after it.
#[derive(Debug, Default, PartialEq)]
struct Processed {
    reply: Option<String>,
    close: bool,
}

/// Render a JSON-RPC notification as a writeable line. Used by
/// subscription forwarders that build notifications and send them
/// onto the per-connection mpsc; living here keeps the wire-frame
/// construction single-sourced.
pub fn render_notification(n: &Notification) -> Result<String, serde_json::Error> {
    serde_json::to_string(n)
}

async fn reject_overflow(stream: TcpStream) -> io::Result<()> {
    // Code 1 (bad_request): mirrors electrs's "client overload" wire
    // shape — clients see a structured error and can retry with backoff
    // instead of treating the close as a network failure.
    let err = JsonRpcError::bad_request("server is at connection capacity; please retry shortly");
    reject_with(stream, err).await
}

/// Write `err` as one JSON-RPC error line and close.
async fn reject_with(mut stream: TcpStream, err: JsonRpcError) -> io::Result<()> {
    let resp = Response::error(Value::Null, err);
    if let Ok(s) = serde_json::to_string(&resp) {
        let _ = stream.write_all(s.as_bytes()).await;
        let _ = stream.write_all(b"\n").await;
        let _ = stream.flush().await;
    }
    stream.shutdown().await
}

#[cfg(test)]
#[path = "server_electrumbounds_tests.rs"]
mod electrumbounds_tests;

#[cfg(test)]
#[path = "server_proxy_tests.rs"]
mod proxy_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// [`process_request_limited`] with no per-client limits.
    fn process_request(
        dispatch: &mut BoxedDispatch,
        line: &str,
        max_batch_requests: usize,
        max_reply_bytes: usize,
    ) -> Processed {
        process_request_limited(
            dispatch,
            line,
            max_batch_requests,
            max_reply_bytes,
            &ConnLimits::none(),
        )
    }

    /// A notification (no `id`) is not dispatched, alone or in a batch, and
    /// gets no reply; the requests beside it in the batch are dispatched and
    /// answered. Perturbation: dispatch notifications again and the count
    /// is 4, not 1.
    #[test]
    fn notifications_are_not_dispatched() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let mut dispatch: BoxedDispatch = Box::new(move |req: Request| {
            counter.fetch_add(1, Ordering::SeqCst);
            Response::success(req.id.clone().unwrap_or(Value::Null), json!(null))
        });
        let note = json!({"jsonrpc":"2.0","method":"blockchain.headers.subscribe","params":[]});
        let req = json!({"jsonrpc":"2.0","id":7,"method":"server.ping","params":[]});

        assert_eq!(
            process_request(&mut dispatch, &note.to_string(), 10, usize::MAX).reply,
            None
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a lone notification runs nothing"
        );

        let only_notes = json!([note, note]).to_string();
        assert_eq!(
            process_request(&mut dispatch, &only_notes, 10, usize::MAX).reply,
            None
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a batch of notifications runs nothing"
        );

        let mixed = json!([note, req, note]).to_string();
        let reply = process_request(&mut dispatch, &mixed, 10, usize::MAX)
            .reply
            .expect("the request is answered");
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply.as_array().map(Vec::len), Some(1), "{reply}");
        assert_eq!(reply[0]["id"], 7);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "only the request ran");
    }
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn echo_factory() -> ConnectionFactory {
        Arc::new(|_ctx: ConnContext| {
            let (_tx, rx) = mpsc::channel(1);
            let dispatch: BoxedDispatch = Box::new(|req: Request| {
                Response::success(
                    req.id.clone().unwrap_or(Value::Null),
                    json!({ "method": req.method, "params": req.params }),
                )
            });
            (dispatch, rx)
        })
    }

    /// Factory whose dispatch closure forwards a fixed notification
    /// to the connection's notify_rx every time it's called. Used by
    /// the notification round-trip test below.
    fn notifying_factory() -> ConnectionFactory {
        Arc::new(|_ctx: ConnContext| {
            let (tx, rx) = mpsc::channel(8);
            let tx_for_dispatch = tx.clone();
            let dispatch: BoxedDispatch = Box::new(move |req: Request| {
                // After processing, push a server-pushed notification
                // for the same method. Sync send so the test can
                // observe it on the next select tick.
                let notif = Notification::new(
                    "blockchain.headers.subscribe",
                    json!([{"height": 1, "hex": ""}]),
                );
                let _ = tx_for_dispatch.try_send(serde_json::to_string(&notif).unwrap());
                Response::success(req.id.clone().unwrap_or(Value::Null), Value::Null)
            });
            (dispatch, rx)
        })
    }

    fn fixed_config() -> ElectrumConfig {
        ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            max_conns: 4,
            ..Default::default()
        }
    }

    async fn write_request(stream: &mut TcpStream, req: &Value) {
        let s = serde_json::to_string(req).unwrap();
        stream.write_all(s.as_bytes()).await.unwrap();
        stream.write_all(b"\n").await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn read_response_line(reader: &mut tokio::io::BufReader<TcpStream>) -> String {
        let mut buf = String::new();
        let n = reader.read_line(&mut buf).await.unwrap();
        assert!(n > 0, "EOF before response arrived");
        buf.trim_end_matches('\n').to_string()
    }

    /// Answers `close.me` with a response that closes the connection, and
    /// echoes every other method.
    fn closing_factory() -> ConnectionFactory {
        Arc::new(|_ctx: ConnContext| {
            let (_tx, rx) = mpsc::channel(1);
            let dispatch: BoxedDispatch = Box::new(|req: Request| {
                let id = req.id.clone().unwrap_or(Value::Null);
                if req.method == "close.me" {
                    Response::error(id, JsonRpcError::bad_request("bye")).closing()
                } else {
                    Response::success(id, json!(req.method))
                }
            });
            (dispatch, rx)
        })
    }

    /// A closing response ends a batch: the requests after it are not run,
    /// and the reply holds the responses up to and including it.
    #[test]
    fn a_closing_response_ends_the_batch() {
        let mut dispatch = (closing_factory())(ConnContext::local(1)).0;
        let batch = json!([
            {"id": 1, "method": "a"},
            {"id": 2, "method": "close.me"},
            {"id": 3, "method": "b"},
        ]);
        let out = process_request(&mut dispatch, &batch.to_string(), 10, usize::MAX);
        assert!(out.close);
        let reply: Value = serde_json::from_str(&out.reply.unwrap()).unwrap();
        assert_eq!(reply.as_array().map(Vec::len), Some(2), "{reply}");
        assert_eq!(reply[1]["error"]["message"], "bye");
        let single = process_request(&mut dispatch, r#"{"id":1,"method":"a"}"#, 10, usize::MAX);
        assert!(!single.close);
    }

    /// A closing answer that crosses the reply budget still closes the
    /// connection: the error replaces the reply, not the close.
    /// Perturbation: return `close: false` from the over-budget branch.
    #[test]
    fn a_closing_answer_over_the_budget_still_closes() {
        let mut dispatch = (closing_factory())(ConnContext::local(1)).0;
        let batch = json!([
            {"id": 1, "method": "a"},
            {"id": 2, "method": "close.me"},
            {"id": 3, "method": "b"},
        ]);
        // Room for the first answer (as a one-element batch reply, plus
        // the separator the check reserves), not the second.
        let first = process_request(&mut dispatch, r#"[{"id":1,"method":"a"}]"#, 10, usize::MAX)
            .reply
            .unwrap()
            .len();
        let out = process_request(&mut dispatch, &batch.to_string(), 10, first + 1);
        assert!(out.close, "the closing answer must still close");
        let reply: Value = serde_json::from_str(&out.reply.unwrap()).unwrap();
        assert!(
            reply["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("response too large"),
            "{reply}"
        );
    }

    /// A dispatch that answers `tx.get` with `params[0]` bytes of hex, the
    /// shape of a `blockchain.transaction.get` answer, and `merkle` with
    /// the shape of a `blockchain.transaction.get_merkle` answer for a
    /// block of a few thousand transactions; it counts its calls.
    fn sized_dispatch(calls: Arc<std::sync::atomic::AtomicUsize>) -> BoxedDispatch {
        Box::new(move |req: Request| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let id = req.id.clone().unwrap_or(Value::Null);
            let size = req.params.as_ref().and_then(|p| p[0].as_u64()).unwrap_or(0);
            match req.method.as_str() {
                "tx.get" => Response::success(id, json!("ab".repeat(size as usize / 2))),
                _ => Response::success(
                    id,
                    json!({
                        "block_height": 900_000,
                        "merkle": vec!["00".repeat(32); 12],
                        "pos": 1234,
                    }),
                ),
            }
        })
    }

    /// A batch whose answers pass the reply budget is answered with one
    /// `response too large` error, and the requests after the one that
    /// crossed it are not run (#1413). Perturbation: drop the budget check
    /// and the reply holds all 345 answers.
    #[test]
    fn a_batch_over_the_reply_budget_gets_one_error_and_stops() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let mut dispatch = sized_dispatch(calls.clone());
        // 345 requests for the hex of a 4 MB transaction, shrunk 1000-fold:
        // 8,000 bytes of hex each against a budget of 50,000 bytes.
        let batch: Vec<Value> = (0..345)
            .map(|i| json!({"id": i, "method": "tx.get", "params": [8_000]}))
            .collect();
        let out = process_request(&mut dispatch, &json!(batch).to_string(), 345, 50_000);
        let reply: Value = serde_json::from_str(&out.reply.unwrap()).unwrap();
        assert_eq!(reply["id"], Value::Null, "{reply}");
        assert_eq!(reply["error"]["code"], -32600);
        assert_eq!(
            reply["error"]["message"],
            "response too large (over 50000 bytes)"
        );
        assert!(!out.close);
        assert_eq!(calls.load(Ordering::SeqCst), 7, "dispatching stopped");
    }

    /// The budget counts the reply as written: a batch whose reply is
    /// exactly the budget is answered, one byte under it is not.
    #[test]
    fn the_reply_budget_is_the_written_length() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut dispatch = sized_dispatch(calls);
        let line = json!([
            {"id": 1, "method": "tx.get", "params": [100]},
            {"id": 2, "method": "tx.get", "params": [100]},
        ])
        .to_string();
        let full = process_request(&mut dispatch, &line, 10, usize::MAX)
            .reply
            .unwrap();
        let at = process_request(&mut dispatch, &line, 10, full.len());
        assert_eq!(at.reply.as_deref(), Some(full.as_str()));
        let under = process_request(&mut dispatch, &line, 10, full.len() - 1);
        assert!(under.reply.unwrap().contains("response too large"));
    }

    /// The default budget clears the largest pages a wallet sends: 250
    /// `get_merkle` answers, 100 answers carrying 50 KB transactions, and
    /// one batch with the hex of a transaction of the largest possible
    /// size. The reply is the JSON array of the answers, byte for byte.
    #[test]
    fn the_default_reply_budget_clears_wallet_sized_batches() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut dispatch = sized_dispatch(calls);
        let budget = crate::config::DEFAULT_MAX_REPLY_BYTES;
        let max_batch = crate::config::DEFAULT_MAX_BATCH_REQUESTS;
        for (method, count, size) in [
            ("merkle", 250, 0),
            ("tx.get", 100, 100_000),
            ("tx.get", 1, 8_000_000),
        ] {
            let batch: Vec<Value> = (0..count)
                .map(|i| json!({"id": i, "method": method, "params": [size]}))
                .collect();
            let line = json!(batch).to_string();
            let reply = process_request(&mut dispatch, &line, max_batch, budget)
                .reply
                .unwrap();
            let expected: Vec<Response> = batch
                .into_iter()
                .map(|r| dispatch(serde_json::from_value(r).unwrap()))
                .collect();
            assert_eq!(reply, serde_json::to_string(&expected).unwrap(), "{method}");
        }
    }

    /// The closing response is written, then the server closes the
    /// connection. Perturbation: ignore `close` and the read after the
    /// reply times out instead of seeing EOF.
    #[tokio::test]
    async fn a_closing_response_is_written_then_the_connection_closes() {
        let server = ElectrumServer::bind_with_factory(fixed_config(), closing_factory())
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_request(&mut stream, &json!({"id": 1, "method": "ping.first"})).await;
        write_request(&mut stream, &json!({"id": 2, "method": "close.me"})).await;
        let mut reader = tokio::io::BufReader::new(stream);
        let first: Value = serde_json::from_str(&read_response_line(&mut reader).await).unwrap();
        assert_eq!(first["result"], "ping.first");
        let second: Value = serde_json::from_str(&read_response_line(&mut reader).await).unwrap();
        assert_eq!(second["error"]["message"], "bye");
        let mut rest = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut rest))
            .await
            .expect("the server closes the connection")
            .unwrap_or(0);
        assert_eq!(n, 0, "nothing after the closing response: {rest:?}");

        sd_tx.send(true).unwrap();
        let _ = join.await;
    }

    #[tokio::test]
    async fn server_round_trips_a_request() {
        let cfg = fixed_config();
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_request(
            &mut stream,
            &json!({"jsonrpc":"2.0","id":7,"method":"server.ping","params":[]}),
        )
        .await;

        let mut reader = tokio::io::BufReader::new(stream);
        let line = read_response_line(&mut reader).await;
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], 7);
        assert_eq!(v["result"]["method"], "server.ping");

        sd_tx.send(true).unwrap();
        join.await.unwrap();
    }

    #[tokio::test]
    async fn server_returns_parse_error_with_null_id() {
        let cfg = fixed_config();
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"not json\n").await.unwrap();
        stream.flush().await.unwrap();
        let mut reader = tokio::io::BufReader::new(stream);
        let line = read_response_line(&mut reader).await;
        let v: Value = serde_json::from_str(&line).unwrap();
        assert!(v["id"].is_null());
        assert_eq!(v["error"]["code"], -32700);

        sd_tx.send(true).unwrap();
        join.await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_closes_listener_promptly() {
        let cfg = fixed_config();
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let _addr = server.local_addr().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));
        sd_tx.send(true).unwrap();
        let res = tokio::time::timeout(std::time::Duration::from_millis(500), join).await;
        assert!(res.is_ok(), "shutdown didn't close serve() in 500ms");
    }

    #[tokio::test]
    async fn at_capacity_rejection_response() {
        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            max_conns: 1,
            ..Default::default()
        };
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        let hold_stream = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let stream2 = TcpStream::connect(addr).await.unwrap();
        let mut reader2 = tokio::io::BufReader::new(stream2);
        let line = read_response_line(&mut reader2).await;
        let v: Value = serde_json::from_str(&line).unwrap();
        // Reject uses electrs-style BadRequest (code 1) for at-capacity
        // refusal — same code path electrs uses for any handler-level
        // refusal so client retry/backoff logic doesn't have to special-
        // case our overflow signal.
        assert_eq!(v["error"]["code"], 1);

        drop(hold_stream);
        sd_tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), join).await;
    }

    #[tokio::test]
    async fn tls_round_trips_a_request() {
        use std::io::Write;
        use tokio_rustls::TlsConnector;
        use tokio_rustls::rustls::ClientConfig;
        use tokio_rustls::rustls::pki_types::ServerName;

        // Generate a self-signed cert with rcgen and write it + the
        // private key to temp PEM files. ElectrumServer reads from
        // disk so this exercises the same load_certs / load_private_key
        // path as production.
        let san = ["localhost".to_string()];
        let cert = rcgen::generate_simple_self_signed(san).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::File::create(&cert_path)
            .unwrap()
            .write_all(cert.cert.pem().as_bytes())
            .unwrap();
        std::fs::File::create(&key_path)
            .unwrap()
            .write_all(cert.key_pair.serialize_pem().as_bytes())
            .unwrap();

        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_cert_path: Some(cert_path),
            tls_key_path: Some(key_path),
            max_conns: 4,
            ..Default::default()
        };
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let tls_addr = server.local_tls_addr().unwrap().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        // Trust the test's self-signed cert in the client store.
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        let der = cert.cert.der().clone();
        roots.add(der).unwrap();
        let client_cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let dnsname = ServerName::try_from("localhost").unwrap();
        let mut tls_stream = connector.connect(dnsname, tcp).await.unwrap();
        let req = json!({"jsonrpc":"2.0","id":42,"method":"server.ping","params":[]});
        let s = serde_json::to_string(&req).unwrap();
        tls_stream.write_all(s.as_bytes()).await.unwrap();
        tls_stream.write_all(b"\n").await.unwrap();
        tls_stream.flush().await.unwrap();
        let mut reader = tokio::io::BufReader::new(tls_stream);
        let mut line = String::new();
        tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
            .await
            .unwrap();
        let v: Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(v["id"], 42);
        assert_eq!(v["result"]["method"], "server.ping");

        sd_tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), join).await;
    }

    #[tokio::test]
    async fn tls_partial_config_is_a_hard_error() {
        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_cert_path: None, // missing key path too
            tls_key_path: None,
            ..Default::default()
        };
        let result = ElectrumServer::bind_with_factory(cfg, echo_factory()).await;
        assert!(matches!(result, Err(ElectrumServerError::TlsMissingPaths)));
    }

    /// Mint a CA + a leaf signed by it. The CA cert is what the
    /// server's mTLS verifier trusts; the leaf is what the client
    /// presents during handshake. rcgen 0.13 splits "CA" from "leaf"
    /// via `KeyUsagePurpose::KeyCertSign` and a callback to
    /// `signed_by`.
    fn mint_ca_and_leaf(
        leaf_dns: &str,
    ) -> (
        rcgen::Certificate, // CA root
        rcgen::KeyPair,     // CA key (needed to sign more leaves)
        rcgen::Certificate, // leaf signed by CA
        rcgen::KeyPair,     // leaf private key
    ) {
        // CA
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test-ca");
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        // Leaf
        let mut leaf_params = rcgen::CertificateParams::new(vec![leaf_dns.to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, leaf_dns);
        let leaf_kp = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_kp, &ca_cert, &ca_kp).unwrap();
        (ca_cert, ca_kp, leaf_cert, leaf_kp)
    }

    fn write_file(path: &std::path::Path, body: &str) {
        use std::io::Write;
        std::fs::File::create(path)
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
    }

    /// Helper to build a client `TlsConnector` that trusts `ca_cert`
    /// and (optionally) presents a leaf cert + key during handshake.
    fn client_connector(
        ca_cert: &rcgen::Certificate,
        client_id: Option<(&rcgen::Certificate, &rcgen::KeyPair)>,
    ) -> tokio_rustls::TlsConnector {
        use tokio_rustls::TlsConnector;
        use tokio_rustls::rustls::ClientConfig;
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let builder = ClientConfig::builder().with_root_certificates(roots);
        let client_cfg = match client_id {
            Some((leaf, kp)) => {
                let leaf_der: CertificateDer<'static> = leaf.der().clone();
                let key_der: PrivateKeyDer<'static> =
                    PrivatePkcs8KeyDer::from(kp.serialize_der()).into();
                builder
                    .with_client_auth_cert(vec![leaf_der], key_der)
                    .unwrap()
            }
            None => builder.with_no_client_auth(),
        };
        TlsConnector::from(Arc::new(client_cfg))
    }

    /// Helper: run an Electrum request over a `tokio_rustls`-backed
    /// connection, asserting that the round trip completes. Used by
    /// the mTLS-happy-path tests below.
    async fn run_electrum_ping_over_tls(
        connector: tokio_rustls::TlsConnector,
        addr: SocketAddr,
        dns: &str,
    ) -> Value {
        use tokio_rustls::rustls::pki_types::ServerName;
        let tcp = TcpStream::connect(addr).await.unwrap();
        let dnsname = ServerName::try_from(dns.to_string()).unwrap();
        let mut tls_stream = connector.connect(dnsname, tcp).await.unwrap();
        let req = json!({"jsonrpc":"2.0","id":7,"method":"server.ping","params":[]});
        let s = serde_json::to_string(&req).unwrap();
        tls_stream.write_all(s.as_bytes()).await.unwrap();
        tls_stream.write_all(b"\n").await.unwrap();
        tls_stream.flush().await.unwrap();
        let mut reader = tokio::io::BufReader::new(tls_stream);
        let mut line = String::new();
        tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
            .await
            .unwrap();
        serde_json::from_str(line.trim_end()).unwrap()
    }

    /// mTLS happy-path: server requires a client cert signed by the
    /// configured CA; the client presents a valid leaf; the request
    /// round-trips end to end.
    #[tokio::test]
    async fn mtls_round_trip_with_valid_client_cert() {
        let dir = tempfile::tempdir().unwrap();
        let (ca_cert, ca_kp, server_cert, server_kp) = mint_ca_and_leaf("localhost");
        // Mint a client leaf using the SAME CA root the server is
        // configured to trust.
        let mut client_params =
            rcgen::CertificateParams::new(vec!["alice.test".to_string()]).unwrap();
        client_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "alice.test");
        let client_kp = rcgen::KeyPair::generate().unwrap();
        let client_cert = client_params
            .signed_by(&client_kp, &ca_cert, &ca_kp)
            .unwrap();
        let server_cert_path = dir.path().join("server.pem");
        let server_key_path = dir.path().join("server.key.pem");
        let ca_path = dir.path().join("ca.pem");
        write_file(&server_cert_path, &server_cert.pem());
        write_file(&server_key_path, &server_kp.serialize_pem());
        write_file(&ca_path, &ca_cert.pem());

        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_cert_path: Some(server_cert_path),
            tls_key_path: Some(server_key_path),
            mtls_enabled: true,
            mtls_client_ca: Some(ca_path),
            max_conns: 4,
            ..Default::default()
        };
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let tls_addr = server.local_tls_addr().unwrap().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        let connector = client_connector(&ca_cert, Some((&client_cert, &client_kp)));
        let v = run_electrum_ping_over_tls(connector, tls_addr, "localhost").await;
        assert_eq!(v["id"], 7);
        assert_eq!(v["result"]["method"], "server.ping");

        sd_tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), join).await;
    }

    /// mTLS rejection: server requires a client cert; the client
    /// presents no cert. In TLS 1.3 the client's `connect()` may
    /// resolve locally before the server's verifier rejects, so we
    /// assert that the first application read returns an error /
    /// EOF rather than a JSON response.
    #[tokio::test]
    async fn mtls_rejects_handshake_without_client_cert() {
        use tokio_rustls::rustls::pki_types::ServerName;
        let dir = tempfile::tempdir().unwrap();
        let (ca_cert, _ca_kp, server_cert, server_kp) = mint_ca_and_leaf("localhost");
        let server_cert_path = dir.path().join("server.pem");
        let server_key_path = dir.path().join("server.key.pem");
        let ca_path = dir.path().join("ca.pem");
        write_file(&server_cert_path, &server_cert.pem());
        write_file(&server_key_path, &server_kp.serialize_pem());
        write_file(&ca_path, &ca_cert.pem());

        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_cert_path: Some(server_cert_path),
            tls_key_path: Some(server_key_path),
            mtls_enabled: true,
            mtls_client_ca: Some(ca_path),
            max_conns: 4,
            ..Default::default()
        };
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let tls_addr = server.local_tls_addr().unwrap().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        // Client trusts the CA but presents no client cert.
        let connector = client_connector(&ca_cert, None);
        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let dnsname = ServerName::try_from("localhost").unwrap();
        // Either `connect` itself errors (TLS 1.2 path), or it returns
        // Ok and the first read fails when the server's verifier
        // alert reaches the client (TLS 1.3 half-RTT). Both shapes
        // mean "the server refused this client" — we accept either.
        let assert_rejected = |outcome: Result<String, String>| {
            assert!(
                outcome.is_err(),
                "expected mTLS rejection, got JSON line: {outcome:?}"
            );
        };
        match connector.connect(dnsname, tcp).await {
            Err(_) => assert_rejected(Err("connect failed".into())),
            Ok(mut stream) => {
                let _ = stream
                    .write_all(
                        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.ping\",\"params\":[]}\n",
                    )
                    .await;
                let _ = stream.flush().await;
                let mut reader = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                let read = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line),
                )
                .await;
                let outcome: Result<String, String> = match read {
                    Ok(Ok(0)) => Err("EOF".into()),
                    Ok(Ok(_)) => Ok(line),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => panic!("read did not return promptly after server rejection"),
                };
                assert_rejected(outcome);
            }
        }

        sd_tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), join).await;
    }

    /// mTLS rejection: server requires CA-signed client cert; client
    /// presents a cert signed by a DIFFERENT CA. Server-side
    /// verifier rejects; in TLS 1.3 the rejection surfaces on the
    /// first read.
    #[tokio::test]
    async fn mtls_rejects_wrong_ca_client_cert() {
        use tokio_rustls::rustls::pki_types::ServerName;
        let dir = tempfile::tempdir().unwrap();
        let (good_ca, _good_ca_kp, server_cert, server_kp) = mint_ca_and_leaf("localhost");
        let (_other_ca, _other_ca_kp, other_leaf, other_leaf_kp) = mint_ca_and_leaf("alice.test");
        let server_cert_path = dir.path().join("server.pem");
        let server_key_path = dir.path().join("server.key.pem");
        let ca_path = dir.path().join("good-ca.pem");
        write_file(&server_cert_path, &server_cert.pem());
        write_file(&server_key_path, &server_kp.serialize_pem());
        write_file(&ca_path, &good_ca.pem());

        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_cert_path: Some(server_cert_path),
            tls_key_path: Some(server_key_path),
            mtls_enabled: true,
            mtls_client_ca: Some(ca_path),
            max_conns: 4,
            ..Default::default()
        };
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let tls_addr = server.local_tls_addr().unwrap().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        // Client presents a leaf signed by a DIFFERENT CA. Trust the
        // SERVER cert's CA so the *server-auth* half of the handshake
        // succeeds (so we exercise the client-auth rejection path).
        let connector = client_connector(&good_ca, Some((&other_leaf, &other_leaf_kp)));
        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let dnsname = ServerName::try_from("localhost").unwrap();
        // Same accept-both shape as the no-cert case above:
        // `connect()` may succeed locally in TLS 1.3 with the
        // rejection arriving on the first read.
        match connector.connect(dnsname, tcp).await {
            Err(_) => { /* connect-time rejection — accepted */ }
            Ok(mut stream) => {
                let _ = stream
                    .write_all(
                        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.ping\",\"params\":[]}\n",
                    )
                    .await;
                let _ = stream.flush().await;
                let mut reader = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                let read = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line),
                )
                .await;
                match read {
                    Ok(Ok(0)) => { /* EOF — expected */ }
                    Ok(Ok(_)) => panic!("expected mTLS rejection, got: {line:?}"),
                    Ok(Err(_)) => { /* IO error — expected */ }
                    Err(_) => panic!("read did not return promptly after server rejection"),
                }
            }
        }

        sd_tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), join).await;
    }

    /// Allowlist happy-path: server requires mTLS AND restricts
    /// principals to the named set. Client cert's CN matches one of
    /// them. The request round-trips end to end.
    #[tokio::test]
    async fn mtls_allowlist_accepts_matching_cn() {
        let dir = tempfile::tempdir().unwrap();
        let (ca_cert, ca_kp, server_cert, server_kp) = mint_ca_and_leaf("localhost");
        let mut client_params =
            rcgen::CertificateParams::new(vec!["alice.test".to_string()]).unwrap();
        client_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "alice");
        let client_kp = rcgen::KeyPair::generate().unwrap();
        let client_cert = client_params
            .signed_by(&client_kp, &ca_cert, &ca_kp)
            .unwrap();

        let server_cert_path = dir.path().join("server.pem");
        let server_key_path = dir.path().join("server.key.pem");
        let ca_path = dir.path().join("ca.pem");
        write_file(&server_cert_path, &server_cert.pem());
        write_file(&server_key_path, &server_kp.serialize_pem());
        write_file(&ca_path, &ca_cert.pem());

        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_cert_path: Some(server_cert_path),
            tls_key_path: Some(server_key_path),
            mtls_enabled: true,
            mtls_client_ca: Some(ca_path),
            mtls_client_allow: vec!["alice".to_string(), "bob".to_string()],
            max_conns: 4,
            ..Default::default()
        };
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let tls_addr = server.local_tls_addr().unwrap().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        let connector = client_connector(&ca_cert, Some((&client_cert, &client_kp)));
        let v = run_electrum_ping_over_tls(connector, tls_addr, "localhost").await;
        assert_eq!(v["id"], 7);

        sd_tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), join).await;
    }

    /// Allowlist rejection: handshake succeeds (cert is CA-signed),
    /// but the leaf's CN / SAN don't match the allowlist. The
    /// connection is dropped post-handshake. The client sees a clean
    /// disconnect with no data.
    #[tokio::test]
    async fn mtls_allowlist_rejects_unlisted_principal() {
        use tokio_rustls::rustls::pki_types::ServerName;
        let dir = tempfile::tempdir().unwrap();
        let (ca_cert, ca_kp, server_cert, server_kp) = mint_ca_and_leaf("localhost");
        let mut client_params =
            rcgen::CertificateParams::new(vec!["mallory.test".to_string()]).unwrap();
        client_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "mallory");
        let client_kp = rcgen::KeyPair::generate().unwrap();
        let client_cert = client_params
            .signed_by(&client_kp, &ca_cert, &ca_kp)
            .unwrap();

        let server_cert_path = dir.path().join("server.pem");
        let server_key_path = dir.path().join("server.key.pem");
        let ca_path = dir.path().join("ca.pem");
        write_file(&server_cert_path, &server_cert.pem());
        write_file(&server_key_path, &server_kp.serialize_pem());
        write_file(&ca_path, &ca_cert.pem());

        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_cert_path: Some(server_cert_path),
            tls_key_path: Some(server_key_path),
            mtls_enabled: true,
            mtls_client_ca: Some(ca_path),
            mtls_client_allow: vec!["alice".to_string(), "bob".to_string()],
            max_conns: 4,
            ..Default::default()
        };
        let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
            .await
            .unwrap();
        let tls_addr = server.local_tls_addr().unwrap().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        // Handshake succeeds — mallory has a valid CA-signed cert.
        // Post-handshake, the allowlist drops the connection before
        // any request can be dispatched. We assert the read returns
        // EOF rather than a response line.
        let connector = client_connector(&ca_cert, Some((&client_cert, &client_kp)));
        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let dnsname = ServerName::try_from("localhost").unwrap();
        let mut tls_stream = connector.connect(dnsname, tcp).await.unwrap();
        // Send a request; the server-side allowlist check should have
        // already dropped the connection, so this write may or may not
        // succeed (TCP-level race), but the subsequent read must see
        // EOF — no JSON response is forthcoming.
        let _ = tls_stream
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.ping\",\"params\":[]}\n")
            .await;
        let mut reader = tokio::io::BufReader::new(tls_stream);
        let mut line = String::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line),
        )
        .await;
        match read {
            Ok(Ok(0)) => { /* clean EOF — expected */ }
            Ok(Ok(_)) => panic!("expected EOF after allowlist drop, got: {line:?}"),
            Ok(Err(_)) => { /* IO error — also acceptable (peer reset) */ }
            Err(_) => panic!("read did not return promptly after allowlist drop"),
        }

        sd_tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), join).await;
    }

    /// Misconfiguration: `mtls_enabled=true` without a CA path is a
    /// hard error at server-construction time.
    #[tokio::test]
    async fn mtls_without_ca_is_a_hard_error() {
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        write_file(&cert_path, &cert.cert.pem());
        write_file(&key_path, &cert.key_pair.serialize_pem());
        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_cert_path: Some(cert_path),
            tls_key_path: Some(key_path),
            mtls_enabled: true,
            mtls_client_ca: None, // <-- the misconfiguration
            ..Default::default()
        };
        let result = ElectrumServer::bind_with_factory(cfg, echo_factory()).await;
        assert!(matches!(result, Err(ElectrumServerError::MtlsMissingCa)));
    }

    /// Misconfiguration: `mtls_enabled=true` without a TLS bind is a
    /// hard error at server-construction time.
    #[tokio::test]
    async fn mtls_without_tls_bind_is_a_hard_error() {
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        write_file(&ca_path, "fake");
        let cfg = ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: None,
            mtls_enabled: true,
            mtls_client_ca: Some(ca_path),
            ..Default::default()
        };
        let result = ElectrumServer::bind_with_factory(cfg, echo_factory()).await;
        assert!(matches!(result, Err(ElectrumServerError::MtlsWithoutTls)));
    }

    #[tokio::test]
    async fn server_pushes_notification_after_dispatch() {
        let cfg = fixed_config();
        let server = ElectrumServer::bind_with_factory(cfg, notifying_factory())
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let (sd_tx, sd_rx) = watch::channel(false);
        let join = tokio::spawn(server.serve(sd_rx));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_request(
            &mut stream,
            &json!({"jsonrpc":"2.0","id":1,"method":"blockchain.headers.subscribe","params":[]}),
        )
        .await;

        let mut reader = tokio::io::BufReader::new(stream);
        // First line is the response. Second line is the
        // server-pushed notification the dispatch closure scheduled.
        let line1 = read_response_line(&mut reader).await;
        let v1: Value = serde_json::from_str(&line1).unwrap();
        assert_eq!(v1["id"], 1);
        assert!(v1["result"].is_null());

        let line2 = read_response_line(&mut reader).await;
        let v2: Value = serde_json::from_str(&line2).unwrap();
        assert!(v2["id"].is_null(), "notification must have no id");
        assert_eq!(v2["method"], "blockchain.headers.subscribe");

        sd_tx.send(true).unwrap();
        join.await.unwrap();
    }
}
