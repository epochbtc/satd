//! A tonic connector that reaches the node through a SOCKS5 proxy
//! ([`StreamClientBuilder::socks5_proxy`](crate::StreamClientBuilder::socks5_proxy)).
//!
//! The endpoint's host name goes to the proxy unresolved (what `socks5h://`
//! means elsewhere), so an onion address works through Tor's SOCKS port and
//! no DNS query for the node leaves this machine. tonic puts TLS, when
//! configured, on top of the proxied stream, as it would on a direct one.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tonic::codegen::Service;
use tonic::codegen::http::Uri;

/// The proxy's address as the builder was given it, checked: `host:port`,
/// or the same with a `socks5h://` or `socks5://` scheme. Both schemes mean
/// the same here, because the host name is always left to the proxy.
pub(crate) fn parse_proxy(proxy: &str) -> Result<String, String> {
    let rest = match proxy.split_once("://") {
        Some(("socks5h" | "socks5", rest)) => rest,
        Some((scheme, _)) => {
            return Err(format!(
                "socks5_proxy: unsupported scheme {scheme:?}; give host:port (for Tor, \
                 127.0.0.1:9050), optionally as socks5h://host:port"
            ));
        }
        None => proxy,
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let port_ok = rest
        .rsplit_once(':')
        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0));
    if !port_ok || rest.contains('/') || rest.contains('@') {
        return Err(format!(
            "socks5_proxy: {proxy:?} is not host:port (for Tor, 127.0.0.1:9050)"
        ));
    }
    Ok(rest.to_string())
}

/// Whether a connection to `endpoint` through `proxy` is encrypted all the
/// way to the node by Tor, so that a bearer token may go without TLS.
///
/// Two things must hold:
/// - the endpoint is a v3 onion address, which is the service's public key:
///   only Tor can reach it, and the circuit ends at the holder of the key;
/// - the proxy is on loopback, because the token is in the clear between
///   this process and the proxy.
///
/// That the proxy is Tor is the caller's word: SOCKS5 has no way to ask.
/// Another kind of proxy (`ssh -D`, a VPN client) has no route to an onion
/// address, but could hand the name to a resolver that answers it, so the
/// docs of `socks5_proxy` say it must be Tor.
///
/// Without a proxy this is never asked: an onion name would then go to DNS,
/// where any resolver may answer it with an address of its own.
pub(crate) fn reaches_an_onion_service(endpoint: &str, proxy: &str) -> bool {
    // `Uri` is what tonic takes the host from, so this judges the host that
    // is dialled.
    let onion = endpoint
        .parse::<Uri>()
        .is_ok_and(|uri| uri.host().is_some_and(is_v3_onion));
    onion && parse_proxy(proxy).is_ok_and(|p| is_loopback(&p))
}

/// `<56 base32 characters>.onion`, with any subdomain labels before it.
fn is_v3_onion(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host.strip_suffix(".onion")
        .and_then(|rest| rest.rsplit('.').next())
        .is_some_and(|key| {
            key.len() == 56 && key.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        })
}

/// Whether a checked `host:port` proxy address is a loopback IP address.
/// A name does not count, `localhost` included: what it resolves to is only
/// known when it is dialled.
fn is_loopback(proxy: &str) -> bool {
    let host = proxy.rsplit_once(':').map_or(proxy, |(host, _)| host);
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Opens each connection of the channel through the proxy, reconnects
/// included.
#[derive(Clone, Debug)]
pub(crate) struct SocksConnector {
    proxy: String,
}

impl SocksConnector {
    pub(crate) fn new(proxy: String) -> Self {
        Self { proxy }
    }
}

impl Service<Uri> for SocksConnector {
    type Response = TokioIo<TcpStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let proxy = self.proxy.clone();
        Box::pin(async move {
            let host = uri.host().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "endpoint has no host")
            })?;
            // A bracketed IPv6 literal goes to the proxy as the address.
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
                Some("https") => 443,
                _ => 80,
            });
            let stream = tokio_socks::tcp::Socks5Stream::connect(proxy.as_str(), (host, port))
                .await
                .map_err(|e| io::Error::other(format!("SOCKS5 proxy {proxy}: {e}")))?
                .into_inner();
            stream.set_nodelay(true)?;
            Ok(TokioIo::new(stream))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{is_loopback, parse_proxy};

    #[test]
    fn a_proxy_is_host_and_port_with_an_optional_socks5_scheme() {
        assert_eq!(parse_proxy("127.0.0.1:9050").unwrap(), "127.0.0.1:9050");
        assert_eq!(
            parse_proxy("socks5h://127.0.0.1:9050").unwrap(),
            "127.0.0.1:9050"
        );
        assert_eq!(
            parse_proxy("socks5://localhost:9150/").unwrap(),
            "localhost:9150"
        );
        assert_eq!(parse_proxy("[::1]:9050").unwrap(), "[::1]:9050");
        for bad in [
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            ":9050",
            "http://127.0.0.1:9050",
            "socks4a://127.0.0.1:9050",
            "socks5h://user:pass@127.0.0.1:9050",
            "socks5h://127.0.0.1:9050/x",
        ] {
            assert!(parse_proxy(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn only_a_loopback_ip_address_is_loopback() {
        for p in ["127.0.0.1:9050", "127.1.2.3:9050", "[::1]:9050"] {
            assert!(is_loopback(&parse_proxy(p).unwrap()), "{p}");
        }
        for p in [
            "10.0.0.5:9050",
            "0.0.0.0:9050",
            "[2001:db8::1]:9050",
            "tor:9050",
            "localhost:9050",
        ] {
            assert!(!is_loopback(&parse_proxy(p).unwrap()), "{p}");
        }
    }
}
