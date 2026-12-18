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
    use super::parse_proxy;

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
}
