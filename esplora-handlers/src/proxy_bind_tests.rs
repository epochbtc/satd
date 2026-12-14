//! `-esploraproxybind` listeners beside the plain listener, over real
//! sockets: the PROXY header they require, their own auth
//! (`-esploraproxyauth`), and their per-client limits.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use node::http_serve::{ConnOptions, ListenerLimits, SocketCap};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::{EsploraAuth, EsploraConfig, ProxyBindAuth};

/// `u:p` in Basic auth.
const BASIC: &str = "Authorization: Basic dTpw\r\n";
const HEADER: &[u8] = b"PROXY TCP6 fc00:dead:beef:4dad::7 ::1 65535 80\r\n";

struct Fixture {
    plain: SocketAddr,
    proxy: SocketAddr,
    _sd: tokio::sync::watch::Sender<bool>,
    _dir: tempfile::TempDir,
}

/// A plain listener and a PROXY listener over a regtest chain, with the
/// server's auth at `u:p` and `cfg` for the rest.
async fn serve(cfg: EsploraConfig) -> Fixture {
    serve_with_permits(cfg, None).await
}

/// [`serve`], with `permits` as the server's work permits.
async fn serve_with_permits(
    cfg: EsploraConfig,
    permits: Option<Arc<tokio::sync::Semaphore>>,
) -> Fixture {
    let (mut state, dir) = crate::test_support::regtest_state();
    state.work_permits = permits;
    state.config = Arc::new(EsploraConfig {
        auth: EsploraAuth::UserPass {
            username: "u".into(),
            password: "p".into(),
        },
        ..cfg
    });
    let routers = crate::router::build_routers(state).unwrap();
    let limits = ListenerLimits {
        sockets: SocketCap::new(0),
        idle_timeout: Some(Duration::from_secs(5)),
        write_timeout: None,
    };
    let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain = plain_listener.local_addr().unwrap();
    let proxy = proxy_listener.local_addr().unwrap();
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(crate::serve::serve_plain(
        plain_listener,
        routers.main,
        limits.clone(),
        ConnOptions::default(),
        sd_rx.clone(),
    ));
    tokio::spawn(crate::serve::serve_proxy(
        proxy_listener,
        routers.proxy,
        limits,
        sd_rx,
    ));
    Fixture {
        plain,
        proxy,
        _sd: sd_tx,
        _dir: dir,
    }
}

/// The status line of `GET /blocks/tip/height` sent after `head`, with
/// `auth` among the headers, or `None` when the server closed the
/// connection unanswered.
async fn status(addr: SocketAddr, head: &[u8], auth: &str) -> Option<String> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let _ = s.write_all(head).await;
    let req =
        format!("GET /blocks/tip/height HTTP/1.1\r\nHost: t\r\n{auth}Connection: close\r\n\r\n");
    let _ = s.write_all(req.as_bytes()).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    text.lines()
        .next()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
}

fn is(status: &Option<String>, code: &str) -> bool {
    status
        .as_deref()
        .is_some_and(|l| l.split(' ').nth(1) == Some(code))
}

/// With the default `-esploraproxyauth=inherit` the PROXY listener demands
/// the server's credentials too; it refuses a connection without a header,
/// and the plain listener serves as before, without one.
#[tokio::test]
async fn a_proxy_bind_inherits_the_server_auth() {
    let f = serve(EsploraConfig::default()).await;
    // The plain listener: no header, credentials required.
    assert!(is(&status(f.plain, b"", "").await, "401"));
    assert!(is(&status(f.plain, b"", BASIC).await, "200"));
    // The PROXY listener: no header, closed unanswered.
    assert_eq!(status(f.proxy, b"", BASIC).await, None);
    // With a header, the same credentials as the server.
    assert!(is(&status(f.proxy, HEADER, "").await, "401"));
    assert!(is(&status(f.proxy, HEADER, BASIC).await, "200"));
}

/// `-esploraproxyauth=none` serves the PROXY listener without credentials
/// while the plain listener still demands them.
#[tokio::test]
async fn auth_none_on_the_proxy_bind_only() {
    let f = serve(EsploraConfig {
        proxy_bind_auth: ProxyBindAuth::None,
        ..Default::default()
    })
    .await;
    assert!(is(&status(f.proxy, HEADER, "").await, "200"));
    assert_eq!(status(f.proxy, b"", "").await, None, "the header still");
    assert!(is(&status(f.plain, b"", "").await, "401"));
    assert!(is(&status(f.plain, b"", BASIC).await, "200"));
}

/// The PROXY listener's per-client limits are its own (`proxy_bind_*`): a
/// header's client is held to them, while a local client of the plain
/// listener is not limited.
#[tokio::test]
async fn the_proxy_bind_has_its_own_limits() {
    let f = serve(EsploraConfig {
        proxy_bind_auth: ProxyBindAuth::None,
        proxy_bind_rate_limit: 1,
        ..Default::default()
    })
    .await;
    let burst = crate::config::RATE_BURST_SECS as usize;
    // The burst passes; within a few more (a token may refill meanwhile)
    // the client is refused.
    for _ in 0..burst {
        assert!(is(&status(f.proxy, HEADER, "").await, "200"));
    }
    let mut refused = false;
    for _ in 0..5 {
        if is(&status(f.proxy, HEADER, "").await, "429") {
            refused = true;
            break;
        }
    }
    assert!(refused, "the PROXY listener's rate limit applies");
    for _ in 0..burst + 2 {
        assert!(is(&status(f.plain, b"", BASIC).await, "200"));
    }
}

/// The whole response to `GET path` sent after `head` (with the server's
/// auth): its status line and its body.
async fn get(addr: SocketAddr, head: &[u8], path: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(head).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: t\r\n{BASIC}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (
        head.lines().next().unwrap_or("").to_owned(),
        body.to_owned(),
    )
}

/// A request past `-esplorarequesttimeout` is answered 503 with a body that
/// names the timeout, on the plain listener and behind a PROXY-protocol
/// proxy alike, as every other Esplora error names its cause. The timeout
/// used to answer with an empty body, so an address whose history took too
/// long to read looked like a server that was down. The test holds the one
/// work permit, so the address read waits for it until the timeout, as a
/// read over a large history runs past it.
///
/// Perturbation: go back to `TimeoutLayer::with_status_code`.
#[tokio::test]
async fn a_timed_out_request_names_the_timeout() {
    let permits = Arc::new(tokio::sync::Semaphore::new(1));
    let _held = Arc::clone(&permits).acquire_owned().await.unwrap();
    let f = serve_with_permits(
        EsploraConfig {
            request_timeout: Duration::from_millis(200),
            ..Default::default()
        },
        Some(permits),
    )
    .await;
    let path = "/address/bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080/utxo";
    for (addr, head) in [(f.plain, &b""[..]), (f.proxy, HEADER)] {
        let (status, body) = get(addr, head, path).await;
        assert!(status.contains(" 503 "), "{status}");
        assert!(
            body.contains("Request timed out after 200ms"),
            "the 503 must say why, got {body:?}"
        );
    }
}
