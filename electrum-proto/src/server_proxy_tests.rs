//! `-electrumproxyprotocol` and the per-client limits, over real sockets.
//!
//! Every test client connects from loopback, as a local proxy does; with
//! PROXY protocol on, the header names the client, so each test can play
//! several clients (Tor circuit ids) through one proxy.

use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::*;

/// Answers every method with its own name.
fn echo_factory() -> ConnectionFactory {
    Arc::new(|_ctx: ConnContext| {
        let (_tx, rx) = mpsc::channel(1);
        let dispatch: BoxedDispatch = Box::new(|req: Request| {
            Response::success(req.id.clone().unwrap_or(Value::Null), json!(req.method))
        });
        (dispatch, rx)
    })
}

fn proxy_config() -> ElectrumConfig {
    ElectrumConfig {
        bind: Some("127.0.0.1:0".parse().unwrap()),
        max_conns: 16,
        proxy_protocol: true,
        ..Default::default()
    }
}

async fn start(cfg: ElectrumConfig) -> (SocketAddr, watch::Sender<bool>) {
    let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    tokio::spawn(server.serve(sd_rx));
    (addr, sd_tx)
}

/// A connection that opens with `header`.
async fn connect_with(addr: SocketAddr, header: &[u8]) -> BufReader<TcpStream> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(header).await.unwrap();
    BufReader::new(s)
}

/// A connection through the proxy for the Tor circuit `circuit`.
async fn circuit(addr: SocketAddr, circuit: u32) -> BufReader<TcpStream> {
    let header = format!("PROXY TCP6 fc00:dead:beef:4dad::{circuit:x} ::1 65535 50001\r\n");
    connect_with(addr, header.as_bytes()).await
}

async fn send(c: &mut BufReader<TcpStream>, line: &Value) {
    let w = c.get_mut();
    w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
}

/// The next line, or `None` when the server closed the connection.
async fn recv(c: &mut BufReader<TcpStream>) -> Option<Value> {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), c.read_line(&mut line))
        .await
        .expect("no line or EOF within 10s")
        .unwrap_or(0);
    (n > 0).then(|| serde_json::from_str(line.trim_end()).expect("a JSON line"))
}

fn call(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

/// Whether a ping on `c` is answered.
async fn answers(c: &mut BufReader<TcpStream>, id: u64) -> bool {
    if c.get_mut()
        .write_all(format!("{}\n", call(id, "server.ping", json!([]))).as_bytes())
        .await
        .is_err()
    {
        return false;
    }
    matches!(recv(c).await, Some(v) if v["result"] == "server.ping")
}

/// With PROXY protocol on, `-electrummaxconnsperip` counts the header's
/// client, not the loopback peer: one circuit is held to the cap, and told
/// why in an Electrum error, while another circuit still connects.
#[tokio::test]
async fn connections_are_capped_per_header_client() {
    let (addr, _sd) = start(ElectrumConfig {
        max_conns_per_ip: 2,
        ..proxy_config()
    })
    .await;
    let mut a1 = circuit(addr, 1).await;
    let mut a2 = circuit(addr, 1).await;
    assert!(answers(&mut a1, 1).await && answers(&mut a2, 2).await);
    let mut a3 = circuit(addr, 1).await;
    let refusal = recv(&mut a3).await.expect("an error line before the close");
    assert_eq!(refusal["error"]["code"], 1);
    let msg = refusal["error"]["message"].as_str().unwrap();
    assert!(msg.contains("excessive resource usage"), "{msg}");
    assert_eq!(recv(&mut a3).await, None, "then closed");
    let mut b1 = circuit(addr, 2).await;
    assert!(
        answers(&mut b1, 3).await,
        "another circuit is another client"
    );
    drop(a1);
    let mut again = false;
    for _ in 0..50 {
        let mut a4 = circuit(addr, 1).await;
        if answers(&mut a4, 4).await {
            again = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(again, "closing a connection gives the client its slot back");
}

/// A connection with no header, or a malformed one, is closed unanswered.
#[tokio::test]
async fn a_missing_or_malformed_header_closes_the_connection() {
    let (addr, _sd) = start(proxy_config()).await;
    let mut bare = connect_with(addr, b"").await;
    assert!(!answers(&mut bare, 1).await, "no header");
    let mut bad = connect_with(addr, b"PROXY TCP4 192.0.2.1 ::1 1 2\r\n").await;
    assert!(!answers(&mut bad, 2).await, "a malformed header");
    // A v1 UNKNOWN and a v2 header are both accepted.
    let mut unknown = connect_with(addr, b"PROXY UNKNOWN\r\n").await;
    assert!(answers(&mut unknown, 3).await);
    let mut v2 = node::proxy_protocol::V2_SIGNATURE.to_vec();
    v2.extend_from_slice(&[
        0x21, 0x11, 0x00, 0x0C, 192, 0, 2, 1, 127, 0, 0, 1, 0, 1, 0, 2,
    ]);
    let mut c = connect_with(addr, &v2).await;
    assert!(answers(&mut c, 4).await);
}

/// With the option off (the default) nothing is read before the first
/// request: a PROXY line is just a line that does not parse, answered as
/// before, and the connection stays open.
#[tokio::test]
async fn with_the_option_off_no_header_is_read() {
    let (addr, _sd) = start(ElectrumConfig {
        bind: Some("127.0.0.1:0".parse().unwrap()),
        ..Default::default()
    })
    .await;
    let mut c = connect_with(addr, b"PROXY TCP4 192.0.2.1 127.0.0.1 1 2\r\n").await;
    let reply = recv(&mut c).await.expect("a parse error, not a close");
    assert_eq!(reply["error"]["code"], -32700);
    assert!(answers(&mut c, 1).await);
}

/// `-electrumratelimit`: each request in a batch is a token; past the
/// burst the rest of the batch is refused one by one, and another client
/// has its own bucket.
#[tokio::test]
async fn requests_are_rate_limited_per_client() {
    let (addr, _sd) = start(ElectrumConfig {
        rate_limit: 1,
        ..proxy_config()
    })
    .await;
    let burst = crate::config::RATE_BURST_SECS as u64;
    let mut a = circuit(addr, 1).await;
    let batch: Vec<Value> = (0..burst + 5)
        .map(|i| call(i, "server.ping", json!([])))
        .collect();
    send(&mut a, &json!(batch)).await;
    let reply = recv(&mut a).await.unwrap();
    let replies = reply.as_array().unwrap();
    assert_eq!(replies.len() as u64, burst + 5);
    let refused: Vec<&Value> = replies
        .iter()
        .filter(|r| r.get("error").is_some())
        .collect();
    assert_eq!(refused.len(), 5);
    let msg = refused[0]["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("request rate limit") && msg.contains("retry in 1s"),
        "{msg}"
    );
    let mut b = circuit(addr, 2).await;
    assert!(answers(&mut b, 1).await);
}

/// The broadcast limit counts each transaction of a package and is shared
/// by the client's connections; other methods do not draw on it.
#[tokio::test]
async fn broadcasts_are_limited_per_client() {
    let limiter = node::client_limits::BroadcastLimiter::new(3, 0);
    let (addr, _sd) = start(ElectrumConfig {
        broadcast_limiter: limiter.clone(),
        ..proxy_config()
    })
    .await;
    let mut a = circuit(addr, 1).await;
    send(
        &mut a,
        &call(1, "blockchain.transaction.broadcast", json!(["00"])),
    )
    .await;
    assert_eq!(
        recv(&mut a).await.unwrap()["result"],
        "blockchain.transaction.broadcast"
    );
    send(
        &mut a,
        &call(
            2,
            "blockchain.transaction.broadcast_package",
            json!([["00", "01"]]),
        ),
    )
    .await;
    assert!(recv(&mut a).await.unwrap().get("result").is_some());
    let mut a2 = circuit(addr, 1).await;
    send(
        &mut a2,
        &call(3, "blockchain.transaction.broadcast", json!(["00"])),
    )
    .await;
    let refused = recv(&mut a2).await.unwrap();
    assert_eq!(refused["id"], 3);
    let msg = refused["error"]["message"].as_str().unwrap();
    assert!(msg.contains("broadcast limit"), "{msg}");
    assert!(answers(&mut a2, 4).await, "other methods still run");
    let mut b = circuit(addr, 2).await;
    send(
        &mut b,
        &call(5, "blockchain.transaction.broadcast", json!(["00"])),
    )
    .await;
    assert!(recv(&mut b).await.unwrap().get("result").is_some());
}

/// Without PROXY protocol a loopback client is local: the broadcast limit,
/// which is on by default, does not apply to the node's own user.
#[tokio::test]
async fn a_local_client_is_not_broadcast_limited() {
    let (addr, _sd) = start(ElectrumConfig {
        bind: Some("127.0.0.1:0".parse().unwrap()),
        broadcast_limiter: node::client_limits::BroadcastLimiter::new(1, 1),
        rate_limit: 1,
        ..Default::default()
    })
    .await;
    let mut c = connect_with(addr, b"").await;
    for id in 0..50 {
        send(
            &mut c,
            &call(id, "blockchain.transaction.broadcast", json!(["00"])),
        )
        .await;
        assert!(recv(&mut c).await.unwrap().get("result").is_some(), "{id}");
    }
}

/// Start a server with `cfg` and return its plain listener's address (if
/// any) and its PROXY listeners' addresses.
async fn start_with_proxy_binds(
    cfg: ElectrumConfig,
) -> (Option<SocketAddr>, Vec<SocketAddr>, watch::Sender<bool>) {
    let server = ElectrumServer::bind_with_factory(cfg, echo_factory())
        .await
        .unwrap();
    let plain = server.local_addr().ok();
    let proxy = server.local_proxy_addrs().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    tokio::spawn(server.serve(sd_rx));
    (plain, proxy, sd_tx)
}

fn loopback_any() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// `-electrumproxybind` beside a plain listener: the plain one serves as
/// before (no header read, loopback exempt from the per-IP cap), the PROXY
/// one closes a connection without a header and serves one with it.
#[tokio::test]
async fn a_proxy_bind_beside_a_plain_bind() {
    let (plain, proxy, _sd) = start_with_proxy_binds(ElectrumConfig {
        bind: Some(loopback_any()),
        proxy_binds: vec![loopback_any()],
        max_conns: 16,
        max_conns_per_ip: 1,
        ..Default::default()
    })
    .await;
    let plain = plain.expect("a plain listener");
    let [proxy] = proxy[..] else {
        panic!("one PROXY listener")
    };
    // The plain listener: no header, and loopback is not held to the cap.
    let mut p1 = connect_with(plain, b"").await;
    let mut p2 = connect_with(plain, b"").await;
    assert!(answers(&mut p1, 1).await && answers(&mut p2, 2).await);
    // The PROXY listener: a header is required...
    let mut bare = connect_with(proxy, b"").await;
    assert!(!answers(&mut bare, 3).await, "no header");
    // ...and the header's client is held to the per-IP cap.
    let mut c1 = circuit(proxy, 7).await;
    assert!(answers(&mut c1, 4).await);
    let mut c2 = circuit(proxy, 7).await;
    let refusal = recv(&mut c2).await.expect("an error line before the close");
    assert_eq!(refusal["error"]["code"], 1);
    let mut other = circuit(proxy, 8).await;
    assert!(answers(&mut other, 5).await);
}

/// The PROXY listeners take the per-client limits at their PROXY-on
/// defaults (here an explicit rate), while a plain listener's loopback
/// clients stay exempt.
#[tokio::test]
async fn the_proxy_bind_has_its_own_limits() {
    let (plain, proxy, _sd) = start_with_proxy_binds(ElectrumConfig {
        bind: Some(loopback_any()),
        proxy_binds: vec![loopback_any()],
        max_conns: 16,
        rate_limit: 0,
        proxy_bind_rate_limit: 1,
        ..Default::default()
    })
    .await;
    let plain = plain.unwrap();
    let batch: Vec<Value> = (0..30).map(|i| call(i, "server.ping", json!([]))).collect();
    let mut c = circuit(proxy[0], 1).await;
    send(&mut c, &Value::Array(batch.clone())).await;
    let reply = recv(&mut c).await.expect("a batch reply");
    let refused = reply
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["error"]["code"] == 1)
        .count();
    assert_eq!(refused, 10, "20 of 30 within the burst, the rest refused");
    let mut local = connect_with(plain, b"").await;
    send(&mut local, &Value::Array(batch)).await;
    let reply = recv(&mut local).await.expect("a batch reply");
    assert!(
        reply
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["error"].is_null()),
        "a local client on the plain listener is not limited"
    );
}

/// Electrum with only a PROXY listener: no plain listener opens, and the
/// PROXY one serves.
#[tokio::test]
async fn a_server_with_only_a_proxy_bind() {
    let (plain, proxy, _sd) = start_with_proxy_binds(ElectrumConfig {
        bind: None,
        proxy_binds: vec![loopback_any()],
        ..Default::default()
    })
    .await;
    assert_eq!(plain, None, "no plain listener");
    let mut c = circuit(proxy[0], 1).await;
    assert!(answers(&mut c, 1).await);
    let mut bare = connect_with(proxy[0], b"").await;
    assert!(!answers(&mut bare, 2).await);
}

/// A server with no listener at all, or a PROXY bind off loopback, is
/// refused at bind.
#[tokio::test]
async fn proxy_bind_misconfigurations_are_refused() {
    let none = ElectrumServer::bind_with_factory(
        ElectrumConfig {
            bind: None,
            ..Default::default()
        },
        echo_factory(),
    )
    .await;
    assert!(matches!(none, Err(ElectrumServerError::NoListener)));
    let public = ElectrumServer::bind_with_factory(
        ElectrumConfig {
            bind: None,
            proxy_binds: vec!["0.0.0.0:0".parse().unwrap()],
            ..Default::default()
        },
        echo_factory(),
    )
    .await;
    assert!(matches!(
        public,
        Err(ElectrumServerError::ProxyBindNotLoopback(_))
    ));
}
