//! The per-request timeout and where a request's work runs.
//!
//! Handlers are synchronous: they read RocksDB and the flat files inline. A
//! handler that ran on the connection task held a runtime worker for as long
//! as it took, and the timeout wrapped around it could never fire, because
//! the dispatch finished on its first poll. These tests use a dispatch that
//! sleeps the thread, which is what a long index read looks like to the
//! runtime.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::*;

/// How long the `slow` method holds its thread.
const SLOW: Duration = Duration::from_millis(1_500);

/// `slow` sleeps the thread for [`SLOW`], then answers; every other method
/// answers at once.
fn slow_factory() -> ConnectionFactory {
    Arc::new(|_ctx: ConnContext| {
        let (_tx, rx) = mpsc::channel(1);
        let dispatch: BoxedDispatch = Box::new(|req: Request| {
            if req.method == "slow" {
                std::thread::sleep(SLOW);
            }
            Response::success(req.id.clone().unwrap_or(Value::Null), json!(req.method))
        });
        (dispatch, rx)
    })
}

fn config(request_timeout: Duration, max_conns: usize) -> ElectrumConfig {
    ElectrumConfig {
        bind: Some("127.0.0.1:0".parse().unwrap()),
        max_conns,
        request_timeout,
        ..Default::default()
    }
}

async fn send(stream: &mut BufReader<TcpStream>, id: u64, method: &str) {
    let line = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": []}).to_string();
    let w = stream.get_mut();
    w.write_all(line.as_bytes()).await.unwrap();
    w.write_all(b"\n").await.unwrap();
    w.flush().await.unwrap();
}

/// The next line from the server, or `None` at EOF.
async fn recv(stream: &mut BufReader<TcpStream>) -> Option<Value> {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read_line(&mut line))
        .await
        .expect("no line or EOF within 10s")
        .unwrap_or(0);
    (n > 0).then(|| serde_json::from_str(line.trim_end()).expect("a JSON line"))
}

async fn connect(addr: SocketAddr) -> BufReader<TcpStream> {
    BufReader::new(TcpStream::connect(addr).await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_past_the_timeout_is_answered_with_an_error_and_the_connection_closed() {
    let server =
        ElectrumServer::bind_with_factory(config(Duration::from_millis(300), 4), slow_factory())
            .await
            .unwrap();
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let join = tokio::spawn(server.serve(sd_rx));

    // A request inside the timeout is answered and the connection stays open.
    let mut fast = connect(addr).await;
    send(&mut fast, 1, "server.ping").await;
    assert_eq!(
        recv(&mut fast).await.expect("answer")["result"],
        "server.ping"
    );

    let mut conn = connect(addr).await;
    let started = Instant::now();
    send(&mut conn, 2, "slow").await;
    let answer = recv(&mut conn)
        .await
        .expect("an answer to the slow request");
    let waited = started.elapsed();
    assert!(
        answer["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("timed out")),
        "expected the timeout error, got {answer}"
    );
    assert!(
        waited < SLOW - Duration::from_millis(300),
        "the timeout answer took {waited:?}; it must not wait for the handler ({SLOW:?})"
    );
    // The handler's work cannot be stopped and the connection's state is
    // still inside it, so the connection ends after the error.
    assert_eq!(
        recv(&mut conn).await,
        None,
        "the connection must close after a timeout"
    );

    // The other connection is unaffected.
    send(&mut fast, 3, "server.ping").await;
    assert_eq!(recv(&mut fast).await.expect("answer")["id"], 3);

    sd_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
}

/// A blocking client on its own OS thread, so its clock and its reads do not
/// depend on the runtime under test having a free worker.
struct SyncClient(std::io::BufReader<std::net::TcpStream>);

impl SyncClient {
    fn connect(addr: SocketAddr) -> Self {
        let stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        Self(std::io::BufReader::new(stream))
    }

    fn send(&mut self, id: u64, method: &str) {
        use std::io::Write as _;
        let line = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": []}).to_string();
        let w = self.0.get_mut();
        w.write_all(line.as_bytes()).unwrap();
        w.write_all(b"\n").unwrap();
    }

    fn recv(&mut self) -> Value {
        use std::io::BufRead as _;
        let mut line = String::new();
        let n = self.0.read_line(&mut line).expect("a line within 10s");
        assert!(n > 0, "EOF before an answer");
        serde_json::from_str(line.trim_end()).expect("a JSON line")
    }
}

/// One runtime worker, as on a small box where `--api-threads` is 1 or 2: a
/// slow request on one connection must not hold the worker that every other
/// connection (and Esplora, gRPC and `/metrics`) runs on.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_slow_request_does_not_hold_up_other_connections() {
    let server =
        ElectrumServer::bind_with_factory(config(Duration::from_secs(30), 4), slow_factory())
            .await
            .unwrap();
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let join = tokio::spawn(server.serve(sd_rx));

    let client = std::thread::spawn(move || {
        let mut slow = SyncClient::connect(addr);
        slow.send(1, "slow");
        // Let the slow request reach its handler.
        std::thread::sleep(Duration::from_millis(200));

        let mut other = SyncClient::connect(addr);
        let started = Instant::now();
        other.send(2, "server.ping");
        let answer = other.recv();
        let waited = started.elapsed();
        assert_eq!(answer["id"], 2);
        assert!(
            waited < Duration::from_millis(700),
            "a ping waited {waited:?} behind another connection's slow request"
        );

        // Slow but inside the timeout: answered normally, connection still usable.
        assert_eq!(slow.recv()["result"], "slow");
        slow.send(3, "server.ping");
        assert_eq!(slow.recv()["id"], 3);
    });
    let outcome = tokio::task::spawn_blocking(move || client.join())
        .await
        .unwrap();

    sd_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

/// A timed-out request's work keeps running on its thread. Its connection
/// gives up its slot only when that work ends, so a client that reconnects
/// after every timeout cannot pile up more running handlers than
/// `--electrummaxconns`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_request_keeps_its_connection_slot_until_its_work_ends() {
    let server =
        ElectrumServer::bind_with_factory(config(Duration::from_millis(200), 1), slow_factory())
            .await
            .unwrap();
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let join = tokio::spawn(server.serve(sd_rx));

    let started = Instant::now();
    let mut first = connect(addr).await;
    send(&mut first, 1, "slow").await;
    let answer = recv(&mut first).await.expect("the timeout answer");
    assert!(
        answer["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("timed out"))
    );
    assert_eq!(recv(&mut first).await, None);

    // The handler is still sleeping: the only slot is still taken.
    assert!(started.elapsed() < SLOW - Duration::from_millis(400));
    let mut refused = connect(addr).await;
    let answer = recv(&mut refused).await.expect("the capacity answer");
    assert!(
        answer["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("capacity")),
        "a new connection was let in while the timed-out work still ran: {answer}"
    );

    // Once the work has ended the slot is free again.
    tokio::time::sleep((SLOW + Duration::from_millis(300)).saturating_sub(started.elapsed())).await;
    let mut admitted = connect(addr).await;
    send(&mut admitted, 2, "server.ping").await;
    assert_eq!(recv(&mut admitted).await.expect("answer")["id"], 2);

    sd_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
}

/// Every cap option accepts any `usize`, and tokio's semaphore panics above
/// `usize::MAX >> 3`. A server given the largest `max_conns` binds and
/// serves: the cap is clamped, not handed through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_connection_cap_is_clamped_not_panicking() {
    let server = ElectrumServer::bind_with_factory(
        config(Duration::from_secs(30), usize::MAX),
        slow_factory(),
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let join = tokio::spawn(server.serve(sd_rx));
    let mut conn = connect(addr).await;
    send(&mut conn, 1, "server.ping").await;
    assert_eq!(
        recv(&mut conn).await.expect("answer")["result"],
        "server.ping"
    );
    let _ = sd_tx.send(true);
    drop(conn);
    let _ = join.await;
}

// ---- The idle timeout (#1433) ----

/// `config` with `idle` as the idle timeout.
fn idle_config(idle: Duration, max_conns: usize) -> ElectrumConfig {
    ElectrumConfig {
        idle_timeout: Some(idle),
        ..config(Duration::from_secs(30), max_conns)
    }
}

/// Every notification line the server sends until it closes the connection,
/// and how long that took; `None` if it is still open 10 s on.
async fn lines_until_closed(stream: &mut BufReader<TcpStream>) -> Option<(usize, Duration)> {
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut lines = 0;
    loop {
        let mut line = String::new();
        match tokio::time::timeout_at(deadline, stream.read_line(&mut line)).await {
            Err(_) => return None,
            Ok(Ok(0)) | Ok(Err(_)) => return Some((lines, started.elapsed())),
            Ok(Ok(_)) => lines += 1,
        }
    }
}

/// A connection that sends nothing, and one that sends a request a byte at a
/// time without ever finishing it, are closed once the idle timeout passes,
/// and the one slot they held serves the next client. Without the timeout
/// both held their slot for as long as they kept the socket.
#[tokio::test]
async fn silent_and_trickling_connections_are_closed_and_free_their_slot() {
    let idle = Duration::from_millis(400);
    let server = ElectrumServer::bind_with_factory(idle_config(idle, 1), slow_factory())
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let join = tokio::spawn(server.serve(sd_rx));

    let mut silent = connect(addr).await;
    let (_, took) = lines_until_closed(&mut silent)
        .await
        .expect("a silent connection must be closed");
    assert!(took >= idle && took < idle * 4, "closed after {took:?}");

    // The slot is free again. Retry while the server's side of the closed
    // connection lets go of it.
    let mut trickler = None;
    for _ in 0..50 {
        let mut c = connect(addr).await;
        send(&mut c, 1, "server.ping").await;
        let mut line = String::new();
        if matches!(
            tokio::time::timeout(Duration::from_secs(2), c.read_line(&mut line)).await,
            Ok(Ok(n)) if n > 0 && line.contains("\"result\":\"server.ping\"")
        ) {
            trickler = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut trickler = trickler.expect("the closed connection's slot serves the next client");
    // That request moved the deadline on; bytes of an unfinished line do not.
    let started = Instant::now();
    let dripping = tokio::spawn(async move {
        for b in br#"{"jsonrpc":"2.0","id":2,"method":"server.ping","params":[]}"#.iter() {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if trickler.get_mut().write_all(&[*b]).await.is_err() {
                break;
            }
        }
        lines_until_closed(&mut trickler).await
    });
    let (lines, _) = dripping
        .await
        .unwrap()
        .expect("a trickling connection must be closed");
    let took = started.elapsed();
    assert_eq!(lines, 0, "the unfinished request is not answered");
    assert!(took >= idle && took < idle * 4, "closed after {took:?}");

    sd_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
}

/// Notifications pushed to a client do not count as activity: a client that
/// only listens is closed at the idle timeout, as ElectrumX closes it. One
/// that keeps sending requests stays open past it.
#[tokio::test]
async fn notifications_do_not_keep_a_connection_open() {
    let notifying: ConnectionFactory = Arc::new(|_ctx: ConnContext| {
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let notif = serde_json::to_string(&Notification::new(
                "blockchain.headers.subscribe",
                json!([{"height": 1, "hex": ""}]),
            ))
            .unwrap();
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if tx.send(notif.clone()).await.is_err() {
                    return;
                }
            }
        });
        let dispatch: BoxedDispatch = Box::new(|req: Request| {
            Response::success(req.id.clone().unwrap_or(Value::Null), json!(req.method))
        });
        (dispatch, rx)
    });
    let idle = Duration::from_millis(400);
    let server = ElectrumServer::bind_with_factory(idle_config(idle, 4), notifying)
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let join = tokio::spawn(server.serve(sd_rx));

    let mut listener = connect(addr).await;
    let (lines, took) = lines_until_closed(&mut listener)
        .await
        .expect("a client that only listens must be closed");
    assert!(lines > 2, "it was sent notifications ({lines})");
    assert!(took >= idle && took < idle * 4, "closed after {took:?}");

    let mut active = connect(addr).await;
    let started = Instant::now();
    let mut id = 0;
    while started.elapsed() < idle * 3 {
        id += 1;
        send(&mut active, id, "server.ping").await;
        // Answers and notifications interleave; wait for this answer.
        loop {
            let v = recv(&mut active).await.expect("the connection stays open");
            if v["id"] == id {
                break;
            }
        }
        tokio::time::sleep(idle / 4).await;
    }

    sd_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
}

/// The default is ElectrumX's ten minutes.
#[test]
fn the_default_idle_timeout_is_electrumx_s() {
    assert_eq!(
        ElectrumConfig::default().idle_timeout,
        Some(Duration::from_secs(600))
    );
}

// ---- The per-IP cap (#1433) ----

/// A connection from `source`, a loopback address of the test's choosing.
async fn connect_from(source: &str, addr: SocketAddr) -> BufReader<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
    BufReader::new(socket.connect(addr).await.unwrap())
}

/// Whether the server answers a ping on `c`; `false` when it closed it.
async fn answers(c: &mut BufReader<TcpStream>, id: u64) -> bool {
    let line = json!({"jsonrpc": "2.0", "id": id, "method": "server.ping", "params": []});
    let w = c.get_mut();
    if w.write_all(format!("{line}\n").as_bytes()).await.is_err() {
        return false;
    }
    let mut got = String::new();
    matches!(
        tokio::time::timeout(Duration::from_secs(5), c.read_line(&mut got)).await,
        Ok(Ok(n)) if n > 0 && got.contains("server.ping")
    )
}

/// One address gets `max_conns_per_ip` connections and the next is closed
/// at accept, taking no `max_conns` slot, while another address still
/// connects; closing one gives its address the slot back.
#[tokio::test]
async fn one_address_is_held_to_its_cap() {
    let mut server = ElectrumServer::bind_with_factory(
        ElectrumConfig {
            max_conns_per_ip: 2,
            ..config(Duration::from_secs(30), 4)
        },
        slow_factory(),
    )
    .await
    .unwrap();
    server.count_loopback_per_ip();
    let held_by = server.per_ip_handle();
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let join = tokio::spawn(server.serve(sd_rx));

    let mut a1 = connect_from("127.0.0.1", addr).await;
    let mut a2 = connect_from("127.0.0.1", addr).await;
    assert!(answers(&mut a1, 1).await && answers(&mut a2, 2).await);
    let mut a3 = connect_from("127.0.0.1", addr).await;
    assert!(!answers(&mut a3, 3).await, "the third from one address");
    // The refused one took no `max_conns` slot: 4 slots, 2 used, so two
    // more from another address fit.
    let mut b1 = connect_from("127.0.0.2", addr).await;
    let mut b2 = connect_from("127.0.0.2", addr).await;
    assert!(answers(&mut b1, 4).await && answers(&mut b2, 5).await);
    assert_eq!(held_by("127.0.0.1".parse().unwrap()), 2);

    drop(a1);
    let mut freed = false;
    for _ in 0..50 {
        if held_by("127.0.0.1".parse().unwrap()) < 2 {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(freed, "closing a connection gives its slot back");
    let mut a4 = connect_from("127.0.0.1", addr).await;
    assert!(answers(&mut a4, 6).await);

    sd_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
}

/// Loopback is not held to the cap, as Fulcrum excludes localhost: an
/// onion service's clients all arrive from the local Tor daemon.
#[tokio::test]
async fn loopback_is_not_capped() {
    let server = ElectrumServer::bind_with_factory(
        ElectrumConfig {
            max_conns_per_ip: 1,
            ..config(Duration::from_secs(30), 8)
        },
        slow_factory(),
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let join = tokio::spawn(server.serve(sd_rx));
    let mut conns = Vec::new();
    for id in 0..4 {
        let mut c = connect(addr).await;
        assert!(answers(&mut c, id).await, "loopback connection {id}");
        conns.push(c);
    }
    sd_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
}

/// An IPv4-mapped IPv6 address counts as the IPv4 address it maps, and
/// the slot goes back when the guard drops, however the task ended.
#[test]
fn mapped_addresses_share_a_count_and_guards_give_back() {
    let conns = Arc::new(PerIpConns::new(1));
    let v4: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    let mapped: std::net::IpAddr = "::ffff:192.0.2.7".parse().unwrap();
    let guard = conns
        .try_take(&node::proxy_protocol::ClientAddr::direct(v4))
        .expect("the first");
    assert!(
        conns
            .try_take(&node::proxy_protocol::ClientAddr::direct(mapped))
            .is_none(),
        "the same address"
    );
    assert!(
        conns
            .try_take(&node::proxy_protocol::ClientAddr::direct(
                "192.0.2.8".parse().unwrap()
            ))
            .is_some()
    );
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held = guard;
        panic!("the connection's task panics");
    }));
    assert!(caught.is_err());
    assert_eq!(conns.held_by(v4), 0, "given back by the panic's unwind");
    assert!(
        conns
            .try_take(&node::proxy_protocol::ClientAddr::direct(mapped))
            .is_some()
    );
    assert!(
        Arc::new(PerIpConns::new(0))
            .try_take(&node::proxy_protocol::ClientAddr::direct(v4))
            .is_some(),
        "0 disables"
    );
    let loopback: std::net::IpAddr = "127.0.0.9".parse().unwrap();
    let first = conns.try_take(&node::proxy_protocol::ClientAddr::direct(loopback));
    let second = conns.try_take(&node::proxy_protocol::ClientAddr::direct(loopback));
    assert!(first.is_some() && second.is_some(), "loopback is exempt");
}

/// The plain and TLS listeners share one count: with the one slot held on
/// the plain listener, a socket to the TLS listener is closed at accept
/// rather than left to its handshake.
#[tokio::test]
async fn plain_and_tls_share_the_count() {
    use std::io::Write as _;
    let cert = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::File::create(&cert_path)
        .unwrap()
        .write_all(cert.cert.pem().as_bytes())
        .unwrap();
    std::fs::File::create(&key_path)
        .unwrap()
        .write_all(cert.key_pair.serialize_pem().as_bytes())
        .unwrap();
    let mut server = ElectrumServer::bind_with_factory(
        ElectrumConfig {
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_cert_path: Some(cert_path),
            tls_key_path: Some(key_path),
            max_conns_per_ip: 1,
            ..config(Duration::from_secs(30), 4)
        },
        slow_factory(),
    )
    .await
    .unwrap();
    server.count_loopback_per_ip();
    let addr = server.local_addr().unwrap();
    let tls_addr = server.local_tls_addr().unwrap().unwrap();
    let (sd_tx, sd_rx) = watch::channel(false);
    let join = tokio::spawn(server.serve(sd_rx));

    let mut plain = connect_from("127.0.0.1", addr).await;
    assert!(answers(&mut plain, 1).await);
    let mut tls = connect_from("127.0.0.1", tls_addr).await;
    let mut buf = String::new();
    let closed = matches!(
        tokio::time::timeout(Duration::from_secs(3), tls.read_line(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    );
    assert!(closed, "the TLS socket is refused at accept: {buf:?}");
    // Another address still reaches the TLS listener's handshake.
    let mut other = connect_from("127.0.0.2", tls_addr).await;
    let waited = tokio::time::timeout(Duration::from_millis(500), other.read_line(&mut buf)).await;
    assert!(waited.is_err(), "left to its handshake, not closed");

    sd_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
}

/// IPv6 is counted per /64, the block one host is usually given, so a
/// client cannot rotate through its /64 for slot after slot; an address in
/// another /64 has a count of its own. `::1` is still exempt, though its /64
/// is `::`.
#[test]
fn ipv6_is_counted_per_64() {
    let conns = Arc::new(PerIpConns::new(1));
    let a: std::net::IpAddr = "2001:db8:1:2::a".parse().unwrap();
    let same_64: std::net::IpAddr = "2001:db8:1:2:ffff:1:2:3".parse().unwrap();
    let other_64: std::net::IpAddr = "2001:db8:1:3::a".parse().unwrap();
    let _held = conns
        .try_take(&node::proxy_protocol::ClientAddr::direct(a))
        .expect("the first in its /64");
    assert!(
        conns
            .try_take(&node::proxy_protocol::ClientAddr::direct(same_64))
            .is_none(),
        "another address in the same /64 shares the count"
    );
    assert_eq!(conns.held_by(same_64), 1);
    let _other = conns
        .try_take(&node::proxy_protocol::ClientAddr::direct(other_64))
        .expect("another /64");
    let lo: std::net::IpAddr = "::1".parse().unwrap();
    let (x, y) = (
        conns.try_take(&node::proxy_protocol::ClientAddr::direct(lo)),
        conns.try_take(&node::proxy_protocol::ClientAddr::direct(lo)),
    );
    assert!(x.is_some() && y.is_some(), "::1 is exempt");
    // IPv4 stays per address.
    let _v4 = conns
        .try_take(&node::proxy_protocol::ClientAddr::direct(
            "192.0.2.1".parse().unwrap(),
        ))
        .unwrap();
    assert!(
        conns
            .try_take(&node::proxy_protocol::ClientAddr::direct(
                "192.0.2.2".parse().unwrap()
            ))
            .is_some()
    );
}

/// `slow` as [`slow_factory`]; `boom` panics in its handler.
fn slow_or_panicking_factory() -> ConnectionFactory {
    Arc::new(|_ctx: ConnContext| {
        let (_tx, rx) = mpsc::channel(1);
        let dispatch: BoxedDispatch = Box::new(|req: Request| {
            match req.method.as_str() {
                "slow" => std::thread::sleep(SLOW),
                "boom" => panic!("a handler panicked"),
                _ => {}
            }
            Response::success(req.id.clone().unwrap_or(Value::Null), json!(req.method))
        });
        (dispatch, rx)
    })
}

/// A server with a plain listener and a PROXY listener, both timing out at
/// `request_timeout`: its plain address, its PROXY address, and the
/// shutdown sender.
async fn start_both(request_timeout: Duration) -> (SocketAddr, SocketAddr, watch::Sender<bool>) {
    let server = ElectrumServer::bind_with_factory(
        ElectrumConfig {
            bind: Some("127.0.0.1:0".parse().unwrap()),
            proxy_binds: vec!["127.0.0.1:0".parse().unwrap()],
            max_conns: 8,
            request_timeout,
            ..Default::default()
        },
        slow_or_panicking_factory(),
    )
    .await
    .unwrap();
    let plain = server.local_addr().unwrap();
    let [proxy] = server.local_proxy_addrs().unwrap()[..] else {
        panic!("one PROXY listener")
    };
    let (sd_tx, sd_rx) = watch::channel(false);
    tokio::spawn(server.serve(sd_rx));
    (plain, proxy, sd_tx)
}

/// A connection to the plain listener, or through a loopback proxy (a PROXY
/// v1 header naming a remote client first) to the PROXY listener.
async fn connect_via(addr: SocketAddr, proxied: bool) -> BufReader<TcpStream> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    if proxied {
        s.write_all(b"PROXY TCP4 192.0.2.7 127.0.0.1 40000 50001\r\n")
            .await
            .unwrap();
    }
    BufReader::new(s)
}

async fn send_line(stream: &mut BufReader<TcpStream>, line: &Value) {
    let w = stream.get_mut();
    w.write_all(format!("{line}\n").as_bytes()).await.unwrap();
    w.flush().await.unwrap();
}

fn timed_out(answer: &Value) -> bool {
    answer["error"]["message"]
        .as_str()
        .is_some_and(|m| m.contains("timed out"))
}

/// A request past the timeout is answered under its own id before the close,
/// on the plain listener and behind a PROXY-protocol proxy alike. An error
/// with a null id matches no request: a client (electrum-client, for one)
/// drops it as an unsolicited line and sees only the close, which is how a
/// `get_balance` over a large history looked like a dropped connection.
///
/// Perturbation: answer the timeout with `Value::Null` as the id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_request_is_answered_under_its_own_id() {
    let (plain, proxy, sd) = start_both(Duration::from_millis(300)).await;
    for (addr, proxied) in [(plain, false), (proxy, true)] {
        let mut conn = connect_via(addr, proxied).await;
        send_line(
            &mut conn,
            &json!({"jsonrpc": "2.0", "id": 42, "method": "slow", "params": []}),
        )
        .await;
        let answer = recv(&mut conn).await.expect("an answer before the close");
        assert!(timed_out(&answer), "proxied={proxied}: {answer}");
        assert_eq!(answer["id"], 42, "proxied={proxied}: {answer}");
        assert_eq!(recv(&mut conn).await, None, "proxied={proxied}");
    }
    sd.send(true).unwrap();
}

/// A batch past the timeout gets one error per request in it, each under
/// that request's id, in a batch array as its answer would have been;
/// requests without an id get none.
///
/// Perturbation: answer the batch with one null-id error object.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_batch_is_answered_per_request() {
    let (plain, proxy, sd) = start_both(Duration::from_millis(300)).await;
    for (addr, proxied) in [(plain, false), (proxy, true)] {
        let mut conn = connect_via(addr, proxied).await;
        send_line(
            &mut conn,
            &json!([
                {"jsonrpc": "2.0", "id": 0, "method": "server.ping", "params": []},
                {"jsonrpc": "2.0", "method": "server.ping", "params": []},
                {"jsonrpc": "2.0", "id": "b", "method": "slow", "params": []},
            ]),
        )
        .await;
        let answer = recv(&mut conn).await.expect("an answer before the close");
        let items = answer.as_array().unwrap_or_else(|| {
            panic!("proxied={proxied}: a batch answer, got {answer}");
        });
        let ids: Vec<&Value> = items.iter().map(|a| &a["id"]).collect();
        assert_eq!(ids, [&json!(0), &json!("b")], "proxied={proxied}: {answer}");
        assert!(items.iter().all(timed_out), "proxied={proxied}: {answer}");
        assert_eq!(recv(&mut conn).await, None, "proxied={proxied}");
    }
    sd.send(true).unwrap();
}

/// A handler that panics takes the connection with it, but the client is
/// told first, under its request's id, instead of seeing a bare close.
///
/// Perturbation: return without writing on a failed job.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_request_is_answered_before_the_close() {
    let (plain, proxy, sd) = start_both(Duration::from_secs(10)).await;
    for (addr, proxied) in [(plain, false), (proxy, true)] {
        let mut conn = connect_via(addr, proxied).await;
        send_line(
            &mut conn,
            &json!({"jsonrpc": "2.0", "id": 7, "method": "boom", "params": []}),
        )
        .await;
        let answer = recv(&mut conn).await.expect("an answer before the close");
        assert_eq!(answer["id"], 7, "proxied={proxied}: {answer}");
        assert_eq!(
            answer["error"]["code"], -32603,
            "proxied={proxied}: {answer}"
        );
        assert_eq!(recv(&mut conn).await, None, "proxied={proxied}");
    }
    sd.send(true).unwrap();
}
