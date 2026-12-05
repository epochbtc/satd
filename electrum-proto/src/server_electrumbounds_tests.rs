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
    Arc::new(|_max_subs: usize| {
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
        bind: "127.0.0.1:0".parse().unwrap(),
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
    let notifying: ConnectionFactory = Arc::new(|_max_subs: usize| {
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
