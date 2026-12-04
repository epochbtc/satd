//! `-rpcwait`, `-rpcwaittimeout` and `-rpcclienttimeout`, driven through the
//! compiled binary against a stand-in HTTP server, as Bitcoin Core's
//! `ConnectAndCallRPC` (src/bitcoin-cli.cpp) defines them.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sat-cli")
}

/// Run `sat-cli -regtest` against 127.0.0.1:`port` with user/password
/// credentials and an empty data directory, so no config file is read.
fn sat_cli(port: u16, extra: &[&str]) -> Output {
    let datadir =
        std::env::temp_dir().join(format!("satcli-rpcwait-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&datadir).unwrap();
    let mut cmd = Command::new(bin());
    cmd.arg("-regtest")
        .arg(format!("-datadir={}", datadir.display()))
        .arg("-rpcconnect=127.0.0.1")
        .arg(format!("-rpcport={port}"))
        .arg("-rpcuser=u")
        .arg("-rpcpassword=p");
    cmd.args(extra);
    cmd.output().unwrap()
}

/// Read one HTTP request (headers, then a `Content-Length` body).
fn read_request(stream: &TcpStream) {
    let mut reader = BufReader::new(stream);
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        if line == "\r\n" {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).unwrap();
}

fn respond(mut stream: TcpStream, body: &str) {
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(reply.as_bytes()).unwrap();
}

/// A server that answers -28 ("Loading block index...") to the first
/// `warmup` requests, then a result. Returns its port and the request count.
fn warming_up_server(warmup: usize) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            read_request(&stream);
            let n = counter.fetch_add(1, Ordering::SeqCst);
            let body = if n < warmup {
                r#"{"jsonrpc":"2.0","id":"sat-cli","result":null,"error":{"code":-28,"message":"Loading block index..."}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":"sat-cli","result":"ready","error":null}"#
            };
            respond(stream, body);
        }
    });
    (port, seen)
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn rpcwait_retries_while_the_server_warms_up() {
    let (port, seen) = warming_up_server(2);
    let out = sat_cli(port, &["-rpcwait", "getblockchaininfo"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ready");
    assert_eq!(seen.load(Ordering::SeqCst), 3);
}

#[test]
fn without_rpcwait_a_warming_up_server_is_an_error() {
    let (port, seen) = warming_up_server(usize::MAX);
    let out = sat_cli(port, &["getblockchaininfo"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error code: -28"), "stderr: {stderr}");
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

#[test]
fn rpcwaittimeout_gives_up_on_a_warming_up_server() {
    let (port, _) = warming_up_server(usize::MAX);
    let start = Instant::now();
    let out = sat_cli(
        port,
        &["-rpcwait", "-rpcwaittimeout=1", "getblockchaininfo"],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: timeout on transient error: server in warmup"),
        "stderr: {stderr}"
    );
    assert!(start.elapsed() >= Duration::from_secs(1));
}

#[test]
fn rpcwaittimeout_gives_up_on_an_absent_server_with_cores_message() {
    let port = closed_port();
    let start = Instant::now();
    let out = sat_cli(
        port,
        &["-rpcwait", "-rpcwaittimeout=1", "getblockchaininfo"],
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "error: timeout on transient error: Could not connect to the server 127.0.0.1:{port}"
        )),
        "stderr: {stderr}"
    );
    let waited = start.elapsed();
    assert!(waited >= Duration::from_secs(1), "gave up after {waited:?}");
    assert!(waited < Duration::from_secs(30), "waited {waited:?}");
}

#[test]
fn rpcclienttimeout_bounds_a_request_the_server_never_answers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        // Accept and hold every connection without answering.
        let mut held = Vec::new();
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            held.push(stream);
        }
    });
    let start = Instant::now();
    let out = sat_cli(port, &["-rpcclienttimeout=1", "getblockchaininfo"]);
    assert_eq!(out.status.code(), Some(1));
    let waited = start.elapsed();
    assert!(waited < Duration::from_secs(30), "waited {waited:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Could not connect to the server"),
        "stderr: {stderr}"
    );
}

#[test]
fn a_huge_rpcwaittimeout_waits_rather_than_panicking() {
    let (port, _) = warming_up_server(1);
    let out = sat_cli(
        port,
        &[
            "-rpcwait",
            "-rpcwaittimeout=9223372036854775807",
            "getblockchaininfo",
        ],
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn rpcwait_retries_a_connection_lost_while_the_reply_is_read() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for (n, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { return };
            read_request(&stream);
            if n == 0 {
                // Promise a body, send part of it, and hang up.
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                      Content-Length: 1000\r\nConnection: close\r\n\r\n{\"res",
                );
                continue;
            }
            respond(
                stream,
                r#"{"jsonrpc":"2.0","id":"sat-cli","result":"ready","error":null}"#,
            );
        }
    });
    let out = sat_cli(port, &["-rpcwait", "getblockchaininfo"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ready");
}
