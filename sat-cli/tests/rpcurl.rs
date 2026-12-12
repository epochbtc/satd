//! `-rpcurl` and bearer-token authentication (`-rpcbearerfile`,
//! `SATD_RPCBEARER`), driven through the compiled binary against a stand-in
//! HTTP server that records the request line and `Authorization` header.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

const ENV: &str = "SATD_RPCBEARER";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sat-cli")
}

/// An empty data directory, so no config file or cookie is found.
fn datadir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("satcli-rpcurl-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `sat-cli -regtest` with an empty data directory and no bearer token in
/// the environment unless `env` gives one.
fn sat_cli(tag: &str, env: Option<&str>, args: &[&str]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.env_remove(ENV)
        .arg("-regtest")
        .arg(format!("-datadir={}", datadir(tag).display()));
    if let Some(token) = env {
        cmd.env(ENV, token);
    }
    cmd.args(args);
    cmd.output().unwrap()
}

#[derive(Debug, Clone, Default)]
struct Seen {
    request_line: String,
    authorization: Option<String>,
}

/// Read one request: its request line, its `Authorization` header, and a
/// `Content-Length` body.
fn read_request(stream: &TcpStream) -> Seen {
    let mut reader = BufReader::new(stream);
    let mut seen = Seen::default();
    reader.read_line(&mut seen.request_line).unwrap();
    seen.request_line = seen.request_line.trim_end().to_string();
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap_or((&line, ""));
        match name.to_ascii_lowercase().as_str() {
            "content-length" => len = value.trim().parse().unwrap(),
            "authorization" => seen.authorization = Some(value.trim().to_string()),
            _ => {}
        }
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).unwrap();
    seen
}

/// A server that answers every request with `status` and `body`, and
/// records what it was sent.
fn server(status: &'static str, body: &'static str) -> (u16, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            log.lock().unwrap().push(read_request(&stream));
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });
    (port, seen)
}

const OK: &str = r#"{"jsonrpc":"2.0","id":"sat-cli","result":"ready","error":null}"#;

fn token_file(tag: &str, token: &str) -> PathBuf {
    let path = datadir(tag).join("token");
    std::fs::write(&path, format!("{token}\n")).unwrap();
    path
}

fn assert_ok(out: &Output) {
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ready");
}

fn assert_refused(out: &Output, needle: &str) {
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(needle), "stderr: {stderr}");
}

#[test]
fn a_bearer_file_is_sent_to_the_url_path() {
    let (port, seen) = server("200 OK", OK);
    let file = token_file("file", "tok-from-file");
    let out = sat_cli(
        "file",
        None,
        &[
            &format!("-rpcurl=http://127.0.0.1:{port}/api/v1/rpc"),
            &format!("-rpcbearerfile={}", file.display()),
            "getblockcount",
        ],
    );
    assert_ok(&out);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].request_line, "POST /api/v1/rpc HTTP/1.1");
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some("Bearer tok-from-file")
    );
}

#[test]
fn a_bearer_token_from_the_environment_needs_no_cookie() {
    let (port, seen) = server("200 OK", OK);
    let out = sat_cli(
        "env",
        Some("tok-from-env"),
        &[
            &format!("-rpcurl=http://127.0.0.1:{port}/rpc"),
            "getblockcount",
        ],
    );
    assert_ok(&out);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].request_line, "POST /rpc HTTP/1.1");
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some("Bearer tok-from-env")
    );
}

#[test]
fn a_command_line_password_beats_the_environment() {
    let (port, seen) = server("200 OK", OK);
    let out = sat_cli(
        "envpass",
        Some("tok-from-env"),
        &[
            &format!("-rpcurl=http://127.0.0.1:{port}/rpc"),
            "-rpcuser=u",
            "-rpcpassword=p",
            "getblockcount",
        ],
    );
    assert_ok(&out);
    // base64("u:p")
    assert_eq!(
        seen.lock().unwrap()[0].authorization.as_deref(),
        Some("Basic dTpw")
    );
}

#[test]
fn rpcurl_with_user_and_password_sends_basic_auth_to_the_path() {
    let (port, seen) = server("200 OK", OK);
    let out = sat_cli(
        "basic",
        None,
        &[
            &format!("-rpcurl=http://127.0.0.1:{port}/node/"),
            "-rpcuser=u",
            "-rpcpassword=p",
            "getblockcount",
        ],
    );
    assert_ok(&out);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].request_line, "POST /node/ HTTP/1.1");
    assert_eq!(seen[0].authorization.as_deref(), Some("Basic dTpw"));
}

#[test]
fn without_the_new_options_nothing_changes() {
    let (port, seen) = server("200 OK", OK);
    let out = sat_cli(
        "default",
        None,
        &[
            "-rpcconnect=127.0.0.1",
            &format!("-rpcport={port}"),
            "-rpcuser=u",
            "-rpcpassword=p",
            "getblockcount",
        ],
    );
    assert_ok(&out);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].request_line, "POST / HTTP/1.1");
    assert_eq!(seen[0].authorization.as_deref(), Some("Basic dTpw"));
}

#[test]
fn a_bearer_token_works_without_rpcurl() {
    let (port, seen) = server("200 OK", OK);
    let file = token_file("plain", "tok");
    let out = sat_cli(
        "plain",
        None,
        &[
            &format!("-rpcport={port}"),
            &format!("-rpcbearerfile={}", file.display()),
            "getblockcount",
        ],
    );
    assert_ok(&out);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].request_line, "POST / HTTP/1.1");
    assert_eq!(seen[0].authorization.as_deref(), Some("Bearer tok"));
}

#[test]
fn conflicting_options_are_refused_before_any_request() {
    let (port, seen) = server("200 OK", OK);
    let url = format!("-rpcurl=http://127.0.0.1:{port}/rpc");
    let file = token_file("conflict", "tok");
    let bearer = format!("-rpcbearerfile={}", file.display());
    for (args, needle) in [
        (
            vec![url.as_str(), "-rpcport=1", "getblockcount"],
            "-rpcport",
        ),
        (
            vec![url.as_str(), "-rpcconnect=127.0.0.1", "getblockcount"],
            "-rpcconnect",
        ),
        (vec![url.as_str(), "-rpctls", "getblockcount"], "-rpctls"),
        (
            vec![url.as_str(), "-rpccacert=/nonexistent", "getblockcount"],
            "https://",
        ),
        (
            vec![url.as_str(), bearer.as_str(), "-rpcuser=u", "getblockcount"],
            "-rpcuser",
        ),
        (
            vec!["-rpcurl=ftp://127.0.0.1/rpc", "getblockcount"],
            "scheme must be http or https",
        ),
    ] {
        let out = sat_cli("conflict", None, &args);
        assert_refused(&out, needle);
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_refused_token_names_the_token() {
    let (port, _) = server("401 Unauthorized", "");
    let out = sat_cli(
        "401",
        Some("bad"),
        &[
            &format!("-rpcurl=http://127.0.0.1:{port}/rpc"),
            "getblockcount",
        ],
    );
    assert_refused(&out, "bearer token refused");
}

#[test]
fn a_gateway_error_status_is_named() {
    let (port, _) = server("404 Not Found", "not here");
    let out = sat_cli(
        "404",
        Some("tok"),
        &[
            &format!("-rpcurl=http://127.0.0.1:{port}/wrong"),
            "getblockcount",
        ],
    );
    assert_refused(&out, "server returned HTTP error 404");
}

#[test]
fn a_bearer_file_with_stdinrpcpass_is_refused_before_stdin_is_read() {
    let file = token_file("stdinpass", "tok");
    let out = Command::new(bin())
        .env_remove(ENV)
        .arg("-regtest")
        .arg(format!("-datadir={}", datadir("stdinpass").display()))
        .arg(format!("-rpcbearerfile={}", file.display()))
        .arg("-stdinrpcpass")
        .arg("getblockcount")
        // An empty stdin: reading the password from it would fail with a
        // different error.
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_refused(&out, "-rpcbearerfile cannot be combined with -stdinrpcpass");
}

#[test]
fn rpcurl_ignores_a_bad_rpcport_in_the_config_file() {
    let (port, seen) = server("200 OK", OK);
    let dir = datadir("badconf");
    std::fs::write(dir.join("bitcoin.conf"), "rpcport=notaport\n").unwrap();
    let out = sat_cli(
        "badconf",
        Some("tok"),
        &[
            &format!("-rpcurl=http://127.0.0.1:{port}/rpc"),
            "getblockcount",
        ],
    );
    assert_ok(&out);
    assert_eq!(seen.lock().unwrap()[0].request_line, "POST /rpc HTTP/1.1");
}
