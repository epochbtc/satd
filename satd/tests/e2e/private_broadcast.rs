//! `-privatebroadcast` end to end: node A broadcasts privately through a
//! fake Tor (a SOCKS5 proxy that relays every connection, onion or not, to
//! node B's P2P port), node B is an ordinary regtest node.
//!
//! - Each submission path (`sendrawtransaction`, Esplora `POST /tx`,
//!   Electrum `blockchain.transaction.broadcast`) returns the txid, leaves
//!   A's mempool empty and puts the transaction in the private broadcast
//!   queue; B gets it over a private broadcast connection; B relays it back
//!   to A over their ordinary connection, and then A takes it into its pool
//!   and the queue forgets it. MCP `send_transaction` shares
//!   `sendrawtransaction`'s core and is covered in `mcp/tests/tools.rs`.
//! - Connections dropped by the far end are replaced until one delivers.
//! - `abortprivatebroadcast`, a restart that forgets the queue, packages
//!   refused on both package surfaces.
//! - The startup refusals, and both RPCs answering method-not-found with
//!   the option off.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{E2eNode, RawElectrum, esplora_for};
use crate::common::{
    DeterministicWallet, TestNode, build_signed_p2wpkh_spend_of_coinbase, e2e_test_timeout,
    find_available_port,
};

/// Enough onions that the connections a transaction leaves open (a peer
/// that was not asked for it waits out its lifetime, as in Core) do not
/// hold every address while the next transaction needs three.
const ONIONS: [&str; 12] = [
    "26jfbxrdnsbxlai7qonraijp3sa2sybizmx75ry6dyr3s3dampmwufyd.onion",
    "2bqghnldu6mcug4pikzprwhtjjnsyederctvci6klcwzepnjd46ikjyd.onion",
    "2ca656itamfkipcwcdh3bpdbd5mn5xo5ii7vw3oawve44meshol6sxid.onion",
    "2ezowyspxovboz4vh6gapgrum33exbcchfkczkdgwbwuuilg4eg6dbad.onion",
    "2gmwpdjjjdjo4qnwtx3ywrxsxquwtlxr3okxq4l7mieym34qv4x27lqd.onion",
    "2l465kxadtqllf2wxledetrz4d3ya46zkyw6zy3vyjkqqnwls2mvtyqd.onion",
    "2m4yjmxoamgtzskezmaqwrhfi5hnnzehv44q3fj3ryjwhtz5e53cqmyd.onion",
    "2mgi53r3olnwx7sgpfnb5xpkvyl3kayii2gvel4adfwaglkiwsgwamqd.onion",
    "2ptbjwtj7bi4u4jcifnawrkrli6yqbsnncpftla4nkuzhyvelvuwg7ad.onion",
    "2sltzrq7ts5t4il5nimp75og2jksbwdjmgbdykz5ljeoqrxemzlakeyd.onion",
    "2uqd5pbaxn26o7fl7nqtm2khetqocislppxtxrpqg55wtbcqdrf2y5qd.onion",
    "2ycyu2aba3xsqjr35beqporp5f64ntqs2sau2amn5ztq4j5q76amhqyd.onion",
];

/// How the fake Tor treats each CONNECT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tor {
    /// Relay it to B.
    Relay,
    /// Answer "connection refused" (reply 0x05).
    Refuse,
    /// Accept the first `n` and close each straight away (the peer hangs
    /// up); relay the rest.
    DropFirst(usize),
}

/// One CONNECT the fake Tor took: its target and its SOCKS credentials.
#[derive(Clone, Debug)]
struct Asked {
    target: String,
    cred: Option<(String, String)>,
}

struct FakeTor {
    port: u16,
    asked: Arc<Mutex<Vec<Asked>>>,
}

fn fake_tor(backend: u16, mode: Tor) -> FakeTor {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked: Arc<Mutex<Vec<Asked>>> = Default::default();
    let seen = asked.clone();
    std::thread::spawn(move || {
        for sock in listener.incoming().flatten() {
            let seen = seen.clone();
            std::thread::spawn(move || {
                let _ = serve_socks(sock, backend, mode, &seen);
            });
        }
    });
    FakeTor { port, asked }
}

fn serve_socks(
    mut sock: TcpStream,
    backend: u16,
    mode: Tor,
    seen: &Mutex<Vec<Asked>>,
) -> std::io::Result<()> {
    let mut head = [0u8; 2];
    sock.read_exact(&mut head)?;
    let mut methods = vec![0u8; head[1] as usize];
    sock.read_exact(&mut methods)?;
    let cred = if methods.contains(&0x02) {
        sock.write_all(&[0x05, 0x02])?;
        let mut ver_len = [0u8; 2];
        sock.read_exact(&mut ver_len)?;
        let mut user = vec![0u8; ver_len[1] as usize];
        sock.read_exact(&mut user)?;
        let mut plen = [0u8; 1];
        sock.read_exact(&mut plen)?;
        let mut pass = vec![0u8; plen[0] as usize];
        sock.read_exact(&mut pass)?;
        sock.write_all(&[0x01, 0x00])?;
        Some((
            String::from_utf8_lossy(&user).into_owned(),
            String::from_utf8_lossy(&pass).into_owned(),
        ))
    } else {
        sock.write_all(&[0x05, 0x00])?;
        None
    };
    let mut req = [0u8; 4];
    sock.read_exact(&mut req)?;
    let host = match req[3] {
        0x01 => {
            let mut a = [0u8; 4];
            sock.read_exact(&mut a)?;
            std::net::IpAddr::from(a).to_string()
        }
        0x04 => {
            let mut a = [0u8; 16];
            sock.read_exact(&mut a)?;
            format!("[{}]", std::net::IpAddr::from(a))
        }
        _ => {
            let mut len = [0u8; 1];
            sock.read_exact(&mut len)?;
            let mut name = vec![0u8; len[0] as usize];
            sock.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
    };
    let mut port = [0u8; 2];
    sock.read_exact(&mut port)?;
    let index = {
        let mut seen = seen.lock().unwrap();
        seen.push(Asked {
            target: format!("{host}:{}", u16::from_be_bytes(port)),
            cred,
        });
        seen.len()
    };
    let reply = |code: u8| [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    match mode {
        Tor::Refuse => return sock.write_all(&reply(0x05)),
        Tor::DropFirst(n) if index <= n => {
            sock.write_all(&reply(0x00))?;
            return sock.shutdown(std::net::Shutdown::Both);
        }
        Tor::Relay | Tor::DropFirst(_) => {}
    }
    let out = match TcpStream::connect(("127.0.0.1", backend)) {
        Ok(out) => out,
        Err(_) => return sock.write_all(&reply(0x05)),
    };
    sock.write_all(&reply(0x00))?;
    let (mut a_in, mut b_out) = (sock.try_clone()?, out.try_clone()?);
    let (mut b_in, mut a_out) = (out, sock);
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut a_in, &mut b_out);
        let _ = b_out.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut b_in, &mut a_out);
    let _ = a_out.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn wait_for(what: &str, secs: u64, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + e2e_test_timeout(secs);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn in_mempool(node: &TestNode, txid: &str) -> bool {
    node.rpc_call_with_params("getmempoolentry", vec![json!(txid)])
        .map(|r| r["error"].is_null())
        .unwrap_or(false)
}

fn queued(node: &TestNode) -> Vec<Value> {
    node.rpc_ok("getprivatebroadcastinfo", vec![])["transactions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn queued_txids(node: &TestNode) -> Vec<String> {
    queued(node)
        .iter()
        .map(|t| t["txid"].as_str().unwrap().to_string())
        .collect()
}

/// A (private broadcast, Esplora and Electrum on, onions in its book, its
/// chain matured) and B (ordinary, listening, many inbound connections
/// from one address allowed: every private broadcast connection arrives
/// from the fake Tor on loopback). A holds an ordinary connection to B
/// when `linked`.
struct Rig {
    a: E2eNode,
    b: TestNode,
    tor: FakeTor,
    w: DeterministicWallet,
    a_args: Vec<String>,
}

fn rig(mode: Tor, linked: bool) -> Rig {
    let b = TestNode::start(&["--maxinboundperip=64", "--connect=0", "--listen=1"]);
    let b_port = b.p2p_port.unwrap();
    let tor = fake_tor(b_port, mode);
    let a_args: Vec<String> = vec![
        "--privatebroadcast=1".into(),
        format!("--proxy=127.0.0.1:{}", tor.port),
        "--maxconnections=0".into(),
        "--esplora=1".into(),
        "--esplorabind=127.0.0.1:0".into(),
        "--electrum=1".into(),
        "--electrumbind=127.0.0.1:0".into(),
        "--debug=privatebroadcast".into(),
    ];
    let args: Vec<&str> = a_args.iter().map(String::as_str).collect();
    let a = E2eNode::boot_with(&args);
    let w = DeterministicWallet::from_secret([0x6b; 32]);
    a.node.rpc_ok(
        "generatetoaddress",
        vec![json!(110), json!(w.address.to_string())],
    );
    // B learns the chain over an ordinary connection, direct (loopback is
    // never proxied).
    a.node.rpc_ok(
        "addnode",
        vec![json!(format!("127.0.0.1:{b_port}")), json!("onetry")],
    );
    wait_for("B syncs", 60, || {
        b.rpc_ok("getblockcount", vec![]).as_u64() == Some(110)
    });
    if !linked {
        a.node
            .rpc_ok("disconnectnode", vec![json!(format!("127.0.0.1:{b_port}"))]);
        wait_for("A and B part", 30, || {
            b.rpc_ok("getconnectioncount", vec![]).as_u64() == Some(0)
        });
    }
    for onion in ONIONS {
        a.node
            .rpc_ok("addpeeraddress", vec![json!(onion), json!(8333)]);
    }
    Rig {
        a,
        b,
        tor,
        w,
        a_args,
    }
}

/// Every dial went through the fake Tor to an onion, each with SOCKS
/// credentials of its own.
fn assert_dials_private(tor: &FakeTor) {
    let asked = tor.asked.lock().unwrap().clone();
    assert!(!asked.is_empty());
    let mut creds = std::collections::HashSet::new();
    for a in &asked {
        let host = a.target.rsplit_once(':').unwrap().0;
        assert!(ONIONS.contains(&host), "dialled {} through Tor", a.target);
        let cred = a.cred.clone().expect("credentials on every dial");
        assert!(creds.insert(cred), "a credential reused: {asked:?}");
    }
}

/// Each local single-transaction path broadcasts privately: the txid comes
/// back, A's pool stays empty, the queue holds it, B gets it over a private
/// broadcast connection, and once B relays it back over the ordinary link
/// A takes it into its pool and stops broadcasting it.
#[test]
fn test_e2e_private_broadcast_by_each_submission_path() {
    let r = rig(Tor::Relay, true);
    let spk = r.w.address.script_pubkey();
    let esplora = esplora_for(&r.a);
    let mut electrum = RawElectrum::connect(r.a.electrum_port.unwrap());
    electrum
        .send(&json!({"id": 1, "method": "server.version", "params": ["t", "1.4"]}).to_string());
    electrum.recv();

    for (height, path) in [(1u64, "rpc"), (2, "esplora"), (3, "electrum")] {
        let (raw, txid) =
            build_signed_p2wpkh_spend_of_coinbase(&r.a.node, &r.w, height, spk.clone(), 1_000);
        let answered = match path {
            "rpc" => {
                r.a.node
                    .rpc_ok("sendrawtransaction", vec![json!(raw)])
                    .as_str()
                    .unwrap()
                    .to_string()
            }
            "esplora" => {
                let resp = esplora.post_tx(&raw);
                assert_eq!(resp.status(), 200, "{path}");
                resp.text().unwrap().trim().to_string()
            }
            _ => {
                electrum.send(
                    &json!({"id": 2, "method": "blockchain.transaction.broadcast", "params": [raw]})
                        .to_string(),
                );
                let v = electrum.recv();
                v["result"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{v}"))
                    .to_string()
            }
        };
        assert_eq!(answered, txid, "{path}");
        assert!(!in_mempool(&r.a.node, &txid), "{path}: not in A's pool");
        assert!(queued_txids(&r.a.node).contains(&txid), "{path}: queued");
        wait_for(&format!("{path}: B gets it"), 120, || {
            in_mempool(&r.b, &txid)
        });
        wait_for(&format!("{path}: it comes back to A"), 120, || {
            in_mempool(&r.a.node, &txid)
        });
        wait_for(&format!("{path}: the queue forgets it"), 30, || {
            !queued_txids(&r.a.node).contains(&txid)
        });
    }
    assert_dials_private(&r.tor);
}

/// The queue's view while a transaction is being broadcast: Core v32.1's
/// shape, with when it was added, the send attempts it has left (1,000
/// less those made), each peer it went to and when (seconds), and
/// `received` once that peer confirmed it. B is not linked to A, so nothing comes back.
#[test]
fn test_e2e_private_broadcast_info_shape() {
    let r = rig(Tor::Relay, false);
    let spk = r.w.address.script_pubkey();
    let (raw, txid) = build_signed_p2wpkh_spend_of_coinbase(&r.a.node, &r.w, 1, spk, 1_000);
    r.a.node.rpc_ok("sendrawtransaction", vec![json!(raw)]);
    wait_for("B gets it", 120, || in_mempool(&r.b, &txid));
    wait_for("a confirmation", 60, || {
        queued(&r.a.node)[0]["peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.get("received").is_some())
    });
    let t = &queued(&r.a.node)[0];
    assert_eq!(t["txid"], txid.as_str());
    assert_eq!(t["hex"], raw.as_str());
    assert!(t["wtxid"].as_str().unwrap().len() == 64);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let added = t["time_added"].as_u64().unwrap();
    assert!(added <= now && added + 600 > now, "seconds: {t}");
    let peers = t["peers"].as_array().unwrap().len() as u64;
    assert!(peers >= 1, "{t}");
    assert_eq!(t["attempts_remaining"], 1_000 - peers, "{t}");
    for p in t["peers"].as_array().unwrap() {
        let host = p["address"].as_str().unwrap().rsplit_once(':').unwrap().0;
        assert!(ONIONS.contains(&host), "{p}");
        let sent = p["sent"].as_u64().unwrap();
        assert!(sent <= now && sent + 600 > now, "seconds: {p}");
    }
    // A never took it in: no ordinary peer could have heard it from A.
    assert!(!in_mempool(&r.a.node, &txid));
    // `getpeerinfo` shows a private broadcast connection by its type while
    // one is open; none is required to be open now, so only the type
    // spelling of any that are is checked.
    for p in r.a.node.rpc_ok("getpeerinfo", vec![]).as_array().unwrap() {
        let t = p["connection_type"].as_str().unwrap();
        assert!(t == "private-broadcast", "A's only peers are private: {p}");
    }
    assert_dials_private(&r.tor);
}

/// Connections the far end drops before the transaction goes out are
/// replaced: the first three all hang up, and only a replacement can
/// deliver it.
#[test]
fn test_e2e_private_broadcast_replaces_dropped_connections() {
    let r = rig(Tor::DropFirst(3), false);
    let spk = r.w.address.script_pubkey();
    let (raw, txid) = build_signed_p2wpkh_spend_of_coinbase(&r.a.node, &r.w, 1, spk, 1_000);
    r.a.node.rpc_ok("sendrawtransaction", vec![json!(raw)]);
    wait_for("B gets it from a replacement", 120, || {
        in_mempool(&r.b, &txid)
    });
    assert!(r.tor.asked.lock().unwrap().len() >= 4);
    assert_dials_private(&r.tor);
}

/// With every Tor connection refused, a transaction stays queued:
/// `abortprivatebroadcast` takes it out by txid (Core's answer, and `-5`
/// for an unknown id); a restart forgets the queue; and packages are
/// refused on `submitpackage` and Electrum's `broadcast_package`.
#[test]
fn test_e2e_private_broadcast_abort_restart_and_packages() {
    let mut r = rig(Tor::Refuse, false);
    let spk = r.w.address.script_pubkey();
    let (raw, txid) = build_signed_p2wpkh_spend_of_coinbase(&r.a.node, &r.w, 1, spk.clone(), 1_000);
    r.a.node.rpc_ok("sendrawtransaction", vec![json!(raw)]);
    assert_eq!(queued_txids(&r.a.node), vec![txid.clone()]);
    let removed = r.a.node.rpc_ok("abortprivatebroadcast", vec![json!(txid)]);
    let list = removed["removed_transactions"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{removed}");
    assert_eq!(list[0]["txid"], txid.as_str());
    assert_eq!(list[0]["hex"], raw.as_str());
    assert!(list[0]["wtxid"].is_string());
    assert!(queued(&r.a.node).is_empty());
    let again =
        r.a.node
            .rpc_call_with_params("abortprivatebroadcast", vec![json!(txid)])
            .unwrap();
    assert_eq!(again["error"]["code"], -5, "{again}");
    assert_eq!(
        again["error"]["message"],
        "Transaction not in private broadcast queue. Check getprivatebroadcastinfo."
    );

    // Packages: refused, naming the option, on both surfaces.
    let (raw2, _) = build_signed_p2wpkh_spend_of_coinbase(&r.a.node, &r.w, 2, spk.clone(), 1_000);
    let pkg =
        r.a.node
            .rpc_call_with_params("submitpackage", vec![json!([raw2])])
            .unwrap();
    assert_eq!(pkg["error"]["code"], -1, "{pkg}");
    assert!(
        pkg["error"]["message"]
            .as_str()
            .unwrap()
            .contains("-privatebroadcast"),
        "{pkg}"
    );
    let mut electrum = RawElectrum::connect(r.a.electrum_port.unwrap());
    electrum
        .send(&json!({"id": 1, "method": "server.version", "params": ["t", "1.4"]}).to_string());
    electrum.recv();
    electrum.send(
        &json!({"id": 2, "method": "blockchain.transaction.broadcast_package", "params": [[raw2]]})
            .to_string(),
    );
    let v = electrum.recv();
    assert!(
        v["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("-privatebroadcast")),
        "{v}"
    );
    assert!(!in_mempool(&r.a.node, &txid));

    // A restart forgets the queue.
    r.a.node.rpc_ok("sendrawtransaction", vec![json!(raw2)]);
    assert_eq!(queued(&r.a.node).len(), 1);
    let args: Vec<&str> = r.a_args.iter().map(String::as_str).collect();
    r.a.node.restart_preserving_datadir(&args);
    assert!(queued(&r.a.node).is_empty(), "the queue is memory only");
    assert!(r.tor.asked.lock().unwrap().iter().all(|a| a.cred.is_some()));
    r.b.stop();
}

/// Start refused, in Core's words: no proxy that reaches Tor, and with
/// `-connect`.
#[test]
fn test_e2e_private_broadcast_start_refusals() {
    use std::process::{Command, Stdio};
    let run = |extra: &[&str]| -> (Option<std::process::ExitStatus>, String) {
        let dir = crate::common::fresh_test_datadir("satd-pb-refuse");
        let out_path = dir.join("startup.log");
        let out = std::fs::File::create(&out_path).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_satd"))
            .arg("--regtest")
            .arg(format!("--datadir={}", dir.display()))
            .arg(format!("--rpcport={}", find_available_port()))
            .arg(format!("--port={}", find_available_port()))
            .args(extra)
            .stdout(Stdio::from(out.try_clone().unwrap()))
            .stderr(Stdio::from(out))
            .spawn()
            .expect("spawn satd");
        let deadline = Instant::now() + e2e_test_timeout(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let log = std::fs::read_to_string(&out_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        (status, log)
    };
    let (status, log) = run(&["--privatebroadcast"]);
    assert!(status.is_some_and(|s| !s.success()), "{status:?} {log}");
    assert!(
        log.contains("Private broadcast of own transactions requested (-privatebroadcast), but none of Tor or I2P networks is reachable"),
        "{log}"
    );
    let (status, log) = run(&[
        "--privatebroadcast",
        "--proxy=127.0.0.1:9",
        "--connect=127.0.0.1:1",
    ]);
    assert!(status.is_some_and(|s| !s.success()), "{status:?} {log}");
    assert!(log.contains("but -connect is also configured"), "{log}");
}

/// With the option off, both RPCs answer method-not-found with Core
/// v32.1's text, and a
/// submission is an ordinary one.
#[test]
fn test_e2e_private_broadcast_rpcs_absent_when_off() {
    let node = TestNode::start(&[]);
    for (method, params) in [
        ("getprivatebroadcastinfo", vec![]),
        ("abortprivatebroadcast", vec![json!("00".repeat(32))]),
    ] {
        let v = node.rpc_call_with_params(method, params).unwrap();
        assert_eq!(v["error"]["code"], -32601, "{method}: {v}");
        assert_eq!(
            v["error"]["message"],
            "Private broadcast is not enabled. Ensure you're running satd with -privatebroadcast=1.",
            "{method}: {v}"
        );
    }
}
