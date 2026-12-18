//! `getpeerbehavior` and the peer-flag metrics against a running regtest
//! node, with a raw peer that sends btcd's handshake under Core's user
//! agent and asks for addresses twice.

mod common;

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::p2p::message::{NetworkMessage, RawNetworkMessage};
use bitcoin::p2p::message_network::VersionMessage;
use bitcoin::p2p::{Address, Magic, ServiceFlags};
use common::{TestNode, find_available_port, poll_until, poll_until_json, test_timeout};
use serde_json::json;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

struct Peer {
    stream: TcpStream,
}

impl Peer {
    fn send(&mut self, msg: NetworkMessage) {
        let _ = self
            .stream
            .write_all(&serialize(&RawNetworkMessage::new(Magic::REGTEST, msg)));
    }

    fn recv(&mut self, timeout: Duration) -> io::Result<NetworkMessage> {
        self.stream.set_read_timeout(Some(timeout)).unwrap();
        let mut header = [0u8; 24];
        self.stream.read_exact(&mut header)?;
        let len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        let mut buf = header.to_vec();
        buf.resize(24 + len, 0);
        self.stream.read_exact(&mut buf[24..])?;
        let raw: RawNetworkMessage = deserialize(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(raw.into_payload())
    }

    /// Dial the node and handshake as the btcd capture does
    /// (`version sendaddrv2 verack`), under `user_agent`.
    fn btcd_shaped(port: u16, user_agent: &str) -> Self {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let deadline = Instant::now() + test_timeout(30);
        let stream = loop {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Err(e) => panic!("connect: {e}"),
            }
        };
        stream.set_nodelay(true).unwrap();
        let mut peer = Peer { stream };
        let services = ServiceFlags::NETWORK | ServiceFlags::WITNESS;
        let zero: SocketAddr = "0.0.0.0:0".parse().unwrap();
        peer.send(NetworkMessage::Version(VersionMessage {
            version: 70016,
            services,
            timestamp: 1_760_000_000,
            receiver: Address::new(&zero, ServiceFlags::NONE),
            sender: Address::new(&zero, services),
            nonce: 0x5eed_beef,
            user_agent: user_agent.into(),
            start_height: 0,
            relay: true,
        }));
        let (mut got_version, mut got_verack) = (false, false);
        while !(got_version && got_verack) {
            match peer.recv(test_timeout(30)).expect("handshake") {
                NetworkMessage::Version(_) => {
                    got_version = true;
                    peer.send(NetworkMessage::SendAddrV2);
                    peer.send(NetworkMessage::Verack);
                }
                NetworkMessage::Verack => got_verack = true,
                _ => {}
            }
        }
        peer
    }
}

#[test]
fn getpeerbehavior_reports_a_borrowed_user_agent_and_repeated_getaddr() {
    let metrics_port = find_available_port();
    let mut node = TestNode::start(&[&format!("--metricsport={metrics_port}")]);
    let port = node.p2p_port.expect("p2p port");

    assert_eq!(node.rpc_ok("getpeerbehavior", vec![]), json!([]));
    let unknown = node
        .rpc_call_with_params("getpeerbehavior", vec![json!(99)])
        .unwrap();
    assert_eq!(unknown["error"]["code"], -8, "{unknown}");

    let mut peer = Peer::btcd_shaped(port, "/Satoshi:31.2.0/");
    peer.send(NetworkMessage::GetAddr);
    peer.send(NetworkMessage::GetAddr);

    // The node judges peers every 5 seconds.
    let all = poll_until_json(
        || node.rpc_ok("getpeerbehavior", vec![]),
        |v| v[0]["flag_codes"] == "FA",
        test_timeout(30).as_secs(),
    );
    let p = &all[0];
    let id = p["id"].as_u64().unwrap();
    assert_eq!(p["connection_type"], "inbound");
    assert_eq!(p["subver"], "/Satoshi:31.2.0/");
    assert_eq!(
        p["fingerprint"],
        json!({
            "result": "mismatch", "claimed": "core", "observed": "btcd", "settled": true,
            "handshake": ["version", "sendaddrv2", "verack", "getaddr"],
        })
    );
    assert_eq!(
        p["flags"][0]["evidence"],
        json!({"claimed": "core", "observed": "btcd"})
    );
    assert_eq!(p["flags"][1]["evidence"]["getaddr_in"], 2);
    assert_eq!(p["counters"]["getaddr_in"], 2);
    assert!(!p.to_string().contains("127.0.0.1"), "no address: {p}");

    // By id, and by name: the same record, but for `session_secs`, which
    // may have ticked over between the calls.
    let settled = |mut v: serde_json::Value| {
        for peer in v.as_array_mut().expect("an array") {
            peer.as_object_mut()
                .expect("a peer")
                .remove("session_secs")
                .expect("session_secs");
        }
        v
    };
    let want = settled(json!([p]));
    assert_eq!(
        settled(node.rpc_ok("getpeerbehavior", vec![json!(id)])),
        want
    );
    let named = node
        .rpc_call_with_named_params("getpeerbehavior", json!({"peer_id": id}))
        .unwrap();
    assert_eq!(settled(named["result"].clone()), want, "{named}");

    // Help lists it with the Network RPCs.
    let help = node.rpc_ok("help", vec![]);
    assert!(help.as_str().unwrap().contains("getpeerbehavior"));

    let body = reqwest::blocking::get(format!("http://127.0.0.1:{metrics_port}/metrics"))
        .unwrap()
        .text()
        .unwrap();
    for line in [
        "satd_peer_flagged{flag=\"F\"} 1",
        "satd_peer_flagged{flag=\"A\"} 1",
        "satd_peer_flagged{flag=\"S\"} 0",
        "satd_peer_fingerprint{family=\"btcd\"} 1",
        "satd_peer_fingerprint{family=\"core\"} 0",
    ] {
        assert!(
            body.lines().any(|l| l == line),
            "missing `{line}` in\n{body}"
        );
    }
    drop(peer);
    node.stop();
}

/// A user agent a hostile peer might send: a line break and a forged log
/// line, a terminal escape (clear screen), and a right-to-left override.
const HOSTILE: &str = "/Mystery:0.1/\n2026-01-01T00:00:00Z INFO fake\x1b[2J\u{202e}<b>";
/// The same after Core's `SanitizeString`.
const CLEAN: &str = "/Mystery:0.1/2026-01-01T00:00:00Z INFO fake2Jb";

/// A peer's user agent is sanitized as the handshake takes it, so
/// `getpeerinfo`, `getpeerbehavior` and the log all carry Core's
/// `cleanSubVer`, never the line break, escape sequence or bidi override
/// the peer sent.
#[test]
fn a_hostile_user_agent_is_sanitized_in_getpeerinfo_getpeerbehavior_and_the_log() {
    // At `info`, for the `Peer connected` line: the harness default is `error`.
    let mut node = TestNode::start_capturing_stderr(&["--loglevel=info"]);
    let port = node.p2p_port.expect("p2p port");
    let peer = Peer::btcd_shaped(port, HOSTILE);

    let peers = poll_until_json(
        || node.rpc_ok("getpeerinfo", vec![]),
        |v| v.as_array().is_some_and(|a| a.len() == 1),
        test_timeout(30).as_secs(),
    );
    assert_eq!(peers[0]["subver"], CLEAN, "{peers}");
    let behavior = node.rpc_ok("getpeerbehavior", vec![]);
    assert_eq!(behavior[0]["subver"], CLEAN, "{behavior}");
    for json in [peers.to_string(), behavior.to_string()] {
        assert!(
            !json.contains("\\n") && !json.contains("\\u001b") && !json.contains('\u{202e}'),
            "{json}"
        );
    }

    poll_until(
        || {
            std::fs::read_to_string(&node.stderr_log)
                .is_ok_and(|log| log.contains("Peer connected"))
        },
        test_timeout(30),
        "the node logs the peer's connection",
    );
    let log = std::fs::read_to_string(&node.stderr_log).unwrap();
    let line = log.lines().find(|l| l.contains("Peer connected")).unwrap();
    assert!(line.contains(CLEAN), "{line}");
    assert!(
        !log.contains("\n2026-01-01T00:00:00Z INFO fake")
            && !log.contains("fake\x1b")
            && !log.contains('\u{202e}'),
        "the raw user agent reached the log:\n{log}"
    );
    drop(peer);
    node.stop();
}

/// `-peerflagpolicy`: two inbound slots (`-maxconnections=13` less the 11
/// automatic outbound ones, both open to transaction relay), one held by a peer flagged `F` (btcd's
/// handshake under Core's agent), one by an honest btcd. Under `observe`
/// Core's rules protect both and a third peer is turned away; under
/// `evict` the flagged peer goes and the third takes its slot.
#[test]
fn peerflagpolicy_evict_takes_the_flagged_inbound_peer_first() {
    for (policy, flagged_evicted) in [("observe", false), ("evict", true)] {
        let mut node = TestNode::start(&[
            "--maxconnections=13",
            "--inboundrelaypercent=100",
            "--maxinboundperip=10",
            &format!("--peerflagpolicy={policy}"),
        ]);
        let port = node.p2p_port.expect("p2p port");
        assert_eq!(
            node.rpc_ok("getconfig", vec![])["p2p"]["peer_flag_policy"],
            policy
        );

        // btcd's capture ends its setup with one `getaddr`.
        let mut flagged = Peer::btcd_shaped(port, "/Satoshi:31.2.0/");
        flagged.send(NetworkMessage::GetAddr);
        let mut honest = Peer::btcd_shaped(port, "/btcwire:0.5.0/btcd:0.24.2/");
        honest.send(NetworkMessage::GetAddr);
        let both = poll_until_json(
            || node.rpc_ok("getpeerbehavior", vec![]),
            |v| {
                v.as_array()
                    .is_some_and(|a| a.len() == 2 && a.iter().any(|p| p["flag_codes"] == "F"))
            },
            test_timeout(30).as_secs(),
        );
        let flagged_id = both
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["flag_codes"] == "F")
            .unwrap()["id"]
            .clone();
        let honest_id = both
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["flag_codes"] != "F")
            .unwrap()["id"]
            .clone();

        // A third inbound peer, with both slots taken. A refused one is
        // closed at once; an admitted one waits for us to speak first (the
        // node gives up after 5 s), so 2 s of silence means admitted.
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let mut third = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
        third
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut byte = [0u8; 1];
        let refused = match third.read(&mut byte) {
            Ok(0) => true,
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => true,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            other => panic!("{policy}: unexpected read {other:?}"),
        };

        let ids: Vec<serde_json::Value> = poll_until_json(
            || node.rpc_ok("getpeerbehavior", vec![]),
            |v| v.as_array().is_some_and(|a| a.len() == 2),
            test_timeout(30).as_secs(),
        )
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].clone())
        .collect();
        assert!(
            ids.contains(&honest_id),
            "{policy}: the honest peer stays: {ids:?}"
        );
        assert_eq!(
            !ids.contains(&flagged_id),
            flagged_evicted,
            "{policy}: {ids:?}"
        );
        assert_eq!(
            refused, !flagged_evicted,
            "{policy}: the third peer refused under observe only"
        );
        drop((flagged, honest, third));
        node.stop();
    }
}
