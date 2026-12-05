//! Private broadcast connections against a live `PeerManager`, a fake
//! SOCKS5 proxy standing in for Tor, and scripted peers on loopback.

use super::super::survey_tests::mk_pm_proxies;
use super::*;
use bitcoin::p2p::Magic;
use bitcoin::p2p::address::AddrV2;
use bitcoin::{
    OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness, absolute::LockTime, transaction,
};
use tokio::io::AsyncWriteExt as _;

const ONION_A: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
const ONION_B: &str = "26jfbxrdnsbxlai7qonraijp3sa2sybizmx75ry6dyr3s3dampmwufyd.onion";
const ONION_C: &str = "2bqghnldu6mcug4pikzprwhtjjnsyederctvci6klcwzepnjd46ikjyd.onion";

/// A transaction with a witness, so that its txid and wtxid differ.
fn witness_tx(id: u32) -> Transaction {
    let mut witness = Witness::new();
    witness.push([0xab; 20]);
    Transaction {
        version: transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence(id),
            witness,
        }],
        output: vec![TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

// ---- The fake proxy ----

/// What the proxy was asked: the target, and the credentials (`None`
/// without authentication).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    target: String,
    cred: Option<(String, String)>,
}

/// A SOCKS5 proxy that takes username/password authentication when
/// offered, records every CONNECT, and relays each to `backend` whatever
/// the target: it stands for Tor, which alone can reach an onion.
struct FakeTor {
    addr: SocketAddr,
    asked: Arc<parking_lot::Mutex<Vec<Asked>>>,
}

async fn fake_tor(backend: SocketAddr) -> FakeTor {
    fake_tor_with(backend, None).await
}

/// [`fake_tor`]; with `stall_after`, it forwards only that many bytes from
/// the node to the peer and then stops reading from the node altogether
/// (with a small receive buffer), as a peer that stops reading does.
async fn fake_tor_with(backend: SocketAddr, stall_after: Option<usize>) -> FakeTor {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    if stall_after.is_some() {
        socket.set_recv_buffer_size(4096).unwrap();
    }
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(16).unwrap();
    let addr = listener.local_addr().unwrap();
    let asked: Arc<parking_lot::Mutex<Vec<Asked>>> = Default::default();
    let seen = asked.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                sock.read_exact(&mut head).await.ok()?;
                let mut methods = vec![0u8; head[1] as usize];
                sock.read_exact(&mut methods).await.ok()?;
                let cred = if methods.contains(&0x02) {
                    sock.write_all(&[0x05, 0x02]).await.ok()?;
                    let mut ver_len = [0u8; 2];
                    sock.read_exact(&mut ver_len).await.ok()?;
                    let mut user = vec![0u8; ver_len[1] as usize];
                    sock.read_exact(&mut user).await.ok()?;
                    let mut plen = [0u8; 1];
                    sock.read_exact(&mut plen).await.ok()?;
                    let mut pass = vec![0u8; plen[0] as usize];
                    sock.read_exact(&mut pass).await.ok()?;
                    sock.write_all(&[0x01, 0x00]).await.ok()?;
                    Some((
                        String::from_utf8_lossy(&user).into_owned(),
                        String::from_utf8_lossy(&pass).into_owned(),
                    ))
                } else {
                    sock.write_all(&[0x05, 0x00]).await.ok()?;
                    None
                };
                let mut req = [0u8; 4];
                sock.read_exact(&mut req).await.ok()?;
                let host = match req[3] {
                    0x01 => {
                        let mut a = [0u8; 4];
                        sock.read_exact(&mut a).await.ok()?;
                        IpAddr::from(a).to_string()
                    }
                    0x04 => {
                        let mut a = [0u8; 16];
                        sock.read_exact(&mut a).await.ok()?;
                        format!("[{}]", IpAddr::from(a))
                    }
                    _ => {
                        let mut len = [0u8; 1];
                        sock.read_exact(&mut len).await.ok()?;
                        let mut name = vec![0u8; len[0] as usize];
                        sock.read_exact(&mut name).await.ok()?;
                        String::from_utf8_lossy(&name).into_owned()
                    }
                };
                let mut port = [0u8; 2];
                sock.read_exact(&mut port).await.ok()?;
                let target = format!("{host}:{}", u16::from_be_bytes(port));
                seen.lock().push(Asked { target, cred });
                let reply = |code: u8| [0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                match TcpStream::connect(backend).await {
                    Ok(mut out) => {
                        sock.write_all(&reply(0x00)).await.ok()?;
                        let Some(budget) = stall_after else {
                            let _ = tokio::io::copy_bidirectional(&mut sock, &mut out).await;
                            return None;
                        };
                        let (mut from_node, mut to_node) = sock.into_split();
                        let (mut from_peer, mut to_peer) = out.into_split();
                        tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut from_peer, &mut to_node).await;
                        });
                        let mut left = budget;
                        let mut buf = [0u8; 512];
                        while left > 0 {
                            let n = from_node.read(&mut buf[..left.min(512)]).await.ok()?;
                            if n == 0 {
                                return None;
                            }
                            to_peer.write_all(&buf[..n]).await.ok()?;
                            left -= n;
                        }
                        // Read nothing more, and hold the connection open.
                        tokio::time::sleep(Duration::from_secs(300)).await;
                        drop((from_node, to_peer));
                    }
                    Err(_) => {
                        let _ = sock.write_all(&reply(0x05)).await;
                    }
                }
                None::<()>
            });
        }
    });
    FakeTor { addr, asked }
}

// ---- The scripted peer ----

/// How the peer answers our `inv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ask {
    /// `getdata(MSG_TX, txid)`, as Core asks.
    Tx,
    /// `getdata(MSG_WITNESS_TX, txid)`.
    WitnessTx,
    /// `getdata(MSG_WTX, wtxid)`.
    Wtx,
    /// `getdata` for another txid.
    OtherTxid,
    /// `getdata` for the txid twice in one message.
    Twice,
    /// Nothing at all.
    Nothing,
}

#[derive(Clone, Debug)]
struct Script {
    relay: bool,
    services: ServiceFlags,
    ask: Ask,
    pong: bool,
    /// Sent with our `verack`'s answer, and again after the `inv`: things
    /// a private broadcast connection must not answer or act on.
    chatter: bool,
    /// Sends a `version` or `verack` at all.
    handshake: bool,
}

impl Script {
    fn core() -> Self {
        Self {
            relay: true,
            services: ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            ask: Ask::Tx,
            pong: true,
            chatter: false,
            handshake: true,
        }
    }
}

type Log = Arc<parking_lot::Mutex<Vec<Vec<NetworkMessage>>>>;

/// A listener serving every connection by the next script (the last one
/// repeated), logging what each connection received.
async fn scripted_peer(scripts: Vec<Script>) -> (SocketAddr, Log) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log: Log = Default::default();
    let all = log.clone();
    tokio::spawn(async move {
        let mut n = 0usize;
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let script = scripts[n.min(scripts.len() - 1)].clone();
            n += 1;
            let index = {
                let mut l = all.lock();
                l.push(Vec::new());
                l.len() - 1
            };
            let all = all.clone();
            tokio::spawn(async move {
                serve_one(stream, script, all, index).await;
            });
        }
    });
    (addr, log)
}

async fn serve_one(stream: TcpStream, script: Script, log: Log, index: usize) {
    let mut conn = Connection::with_magic(stream, Magic::REGTEST);
    let zero: SocketAddr = "0.0.0.0:0".parse().unwrap();
    loop {
        let msg = match tokio::time::timeout(Duration::from_secs(30), conn.recv()).await {
            Ok(Ok(m)) => m,
            _ => return,
        };
        log.lock()[index].push(msg.clone());
        match msg {
            NetworkMessage::Version(_) if script.handshake => {
                let _ = conn
                    .send(NetworkMessage::Version(VersionMessage {
                        version: 70016,
                        services: script.services,
                        timestamp: crate::time::now_secs() as i64,
                        receiver: Address::new(&zero, ServiceFlags::NONE),
                        sender: Address::new(&zero, script.services),
                        nonce: 0x5eed,
                        user_agent: "/Satoshi:30.0.0/".into(),
                        start_height: 0,
                        relay: script.relay,
                    }))
                    .await;
                let _ = conn.send(NetworkMessage::WtxidRelay).await;
                let _ = conn.send(NetworkMessage::SendAddrV2).await;
                let _ = conn.send(NetworkMessage::Verack).await;
            }
            NetworkMessage::Verack if script.chatter => {
                for m in chatter() {
                    let _ = conn.send(m).await;
                }
            }
            NetworkMessage::Inv(inv) => {
                if script.chatter {
                    for m in chatter() {
                        let _ = conn.send(m).await;
                    }
                }
                let Some(Inventory::Transaction(txid)) = inv.first().cloned() else {
                    continue;
                };
                let other = bitcoin::Txid::from_byte_array([7; 32]);
                let ask = match script.ask {
                    Ask::Tx => vec![Inventory::Transaction(txid)],
                    Ask::WitnessTx => vec![Inventory::WitnessTransaction(txid)],
                    Ask::Wtx => vec![Inventory::WTx(bitcoin::Wtxid::from_byte_array(
                        txid.to_byte_array(),
                    ))],
                    Ask::OtherTxid => vec![Inventory::Transaction(other)],
                    Ask::Twice => vec![Inventory::Transaction(txid), Inventory::Transaction(txid)],
                    Ask::Nothing => continue,
                };
                let _ = conn.send(NetworkMessage::GetData(ask)).await;
            }
            NetworkMessage::Ping(n) if script.pong => {
                // A wrong pong first: it must not count.
                let _ = conn.send(NetworkMessage::Pong(n ^ 1)).await;
                let _ = conn.send(NetworkMessage::Pong(n)).await;
            }
            _ => {}
        }
    }
}

/// What a normal peer sends unasked: none of it may be answered.
fn chatter() -> Vec<NetworkMessage> {
    vec![
        NetworkMessage::Ping(42),
        NetworkMessage::SendHeaders,
        NetworkMessage::GetAddr,
        NetworkMessage::FeeFilter(1_000),
        NetworkMessage::AddrV2(vec![AddrV2Message {
            time: 0,
            services: ServiceFlags::NETWORK,
            addr: AddrV2::Ipv4("203.0.113.9".parse().unwrap()),
            port: 8333,
        }]),
        NetworkMessage::GetHeaders(bitcoin::p2p::message_blockdata::GetHeadersMessage {
            version: 70016,
            locator_hashes: vec![],
            stop_hash: bitcoin::BlockHash::all_zeros(),
        }),
    ]
}

// ---- Fixtures ----

struct Rig {
    pm: Arc<PeerManager>,
    tor: FakeTor,
    log: Log,
    _dir: tempfile::TempDir,
    _shutdown: tokio::sync::watch::Sender<bool>,
}

/// A manager whose onion proxy is a fake Tor relaying every connection to
/// a peer scripted by `scripts`.
async fn rig(scripts: Vec<Script>) -> Rig {
    let (peer, log) = scripted_peer(scripts).await;
    let tor = fake_tor(peer).await;
    let (pm, dir, shutdown) = mk_pm_proxies(None, Some(&tor.addr.to_string()));
    Rig {
        pm,
        tor,
        log,
        _dir: dir,
        _shutdown: shutdown,
    }
}

fn onion(host: &str) -> PeerAddr {
    PeerAddr::Onion {
        host: host.to_string(),
        port: 8333,
    }
}

fn book_add_peer(pm: &PeerManager, addr: &PeerAddr) {
    assert!(pm.addrman.write().add(addr.clone(), now_unix_secs()));
}

async fn wait_for(cond: impl Fn() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn ends(pm: &PeerManager) -> Vec<SessionEnd> {
    pm.private_broadcast
        .ends
        .lock()
        .iter()
        .map(|(_, e)| *e)
        .collect()
}

/// Queue `tx` without starting the loop, and dial `target` once; wait for
/// that one session to end.
async fn one_session(r: &Rig, tx: &Transaction, target: &PeerAddr) -> SessionEnd {
    r.pm.private_broadcast
        .queue
        .lock()
        .add(tx.clone(), crate::time::now_micros());
    r.pm.spawn_private_broadcast_dial(target.clone());
    wait_for(|| !ends(&r.pm).is_empty(), "the session ends").await;
    wait_for(
        || r.pm.private_broadcast_connections() == 0,
        "the slot is freed",
    )
    .await;
    ends(&r.pm)[0]
}

fn received(r: &Rig, conn: usize) -> Vec<NetworkMessage> {
    r.log.lock()[conn].clone()
}

fn commands(msgs: &[NetworkMessage]) -> Vec<String> {
    msgs.iter().map(|m| m.cmd().to_string()).collect()
}

// ---- The session ----

/// The whole exchange with a Core-like peer that chatters: the peer gets
/// exactly `version`, `verack`, `inv(MSG_TX, txid)`, `tx` with its witness
/// and `ping`, nothing else, in that order; its `pong` (the right one, not
/// the wrong one before it) confirms the transaction and the connection
/// closes. The `version` is Core's blank one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_exchange_is_cores_message_for_message() {
    let r = rig(vec![Script {
        chatter: true,
        ..Script::core()
    }])
    .await;
    let tx = witness_tx(1);
    let target = onion(ONION_A);
    book_add_peer(&r.pm, &target);
    assert_eq!(one_session(&r, &tx, &target).await, SessionEnd::Confirmed);

    let got = received(&r, 0);
    assert_eq!(
        commands(&got),
        ["version", "verack", "inv", "tx", "ping"],
        "{got:?}"
    );
    let NetworkMessage::Version(v) = &got[0] else {
        unreachable!()
    };
    assert_eq!(v.version, PROTOCOL_VERSION);
    assert_eq!(v.services, ServiceFlags::NONE);
    assert_eq!(v.timestamp, 0);
    let empty = Address {
        services: ServiceFlags::NONE,
        address: [0; 8],
        port: 0,
    };
    assert_eq!(v.receiver, empty);
    assert_eq!(v.sender, empty);
    assert_eq!(v.user_agent, "/pynode:0.0.1/");
    assert_eq!(v.start_height, 0);
    assert!(!v.relay);
    assert_eq!(
        got[2],
        NetworkMessage::Inv(vec![Inventory::Transaction(tx.compute_txid())])
    );
    let NetworkMessage::Tx(sent) = &got[3] else {
        unreachable!()
    };
    assert_eq!(sent, &tx);
    assert_eq!(
        sent.compute_wtxid(),
        tx.compute_wtxid(),
        "sent with its witness"
    );

    // The queue knows the peer has it.
    let info = r.pm.private_broadcast_info();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].peers.len(), 1);
    assert_eq!(info[0].peers[0].addr, target);
    assert!(info[0].peers[0].received.is_some());
    // The peer table no longer holds it.
    assert!(r.pm.peers.read().is_empty());
    // The address book learned the attempt and the services, no more: the
    // address is still new, not tried.
    let book = r.pm.addrman.read();
    let e = book.get(&target).unwrap();
    assert_eq!(
        e.services,
        (ServiceFlags::NETWORK | ServiceFlags::WITNESS).to_u64()
    );
    assert!(!e.tried, "no Good");
    assert_eq!(e.last_success, 0, "no Connected");
    assert_eq!(e.attempts, 1);
    // The chatter's address was not taken.
    assert!(
        !book.contains(&PeerAddr::Socket("203.0.113.9:8333".parse().unwrap())),
        "an address arrived on a private broadcast connection"
    );
}

/// A `getdata` with the witness flag is answered as one without, unlike
/// Core, which drops the peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_witness_getdata_is_answered() {
    let r = rig(vec![Script {
        ask: Ask::WitnessTx,
        ..Script::core()
    }])
    .await;
    let tx = witness_tx(2);
    let target = onion(ONION_A);
    book_add_peer(&r.pm, &target);
    assert_eq!(one_session(&r, &tx, &target).await, SessionEnd::Confirmed);
    assert_eq!(
        commands(&received(&r, 0)),
        ["version", "verack", "inv", "tx", "ping"]
    );
}

/// A `getdata` for anything but the one txid announced (another txid, the
/// wtxid, two entries) drops the peer without the transaction. The
/// transaction was picked for it and announced, so, as in Core v32.1, the
/// connection counts as one of its sends and is not replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_getdata_drops_the_peer() {
    for ask in [Ask::OtherTxid, Ask::Wtx, Ask::Twice] {
        let r = rig(vec![Script {
            ask,
            ..Script::core()
        }])
        .await;
        let tx = witness_tx(3);
        let target = onion(ONION_A);
        book_add_peer(&r.pm, &target);
        assert_eq!(
            one_session(&r, &tx, &target).await,
            SessionEnd::UnexpectedGetData,
            "{ask:?}"
        );
        wait_for(|| r.log.lock()[0].len() >= 3, "the peer's log").await;
        assert_eq!(
            commands(&received(&r, 0)),
            ["version", "verack", "inv"],
            "{ask:?}"
        );
        let q = r.pm.private_broadcast.queue.lock();
        assert_eq!(
            q.connections_needed(),
            private_broadcast::INITIAL_CONNECTION_COUNT - 1
        );
    }
}

/// A peer whose `version` turns relay off gets no `verack` and is
/// dropped; its connection is to be replaced (no transaction was picked
/// for it, so all three are still needed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_off_peer_is_dropped() {
    let r = rig(vec![Script {
        relay: false,
        ..Script::core()
    }])
    .await;
    let tx = witness_tx(4);
    let target = onion(ONION_A);
    book_add_peer(&r.pm, &target);
    assert_eq!(one_session(&r, &tx, &target).await, SessionEnd::NoRelay);
    wait_for(|| !r.log.lock()[0].is_empty(), "the peer's log").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(commands(&received(&r, 0)), ["version"]);
    assert_eq!(r.pm.private_broadcast_info()[0].peers.len(), 0);
    assert_eq!(r.pm.private_broadcast.to_open(), 3);
}

/// A peer lacking the services an outbound peer must offer is dropped
/// the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_without_the_services_is_dropped() {
    let r = rig(vec![Script {
        services: ServiceFlags::NONE,
        ..Script::core()
    }])
    .await;
    let tx = witness_tx(5);
    let target = onion(ONION_A);
    book_add_peer(&r.pm, &target);
    assert_eq!(
        one_session(&r, &tx, &target).await,
        SessionEnd::MissingServices
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(commands(&received(&r, 0)), ["version"]);
}

/// A peer that never asks for the transaction is closed at the end of the
/// connection's lifetime. The transaction was announced to it, so the
/// connection was one of its sends and is not replaced (Core v32.1 opens a
/// replacement only for a connection that never completed its handshake). While it is open, its `version` nonce is not one the
/// self-connection check would match.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_peer_is_closed_at_the_lifetime() {
    let r = rig(vec![Script {
        ask: Ask::Nothing,
        ..Script::core()
    }])
    .await;
    *r.pm.private_broadcast.lifetime.lock() = Some(Duration::from_secs(2));
    let tx = witness_tx(6);
    let target = onion(ONION_A);
    book_add_peer(&r.pm, &target);
    r.pm.private_broadcast
        .queue
        .lock()
        .add(tx.clone(), crate::time::now_micros());
    r.pm.spawn_private_broadcast_dial(target.clone());
    wait_for(
        || r.pm.private_broadcast_info()[0].peers.len() == 1,
        "the transaction is picked",
    )
    .await;
    {
        let peers = r.pm.peers.read();
        let h = peers.values().next().expect("the connection is open");
        assert_eq!(h.info.conn_type, ConnType::PrivateBroadcast);
        assert_eq!(h.info.conn_type.as_str(), "private-broadcast");
        assert_eq!(h.info.local_nonce, None, "the nonce is not recorded");
    }
    assert_eq!(
        r.pm.private_broadcast.to_open(),
        2,
        "the open one covers one"
    );
    wait_for(|| !ends(&r.pm).is_empty(), "the session ends").await;
    assert_eq!(ends(&r.pm), [SessionEnd::Timeout]);
    wait_for(|| r.pm.private_broadcast_connections() == 0, "slot freed").await;
    assert_eq!(r.pm.private_broadcast.to_open(), 2, "a send, not replaced");
    assert_eq!(commands(&received(&r, 0)), ["version", "verack", "inv"]);
}

/// A peer that never finishes its handshake is closed at `-peertimeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_never_answers_is_closed_at_the_peer_timeout() {
    let r = rig(vec![Script {
        handshake: false,
        ..Script::core()
    }])
    .await;
    r.pm.set_peer_connect_timeout_secs(1);
    let tx = witness_tx(7);
    let target = onion(ONION_A);
    book_add_peer(&r.pm, &target);
    assert_eq!(
        one_session(&r, &tx, &target).await,
        SessionEnd::HandshakeTimeout
    );
}

/// With the queue empty by the time the handshake ends, the connection
/// was opened in vain: nothing is announced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_with_nothing_to_send_closes() {
    let r = rig(vec![Script::core()]).await;
    let target = onion(ONION_A);
    book_add_peer(&r.pm, &target);
    r.pm.spawn_private_broadcast_dial(target.clone());
    wait_for(|| !ends(&r.pm).is_empty(), "the session ends").await;
    assert_eq!(ends(&r.pm), [SessionEnd::InVain]);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(commands(&received(&r, 0)), ["version", "verack"]);
}

// ---- Dialling ----

/// Every dial goes through the onion proxy, onion and clearnet target
/// alike, each with SOCKS credentials of its own even with
/// `-proxyrandomize=0`; `-proxy` is never asked and nothing is dialled
/// directly (the clearnet target is a closed port, reachable only through
/// the fake Tor, which relays to the scripted peer).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_dial_goes_through_tor_with_fresh_credentials() {
    let (peer, log) = scripted_peer(vec![Script::core()]).await;
    let tor = fake_tor(peer).await;
    let other = fake_tor(peer).await;
    let (pm, _dir, _shutdown) =
        mk_pm_proxies(Some(&other.addr.to_string()), Some(&tor.addr.to_string()));
    pm.set_proxy_randomize(false);
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let targets = [onion(ONION_A), onion(ONION_B), PeerAddr::Socket(closed)];
    for (i, t) in targets.iter().enumerate() {
        book_add_peer(&pm, t);
        pm.private_broadcast
            .queue
            .lock()
            .add(witness_tx(10 + i as u32), crate::time::now_micros());
        pm.spawn_private_broadcast_dial(t.clone());
        wait_for(|| pm.private_broadcast.ends.lock().len() == i + 1, "ends").await;
    }
    assert_eq!(
        ends(&pm),
        [SessionEnd::Confirmed; 3],
        "each reached through the fake Tor"
    );
    assert_eq!(log.lock().len(), 3);
    assert!(other.asked.lock().is_empty(), "-proxy was asked");
    let asked = tor.asked.lock().clone();
    assert_eq!(
        asked.iter().map(|a| a.target.clone()).collect::<Vec<_>>(),
        vec![
            format!("{ONION_A}:8333"),
            format!("{ONION_B}:8333"),
            closed.to_string()
        ]
    );
    let creds: Vec<(String, String)> = asked
        .iter()
        .map(|a| a.cred.clone().expect("credentials on every dial"))
        .collect();
    let distinct: HashSet<&(String, String)> = creds.iter().collect();
    assert_eq!(
        distinct.len(),
        3,
        "one fresh credential per dial: {creds:?}"
    );
}

/// The network: none without a proxy that reaches Tor or under
/// `-onion=0`; onion alone until an onion handshake has proven the proxy
/// is Tor; then IPv4 and IPv6 as well, as `-onlynet` allows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_network_is_onion_until_tor_is_proven() {
    let (pm, _dir, _s) = mk_pm_proxies(None, None);
    for _ in 0..50 {
        assert_eq!(pm.private_broadcast_pick_network(), None, "no proxy");
    }
    let (pm, _dir, _s) = mk_pm_proxies(None, Some("127.0.0.1:9"));
    let picks = |pm: &PeerManager| -> HashSet<Network> {
        (0..200)
            .filter_map(|_| pm.private_broadcast_pick_network())
            .collect()
    };
    assert_eq!(picks(&pm), HashSet::from([Network::Onion]));
    pm.private_broadcast.note_tor_handshake();
    assert_eq!(
        picks(&pm),
        HashSet::from([Network::Onion, Network::Ipv4, Network::Ipv6])
    );
    pm.set_reachable(crate::net::reachable::ReachableNets {
        ipv6: false,
        ..Default::default()
    });
    assert_eq!(picks(&pm), HashSet::from([Network::Onion, Network::Ipv4]));
    pm.set_onion_disabled(true);
    assert!(picks(&pm).is_empty(), "-onion=0");
}

/// A session to an onion proves the proxy is Tor; one to a clearnet
/// address through it does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_onion_handshake_proves_tor() {
    let r = rig(vec![Script::core()]).await;
    let clear = PeerAddr::Socket("127.0.0.1:1".parse().unwrap());
    book_add_peer(&r.pm, &clear);
    assert_eq!(
        one_session(&r, &witness_tx(20), &clear).await,
        SessionEnd::Confirmed
    );
    assert!(!r.pm.private_broadcast_tor_proven());
    let target = onion(ONION_A);
    book_add_peer(&r.pm, &target);
    r.pm.private_broadcast.ends.lock().clear();
    assert_eq!(
        one_session(&r, &witness_tx(21), &target).await,
        SessionEnd::Confirmed
    );
    assert!(r.pm.private_broadcast_tor_proven());
}

/// The target is drawn from the book on the network asked for, never one
/// connected, being dialled, banned, discouraged or ours.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_target_is_never_connected_banned_discouraged_or_ours() {
    let (pm, _dir, _s) = mk_pm_proxies(None, Some("127.0.0.1:9"));
    let fine = onion(ONION_A);
    let banned = onion(ONION_B);
    let ours = onion(ONION_C);
    let v4 = PeerAddr::Socket("203.0.113.5:8333".parse().unwrap());
    for a in [&fine, &banned, &ours, &v4] {
        book_add_peer(&pm, a);
    }
    let now = crate::time::now_secs();
    let _ = pm.ban_list.write().add(
        &crate::net::ban::BanTarget::Onion(ONION_B.to_string()),
        now,
        now + 3_600,
    );
    pm.add_own_onions([ONION_C.to_string()]);
    for _ in 0..100 {
        assert_eq!(
            pm.private_broadcast_draw_target(Network::Onion),
            Some(fine.clone())
        );
        assert_eq!(
            pm.private_broadcast_draw_target(Network::Ipv4),
            Some(v4.clone())
        );
        assert_eq!(pm.private_broadcast_draw_target(Network::Ipv6), None);
    }
    // Being dialled.
    pm.private_broadcast
        .slots
        .lock()
        .dialing
        .insert(0, fine.clone());
    assert_eq!(pm.private_broadcast_draw_target(Network::Onion), None);
    pm.private_broadcast.slots.lock().dialing.clear();
    // Connected (by any connection).
    let mut info = PeerInfo::new(
        1,
        SocketAddr::from(([0, 0, 0, 0], 8333)),
        Direction::Outbound,
    );
    info.onion_host = Some(ONION_A.to_string());
    info.state = PeerState::Connected;
    add_peer(&pm, info);
    assert_eq!(pm.private_broadcast_draw_target(Network::Onion), None);
    // Discouraged.
    pm.discouraged
        .write()
        .insert(crate::net::ban::DiscourageKey::ip(
            "203.0.113.5".parse().unwrap(),
        ));
    assert_eq!(pm.private_broadcast_draw_target(Network::Ipv4), None);
}

fn add_peer(pm: &PeerManager, info: PeerInfo) {
    let (tx, _rx) = mpsc::channel::<NetworkMessage>(8);
    pm.peers.write().insert(
        info.id,
        PeerHandle {
            info,
            msg_tx: tx.into(),
            disconnect: Arc::new(tokio::sync::Notify::new()),
            flow: Arc::new(crate::net::flow::PeerFlow::new()),
            last_getheaders_sent: None,
            header_sync: Default::default(),
            last_mempool_served: None,
            tx_relay: Default::default(),
            fee_filter_sent: None,
            stats: PeerStats::new(NetTotals::new()),
        },
    );
}

// ---- The loop ----

/// Queued, a transaction gets three connections, each to a different
/// peer at once; once all three confirm, nothing more is dialled and the
/// slots are free. A second submission of it is ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_transaction_reaches_three_peers() {
    let r = rig(vec![Script::core()]).await;
    for h in [ONION_A, ONION_B, ONION_C] {
        book_add_peer(&r.pm, &onion(h));
    }
    let tx = witness_tx(30);
    r.pm.spawn_private_broadcast();
    assert_eq!(r.pm.private_broadcast_enqueue(tx.clone()), AddResult::Added);
    assert_eq!(
        r.pm.private_broadcast_enqueue(tx.clone()),
        AddResult::AlreadyPresent
    );
    wait_for(
        || {
            r.pm.private_broadcast_info()[0]
                .peers
                .iter()
                .filter(|p| p.received.is_some())
                .count()
                == 3
        },
        "three confirmations",
    )
    .await;
    wait_for(|| r.pm.private_broadcast_connections() == 0, "slots free").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ends(&r.pm), [SessionEnd::Confirmed; 3]);
    assert_eq!(r.tor.asked.lock().len(), 3, "no fourth dial");
    let peers: HashSet<PeerAddr> = r.pm.private_broadcast_info()[0]
        .peers
        .iter()
        .map(|p| p.addr.clone())
        .collect();
    assert_eq!(peers.len(), 3, "three different peers");
    // Removing it (an abort) reports the planned sends it had not made.
    assert_eq!(r.pm.private_broadcast_remove(&tx.compute_wtxid()), Some(0));
}

/// A connection that ends without a confirmation is replaced: the first
/// peer turns relay off, so a fourth connection is opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_connection_is_replaced() {
    let r = rig(vec![
        Script {
            relay: false,
            ..Script::core()
        },
        Script::core(),
    ])
    .await;
    for h in [ONION_A, ONION_B, ONION_C] {
        book_add_peer(&r.pm, &onion(h));
    }
    r.pm.spawn_private_broadcast();
    r.pm.private_broadcast_enqueue(witness_tx(31));
    wait_for(
        || {
            r.pm.private_broadcast_info()[0]
                .peers
                .iter()
                .filter(|p| p.received.is_some())
                .count()
                == 3
        },
        "three confirmations",
    )
    .await;
    wait_for(|| r.pm.private_broadcast_connections() == 0, "slots free").await;
    let mut got = ends(&r.pm);
    got.sort_by_key(|e| *e as u8);
    assert_eq!(
        got,
        [
            SessionEnd::Confirmed,
            SessionEnd::Confirmed,
            SessionEnd::Confirmed,
            SessionEnd::NoRelay
        ]
    );
    // A retry granted to a stale transaction that is still valid: one more.
    let wtxid = witness_tx(31).compute_wtxid();
    assert!(r.pm.private_broadcast.queue.lock().try_grant_retry(&wtxid));
    r.pm.private_broadcast.wake.notify_one();
    wait_for(
        || {
            r.pm.private_broadcast_info()[0]
                .peers
                .iter()
                .filter(|p| p.received.is_some())
                .count()
                == 4
        },
        "a fourth confirmation",
    )
    .await;
}

// ---- Budgets ----

/// A private broadcast connection takes no outbound slot or grant and does
/// not count toward the automatic target, and `addconnection` cannot open
/// one.
#[test]
fn a_private_broadcast_connection_takes_no_slot() {
    let (pm, _dir, _s) = mk_pm_proxies(None, None);
    let mut info = PeerInfo::new(
        1,
        SocketAddr::from(([203, 0, 113, 1], 8333)),
        Direction::Outbound,
    );
    info.conn_type = ConnType::PrivateBroadcast;
    info.state = PeerState::Connected;
    add_peer(&pm, info);
    let in_flight = DialsInFlight::default();
    assert_eq!(pm.automatic_outbound_peers(), 0);
    assert_eq!(pm.automatic_sockets_open(&in_flight), 0);
    assert!(pm.outbound_netgroups().is_empty());
    assert!(
        pm.check_outbound_limit_for(ConnType::PrivateBroadcast, &[], &in_flight)
            .is_err()
    );
    assert_eq!(ConnType::from_addconnection_str("private-broadcast"), None);
    assert!(!ConnType::PrivateBroadcast.wants_tx_relay());
    assert!(!ConnType::PrivateBroadcast.relays_addrs());
}

// ---- Review fixes ----

/// A peer that stops reading (here: the path to it stops taking bytes
/// once the handshake and the `inv` are through, so the large transaction
/// cannot be written) does not hold the session past its lifetime: the
/// send is cut off at the deadline and the slot is freed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_stops_reading_is_closed_at_the_lifetime() {
    let (peer, log) = scripted_peer(vec![Script::core()]).await;
    // Our version, verack and inv get through, byte for byte.
    let wire = |m: NetworkMessage| {
        bitcoin::consensus::serialize(&bitcoin::p2p::message::RawNetworkMessage::new(
            Magic::REGTEST,
            m,
        ))
        .len()
    };
    let budget = wire(NetworkMessage::Version(
        PeerManager::private_broadcast_version(),
    )) + wire(NetworkMessage::Verack)
        + wire(NetworkMessage::Inv(vec![Inventory::Transaction(
            bitcoin::Txid::from_byte_array([0; 32]),
        )]));
    let tor = fake_tor_with(peer, Some(budget)).await;
    let (pm, _dir, _shutdown) = mk_pm_proxies(None, Some(&tor.addr.to_string()));
    *pm.private_broadcast.lifetime.lock() = Some(Duration::from_secs(2));
    // A transaction far larger than any socket buffer on the way.
    let mut tx = witness_tx(40);
    let mut w = Witness::new();
    w.push(vec![0u8; 3_500_000]);
    tx.input[0].witness = w;
    let target = onion(ONION_A);
    book_add_peer(&pm, &target);
    pm.private_broadcast
        .queue
        .lock()
        .add(tx, crate::time::now_micros());
    pm.spawn_private_broadcast_dial(target);
    wait_for(
        || !log.lock().is_empty() && log.lock()[0].len() >= 3,
        "the inv",
    )
    .await;
    let started = Instant::now();
    wait_for(|| !ends(&pm).is_empty(), "the session ends").await;
    assert_eq!(ends(&pm), [SessionEnd::Timeout]);
    assert!(started.elapsed() < Duration::from_secs(10));
    wait_for(
        || pm.private_broadcast_connections() == 0,
        "the slot is freed",
    )
    .await;
    assert_eq!(commands(&log.lock()[0]), ["version", "verack", "inv"]);
}

/// A private broadcast connection whose peer left the table before its
/// task ran (networking turned off, shutdown) sends nothing, not even our
/// real `version`, and frees its slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_gone_before_its_task_sends_nothing() {
    let (peer, log) = scripted_peer(vec![Script::core()]).await;
    let (pm, _dir, _shutdown) = mk_pm_proxies(None, None);
    let id = 77;
    pm.private_broadcast.slots.lock().open.insert(
        id,
        OpenSlot {
            picked: false,
            target: onion(ONION_A),
        },
    );
    assert_eq!(pm.private_broadcast_connections(), 1);
    let stream = TcpStream::connect(peer).await.unwrap();
    let conn = Connection::with_magic(stream, Magic::REGTEST);
    let (_tx, rx) = mpsc::channel::<NetworkMessage>(8);
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        pm.peer_task(
            id,
            IncomingTransport::Established(Box::new(conn)),
            Direction::Outbound,
            rx,
        ),
    )
    .await;
    assert!(matches!(r, Ok(Ok(()))), "{r:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        log.lock().iter().all(|c| c.is_empty()),
        "something was sent: {:?}",
        log.lock()
    );
    assert_eq!(pm.private_broadcast_connections(), 0, "the slot leaked");
}

/// Between its dial ending and its peer joining the table, a connection
/// still holds its target: no second private broadcast connection is
/// drawn to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_slot_holds_its_target_before_the_peer_is_registered() {
    let (pm, _dir, _s) = mk_pm_proxies(None, Some("127.0.0.1:9"));
    let target = onion(ONION_A);
    book_add_peer(&pm, &target);
    assert_eq!(
        pm.private_broadcast_draw_target(Network::Onion),
        Some(target.clone())
    );
    // The dial's hand-over, with the peer not in the table yet.
    {
        let mut slots = pm.private_broadcast.slots.lock();
        slots.dialing.insert(0, target.clone());
        slots.dialing.remove(&0);
        slots.open.insert(
            5,
            OpenSlot {
                picked: false,
                target: target.clone(),
            },
        );
    }
    assert!(pm.peers.read().is_empty());
    assert_eq!(pm.private_broadcast_draw_target(Network::Onion), None);
    pm.private_broadcast_conn_ended(5);
    assert_eq!(
        pm.private_broadcast_draw_target(Network::Onion),
        Some(target)
    );
}

/// An address that just failed is drawn far less often than a fresh one,
/// as Core's `GetChance` weighs it (a hundredth for a dial in the last ten
/// minutes, times 0.66 per failed attempt): with a seeded draw, the fresh
/// address wins at least 950 of 1000. A uniform draw gives it about half.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recently_failed_address_is_drawn_rarely() {
    use rand::SeedableRng as _;
    let (pm, _dir, _s) = mk_pm_proxies(None, Some("127.0.0.1:9"));
    let fresh = onion(ONION_A);
    let failed = onion(ONION_B);
    book_add_peer(&pm, &fresh);
    book_add_peer(&pm, &failed);
    pm.addrman.write().mark_attempt(&failed, now_unix_secs());
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let mut fresh_wins = 0;
    let mut failed_wins = 0;
    for _ in 0..1000 {
        match pm.private_broadcast_draw_target_with(Network::Onion, &mut rng) {
            Some(a) if a == fresh => fresh_wins += 1,
            Some(a) if a == failed => failed_wins += 1,
            other => panic!("drew {other:?}"),
        }
    }
    assert!(
        fresh_wins >= 950,
        "fresh {fresh_wins}, just failed {failed_wins}"
    );
    // Still drawable: with the fresh one out of reach, the failed one is
    // the target.
    pm.private_broadcast
        .slots
        .lock()
        .dialing
        .insert(0, fresh.clone());
    assert_eq!(
        pm.private_broadcast_draw_target_with(Network::Onion, &mut rng),
        Some(failed)
    );
}

// ---- The option: submission, completion, retry ----

const REGTEST_ADDR: &str = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";

/// A regtest manager with a mature coinbase at height 1 and, with
/// `onion`, an onion proxy (never dialled: no loop is started). With
/// `-privatebroadcast` on.
fn mk_pb(
    onion: bool,
) -> (
    Arc<PeerManager>,
    tempfile::TempDir,
    tokio::sync::watch::Sender<bool>,
) {
    let (pm, dir, shutdown) = mk_pm_proxies(None, onion.then_some("127.0.0.1:9"));
    crate::mining::miner::mine_blocks(
        &pm.chain_state,
        &pm.mempool,
        REGTEST_ADDR,
        101,
        crate::mining::miner::DEFAULT_MAX_TRIES,
    )
    .unwrap();
    pm.enable_private_broadcast();
    (pm, dir, shutdown)
}

/// A spend of the coinbase at `height` (signatures are not checked), paying
/// `fee`.
fn spend_coinbase(pm: &PeerManager, height: u32, fee: u64) -> Transaction {
    let block = pm
        .chain_state
        .get_block(&pm.chain_state.get_block_hash_by_height(height).unwrap())
        .unwrap();
    let cb = &block.txdata[0];
    Transaction {
        version: transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(cb.compute_txid(), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: bitcoin::Amount::from_sat(cb.output[0].value.to_sat() - fee),
            script_pubkey: cb.output[0].script_pubkey.clone(),
        }],
    }
}

/// With the option on, the shared submission core (every local path)
/// checks the transaction, queues it and returns its txid, without the
/// mempool, the unbroadcast set or an announcement. A second submission is
/// ignored. An invalid transaction is refused as `testmempoolaccept`
/// refuses it, and not queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_submission_is_queued_not_pooled() {
    let (pm, _dir, _s) = mk_pb(true);
    let tx = spend_coinbase(&pm, 1, 1_000);
    let txid = tx.compute_txid();
    let got = pm
        .submit_and_announce(tx.clone(), crate::mempool::pool::TxSource::Rpc, false)
        .unwrap();
    assert_eq!(got, txid);
    assert!(pm.mempool.get(&txid).is_none(), "not in the pool");
    assert!(!pm.mempool.is_unbroadcast(&txid), "not unbroadcast");
    assert_eq!(pm.private_broadcast_info().len(), 1);
    pm.submit_and_announce(tx.clone(), crate::mempool::pool::TxSource::Esplora, false)
        .unwrap();
    assert_eq!(pm.private_broadcast_info().len(), 1, "a second is ignored");

    let mut bad = spend_coinbase(&pm, 2, 0);
    bad.output[0].value = bitcoin::Amount::from_sat(bad.output[0].value.to_sat() + 1);
    let e = pm
        .submit_and_announce(bad, crate::mempool::pool::TxSource::Electrum, false)
        .unwrap_err();
    assert!(matches!(e, MempoolError::BadAmounts), "{e:?}");
    assert_eq!(pm.private_broadcast_info().len(), 1);
}

/// A transaction whose txid is already in the pool is queued without the
/// check, as Core skips it (the check would refuse it as already there).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_txid_already_pooled_skips_the_check() {
    let (pm, _dir, _s) = mk_pb(true);
    let tx = spend_coinbase(&pm, 1, 1_000);
    pm.mempool
        .accept_transaction(
            tx.clone(),
            &pm.chain_state,
            pm.chain_state.script_verifier(),
            crate::mempool::pool::TxSource::P2p,
            false,
        )
        .unwrap();
    assert!(
        pm.mempool
            .test_accept(&tx, &pm.chain_state, pm.chain_state.script_verifier())
            .is_err()
    );
    pm.submit_and_announce(tx.clone(), crate::mempool::pool::TxSource::Rpc, false)
        .unwrap();
    assert_eq!(pm.private_broadcast_info()[0].txid, tx.compute_txid());
}

/// With no proxy that reaches Tor, a submission is refused with Core's
/// text and `-1`, and nothing is queued or pooled: nothing falls back to
/// clearnet. Packages are refused by the RPC and Electrum layers, which
/// read `private_broadcast` from the broadcaster.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_tor_refuses_the_submission() {
    let (pm, _dir, _s) = mk_pb(false);
    let tx = spend_coinbase(&pm, 1, 1_000);
    let e = pm
        .submit_and_announce(tx.clone(), crate::mempool::pool::TxSource::Rpc, false)
        .unwrap_err();
    assert!(
        matches!(e, MempoolError::PrivateBroadcastUnreachable),
        "{e:?}"
    );
    assert_eq!(e.rpc_code(), -1);
    assert_eq!(e.sendrawtransaction_msg(), UNREACHABLE);
    assert!(UNREACHABLE.starts_with(
        "-privatebroadcast is enabled, but none of the Tor or I2P networks is reachable."
    ));
    assert!(pm.private_broadcast_info().is_empty());
    assert!(pm.mempool.get(&tx.compute_txid()).is_none());
    assert!(TxBroadcaster::private_broadcast(&*pm));
}

/// A full queue refuses a new transaction with Core v32.1's `-37`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_queue_refuses() {
    assert_eq!(MempoolError::PrivateBroadcastFull.rpc_code(), -37);
    assert_eq!(
        MempoolError::PrivateBroadcastFull.sendrawtransaction_msg(),
        "Private broadcast queue is full"
    );
}

/// When an ordinary peer sends a queued transaction, it is resolved and
/// processed as any transaction from a peer: into the pool. As in Core
/// v32.1 it is no longer listed or retried, but the sends planned for it
/// still go out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transaction_coming_back_leaves_the_queue_for_the_pool() {
    let (pm, _dir, _s) = mk_pb(true);
    let tx = spend_coinbase(&pm, 1, 1_000);
    pm.submit_and_announce(tx.clone(), crate::mempool::pool::TxSource::Rpc, false)
        .unwrap();
    let mut info = PeerInfo::new(
        7,
        SocketAddr::from(([203, 0, 113, 7], 8333)),
        Direction::Outbound,
    );
    info.state = PeerState::Connected;
    add_peer(&pm, info);
    pm.handle_tx(7, tx.clone());
    assert!(pm.private_broadcast_info().is_empty(), "no longer listed");
    assert_eq!(
        pm.private_broadcast.queue.lock().connections_needed(),
        3,
        "its planned sends still go out"
    );
    let later = crate::time::now_micros() + 3600 * 1_000_000;
    assert!(
        pm.private_broadcast_stale_at(later).is_empty(),
        "never retried"
    );
    assert!(
        pm.mempool.get(&tx.compute_txid()).is_some(),
        "into the pool"
    );
}

/// The retry, Core v32.1's: a transaction is first stale five minutes
/// after it was added. A stale one still valid is granted one more send
/// once its planned sends are made; one no longer valid (now in the pool,
/// or spending what is not there) is resolved: no longer listed or
/// retried, though its initial sends still go out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_retry_keeps_the_valid_and_resolves_the_rest() {
    const MIN: u64 = 60 * 1_000_000;
    let (pm, _dir, _s) = mk_pb(true);
    let valid = spend_coinbase(&pm, 1, 1_000);
    let pooled = spend_coinbase(&pm, 2, 1_000);
    for tx in [&valid, &pooled] {
        pm.submit_and_announce(tx.clone(), crate::mempool::pool::TxSource::Rpc, false)
            .unwrap();
    }
    let mut orphan = spend_coinbase(&pm, 3, 1_000);
    orphan.input[0].previous_output.txid = bitcoin::Txid::from_byte_array([3; 32]);
    assert_eq!(
        pm.private_broadcast_enqueue(orphan.clone()),
        AddResult::Added
    );
    pm.mempool
        .accept_transaction(
            pooled.clone(),
            &pm.chain_state,
            pm.chain_state.script_verifier(),
            crate::mempool::pool::TxSource::P2p,
            false,
        )
        .unwrap();
    let now = crate::time::now_micros();
    // Not stale before five minutes.
    assert!(pm.private_broadcast_stale_at(now + 4 * MIN).is_empty());
    // All three are then: none was ever confirmed.
    assert_eq!(pm.private_broadcast_stale_at(now + 6 * MIN).len(), 3);
    pm.private_broadcast_reattempt_at(now + 6 * MIN);
    let left: Vec<bitcoin::Txid> = pm.private_broadcast_info().iter().map(|i| i.txid).collect();
    assert_eq!(left, vec![valid.compute_txid()]);
    // The valid one's three initial sends are still due, so the retry adds
    // none on top; the resolved two keep theirs too.
    assert_eq!(pm.private_broadcast.queue.lock().connections_needed(), 9);
    for p in 1..=9 {
        pm.private_broadcast.queue.lock().pick_tx_for_send(
            p,
            &onion(ONION_A),
            crate::time::now_micros(),
        );
    }
    assert_eq!(pm.private_broadcast.queue.lock().connections_needed(), 0);
    // With its sends made and none confirmed, the next retry grants the
    // valid one a fourth; the resolved ones get none.
    pm.private_broadcast_reattempt_at(now + 9 * MIN);
    assert_eq!(pm.private_broadcast.queue.lock().connections_needed(), 1);
    assert_eq!(pm.private_broadcast_info()[0].attempts_remaining, 1_000 - 3);
}

/// A transaction the pool holds back from relay (here admitted from a peer
/// under a relay quarantine) is refused when submitted again under private
/// broadcast, with the rule named, and not queued: private broadcast must
/// not put on the wire what the node's own policy withholds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_quarantined_pool_entry_is_refused_not_queued() {
    let (pm, _dir, _s) = mk_pb(true);
    pm.mempool.set_policy(Arc::new(
        satd_policy::parse_ruleset("version 1\nquarantine catch on relay when tx.version == 2")
            .unwrap(),
    ));
    let tx = spend_coinbase(&pm, 1, 1_000);
    pm.mempool
        .accept_transaction(
            tx.clone(),
            &pm.chain_state,
            pm.chain_state.script_verifier(),
            crate::mempool::pool::TxSource::P2p,
            false,
        )
        .unwrap();
    let entry = pm.mempool.get(&tx.compute_txid()).expect("pooled");
    assert!(!entry.scope.assists_relay(), "held back from relay");
    for allow in [false, true] {
        let e = pm
            .submit_and_announce(tx.clone(), crate::mempool::pool::TxSource::Rpc, allow)
            .unwrap_err();
        assert!(
            matches!(&e, MempoolError::Quarantined(rule) if rule == "catch"),
            "allowquarantined={allow}: {e:?}"
        );
        assert!(pm.private_broadcast_info().is_empty(), "not queued");
        assert_eq!(pm.private_broadcast.queue.lock().len(), 0);
    }
}

/// `allowquarantined` has no effect under private broadcast: a fresh local
/// submission drawing a relay quarantine is refused with it as without it,
/// since nothing is pooled to admit and hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowquarantined_is_refused_under_private_broadcast() {
    let (pm, _dir, _s) = mk_pb(true);
    pm.mempool.set_policy(Arc::new(
        satd_policy::parse_ruleset("version 1\nquarantine catch on relay when tx.version == 2")
            .unwrap(),
    ));
    let tx = spend_coinbase(&pm, 1, 1_000);
    let e = pm
        .submit_and_announce(tx.clone(), crate::mempool::pool::TxSource::Rpc, true)
        .unwrap_err();
    assert!(
        matches!(&e, MempoolError::Quarantined(rule) if rule == "catch"),
        "{e:?}"
    );
    assert!(pm.private_broadcast_info().is_empty(), "not queued");
    assert!(pm.mempool.get(&tx.compute_txid()).is_none(), "not pooled");
}
