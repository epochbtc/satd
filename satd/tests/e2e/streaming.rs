// End-to-end tests for the Streaming Consumption API, driving a real `satd`
// regtest node over real gRPC / WebSocket / SSE sockets.
//
// Unlike the in-process `end_to_end_streaming_delivery` test in
// `events/src/grpc.rs` (which hand-builds a `GrpcEventSink` and injects
// synthetic events), every test here spawns the `satd` binary, opens a client
// against its `--events-grpc-bind` / `--streamws` listener, mines or broadcasts
// real transactions via RPC, and asserts the client receives the corresponding
// event over the wire.
//
// This file is the Phase 0/1 foundation of the streaming E2E plan
// (`STREAMING_E2E_TEST_PLAN.md`): it proves the three client harnesses and the
// node-discovery plumbing work. Subsequent phases (watch primitives, cursor
// replay, lag, caps/auth, consensus invariant) build on these helpers.
//
// Async tests drive mining / broadcast through `RpcHandle` +
// `tokio::task::spawn_blocking`, because `reqwest::blocking` panics if called
// directly on a tokio worker thread.

// `common` is owned by the `e2e` test crate root (`tests/e2e.rs`); this file
// is folded in as `mod streaming;` there, so reach it via `crate::common`.
use crate::common::grpc_client::{
    Body, Control, Cursor, GrpcStreamClient, SubscribeControl, add_outpoints, add_script_prefixes,
    add_scripts, add_scripts_with_floors, add_transactions, next_event_matching, next_event_opt,
    remove_outpoints,
};
use crate::common::ws_client::{StreamSseClient, WsClient};
use crate::common::{
    DeterministicWallet, StreamingNode, TokenSpec, block1_coinbase_txid,
    build_signed_p2wpkh_spend_from_block1_coinbase, build_signed_p2wpkh_spend_seq,
    display_to_internal_hex, script_prefix_hex, scripthash_hex, write_authfile,
};
use std::time::Duration;

/// A throwaway regtest address to mine to. The streaming tests don't spend
/// these coinbases, so any valid P2WPKH regtest address works.
fn mine_addr(seed: u8) -> String {
    DeterministicWallet::from_secret([seed; 32])
        .address
        .to_string()
}

/// Spawn a streaming node from an async test. `StreamingNode::start` polls RPC
/// readiness with `reqwest::blocking`, whose internal runtime panics if dropped
/// on a tokio worker thread — so the (blocking) startup runs on a blocking
/// task.
pub(crate) async fn start_streaming_async(args: Vec<&'static str>) -> StreamingNode {
    tokio::task::spawn_blocking(move || StreamingNode::start(&args))
        .await
        .unwrap()
}

/// Like [`start_streaming_async`] but for arguments computed at runtime (a
/// temp path, an allocated port), which cannot be `&'static str` literals.
pub(crate) async fn start_streaming_owned(args: Vec<String>) -> StreamingNode {
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        StreamingNode::start(&refs)
    })
    .await
    .unwrap()
}

/// `getserverstatus` reports the runtime-bound gRPC + streamws listener
/// addresses, and the harness discovers them. This exercises the
/// `ServerListenerStatus` wiring (no client needed).
#[test]
fn streaming_listeners_report_bound_ports() {
    let sn = StreamingNode::start(&[]);
    assert!(
        sn.grpc_port.is_some(),
        "events_grpc port should be discovered from getserverstatus"
    );
    assert!(
        sn.ws_port.is_some(),
        "streamws port should be discovered from getserverstatus"
    );
    let status = sn
        .node
        .rpc_call("getserverstatus")
        .expect("getserverstatus");
    let res = &status["result"];
    assert!(
        res["events_grpc"]["bind"].as_str().is_some(),
        "events_grpc bind should be a string: {res}"
    );
    assert!(
        res["streamws"]["bind"].as_str().is_some(),
        "streamws bind should be a string: {res}"
    );
}

/// gRPC `Subscribe` firehose delivers a `BlockConnected` chain event when a
/// block is mined.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_subscribe_block_connected() {
    let sn = start_streaming_async(vec![]).await;
    let grpc_port = sn.grpc_port();
    let mut client = GrpcStreamClient::connect(grpc_port).await;
    let mut stream = client.subscribe(0, None).await;
    // Subscribe is live-only; let it register server-side before mining.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let rpc = sn.node.rpc_handle();
    let addr = mine_addr(0x22);
    let hashes = tokio::task::spawn_blocking(move || rpc.mine(1, &addr))
        .await
        .unwrap();
    assert_eq!(hashes.len(), 1, "mined exactly one block");

    let ev = next_event_matching(&mut stream, 15, |b| matches!(b, Body::Chain(_))).await;
    let Some(Body::Chain(ce)) = ev.body else {
        unreachable!("matched Chain above");
    };
    match ce.body {
        Some(satd_events::proto::v1::chain_event::Body::BlockConnected(bc)) => {
            // Fresh regtest node: genesis is height 0, so the first mined
            // block is height 1.
            assert_eq!(bc.height, 1, "first mined block is height 1");
            assert_eq!(bc.hash.len(), 32, "block hash is 32 bytes");
        }
        other => panic!("expected BlockConnected, got {other:?}"),
    }
}

/// A live node advertises its version and schema on both stream RPCs, through
/// the real server stack. The test binary and the node share the workspace
/// version.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_streams_advertise_node_version() {
    let sn = start_streaming_async(vec![]).await;
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    for (rpc, md) in [
        ("subscribe", client.subscribe_metadata().await),
        ("watch", client.watch_metadata().await),
    ] {
        assert_eq!(
            md.get("satd-version").and_then(|v| v.to_str().ok()),
            Some(node::VERSION),
            "{rpc}: satd-version header",
        );
        assert_eq!(
            md.get("satd-events-schema").and_then(|v| v.to_str().ok()),
            Some("1"),
            "{rpc}: satd-events-schema header",
        );
    }
}

/// WS `/ws` firehose delivers a JSON chain `block_connected` event on a new
/// block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_firehose_block_connected() {
    let sn = start_streaming_async(vec![]).await;
    let ws_port = sn.ws_port();
    let mut ws = WsClient::connect(ws_port).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    let rpc = sn.node.rpc_handle();
    let addr = mine_addr(0x23);
    tokio::task::spawn_blocking(move || rpc.mine(1, &addr))
        .await
        .unwrap();

    let ev = ws
        .next_json_matching(15, |v| v["body"]["category"] == "chain")
        .await;
    assert_eq!(ev["body"]["kind"], "block_connected", "event: {ev}");
    assert_eq!(ev["body"]["height"], 1, "event: {ev}");
}

/// SSE `/sse` firehose delivers the same JSON chain event. The SSE reader is
/// synchronous (raw TCP), so it's driven on blocking tasks.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn sse_firehose_block_connected() {
    let sn = start_streaming_async(vec![]).await;
    let ws_port = sn.ws_port();

    let mut sse = tokio::task::spawn_blocking(move || StreamSseClient::connect(ws_port, "/sse"))
        .await
        .unwrap();
    // Margin for the server to attach its broadcast receiver before we mine.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let rpc = sn.node.rpc_handle();
    let addr = mine_addr(0x24);
    tokio::task::spawn_blocking(move || rpc.mine(1, &addr))
        .await
        .unwrap();

    let ev = tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for SSE chain event"
            );
            let (_etype, data) = sse.next_event();
            if data.is_empty() {
                continue;
            }
            let v: serde_json::Value = match serde_json::from_str(&data) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if v["body"]["category"] == "chain" {
                return v;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(ev["body"]["kind"], "block_connected", "event: {ev}");
    assert_eq!(ev["body"]["height"], 1, "event: {ev}");
}

// ===========================================================================
// Phase 1 (remainder): category filter, heartbeat
// ===========================================================================

/// gRPC `Subscribe` with `categories = chain (2)` delivers block events but not
/// mempool events. We mine (chain) and broadcast a tx (mempool), then assert
/// the first non-chain-filtered event we see is the BlockConnected and that no
/// mempool event arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_subscribe_category_filter_chain_only() {
    let (sn, wallet) = matured_node().await;
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    // categories = 2 (chain only).
    let mut stream = client.subscribe(2, None).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Broadcast a tx (mempool category) AND mine a block (chain category).
    broadcast_spend(&sn, &wallet, 0x55, 10_000).await;
    mine_n(&sn, 1).await;

    // The first event must be a chain event; a mempool event must never slip
    // through the filter. Scan a few events to be sure.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut saw_chain = false;
    while std::time::Instant::now() < deadline {
        let Some(ev) = next_event_opt(&mut stream, 3).await else {
            break;
        };
        match ev.body {
            Some(Body::Mempool(_)) => panic!("mempool event leaked past chain-only filter"),
            Some(Body::Chain(_)) => {
                saw_chain = true;
                break;
            }
            _ => continue,
        }
    }
    assert!(saw_chain, "expected at least one chain event");
}

/// gRPC `Subscribe` with `categories = heartbeat (4)` delivers periodic
/// heartbeats (cadence 1s).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_subscribe_heartbeat() {
    let sn = start_streaming_async(vec![]).await;
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let mut stream = client.subscribe(4, None).await;
    let ev = next_event_matching(&mut stream, 10, |b| matches!(b, Body::Heartbeat(_))).await;
    match ev.body {
        Some(Body::Heartbeat(hb)) => assert!(hb.uptime_ns > 0, "uptime advances"),
        other => panic!("expected Heartbeat, got {other:?}"),
    }
}

/// WS firehose honours a runtime `set_categories` control: after switching to
/// chain-only, a mined block still arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_set_categories_chain_only() {
    let (sn, _wallet) = matured_node().await;
    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({"type": "set_categories", "categories": 2}))
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    mine_n(&sn, 1).await;
    let ev = ws
        .next_json_matching(15, |v| v["body"]["category"] == "chain")
        .await;
    assert_eq!(ev["body"]["kind"], "block_connected", "event: {ev}");
}

// ===========================================================================
// Phase 2: watch primitives × match variants (gRPC Watch + WS)
// ===========================================================================
//
// Fixtures: a node with 101 blocks mined to `wallet` (so block-1's coinbase
// — paying `wallet`'s P2WPKH spk — is mature and spendable at the tip). The
// canonical "spend" consumes that coinbase (outpoint `block1cb:0`, input
// script = wallet spk) and pays a fresh `dest` script, so a single tx
// exercises outpoint-spend, input-side script, output-side (funding) script,
// and txid watches at once.

/// Default seed for the funding wallet.
const WALLET_SEED: u8 = 0x11;

async fn matured_node() -> (StreamingNode, DeterministicWallet) {
    matured_node_args(vec![]).await
}

/// Like [`matured_node`] but forwards extra CLI args to the spawned `satd`
/// (e.g. `--stream-prevout-meta=full`). Mines 101 blocks to the wallet so the
/// block-1 coinbase (50 BTC) is mature and spendable.
async fn matured_node_args(args: Vec<&'static str>) -> (StreamingNode, DeterministicWallet) {
    let sn = start_streaming_async(args).await;
    let wallet = DeterministicWallet::from_secret([WALLET_SEED; 32]);
    let addr = wallet.address.to_string();
    let rpc = sn.node.rpc_handle();
    tokio::task::spawn_blocking(move || rpc.mine(101, &addr))
        .await
        .unwrap();
    (sn, wallet)
}

async fn coinbase1(sn: &StreamingNode) -> String {
    let rpc = sn.node.rpc_handle();
    tokio::task::spawn_blocking(move || block1_coinbase_txid(&rpc))
        .await
        .unwrap()
}

pub(crate) async fn mine_n(sn: &StreamingNode, n: u32) {
    let rpc = sn.node.rpc_handle();
    let addr = mine_addr(0x99);
    tokio::task::spawn_blocking(move || rpc.mine(n, &addr))
        .await
        .unwrap();
}

/// Build + broadcast the canonical block-1-coinbase spend (RBF-signalling off).
/// Returns `(spend_display_txid, dest_spk)`.
pub(crate) async fn broadcast_spend(
    sn: &StreamingNode,
    wallet: &DeterministicWallet,
    dest_seed: u8,
    fee: u64,
) -> (String, bitcoin::ScriptBuf) {
    broadcast_spend_seq(sn, wallet, dest_seed, fee, 0xffff_ffff).await
}

async fn broadcast_spend_seq(
    sn: &StreamingNode,
    wallet: &DeterministicWallet,
    dest_seed: u8,
    fee: u64,
    sequence: u32,
) -> (String, bitcoin::ScriptBuf) {
    let dest = DeterministicWallet::from_secret([dest_seed; 32])
        .address
        .script_pubkey();
    let rpc = sn.node.rpc_handle();
    let w = wallet.clone();
    let dest2 = dest.clone();
    let (raw, txid) = tokio::task::spawn_blocking(move || {
        build_signed_p2wpkh_spend_seq(&rpc, &w, dest2, fee, sequence)
    })
    .await
    .unwrap();
    let rpc2 = sn.node.rpc_handle();
    let got = tokio::task::spawn_blocking(move || rpc2.send_raw_tx(&raw))
        .await
        .unwrap();
    assert_eq!(got, txid, "sendrawtransaction returns the computed txid");
    (txid, dest)
}

// ---- gRPC Watch ----------------------------------------------------------

/// A watched outpoint, spent: `OutpointSpent{confirmed:false}` in the mempool,
/// then `{confirmed:true}` once mined.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_outpoint_spent_mempool_then_confirmed() {
    let (sn, wallet) = matured_node().await;
    let cb = coinbase1(&sn).await;
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client.watch(vec![add_outpoints(&[(&cb, 0)])]).await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let (spend_txid, _dest) = broadcast_spend(&sn, &wallet, 0x55, 10_000).await;

    let ev = next_event_matching(&mut stream, 15, |b| matches!(b, Body::OutpointSpent(_))).await;
    let Some(Body::OutpointSpent(o)) = ev.body else {
        unreachable!()
    };
    assert!(!o.confirmed, "first match is in the mempool");
    assert_eq!(hex::encode(&o.outpoint_txid), display_to_internal_hex(&cb));
    assert_eq!(o.outpoint_vout, 0);
    assert_eq!(
        hex::encode(&o.spending_txid),
        display_to_internal_hex(&spend_txid)
    );

    mine_n(&sn, 1).await;
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::OutpointSpent(o) if o.confirmed),
    )
    .await;
    let Some(Body::OutpointSpent(o)) = ev.body else {
        unreachable!()
    };
    assert!(o.confirmed);
    assert_eq!(hex::encode(&o.outpoint_txid), display_to_internal_hex(&cb));
}

/// A watched script paid by a tx output (funding side, `is_output=true`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_script_funding_mempool_then_confirmed() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x55; 32])
        .address
        .script_pubkey();
    let sh = scripthash_hex(&dest);
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client.watch(vec![add_scripts(&[&sh])]).await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    broadcast_spend(&sn, &wallet, 0x55, 10_000).await;

    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::ScriptMatched(s) if s.is_output && !s.confirmed),
    )
    .await;
    let Some(Body::ScriptMatched(s)) = ev.body else {
        unreachable!()
    };
    assert_eq!(hex::encode(&s.scripthash), sh);
    assert!(s.is_output);
    // Funded output value rides the event in-band (#456): coinbase (50 BTC)
    // less the 10_000-sat fee, no change output.
    assert!(s.has_amount, "funding value always carried");
    assert_eq!(s.amount, 50 * 100_000_000 - 10_000, "funded output value");

    mine_n(&sn, 1).await;
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::ScriptMatched(s) if s.is_output && s.confirmed),
    )
    .await;
    let Some(Body::ScriptMatched(s)) = ev.body else {
        unreachable!()
    };
    assert!(
        s.has_amount && s.amount == 50 * 100_000_000 - 10_000,
        "confirmed funding value"
    );
}

/// A watched script spent by a tx input (`is_output=false`) — mempool (via the
/// retained prevout scripthashes, #312) then confirmed (via block undo data).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_script_spend_mempool_then_confirmed() {
    let (sn, wallet) = matured_node().await;
    // The block-1 coinbase pays the wallet spk; spending it is an input-side
    // match on that script.
    let sh = scripthash_hex(&wallet.address.script_pubkey());
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client.watch(vec![add_scripts(&[&sh])]).await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    broadcast_spend(&sn, &wallet, 0x56, 10_000).await;

    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::ScriptMatched(s) if !s.is_output && !s.confirmed),
    )
    .await;
    let Some(Body::ScriptMatched(s)) = ev.body else {
        unreachable!()
    };
    assert_eq!(hex::encode(&s.scripthash), sh);
    assert!(!s.is_output, "input-side match");
    // Spent-prevout value carried in-band under the default 'amount' tier
    // (#456): the block-1 coinbase being spent is worth the full 50 BTC.
    assert!(s.has_amount, "mempool spend value carried at default tier");
    assert_eq!(s.amount, 50 * 100_000_000, "spent coinbase value");

    mine_n(&sn, 1).await;
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::ScriptMatched(s) if !s.is_output && s.confirmed),
    )
    .await;
    let Some(Body::ScriptMatched(s)) = ev.body else {
        unreachable!()
    };
    // Confirmed spend recovers the value from block undo data.
    assert!(
        s.has_amount && s.amount == 50 * 100_000_000,
        "confirmed spend value"
    );
}

/// SetWatchOptions{include_raw_tx}: a watched-script match on an opted-in stream
/// inlines the full serialized matching transaction (#456). Default streams
/// (no opt-in) carry an empty raw_tx — the gated default, proven by the value
/// tests above which never see it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_script_raw_tx_opt_in_inlines_full_tx() {
    use bitcoin::hashes::Hash;
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x5e; 32])
        .address
        .script_pubkey();
    let sh = scripthash_hex(&dest);
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (tx, mut stream) = client.watch(vec![add_scripts(&[&sh])]).await;
    // Opt this stream into raw-tx inlining before any match flows.
    tx.send(SubscribeControl {
        msg: Some(Control::SetWatchOptions(
            satd_events::proto::v1::SetWatchOptions {
                include_raw_tx: true,
            },
        )),
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;

    broadcast_spend(&sn, &wallet, 0x5e, 10_000).await;

    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::ScriptMatched(s) if s.is_output && !s.confirmed),
    )
    .await;
    let Some(Body::ScriptMatched(s)) = ev.body else {
        unreachable!()
    };
    assert!(!s.raw_tx.is_empty(), "opted in → raw_tx inlined");
    // The inlined bytes deserialize to the matching transaction.
    let decoded: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&s.raw_tx).expect("raw_tx is a valid tx");
    assert_eq!(
        decoded
            .compute_txid()
            .as_raw_hash()
            .to_byte_array()
            .to_vec(),
        s.txid,
        "raw_tx is the matching tx"
    );
}

/// A watched txid, seen in the mempool then confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_txid_mempool_then_confirmed() {
    let (sn, wallet) = matured_node().await;
    // Precompute the spend txid by building (not broadcasting) first.
    let dest = DeterministicWallet::from_secret([0x57; 32])
        .address
        .script_pubkey();
    let rpc = sn.node.rpc_handle();
    let w = wallet.clone();
    let (raw, spend_txid) = tokio::task::spawn_blocking(move || {
        build_signed_p2wpkh_spend_from_block1_coinbase(&rpc, &w, dest, 10_000)
    })
    .await
    .unwrap();

    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client
        .watch(vec![add_transactions(&[&spend_txid], vec![], 0)])
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let rpc2 = sn.node.rpc_handle();
    tokio::task::spawn_blocking(move || rpc2.send_raw_tx(&raw))
        .await
        .unwrap();

    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::TxidMatched(t) if !t.confirmed),
    )
    .await;
    let Some(Body::TxidMatched(t)) = ev.body else {
        unreachable!()
    };
    assert_eq!(hex::encode(&t.txid), display_to_internal_hex(&spend_txid));

    mine_n(&sn, 1).await;
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::TxidMatched(t) if t.confirmed),
    )
    .await;
    let Some(Body::TxidMatched(t)) = ev.body else {
        unreachable!()
    };
    assert!(t.height >= 1, "confirmed height set");
}

/// Removing a watched outpoint stops further matches on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_remove_outpoint_stops_matches() {
    let (sn, wallet) = matured_node().await;
    let cb = coinbase1(&sn).await;
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (tx, mut stream) = client.watch(vec![add_outpoints(&[(&cb, 0)])]).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Remove the watch before any spend happens.
    tx.send(remove_outpoints(&[(&cb, 0)])).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;

    broadcast_spend(&sn, &wallet, 0x58, 10_000).await;
    mine_n(&sn, 1).await;

    // No OutpointSpent should arrive within the window.
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    while std::time::Instant::now() < deadline {
        let Some(ev) = next_event_opt(&mut stream, 2).await else {
            continue;
        };
        if matches!(ev.body, Some(Body::OutpointSpent(_))) {
            panic!("got OutpointSpent after removing the watch");
        }
    }
}

/// A watched script-prefix bucket fires `PrefixMatched` (with the full raw tx)
/// for a tx whose output pays a script in the bucket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_prefix_funding_mempool() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x59; 32])
        .address
        .script_pubkey();
    let prefix = script_prefix_hex(&dest, 8);
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client.watch(vec![add_script_prefixes(&prefix, 8)]).await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let (spend_txid, _dest) = broadcast_spend(&sn, &wallet, 0x59, 10_000).await;

    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::PrefixMatched(p) if !p.confirmed),
    )
    .await;
    let Some(Body::PrefixMatched(p)) = ev.body else {
        unreachable!()
    };
    assert_eq!(p.prefix.as_ref().map(|sp| sp.bits), Some(8));
    // The full serialized tx is carried inline; its txid matches the spend.
    let tx: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&p.raw_tx).expect("raw_tx decodes");
    assert_eq!(tx.compute_txid().to_string(), spend_txid);
}

/// `min_value` floor (output side): a watched script funded by an output whose
/// value is *below* the floor is suppressed. A second, unfloored watch on the
/// spent (input-side) script in the same tx still fires — proving the pipeline
/// is live and the floor, not a missed event, dropped the output match.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_script_min_value_suppresses_output_below_floor() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x5b; 32])
        .address
        .script_pubkey();
    let dest_sh = scripthash_hex(&dest);
    // The block-1 coinbase pays the wallet spk; spending it is an input-side
    // match on that script (used here as the unfloored positive control).
    let wallet_sh = scripthash_hex(&wallet.address.script_pubkey());
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    // dest floored ABOVE the paid value (5 BTC > coinbase-minus-fee) ⇒ suppress;
    // wallet floor 0 ⇒ deliver.
    let (_tx, mut stream) = client
        .watch(vec![add_scripts_with_floors(
            &[&dest_sh, &wallet_sh],
            &[5_000_000_000, 0],
        )])
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Pays the entire block-1 coinbase (50 BTC) minus fee to `dest`.
    broadcast_spend(&sn, &wallet, 0x5b, 10_000).await;

    // The unfloored input-side wallet match fires (pipeline is live).
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::ScriptMatched(s) if !s.is_output && !s.confirmed),
    )
    .await;
    let Some(Body::ScriptMatched(s)) = ev.body else {
        unreachable!()
    };
    assert_eq!(hex::encode(&s.scripthash), wallet_sh, "input-side control");

    // The dest output-side match stays suppressed by its floor: none arrives.
    // Fixed (unscaled by SATD_E2E_TIMEOUT_MULT) window — the input-side control
    // above gates first, so this only needs to outlast same-scan delivery; a
    // wider window adds CI time without making the negative assertion safer.
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    while std::time::Instant::now() < deadline {
        let Some(ev) = next_event_opt(&mut stream, 2).await else {
            continue;
        };
        if let Some(Body::ScriptMatched(s)) = ev.body
            && s.is_output
            && hex::encode(&s.scripthash) == dest_sh
        {
            panic!("output below min_value floor should be suppressed");
        }
    }
}

/// `min_value` floor (output side): a watched script funded *at or above* the
/// floor is delivered — a nonzero floor must not drop a qualifying match.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_script_min_value_delivers_at_or_above_floor() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x5c; 32])
        .address
        .script_pubkey();
    let dest_sh = scripthash_hex(&dest);
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    // Floor of 0.01 BTC; the funded output is ~50 BTC, well above it.
    let (_tx, mut stream) = client
        .watch(vec![add_scripts_with_floors(&[&dest_sh], &[1_000_000])])
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    broadcast_spend(&sn, &wallet, 0x5c, 10_000).await;

    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::ScriptMatched(s) if s.is_output && !s.confirmed),
    )
    .await;
    let Some(Body::ScriptMatched(s)) = ev.body else {
        unreachable!()
    };
    assert_eq!(hex::encode(&s.scripthash), dest_sh);
    assert!(s.is_output, "funding match above the floor is delivered");
}

/// Re-asserting an already-watched scripthash with a *lower* `min_value` floor
/// updates the floor in place (the deep-review `reassert` path): an output that
/// was suppressed under the original high floor is delivered once the lowered
/// floor is re-asserted and the tx confirms.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_script_min_value_reassert_lowers_floor_delivers() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x5d; 32])
        .address
        .script_pubkey();
    let dest_sh = scripthash_hex(&dest);
    // Unfloored input-side control on the wallet spk (spent by the broadcast):
    // proves the tx was scanned during the suppression window below.
    let wallet_sh = scripthash_hex(&wallet.address.script_pubkey());
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    // dest floored ABOVE the paid value ⇒ its mempool funding match is dropped.
    let (tx, mut stream) = client
        .watch(vec![add_scripts_with_floors(
            &[&dest_sh, &wallet_sh],
            &[5_000_000_000, 0],
        )])
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    broadcast_spend(&sn, &wallet, 0x5d, 10_000).await;

    // The unfloored input-side wallet match fires (the tx is being scanned).
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::ScriptMatched(s) if !s.is_output && !s.confirmed),
    )
    .await;
    let Some(Body::ScriptMatched(s)) = ev.body else {
        unreachable!()
    };
    assert_eq!(hex::encode(&s.scripthash), wallet_sh, "input-side control");

    // No dest output match under the high floor. Fixed (unscaled by
    // SATD_E2E_TIMEOUT_MULT) window: the control above already proves the scan
    // ran, so this only needs to outlast same-scan delivery — widening it would
    // add CI time without strengthening the negative assertion.
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < deadline {
        let Some(ev) = next_event_opt(&mut stream, 2).await else {
            continue;
        };
        if let Some(Body::ScriptMatched(s)) = ev.body
            && s.is_output
            && hex::encode(&s.scripthash) == dest_sh
        {
            panic!("output below the initial high floor should be suppressed");
        }
    }

    // Re-assert the SAME scripthash with floor 0 (the in-place floor update),
    // then confirm the tx: the now-qualifying output match is delivered.
    tx.send(add_scripts_with_floors(&[&dest_sh], &[0]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    mine_n(&sn, 1).await;

    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::ScriptMatched(s) if s.is_output && s.confirmed),
    )
    .await;
    let Some(Body::ScriptMatched(s)) = ev.body else {
        unreachable!()
    };
    assert_eq!(
        hex::encode(&s.scripthash),
        dest_sh,
        "delivered after reassert"
    );
}

/// A mempool spend whose *spent prevout* falls in a watched prefix bucket fires
/// `PrefixMatched` carrying the spend-side `matched_prevouts`. Under the default
/// `amount` retention tier the prevout value is carried (`has_amount=true`)
/// while the scriptPubKey stays withheld (empty).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_prefix_spend_carries_amount_default_tier() {
    let (sn, wallet) = matured_node().await;
    // Watch a prefix bucket covering the wallet spk: spending its block-1
    // coinbase puts the spent prevout's script in the bucket (spend side).
    let wspk = wallet.address.script_pubkey();
    let prefix = script_prefix_hex(&wspk, 8);
    let cb = coinbase1(&sn).await;
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client.watch(vec![add_script_prefixes(&prefix, 8)]).await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    broadcast_spend(&sn, &wallet, 0x5a, 10_000).await;

    // A spend-side match carries non-empty matched_prevouts (funding-side is
    // empty); filter for it explicitly to avoid a prefix-collision funding hit.
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::PrefixMatched(p) if !p.confirmed && !p.matched_prevouts.is_empty()),
    )
    .await;
    let Some(Body::PrefixMatched(p)) = ev.body else {
        unreachable!()
    };
    // The canonical spend has a single input (the block-1 coinbase), so exactly
    // one bucketed prevout is carried.
    assert_eq!(
        p.matched_prevouts.len(),
        1,
        "single spent input in the bucket"
    );
    let mp = &p.matched_prevouts[0];
    // The outpoint is the load-bearing identifier a hash-tier client resolves
    // against its own UTXO set — assert it points at the spent coinbase.
    assert_eq!(
        hex::encode(&mp.outpoint_txid),
        display_to_internal_hex(&cb),
        "matched prevout is the block-1 coinbase outpoint"
    );
    assert_eq!(mp.outpoint_vout, 0);
    assert!(
        mp.has_amount,
        "default 'amount' tier carries the prevout value"
    );
    assert_eq!(
        mp.amount, 5_000_000_000,
        "block-1 coinbase value (50 BTC regtest subsidy)"
    );
    assert!(
        mp.script_pubkey.is_empty(),
        "scriptPubKey withheld below the 'full' tier"
    );
}

/// With `--stream-prevout-meta=full`, a mempool prefix spend-side match also
/// carries the spent prevout's full `scriptPubKey` (not just its value).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_prefix_spend_carries_script_full_tier() {
    let (sn, wallet) = matured_node_args(vec!["--stream-prevout-meta=full"]).await;
    let wspk = wallet.address.script_pubkey();
    let prefix = script_prefix_hex(&wspk, 8);
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client.watch(vec![add_script_prefixes(&prefix, 8)]).await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    broadcast_spend(&sn, &wallet, 0x5a, 10_000).await;

    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::PrefixMatched(p) if !p.confirmed && !p.matched_prevouts.is_empty()),
    )
    .await;
    let Some(Body::PrefixMatched(p)) = ev.body else {
        unreachable!()
    };
    let mp = &p.matched_prevouts[0];
    assert!(mp.has_amount && mp.amount == 5_000_000_000);
    assert_eq!(
        mp.script_pubkey,
        wspk.as_bytes(),
        "'full' tier carries the spent scriptPubKey"
    );
}

/// A single-shot depth alarm fires `TxidDepthReached` once the tx is buried to
/// the requested depth, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_depth_alarm_fires_at_threshold() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x5a; 32])
        .address
        .script_pubkey();
    let rpc = sn.node.rpc_handle();
    let w = wallet.clone();
    let (raw, spend_txid) = tokio::task::spawn_blocking(move || {
        build_signed_p2wpkh_spend_from_block1_coinbase(&rpc, &w, dest, 10_000)
    })
    .await
    .unwrap();

    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    // Depth alarm at depth 2 (non-empty min_depths).
    let (_tx, mut stream) = client
        .watch(vec![add_transactions(&[&spend_txid], vec![2], 0)])
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let rpc2 = sn.node.rpc_handle();
    tokio::task::spawn_blocking(move || rpc2.send_raw_tx(&raw))
        .await
        .unwrap();

    // Confirm at depth 1 — no alarm yet.
    mine_n(&sn, 1).await;
    if let Some(ev) = next_event_opt(&mut stream, 3).await {
        assert!(
            !matches!(ev.body, Some(Body::TxidDepthReached(_))),
            "alarm fired early (depth 1)"
        );
    }
    // Depth 2 — alarm fires.
    mine_n(&sn, 1).await;
    let ev = next_event_matching(&mut stream, 15, |b| matches!(b, Body::TxidDepthReached(_))).await;
    let Some(Body::TxidDepthReached(d)) = ev.body else {
        unreachable!()
    };
    assert_eq!(hex::encode(&d.txid), display_to_internal_hex(&spend_txid));
    assert!(d.depth >= 2, "fired at >= requested depth");
}

// ---- WS ------------------------------------------------------------------

/// WS watch: a watched outpoint spent → `outpoint_spent` JSON match.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_watch_outpoint_spent() {
    let (sn, wallet) = matured_node().await;
    let cb = coinbase1(&sn).await;
    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({
        "type": "add_outpoints",
        "outpoints": [{"txid": cb, "vout": 0}],
    }))
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let (spend_txid, _dest) = broadcast_spend(&sn, &wallet, 0x5b, 10_000).await;

    let ev = ws
        .next_json_matching(15, |v| v["body"]["category"] == "outpoint_spent")
        .await;
    assert_eq!(ev["body"]["confirmed"], false, "event: {ev}");
    assert_eq!(
        ev["body"]["outpoint_txid"],
        display_to_internal_hex(&cb),
        "event: {ev}"
    );
    assert_eq!(
        ev["body"]["spending_txid"],
        display_to_internal_hex(&spend_txid)
    );
}

/// WS watch: a watched script funded by an output → `script_matched`
/// (`is_output=true`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_watch_script_funding() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x5c; 32])
        .address
        .script_pubkey();
    let sh = scripthash_hex(&dest);
    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({"type": "add_scripts", "scripthashes": [sh]}))
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    broadcast_spend(&sn, &wallet, 0x5c, 10_000).await;

    let ev = ws
        .next_json_matching(15, |v| {
            v["body"]["category"] == "script_matched" && v["body"]["is_output"] == true
        })
        .await;
    assert_eq!(ev["body"]["scripthash"], sh, "event: {ev}");
    // Matched value carried in the WS body in-band (#456).
    assert_eq!(ev["body"]["has_amount"], true, "event: {ev}");
    assert_eq!(
        ev["body"]["amount"].as_u64(),
        Some(50 * 100_000_000 - 10_000),
        "funded output value: {ev}"
    );
}

/// WS watch: a watched txid seen in the mempool → `txid_matched`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_watch_txid() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x5d; 32])
        .address
        .script_pubkey();
    let rpc = sn.node.rpc_handle();
    let w = wallet.clone();
    let (raw, spend_txid) = tokio::task::spawn_blocking(move || {
        build_signed_p2wpkh_spend_from_block1_coinbase(&rpc, &w, dest, 10_000)
    })
    .await
    .unwrap();

    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({"type": "add_transactions", "txids": [spend_txid]}))
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let rpc2 = sn.node.rpc_handle();
    tokio::task::spawn_blocking(move || rpc2.send_raw_tx(&raw))
        .await
        .unwrap();

    let ev = ws
        .next_json_matching(15, |v| v["body"]["category"] == "txid_matched")
        .await;
    assert_eq!(
        ev["body"]["txid"],
        display_to_internal_hex(&spend_txid),
        "event: {ev}"
    );
}

/// WS watch: a script-prefix bucket fires `prefix_matched` with the raw tx.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_watch_prefix_funding() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x5e; 32])
        .address
        .script_pubkey();
    let prefix = script_prefix_hex(&dest, 8);
    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({
        "type": "add_script_prefixes",
        "prefixes": [{"prefix": prefix, "bits": 8}],
    }))
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let (spend_txid, _dest) = broadcast_spend(&sn, &wallet, 0x5e, 10_000).await;

    let ev = ws
        .next_json_matching(15, |v| v["body"]["category"] == "prefix_matched")
        .await;
    assert_eq!(ev["body"]["bits"], 8, "event: {ev}");
    let raw = hex::decode(ev["body"]["raw_tx"].as_str().unwrap()).unwrap();
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw).unwrap();
    assert_eq!(tx.compute_txid().to_string(), spend_txid);
}

/// WS watch: a mempool spend whose spent prevout falls in a watched prefix
/// bucket fires `prefix_matched` carrying `matched_prevouts`. Under the default
/// `amount` tier each entry reports the prevout value with `has_amount=true`
/// and an empty `script_pubkey` — the #415 WS-side `has_amount` carriage that
/// lets a JSON client tell "not retained" from a genuine 0-sat prevout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_watch_prefix_spend_carries_has_amount() {
    let (sn, wallet) = matured_node().await;
    let wspk = wallet.address.script_pubkey();
    let prefix = script_prefix_hex(&wspk, 8);
    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({
        "type": "add_script_prefixes",
        "prefixes": [{"prefix": prefix, "bits": 8}],
    }))
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    broadcast_spend(&sn, &wallet, 0x5a, 10_000).await;

    let ev = ws
        .next_json_matching(15, |v| {
            v["body"]["category"] == "prefix_matched"
                && v["body"]["matched_prevouts"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty())
        })
        .await;
    let mps = ev["body"]["matched_prevouts"].as_array().unwrap();
    assert_eq!(mps.len(), 1, "event: {ev}");
    let mp = &mps[0];
    assert_eq!(
        mp["has_amount"], true,
        "default 'amount' tier carries the value"
    );
    assert_eq!(mp["amount"].as_u64(), Some(5_000_000_000));
    assert_eq!(
        mp["script_pubkey"], "",
        "scriptPubKey withheld below the 'full' tier"
    );
}

/// WS watch: an RBF replacement of a watched tx → `txid_replaced`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_watch_txid_replaced_rbf() {
    let (sn, wallet) = matured_node().await;
    // Build tx A (RBF-signalling) and a higher-fee replacement B on the same
    // input, without broadcasting yet.
    let desta = DeterministicWallet::from_secret([0x5f; 32])
        .address
        .script_pubkey();
    let destb = DeterministicWallet::from_secret([0x60; 32])
        .address
        .script_pubkey();
    let rpc = sn.node.rpc_handle();
    let w = wallet.clone();
    let (raw_a, txid_a) = tokio::task::spawn_blocking(move || {
        build_signed_p2wpkh_spend_seq(&rpc, &w, desta, 10_000, 0xffff_fffd)
    })
    .await
    .unwrap();
    let rpc = sn.node.rpc_handle();
    let w = wallet.clone();
    let (raw_b, txid_b) = tokio::task::spawn_blocking(move || {
        build_signed_p2wpkh_spend_seq(&rpc, &w, destb, 100_000, 0xffff_fffd)
    })
    .await
    .unwrap();

    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({"type": "add_transactions", "txids": [txid_a]}))
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let rpc = sn.node.rpc_handle();
    tokio::task::spawn_blocking(move || rpc.send_raw_tx(&raw_a))
        .await
        .unwrap();
    // Wait for the seen notice, then broadcast the replacement.
    ws.next_json_matching(15, |v| v["body"]["category"] == "txid_matched")
        .await;
    let rpc = sn.node.rpc_handle();
    tokio::task::spawn_blocking(move || rpc.send_raw_tx(&raw_b))
        .await
        .unwrap();

    let ev = ws
        .next_json_matching(15, |v| v["body"]["category"] == "txid_replaced")
        .await;
    assert_eq!(
        ev["body"]["txid"],
        display_to_internal_hex(&txid_a),
        "event: {ev}"
    );
    assert_eq!(
        ev["body"]["replacing_txid"],
        display_to_internal_hex(&txid_b)
    );
}

// ===========================================================================
// Phase 3: cursor replay / instance_id
// ===========================================================================

/// Spawn a streaming node from an async test with owned args + env (auth /
/// caps / capacity tests need dynamic strings; the blocking start runs on a
/// blocking task).
async fn start_streaming_args(args: Vec<String>, env: Vec<(String, String)>) -> StreamingNode {
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let envrefs: Vec<(&str, &str)> =
            env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        StreamingNode::start_with_env(&refs, &envrefs)
    })
    .await
    .unwrap()
}

/// Extract a `BlockConnected` height from an event body, if it is one.
fn block_height(body: &Body) -> Option<u32> {
    if let Body::Chain(ce) = body
        && let Some(satd_events::proto::v1::chain_event::Body::BlockConnected(bc)) = &ce.body
    {
        return Some(bc.height);
    }
    None
}

fn is_block_connected(body: &Body) -> bool {
    block_height(body).is_some()
}

fn is_set_cursor_result(body: &Body) -> bool {
    matches!(body, Body::SetCursorResult(_))
}

fn cursor(height: u32) -> Cursor {
    Cursor {
        height,
        tx_index: 0,
        mempool_seq: 0,
        instance_id: 0,
    }
}

/// gRPC `Subscribe(from_cursor)` replays confirmed history forward from the
/// cursor, then joins live with no gap or duplicate at the boundary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_subscribe_from_cursor_replays_then_live() {
    let sn = start_streaming_async(vec![]).await;
    mine_n(&sn, 5).await; // tip = 5

    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    // chain-only, replay from height 2 → expect 3, 4, 5 replayed.
    let mut stream = client.subscribe(2, Some(cursor(2))).await;

    let mut heights = Vec::new();
    for _ in 0..3 {
        let ev = next_event_matching(&mut stream, 15, is_block_connected).await;
        heights.push(block_height(&ev.body.unwrap()).unwrap());
    }
    assert_eq!(heights, vec![3, 4, 5], "replayed confirmed history");

    // Live handoff: mine one more → height 6, exactly once, no gap/dup.
    mine_n(&sn, 1).await;
    let ev = next_event_matching(&mut stream, 15, is_block_connected).await;
    assert_eq!(
        block_height(&ev.body.unwrap()),
        Some(6),
        "live block after replay"
    );
}

/// WS `/ws?from_height=` replays then joins live.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_from_cursor_replays_then_live() {
    let sn = start_streaming_async(vec![]).await;
    mine_n(&sn, 5).await;

    let mut ws =
        crate::common::ws_client::WsClient::connect_query(sn.ws_port(), "?from_height=2").await;
    let mut heights = Vec::new();
    for _ in 0..3 {
        let ev = ws
            .next_json_matching(15, |v| v["body"]["kind"] == "block_connected")
            .await;
        heights.push(ev["body"]["height"].as_u64().unwrap());
    }
    assert_eq!(heights, vec![3, 4, 5]);

    mine_n(&sn, 1).await;
    let ev = ws
        .next_json_matching(15, |v| v["body"]["kind"] == "block_connected")
        .await;
    assert_eq!(ev["body"]["height"], 6);
}

/// SSE `/sse?from_height=` replays then joins live.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn sse_from_cursor_replays_then_live() {
    let sn = start_streaming_async(vec![]).await;
    mine_n(&sn, 5).await;
    let port = sn.ws_port();

    let heights = tokio::task::spawn_blocking(move || {
        let mut sse = StreamSseClient::connect(port, "/sse?from_height=2");
        let mut hs = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while hs.len() < 3 && std::time::Instant::now() < deadline {
            let (_t, data) = sse.next_event();
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data)
                && v["body"]["kind"] == "block_connected"
            {
                hs.push(v["body"]["height"].as_u64().unwrap());
            }
        }
        hs
    })
    .await
    .unwrap();
    assert_eq!(heights, vec![3, 4, 5]);
}

/// The per-process `instance_id` changes across a restart (so a client can
/// detect a daemon restart and discard a stale mempool watermark), while the
/// durable confirmed chain — and its `from_cursor` replay — survives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn instance_id_resets_across_restart_confirmed_replay_survives() {
    let sn = start_streaming_async(vec![]).await;
    mine_n(&sn, 3).await; // tip = 3

    let instance_a = first_live_block_instance(&sn).await; // mines 1 → tip 4

    // Restart on the same datadir.
    let sn = tokio::task::spawn_blocking(move || {
        let mut sn = sn;
        sn.restart();
        sn
    })
    .await
    .unwrap();

    let instance_b = first_live_block_instance(&sn).await; // mines 1 → tip 5
    assert_ne!(
        instance_a, instance_b,
        "instance_id is a fresh per-process nonce after restart"
    );

    // Durable confirmed replay survives the restart: replay from height 1.
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let mut stream = client.subscribe(2, Some(cursor(1))).await;
    let ev = next_event_matching(&mut stream, 15, is_block_connected).await;
    assert_eq!(
        block_height(&ev.body.unwrap()),
        Some(2),
        "confirmed replay resumes from height+1 after restart"
    );
}

/// Subscribe live, mine one block, and read the issuing publisher's
/// `instance_id` off the block event's cursor.
async fn first_live_block_instance(sn: &StreamingNode) -> u64 {
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let mut stream = client.subscribe(2, None).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    mine_n(sn, 1).await;
    let ev = next_event_matching(&mut stream, 15, is_block_connected).await;
    ev.cursor.expect("block event carries a cursor").instance_id
}

/// A mid-stream `SetCursor` control on `Watch` re-anchors the stream (§7.3.1,
/// changed in #416 from the former deliberate no-op): it replays confirmed
/// chain history forward from the cursor, draining that batch in height order
/// before resuming the live tail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_set_cursor_re_anchors_replaying_history() {
    let sn = start_streaming_async(vec![]).await;
    mine_n(&sn, 5).await; // tip = 5, all mined before the subscription opens
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;

    // Open a live Watch (no initial watch items), let it settle, then re-anchor.
    let (tx, mut stream) = client.watch(vec![]).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Mid-stream SetCursor to height 2 ⇒ confirmed 3, 4, 5 are replayed. These
    // blocks predate the subscription, so they can only arrive via the replay.
    tx.send(SubscribeControl {
        msg: Some(Control::SetCursor(satd_events::proto::v1::SetCursor {
            cursor: Some(cursor(2)),
        })),
    })
    .await
    .unwrap();

    // The re-anchor is acked in-band BEFORE the replay batch (#439): an
    // accepted result with `clamped=false` and `earliest_replayed=3`.
    let ev = next_event_matching(&mut stream, 15, is_set_cursor_result).await;
    let Some(Body::SetCursorResult(r)) = ev.body else {
        unreachable!()
    };
    let Some(satd_events::proto::v1::set_cursor_result::Outcome::Accepted(a)) = r.outcome else {
        panic!("expected CursorAccepted, got {:?}", r.outcome);
    };
    assert!(!a.clamped, "in-window cursor is not clamped");
    assert_eq!(a.earliest_replayed, 3, "replay starts at cursor.height + 1");

    let mut heights = Vec::new();
    for _ in 0..3 {
        let ev = next_event_matching(&mut stream, 15, is_block_connected).await;
        heights.push(block_height(&ev.body.unwrap()).unwrap());
    }
    assert_eq!(
        heights,
        vec![3, 4, 5],
        "SetCursor re-anchor replays confirmed history in height order"
    );

    // drain→resume: a live block after the replay still arrives, exactly once.
    mine_n(&sn, 1).await;
    let ev = next_event_matching(&mut stream, 15, is_block_connected).await;
    assert_eq!(
        block_height(&ev.body.unwrap()),
        Some(6),
        "live tail resumes after the replay batch"
    );
}

/// A mid-stream `SetCursor` carrying no cursor is declined deterministically
/// with an in-band `CursorRejected{EmptyCursor}` (#439) rather than silently
/// dropped, and the live stream is unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_set_cursor_empty_is_rejected() {
    let sn = start_streaming_async(vec![]).await;
    mine_n(&sn, 3).await;
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;

    let (tx, mut stream) = client.watch(vec![]).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    // SetCursor with no cursor → EmptyCursor rejection.
    tx.send(SubscribeControl {
        msg: Some(Control::SetCursor(satd_events::proto::v1::SetCursor {
            cursor: None,
        })),
    })
    .await
    .unwrap();

    let ev = next_event_matching(&mut stream, 15, is_set_cursor_result).await;
    let Some(Body::SetCursorResult(r)) = ev.body else {
        unreachable!()
    };
    let Some(satd_events::proto::v1::set_cursor_result::Outcome::Rejected(rj)) = r.outcome else {
        panic!("expected CursorRejected, got {:?}", r.outcome);
    };
    assert_eq!(
        rj.reason,
        satd_events::proto::v1::cursor_rejected::Reason::EmptyCursor as i32,
        "empty SetCursor is rejected with EmptyCursor"
    );

    // The live stream is unchanged: a freshly mined block still arrives.
    mine_n(&sn, 1).await;
    let ev = next_event_matching(&mut stream, 15, is_block_connected).await;
    assert_eq!(
        block_height(&ev.body.unwrap()),
        Some(4),
        "live tail continues after a rejected re-anchor"
    );
}

// ===========================================================================
// Phase 4: in-band Lagged signal (A1) — deterministic via the capacity knob
// ===========================================================================

/// A slow/non-reading subscriber that overflows the (shrunk) broadcast buffer
/// receives an in-band `Lagged{dropped_count, resume_cursor}` instead of a
/// silent gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_lagged_emits_resume_cursor() {
    // Shrink the broadcast buffer so a handful of unread events forces a lag.
    let sn = start_streaming_args(
        vec![],
        vec![("SATD_EVENT_BROADCAST_CAPACITY".into(), "2".into())],
    )
    .await;
    // Tiny h2 window so the unread client blocks the server after a few events.
    let mut client = GrpcStreamClient::connect_lagprone(sn.grpc_port()).await;
    let mut stream = client.subscribe(2, None).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Do NOT read; mine past the 2-slot broadcast buffer + the tiny window so
    // the carrier task blocks on the unread client and its broadcast receiver
    // falls behind.
    mine_n(&sn, 300).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Now drain: somewhere in the stream a Lagged notice must appear.
    let ev = next_event_matching(&mut stream, 30, |b| matches!(b, Body::Lagged(_))).await;
    let Some(Body::Lagged(l)) = ev.body else {
        unreachable!()
    };
    assert!(l.dropped_count > 0, "Lagged reports a positive drop count");
    assert!(
        l.resume_cursor.is_some(),
        "Lagged carries a resume cursor for from_cursor reconnect"
    );
}

// NOTE: a WS/SSE in-band-lag E2E is intentionally omitted. The lag is triggered
// by carrier backpressure, which for gRPC we force deterministically with a tiny
// HTTP/2 flow-control window (see `grpc_lagged_emits_resume_cursor`). The WS
// equivalent — a tiny TCP `SO_RCVBUF` — does not reliably backpressure on
// loopback (the kernel's receive-window behaviour differs from h2's explicit
// window), so a WS lag E2E would be flaky. The WS rendering of the `lagged`
// body is covered by unit tests in `events/src/ws.rs`, and the in-band Lagged
// path itself is proven end-to-end by the gRPC test above.

// ===========================================================================
// Phase 5: admission — auth + caps
// ===========================================================================

/// gRPC events auth: no token rejected, wrong-capability rejected, valid
/// `stream:subscribe` token accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_auth_matrix() {
    let fixture = write_authfile(&[
        TokenSpec {
            id: "sub",
            token: "tok-subscribe",
            capabilities: &["stream:subscribe"],
            rate_limit: None,
            watch_quota: None,
        },
        TokenSpec {
            id: "ro",
            token: "tok-readonly",
            capabilities: &["rpc:read"],
            rate_limit: None,
            watch_quota: None,
        },
    ]);
    let autharg = format!("--authfile={}", fixture.authfile.display());
    let sn = start_streaming_args(
        vec![
            autharg,
            "--events-grpc-auth=1".into(),
            // streamws not needed here; disable to avoid an extra listener.
            "--streamws=127.0.0.1:0".into(),
        ],
        vec![],
    )
    .await;
    let port = sn.grpc_port();

    // No token → rejected.
    let mut anon = GrpcStreamClient::try_connect_with_token(port, None)
        .await
        .expect("tcp connect");
    assert!(
        anon.try_subscribe(0).await.is_err(),
        "anon subscribe rejected"
    );

    // Wrong capability → rejected.
    let mut ro = GrpcStreamClient::connect_with_token(port, "tok-readonly").await;
    assert!(
        ro.try_subscribe(0).await.is_err(),
        "rpc:read token rejected on stream:subscribe"
    );

    // Valid token → accepted.
    let mut ok = GrpcStreamClient::connect_with_token(port, "tok-subscribe").await;
    assert!(
        ok.try_subscribe(0).await.is_ok(),
        "stream:subscribe token accepted"
    );
}

/// `--events-grpc-local-bind` beside a TLS main listener: the local listener
/// is reported by `getserverstatus` as `events_grpc_local`, serves plain h2c
/// under the same bearer auth, and carries the live stream, while the main
/// listener keeps refusing plain h2c (it still terminates TLS). A node
/// without the flag reports `events_grpc_local: null`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_local_bind_serves_plain_beside_a_tls_listener() {
    let fixture = write_authfile(&[TokenSpec {
        id: "sub",
        token: "tok-local",
        capabilities: &["stream:subscribe"],
        rate_limit: None,
        watch_quota: None,
    }]);
    let tls_dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
    let cert_path = tls_dir.path().join("events.crt");
    let key_path = tls_dir.path().join("events.key");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    let sn = start_streaming_args(
        vec![
            format!("--authfile={}", fixture.authfile.display()),
            "--events-grpc-auth=1".into(),
            format!("--events-grpc-tls-cert={}", cert_path.display()),
            format!("--events-grpc-tls-key={}", key_path.display()),
            "--events-grpc-local-bind=127.0.0.1:0".into(),
        ],
        vec![],
    )
    .await;
    let status = tokio::task::block_in_place(|| sn.node.rpc_call("getserverstatus")).unwrap();
    let binds = &status["result"]["events_grpc_local"]["binds"];
    let local_port: u16 = binds[0]
        .as_str()
        .and_then(|b| b.rsplit_once(':'))
        .and_then(|(_, p)| p.parse().ok())
        .unwrap_or_else(|| panic!("events_grpc_local not reported: {status}"));
    assert_eq!(binds.as_array().map(Vec::len), Some(1), "{status}");
    assert_ne!(local_port, sn.grpc_port());

    // Same auth on the local listener: no token is refused.
    let mut anon = GrpcStreamClient::try_connect_with_token(local_port, None)
        .await
        .expect("tcp connect");
    assert!(
        anon.try_subscribe(0).await.is_err(),
        "anonymous Subscribe refused on the local listener"
    );

    // A stream:subscribe token opens a live stream over plain h2c.
    let mut client = GrpcStreamClient::connect_with_token(local_port, "tok-local").await;
    let mut stream = client.subscribe(0, None).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let rpc = sn.node.rpc_handle();
    let addr = mine_addr(0x23);
    tokio::task::spawn_blocking(move || rpc.mine(1, &addr))
        .await
        .unwrap();
    let ev = next_event_matching(&mut stream, 15, |b| matches!(b, Body::Chain(_))).await;
    assert!(matches!(ev.body, Some(Body::Chain(_))));

    // The main listener still speaks only TLS: plain h2c gets no stream.
    let main_port = sn.grpc_port();
    let plain_main = async {
        let mut c = GrpcStreamClient::try_connect_with_token(main_port, Some("tok-local"))
            .await
            .ok()?;
        c.try_subscribe(0).await.ok()
    };
    assert!(
        tokio::time::timeout(Duration::from_secs(10), plain_main)
            .await
            .ok()
            .flatten()
            .is_none(),
        "plain h2c must not be served on the TLS main listener"
    );

    // Without the flag nothing changes: no local listener is reported.
    let plain = start_streaming_args(vec![], vec![]).await;
    let status = tokio::task::block_in_place(|| plain.node.rpc_call("getserverstatus")).unwrap();
    assert!(status["result"]["events_grpc_local"].is_null(), "{status}");
    assert!(status["result"]["events_grpc"]["bind"].is_string());
}

/// WS events auth: missing token rejected at the upgrade, valid token accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_auth_matrix() {
    let fixture = write_authfile(&[TokenSpec {
        id: "sub",
        token: "tok-ws",
        capabilities: &["stream:subscribe"],
        rate_limit: None,
        watch_quota: None,
    }]);
    let autharg = format!("--authfile={}", fixture.authfile.display());
    let sn = start_streaming_args(vec![autharg, "--streamws-auth=1".into()], vec![]).await;
    let port = sn.ws_port();

    assert!(
        crate::common::ws_client::WsClient::try_connect(port, None)
            .await
            .is_err(),
        "anon ws upgrade rejected"
    );
    assert!(
        crate::common::ws_client::WsClient::try_connect(port, Some("tok-ws"))
            .await
            .is_ok(),
        "valid token ws upgrade accepted"
    );
}

/// WS connection cap: with `--streamws-max-conns=1`, a second concurrent
/// connection is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_max_conns_refuses_second() {
    let sn = start_streaming_args(
        vec![
            "--events-grpc-bind=127.0.0.1:0".into(),
            "--streamws=127.0.0.1:0".into(),
            "--streamws-max-conns=1".into(),
        ],
        vec![],
    )
    .await;
    let port = sn.ws_port();
    // Hold the only slot.
    let _held = crate::common::ws_client::WsClient::connect(port).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Second connection refused (503 → handshake error).
    let second = crate::common::ws_client::WsClient::try_connect(port, None).await;
    assert!(
        second.is_err(),
        "second ws connection over the cap is refused"
    );
}

/// An add the token's watch quota cannot hold is answered in-band with a
/// `WatchAddRejected` naming the refused items, and the stream stays up. An add
/// that fits produces no event: the next event after it is the following add's
/// refusal, whose `held` counts the unit the accepted add took.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_over_quota_add_is_rejected_in_band() {
    use satd_events::proto::v1::watch_add_rejected::{Kind, Reason};
    let fixture = write_authfile(&[TokenSpec {
        id: "watcher",
        token: "tok-watch-1",
        capabilities: &["stream:subscribe", "stream:watch"],
        rate_limit: None,
        watch_quota: Some(1),
    }]);
    let autharg = format!("--authfile={}", fixture.authfile.display());
    let sn = start_streaming_args(vec![autharg, "--events-grpc-auth=1".into()], vec![]).await;
    let mut client = GrpcStreamClient::connect_with_token(sn.grpc_port(), "tok-watch-1").await;

    let a = "aa".repeat(32);
    let b = "bb".repeat(32);
    let (tx, mut stream) = client.watch(vec![add_scripts(&[&a, &b])]).await;
    let ev = next_event_matching(&mut stream, 15, |x| matches!(x, Body::WatchAddRejected(_))).await;
    let Some(Body::WatchAddRejected(r)) = ev.body else {
        unreachable!()
    };
    assert_eq!(
        (r.kind, r.reason),
        (Kind::Scripts as i32, Reason::QuotaExceeded as i32)
    );
    assert_eq!((r.required, r.held, r.quota), (2, 0, 1));
    assert_eq!(
        r.scripthashes.iter().map(hex::encode).collect::<Vec<_>>(),
        vec![a.clone(), b.clone()]
    );

    tx.send(add_scripts(&[&a])).await.expect("send add");
    tx.send(add_scripts(&[&b])).await.expect("send add");
    let ev = next_event_matching(&mut stream, 15, |x| matches!(x, Body::WatchAddRejected(_))).await;
    let Some(Body::WatchAddRejected(r)) = ev.body else {
        unreachable!()
    };
    assert_eq!(
        (r.required, r.held, r.quota),
        (1, 1, 1),
        "the add that fit holds the unit"
    );
    assert_eq!(
        r.scripthashes.iter().map(hex::encode).collect::<Vec<_>>(),
        vec![b]
    );
}

/// The WebSocket per-connection entry cap refuses an add in-band with a
/// `watch_add_rejected` frame, echoing the refused txid in the display hex the
/// add used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_add_over_entry_cap_is_rejected_in_band() {
    let sn = start_streaming_args(
        vec![
            "--events-grpc-bind=127.0.0.1:0".into(),
            "--streamws=127.0.0.1:0".into(),
            "--streamws-max-subscriptions=1".into(),
        ],
        vec![],
    )
    .await;
    let mut ws = WsClient::connect(sn.ws_port()).await;
    let first = "11".repeat(32);
    let second = format!("{}{}", "22".repeat(31), "01");
    ws.send_control(serde_json::json!({ "type": "add_transactions", "txids": [first] }))
        .await;
    ws.send_control(serde_json::json!({ "type": "add_transactions", "txids": [second] }))
        .await;
    let ev = ws
        .next_json_matching(15, |v| v["body"]["category"] == "watch_add_rejected")
        .await;
    let body = &ev["body"];
    assert_eq!(body["kind"], "transactions");
    assert_eq!(body["reason"], "cap_exceeded");
    assert_eq!(
        (body["required"].as_u64(), body["quota"].as_u64()),
        (Some(2), Some(1))
    );
    assert_eq!(body["txids"], serde_json::json!([second]));
}

// ===========================================================================
// Phase 6: consensus invariant — the event bus never backpressures consensus
// ===========================================================================

/// A flooded, non-reading subscriber (with a tiny broadcast buffer that forces
/// server-side lag) must NOT stall block production. Mining 40 blocks while the
/// subscriber lags must still complete and advance the tip — proving the
/// publish path is decoupled from `connect_block`.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn flood_stream_does_not_stall_mining() {
    let sn = start_streaming_args(
        vec![],
        vec![("SATD_EVENT_BROADCAST_CAPACITY".into(), "2".into())],
    )
    .await;
    // Attach a subscriber and never read it (forces broadcast lag once the
    // 2-slot buffer fills).
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let _stream = client.subscribe(0, None).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Mining must complete despite the lagging subscriber.
    mine_n(&sn, 40).await;

    let rpc = sn.node.rpc_handle();
    let height = tokio::task::spawn_blocking(move || rpc.block_count())
        .await
        .unwrap();
    assert_eq!(
        height, 40,
        "block production advanced despite a lagging stream"
    );
}

/// gRPC subscription cap: with `--events-grpc-max-subscriptions=1`, a second
/// concurrent `Subscribe` (even on a fresh connection) is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_max_subscriptions_caps_streams() {
    let sn = start_streaming_args(
        vec![
            "--events-grpc-bind=127.0.0.1:0".into(),
            "--streamws=127.0.0.1:0".into(),
            "--events-grpc-max-subscriptions=1".into(),
        ],
        vec![],
    )
    .await;
    let port = sn.grpc_port();

    // First subscription holds the only slot.
    let mut c1 = GrpcStreamClient::connect(port).await;
    let _s1 = c1.subscribe(0, None).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Second subscription is refused.
    let mut c2 = GrpcStreamClient::connect(port).await;
    assert!(
        c2.try_subscribe(0).await.is_err(),
        "second Subscribe over the cap is refused"
    );
}

// ===========================================================================
// Single-node reorg E2E (via the `invalidateblock` RPC)
// ===========================================================================
//
// `invalidateblock` makes a single node reorg deterministically, so the reorg
// streaming surfaces — the `Reorg` marker, `BlockDisconnected`, and the
// `TxidUnconfirmed` lifecycle transition — are now exercised end-to-end over a
// real socket, no second node required.

/// Invalidating the active tip emits a `Reorg` marker and a `BlockDisconnected`
/// on the gRPC `Subscribe` firehose (a single-node truncation reorg).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_subscribe_reorg_via_invalidateblock() {
    let sn = start_streaming_async(vec![]).await;

    // Mine 2 blocks BEFORE subscribing (the firehose is live-only), so the
    // only chain traffic the subscriber sees is the reorg.
    let rpc = sn.node.rpc_handle();
    let addr = mine_addr(0x71);
    let hashes = tokio::task::spawn_blocking(move || rpc.mine(2, &addr))
        .await
        .unwrap();
    assert_eq!(hashes.len(), 2, "mined two blocks");
    let tip = hashes[1].clone(); // height 2

    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let mut stream = client.subscribe(0, None).await;
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Invalidate the tip → the active chain truncates to height 1.
    let rpc2 = sn.node.rpc_handle();
    let tip2 = tip.clone();
    let resp = tokio::task::spawn_blocking(move || {
        rpc2.call("invalidateblock", vec![serde_json::json!(tip2)])
    })
    .await
    .unwrap()
    .unwrap();
    assert!(resp["error"].is_null(), "invalidateblock errored: {resp:?}");

    use satd_events::proto::v1::chain_event::Body as Ce;

    // The `Reorg` marker is emitted first.
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::Chain(ce) if matches!(ce.body, Some(Ce::Reorg(_)))),
    )
    .await;
    let Some(Body::Chain(ce)) = ev.body else {
        unreachable!("matched Chain above")
    };
    let Some(Ce::Reorg(r)) = ce.body else {
        unreachable!("matched Reorg above")
    };
    assert_eq!(r.from_height, 2, "abandoned tip height");
    assert_eq!(r.to_height, 1, "new tip height after truncation");

    // Followed by a `BlockDisconnected` for the invalidated tip.
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::Chain(ce) if matches!(ce.body, Some(Ce::BlockDisconnected(_)))),
    )
    .await;
    let Some(Body::Chain(ce)) = ev.body else {
        unreachable!("matched Chain above")
    };
    let Some(Ce::BlockDisconnected(bd)) = ce.body else {
        unreachable!("matched BlockDisconnected above")
    };
    assert_eq!(bd.height, 2, "disconnected block height");
    assert_eq!(bd.hash.len(), 32, "block hash is 32 bytes");
}

/// A watched txid that was confirmed, then un-confirmed when its block is
/// invalidated, fires `TxidUnconfirmed` carrying the height it had reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_txid_unconfirmed_on_invalidateblock() {
    let (sn, wallet) = matured_node().await;
    let dest = DeterministicWallet::from_secret([0x72; 32])
        .address
        .script_pubkey();
    let rpc = sn.node.rpc_handle();
    let w = wallet.clone();
    let (raw, spend_txid) = tokio::task::spawn_blocking(move || {
        build_signed_p2wpkh_spend_from_block1_coinbase(&rpc, &w, dest, 10_000)
    })
    .await
    .unwrap();

    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client
        .watch(vec![add_transactions(&[&spend_txid], vec![], 0)])
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Broadcast + confirm the spend.
    let rpc2 = sn.node.rpc_handle();
    let raw2 = raw.clone();
    tokio::task::spawn_blocking(move || rpc2.send_raw_tx(&raw2))
        .await
        .unwrap();
    mine_n(&sn, 1).await;
    let ev = next_event_matching(
        &mut stream,
        15,
        |b| matches!(b, Body::TxidMatched(t) if t.confirmed),
    )
    .await;
    let Some(Body::TxidMatched(t)) = ev.body else {
        unreachable!()
    };
    let conf_height = t.height;
    assert!(conf_height >= 1, "confirmed height set");

    // Invalidate the confirming block (the tip) → the watched tx is rolled
    // back into the mempool, firing `TxidUnconfirmed`.
    let rpc3 = sn.node.rpc_handle();
    let tip = tokio::task::spawn_blocking(move || {
        rpc3.call("getbestblockhash", vec![]).unwrap()["result"]
            .as_str()
            .unwrap()
            .to_string()
    })
    .await
    .unwrap();
    let rpc4 = sn.node.rpc_handle();
    let resp = tokio::task::spawn_blocking(move || {
        rpc4.call("invalidateblock", vec![serde_json::json!(tip)])
    })
    .await
    .unwrap()
    .unwrap();
    assert!(resp["error"].is_null(), "invalidateblock errored: {resp:?}");

    let ev = next_event_matching(&mut stream, 15, |b| matches!(b, Body::TxidUnconfirmed(_))).await;
    let Some(Body::TxidUnconfirmed(u)) = ev.body else {
        unreachable!()
    };
    assert_eq!(
        hex::encode(&u.txid),
        display_to_internal_hex(&spend_txid),
        "unconfirmed txid matches the watched tx"
    );
    assert_eq!(
        u.prev_height, conf_height,
        "prev_height is the height the tx had reached"
    );
}

// ===========================================================================
// Reorg E2E coverage
// ===========================================================================
//
// The single-node reorg surfaces (Reorg / BlockDisconnected / TxidUnconfirmed)
// are covered by the two streaming tests above via `invalidateblock`. The
// inbound-peer competing-chain pull gap (a synced listener adopting a longer
// chain announced by an inbound peer) is now fixed and covered at the P2P layer
// by `test_listener_pulls_competing_chain_from_inbound_peer` in `regtest.rs`. A
// streaming two-node variant (asserting the same firehose/watch events are
// driven by real P2P block propagation rather than `invalidateblock`) would be
// additive — the event paths themselves are identical and already exercised
// here — so it is intentionally left as future coverage, not a gap.

// ===========================================================================
// Node-health status events (A3)
// ===========================================================================
//
// The detectors' raise/clear state machines, hysteresis, and warning mapping
// are unit-tested in `node::health`. What can only be checked end-to-end is
// that a real condition on a real daemon reaches a real subscriber over a
// socket, carries the right shape, and is simultaneously visible through
// `getwarnings` — the three surfaces the design requires never to disagree.
//
// `peer_floor` is deliberately not covered here: it holds for 60s in either
// direction by design, which is longer than an E2E test should sit.

/// Retune one health threshold on a running node and wait for the reload to
/// land. The config file is the only input SIGHUP re-reads (CLI args stay
/// authoritative), so the value is written there — which means it must not have
/// been passed on the command line as anything other than its startup default.
async fn set_alert_threshold(sn: &StreamingNode, key: &str, value: &str) {
    sighup_with_conf(sn, &format!("{key}={value}\n")).await;
}

/// Replace the node's `bitcoin.conf` `[regtest]` section and SIGHUP, waiting
/// for the reload to land. Only the config *file* is re-read on SIGHUP (startup
/// CLI args stay authoritative), so a key set on the command line cannot be
/// changed this way.
pub(crate) async fn sighup_with_conf(sn: &StreamingNode, body: &str) {
    let conf = sn.node.datadir.join("bitcoin.conf");
    std::fs::write(&conf, format!("[regtest]\n{body}")).expect("write bitcoin.conf");
    let pid = sn.node.process.id().to_string();
    let status = tokio::task::spawn_blocking(move || {
        std::process::Command::new("kill")
            .arg("-HUP")
            .arg(pid)
            .status()
            .expect("spawn kill -HUP")
    })
    .await
    .unwrap();
    assert!(status.success(), "kill -HUP returned {status:?}");
    // The reload runs between signal-loop iterations, and the detector picks the
    // new value up on its next poll.
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// A status event's envelope shape, for the assertions below.
fn assert_status_shape(ev: &serde_json::Value, kind: &str, state: &str) {
    assert_eq!(ev["body"]["category"], "status", "event: {ev}");
    assert_eq!(ev["body"]["kind"], kind, "event: {ev}");
    assert_eq!(ev["body"]["state"], state, "event: {ev}");
    assert!(
        ev["body"]["details"].is_object(),
        "details must always be an object (possibly empty): {ev}"
    );
    assert!(
        ev["cursor"].is_null(),
        "status events are not replayable and must carry no cursor: {ev}"
    );
}

/// Fetch the active warning ids from `getwarnings`.
async fn warning_ids(sn: &StreamingNode) -> Vec<String> {
    let rpc = sn.node.rpc_handle();
    let resp = tokio::task::spawn_blocking(move || rpc.call("getwarnings", vec![]))
        .await
        .unwrap()
        .unwrap();
    resp["result"]["warnings"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|w| w["id"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// `tip_stall` raises when no block connects inside the window and clears the
/// moment one does — and the same transition is visible in `getwarnings`.
///
/// The threshold is 1s; the detector polls every 15s, so the raise lands on the
/// first poll after startup and the whole test fits in one poll interval plus
/// slack.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_status_tip_stall_raises_then_clears_on_next_block() {
    let sn = start_streaming_async(vec![
        "--alerttipstallseconds=1",
        // Silence the other detectors so the only status traffic is ours.
        "--alertdiskfreemb=0",
        "--alertmempoolfullpct=0",
        "--alertpeerfloor=0",
        "--alertreorgdepth=0",
    ])
    .await;

    // Regtest's genesis tip is 24h+ old, which the IBD heuristic reads as
    // "still syncing" — and `tip_stall` is suppressed during IBD. Mine one
    // block so the tip timestamp is current and the node is out of IBD.
    mine_n(&sn, 1).await;

    // Bit 16 = status. Explicitly requested, since it is not in the default.
    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({"type": "set_categories", "categories": 16}))
        .await;

    let ev = ws
        .next_json_matching(30, |v| v["body"]["category"] == "status")
        .await;
    assert_status_shape(&ev, "tip_stall", "raised");
    assert_eq!(ev["body"]["severity"], "critical", "event: {ev}");
    assert!(
        ev["body"]["details"]["threshold_seconds"] == "1",
        "details carry the configured threshold: {ev}"
    );

    // The same condition is visible to an operator polling RPC.
    assert!(
        warning_ids(&sn)
            .await
            .contains(&"alert.tip_stall".to_string()),
        "a raised status must also be an active warning",
    );

    // Mining clears it immediately — the clear side is event-driven, not polled.
    mine_n(&sn, 1).await;
    let ev = ws
        .next_json_matching(15, |v| v["body"]["category"] == "status")
        .await;
    assert_status_shape(&ev, "tip_stall", "cleared");
    assert!(
        !warning_ids(&sn)
            .await
            .contains(&"alert.tip_stall".to_string()),
        "clearing the status must retract the warning",
    );
}

/// A firing `tip_stall` clears when the operator raises the threshold above the
/// current tip age — without waiting for a block.
///
/// The fast clear is event-driven, but a node that is genuinely not receiving
/// blocks has no event to clear on. Retuning the threshold live is the
/// documented way to quiet such an alert, so the poll path has to honour the new
/// level in both directions; otherwise the warning, the gauge, and the stream
/// state stay raised until a block that may be a long way off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_status_tip_stall_clears_when_the_threshold_is_raised() {
    // `alerttipstallseconds` stays off the command line so SIGHUP can move it:
    // startup CLI args remain authoritative across reloads. Its default (1h)
    // does not fire inside the test.
    let sn = start_streaming_async(vec![
        "--alertdiskfreemb=0",
        "--alertmempoolfullpct=0",
        "--alertpeerfloor=0",
        "--alertreorgdepth=0",
    ])
    .await;
    mine_n(&sn, 1).await;

    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({"type": "set_categories", "categories": 16}))
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    set_alert_threshold(&sn, "alerttipstallseconds", "1").await;
    let ev = ws
        .next_json_matching(45, |v| v["body"]["category"] == "status")
        .await;
    assert_status_shape(&ev, "tip_stall", "raised");

    // Raise the threshold past the current age. No block is mined: the clear
    // must come from the poll noticing the new level.
    set_alert_threshold(&sn, "alerttipstallseconds", "86400").await;
    let ev = ws
        .next_json_matching(45, |v| v["body"]["category"] == "status")
        .await;
    assert_status_shape(&ev, "tip_stall", "cleared");
    assert_eq!(
        ev["body"]["details"]["threshold_seconds"], "86400",
        "event: {ev}"
    );
    assert!(
        !warning_ids(&sn)
            .await
            .contains(&"alert.tip_stall".to_string()),
        "clearing the status must retract the warning",
    );
}

/// `disk_low` raises when free space drops under the configured floor — and
/// the floor is retunable live, without a restart.
///
/// The node starts with the detector off and it is switched on by SIGHUP, for
/// two reasons: it makes the condition become true *after* the subscriber has
/// attached (status events are not replayable, so a condition raised during
/// startup is invisible to a client that connects later — snapshot-on-subscribe
/// is deliberately deferred), and it exercises the live-reload path that exists
/// precisely so an operator can retune a firing alert without downtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_status_disk_low_raises_after_a_live_threshold_change() {
    // `alertdiskfreemb` is deliberately NOT passed on the command line: SIGHUP
    // re-reads only the config file, with the startup CLI args still
    // authoritative, so a CLI-pinned value could never be retuned.
    //
    // PRECONDITION: the host needs **more than 10 GiB free** on /tmp. This test
    // drives a raise by moving the threshold, so it needs `disk_low` to start
    // clear — and the default floor is 10 GiB. On a fuller disk the alert is
    // already raised at startup, `raise_if_new` is a no-op, and this fails as a
    // bare 45-second websocket timeout with nothing pointing at the cause.
    let sn = start_streaming_async(vec![
        "--alerttipstallseconds=0",
        "--alertmempoolfullpct=0",
        "--alertpeerfloor=0",
        "--alertreorgdepth=0",
    ])
    .await;

    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({"type": "set_categories", "categories": 16}))
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // An unreachable floor (2^44 MiB) guarantees the condition on any real
    // filesystem. Applied live — no restart.
    set_alert_threshold(&sn, "alertdiskfreemb", "17592186044416").await;

    let ev = ws
        .next_json_matching(45, |v| v["body"]["category"] == "status")
        .await;
    assert_status_shape(&ev, "disk_low", "raised");
    assert_eq!(ev["body"]["severity"], "critical", "event: {ev}");
    // The actionable numbers ride in `details`, not only in the message.
    assert!(
        ev["body"]["details"]["free_bytes"].is_string(),
        "event: {ev}"
    );
    assert!(
        ev["body"]["details"]["threshold_bytes"].is_string(),
        "event: {ev}"
    );
    // The watched path is deliberately NOT on the wire: this event reaches
    // every `status` subscriber and any push-notification body, and an absolute
    // datadir path usually names the account satd runs under. It goes to the
    // node's log instead.
    assert!(
        ev["body"]["details"]["path"].is_null(),
        "the datadir path must not be exposed on the wire: {ev}"
    );
    assert!(
        warning_ids(&sn)
            .await
            .contains(&"alert.disk_low".to_string())
    );
}

/// A reorg at or beyond `alertreorgdepth` emits a one-shot `deep_reorg` edge
/// carrying the true depth — which the marker alone does not provide, so this
/// also covers the disconnect-counting derivation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_status_deep_reorg_reports_true_depth() {
    let sn = start_streaming_async(vec![
        "--alertreorgdepth=2",
        "--alerttipstallseconds=0",
        "--alertdiskfreemb=0",
        "--alertmempoolfullpct=0",
        "--alertpeerfloor=0",
    ])
    .await;

    let rpc = sn.node.rpc_handle();
    let addr = mine_addr(0x73);
    let hashes = tokio::task::spawn_blocking(move || rpc.mine(3, &addr))
        .await
        .unwrap();
    assert_eq!(hashes.len(), 3);
    let height2 = hashes[1].clone();

    let mut ws = WsClient::connect(sn.ws_port()).await;
    ws.send_control(serde_json::json!({"type": "set_categories", "categories": 16}))
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Invalidating height 2 rolls back heights 3 and 2 — a 2-deep truncation.
    let rpc2 = sn.node.rpc_handle();
    let resp = tokio::task::spawn_blocking(move || {
        rpc2.call("invalidateblock", vec![serde_json::json!(height2)])
    })
    .await
    .unwrap()
    .unwrap();
    assert!(resp["error"].is_null(), "invalidateblock errored: {resp:?}");

    // A truncation reorg has no replacement chain to connect, so the detector
    // finalizes the depth count on its next poll (≤ one poll interval).
    let ev = ws
        .next_json_matching(45, |v| v["body"]["category"] == "status")
        .await;
    assert_status_shape(&ev, "deep_reorg", "edge");
    assert_eq!(ev["body"]["severity"], "critical", "event: {ev}");
    assert_eq!(ev["body"]["details"]["depth"], "2", "event: {ev}");
    assert_eq!(ev["body"]["details"]["from_height"], "3", "event: {ev}");
    assert_eq!(ev["body"]["details"]["fork_height"], "1", "event: {ev}");
}

/// The `status` category is explicit-request only: a default (`categories=0`)
/// subscriber must never receive a status event, even while one is firing.
/// This is the upgrade-safety property — a client written against an older
/// node must not start receiving a body it has no parser for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_status_absent_from_the_default_category_mask() {
    // `alertdiskfreemb` is deliberately NOT passed on the command line: SIGHUP
    // re-reads only the config file, with the startup CLI args still
    // authoritative, so a CLI-pinned value could never be retuned.
    //
    // PRECONDITION: the host needs **more than 10 GiB free** on /tmp. This test
    // drives a raise by moving the threshold, so it needs `disk_low` to start
    // clear — and the default floor is 10 GiB. On a fuller disk the alert is
    // already raised at startup, `raise_if_new` is a no-op, and this fails as a
    // bare 45-second websocket timeout with nothing pointing at the cause.
    let sn = start_streaming_async(vec![
        "--alerttipstallseconds=0",
        "--alertmempoolfullpct=0",
        "--alertpeerfloor=0",
        "--alertreorgdepth=0",
    ])
    .await;

    // One subscriber on the default mask, one explicitly asking for status.
    let mut default_ws = WsClient::connect(sn.ws_port()).await;
    let mut status_ws = WsClient::connect(sn.ws_port()).await;
    status_ws
        .send_control(serde_json::json!({"type": "set_categories", "categories": 16}))
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    set_alert_threshold(&sn, "alertdiskfreemb", "17592186044416").await;

    // The explicit subscriber gets it, proving the condition really fired
    // while both subscribers were attached.
    let ev = status_ws
        .next_json_matching(45, |v| v["body"]["category"] == "status")
        .await;
    assert_status_shape(&ev, "disk_low", "raised");

    // Mine so the default subscriber definitely has traffic to read — if it
    // were going to see a status event, it would be interleaved with these.
    mine_n(&sn, 2).await;
    // Drain the default subscriber for a fixed window rather than stopping at
    // the first gap: `next_json_opt` yields `None` for a keepalive ping as well
    // as for a timeout, so a break-on-`None` loop would end before reading
    // anything real.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut seen: Vec<String> = Vec::new();
    while std::time::Instant::now() < deadline {
        if let Some(v) = default_ws.next_json_opt(1).await {
            assert_ne!(
                v["body"]["category"], "status",
                "a categories=0 subscriber must never receive status events: {v}"
            );
            seen.push(v["body"]["category"].as_str().unwrap_or("?").to_string());
        }
    }
    assert!(
        seen.iter().any(|c| c == "chain"),
        "the default subscriber should still see chain events; saw: {seen:?}"
    );
}

// -----------------------------------------------------------------------------
// BIP 352 silent payments — the live path, end to end
// -----------------------------------------------------------------------------
//
// Everything else about silent payments is covered against fixtures: the
// `node-sp-index` kernel against the BIP 352 receiving vectors, the test sender
// in `tests/common/sp_send.rs` against the sending vectors, and both SDKs' watch
// registration against a node that accepts the target. Nothing joined them up.
// No test anywhere constructed a real silent-payment output, so the chain
// index -> tweak -> watch matcher -> event had never actually run, and a break
// anywhere along it would have gone unnoticed.

/// A real BIP 352 payment is matched in the mempool and re-emitted on confirm.
///
/// The sender derives the output key from the *actual* outpoint being spent, so
/// this fails if the node's `input_hash` derivation, the shared-secret
/// computation, or the k-indexing disagrees with the spec by a single byte —
/// none of which the fixture tests on either side can catch alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_watch_silent_payment_matches_mempool_then_confirmed() {
    use crate::common::sp_send::{SpInput, SpRecipient, sp_outputs};
    use bitcoin::key::TweakedPublicKey;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::{OutPoint, ScriptBuf};
    use std::str::FromStr;

    // The index is opt-in; without the flag the node never computes a tweak and
    // the watch registration is accepted but can never fire.
    let (sn, wallet) = matured_node_args(vec!["-silentpaymentindex=1"]).await;

    let secp = Secp256k1::new();
    let scan_secret = SecretKey::from_slice(&[0x11; 32]).expect("scan secret");
    let spend_secret = SecretKey::from_slice(&[0x22; 32]).expect("spend secret");
    let scan_pubkey = scan_secret.public_key(&secp);
    let spend_pubkey = spend_secret.public_key(&secp);

    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client
        .watch(vec![crate::common::grpc_client::add_silent_payments(
            &scan_secret.secret_bytes(),
            &spend_pubkey.serialize(),
            &[],
        )])
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    // `build_signed_p2wpkh_spend_seq` always spends block 1's coinbase vout 0.
    // That outpoint is knowable before the tx exists, which is what makes this
    // orderable at all: the silent-payment output key is a function of the
    // input being spent, so it has to be derived first and then paid to.
    let rpc = sn.node.rpc_handle();
    let cb_txid_str = tokio::task::spawn_blocking(move || block1_coinbase_txid(&rpc))
        .await
        .unwrap();
    let outpoint = OutPoint {
        txid: bitcoin::Txid::from_str(&cb_txid_str).expect("txid"),
        vout: 0,
    };

    let derived = sp_outputs(
        &secp,
        &[SpInput {
            outpoint,
            secret: wallet.sk,
            is_taproot: false,
        }],
        &[outpoint],
        &[SpRecipient {
            scan_pubkey,
            spend_pubkey,
        }],
    )
    .expect("a single P2WPKH input can carry a silent payment");
    let output_key = derived[0];
    // The silent-payment output key IS the final taproot output key — it is not
    // tweaked again by a merkle root.
    let spk = ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(output_key));

    let fee_sat = 10_000u64;
    let rpc = sn.node.rpc_handle();
    let w = wallet.clone();
    let (raw, txid) = tokio::task::spawn_blocking(move || {
        build_signed_p2wpkh_spend_seq(&rpc, &w, spk, fee_sat, 0xffff_ffff)
    })
    .await
    .unwrap();
    let rpc = sn.node.rpc_handle();
    let sent = tokio::task::spawn_blocking(move || rpc.send_raw_tx(&raw))
        .await
        .unwrap();
    assert_eq!(sent, txid, "sendrawtransaction returns the computed txid");

    // Mempool match.
    let ev = next_event_matching(
        &mut stream,
        20,
        |b| matches!(b, Body::SilentPaymentMatched(m) if !m.confirmed),
    )
    .await;
    let Some(Body::SilentPaymentMatched(m)) = ev.body else {
        unreachable!("matched above")
    };
    assert_eq!(
        hex::encode(&m.scan_pubkey),
        hex::encode(scan_pubkey.serialize()),
        "the match names the registered target identity (b_scan·G), never the secret"
    );
    assert_eq!(
        hex::encode(&m.output_pubkey),
        hex::encode(output_key.serialize()),
        "the node derived the same output key the sender paid to"
    );
    assert_eq!(
        hex::encode(&m.txid),
        display_to_internal_hex(&txid),
        "txid, internal order"
    );
    assert_eq!(m.vout, 0, "the only output");
    assert_eq!(
        m.amount,
        50 * 100_000_000 - fee_sat,
        "output value rides the event"
    );
    assert_eq!(m.k, 0, "first output for this scan key");
    assert!(!m.has_label, "no labels were registered");
    assert_eq!(
        m.tweak.len(),
        33,
        "the shared-secret tweak is a compressed point"
    );

    // The `tweak` + `k` pair must let a light client re-derive the output key —
    // and hence its spending key — offline, without the node ever holding a
    // spending key. That is the entire purpose of shipping the field, and it is
    // checked here rather than assumed.
    //
    // `tweak` is the transaction's PUBLIC tweak `T = input_hash·A_sum`, not the
    // ECDH point: the client still multiplies by its own `b_scan` to get the
    // shared secret. Skipping that step derives a plausible-looking key that
    // matches nothing, which is precisely why this is worth pinning.
    {
        use bitcoin::hashes::{Hash as _, sha256};
        use bitcoin::secp256k1::{PublicKey, Scalar};

        let t = PublicKey::from_slice(&m.tweak).expect("tweak is a compressed point");
        let ecdh = t
            .mul_tweak(
                &secp,
                &Scalar::from_be_bytes(scan_secret.secret_bytes()).expect("< order"),
            )
            .expect("b_scan·T");

        let tag = sha256::Hash::hash(b"BIP0352/SharedSecret").to_byte_array();
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag);
        buf.extend_from_slice(&tag);
        buf.extend_from_slice(&ecdh.serialize());
        buf.extend_from_slice(&m.k.to_be_bytes());
        let t_k = sha256::Hash::hash(&buf).to_byte_array();

        let t_k_sk = SecretKey::from_slice(&t_k).expect("t_k is a valid scalar");
        let rederived = spend_pubkey
            .combine(&t_k_sk.public_key(&secp))
            .expect("B_spend + t_k·G")
            .x_only_public_key()
            .0;
        assert_eq!(
            rederived, output_key,
            "b_scan·tweak + k must re-derive the output key offline"
        );

        // And the spending key itself: d = b_spend + t_k, whose public key is
        // the output key. This is the claim that makes the watch credential
        // safe to hand the node — it can find the payment, it cannot spend it.
        let spending_key = spend_secret
            .add_tweak(&Scalar::from_be_bytes(t_k).expect("t_k < order"))
            .expect("b_spend + t_k");
        assert_eq!(
            spending_key.public_key(&secp).x_only_public_key().0,
            output_key,
            "the recipient can derive the spending key; the node never could"
        );
    }

    // Confirmed re-emission (D7).
    mine_n(&sn, 1).await;
    let ev = next_event_matching(
        &mut stream,
        20,
        |b| matches!(b, Body::SilentPaymentMatched(m) if m.confirmed),
    )
    .await;
    let Some(Body::SilentPaymentMatched(m)) = ev.body else {
        unreachable!("matched above")
    };
    assert_eq!(
        hex::encode(&m.txid),
        display_to_internal_hex(&txid),
        "same tx, confirmed"
    );
    assert_eq!(
        hex::encode(&m.output_pubkey),
        hex::encode(output_key.serialize()),
        "the confirmed re-emission carries the same output key"
    );
    assert!(m.height > 0, "a confirmed match carries its block height");
}

/// The BIP 375 send flow, end to end, with the recipient watching.
///
/// `bip375_end_to_end_send_verify_and_scan` in the regtest suite proves the
/// node's own index carries a tweak for a PSBT-built payment. This proves the
/// other half of the release criterion: a wallet that registered only its scan
/// credential — never a spending key — is told about the payment as it arrives,
/// and can re-derive the output key offline from what the event carries.
///
/// The transaction is built the way an integrator would: a version 2 PSBT
/// naming the recipient, `utxoupdatepsbt` for the previous output, a Signer
/// that computes the ECDH share and the output script, then `analyzepsbt`,
/// `finalizepsbt` and `sendrawtransaction`. Nothing hand-assembles the
/// transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_watch_silent_payment_from_a_bip375_psbt() {
    use crate::common::sp_send::{self, SpInput, SpRecipient};
    use base64::Engine as _;
    use bitcoin::OutPoint;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use serde_json::json;
    use std::str::FromStr;

    let (sn, wallet) = matured_node_args(vec!["-silentpaymentindex=1"]).await;

    let secp = Secp256k1::new();
    let scan_secret = SecretKey::from_slice(&[0x31; 32]).expect("scan secret");
    let spend_secret = SecretKey::from_slice(&[0x32; 32]).expect("spend secret");
    let recipient = SpRecipient {
        scan_pubkey: scan_secret.public_key(&secp),
        spend_pubkey: spend_secret.public_key(&secp),
    };

    // Register before broadcasting: watch-sets have no replay, so a match that
    // happens before the registration lands is simply never delivered.
    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (_tx, mut stream) = client
        .watch(vec![crate::common::grpc_client::add_silent_payments(
            &scan_secret.secret_bytes(),
            &recipient.spend_pubkey.serialize(),
            &[],
        )])
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let rpc = sn.node.rpc_handle();
    let cb_txid_str = tokio::task::spawn_blocking(move || block1_coinbase_txid(&rpc))
        .await
        .unwrap();
    let outpoint = OutPoint {
        txid: bitcoin::Txid::from_str(&cb_txid_str).expect("txid"),
        vout: 0,
    };

    const SUBSIDY: u64 = 50 * 100_000_000;
    const FEE: u64 = 10_000;
    let sp_amount = SUBSIDY / 2;
    let change_amount = SUBSIDY - sp_amount - FEE;

    let psbt = sp_send::build_psbt(
        outpoint,
        sp_amount,
        change_amount,
        &recipient,
        &wallet.address.script_pubkey(),
        &wallet.pk,
    );

    // The whole RPC-driven flow, off the async worker threads.
    let rpc = sn.node.rpc_handle();
    let w = wallet.clone();
    let b64 = base64::engine::general_purpose::STANDARD.encode(psbt.serialize());
    let (raw_tx, txid, derived_script) = tokio::task::spawn_blocking(move || {
        let secp = Secp256k1::new();
        let ok = |v: Result<serde_json::Value, String>| {
            let v = v.expect("the node answered");
            assert!(v["error"].is_null(), "{v}");
            v["result"].clone()
        };

        let updated = ok(rpc.call("utxoupdatepsbt", vec![json!(b64)]));
        let mut psbt = satd_psbt::RawPsbt::parse(
            &base64::engine::general_purpose::STANDARD
                .decode(updated.as_str().expect("a base64 PSBT"))
                .expect("base64"),
        )
        .expect("a PSBT");

        let inputs = [SpInput {
            outpoint,
            secret: w.sk,
            is_taproot: false,
        }];
        sp_send::fill_bip375(&secp, &mut psbt, &inputs, [0x5cu8; 32]).expect("fills");
        sp_send::sign_p2wpkh_inputs(&secp, &mut psbt, &w.sk).expect("signs");
        let filled = base64::engine::general_purpose::STANDARD.encode(psbt.serialize());

        let analyzed = ok(rpc.call("analyzepsbt", vec![json!(filled.clone())]));
        assert_eq!(
            analyzed["silent_payments"]["outputs"][0]["status"], "ready",
            "{analyzed}"
        );
        assert_eq!(
            analyzed["silent_payments"]["outputs"][0]["script"], "matches",
            "{analyzed}"
        );
        let derived = analyzed["silent_payments"]["outputs"][0]["derived_script"]
            .as_str()
            .expect("a derived script")
            .to_string();

        let finalized = ok(rpc.call("finalizepsbt", vec![json!(filled)]));
        assert_eq!(finalized["complete"], true, "{finalized}");
        let raw_tx = finalized["hex"]
            .as_str()
            .expect("a transaction")
            .to_string();
        let txid = rpc.send_raw_tx(&raw_tx);
        (raw_tx, txid, derived)
    })
    .await
    .unwrap();

    // The recipient's side: a match for the scan credential it registered.
    let ev = next_event_matching(
        &mut stream,
        30,
        |b| matches!(b, Body::SilentPaymentMatched(m) if !m.confirmed),
    )
    .await;
    let Some(Body::SilentPaymentMatched(m)) = ev.body else {
        unreachable!("matched above")
    };
    assert_eq!(hex::encode(&m.txid), display_to_internal_hex(&txid));
    assert_eq!(m.vout, 0, "the silent payment is the first output");
    assert_eq!(m.amount, sp_amount);
    assert_eq!(m.k, 0);
    assert_eq!(
        hex::encode(&m.scan_pubkey),
        hex::encode(recipient.scan_pubkey.serialize())
    );

    // The output key the watcher was told about is the one the node's verifier
    // independently derived from the PSBT, which is the one the sender paid to.
    assert_eq!(
        derived_script,
        format!("5120{}", hex::encode(&m.output_pubkey))
    );
    let tx: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&hex::decode(&raw_tx).expect("hex")).expect("a tx");
    assert_eq!(
        hex::encode(tx.output[0].script_pubkey.as_bytes()),
        derived_script
    );

    // And confirmed, after a block.
    mine_n(&sn, 1).await;
    let ev = next_event_matching(
        &mut stream,
        30,
        |b| matches!(b, Body::SilentPaymentMatched(m) if m.confirmed),
    )
    .await;
    let Some(Body::SilentPaymentMatched(m)) = ev.body else {
        unreachable!("matched above")
    };
    assert_eq!(hex::encode(&m.txid), display_to_internal_hex(&txid));
}

/// A bounded rescan over an OP_RETURN-stripped block, on a stream opted into
/// raw_tx (plan §2.8, PR 5d). The block holds two transactions paying the
/// watched script: one stripped, one intact. The stripped one matches under its
/// txid with no bytes and `raw_tx_stripped` set, never empty or zero-filled
/// bytes passed off as the transaction; the intact one still inlines its bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_rescan_over_a_stripped_block_flags_the_stripped_tx() {
    use bitcoin::blockdata::opcodes::all::OP_RETURN;
    use bitcoin::hashes::Hash;
    use bitcoin::script::{Builder, PushBytesBuf};
    use satd_events::proto::v1::RescanBlocks;
    use serde_json::json;

    let sn = start_streaming_async(vec!["--allowteststrip"]).await;
    let wallet = DeterministicWallet::from_secret([0x61; 32]);
    let dest = DeterministicWallet::from_secret([0x62; 32])
        .address
        .script_pubkey();
    let sh = scripthash_hex(&dest);
    let rpc = sn.node.rpc_handle();
    let (block, height, stripped, intact) = tokio::task::spawn_blocking(move || {
        let addr = wallet.address.to_string();
        rpc.mine(102, &addr);
        let data = Builder::new()
            .push_opcode(OP_RETURN)
            .push_slice(PushBytesBuf::try_from(vec![0x5a; 9_996]).unwrap())
            .into_script();
        let (s_raw, s_txid) = crate::common::build_signed_p2wpkh_spend_of_coinbases(
            &rpc,
            &[(1, &wallet)],
            &[dest.clone(), data],
            100_000,
        );
        let (i_raw, i_txid) = crate::common::build_signed_p2wpkh_spend_of_coinbases(
            &rpc,
            &[(2, &wallet)],
            &[dest],
            100_000,
        );
        // The helper splits the value across both outputs, so the OP_RETURN
        // burns half the coinbase: allow it.
        let sent = rpc
            .call(
                "sendrawtransaction",
                vec![json!(s_raw), json!(0), json!(50)],
            )
            .unwrap();
        assert!(sent["error"].is_null(), "{sent}");
        rpc.send_raw_tx(&i_raw);
        let block = rpc.mine(1, &addr).remove(0);
        rpc.mine(10, &addr);
        let out = rpc
            .call("stripopreturns", vec![json!(block), json!(4096)])
            .unwrap();
        assert_eq!(out["result"]["outcome"], "stripped", "{out}");
        let height = rpc.call("getblockheader", vec![json!(block)]).unwrap()["result"]["height"]
            .as_u64()
            .unwrap() as u32;
        (block, height, s_txid, i_txid)
    })
    .await
    .unwrap();

    let mut client = GrpcStreamClient::connect(sn.grpc_port()).await;
    let (tx, mut stream) = client.watch(vec![add_scripts(&[&sh])]).await;
    tx.send(SubscribeControl {
        msg: Some(Control::SetWatchOptions(
            satd_events::proto::v1::SetWatchOptions {
                include_raw_tx: true,
            },
        )),
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    tx.send(SubscribeControl {
        msg: Some(Control::RescanBlocks(RescanBlocks {
            from_height: height,
            to_height: height,
        })),
    })
    .await
    .unwrap();

    let (mut seen_stripped, mut seen_intact) = (false, false);
    loop {
        let ev = next_event_matching(&mut stream, 30, |b| {
            matches!(
                b,
                Body::ScriptMatched(_) | Body::RescanComplete(_) | Body::RescanResult(_)
            )
        })
        .await;
        match ev.body.unwrap() {
            Body::ScriptMatched(s)
                if hex::encode(&s.txid) == display_to_internal_hex(&stripped) =>
            {
                assert!(s.raw_tx.is_empty(), "no bytes for a stripped tx");
                assert!(s.raw_tx_stripped, "and the flag says why");
                seen_stripped = true;
            }
            Body::ScriptMatched(s) if hex::encode(&s.txid) == display_to_internal_hex(&intact) => {
                let decoded: bitcoin::Transaction =
                    bitcoin::consensus::deserialize(&s.raw_tx).expect("the intact tx's bytes");
                assert_eq!(
                    decoded
                        .compute_txid()
                        .as_raw_hash()
                        .to_byte_array()
                        .to_vec(),
                    s.txid
                );
                assert!(!s.raw_tx_stripped);
                seen_intact = true;
            }
            Body::ScriptMatched(s) => panic!("unexpected match in block {block}: {s:?}"),
            Body::RescanComplete(_) => break,
            Body::RescanResult(r) => {
                use satd_events::proto::v1::rescan_result::Outcome;
                assert!(
                    matches!(r.outcome, Some(Outcome::Accepted(_))),
                    "rescan refused: {r:?}"
                );
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
    assert!(seen_stripped && seen_intact, "both transactions matched");
}
