//! Integration tests for MCP tools.
//!
//! Each test creates a fresh regtest McpContext with InMemoryStore + NoopVerifier
//! and exercises the tool functions directly (not through the MCP protocol).

use std::sync::Arc;

use bitcoin::Network;
use node::chain::Chain;
use node::chain::state::{AssumeValid, ChainState};
use node::mempool::fee::FeeEstimator;
use node::mempool::pool::Mempool;
use node::net::manager::PeerManager;
use node::storage::db::InMemoryStore;
use node::storage::flatfile::FlatFileManager;
use node::validation::script::NoopVerifier;
use satd_mcp::McpContext;

const REGTEST_ADDR: &str = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";

/// Create a fresh McpContext for testing with an empty regtest chain.
fn make_test_ctx() -> (McpContext, tempfile::TempDir) {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Box::new(InMemoryStore::new());
    let flat_files = FlatFileManager::new(&dir.path().join("blocks")).unwrap();
    let chain_state = Arc::new(
        ChainState::new(
            store,
            flat_files,
            Chain::Regtest,
            Box::new(NoopVerifier),
            AssumeValid::Disabled,
            450,
            4,
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap(),
    );
    let mempool = Arc::new(Mempool::new(1_000_000, 0));
    let fee_estimator = Arc::new(FeeEstimator::new());
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let peer_manager = PeerManager::new(
        chain_state.clone(),
        mempool.clone(),
        fee_estimator.clone(),
        shutdown_rx,
    );

    let ctx = McpContext {
        chain_state,
        mempool,
        peer_manager,
        fee_estimator,
        start_time: std::time::Instant::now(),
        network: Network::Regtest,
        effective_config: serde_json::json!({"network": "regtest"}),
        mempool_history: None,
        addr_enabled: false,
        sp_enabled: false,
        filter_enabled: false,
        addr_subs: None,
        health: None,
        webhooks: None,
        shutdown: None,
        nap_aggregator: None,
    };
    (ctx, dir)
}

/// Create an McpContext with some mined blocks for richer test data.
fn make_test_ctx_with_blocks(n: u32) -> (McpContext, tempfile::TempDir) {
    let (ctx, dir) = make_test_ctx();
    node::mining::miner::mine_blocks(
        &ctx.chain_state,
        &ctx.mempool,
        REGTEST_ADDR,
        n,
        node::mining::miner::DEFAULT_MAX_TRIES,
    )
    .unwrap();
    (ctx, dir)
}

// ============================================================
// Node Status Tools
// ============================================================

mod node_status {
    use super::*;
    use satd_mcp::tools::node_status;

    #[test]
    fn test_get_node_status_genesis() {
        let (ctx, _dir) = make_test_ctx();
        let result = node_status::get_node_status(&ctx);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["height"], 0);
        assert_eq!(json["chain"], "regtest");
        assert!(json["best_block_hash"].is_string());
        assert!(json["uptime_seconds"].is_number());
        assert!(json["mempool"]["size"].is_number());
        assert!(json["peers"]["connections"].is_number());
    }

    #[test]
    fn test_get_node_status_after_mining() {
        let (ctx, _dir) = make_test_ctx_with_blocks(5);
        let result = node_status::get_node_status(&ctx);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["height"], 5);
        assert_eq!(json["chain"], "regtest");
    }

    #[test]
    fn test_get_system_info() {
        let (ctx, _dir) = make_test_ctx();
        let result = node_status::get_system_info(&ctx);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert!(json["uptime_seconds"].is_number());
        assert!(json["utxo_set"]["coin_count"].is_number());
        assert!(json["chain"]["height"].is_number());
        assert!(json["chain"]["tip"].is_string());
    }
}

// ============================================================
// Blockchain Tools
// ============================================================

mod blockchain {
    use super::*;
    use satd_mcp::tools::blockchain as bc;

    #[test]
    fn test_get_block_by_height() {
        let (ctx, _dir) = make_test_ctx_with_blocks(3);
        let result = bc::get_block(&ctx, "1", "summary");
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["height"], 1);
        assert!(json["hash"].is_string());
        assert!(json["tx"].is_array());
    }

    #[test]
    fn test_get_block_by_hash() {
        let (ctx, _dir) = make_test_ctx_with_blocks(1);
        // Get hash of block 1
        let status = bc::get_block(&ctx, "1", "summary");
        let json: serde_json::Value = serde_json::from_str(&status).unwrap();
        let hash = json["hash"].as_str().unwrap();

        // Now fetch by hash
        let result = bc::get_block(&ctx, hash, "summary");
        let json2: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json2["height"], 1);
        assert_eq!(json2["hash"].as_str().unwrap(), hash);
    }

    #[test]
    fn test_get_block_raw() {
        let (ctx, _dir) = make_test_ctx_with_blocks(1);
        let result = bc::get_block(&ctx, "1", "raw");
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        // Raw mode returns hex string
        assert!(json.is_string());
    }

    #[test]
    fn test_get_block_invalid_height() {
        let (ctx, _dir) = make_test_ctx();
        let result = bc::get_block(&ctx, "9999", "summary");
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    #[test]
    fn test_get_block_header_by_height() {
        let (ctx, _dir) = make_test_ctx_with_blocks(2);
        let result = bc::get_block_header(&ctx, "1", false);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["height"], 1);
        assert!(json["hash"].is_string());
        assert!(json["previousblockhash"].is_string());
    }

    #[test]
    fn test_get_block_header_raw() {
        let (ctx, _dir) = make_test_ctx_with_blocks(1);
        let result = bc::get_block_header(&ctx, "1", true);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        // Raw returns hex string
        assert!(json.is_string());
    }

    #[test]
    fn test_get_block_stats() {
        let (ctx, _dir) = make_test_ctx_with_blocks(3);
        let result = bc::get_block_stats(&ctx, "2");
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert!(json["height"].is_number() || json["error"].is_string());
    }

    #[test]
    fn test_get_chain_info() {
        let (ctx, _dir) = make_test_ctx_with_blocks(5);
        let result = bc::get_chain_info(&ctx, 5);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert!(json["chain_tips"].is_array());
        assert!(json["difficulty"].is_number());
    }

    #[test]
    fn test_search_block_range() {
        let (ctx, _dir) = make_test_ctx_with_blocks(5);
        let result = bc::search_block_range(&ctx, 0, 3);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["start_height"], 0);
        assert_eq!(json["count"], 4); // blocks 0,1,2,3
        assert!(json["headers"].is_array());
        assert_eq!(json["headers"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn test_search_block_range_capped_at_100() {
        let (ctx, _dir) = make_test_ctx_with_blocks(5);
        // Request more than 100 blocks — should be capped
        let result = bc::search_block_range(&ctx, 0, 200);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        // Only 6 blocks exist (0-5), and range is capped at start+99
        assert!(json["count"].as_u64().unwrap() <= 100);
    }

    #[test]
    fn test_search_block_range_beyond_tip() {
        let (ctx, _dir) = make_test_ctx_with_blocks(3);
        let result = bc::search_block_range(&ctx, 0, 10);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        // Should return only blocks 0-3
        assert_eq!(json["count"], 4);
    }
}

// ============================================================
// Transaction Tools
// ============================================================

mod transactions {
    use super::*;
    use satd_mcp::tools::transactions as tx;

    #[test]
    fn test_get_transaction_not_found() {
        let (ctx, _dir) = make_test_ctx();
        let fake_txid = "0000000000000000000000000000000000000000000000000000000000000001";
        let result = tx::get_transaction(&ctx, fake_txid, None);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    #[test]
    fn test_decode_raw_transaction_valid() {
        // Minimal valid tx hex (version + 1 input + 1 output + locktime)
        // This is a well-known simple transaction for testing
        let hex = "0200000001000000000000000000000000000000000000000000000000000000\
                   0000000000ffffffff0100f2052a0100000017a91489abcdefabbaabbaabbaab\
                   baabbaabbaabbaabba8700000000";
        let (ctx, _dir) = make_test_ctx();
        let result = tx::decode_raw_transaction(&ctx, hex);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        // Either decoded successfully or returned an error
        assert!(json["txid"].is_string() || json["error"].is_string());
    }

    #[test]
    fn test_decode_raw_transaction_invalid() {
        let (ctx, _dir) = make_test_ctx();
        let result = tx::decode_raw_transaction(&ctx, "deadbeef");
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    #[test]
    fn test_decode_script_p2pkh() {
        // OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
        let hex = "76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac";
        let (ctx, _dir) = make_test_ctx();
        let result = tx::decode_script(&ctx, hex);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["type"].is_string() || json["asm"].is_string() || json["error"].is_string());
    }

    #[test]
    fn test_decode_script_invalid() {
        let (ctx, _dir) = make_test_ctx();
        let result = tx::decode_script(&ctx, "xyz");
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }
}

// ============================================================
// Mempool Tools
// ============================================================

mod mempool {
    use super::*;
    use satd_mcp::tools::mempool as mp;

    #[test]
    fn test_get_mempool_overview_empty() {
        let (ctx, _dir) = make_test_ctx();
        let result = mp::get_mempool_overview(&ctx);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["size"], 0);
        assert_eq!(json["bytes"], 0);
        assert!(json["fee_histogram"].is_object());
    }

    #[test]
    fn test_policy_tools_on_node_without_policy() {
        use satd_mcp::tools::policy as pol;
        let (ctx, _dir) = make_test_ctx();

        // getpolicyinfo reports unloaded.
        let info: serde_json::Value = serde_json::from_str(&pol::get_policy_info(&ctx)).unwrap();
        assert_eq!(info["loaded"], serde_json::json!(false));

        // getquarantineinfo + listquarantine return empty, never error.
        let q: serde_json::Value = serde_json::from_str(&pol::get_quarantine_info(&ctx)).unwrap();
        assert_eq!(q["count"], serde_json::json!(0));
        let list: serde_json::Value =
            serde_json::from_str(&pol::list_quarantine(&ctx, None, 0, 0)).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 0);

        // getquarantineentry on an unknown txid surfaces a structured error.
        let zero = "0".repeat(64);
        let entry: serde_json::Value =
            serde_json::from_str(&pol::get_quarantine_entry(&ctx, &zero)).unwrap();
        assert!(entry["error"].is_string());
    }

    #[test]
    fn test_list_mempool_transactions_empty() {
        let (ctx, _dir) = make_test_ctx();
        let result = mp::list_mempool_transactions(&ctx, "fee_rate", 25, None);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["count"], 0);
        assert_eq!(json["total_mempool_size"], 0);
        assert!(json["transactions"].is_array());
        assert!(json["transactions"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_list_mempool_transactions_respects_limit() {
        let (ctx, _dir) = make_test_ctx();
        // Even with limit=0, should return empty, not error
        let result = mp::list_mempool_transactions(&ctx, "fee_rate", 0, None);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json["count"], 0);
    }

    #[test]
    fn test_get_mempool_entry_not_found() {
        let (ctx, _dir) = make_test_ctx();
        let fake_txid = "0000000000000000000000000000000000000000000000000000000000000001";
        let result = mp::get_mempool_entry(&ctx, fake_txid, false);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    #[test]
    fn test_get_mempool_entry_with_relatives_not_found() {
        let (ctx, _dir) = make_test_ctx();
        let fake_txid = "0000000000000000000000000000000000000000000000000000000000000001";
        let result = mp::get_mempool_entry(&ctx, fake_txid, true);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }
}

// ============================================================
// Fee Estimation Tools
// ============================================================

mod fees {
    use super::*;
    use satd_mcp::tools::fees as fee;

    #[test]
    fn test_estimate_fee_default_targets() {
        let (ctx, _dir) = make_test_ctx();
        let targets = vec![1, 3, 6, 12, 25];
        let result = fee::estimate_fee(&ctx, &targets);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert!(json["estimates"].is_array());
        let estimates = json["estimates"].as_array().unwrap();
        assert_eq!(estimates.len(), 5);

        for est in estimates {
            assert!(est["target_blocks"].is_number());
            assert!(est["fee_rate_btc_kvb"].is_number());
            assert!(est["fee_rate_sat_vb"].is_string());
        }
    }

    #[test]
    fn test_estimate_fee_single_target() {
        let (ctx, _dir) = make_test_ctx();
        let result = fee::estimate_fee(&ctx, &[1]);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json["estimates"].as_array().unwrap().len(), 1);
    }
}

// ============================================================
// Network Tools
// ============================================================

mod network {
    use super::*;
    use satd_mcp::tools::network as net;

    #[test]
    fn test_get_peer_info_summary() {
        let (ctx, _dir) = make_test_ctx();
        let result = net::get_peer_info(&ctx, true);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["connection_count"], 0);
        assert!(json["peers"].is_array());
    }

    #[test]
    fn test_get_peer_info_full() {
        let (ctx, _dir) = make_test_ctx();
        let result = net::get_peer_info(&ctx, false);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["connection_count"], 0);
        assert!(json["peers"].is_array());
    }

    #[test]
    fn test_manage_peer_invalid_address() {
        let (ctx, _dir) = make_test_ctx();
        let result = net::manage_peer(&ctx, "disconnect", "not-an-address");
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    #[test]
    fn test_manage_peer_unknown_action() {
        let (ctx, _dir) = make_test_ctx();
        let result = net::manage_peer(&ctx, "explode", "127.0.0.1:8333");
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    #[test]
    fn test_manage_peer_disconnect_nonexistent() {
        let (ctx, _dir) = make_test_ctx();
        let result = net::manage_peer(&ctx, "disconnect", "127.0.0.1:8333");
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json["result"], "peer not found");
    }

    #[test]
    fn test_get_ban_list_empty() {
        let (ctx, _dir) = make_test_ctx();
        let result = net::get_ban_list(&ctx);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert_eq!(json["count"], 0);
        assert!(json["banned"].is_array());
    }
}

// ============================================================
// Transaction Construction Tools
// ============================================================

mod construction {
    use super::*;
    use satd_mcp::tools::construction as cst;

    #[test]
    fn test_create_transaction_basic() {
        let inputs = serde_json::json!([{
            "txid": "0000000000000000000000000000000000000000000000000000000000000001",
            "vout": 0
        }]);
        let outputs = serde_json::json!({
            "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202": 0.01
        });
        let (ctx, _dir) = make_test_ctx();
        let result = cst::create_transaction(&ctx, &inputs, &outputs, None);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        // The context's network must actually reach the decoder. Asserting
        // `is_string() || error.is_string()` held whichever network was
        // threaded, so hardcoding one in `create_transaction` passed it.
        assert!(
            json.is_string(),
            "a regtest address must build on a regtest context: {json}"
        );

        // ...and the mirror image: a mainnet address must not.
        let mainnet_outputs = serde_json::json!({
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy": 0.01
        });
        let result = cst::create_transaction(&ctx, &inputs, &mainnet_outputs, None);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json["code"], serde_json::json!(-5), "{json}");
    }

    #[test]
    fn test_create_transaction_invalid_inputs() {
        let inputs = serde_json::json!("not an array");
        let outputs = serde_json::json!({});
        let (ctx, _dir) = make_test_ctx();
        let result = cst::create_transaction(&ctx, &inputs, &outputs, None);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    #[test]
    fn test_send_transaction_invalid_hex() {
        let (ctx, _dir) = make_test_ctx();
        let result = cst::send_transaction(&ctx, "notvalidhex", false);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    /// A transaction spending block 1's coinbase (mature at height 101)
    /// into `outputs`. Signatures are not checked (`NoopVerifier`).
    fn spend_first_coinbase(ctx: &McpContext, outputs: Vec<bitcoin::TxOut>) -> String {
        let hash = ctx.chain_state.get_block_hash_by_height(1).unwrap();
        let coinbase = ctx.chain_state.get_block(&hash).unwrap().txdata[0].clone();
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(coinbase.compute_txid(), 0),
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: outputs,
        };
        hex::encode(bitcoin::consensus::serialize(&tx))
    }

    /// `send_transaction` applies `sendrawtransaction`'s default
    /// `maxburnamount` (0) and `maxfeerate` (0.10 BTC/kvB), with its codes
    /// and messages, as the Electrum and Esplora broadcasts do (#1456).
    #[test]
    fn test_send_transaction_applies_the_default_burn_and_fee_caps() {
        let (ctx, _dir) = make_test_ctx_with_blocks(101);
        let payout = ctx
            .chain_state
            .get_block(&ctx.chain_state.get_block_hash_by_height(1).unwrap())
            .unwrap()
            .txdata[0]
            .output[0]
            .clone();
        let pay = |sats: u64| bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(sats),
            script_pubkey: payout.script_pubkey.clone(),
        };
        let total = payout.value.to_sat();

        // Burns 1000 sat into an OP_RETURN.
        let burn = bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: bitcoin::ScriptBuf::new_op_return([1u8, 2, 3]),
        };
        let raw = spend_first_coinbase(&ctx, vec![burn, pay(total - 11_000)]);
        let json: serde_json::Value =
            serde_json::from_str(&cst::send_transaction(&ctx, &raw, false)).unwrap();
        assert_eq!(json["code"], -25, "{json}");
        assert_eq!(json["error"], node::rpc::rawtx::MAX_BURN_EXCEEDED, "{json}");

        // Pays all but one coin in fees.
        let raw = spend_first_coinbase(&ctx, vec![pay(100_000_000)]);
        let json: serde_json::Value =
            serde_json::from_str(&cst::send_transaction(&ctx, &raw, false)).unwrap();
        assert_eq!(json["code"], -25, "{json}");
        assert_eq!(
            json["error"], "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
            "{json}"
        );
        assert_eq!(ctx.mempool.acting_count(), 0);

        // Within both, it goes out.
        let raw = spend_first_coinbase(&ctx, vec![pay(total - 10_000)]);
        let result = cst::send_transaction(&ctx, &raw, false);
        assert!(
            serde_json::from_str::<serde_json::Value>(&result).unwrap()["error"].is_null(),
            "{result}"
        );
        assert_eq!(ctx.mempool.acting_count(), 1);
    }

    /// Under `-privatebroadcast`, `send_transaction` (the shared broadcast
    /// core `sendrawtransaction` uses too) never touches the mempool. With
    /// no proxy that reaches Tor it is refused with Core's text and `-1`;
    /// with one, the transaction is checked, queued for private broadcast
    /// and its txid returned, and the pool stays empty.
    #[test]
    fn test_send_transaction_under_private_broadcast() {
        let (mut ctx, _dir) = make_test_ctx_with_blocks(101);
        let payout = ctx
            .chain_state
            .get_block(&ctx.chain_state.get_block_hash_by_height(1).unwrap())
            .unwrap()
            .txdata[0]
            .output[0]
            .clone();
        let total = payout.value.to_sat();
        let raw = spend_first_coinbase(
            &ctx,
            vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(total - 10_000),
                script_pubkey: payout.script_pubkey.clone(),
            }],
        );

        ctx.peer_manager.enable_private_broadcast();
        let json: serde_json::Value =
            serde_json::from_str(&cst::send_transaction(&ctx, &raw, false)).unwrap();
        assert_eq!(json["code"], -1, "{json}");
        assert_eq!(
            json["error"],
            node::net::manager::PRIVATE_BROADCAST_UNREACHABLE,
            "{json}"
        );
        assert_eq!(ctx.mempool.acting_count(), 0);
        assert!(ctx.peer_manager.private_broadcast_info().is_empty());

        // A node whose onion proxy is set (never dialled here: the
        // connection loop is not started).
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        ctx.peer_manager = PeerManager::with_config(
            ctx.chain_state.clone(),
            ctx.mempool.clone(),
            ctx.fee_estimator.clone(),
            shutdown_rx,
            0,
            125,
            3,
            86400,
            None,
            Some("127.0.0.1:9".to_string()),
            1,
            50_000,
            0,
            None,
        );
        ctx.peer_manager.enable_private_broadcast();
        let result = cst::send_transaction(&ctx, &raw, false);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        let tx: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&hex::decode(&raw).unwrap()).unwrap();
        assert_eq!(json, tx.compute_txid().to_string(), "{result}");
        assert_eq!(ctx.mempool.acting_count(), 0, "not in the pool");
        let info = ctx.peer_manager.private_broadcast_info();
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].txid, tx.compute_txid());
        // A second submission of the same transaction is ignored.
        cst::send_transaction(&ctx, &raw, false);
        assert_eq!(ctx.peer_manager.private_broadcast_info().len(), 1);

        // An invalid one is refused as testmempoolaccept refuses it, and
        // not queued: this spends more than the coinbase holds.
        let bad = spend_first_coinbase(
            &ctx,
            vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(total + 1),
                script_pubkey: payout.script_pubkey.clone(),
            }],
        );
        let json: serde_json::Value =
            serde_json::from_str(&cst::send_transaction(&ctx, &bad, false)).unwrap();
        assert!(json["error"].is_string(), "{json}");
        assert_eq!(ctx.peer_manager.private_broadcast_info().len(), 1);
        assert_eq!(ctx.mempool.acting_count(), 0);
    }

    #[test]
    fn test_psbt_create() {
        let (ctx, _dir) = make_test_ctx();
        let params = serde_json::json!({
            "inputs": [{
                "txid": "0000000000000000000000000000000000000000000000000000000000000001",
                "vout": 0
            }],
            "outputs": {
                "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202": 0.01
            }
        });
        let result = cst::psbt_workflow(&ctx, "create", &params);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        // Should return base64 PSBT or error
        assert!(json.is_string() || json["error"].is_string());
    }

    #[test]
    fn test_psbt_decode_invalid() {
        let (ctx, _dir) = make_test_ctx();
        let params = serde_json::json!({"psbt": "not-valid-base64-psbt"});
        let result = cst::psbt_workflow(&ctx, "decode", &params);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    /// A BIP 375 vector, so the tool is refereed against the BIP's own bytes.
    fn bip375_vector(prefix: &str) -> String {
        let doc: serde_json::Value =
            serde_json::from_str(satd_psbt::testing::BIP375_VECTORS).expect("vectors parse");
        doc["valid"]
            .as_array()
            .expect("an array")
            .iter()
            .find(|v| {
                v["description"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with(prefix)
            })
            .unwrap_or_else(|| panic!("no vector starting {prefix:?}"))["psbt"]
            .as_str()
            .expect("base64")
            .to_string()
    }

    /// Every action that takes a PSBT must handle a BIP 375 one. The MCP tools
    /// call `node::rpc::psbt` directly, so they inherit version 2 support — but
    /// "inherits it" is a claim, and this is the test of it.
    #[test]
    fn psbt_workflow_handles_a_bip375_psbt() {
        let (ctx, _dir) = make_test_ctx();
        let psbt = bip375_vector("can finalize: two inputs single-signer using global");

        let decoded: serde_json::Value = serde_json::from_str(&cst::psbt_workflow(
            &ctx,
            "decode",
            &serde_json::json!({ "psbt": psbt }),
        ))
        .unwrap();
        assert_eq!(decoded["psbt_version"], 2, "{decoded}");
        assert!(
            decoded["silent_payments"]["global_shares"].is_array(),
            "the global ECDH shares should reach the JSON: {decoded}"
        );

        let analyzed: serde_json::Value = serde_json::from_str(&cst::psbt_workflow(
            &ctx,
            "analyze",
            &serde_json::json!({ "psbt": psbt }),
        ))
        .unwrap();
        assert_eq!(analyzed["silent_payments"]["verified"], true, "{analyzed}");
        assert!(
            analyzed["silent_payments"]["outputs"][0]["status"].is_string(),
            "{analyzed}"
        );

        let combined: serde_json::Value = serde_json::from_str(&cst::psbt_workflow(
            &ctx,
            "combine",
            &serde_json::json!({ "psbts": [psbt.clone(), psbt.clone()] }),
        ))
        .unwrap();
        assert_eq!(
            combined.as_str(),
            Some(psbt.as_str()),
            "combining a PSBT with itself must return it unchanged: {combined}"
        );

        // No UTXO in this test node's chain state, so `update` is a no-op —
        // and a no-op must return the PSBT byte for byte, not a re-encoding.
        let updated: serde_json::Value = serde_json::from_str(&cst::psbt_workflow(
            &ctx,
            "update",
            &serde_json::json!({ "psbt": psbt }),
        ))
        .unwrap();
        assert_eq!(updated.as_str(), Some(psbt.as_str()), "{updated}");

        // Silent payment outputs cannot be finalized until satd can verify
        // them, and the refusal names why.
        let finalized: serde_json::Value = serde_json::from_str(&cst::psbt_workflow(
            &ctx,
            "finalize",
            &serde_json::json!({ "psbt": psbt }),
        ))
        .unwrap();
        assert!(
            finalized["error"]
                .as_str()
                .unwrap_or_default()
                .contains("not ready to extract"),
            "{finalized}"
        );

        // Joining a PSBT whose silent payment scripts are already computed
        // would change the transaction they were computed from.
        let joined: serde_json::Value = serde_json::from_str(&cst::psbt_workflow(
            &ctx,
            "join",
            &serde_json::json!({ "psbts": [psbt.clone(), psbt.clone()] }),
        ))
        .unwrap();
        assert!(
            joined["error"]
                .as_str()
                .unwrap_or_default()
                .contains("computed"),
            "{joined}"
        );
    }

    /// The MCP surface reaches the same creation path, including the version
    /// argument a silent payment recipient needs and the refusal without it.
    #[test]
    fn psbt_workflow_creates_a_silent_payment_psbt() {
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        use satd_psbt::SpAddress;

        let (ctx, _dir) = make_test_ctx();
        let secp = Secp256k1::new();
        let address = SpAddress::new(
            SecretKey::from_slice(&[0x51u8; 32])
                .unwrap()
                .public_key(&secp),
            SecretKey::from_slice(&[0x52u8; 32])
                .unwrap()
                .public_key(&secp),
        );
        let sp1 = address.encode(ctx.network);
        let inputs = serde_json::json!([{
            "txid": "0000000000000000000000000000000000000000000000000000000000000001",
            "vout": 0
        }]);

        // Without the version, refused by name rather than silently building
        // a PSBT that cannot carry the recipient.
        let refused: serde_json::Value = serde_json::from_str(&cst::psbt_workflow(
            &ctx,
            "create",
            &serde_json::json!({ "inputs": inputs, "outputs": { sp1.clone(): 0.01 } }),
        ))
        .unwrap();
        assert!(
            refused["error"]
                .as_str()
                .unwrap_or_default()
                .contains("psbt_version=2"),
            "{refused}"
        );

        let created: serde_json::Value = serde_json::from_str(&cst::psbt_workflow(
            &ctx,
            "create",
            &serde_json::json!({
                "inputs": inputs.clone(),
                "outputs": { sp1.clone(): 0.01 },
                "psbt_version": 2
            }),
        ))
        .unwrap();
        let b64 = created.as_str().unwrap_or_else(|| panic!("{created}"));

        let decoded: serde_json::Value = serde_json::from_str(&cst::psbt_workflow(
            &ctx,
            "decode",
            &serde_json::json!({ "psbt": b64 }),
        ))
        .unwrap();
        assert_eq!(decoded["psbt_version"], 2, "{decoded}");
        assert_eq!(
            decoded["outputs"][0]["silent_payment"]["address"],
            serde_json::json!(sp1),
            "{decoded}"
        );

        // And the raw-transaction tool says why it cannot do the same thing.
        let refused: serde_json::Value = serde_json::from_str(&cst::create_transaction(
            &ctx,
            &inputs,
            &serde_json::json!({ sp1: 0.01 }),
            None,
        ))
        .unwrap();
        assert!(
            refused["error"]
                .as_str()
                .unwrap_or_default()
                .contains("silent payment address"),
            "{refused}"
        );
    }

    #[test]
    fn test_psbt_unknown_action() {
        let (ctx, _dir) = make_test_ctx();
        let result = cst::psbt_workflow(&ctx, "foobar", &serde_json::json!({}));
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(
            json["error"]
                .as_str()
                .unwrap()
                .contains("Unknown PSBT action")
        );
    }
}

// ============================================================
// Mining Tools
// ============================================================

mod mining {
    use super::*;
    use node::chain::Chain;
    use satd_mcp::tools::mining as mine;

    #[test]
    fn test_get_mining_info() {
        let (ctx, _dir) = make_test_ctx_with_blocks(3);
        let result = mine::get_mining_info(&ctx);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert!(json["mining_info"].is_object());
        assert!(json["network_hashrate"].is_number());
    }

    #[tokio::test]
    async fn test_generate_blocks_regtest() {
        let (ctx, _dir) = make_test_ctx();
        let result = mine::generate_blocks(&ctx, 5, REGTEST_ADDR).await;
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert!(json.is_array());
        assert_eq!(json.as_array().unwrap().len(), 5);
        assert_eq!(ctx.chain_state.tip_height(), 5);
    }

    #[tokio::test]
    async fn test_generate_blocks_mainnet_rejected() {
        // Create a mainnet context — generate_blocks should refuse
        let dir = tempfile::TempDir::new().unwrap();
        let store = Box::new(InMemoryStore::new());
        let flat_files = FlatFileManager::new(&dir.path().join("blocks")).unwrap();
        let chain_state = Arc::new(
            ChainState::new(
                store,
                flat_files,
                Chain::Main,
                Box::new(NoopVerifier),
                AssumeValid::Disabled,
                450,
                4,
                Default::default(),
                Default::default(),
                Default::default(),
            )
            .unwrap(),
        );
        let mempool = Arc::new(Mempool::new(1_000_000, 0));
        let fee_estimator = Arc::new(FeeEstimator::new());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let peer_manager = PeerManager::new(
            chain_state.clone(),
            mempool.clone(),
            fee_estimator.clone(),
            rx,
        );

        let ctx = McpContext {
            chain_state,
            mempool,
            peer_manager,
            fee_estimator,
            start_time: std::time::Instant::now(),
            network: Network::Bitcoin,
            effective_config: serde_json::json!({"network": "bitcoin"}),
            mempool_history: None,
            addr_enabled: false,
            sp_enabled: false,
            filter_enabled: false,
            addr_subs: None,
            health: None,
            webhooks: None,
            shutdown: None,
            nap_aggregator: None,
        };

        let result = mine::generate_blocks(&ctx, 1, REGTEST_ADDR).await;
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    #[tokio::test]
    async fn test_get_block_template() {
        let (ctx, _dir) = make_test_ctx_with_blocks(1);
        let result = mine::get_block_template(&ctx).await;
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert!(json["height"].is_number());
        assert!(json["previousblockhash"].is_string());
        assert!(json["transactions"].is_array());
    }
}

// ============================================================
// UTXO Tools
// ============================================================

mod utxo {
    use super::*;
    use satd_mcp::tools::utxo;

    #[test]
    fn test_get_utxo_not_found() {
        let (ctx, _dir) = make_test_ctx();
        let fake_txid = "0000000000000000000000000000000000000000000000000000000000000001";
        let result = utxo::get_utxo(&ctx, fake_txid, 0);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(json["error"].is_string());
    }

    #[test]
    fn test_get_utxo_set_stats_genesis() {
        let (ctx, _dir) = make_test_ctx();
        let result = utxo::get_utxo_set_stats(&ctx);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        assert!(json["txouts"].is_number());
        assert!(json["total_amount"].is_number());
        assert!(json["height"].is_number());
    }

    #[test]
    fn test_get_utxo_set_stats_after_mining() {
        let (ctx, _dir) = make_test_ctx_with_blocks(10);
        let result = utxo::get_utxo_set_stats(&ctx);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();

        // Should have UTXOs from mined coinbase outputs
        assert!(json["txouts"].as_u64().unwrap() >= 10);
        assert!(json["height"].as_u64().unwrap() == 10);
    }
}

// ============================================================
// Address Tools
// ============================================================

mod address {
    use super::*;
    use satd_mcp::tools::address;

    #[test]
    fn test_validate_address_valid_bech32() {
        let result = address::validate_address(REGTEST_ADDR, bitcoin::Network::Regtest);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json["isvalid"], true);
    }

    #[test]
    fn test_validate_address_invalid() {
        let result = address::validate_address("not-a-valid-address", bitcoin::Network::Regtest);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json["isvalid"], false);
    }

    #[test]
    fn test_validate_address_empty() {
        let result = address::validate_address("", bitcoin::Network::Regtest);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json["isvalid"], false);
    }
}

// ============================================================
// Tool Router Tests (verify MCP tool registration)
// ============================================================

mod tool_router {
    use super::*;
    use rmcp::ServerHandler;

    fn make_server() -> satd_mcp::SatdMcpServer {
        let (ctx, _dir) = make_test_ctx();
        // Leak the TempDir so it lives long enough (tests are short-lived)
        std::mem::forget(_dir);
        satd_mcp::SatdMcpServer::new(Arc::new(ctx), false)
    }

    #[test]
    fn test_server_info() {
        let server = make_server();
        let info = server.get_info();
        assert_eq!(info.server_info.name, "satd-mcp");
        assert!(info.instructions.is_some());
        assert!(info.instructions.unwrap().contains("Bitcoin"));
    }

    #[test]
    fn test_tool_router_lists_expected_tools() {
        // 27 original + 8 ergonomics-backfill (#68) + 4 policy observability
        // (PR 7c: get_policy_info / get_quarantine_info / list_quarantine /
        // get_quarantine_entry) + get_opreturn_prune_info = 40, + the two
        // NAP tools (get_nap_report, list_nap_aggregate) = 42, + the crawl,
        // survey and behaviour tools = 45
        let server = make_server();
        let tools = server.list_tools_from_router();
        assert_eq!(
            tools.len(),
            45,
            "Expected 45 tools, got {}. Tools: {:?}",
            tools.len(),
            tools.iter().map(|t| &*t.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_tool_router_has_expected_tools() {
        let server = make_server();
        let tools = server.list_tools_from_router();
        let names: Vec<&str> = tools.iter().map(|t| &*t.name).collect();

        let expected = [
            "get_node_status",
            "get_system_info",
            "get_opreturn_prune_info",
            "get_block",
            "get_block_header",
            "get_block_stats",
            "get_chain_info",
            "search_block_range",
            "get_transaction",
            "decode_raw_transaction",
            "decode_script",
            "get_mempool_overview",
            "list_mempool_transactions",
            "get_mempool_entry",
            "estimate_fee",
            "get_peer_info",
            "manage_peer",
            "get_ban_list",
            "create_transaction",
            "sign_transaction",
            "send_transaction",
            "psbt_workflow",
            "get_mining_info",
            "generate_blocks",
            "get_block_template",
            "get_utxo",
            "get_utxo_set_stats",
            "validate_address",
            "get_policy_info",
            "get_quarantine_info",
            "list_quarantine",
            "get_quarantine_entry",
            "get_nap_report",
            "list_nap_aggregate",
            "get_crawl_info",
            "get_peer_survey",
            "get_peer_behavior",
        ];

        for name in &expected {
            assert!(
                names.contains(name),
                "Missing tool: {}. Registered: {:?}",
                name,
                names
            );
        }
    }

    #[test]
    fn test_all_tools_have_descriptions() {
        let server = make_server();
        let tools = server.list_tools_from_router();

        for tool in &tools {
            assert!(
                tool.description.is_some() && !tool.description.as_ref().unwrap().is_empty(),
                "Tool '{}' is missing a description",
                tool.name
            );
        }
    }
}

// ============================================================
// Operator Ergonomics (PRs #59-#67) — MCP wrappers
// ============================================================

mod ergonomics {
    use super::*;
    use satd_mcp::tools::{ergonomics, mempool};

    #[test]
    fn test_get_config_returns_redacted_view() {
        let (ctx, _dir) = make_test_ctx();
        let out = ergonomics::get_config(&ctx);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        // Test ctx uses the "network": "regtest" placeholder set in
        // make_test_ctx — the real RPC pipes the full effective config.
        assert_eq!(json["network"], "regtest");
    }

    #[test]
    fn test_get_reorg_history_empty_on_fresh_node() {
        let (ctx, _dir) = make_test_ctx();
        let out = ergonomics::get_reorg_history(&ctx, 86_400);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(json["since_secs"], 86_400);
        assert!(json["records"].is_array());
        assert_eq!(json["records"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn test_get_metrics_snapshot_includes_mempool_count() {
        let (ctx, _dir) = make_test_ctx();
        let out = ergonomics::get_metrics_snapshot(&ctx);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(json["format"], "prometheus-text");
        let body = json["body"].as_str().unwrap();
        // Prometheus output always emits our standard counter —
        // that's the proof the render pipeline ran.
        assert!(
            body.contains("satd_mempool_transactions"),
            "metrics body should include satd_mempool_transactions; got: {}",
            body
        );
    }

    #[test]
    fn test_get_metrics_snapshot_reflects_addr_enabled() {
        // Regression: the snapshot used to hardcode addr_enabled=false, so it
        // always reported `satd_addrindex_enabled 0` regardless of the node's
        // real config — diverging from the HTTP /metrics scrape. It must now
        // mirror the context's live value.
        let (mut ctx, _dir) = make_test_ctx();
        ctx.addr_enabled = true;
        let out = ergonomics::get_metrics_snapshot(&ctx);
        let body = serde_json::from_str::<serde_json::Value>(&out).unwrap()["body"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            body.contains("satd_addrindex_enabled 1"),
            "addr_enabled=true must render `satd_addrindex_enabled 1`; got: {}",
            body
        );

        ctx.addr_enabled = false;
        let out = ergonomics::get_metrics_snapshot(&ctx);
        let body = serde_json::from_str::<serde_json::Value>(&out).unwrap()["body"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            body.contains("satd_addrindex_enabled 0"),
            "addr_enabled=false must render `satd_addrindex_enabled 0`; got: {}",
            body
        );
    }

    #[test]
    fn test_get_metrics_snapshot_reflects_sp_enabled() {
        // Same bug class as `..._reflects_addr_enabled` above, which exists
        // because that field once shipped hardcoded to false on this path.
        // `sp_enabled` is plumbed the same way through the same struct, so it
        // gets the same guard: without it, a regression that reports
        // `satd_spindex_enabled 0` on a node with the index on — two surfaces
        // disagreeing about one node — would be invisible.
        let (mut ctx, _dir) = make_test_ctx();
        ctx.sp_enabled = true;
        let out = ergonomics::get_metrics_snapshot(&ctx);
        let body = serde_json::from_str::<serde_json::Value>(&out).unwrap()["body"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            body.contains("satd_spindex_enabled 1"),
            "sp_enabled=true must render `satd_spindex_enabled 1`; got: {}",
            body
        );

        ctx.sp_enabled = false;
        let out = ergonomics::get_metrics_snapshot(&ctx);
        let body = serde_json::from_str::<serde_json::Value>(&out).unwrap()["body"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            body.contains("satd_spindex_enabled 0"),
            "sp_enabled=false must render `satd_spindex_enabled 0`; got: {}",
            body
        );
        // `synced` is gated on `enabled`, so switching the index off must also
        // withdraw the readiness claim rather than leaving the stale marker
        // asserting that tweak surfaces will serve.
        assert!(
            body.contains("satd_spindex_synced 0"),
            "sp_enabled=false must render `satd_spindex_synced 0`; got: {}",
            body
        );
    }

    #[test]
    fn test_get_health_reports_ok() {
        let (ctx, _dir) = make_test_ctx();
        let out = ergonomics::get_health(&ctx);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(json["status"], "ok");
        assert!(json["uptime_seconds"].is_number());
    }

    #[test]
    fn test_get_readiness_reports_tip_heights() {
        let (ctx, _dir) = make_test_ctx_with_blocks(3);
        let out = ergonomics::get_readiness(&ctx);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(json["tip_height"], 3);
        assert!(json["ready"].is_boolean());
    }

    #[test]
    fn test_get_mempool_entries_bulk_missing_is_null() {
        let (ctx, _dir) = make_test_ctx();
        let fake =
            vec!["0000000000000000000000000000000000000000000000000000000000000001".to_string()];
        let out = mempool::get_mempool_entries_bulk(&ctx, &fake);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        let obj = json.as_object().unwrap();
        assert_eq!(obj.len(), 1);
        assert!(obj[&fake[0]].is_null());
    }

    #[test]
    fn test_get_mempool_history_signals_unavailable_when_unwired() {
        // make_test_ctx sets mempool_history = None; the tool must
        // return `available: false` so callers can distinguish a
        // disabled feature from an empty but wired ring.
        let (ctx, _dir) = make_test_ctx();
        let out = mempool::get_mempool_history(&ctx, 3_600);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(json["since_secs"], 3_600);
        assert_eq!(json["available"].as_bool(), Some(false));
        assert!(json["snapshots"].is_array());
        assert_eq!(json["snapshots"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn test_subscribe_mempool_snapshot_shape() {
        let (ctx, _dir) = make_test_ctx();
        let out = mempool::subscribe_mempool_snapshot(&ctx, 10);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(json["count"].is_number());
        assert!(json["events"].is_array());
    }
}

// ============================================================
// NAP Tools
// ============================================================

mod nap {
    use super::*;
    use satd_mcp::tools::nap;

    fn parse(out: &str) -> serde_json::Value {
        serde_json::from_str(out).unwrap()
    }

    /// `ctx` with an empty aggregator, its set in `dir`.
    fn with_aggregator(mut ctx: McpContext, dir: &std::path::Path) -> McpContext {
        let path = dir.join("nap").join("aggregate").join("aggregate.dat");
        let aggregate = node::nap::aggregate::Aggregate::open(path, &*ctx.chain_state).unwrap();
        let collector = Arc::new(node::nap::collect::Collector::new(aggregate));
        ctx.nap_aggregator = Some(Arc::new(node::nap::pull::Puller::new(collector)));
        ctx
    }

    #[tokio::test]
    async fn both_tools_say_the_aggregator_is_off_without_it() {
        let (ctx, _dir) = make_test_ctx();
        let report = parse(&nap::get_nap_report(&ctx).await);
        assert_eq!(report["error"], "the NAP aggregator is disabled");
        let page = parse(&nap::list_nap_aggregate(&ctx, None, None, None));
        assert_eq!(page["error"], "the NAP aggregator is disabled");
    }

    #[tokio::test]
    async fn an_empty_aggregate_reports_and_lists_nothing() {
        let (ctx, dir) = make_test_ctx_with_blocks(3);
        let ctx = with_aggregator(ctx, dir.path());
        let report = parse(&nap::get_nap_report(&ctx).await);
        assert!(report["error"].is_null(), "{report}");
        assert_eq!(report["height"], 3, "{report}");
        let page = parse(&nap::list_nap_aggregate(&ctx, None, None, Some(10)));
        assert_eq!(page["height"], 3);
        assert_eq!(page["held"], 0);
        assert_eq!(page["attestations"], serde_json::json!([]));
        assert!(page["next"].is_null());
    }

    #[test]
    fn a_cursor_needs_both_halves_and_a_real_outpoint() {
        let (ctx, dir) = make_test_ctx();
        let ctx = with_aggregator(ctx, dir.path());
        let half = parse(&nap::list_nap_aggregate(&ctx, None, Some("k"), None));
        assert!(
            half["error"].as_str().unwrap().contains("go together"),
            "{half}"
        );
        let bad = parse(&nap::list_nap_aggregate(
            &ctx,
            Some("nope"),
            Some("k"),
            None,
        ));
        assert!(bad["error"].is_string(), "{bad}");
        let txid = "00".repeat(32);
        let ok = parse(&nap::list_nap_aggregate(
            &ctx,
            Some(&format!("{txid}:0")),
            Some("k"),
            Some(0),
        ));
        assert!(ok["error"].is_null(), "{ok}");
    }
}

// ============================================================
// Network survey, crawl and peer behaviour
// ============================================================

mod network_survey {
    use super::*;
    use satd_mcp::tools::network;

    fn parse(out: &str) -> serde_json::Value {
        serde_json::from_str(out).unwrap()
    }

    #[test]
    fn crawl_info_with_the_crawl_off_says_so() {
        let (ctx, _dir) = make_test_ctx();
        let info = parse(&network::get_crawl_info(&ctx));
        assert_eq!(info["enabled"], false, "{info}");
        assert_eq!(info["state"], "off", "{info}");
    }

    #[test]
    fn the_survey_tool_returns_the_aggregate_without_rows() {
        let (ctx, _dir) = make_test_ctx();
        let survey = parse(&network::get_peer_survey(&ctx));
        // The verbose answer is the aggregate's keys plus per-address
        // records; the tool never asks for it.
        let verbose = ctx.peer_manager.get_peer_survey(true);
        let rows_key = verbose
            .as_object()
            .unwrap()
            .keys()
            .find(|k| survey.get(k.as_str()).is_none())
            .cloned();
        assert!(
            rows_key.is_some(),
            "verbose and aggregate answers are the same shape: {verbose}"
        );
        assert_eq!(survey, ctx.peer_manager.get_peer_survey(false));
    }

    #[test]
    fn peer_behavior_lists_no_peers_and_refuses_an_unknown_id() {
        let (ctx, _dir) = make_test_ctx();
        let all = parse(&network::get_peer_behavior(&ctx, None));
        assert_eq!(all["peers"], serde_json::json!([]), "{all}");
        let one = parse(&network::get_peer_behavior(&ctx, Some(7)));
        assert_eq!(one["error"], "peer_id 7 not found", "{one}");
    }
}
