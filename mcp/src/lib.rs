pub mod context;
pub mod profile;
pub mod tools;

pub use context::McpContext;
pub use profile::McpProfile;

use context::McpContext as Ctx;
use rmcp::handler::server::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::schemars;
use rmcp::{ServerHandler, tool, tool_handler, tool_router};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

/// The MCP server for satd. Holds shared node state and a tool router.
pub struct SatdMcpServer {
    ctx: Arc<Ctx>,
    tool_router: ToolRouter<Self>,
    /// Bearer tokens are required (`-mcpauth`): every request must arrive
    /// tagged with the [`McpProfile`] its token was granted, and one that
    /// is not is refused every tool. Without `-mcpauth` an untagged request
    /// is the loopback operator and gets [`McpProfile::Full`].
    auth_required: bool,
}

// --- Parameter structs for tools that take arguments ---

#[derive(Deserialize, schemars::JsonSchema)]
struct GetBlockParams {
    #[schemars(description = "Block hash (hex) or height (number)")]
    identifier: String,
    #[schemars(
        description = "Output verbosity: 'summary' (header+txids, default), 'full' (decoded txs), 'raw' (hex)"
    )]
    verbosity: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetBlockHeaderParams {
    #[schemars(description = "Block hash (hex) or height (number)")]
    identifier: String,
    #[schemars(description = "Return raw hex instead of JSON (default: false)")]
    raw: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetBlockStatsParams {
    #[schemars(description = "Block hash (hex) or height (number)")]
    identifier: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetChainInfoParams {
    #[schemars(description = "Number of blocks for tx rate calculation window (default: 30)")]
    window: Option<u32>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct SearchBlockRangeParams {
    #[schemars(description = "Starting block height")]
    start_height: u32,
    #[schemars(description = "Ending block height (max 100 block range)")]
    end_height: u32,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetTransactionParams {
    #[schemars(description = "Transaction ID (hex)")]
    txid: String,
    #[schemars(description = "Block hash hint for faster lookup (optional)")]
    blockhash: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct DecodeRawTransactionParams {
    #[schemars(description = "Hex-encoded raw transaction")]
    hex_tx: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct DecodeScriptParams {
    #[schemars(description = "Hex-encoded script")]
    hex_script: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ListMempoolTxParams {
    #[schemars(description = "Sort by: 'fee_rate' (default), 'time', or 'size'")]
    sort_by: Option<String>,
    #[schemars(description = "Maximum entries to return (default: 25, max: 100)")]
    limit: Option<u32>,
    #[schemars(description = "Minimum fee rate filter in sat/vB")]
    min_fee_rate: Option<u64>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetMempoolEntryParams {
    #[schemars(description = "Transaction ID (hex)")]
    txid: String,
    #[schemars(description = "Include ancestor and descendant chains (default: false)")]
    include_relatives: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ListQuarantineParams {
    #[schemars(description = "Filter to a single policy rule name (optional)")]
    rule: Option<String>,
    #[schemars(description = "Maximum entries to return (0 or omitted = no limit)")]
    count: Option<usize>,
    #[schemars(description = "Number of entries to skip for paging (default: 0)")]
    skip: Option<usize>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetQuarantineEntryParams {
    #[schemars(description = "Transaction ID (hex)")]
    txid: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct EstimateFeeParams {
    #[schemars(description = "Confirmation targets in blocks (default: [1, 3, 6, 12, 25])")]
    targets: Option<Vec<u32>>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetPeerInfoParams {
    #[schemars(description = "Compact summary mode (default: true)")]
    summary: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ManagePeerParams {
    #[schemars(description = "Action: 'add', 'disconnect', 'ban', or 'unban'")]
    action: String,
    #[schemars(description = "Peer address (host:port)")]
    address: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct CreateTransactionParams {
    #[schemars(description = "Transaction inputs: [{\"txid\": \"...\", \"vout\": N}]")]
    inputs: Value,
    #[schemars(description = "Transaction outputs: {\"address\": amount_btc, ...}")]
    outputs: Value,
    #[schemars(description = "Transaction locktime (default: 0)")]
    locktime: Option<u32>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct SignTransactionParams {
    #[schemars(description = "Hex-encoded raw transaction to sign")]
    hex_tx: String,
    #[schemars(description = "Array of private keys in WIF format")]
    private_keys: Vec<String>,
    #[schemars(description = "Previous transaction outputs for signing context")]
    prevtxs: Option<Value>,
    #[schemars(description = "Signature hash type (default: ALL)")]
    sighash: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct SendTransactionParams {
    #[schemars(description = "Hex-encoded signed raw transaction")]
    hex_tx: String,
    #[schemars(
        description = "Hold the tx in the local quarantine class even if a relay-scoped \
                       policy rule matches, instead of refusing it (satd extension; default false)"
    )]
    #[serde(default)]
    allow_quarantined: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct PsbtWorkflowParams {
    #[schemars(
        description = "PSBT action: 'create', 'decode', 'analyze', 'combine', 'finalize', 'update', 'convert', 'join'"
    )]
    action: String,
    #[schemars(
        description = "Action-specific parameters (psbt, inputs, outputs, psbts, extract, hex_tx, permit_sigdata, descriptors)"
    )]
    params: Option<Value>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GenerateBlocksParams {
    #[schemars(description = "Number of blocks to generate")]
    count: u32,
    #[schemars(description = "Bitcoin address to receive mining rewards")]
    address: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetUtxoParams {
    #[schemars(description = "Transaction ID (hex)")]
    txid: String,
    #[schemars(description = "Output index")]
    vout: u32,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ValidateAddressParams {
    #[schemars(description = "Bitcoin address to validate")]
    address: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetMempoolEntriesBulkParams {
    #[schemars(description = "Array of transaction IDs (hex). Missing entries return as `null`.")]
    txids: Vec<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetMempoolHistoryParams {
    #[schemars(description = "Return snapshots from the last N seconds (default: 3600)")]
    since_secs: Option<u64>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct SubscribeMempoolSnapshotParams {
    #[schemars(description = "Maximum events to return (default: 50, max: 50)")]
    limit: Option<u32>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetReorgHistoryParams {
    #[schemars(description = "Return records from the last N seconds (default: 86400)")]
    since_secs: Option<u64>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ListNapAggregateParams {
    #[schemars(
        description = "Start after this outpoint (\"txid:vout\"): the previous page's next.outpoint. Pass with after_key, or neither for the first page"
    )]
    after_outpoint: Option<String>,
    #[schemars(
        description = "Start after this key at after_outpoint: the previous page's next.key"
    )]
    after_key: Option<String>,
    #[schemars(description = "Attestations per page (default: 100, max: 1000)")]
    limit: Option<u32>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct GetPeerBehaviorParams {
    #[schemars(
        description = "One peer's id (from get_peer_info); every connected peer if omitted"
    )]
    peer_id: Option<u64>,
}

// --- Tool router: register all tools ---

#[tool_router]
impl SatdMcpServer {
    // === Node Status ===

    #[tool(
        description = "Get comprehensive node status including chain height, sync progress, mempool summary, peer count, difficulty, and uptime. This is the first tool to call when assessing node health."
    )]
    fn get_node_status(&self) -> String {
        tools::node_status::get_node_status(&self.ctx)
    }

    #[tool(
        description = "Get system resource usage: memory (RSS), UTXO cache statistics, and database info."
    )]
    fn get_system_info(&self) -> String {
        tools::node_status::get_system_info(&self.ctx)
    }

    #[tool(
        description = "Get OP_RETURN pruning status (getopreturnpruneinfo): whether -pruneopreturn is on, its depth and size threshold, how many blocks, transactions and outputs are stripped, bytes zeroed and freed, the strip worker's state, and the block files' apparent and allocated size."
    )]
    fn get_opreturn_prune_info(&self) -> String {
        tools::node_status::get_opreturn_prune_info(&self.ctx)
    }

    // === Blockchain Queries ===

    #[tool(
        description = "Retrieve a block by hash or height. Verbosity: 'summary' (header + txid list, default), 'full' (decoded transactions), 'raw' (hex-encoded block)."
    )]
    fn get_block(&self, Parameters(p): Parameters<GetBlockParams>) -> String {
        tools::blockchain::get_block(
            &self.ctx,
            &p.identifier,
            p.verbosity.as_deref().unwrap_or("summary"),
        )
    }

    #[tool(description = "Retrieve a block header by hash or height.")]
    fn get_block_header(&self, Parameters(p): Parameters<GetBlockHeaderParams>) -> String {
        tools::blockchain::get_block_header(&self.ctx, &p.identifier, p.raw.unwrap_or(false))
    }

    #[tool(
        description = "Get detailed statistics for a block: fee rates, sizes, transaction counts, UTXO changes, SegWit usage."
    )]
    fn get_block_stats(&self, Parameters(p): Parameters<GetBlockStatsParams>) -> String {
        tools::blockchain::get_block_stats(&self.ctx, &p.identifier)
    }

    #[tool(
        description = "Get chain analysis: active/fork tips, transaction rate over a block window, and current difficulty."
    )]
    fn get_chain_info(&self, Parameters(p): Parameters<GetChainInfoParams>) -> String {
        tools::blockchain::get_chain_info(&self.ctx, p.window.unwrap_or(30))
    }

    #[tool(
        description = "Retrieve headers for a contiguous range of blocks. Maximum 100 blocks per call. Useful for analyzing chain segments."
    )]
    fn search_block_range(&self, Parameters(p): Parameters<SearchBlockRangeParams>) -> String {
        tools::blockchain::search_block_range(&self.ctx, p.start_height, p.end_height)
    }

    // === Transaction Queries ===

    #[tool(
        description = "Look up a transaction by txid. Searches both the blockchain and mempool. Optionally provide a block hash hint for faster lookup."
    )]
    fn get_transaction(&self, Parameters(p): Parameters<GetTransactionParams>) -> String {
        tools::transactions::get_transaction(&self.ctx, &p.txid, p.blockhash.as_deref())
    }

    #[tool(
        description = "Decode a hex-encoded raw transaction into JSON with all inputs, outputs, and witness data."
    )]
    fn decode_raw_transaction(
        &self,
        Parameters(p): Parameters<DecodeRawTransactionParams>,
    ) -> String {
        tools::transactions::decode_raw_transaction(&self.ctx, &p.hex_tx)
    }

    #[tool(
        description = "Decode a hex-encoded script into human-readable opcodes, type classification, and addresses."
    )]
    fn decode_script(&self, Parameters(p): Parameters<DecodeScriptParams>) -> String {
        tools::transactions::decode_script(&self.ctx, &p.hex_script)
    }

    // === Mempool ===

    #[tool(
        description = "Get mempool overview: size, byte usage, fee rate distribution histogram (buckets: 0-1, 1-2, 2-5, 5-10, 10-20, 20-50, 50+ sat/vB), and policy settings."
    )]
    fn get_mempool_overview(&self) -> String {
        tools::mempool::get_mempool_overview(&self.ctx)
    }

    #[tool(
        description = "List mempool transactions with sorting and filtering. Returns txid, fee, fee rate, size, and time for each entry."
    )]
    fn list_mempool_transactions(&self, Parameters(p): Parameters<ListMempoolTxParams>) -> String {
        tools::mempool::list_mempool_transactions(
            &self.ctx,
            p.sort_by.as_deref().unwrap_or("fee_rate"),
            p.limit.unwrap_or(25),
            p.min_fee_rate,
        )
    }

    #[tool(
        description = "Get detailed info about a mempool transaction, optionally including its ancestor and descendant dependency chains."
    )]
    fn get_mempool_entry(&self, Parameters(p): Parameters<GetMempoolEntryParams>) -> String {
        tools::mempool::get_mempool_entry(&self.ctx, &p.txid, p.include_relatives.unwrap_or(false))
    }

    // === Transaction-filtering policy (design §10) ===

    #[tool(
        description = "Get transaction-filtering policy info: ruleset path/sha256/version, per-rule match counters since load, fuel-backstop count, and quarantine-class totals. Returns {\"loaded\": false} when no ruleset is active."
    )]
    fn get_policy_info(&self) -> String {
        tools::policy::get_policy_info(&self.ctx)
    }

    #[tool(
        description = "Get quarantine-class statistics: per-rule rollup (count, bytes, fee-rate span), confirmed-anyway count (quarantined txs later mined), and the foregone-fees estimate (sat). The comparison surface for tuning policy posture."
    )]
    fn get_quarantine_info(&self) -> String {
        tools::policy::get_quarantine_info(&self.ctx)
    }

    #[tool(
        description = "List quarantined transactions (the policy hold class), newest-first, optionally filtered to one rule. Each entry: txid, rule, scope (relay/template), entry time, vsize, fee, fee rate."
    )]
    fn list_quarantine(&self, Parameters(p): Parameters<ListQuarantineParams>) -> String {
        tools::policy::list_quarantine(
            &self.ctx,
            p.rule.as_deref(),
            p.count.unwrap_or(0),
            p.skip.unwrap_or(0),
        )
    }

    #[tool(
        description = "Get detail for a single quarantined transaction (the getmempoolentry analogue for the quarantine class): rule, scope, time, vsize/weight, fee, fee rate, and in-mempool parents."
    )]
    fn get_quarantine_entry(&self, Parameters(p): Parameters<GetQuarantineEntryParams>) -> String {
        tools::policy::get_quarantine_entry(&self.ctx, &p.txid)
    }

    // === Fee Estimation ===

    #[tool(
        description = "Estimate fee rates for multiple confirmation targets at once. Returns rates in both BTC/kvB and sat/vB. Default targets: 1, 3, 6, 12, 25 blocks."
    )]
    fn estimate_fee(&self, Parameters(p): Parameters<EstimateFeeParams>) -> String {
        let targets = p.targets.unwrap_or_else(|| vec![1, 3, 6, 12, 25]);
        tools::fees::estimate_fee(&self.ctx, &targets)
    }

    // === Network/Peers ===

    #[tool(
        description = "Get information about connected peers. Summary mode (default) gives a compact overview; full mode includes all protocol details."
    )]
    fn get_peer_info(&self, Parameters(p): Parameters<GetPeerInfoParams>) -> String {
        tools::network::get_peer_info(&self.ctx, p.summary.unwrap_or(true))
    }

    #[tool(
        description = "Manage peer connections: disconnect, ban, or unban a peer by address (host:port)."
    )]
    fn manage_peer(&self, Parameters(p): Parameters<ManagePeerParams>) -> String {
        tools::network::manage_peer(&self.ctx, &p.action, &p.address)
    }

    #[tool(description = "List all currently banned peers with ban timestamps and reasons.")]
    fn get_ban_list(&self) -> String {
        tools::network::get_ban_list(&self.ctx)
    }

    // === Transaction Construction ===

    #[tool(
        description = "Create an unsigned raw transaction from specified inputs and outputs. Amounts in BTC."
    )]
    fn create_transaction(&self, Parameters(p): Parameters<CreateTransactionParams>) -> String {
        tools::construction::create_transaction(&self.ctx, &p.inputs, &p.outputs, p.locktime)
    }

    #[tool(
        description = "Sign a raw transaction with provided private keys (WIF format). Returns the signed hex and completion status."
    )]
    fn sign_transaction(&self, Parameters(p): Parameters<SignTransactionParams>) -> String {
        tools::construction::sign_transaction(
            &self.ctx,
            &p.hex_tx,
            &p.private_keys,
            p.prevtxs.as_ref(),
            p.sighash.as_deref(),
        )
    }

    #[tool(
        description = "Broadcast a signed raw transaction to the network. Returns the transaction ID on success."
    )]
    fn send_transaction(&self, Parameters(p): Parameters<SendTransactionParams>) -> String {
        tools::construction::send_transaction(&self.ctx, &p.hex_tx, p.allow_quarantined)
    }

    #[tool(
        description = "Perform PSBT (Partially Signed Bitcoin Transaction) operations. Actions: 'create' (new PSBT from inputs/outputs), 'decode' (show PSBT contents), 'analyze' (check what signatures are needed), 'combine' (merge partial signatures), 'finalize' (complete for broadcast), 'update' (add UTXO info), 'convert' (raw tx to PSBT), 'join' (merge independent PSBTs). Both PSBT version 0 and version 2 (BIP 370) are accepted, including the BIP 375 silent payment fields; a version 2 PSBT decodes to a different JSON shape, and a version 2 PSBT is always answered with a version 2 PSBT."
    )]
    fn psbt_workflow(&self, Parameters(p): Parameters<PsbtWorkflowParams>) -> String {
        tools::construction::psbt_workflow(
            &self.ctx,
            &p.action,
            p.params
                .as_ref()
                .unwrap_or(&Value::Object(Default::default())),
        )
    }

    // === Mining ===

    #[tool(
        description = "Get current mining information: difficulty, network hashrate, chain height."
    )]
    fn get_mining_info(&self) -> String {
        tools::mining::get_mining_info(&self.ctx)
    }

    #[tool(
        description = "Mine blocks to an address (regtest only). Returns array of new block hashes."
    )]
    async fn generate_blocks(&self, Parameters(p): Parameters<GenerateBlocksParams>) -> String {
        tools::mining::generate_blocks(&self.ctx, p.count, &p.address).await
    }

    #[tool(
        description = "Get a block template for mining. Returns template with transactions, previous block hash, target, and coinbase details."
    )]
    async fn get_block_template(&self) -> String {
        tools::mining::get_block_template(&self.ctx).await
    }

    // === UTXO ===

    #[tool(
        description = "Look up a single unspent transaction output by txid and output index. Returns value, script, confirmations, and coinbase status. Returns null if spent."
    )]
    fn get_utxo(&self, Parameters(p): Parameters<GetUtxoParams>) -> String {
        tools::utxo::get_utxo(&self.ctx, &p.txid, p.vout)
    }

    #[tool(
        description = "Get UTXO set statistics: total unspent outputs, total value, and best block."
    )]
    fn get_utxo_set_stats(&self) -> String {
        tools::utxo::get_utxo_set_stats(&self.ctx)
    }

    // === Address ===

    #[tool(
        description = "Validate a Bitcoin address and return its type (P2PKH, P2SH, P2WPKH, P2WSH, P2TR), script hex, and witness info."
    )]
    fn validate_address(&self, Parameters(p): Parameters<ValidateAddressParams>) -> String {
        tools::address::validate_address(&p.address, self.ctx.network)
    }

    // === Operator Ergonomics (PRs #59-#67) ===

    #[tool(
        description = "Return detailed info for multiple mempool transactions at once. Missing entries are returned as null in the response map."
    )]
    fn get_mempool_entries_bulk(
        &self,
        Parameters(p): Parameters<GetMempoolEntriesBulkParams>,
    ) -> String {
        tools::mempool::get_mempool_entries_bulk(&self.ctx, &p.txids)
    }

    #[tool(
        description = "Return time-windowed mempool snapshots (size, bytes, fee-rate histogram). Useful for tracking mempool state over ~40 minutes of history."
    )]
    fn get_mempool_history(&self, Parameters(p): Parameters<GetMempoolHistoryParams>) -> String {
        tools::mempool::get_mempool_history(&self.ctx, p.since_secs.unwrap_or(3_600))
    }

    #[tool(
        description = "Return the most recent mempool events (enter, leave_confirmed, leave_evicted, leave_replaced). Snapshot-style; for live streaming use the subscribemempool JSON-RPC subscription."
    )]
    fn subscribe_mempool_snapshot(
        &self,
        Parameters(p): Parameters<SubscribeMempoolSnapshotParams>,
    ) -> String {
        tools::mempool::subscribe_mempool_snapshot(&self.ctx, p.limit.unwrap_or(50) as usize)
    }

    #[tool(
        description = "Return the effective node configuration post-merge of CLI flags, profile, and config file. Passwords and cookies are redacted."
    )]
    fn get_config(&self) -> String {
        tools::ergonomics::get_config(&self.ctx)
    }

    #[tool(
        description = "Return persisted reorg events — depth, fork height, disconnected/reconnected block hashes. Default window: 24 hours."
    )]
    fn get_reorg_history(&self, Parameters(p): Parameters<GetReorgHistoryParams>) -> String {
        tools::ergonomics::get_reorg_history(&self.ctx, p.since_secs.unwrap_or(86_400))
    }

    #[tool(
        description = "Render the current Prometheus metrics snapshot as text — useful for ad-hoc inspection without scraping the /metrics HTTP endpoint."
    )]
    fn get_metrics_snapshot(&self) -> String {
        tools::ergonomics::get_metrics_snapshot(&self.ctx)
    }

    #[tool(
        description = "Liveness check: returns 'ok' plus uptime if the process is running. Mirrors the /healthz HTTP endpoint."
    )]
    fn get_health(&self) -> String {
        tools::ergonomics::get_health(&self.ctx)
    }

    #[tool(
        description = "Readiness check: returns true once the node is within a few blocks of the header tip. Mirrors the /readyz HTTP endpoint."
    )]
    fn get_readiness(&self) -> String {
        tools::ergonomics::get_readiness(&self.ctx)
    }

    // === Network survey and crawl ===

    #[tool(
        description = "What the network looks like, from the node's crawl (-crawl): its state and limits, and the reachable nodes it found counted by software family, network, protocol (v2 transport), AS and country. Counts only, no addresses. Off unless the node runs -crawl."
    )]
    fn get_crawl_info(&self) -> String {
        tools::network::get_crawl_info(&self.ctx)
    }

    #[tool(
        description = "The node's passive network survey (-peersurvey): the addresses it surveyed counted by software family, claimed and fake families, nodes that closed early, v2 transport and top AS. Aggregate only, no addresses. Off unless the node runs -peersurvey."
    )]
    fn get_peer_survey(&self) -> String {
        tools::network::get_peer_survey(&self.ctx)
    }

    #[tool(
        description = "Each connected peer's behaviour record: connection type, session length, user agent, software fingerprint, misbehaviour flags with their evidence, and traffic counters. No addresses. Param: peer_id for one peer."
    )]
    fn get_peer_behavior(&self, Parameters(p): Parameters<GetPeerBehaviorParams>) -> String {
        tools::network::get_peer_behavior(&self.ctx, p.peer_id)
    }

    // === NAP (node attestation protocol) ===

    #[tool(
        description = "What coin holders say: the NAP aggregator's report at the tip. For each key, every value attested with the coin weight behind it, its share of the attesting weight and of the coin supply, how concentrated that weight is in the largest coins, and how old the coins are. Needs -napaggregator=1."
    )]
    async fn get_nap_report(&self) -> String {
        tools::nap::get_nap_report(&self.ctx).await
    }

    #[tool(
        description = "List the NAP attestations that count at the tip, one per (outpoint, key), ordered by outpoint and key, a page at a time: outpoint, key, value, anchor and the coin's amount. Pass the previous page's next as after_outpoint and after_key to continue; next is null on the last page. Needs -napaggregator=1."
    )]
    fn list_nap_aggregate(&self, Parameters(p): Parameters<ListNapAggregateParams>) -> String {
        tools::nap::list_nap_aggregate(
            &self.ctx,
            p.after_outpoint.as_deref(),
            p.after_key.as_deref(),
            p.limit,
        )
    }
}

// --- ServerHandler implementation ---

#[tool_handler]
impl ServerHandler for SatdMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("satd-mcp", node::VERSION))
            .with_instructions(
                "MCP server for satd, a Bitcoin Core-compatible node. \
                 Provides tools for querying blockchain state, mempool, peers, fees, \
                 constructing transactions (including PSBTs), and managing the node.",
            )
    }

    /// The tools this request's token may see. A tool its profile leaves
    /// out is not listed.
    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        let profile = self.profile_of(&context);
        let tools = self
            .tool_router
            .list_all()
            .into_iter()
            .filter(|t| profile.is_some_and(|p| p.allows(&t.name)))
            .collect();
        // Cache hints as the generated handler gives them, but scoped to the
        // session: two tokens on one server see different lists.
        let supports_cache_hints = context
            .protocol_version()
            .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
        Ok(rmcp::model::ListToolsResult {
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            tools,
            meta: None,
            next_cursor: None,
            ttl_ms: supports_cache_hints.then_some(0),
            cache_scope: supports_cache_hints.then_some(rmcp::model::CacheScope::Private),
        })
    }

    /// Call a tool the request's token may use. Any other name is answered
    /// as the router answers a name no tool has, so a token cannot tell a
    /// withheld tool from a missing one.
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        let allowed = self
            .profile_of(&context)
            .is_some_and(|p| p.allows(&request.name));
        if !allowed {
            return Err(rmcp::ErrorData::invalid_params("tool not found", None));
        }
        let tcc = rmcp::handler::server::tool::ToolCallContext::new(self, request, context);
        self.tool_router.call(tcc).await
    }
}

impl SatdMcpServer {
    /// Create a new MCP server with the given context. `auth_required` is
    /// `-mcpauth`: see the field of that name.
    pub fn new(ctx: Arc<Ctx>, auth_required: bool) -> Self {
        Self {
            ctx,
            tool_router: Self::tool_router(),
            auth_required,
        }
    }

    /// The profile the request's token was granted, read from the tag the
    /// HTTP layer puts on the request ([`serve_http`]). `None` refuses
    /// every tool.
    fn profile_of(
        &self,
        context: &rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Option<McpProfile> {
        let tagged = context
            .extensions
            .get::<http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<McpProfile>())
            .copied();
        McpProfile::resolve(tagged, self.auth_required)
    }

    /// List all registered tools (for testing / introspection).
    pub fn list_tools_from_router(&self) -> Vec<rmcp::model::Tool> {
        self.tool_router.list_all()
    }
}

/// A fresh regtest context for unit tests, and the directory it keeps its
/// block files in (dropped with it).
#[cfg(test)]
pub(crate) fn test_ctx() -> (Arc<Ctx>, tempfile::TempDir) {
    use bitcoin::Network;
    let dir = tempfile::TempDir::new().unwrap();
    let flat_files =
        node::storage::flatfile::FlatFileManager::new(&dir.path().join("blocks")).unwrap();
    let chain_state = Arc::new(
        node::chain::state::ChainState::new(
            Box::new(node::storage::db::InMemoryStore::new()),
            flat_files,
            node::chain::Chain::Regtest,
            Box::new(node::validation::script::NoopVerifier),
            node::chain::state::AssumeValid::Disabled,
            450,
            4,
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap(),
    );
    let mempool = Arc::new(node::mempool::pool::Mempool::new(1_000_000, 0));
    let fee_estimator = Arc::new(node::mempool::fee::FeeEstimator::new());
    let (_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let peer_manager = node::net::manager::PeerManager::new(
        chain_state.clone(),
        mempool.clone(),
        fee_estimator.clone(),
        shutdown_rx,
    );
    let ctx = Ctx {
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
    (Arc::new(ctx), dir)
}

// --- Public API ---

fn mcp_now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

enum McpOutcome {
    Authorized(McpProfile),
    Unauthorized,
    RateLimited { retry_after_secs: u32 },
}

/// Evaluate an MCP request: require an `Authorization: Bearer <token>` resolving
/// to a principal that holds `mcp:*` or `mcp:read`, then charge its rate
/// limit. The profile it was granted rides on the request to the tools.
fn mcp_evaluate(headers: &hyper::HeaderMap, store: &satd_auth::TokenStore) -> McpOutcome {
    let Some(hdr) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return McpOutcome::Unauthorized;
    };
    let mut scratch = String::new();
    let principal = match satd_auth::Credential::from_authorization(hdr, &mut scratch) {
        Some(satd_auth::Credential::Bearer { token }) => store
            .resolve(token, mcp_now_unix())
            .map(|p| p.on_surface(satd_auth::Surface::Mcp)),
        _ => None,
    };
    let Some((principal, profile)) =
        principal.and_then(|p| McpProfile::of(&p).map(|profile| (p, profile)))
    else {
        return McpOutcome::Unauthorized;
    };
    match principal.check_rate() {
        satd_auth::RateDecision::Allow => McpOutcome::Authorized(profile),
        satd_auth::RateDecision::Throttle { retry_after_secs } => {
            McpOutcome::RateLimited { retry_after_secs }
        }
    }
}

type McpBody = http_body_util::combinators::BoxBody<bytes::Bytes, std::convert::Infallible>;

fn mcp_status_response(
    status: u16,
    header: Option<(&str, String)>,
    msg: &'static [u8],
) -> hyper::Response<McpBody> {
    use http_body_util::{BodyExt, Full};
    let body = Full::new(bytes::Bytes::from_static(msg)).boxed();
    let mut builder = hyper::Response::builder().status(status);
    if let Some((k, v)) = header {
        builder = builder.header(k, v);
    }
    builder.body(body).expect("static response is valid")
}

/// Max concurrent MCP connections. Mirrors the RPC TLS surface's connection cap
/// (`node/src/rpc/server.rs`) so a connection / TLS-handshake flood can't spawn
/// unbounded tasks on the consensus runtime MCP shares.
pub const MCP_MAX_CONNECTIONS: usize = 128;

/// Serve one MCP connection to completion, draining gracefully if the process
/// shuts down mid-request. `header_read_timeout` bounds how long the client may
/// take to send request headers (post-handshake slowloris guard).
async fn serve_mcp_conn<I, S, B>(
    io: I,
    svc: S,
    header_read_timeout: std::time::Duration,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
    label: &'static str,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    S: hyper::service::Service<
            hyper::Request<hyper::body::Incoming>,
            Response = hyper::Response<B>,
            Error = std::convert::Infallible,
        > + Send
        + 'static,
    S::Future: Send + 'static,
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut builder = hyper::server::conn::http1::Builder::new();
    // hyper 1.x panics ("timeout `header_read_timeout` set, but no timer set")
    // the moment it arms the header-read timer unless a timer is configured on
    // the builder. Without this every accepted connection panics before any
    // response and the client sees a TCP reset. Use the Tokio timer (we are
    // always inside the Tokio runtime here).
    builder.timer(hyper_util::rt::TokioTimer::new());
    builder.header_read_timeout(header_read_timeout);
    let conn = builder.serve_connection(io, svc).with_upgrades();
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!("MCP {label} connection error: {e}");
            }
        }
        // The `wait_for` guard (a non-Send `watch::Ref`) is dropped at the end
        // of this async block, before the `graceful_shutdown` await below — so
        // the connection task future stays `Send`.
        _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => {
            // Stop accepting new requests on this connection and let in-flight
            // ones finish (e.g. a send_transaction broadcast) before teardown.
            conn.as_mut().graceful_shutdown();
            if let Err(e) = conn.as_mut().await {
                tracing::debug!("MCP {label} connection error after drain: {e}");
            }
        }
    }
}

/// Native-TLS parameters for the MCP HTTP listener.
///
/// Built by the caller from `--mcpcert`/`--mcpkey` (server-auth TLS) plus the
/// optional `--mcpmtls` knobs. When present, every accepted connection is
/// wrapped in a rustls server session before any HTTP — so bearer tokens never
/// cross the wire in cleartext. `mtls_enabled` turns on client-cert
/// verification and the subject allowlist (`allow`).
pub struct McpTls {
    pub acceptor: tls_config::TlsAcceptor,
    pub allow: tls_config::ClientAllowList,
    pub mtls_enabled: bool,
    pub handshake_timeout: std::time::Duration,
}

/// `Host` authorities the MCP transport accepts unconditionally.
///
/// These are the loopback names, and they are always in the allowlist: a
/// listener that stopped answering `Host: localhost` would break `sat-cli`,
/// the container healthcheck, and every same-host client, whatever else the
/// operator has configured.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Build the `Host` allowlist for the MCP transport.
///
/// The transport validates `Host` to blunt DNS rebinding. An attacker who can
/// make a browser on the operator's network resolve a name they control to
/// this listener's address gets the browser to issue same-origin requests to
/// it; the `Host` header is what still names the attacker's domain, and so is
/// what distinguishes that request from a real one. TLS does not help — the
/// handshake succeeds either way — and rmcp's `Origin` validation is off by
/// default, which leaves `Host` as the only browser-facing check.
///
/// So this is additive, and never subtractive: `extra` widens the list,
/// [`LOOPBACK_HOSTS`] is always present, and there is no configuration that
/// empties it (which rmcp reads as "accept every Host").
fn allowed_hosts(extra: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = LOOPBACK_HOSTS.iter().map(|h| h.to_string()).collect();
    for host in extra {
        let host = host.trim();
        // rmcp matches case-insensitively, so a case-variant duplicate is
        // redundant rather than additive — drop it so the logged list is the
        // set actually in effect.
        if host.is_empty() || hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
            continue;
        }
        hosts.push(host.to_string());
    }
    hosts
}

/// Serve MCP over streamable HTTP (optionally TLS).
///
/// When `auth` is `Some` (operator set `-mcpauth`, which requires `authfile`),
/// every request must present an `Authorization: Bearer <token>` resolving to a
/// principal with `mcp:*` or `mcp:read`; otherwise it is answered with 401.
/// An `mcp:read` token sees and calls only the read-only tools
/// ([`profile`]).
/// `auth = None` is the loopback-trust default. The caller is responsible for
/// refusing a non-loopback bind unless auth is enabled.
///
/// When `tls` is `Some`, each connection is wrapped in a rustls server session
/// (server-auth, plus mTLS when `mtls_enabled`) before HTTP is served. The
/// caller refuses a non-loopback bind without TLS, so a remote MCP listener
/// always encrypts the bearer token in transit.
///
/// `extra_allowed_hosts` (`-mcpallowedhost`) names further `Host` authorities
/// the transport accepts, on top of the loopback names it always accepts. See
/// [`allowed_hosts`] for why the check exists and why this is additive.
pub async fn serve_http(
    ctx: Arc<McpContext>,
    bind_addr: std::net::SocketAddr,
    auth: Option<Arc<satd_auth::TokenStore>>,
    tls: Option<Arc<McpTls>>,
    extra_allowed_hosts: &[String],
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use rmcp::transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    };
    use tokio_util::sync::CancellationToken;

    let cancel = CancellationToken::new();
    let mut config = StreamableHttpServerConfig::default();
    config.legacy_session_mode = true;
    config.cancellation_token = cancel.clone();
    config.allowed_hosts = allowed_hosts(extra_allowed_hosts);
    if !extra_allowed_hosts.is_empty() {
        tracing::info!(
            allowed_hosts = %config.allowed_hosts.join(", "),
            "MCP Host allowlist"
        );
    }

    let session_manager = std::sync::Arc::new(LocalSessionManager::default());
    let auth_required = auth.is_some();

    let mcp_service = StreamableHttpService::new(
        move || Ok(SatdMcpServer::new(ctx.clone(), auth_required)),
        session_manager,
        config,
    );

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    tracing::info!(%bind_addr, scheme, "MCP HTTP server listening");

    // Connection cap, mirroring the RPC TLS surface
    // (`node/src/rpc/server.rs`). The per-connection task holds an owned permit
    // for the lifetime of the connection (handshake + serving), so a connection
    // or TLS-handshake flood can't spawn unbounded tasks and starve the
    // consensus runtime MCP shares. At capacity the socket is dropped (TCP
    // reset) before any work — there is no HTTP body to answer with yet.
    let conn_cap = std::sync::Arc::new(tokio::sync::Semaphore::new(MCP_MAX_CONNECTIONS));
    // Bound how long a client may take to send its request headers — the TLS
    // handshake timeout only covers the handshake; without this a post-handshake
    // slowloris (dribbling header bytes) would pin a connection task indefinitely.
    let header_read_timeout = std::time::Duration::from_secs(30);
    // A separate receiver handle for per-connection graceful-shutdown signalling.
    // Cloned per connection below; kept distinct from the `shutdown_rx` the outer
    // accept `select!` borrows mutably, so the two don't conflict.
    let conn_shutdown_template = shutdown_rx.clone();

    loop {
        tokio::select! {
            accept = listener.accept() => {
                let (stream, addr) = match accept {
                    Ok(v) => v,
                    Err(e) => {
                        // Brief backoff so a persistent accept error (e.g.
                        // EMFILE / fd exhaustion) doesn't busy-loop a core
                        // runtime worker and flood the log. Matches RPC.
                        static ACCEPT_ERRORS: node::warn_budget::WarnBudget =
                            node::warn_budget::WarnBudget::new(5, std::time::Duration::from_secs(60));
                        if let Some(suppressed) = ACCEPT_ERRORS.tick() {
                            tracing::warn!(error = %e, suppressed, "MCP accept error");
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                // try_acquire_owned: at capacity, drop the socket here
                // (pre-handshake) rather than queueing unbounded work.
                let permit = match conn_cap.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        static AT_CAPACITY: node::warn_budget::WarnBudget =
                            node::warn_budget::WarnBudget::new(5, std::time::Duration::from_secs(60));
                        if let Some(suppressed) = AT_CAPACITY.tick() {
                            tracing::warn!(
                                peer = %addr,
                                suppressed,
                                "MCP at-capacity rejection ({MCP_MAX_CONNECTIONS} max)",
                            );
                        }
                        drop(stream);
                        continue;
                    }
                };
                let svc = mcp_service.clone();
                let conn_auth = auth.clone();
                let conn_tls = tls.clone();
                let conn_shutdown = conn_shutdown_template.clone();
                tokio::spawn(async move {
                            let _permit = permit;
                            // A write that makes no progress closes the
                            // connection, so a client that stops reading
                            // mid-response gives its slot back.
                            let stream = node::http_serve::WriteDeadline::new(
                                stream,
                                Some(node::http_serve::WRITE_STALL_TIMEOUT),
                            );
                            let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                                let svc = svc.clone();
                                let conn_auth = conn_auth.clone();
                                async move {
                                    // A tag a client put on the request could
                                    // not get here (extensions are not on the
                                    // wire), but clear it so only the one
                                    // below can exist.
                                    req.extensions_mut().remove::<McpProfile>();
                                    if let Some(store) = &conn_auth {
                                        match mcp_evaluate(req.headers(), store) {
                                            McpOutcome::Authorized(profile) => {
                                                req.extensions_mut().insert(profile);
                                            }
                                            McpOutcome::Unauthorized => {
                                                return Ok::<_, std::convert::Infallible>(
                                                    mcp_status_response(
                                                        401,
                                                        Some(("WWW-Authenticate", "Bearer".into())),
                                                        b"Unauthorized",
                                                    ),
                                                );
                                            }
                                            McpOutcome::RateLimited { retry_after_secs } => {
                                                return Ok::<_, std::convert::Infallible>(
                                                    mcp_status_response(
                                                        429,
                                                        Some(("Retry-After", retry_after_secs.to_string())),
                                                        b"Too Many Requests",
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                    Ok::<_, std::convert::Infallible>(svc.handle(req).await)
                                }
                            });
                            let mut conn_shutdown = conn_shutdown;
                            match conn_tls {
                                Some(tls) => {
                                    // TLS handshake with a bound timeout so a
                                    // slowloris client can't pin a connection
                                    // half-open. On any failure we drop the
                                    // connection (no HTTP has started yet).
                                    let tls_stream = match tokio::time::timeout(
                                        tls.handshake_timeout,
                                        tls.acceptor.accept(stream),
                                    )
                                    .await
                                    {
                                        Ok(Ok(s)) => s,
                                        Ok(Err(e)) => {
                                            tracing::debug!(peer = %addr, error = %e, "MCP TLS handshake failed");
                                            return;
                                        }
                                        Err(_) => {
                                            static TIMEOUTS: node::warn_budget::WarnBudget =
                                                node::warn_budget::WarnBudget::new(
                                                    5,
                                                    std::time::Duration::from_secs(60),
                                                );
                                            if let Some(suppressed) = TIMEOUTS.tick() {
                                                tracing::warn!(
                                                    peer = %addr,
                                                    timeout_secs = tls.handshake_timeout.as_secs(),
                                                    suppressed,
                                                    "MCP TLS handshake timed out — closing connection",
                                                );
                                            }
                                            return;
                                        }
                                    };
                                    // mTLS post-handshake: audit the accepted
                                    // client subject and enforce the allowlist.
                                    // Only runs when mTLS is enabled — without a
                                    // client cert there is no subject, and a
                                    // non-empty allowlist would reject everyone
                                    // (config-load validation refuses that combo).
                                    if tls.mtls_enabled {
                                        let (_, server_conn) = tls_stream.get_ref();
                                        if let Some(subject) = tls_config::peer_subject_label(server_conn) {
                                            tracing::info!(peer = %addr, %subject, "MCP mTLS client accepted");
                                        }
                                        if let Err(rej) = tls_config::check_peer_allowed(server_conn, &tls.allow) {
                                            tracing::warn!(
                                                peer = %addr,
                                                subject = %rej.subject_label,
                                                "MCP mTLS client rejected by allowlist",
                                            );
                                            return;
                                        }
                                    }
                                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                                    serve_mcp_conn(io, svc, header_read_timeout, &mut conn_shutdown, "HTTPS").await;
                                }
                                None => {
                                    let io = hyper_util::rt::TokioIo::new(stream);
                                    serve_mcp_conn(io, svc, header_read_timeout, &mut conn_shutdown, "HTTP").await;
                                }
                            }
                        });
            }
            // Wrapped so the non-Send `watch::Ref` is dropped before the arm
            // body, keeping the whole `serve_http` future `Send` (it is spawned
            // by the caller).
            _ = async { let _ = shutdown_rx.wait_for(|v| *v).await; } => {
                tracing::info!("MCP HTTP server shutting down");
                cancel.cancel();
                break;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod conn_tests {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Regression: `serve_mcp_conn` configures `header_read_timeout` on the
    /// hyper builder. hyper 1.x panics ("timeout `header_read_timeout` set, but
    /// no timer set") the instant it arms that timer unless a timer is also
    /// configured — which made every MCP connection panic before responding and
    /// surfaced to clients as a TCP reset. This drives a real request through
    /// `serve_mcp_conn` over an in-memory duplex stream and asserts a clean
    /// response comes back; without the `builder.timer(..)` call the spawned
    /// connection task panics and no response is ever written.
    #[tokio::test]
    async fn serve_mcp_conn_serves_a_request_without_panicking() {
        let svc = hyper::service::service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
            Ok::<_, std::convert::Infallible>(
                hyper::Response::builder()
                    .status(204)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        });

        let (client, server) = tokio::io::duplex(4096);
        let server_io = hyper_util::rt::TokioIo::new(server);
        let (_tx, mut rx) = tokio::sync::watch::channel(false);

        let server_task = tokio::spawn(async move {
            super::serve_mcp_conn(
                server_io,
                svc,
                std::time::Duration::from_secs(5),
                &mut rx,
                "TEST",
            )
            .await;
        });

        let mut client = client;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();

        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 204"),
            "expected a 204 response from the MCP connection; got: {resp:?}"
        );

        // The connection task must finish cleanly (a panic would make this
        // join return an Err and fail the test).
        server_task.await.unwrap();
    }

    #[test]
    fn allowed_hosts_always_keeps_loopback() {
        // The regression this guards: an empty `-mcpallowedhost` must leave
        // the allowlist at the loopback names, not empty. rmcp reads an empty
        // list as "accept every Host", which would silently drop the
        // DNS-rebinding check for every existing deployment.
        assert_eq!(super::allowed_hosts(&[]), ["localhost", "127.0.0.1", "::1"]);

        let with_name = super::allowed_hosts(&["node.example".to_string()]);
        assert_eq!(
            with_name,
            ["localhost", "127.0.0.1", "::1", "node.example"],
            "configured hosts must be additive, not a replacement"
        );
    }

    #[test]
    fn allowed_hosts_drops_redundant_entries() {
        let hosts = super::allowed_hosts(&[
            "  padded.example  ".to_string(),
            "LOCALHOST".to_string(),
            "node.example".to_string(),
            "Node.Example".to_string(),
            String::new(),
        ]);
        // `LOCALHOST` and the second `Node.Example` match case-insensitively in
        // rmcp, so carrying them would only make the logged list misleading.
        assert_eq!(
            hosts,
            [
                "localhost",
                "127.0.0.1",
                "::1",
                "padded.example",
                "node.example"
            ]
        );
    }
}
