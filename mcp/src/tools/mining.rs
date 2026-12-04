use crate::context::McpContext;
use node::rpc::mining as rpc;
use serde_json::json;

/// Get mining info: difficulty, network hashrate, chain height.
pub fn get_mining_info(ctx: &McpContext) -> String {
    let info = rpc::get_mining_info(&ctx.chain_state, &ctx.mempool);
    let hashps = rpc::get_network_hash_ps(&ctx.chain_state, 120, -1).unwrap_or(0.0);

    let result = json!({
        "mining_info": info,
        "network_hashrate": hashps,
    });

    serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_string())
}

/// Mine blocks to an address (regtest only). On a blocking thread, as the
/// RPC does: each block's template may wait seconds for a reorg to settle.
pub async fn generate_blocks(ctx: &McpContext, count: u32, address: &str) -> String {
    let (chain_state, mempool) = (ctx.chain_state.clone(), ctx.mempool.clone());
    let shutdown = ctx.shutdown.clone();
    let address = address.to_string();
    let mined = tokio::task::spawn_blocking(move || {
        let stopping = || shutdown.as_ref().is_some_and(|rx| *rx.borrow());
        rpc::generate_to_address(
            &chain_state,
            &mempool,
            count,
            &address,
            node::mining::miner::DEFAULT_MAX_TRIES,
            &stopping,
        )
    })
    .await;
    match mined {
        Ok(Ok(result)) => {
            serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_string())
        }
        Ok(Err((code, msg))) => json!({"error": msg, "code": code}).to_string(),
        Err(e) => json!({"error": format!("generate task failed: {e}")}).to_string(),
    }
}

/// Get a block template for mining, on a blocking thread: assembly may wait
/// seconds for a reorg to settle.
pub async fn get_block_template(ctx: &McpContext) -> String {
    let (chain_state, mempool) = (ctx.chain_state.clone(), ctx.mempool.clone());
    match tokio::task::spawn_blocking(move || rpc::get_block_template(&chain_state, &mempool)).await
    {
        Ok(Ok(result)) => {
            serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_string())
        }
        Ok(Err((code, msg))) => json!({"error": msg, "code": code}).to_string(),
        Err(e) => json!({"error": format!("block template task failed: {e}")}).to_string(),
    }
}
