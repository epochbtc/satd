use crate::chain::state::ChainState;
use crate::mempool::pool::Mempool;
use crate::rpc::amounts::{
    annotate_units, default_unit, format_amount, format_feerate_sat_per_kvb,
};
use crate::rpc::script_asm::script_to_asm_str;
use crate::storage::Store;
use crate::storage::opreturn_strip::StoredBlock;
use bitcoin::hashes::Hash;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};
use serde_json::{Value, json};

/// Parse a JSON value as f64, handling both float and integer representations.
/// With `arbitrary_precision`, serde_json stores numbers as strings internally,
/// so `as_f64()` can fail on integer values like `1`. This helper falls back
/// through `as_i64()` / `as_u64()` and then attempts string parsing.
fn json_number_as_f64(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_i64().map(|i| i as f64))
        .or_else(|| v.as_u64().map(|u| u as f64))
        .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
}

/// `getmempoolinfo` — return mempool statistics.
pub fn get_mempool_info(mempool: &Mempool) -> Value {
    let info = mempool.info();
    let unit = default_unit();
    let min_fee = format_feerate_sat_per_kvb(info.min_fee_rate, unit);
    let mempool_min_fee = format_feerate_sat_per_kvb(info.mempool_min_fee, unit);
    let incremental = format_feerate_sat_per_kvb(info.incremental_relay_fee, unit);

    // Core's `MempoolInfoToJSON` (src/rpc/mempool.cpp): `loaded` is whether
    // the startup load of `mempool.dat` has finished, `bytes` the sum of the
    // virtual sizes, `usage` memory (estimated here), and `total_fee` the
    // base fees.
    let mut response = json!({
        "loaded": mempool.load_tried(),
        "size": info.size,
        "bytes": info.vsize,
        "usage": info.usage,
        "total_fee": format_amount(info.total_fee, unit),
        "maxmempool": info.max_size,
        "mempoolminfee": mempool_min_fee,
        "minrelaytxfee": min_fee,
        "incrementalrelayfee": incremental,
        "unbroadcastcount": info.unbroadcast,
        "fullrbf": info.full_rbf,
        "maxdatacarriersize": info.max_data_carrier_size,
        "permitbaremultisig": info.permit_bare_multisig,
        // Core v31: the cluster limits, the size in virtual bytes.
        "limitclustercount": info.limit_cluster_count,
        "limitclustersize": info.limit_cluster_size,
    });
    annotate_units(&mut response, unit);
    response
}

/// `getrawmempool` — list mempool transaction ids.
pub fn get_raw_mempool(mempool: &Mempool, verbose: bool) -> Value {
    // Standard surface (design §6.1/§10): acting class only — quarantined txids
    // are simply absent, exactly as on a Core node whose relay policy refused
    // them. `entry_map` below is therefore acting-only, so the ancestor /
    // descendant rollups and counts never include a quarantined relative.
    if !verbose {
        // Core's order: by mining score, with the clusters' topology.
        let txids: Vec<String> = mempool
            .acting_txids_in_mining_order()
            .iter()
            .map(|t| t.to_string())
            .collect();
        return json!(txids);
    }

    // The verbose object's keys come out sorted by txid: satd's JSON
    // objects do not keep insertion order.
    let entries = mempool.get_acting_entries();

    let mut result = serde_json::Map::new();
    let mut chunks = crate::mempool::pool::ChunkCache::default();
    for (txid, _entry) in &entries {
        if let Some(verbose) = mempool.get_entry_verbose_cached(txid, &mut chunks) {
            result.insert(txid.to_string(), verbose);
        }
    }
    Value::Object(result)
}

/// `getrawtransaction` — get a transaction by txid.
pub fn get_raw_transaction(
    chain_state: &ChainState,
    mempool: &Mempool,
    txid_str: &str,
    verbose: bool,
    verbosity: u32,
    blockhash: Option<&str>,
) -> Result<Value, (i32, String)> {
    // Core: `ParseHashV(request.params[0], "parameter 1")`. The message here
    // was a fixed string claiming a length of 0 whatever the caller passed.
    let txid: bitcoin::Txid = crate::rpc::util::parse_hash_v(txid_str, "parameter 1")?;

    // Genesis-block coinbase is not reachable via getrawtransaction — Core
    // returns this error both when a blockhash is explicitly supplied and
    // when the txindex would otherwise resolve it.
    if is_genesis_coinbase(chain_state, &txid) {
        return Err((-5, "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved".to_string()));
    }

    // Search mempool first (unless blockhash is specified). Core gives a
    // mempool transaction no chain fields, not even `confirmations`, and at
    // verbosity 2 no fee or prevouts: those come from undo data (#978).
    if blockhash.is_none()
        && let Some(entry) = mempool.get(&txid).filter(|e| e.scope.is_acting())
    {
        return if verbose {
            let mut out = decode_transaction_verbose_net(
                &entry.tx,
                None,
                None,
                false,
                true,
                chain_state.network,
            );
            // Core's `getrawtransaction` adds the sigop-adjusted size of
            // a mempool transaction (`info.vsize`, src/rpc/rawtransaction.cpp).
            out["vsize_adjusted"] =
                crate::mempool::policy::weight_to_vsize(entry.adjusted_weight()).into();
            Ok(out)
        } else {
            let raw = bitcoin::consensus::serialize(&entry.tx);
            Ok(Value::String(hex::encode(raw)))
        };
    }

    // Search in a specific block
    if let Some(hash_str) = blockhash {
        validate_blockhash_str(hash_str)?;
        let block_hash: bitcoin::BlockHash = hash_str.parse().map_err(|_| {
            (
                -8,
                format!("parameter 3 must be hexadecimal string (not '{hash_str}')"),
            )
        })?;

        // Verify the block is known.
        let entry = chain_state
            .get_block_index(&block_hash)
            .ok_or((-5, "Block hash not found".to_string()))?;

        let stored = chain_state
            .get_stored_block(&block_hash)
            .ok_or((-1, "Block not available (pruned data)".to_string()))?;

        // Stored txids: a stripped transaction's are in its strip record.
        for (tx_idx, stored_txid) in stored.txids().into_iter().enumerate() {
            if stored_txid == txid {
                return if verbose {
                    let confirmations = confirmations_for(chain_state, &block_hash, entry.height);
                    let ctx = TxBlockContext {
                        blockhash: block_hash,
                        active: (confirmations > 0).then_some((confirmations, entry.header.time)),
                    };
                    let mut result =
                        confirmed_tx_verbose(chain_state, &stored, tx_idx, &ctx, verbosity)?;
                    // `in_active_chain` is only present when the caller
                    // explicitly provided a blockhash.
                    result["in_active_chain"] = json!(ctx.active.is_some());
                    Ok(result)
                } else {
                    stored_tx_hex(&stored, tx_idx)
                };
            }
        }

        // The caller gave us a specific block and the tx is not in it.
        return Err((-5, "No such transaction found in the provided block. Use gettransaction for wallet transactions.".to_string()));
    }

    // Fallback to txindex if available.
    //
    // The index answers with the transaction's position in its block, not
    // just the block, so this indexes `txdata` rather than scanning the
    // block and comparing every txid in it. On a full block that scan was
    // several thousand `compute_txid()` calls for one lookup.
    //
    // The position is checked, not trusted: an index row that points at a
    // transaction with a different txid means the index and the block
    // files disagree, which is local corruption. Raise the standing
    // warning (same shape, same `getblockfrompeer` remedy as an unreadable
    // block) and answer "not found" rather than returning the wrong
    // transaction under the requested txid.
    //
    // The check compares against the stored txid, so a stripped
    // transaction, whose filled bytes hash to something else, is not
    // reported as a mismatch.
    if chain_state.store_ref().has_txindex()
        && let Some((block_hash, tx_idx)) = chain_state.locate_tx(&txid)
        && let Some(stored) = chain_state.get_stored_block(&block_hash)
    {
        let at = (tx_idx < stored.block.txdata.len()).then(|| stored.txid(tx_idx));
        match at {
            Some(found) if found == txid => {
                return if verbose {
                    match TxBlockContext::new(chain_state, block_hash) {
                        Some(ctx) => {
                            confirmed_tx_verbose(chain_state, &stored, tx_idx, &ctx, verbosity)
                        }
                        None => Ok(stored_tx_verbose(
                            &stored,
                            tx_idx,
                            None,
                            None,
                            false,
                            chain_state.network,
                        )),
                    }
                } else {
                    stored_tx_hex(&stored, tx_idx)
                };
            }
            other => {
                chain_state.report_index_block_mismatch(
                    &block_hash,
                    &format!(
                        "transaction index places {txid} at position {tx_idx}, where the \
                         block holds {}",
                        match other {
                            Some(found) => found.to_string(),
                            None => format!("nothing ({} transactions)", stored.block.txdata.len()),
                        }
                    ),
                );
            }
        }
    }

    let store = chain_state.store_ref();
    Err((
        -5,
        not_found_message(store.has_txindex(), store.tx_index_complete()).to_string(),
    ))
}

/// The `getrawtransaction` not-found text when no block hash was given (#1066).
///
/// Core picks between "enable -txindex", "still being indexed" and "not in the
/// mempool or the chain". satd writes txindex entries inline in
/// `connect_block` and never backfills, so Core's middle case becomes an index
/// that was switched on after blocks were connected without it: those blocks
/// stay unindexed, and only a block hash can reach them.
fn not_found_message(txindex: bool, complete: bool) -> &'static str {
    match (txindex, complete) {
        (false, _) => {
            "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries. Use gettransaction for wallet transactions."
        }
        (true, false) => {
            "No such mempool transaction. The transaction index does not cover blocks connected before -txindex was enabled; provide a block hash to query those. Use gettransaction for wallet transactions."
        }
        (true, true) => {
            "No such mempool or blockchain transaction. Use gettransaction for wallet transactions."
        }
    }
}

/// Validate a blockhash string for length and hex-ness, returning Core-compatible
/// error messages ("parameter 3 must be of length 64 (not N, for 'xxx')").
fn validate_blockhash_str(s: &str) -> Result<(), (i32, String)> {
    crate::rpc::util::parse_hash_v::<bitcoin::BlockHash>(s, "parameter 3").map(|_| ())
}

/// True when `txid` is the genesis block's coinbase.
///
/// The genesis block is a compile-time constant of the network, so this
/// answers from `bitcoin::constants` rather than reading and deserializing
/// the block from the flat files. `getrawtransaction` is a hot, `Read`-classified
/// RPC that monitoring polls; it must not do block I/O to answer a question
/// whose answer cannot change.
fn is_genesis_coinbase(chain_state: &ChainState, txid: &bitcoin::Txid) -> bool {
    *txid == genesis_coinbase_txid(chain_state.network)
}

/// The genesis coinbase txid for a network, computed once per process.
fn genesis_coinbase_txid(network: bitcoin::Network) -> bitcoin::Txid {
    use std::sync::OnceLock;
    fn cell(network: bitcoin::Network) -> &'static OnceLock<bitcoin::Txid> {
        static MAINNET: OnceLock<bitcoin::Txid> = OnceLock::new();
        static TESTNET: OnceLock<bitcoin::Txid> = OnceLock::new();
        static TESTNET4: OnceLock<bitcoin::Txid> = OnceLock::new();
        static SIGNET: OnceLock<bitcoin::Txid> = OnceLock::new();
        static REGTEST: OnceLock<bitcoin::Txid> = OnceLock::new();
        match network {
            bitcoin::Network::Bitcoin => &MAINNET,
            bitcoin::Network::Testnet4 => &TESTNET4,
            bitcoin::Network::Signet => &SIGNET,
            bitcoin::Network::Regtest => &REGTEST,
            // `Network` is non_exhaustive; Testnet3 and anything added later
            // share a cell, which is correct as long as one process serves one
            // network — which satd does.
            _ => &TESTNET,
        }
    }
    *cell(network)
        .get_or_init(|| bitcoin::constants::genesis_block(network).txdata[0].compute_txid())
}

/// `decoderawtransaction` — decode a raw transaction hex to JSON.
///
/// `iswitness`: `None` = auto-detect (try witness first, fall back to
/// non-witness), `Some(true)` = force witness, `Some(false)` = force
/// non-witness. Matches Core's optional `iswitness` parameter.
pub fn decode_raw_transaction(
    hex_tx: &str,
    iswitness: Option<bool>,
    network: bitcoin::Network,
) -> Result<Value, (i32, String)> {
    let tx_bytes = hex::decode(hex_tx).map_err(|_| (-22, "TX decode failed".to_string()))?;
    let tx = decode_tx(&tx_bytes, iswitness != Some(true), iswitness != Some(false))
        .ok_or((-22i32, "TX decode failed".to_string()))?;
    Ok(decode_transaction_verbose_net(
        &tx, None, None, false, false, network,
    ))
}

/// Read a transaction the way Core's `DecodeTx` (`core_io.cpp`) does.
///
/// The segwit marker `0x00 0x01` is ambiguous: read as extended serialization
/// it announces witnesses, read as legacy it is a zero-input one-output
/// transaction. Core decodes both ways where allowed, discards any reading
/// that does not consume the whole input, and picks between them with a
/// script-sanity check — preferring the extended reading when the check
/// cannot separate them.
///
/// satd had no legacy reader at all. `iswitness=false` called rust-bitcoin's
/// (extended) decoder and merely stopped requiring full consumption, so it
/// returned the *witness* reading of a segwit transaction — the opposite of
/// what the argument asks for — and silently accepted trailing bytes.
pub(crate) fn decode_tx(
    tx_bytes: &[u8],
    try_no_witness: bool,
    try_witness: bool,
) -> Option<bitcoin::Transaction> {
    let extended = if try_witness {
        // Core's `TX_WITH_WITNESS` reading, which requires full consumption.
        crate::validation::decode::deserialize_transaction(tx_bytes).ok()
    } else {
        None
    };
    if let Some(tx) = &extended
        && check_tx_scripts_sanity(tx)
    {
        return extended;
    }

    let legacy = if try_no_witness {
        deserialize_legacy_tx(tx_bytes)
    } else {
        None
    };
    if let Some(tx) = &legacy
        && check_tx_scripts_sanity(tx)
    {
        return legacy;
    }

    extended.or(legacy)
}

/// Core's `DecodeHexTx` with its defaults (`try_no_witness=false`,
/// `try_witness=true`, `src/core_io.h`): the extended reading only. Every RPC
/// but `decoderawtransaction`, `converttopsbt` and the wallet's
/// `fundrawtransaction` reads a transaction this way, so a transaction only
/// the legacy reading makes sense of, such as `createrawtransaction`'s
/// answer with no inputs and an output, is a decode failure there.
pub(crate) fn decode_hex_tx(tx_bytes: &[u8]) -> Option<bitcoin::Transaction> {
    decode_tx(tx_bytes, false, true)
}

/// What Core adds to a decode failure in `sendrawtransaction`,
/// `testmempoolaccept`, `submitpackage`, `combinerawtransaction`,
/// `signrawtransactionwithkey` and `generateblock` (v32.1,
/// `src/rpc/mempool.cpp`, `rawtransaction.cpp`, `mining.cpp`).
pub(crate) const AT_LEAST_ONE_INPUT: &str = "Make sure the tx has at least one input.";

/// Core's decode-failure message for `sendrawtransaction` and
/// `signrawtransactionwithkey`.
pub(crate) fn send_decode_failed() -> String {
    format!("TX decode failed. {AT_LEAST_ONE_INPUT}")
}

/// Read a transaction with the pre-segwit serialization: version, inputs,
/// outputs, locktime, and nothing else. Refuses trailing bytes.
fn deserialize_legacy_tx(bytes: &[u8]) -> Option<bitcoin::Transaction> {
    use bitcoin::consensus::Decodable;
    let mut r = bytes;
    let version = i32::consensus_decode(&mut r).ok()?;
    let input = Vec::<bitcoin::TxIn>::consensus_decode(&mut r).ok()?;
    let output = Vec::<TxOut>::consensus_decode(&mut r).ok()?;
    let lock_time = u32::consensus_decode(&mut r).ok()?;
    if !r.is_empty() {
        return None;
    }
    Some(bitcoin::Transaction {
        version: bitcoin::transaction::Version(version),
        lock_time: bitcoin::absolute::LockTime::from_consensus(lock_time),
        input,
        output,
    })
}

/// Core's `CheckTxScriptsSanity`: every script must parse and stay within
/// `MAX_SCRIPT_SIZE`. It is what separates the two readings of an ambiguous
/// transaction — the wrong one almost always yields nonsense scripts.
fn check_tx_scripts_sanity(tx: &bitcoin::Transaction) -> bool {
    const MAX_SCRIPT_SIZE: usize = 10_000;
    if !tx.is_coinbase() {
        for input in &tx.input {
            if !has_valid_ops(&input.script_sig) || input.script_sig.len() > MAX_SCRIPT_SIZE {
                return false;
            }
        }
    }
    tx.output
        .iter()
        .all(|o| has_valid_ops(&o.script_pubkey) && o.script_pubkey.len() <= MAX_SCRIPT_SIZE)
}

/// Confirmations for a transaction found in a block.
///
/// Returns the depth (>= 1) when the containing block is on the active
/// chain, and **-1** when it is not — matching Core's convention in
/// `getrawtransaction`. The caller uses the sign to derive
/// `in_active_chain`.
fn confirmations_for(
    chain_state: &ChainState,
    block_hash: &bitcoin::BlockHash,
    block_height: u32,
) -> i64 {
    if !crate::rpc::blockchain::is_on_active_chain(chain_state, block_hash, block_height) {
        return -1;
    }
    let tip = chain_state.tip_height();
    i64::from(tip.saturating_sub(block_height).saturating_add(1))
}

/// Where a transaction was confirmed: what Core's `TxToJSON` adds to
/// `getrawtransaction`'s answer for a transaction found in a block.
pub(crate) struct TxBlockContext {
    pub blockhash: bitcoin::BlockHash,
    /// The block's depth and time when it is on the active chain, `None`
    /// when it is not (`confirmations` is then 0, and there is no `time`).
    pub active: Option<(i64, u32)>,
}

impl TxBlockContext {
    fn new(chain_state: &ChainState, blockhash: bitcoin::BlockHash) -> Option<Self> {
        let entry = chain_state.get_block_index(&blockhash)?;
        let confirmations = confirmations_for(chain_state, &blockhash, entry.height);
        let active = (confirmations > 0).then_some((confirmations, entry.header.time));
        Some(Self { blockhash, active })
    }
}

/// Each transaction's spent coins in a block's undo data, Core's
/// `CBlockUndo::vtxundo`: `None` for the coinbase, which spends nothing.
/// `spent_coins` holds one coin per non-coinbase input in block order.
///
/// Errs, with Core's message, when the undo data does not cover the block's
/// inputs exactly: the row is corrupt, and no fee from it can be trusted.
pub(crate) fn undo_by_tx<'a>(
    block: &bitcoin::Block,
    undo: &'a crate::storage::undo::UndoData,
) -> Result<Vec<Option<&'a [crate::storage::coinview::Coin]>>, String> {
    let mut rest = undo.spent_coins.as_slice();
    let mut out = Vec::with_capacity(block.txdata.len());
    for tx in &block.txdata {
        if tx.is_coinbase() {
            out.push(None);
            continue;
        }
        if rest.len() < tx.input.len() {
            return Err(UNDO_UNREADABLE.to_string());
        }
        let (mine, after) = rest.split_at(tx.input.len());
        out.push(Some(mine));
        rest = after;
    }
    if !rest.is_empty() {
        return Err(UNDO_UNREADABLE.to_string());
    }
    Ok(out)
}

/// Core's `RPC_INTERNAL_ERROR` message for undo data it cannot use.
pub(crate) const UNDO_UNREADABLE: &str = "Undo data expected but can't be read. This could be due to disk corruption or a conflict with a pruning event.";

/// A transaction as Core's `TxToUniv` (`core_io.cpp`) renders it, plus,
/// with `block`, the chain fields of Core's `TxToJSON`.
///
/// `undo` is the coins the transaction spent, from its block's undo data:
/// with it the answer has `fee`, and with `show_prevout` as well each input's
/// `prevout` (Core's `TxVerbosity::SHOW_DETAILS_AND_PREVOUT`). Core takes
/// both from undo data and from nowhere else, so a mempool transaction, a
/// coinbase, and a block without undo data have neither.
pub(crate) fn decode_transaction_verbose_net(
    tx: &bitcoin::Transaction,
    block: Option<&TxBlockContext>,
    undo: Option<&[crate::storage::coinview::Coin]>,
    show_prevout: bool,
    include_hex: bool,
    network: bitcoin::Network,
) -> Value {
    let txid = tx.compute_txid();
    // Core's measures, which leave out the marker and flag rust-bitcoin
    // counts for a transaction with no inputs (`validation::decode`).
    let raw = crate::validation::decode::serialize_transaction(tx);
    let size = raw.len();
    let weight = crate::validation::decode::weight(tx).to_wu() as usize;
    let vsize = weight.div_ceil(4);
    let unit = default_unit();
    // A coinbase has no undo data; an undo slice that does not match the
    // inputs is not this transaction's.
    let undo = undo.filter(|u| !tx.is_coinbase() && u.len() == tx.input.len());

    let vin: Vec<Value> = tx
        .input
        .iter()
        .enumerate()
        .map(|(i, input)| {
            let mut v = if tx.is_coinbase() {
                json!({
                    "coinbase": hex::encode(input.script_sig.as_bytes()),
                    "sequence": input.sequence.0,
                })
            } else {
                json!({
                    "txid": input.previous_output.txid.to_string(),
                    "vout": input.previous_output.vout,
                    "scriptSig": {
                        "asm": script_to_asm_str(input.script_sig.as_bytes(), true),
                        "hex": hex::encode(input.script_sig.as_bytes()),
                    },
                    "sequence": input.sequence.0,
                })
            };
            // Core prints the witness of every input, the coinbase's
            // reserved value included (#978).
            if !input.witness.is_empty() {
                let witness: Vec<String> = input.witness.iter().map(hex::encode).collect();
                v["txinwitness"] = json!(witness);
            }
            if show_prevout && let Some(coin) = undo.map(|u| &u[i]) {
                v["prevout"] = json!({
                    "generated": coin.coinbase,
                    "height": coin.height,
                    "value": format_amount(coin.amount, unit),
                    "scriptPubKey": script_pubkey_json(&coin.script_pubkey, network),
                });
            }
            v
        })
        .collect();

    let vout: Vec<Value> = tx
        .output
        .iter()
        .enumerate()
        .map(|(n, output)| {
            json!({
                "value": format_amount(output.value.to_sat(), unit),
                "n": n,
                "scriptPubKey": script_pubkey_json(&output.script_pubkey, network),
            })
        })
        .collect();

    // The wtxid (`hash` in Core's output). For non-segwit transactions
    // this equals the txid; for segwit transactions it is the hash that
    // commits to the witness data as well (BIP 141). Core's value, which
    // is the txid for a transaction with no inputs.
    let wtxid = crate::validation::decode::wtxid(tx);

    let mut result = json!({
        "txid": txid.to_string(),
        "hash": wtxid.to_string(),
        "version": tx.version.0 as u32,
        "size": size,
        "vsize": vsize,
        "weight": weight,
        "locktime": tx.lock_time.to_consensus_u32(),
        "vin": vin,
        "vout": vout,
    });
    // `decoderawtransaction` echoes no hex in Core; the others do.
    if include_hex {
        result["hex"] = json!(hex::encode(&raw));
    }

    if let Some(spent) = undo {
        let total_in: u64 = spent.iter().map(|c| c.amount).sum();
        let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        result["fee"] = json!(format_amount(total_in.saturating_sub(total_out), unit));
    }

    // Core's `TxToJSON`: a transaction found in a block has `blockhash`,
    // and `confirmations`, `time` and `blocktime` when the block is on the
    // active chain, `confirmations: 0` when it is not. A mempool
    // transaction has none of these (#978).
    if let Some(ctx) = block {
        result["blockhash"] = json!(ctx.blockhash.to_string());
        match ctx.active {
            Some((confirmations, time)) => {
                result["confirmations"] = json!(confirmations);
                result["time"] = json!(time);
                result["blocktime"] = json!(time);
            }
            None => result["confirmations"] = json!(0),
        }
    }

    result
}

/// `getrawtransaction` at `verbosity` for transaction `tx_idx` of `stored`:
/// verbosity 2 adds the fee and the prevouts from the block's undo data, as
/// Core's does. Errs when the undo data is there but does not match the
/// block.
fn confirmed_tx_verbose(
    chain_state: &ChainState,
    stored: &StoredBlock,
    tx_idx: usize,
    ctx: &TxBlockContext,
    verbosity: u32,
) -> Result<Value, (i32, String)> {
    let undo = if verbosity >= 2 && !stored.block.txdata[tx_idx].is_coinbase() {
        chain_state
            .read_undo(&ctx.blockhash)
            .map_err(|_| (-32603, UNDO_UNREADABLE.to_string()))?
    } else {
        None
    };
    let per_tx = match &undo {
        Some(u) => Some(undo_by_tx(&stored.block, u).map_err(|e| (-32603, e))?),
        None => None,
    };
    let spent = per_tx
        .as_ref()
        .and_then(|p| p.get(tx_idx).copied().flatten());
    Ok(stored_tx_verbose(
        stored,
        tx_idx,
        Some(ctx),
        spent,
        true,
        chain_state.network,
    ))
}

/// The error for a request that needs a stripped transaction's bytes.
pub(crate) const TX_DATA_STRIPPED: &str =
    "Transaction data not available (OP_RETURN data stripped)";

/// Transaction `i` of `stored` as raw hex, or [`TX_DATA_STRIPPED`] (-1) when
/// it is stripped: its filled bytes are not the transaction.
fn stored_tx_hex(stored: &StoredBlock, i: usize) -> Result<Value, (i32, String)> {
    if stored.tx_is_stripped(i) {
        return Err((-1, TX_DATA_STRIPPED.to_string()));
    }
    Ok(Value::String(hex::encode(bitcoin::consensus::serialize(
        &stored.block.txdata[i],
    ))))
}

/// [`decode_transaction_verbose_net`] for transaction `i` of a stored block.
///
/// An intact transaction renders exactly as before. A stripped one renders
/// from its filled form, whose size, weight, inputs and output values are the
/// original's, with these differences:
/// - `txid` and `hash` come from the strip record;
/// - there is no `hex`, since the filled bytes are not the transaction;
/// - `opreturn_stripped` is `true`;
/// - each stripped output's `scriptPubKey` is that of the bare `OP_RETURN`
///   it keeps, plus `stripped_size`, the original script length.
pub(crate) fn stored_tx_verbose(
    stored: &StoredBlock,
    i: usize,
    block: Option<&TxBlockContext>,
    undo: Option<&[crate::storage::coinview::Coin]>,
    show_prevout: bool,
    network: bitcoin::Network,
) -> Value {
    let mut result = decode_transaction_verbose_net(
        &stored.block.txdata[i],
        block,
        undo,
        show_prevout,
        true,
        network,
    );
    if !stored.tx_is_stripped(i) {
        return result;
    }
    result["txid"] = json!(stored.txid(i).to_string());
    result["hash"] = json!(stored.wtxid(i).to_string());
    if let Some(obj) = result.as_object_mut() {
        obj.remove("hex");
    }
    result["opreturn_stripped"] = json!(true);
    let bare = bitcoin::ScriptBuf::from_bytes(vec![bitcoin::opcodes::all::OP_RETURN.to_u8()]);
    for (vout, script_len) in stored.stripped_outputs(i) {
        if let Some(out) = result["vout"].get_mut(vout as usize) {
            let mut spk = script_pubkey_json(&bare, network);
            spk["stripped_size"] = json!(script_len);
            out["scriptPubKey"] = spk;
        }
    }
    result
}

/// A scriptPubKey as Core's `ScriptToUniv(include_hex, include_address)`
/// writes it for every transaction output and prevout (`TxToUniv`) and for
/// `gettxout`: `asm`, `desc`, `hex`, `address` (when the script has one)
/// and `type`.
pub(crate) fn script_pubkey_json(script: &bitcoin::Script, network: bitcoin::Network) -> Value {
    let mut spk = json!({
        "asm": script_to_asm_str(script.as_bytes(), false),
        "desc": crate::rpc::descriptor::infer_descriptor(script, network),
        "hex": hex::encode(script.as_bytes()),
        "type": script_type(script),
    });
    if let Some(addr) = script_to_address(script, network) {
        spk["address"] = json!(addr);
    }
    spk
}

/// Derive a Bitcoin address from a scriptPubKey if possible.
///
/// The network is not cosmetic and there is no "unqualified" address form:
/// it picks the bech32 HRP and the base58 version byte, so rendering a
/// mainnet output under `Regtest` returns `bcrt1…` for something that only
/// exists as `bc1…`. This field is read by explorers and copied by people, so
/// it takes the node's own network.
fn script_to_address(script: &bitcoin::Script, network: bitcoin::Network) -> Option<String> {
    bitcoin::address::Address::from_script(script, network)
        .ok()
        .map(|a| a.to_string())
}

/// `createrawtransaction` — build an unsigned raw transaction from inputs and outputs.
///
/// Core signature: `createrawtransaction [inputs] [outputs] (locktime) (replaceable) (version)`
///
/// `replaceable`: when `Some(true)`, all inputs that don't have an
/// explicit sequence get `MAX_BIP125_RBF_SEQUENCE` (0xffff_fffd) instead of
/// `SEQUENCE_FINAL` (0xffff_ffff). When `Some(false)` and any input
/// already carries an RBF-signaling sequence, the call is rejected.
pub fn create_raw_transaction(
    inputs: &[Value],
    outputs: &Value,
    locktime: Option<u32>,
    replaceable: Option<bool>,
    version: Option<u32>,
    network: bitcoin::Network,
) -> Result<Value, (i32, String)> {
    const MAX_BIP125_RBF_SEQUENCE: u32 = 0xffff_fffd;

    // Default sequence, exactly Core's three cases in `ConstructTransaction`
    // (`src/rpc/rawtransaction_util.cpp`):
    //
    //     if (rbf.value_or(true))  MAX_BIP125_RBF_SEQUENCE   // FINAL - 2
    //     else if (nLockTime)      MAX_SEQUENCE_NONFINAL     // FINAL - 1
    //     else                     SEQUENCE_FINAL
    //
    // The middle case is not cosmetic. A transaction is final — and its
    // nLockTime therefore unenforced — when *every* input is at
    // SEQUENCE_FINAL. Handing back 0xffff_ffff for a caller who asked for a
    // locktime would silently produce a transaction spendable immediately,
    // which is the opposite of what they requested.
    const SEQUENCE_FINAL: u32 = 0xffff_ffff;
    const MAX_SEQUENCE_NONFINAL: u32 = SEQUENCE_FINAL - 1;
    let default_sequence = if replaceable != Some(false) {
        MAX_BIP125_RBF_SEQUENCE
    } else if locktime.unwrap_or(0) != 0 {
        MAX_SEQUENCE_NONFINAL
    } else {
        SEQUENCE_FINAL
    };

    let mut tx_inputs = Vec::new();
    for input in inputs {
        // Parse txid — validate length and hex-ness with Core messages.
        let txid_str = input["txid"].as_str().ok_or((
            -3,
            "JSON value of type null is not of expected type string".to_string(),
        ))?;
        let txid: bitcoin::Txid = crate::rpc::util::parse_hash_v(txid_str, "txid")?;

        // Parse vout — Core says "Invalid parameter, missing vout key" for both
        // absent and non-numeric.
        let vout_val = &input["vout"];
        let vout = if vout_val.is_null() || vout_val.is_string() || vout_val.is_boolean() {
            return Err((-8, "Invalid parameter, missing vout key".to_string()));
        } else if let Some(n) = vout_val.as_i64() {
            if n < 0 {
                return Err((-8, "Invalid parameter, vout cannot be negative".to_string()));
            }
            n as u32
        } else {
            return Err((-8, "Invalid parameter, missing vout key".to_string()));
        };

        // Parse optional sequence.
        let sequence = if let Some(seq_val) = input.get("sequence") {
            if seq_val.is_null() {
                default_sequence
            } else if let Some(n) = seq_val.as_i64() {
                if !(0..=0xffff_ffff_i64).contains(&n) {
                    return Err((
                        -8,
                        "Invalid parameter, sequence number is out of range".to_string(),
                    ));
                }
                n as u32
            } else if let Some(n) = seq_val.as_u64() {
                if n > 0xffff_ffff_u64 {
                    return Err((
                        -8,
                        "Invalid parameter, sequence number is out of range".to_string(),
                    ));
                }
                n as u32
            } else {
                return Err((
                    -8,
                    "Invalid parameter, sequence number is out of range".to_string(),
                ));
            }
        } else {
            default_sequence
        };

        tx_inputs.push(TxIn {
            previous_output: OutPoint { txid, vout },
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: Sequence(sequence),
            witness: Witness::new(),
        });
    }

    // Core throws only when the transaction signals nothing at all:
    // `rbf && vin.size() > 0 && !SignalsOptInRBF(tx)`, and `SignalsOptInRBF`
    // is true if **any** input is at or below `MAX_BIP125_RBF_SEQUENCE`
    // (`util/rbf.cpp`). satd refused when *any* input was above it, so a
    // mixed transaction — one RBF-signalling input among several that are not
    // — was rejected here and accepted by Core. One signalling input makes
    // the whole transaction replaceable, which is what the flag asks for.
    if replaceable == Some(true)
        && !tx_inputs.is_empty()
        && !tx_inputs
            .iter()
            .any(|inp| inp.sequence.0 <= MAX_BIP125_RBF_SEQUENCE)
    {
        return Err((
            -8,
            "Invalid parameter combination: Sequence number(s) contradict replaceable option"
                .to_string(),
        ));
    }

    let tx_outputs = parse_outputs(outputs, network)?;

    let lt = locktime
        .map(bitcoin::blockdata::locktime::absolute::LockTime::from_consensus)
        .unwrap_or(bitcoin::blockdata::locktime::absolute::LockTime::ZERO);

    let tx_version = version.map(|v| Version(v as i32)).unwrap_or(Version(2));

    let tx = Transaction {
        version: tx_version,
        lock_time: lt,
        input: tx_inputs,
        output: tx_outputs,
    };

    // Core's bytes: no marker and flag for a transaction with no inputs.
    let raw = crate::validation::decode::serialize_transaction(&tx);
    Ok(Value::String(hex::encode(raw)))
}

/// The output key/value pairs in source order, duplicates included.
///
/// Extracted so `createpsbt` can split silent payment recipients out of the
/// list without a second implementation of Core's normalisation: the object
/// and array forms, the non-null rule, and the type errors all have to stay
/// identical between the two methods, and the way to keep them identical is
/// to have one of them.
pub(crate) fn normalize_output_pairs(
    outputs: &Value,
) -> Result<Vec<(String, Value)>, (i32, String)> {
    let mut pairs: Vec<(String, Value)> = Vec::new();

    if let Some(obj) = outputs.as_object() {
        for (key, val) in obj {
            pairs.push((key.clone(), val.clone()));
        }
    } else if outputs.is_null() {
        // Core's `NormalizeOutputs` opens with this exact refusal.
        return Err((
            -8,
            "Invalid parameter, output argument must be non-null".to_string(),
        ));
    } else if !outputs.is_array() {
        // `NormalizeOutputs` calls `get_obj()`/`get_array()`, which throw for
        // any other type. Falling through instead left `createpsbt '"hello"'`
        // returning a perfectly valid PSBT with no outputs at all -- a funds
        // RPC answering a malformed request with a transaction.
        return Err((
            -3,
            format!(
                "JSON value of type {} is not of expected type array",
                crate::rpc::params::json_type_name(outputs)
            ),
        ));
    } else if let Some(arr) = outputs.as_array() {
        for item in arr {
            if let Some(map) = item.as_object() {
                if map.len() != 1 {
                    return Err((
                        -8,
                        "Invalid parameter, key-value pair must contain exactly one key"
                            .to_string(),
                    ));
                }
                for (key, val) in map {
                    pairs.push((key.clone(), val.clone()));
                }
            } else {
                return Err((
                    -8,
                    "Invalid parameter, key-value pair not an object as expected".to_string(),
                ));
            }
        }
    }

    Ok(pairs)
}

/// Core walks `outputs.getKeys()` -- which carries every repetition -- but
/// reads each value as `outputs[name_]`, and `UniValue::operator[]` returns
/// the *first* member with that key. So a repeated key is visited once per
/// occurrence, always with the first occurrence's value.
///
/// Reading each occurrence's own value instead changed which error a caller
/// got: `{"<addr>": 0.01, "<addr>": "wat"}` is Core's "duplicated address"
/// (it parses 0.01 twice and trips the dedupe), but reached
/// `parse_btc_amount("wat")` here and came back "Invalid amount", naming a
/// problem that is not the one to fix. For `data` -- which Core does not
/// dedupe on value -- it changed the built script outright.
///
/// One pass, not a scan-the-prefix-per-entry: `createrawtransaction` is
/// reachable on the read-only listener with a body limit measured in
/// megabytes, so anything quadratic in the number of outputs is a lever.
pub(crate) fn apply_first_value_wins(pairs: &mut [(String, Value)]) {
    let mut first_value: std::collections::HashMap<String, Value> =
        std::collections::HashMap::with_capacity(pairs.len());
    for (key, val) in pairs.iter_mut() {
        match first_value.get(key) {
            Some(first) => *val = first.clone(),
            None => {
                first_value.insert(key.clone(), val.clone());
            }
        }
    }
}

/// Core's `ParseOutputs` + `NormalizeOutputs` (`src/rpc/rawtransaction_util.cpp`),
/// shared by `createrawtransaction` and `createpsbt` because Core routes both
/// through the same `ConstructTransaction`.
///
/// `network` is not decoration. Core decodes each key with the network-scoped
/// `DecodeDestination`, so a testnet address handed to a mainnet node is a
/// `-5 Invalid Bitcoin address` rather than an output. Accepting it builds a
/// payment to a scriptPubKey whose key the sender does not control, and the
/// address prefix — the one part of the encoding that would have caught the
/// mistake — is not carried in the scriptPubKey, so nothing downstream can
/// notice. `validateaddress`, `scantxoutset` and `deriveaddresses` are all
/// network-scoped already; these two were the surface that still was not.
pub fn parse_outputs(
    outputs: &Value,
    network: bitcoin::Network,
) -> Result<Vec<TxOut>, (i32, String)> {
    let mut tx_outputs = Vec::new();
    // Core dedupes on the decoded `CTxDestination`, not on the string, and
    // reports the caller's spelling in the error.
    let mut seen_destinations: std::collections::HashSet<bitcoin::ScriptBuf> =
        std::collections::HashSet::new();
    let mut seen_data = false;

    let mut pairs = normalize_output_pairs(outputs)?;
    apply_first_value_wins(&mut pairs);

    for (key, val) in &pairs {
        parse_output_entry(
            key,
            val,
            network,
            &mut tx_outputs,
            &mut seen_destinations,
            &mut seen_data,
        )?;
    }

    Ok(tx_outputs)
}

/// Parse a single key-value output entry for `createrawtransaction`.
pub(crate) fn parse_output_entry(
    key: &str,
    val: &Value,
    network: bitcoin::Network,
    tx_outputs: &mut Vec<TxOut>,
    seen_destinations: &mut std::collections::HashSet<bitcoin::ScriptBuf>,
    seen_data: &mut bool,
) -> Result<(), (i32, String)> {
    if key == "data" {
        if *seen_data {
            return Err((-8, "Invalid parameter, duplicate key: data".to_string()));
        }
        *seen_data = true;
        // Core's `ParseHexV(outputs[name_].getValStr(), "Data")`: the *literal
        // text* of the value, so a JSON number is its own spelling, and
        // `IsHex` requires a non-empty, even-length hex string. satd read
        // `as_str()` (rejecting `{"data": 1234}`, which Core accepts as
        // `"1234"`) and used `hex::decode`, which accepts `""` (Core does not,
        // and an empty `data` built an `OP_RETURN OP_0` output). The message
        // carries the offending value, as Core's does.
        let hex_data = match val {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            other => {
                return Err((
                    -8,
                    format!("Data must be hexadecimal string (not '{other}')"),
                ));
            }
        };
        let bad_hex = || {
            (
                -8,
                format!("Data must be hexadecimal string (not '{hex_data}')"),
            )
        };
        if hex_data.is_empty() || hex_data.len() % 2 != 0 {
            return Err(bad_hex());
        }
        let data = hex::decode(&hex_data).map_err(|_| bad_hex())?;
        let push_data = bitcoin::script::PushBytesBuf::try_from(data)
            .map_err(|_| (-8, "OP_RETURN data too large".to_string()))?;
        let script = bitcoin::script::Builder::new()
            .push_opcode(bitcoin::opcodes::all::OP_RETURN)
            .push_slice(&push_data)
            .into_script();
        tx_outputs.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: script,
        });
    } else {
        // Core's order, which is observable: decode without throwing, parse
        // the amount, *then* reject an undecodable address, and dedupe last.
        // A bad amount on a bad address therefore reports the amount, and a
        // repeated bad address reports the address rather than the repeat.
        let decoded = crate::rpc::address_decode::decode_destination(key, network);
        let amount = parse_btc_amount(val)?;
        let script_pubkey = match decoded {
            crate::rpc::address_decode::Decoded::Valid(addr) => addr.script_pubkey(),
            crate::rpc::address_decode::Decoded::Invalid { .. } => {
                // A silent payment address is not a script and never will be:
                // the output it produces is derived from a shared secret the
                // sender computes, which a raw transaction has nowhere to
                // carry. Saying so is more use than "invalid address", since
                // the address is perfectly valid and the method is wrong.
                if satd_psbt::SpAddress::looks_like(key, network) {
                    return Err((
                        -5,
                        format!(
                            "{key} is a silent payment address; a raw transaction cannot pay \
                             one. Use createpsbt with psbt_version=2."
                        ),
                    ));
                }
                return Err((-5, format!("Invalid Bitcoin address: {key}")));
            }
        };
        if !seen_destinations.insert(script_pubkey.clone()) {
            return Err((-8, format!("Invalid parameter, duplicated address: {key}")));
        }
        tx_outputs.push(TxOut {
            value: amount,
            script_pubkey,
        });
    }
    Ok(())
}

/// Core's `ParseFixedPoint` (`src/util/strencodings.cpp`): exact decimal text
/// to a fixed-point integer, with no floating point anywhere.
///
/// The grammar is deliberately tight, and every one of its refusals matters
/// for a value denominated in money:
///
/// - an optional `-`, then either a *single* `0` or a digit `1`-`9` followed
///   by digits — so `01.0` is trailing garbage and `.5` is a missing digit;
/// - an optional `.` that must be followed by at least one digit, so `1.` is
///   refused;
/// - an optional `e`/`E` exponent with an optional sign and at least one
///   digit;
/// - nothing else, anywhere. No `+`, no whitespace, no `NaN`, no `inf`.
///
/// Returns `None` for anything outside that grammar or outside
/// `10^-decimals ..< 10^(18-decimals)`.
fn parse_fixed_point(val: &str, decimals: u32) -> Option<i64> {
    /// Core's `UPPER_BOUND`.
    const UPPER_BOUND: i64 = 1_000_000_000_000_000_000 - 1;

    // Core's `ProcessMantissaDigit`: trailing zeros are counted rather than
    // multiplied in, so `1.10` and `1.1` reach the same mantissa.
    fn mantissa_digit(ch: u8, mantissa: &mut i64, tzeros: &mut i32) -> bool {
        if ch == b'0' {
            *tzeros += 1;
        } else {
            for _ in 0..=*tzeros {
                if *mantissa > UPPER_BOUND / 10 {
                    return false;
                }
                *mantissa *= 10;
            }
            *mantissa += i64::from(ch - b'0');
            *tzeros = 0;
        }
        true
    }

    let b = val.as_bytes();
    let end = b.len();
    let mut ptr = 0usize;
    let mut mantissa: i64 = 0;
    let mut exponent: i64 = 0;
    let mut tzeros: i32 = 0;
    let mut point_ofs: i64 = 0;
    let mut mantissa_sign = false;
    let mut exponent_sign = false;

    if ptr < end && b[ptr] == b'-' {
        mantissa_sign = true;
        ptr += 1;
    }
    if ptr < end {
        if b[ptr] == b'0' {
            // A single leading zero, and only one.
            ptr += 1;
        } else if b[ptr].is_ascii_digit() {
            while ptr < end && b[ptr].is_ascii_digit() {
                if !mantissa_digit(b[ptr], &mut mantissa, &mut tzeros) {
                    return None;
                }
                ptr += 1;
            }
        } else {
            return None; // missing expected digit
        }
    } else {
        return None; // empty string or a lone '-'
    }
    if ptr < end && b[ptr] == b'.' {
        ptr += 1;
        if ptr < end && b[ptr].is_ascii_digit() {
            while ptr < end && b[ptr].is_ascii_digit() {
                if !mantissa_digit(b[ptr], &mut mantissa, &mut tzeros) {
                    return None;
                }
                ptr += 1;
                point_ofs += 1;
            }
        } else {
            return None; // missing expected digit
        }
    }
    if ptr < end && (b[ptr] == b'e' || b[ptr] == b'E') {
        ptr += 1;
        if ptr < end && b[ptr] == b'+' {
            ptr += 1;
        } else if ptr < end && b[ptr] == b'-' {
            exponent_sign = true;
            ptr += 1;
        }
        if ptr < end && b[ptr].is_ascii_digit() {
            while ptr < end && b[ptr].is_ascii_digit() {
                if exponent > UPPER_BOUND / 10 {
                    return None;
                }
                exponent = exponent * 10 + i64::from(b[ptr] - b'0');
                ptr += 1;
            }
        } else {
            return None; // missing expected digit
        }
    }
    if ptr != end {
        return None; // trailing garbage
    }

    if exponent_sign {
        exponent = -exponent;
    }
    exponent = exponent - point_ofs + i64::from(tzeros);
    if mantissa_sign {
        mantissa = -mantissa;
    }

    exponent += i64::from(decimals);
    if exponent < 0 {
        return None; // finer than 10^-decimals
    }
    if exponent >= 18 {
        return None; // 10^(18-decimals) or larger
    }
    for _ in 0..exponent {
        if !(-(UPPER_BOUND / 10)..=UPPER_BOUND / 10).contains(&mantissa) {
            return None;
        }
        mantissa *= 10;
    }
    if !(-UPPER_BOUND..=UPPER_BOUND).contains(&mantissa) {
        return None;
    }
    Some(mantissa)
}

/// Core's `AmountFromValue` (`src/rpc/util.cpp`).
///
/// The decimal text is parsed exactly. satd used to round-trip it through
/// `f64` — `format!("{:.8}")` on a number, `f64::from_str` on a string — which
/// was wrong in both directions. Wrong *value*: 5.6% of five-decimal amounts
/// landed a satoshi away from the decimal the caller wrote, because the
/// nearest `f64` to `0.29` is below it. Wrong *domain*: `f64::from_str`
/// accepts `NaN`, and `NaN < 0.0` and `NaN > 21_000_000.0` are both false, so
/// both range guards fell through and `(NaN * 1e8).round() as u64` saturated
/// to `0` — an output worth nothing, built without an error.
pub(crate) fn parse_btc_amount_value(val: &Value) -> Result<Amount, (i32, String)> {
    parse_btc_amount(val)
}

fn parse_btc_amount(val: &Value) -> Result<Amount, (i32, String)> {
    // Core reads the *literal text* of a JSON number (`UniValue::getValStr`),
    // never a parsed double, so a number and its string spelling are the same
    // input to `ParseFixedPoint`.
    let amount_str = match val {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => return Err((-3, "Amount is not a number or string".to_string())),
    };
    let sat = parse_fixed_point(&amount_str, 8).ok_or((-3, "Invalid amount".to_string()))?;
    // Core's `MoneyRange`: `0 <= n <= MAX_MONEY`. Negative amounts fail here,
    // not in the parser.
    const MAX_MONEY: i64 = 21_000_000 * 100_000_000;
    if !(0..=MAX_MONEY).contains(&sat) {
        return Err((-3, "Amount out of range".to_string()));
    }
    Ok(Amount::from_sat(sat as u64))
}

/// `combinerawtransaction` — merge multiple partially-signed raw transactions.
pub fn combine_raw_transaction(hex_txs: &[String]) -> Result<Value, (i32, String)> {
    if hex_txs.is_empty() {
        return Err((-8, "Missing transactions".to_string()));
    }

    // Core reads every one with `DecodeHexTx`'s defaults before merging, and
    // names the one that fails by its index (src/rpc/rawtransaction.cpp).
    let mut txs = Vec::with_capacity(hex_txs.len());
    for (idx, hex_tx) in hex_txs.iter().enumerate() {
        let tx = hex::decode(hex_tx)
            .ok()
            .and_then(|bytes| decode_hex_tx(&bytes))
            .ok_or_else(|| {
                (
                    -22,
                    format!("TX decode failed for tx {idx}. {AT_LEAST_ONE_INPUT}"),
                )
            })?;
        txs.push(tx);
    }
    let mut txs = txs.into_iter();
    let mut combined: Transaction = txs.next().expect("not empty");

    // Merge scriptSig and witness from subsequent txs
    for tx in txs {
        if tx.input.len() != combined.input.len() {
            return Err((-22, "Transaction input count mismatch".to_string()));
        }

        for (i, input) in tx.input.iter().enumerate() {
            if combined.input[i].script_sig.is_empty() && !input.script_sig.is_empty() {
                combined.input[i].script_sig = input.script_sig.clone();
            }
            if combined.input[i].witness.is_empty() && !input.witness.is_empty() {
                combined.input[i].witness = input.witness.clone();
            }
        }
    }

    let raw = crate::validation::decode::serialize_transaction(&combined);
    Ok(Value::String(hex::encode(raw)))
}

/// `decodescript` — decode a hex-encoded script, as Core's `decodescript`
/// (`src/rpc/rawtransaction.cpp`) does: `ScriptToUniv` without `hex`
/// (`asm`, `desc`, `address` when the script has one, `type`), then `p2sh`
/// and `segwit` for a script that can be wrapped.
pub fn decode_script(hex_script: &str, network: bitcoin::Network) -> Result<Value, (i32, String)> {
    let script_bytes =
        hex::decode(hex_script).map_err(|_| (-22, "Script decode failed".to_string()))?;
    let script = bitcoin::ScriptBuf::from_bytes(script_bytes);

    let mut out = script_pubkey_json(&script, network);
    if let Some(obj) = out.as_object_mut() {
        obj.remove("hex");
    }
    // Core emits `p2sh` as the P2SH address that would wrap this script
    // (`GetScriptForDestination(ScriptHash(script))`), omitting it only for a
    // script that cannot be wrapped. An empty string was indistinguishable
    // from "not a valid script", on the field whose whole use is telling you
    // the address to pay.
    if can_wrap_in_p2sh(&script) {
        // `p2sh_from_hash`, not `Address::p2sh`: the latter refuses a script
        // over 520 bytes (the redeemScript push limit), and Core applies no
        // such gate here -- its ceiling is `IsUnspendable()`'s 10,000. Going
        // through the hash directly keeps a 600-byte script's address, which
        // Core returns and satd used to swallow into an empty string and then
        // drop, leaving the caller no address and no error.
        out["p2sh"] = json!(p2sh_address(&script, network));
        if let Some(segwit) = segwit_wrapping(&script) {
            let mut sr = script_pubkey_json(&segwit, network);
            if segwit.is_p2wsh() {
                // Core hands `InferDescriptor` a provider holding the
                // witness script, so a P2WSH wrapping names what it wraps.
                sr["desc"] = json!(crate::rpc::descriptor::infer_p2wsh_descriptor(
                    &script, network
                ));
            }
            sr["p2sh-segwit"] = json!(p2sh_address(&segwit, network));
            out["segwit"] = sr;
        }
    }
    Ok(out)
}

/// The P2SH address paying to `script`, whatever its size.
fn p2sh_address(script: &bitcoin::Script, network: bitcoin::Network) -> String {
    let hash = bitcoin::hashes::Hash::hash(script.as_bytes());
    bitcoin::Address::p2sh_from_hash(bitcoin::ScriptHash::from_raw_hash(hash), network).to_string()
}

/// The witness output `decodescript` reports under `segwit`, for a script
/// [`can_wrap_in_p2sh`] already passed: Core's `can_wrap_P2WSH` and the
/// `segwitScr` it builds. A P2PK or P2PKH script becomes the P2WPKH output
/// of its key, any other bare multisig or nonstandard script the P2WSH
/// output of the script itself. `None` for a script holding an uncompressed
/// key, which segwit's checksig refuses, and for one that is already a
/// witness program.
fn segwit_wrapping(script: &bitcoin::Script) -> Option<bitcoin::ScriptBuf> {
    // `CPubKey(solution).IsCompressed()`: 33 bytes behind 0x02 or 0x03.
    let compressed = |k: &[u8]| k.len() == 33 && matches!(k[0], 0x02 | 0x03);
    match script_type(script) {
        "pubkey" => {
            let key = crate::rpc::descriptor::p2pk_key(script)?;
            compressed(key).then(|| {
                let hash = bitcoin::hashes::hash160::Hash::hash(key);
                bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_raw_hash(hash))
            })
        }
        "pubkeyhash" => {
            let hash =
                <bitcoin::hashes::hash160::Hash as Hash>::from_slice(&script.as_bytes()[3..23])
                    .ok()?;
            Some(bitcoin::ScriptBuf::new_p2wpkh(
                &bitcoin::WPubkeyHash::from_raw_hash(hash),
            ))
        }
        "multisig" => {
            let (_, keys) = crate::rpc::descriptor::bare_multisig(script)?;
            keys.iter()
                .all(|k| compressed(k))
                .then(|| bitcoin::ScriptBuf::new_p2wsh(&script.wscript_hash()))
        }
        "nonstandard" => Some(bitcoin::ScriptBuf::new_p2wsh(&script.wscript_hash())),
        _ => None,
    }
}

/// Bitcoin Core's `can_wrap` from `decodescript`
/// (`src/rpc/rawtransaction.cpp`): whether a P2SH address wrapping this script
/// is worth reporting.
///
/// satd's previous predicate -- "not already P2SH, and at most 520 bytes" --
/// was wrong in both directions. It emitted a P2SH address for scripts that
/// can never be spent (an `OP_RETURN`, a v1 taproot output script, a P2A
/// anchor, an unknown witness program, a truncated push), and it withheld one
/// for a 521-to-10,000-byte redeemScript that Core happily reports.
fn can_wrap_in_p2sh(script: &bitcoin::Script) -> bool {
    // The five `TxoutType`s Core returns false for outright. A v0 witness
    // program of the wrong length is `nonstandard` to Core's `Solver`, not
    // `witness_unknown`, so it can be wrapped.
    if matches!(
        script_type(script),
        "nulldata" | "scripthash" | "witness_unknown" | "witness_v1_taproot" | "anchor"
    ) {
        return false;
    }
    // `!script.HasValidOps() || script.IsUnspendable()`. `IsUnspendable` is
    // a leading `OP_RETURN` whatever follows it, so it also covers the
    // `OP_RETURN` scripts `Solver` calls nonstandard.
    if !has_valid_ops(script) || script.is_op_return() || script.len() > MAX_SCRIPT_SIZE {
        return false;
    }
    // `if (op == OP_CHECKSIGADD || IsOpSuccess(op)) return false;`
    // `OP_CHECKSIGADD` (0xba) is already above `MAX_OPCODE` and so is caught
    // by `HasValidOps`; the OP_SUCCESS opcodes at or below it are not.
    for op in script_opcodes(script) {
        if is_op_success(op) {
            return false;
        }
    }
    true
}

/// Core's `MAX_SCRIPT_SIZE` (`src/script/script.h`), the ceiling
/// `CScript::IsUnspendable` applies.
const MAX_SCRIPT_SIZE: usize = 10_000;

/// Core's `MAX_OPCODE` (`OP_NOP10`).
const MAX_OPCODE: u8 = 0xb9;

/// The opcodes of `script`, ignoring pushed data. `None` is never yielded: a
/// malformed push simply ends the walk, and [`has_valid_ops`] is what reports
/// that separately.
fn script_opcodes(script: &bitcoin::Script) -> impl Iterator<Item = u8> + '_ {
    script
        .instruction_indices()
        .filter_map(|r| r.ok())
        .filter_map(|(i, _)| script.as_bytes().get(i).copied())
}

/// Core's `IsOpSuccess` (`src/script/script.cpp`).
fn is_op_success(op: u8) -> bool {
    op == 80
        || op == 98
        || (126..=129).contains(&op)
        || (131..=134).contains(&op)
        || (137..=138).contains(&op)
        || (141..=142).contains(&op)
        || (149..=153).contains(&op)
        || (187..=254).contains(&op)
}

/// Parse a sighash type string into EcdsaSighashType.
fn parse_sighash_type(
    s: Option<&str>,
) -> Result<bitcoin::sighash::EcdsaSighashType, (i32, String)> {
    use bitcoin::sighash::EcdsaSighashType;
    match s.unwrap_or("ALL") {
        "ALL" => Ok(EcdsaSighashType::All),
        "NONE" => Ok(EcdsaSighashType::None),
        "SINGLE" => Ok(EcdsaSighashType::Single),
        "ALL|ANYONECANPAY" => Ok(EcdsaSighashType::AllPlusAnyoneCanPay),
        "NONE|ANYONECANPAY" => Ok(EcdsaSighashType::NonePlusAnyoneCanPay),
        "SINGLE|ANYONECANPAY" => Ok(EcdsaSighashType::SinglePlusAnyoneCanPay),
        other => Err((-8, format!("Invalid sighash param: {}", other))),
    }
}

/// `signrawtransactionwithkey` — sign a raw transaction with provided private keys.
pub fn sign_raw_transaction_with_key(
    chain_state: &ChainState,
    hex_tx: &str,
    privkeys: &[String],
    prevtxs: Option<&[Value]>,
    sighash_type: Option<&str>,
) -> Result<Value, (i32, String)> {
    // Core's `DecodeHexTx` with its defaults, and its message
    // (src/rpc/rawtransaction.cpp).
    let mut tx: Transaction = hex::decode(hex_tx)
        .ok()
        .and_then(|bytes| decode_hex_tx(&bytes))
        .ok_or_else(|| (-22, send_decode_failed()))?;

    let secp = Secp256k1::new();
    let ecdsa_sighash_type = parse_sighash_type(sighash_type)?;

    // Parse private keys and build pubkey -> secret key lookup
    let mut key_map: std::collections::HashMap<bitcoin::PublicKey, bitcoin::secp256k1::SecretKey> =
        std::collections::HashMap::new();
    // Also track x-only pubkeys for taproot
    let mut xonly_key_map: std::collections::HashMap<
        bitcoin::key::XOnlyPublicKey,
        bitcoin::secp256k1::SecretKey,
    > = std::collections::HashMap::new();

    for wif in privkeys {
        let privkey = bitcoin::PrivateKey::from_wif(wif)
            .map_err(|e| (-5, format!("Invalid private key: {}", e)))?;
        let pubkey = privkey.public_key(&secp);
        let (xonly, _parity) = pubkey.inner.x_only_public_key();
        key_map.insert(pubkey, privkey.inner);
        xonly_key_map.insert(xonly, privkey.inner);
    }

    // Collect prevout information for each input
    let num_inputs = tx.input.len();
    let mut prevouts: Vec<Option<TxOut>> = vec![None; num_inputs];

    // First, populate from user-supplied prevtxs
    if let Some(prev_array) = prevtxs {
        for prev in prev_array {
            let txid: bitcoin::Txid = prev["txid"]
                .as_str()
                .ok_or((-8, "Missing txid in prevtxs".to_string()))?
                .parse()
                .map_err(|_| (-8, "Invalid txid in prevtxs".to_string()))?;
            let vout = prev["vout"]
                .as_u64()
                .ok_or((-8, "Missing vout in prevtxs".to_string()))? as u32;
            let script_hex = prev["scriptPubKey"]
                .as_str()
                .ok_or((-8, "Missing scriptPubKey in prevtxs".to_string()))?;
            let script_bytes = hex::decode(script_hex)
                .map_err(|_| (-8, "Invalid scriptPubKey hex".to_string()))?;
            let script_pubkey = bitcoin::ScriptBuf::from_bytes(script_bytes);

            let amount = if let Some(amt) = prev.get("amount") {
                let btc = json_number_as_f64(amt).ok_or((-8, "Invalid amount".to_string()))?;
                Amount::from_sat((btc * 100_000_000.0) as u64)
            } else {
                Amount::ZERO
            };

            let outpoint = OutPoint { txid, vout };
            for (i, input) in tx.input.iter().enumerate() {
                if input.previous_output == outpoint {
                    prevouts[i] = Some(TxOut {
                        value: amount,
                        script_pubkey: script_pubkey.clone(),
                    });
                }
            }
        }
    }

    // Fill remaining from chain state UTXO set
    for (i, input) in tx.input.iter().enumerate() {
        if prevouts[i].is_none()
            && let Some(coin) = chain_state.get_coin(&input.previous_output)
        {
            prevouts[i] = Some(TxOut {
                value: Amount::from_sat(coin.amount),
                script_pubkey: coin.script_pubkey,
            });
        }
    }

    let mut errors: Vec<Value> = Vec::new();

    // The taproot key-spend sighash (BIP 341) commits to every input's amount
    // and scriptPubKey, so it is only computable when every prevout is known.
    // Never fabricate placeholder prevouts: that yields a consensus-invalid
    // signature while implying the input signed fine. Like Core, taproot
    // inputs stay unsigned (with a per-input error) when any prevout is
    // missing; non-taproot inputs commit only to their own prevout and are
    // unaffected.
    let all_prevouts_known = prevouts.iter().all(Option::is_some);
    let all_prevouts: Vec<TxOut> = if all_prevouts_known {
        prevouts.iter().map(|p| p.clone().unwrap()).collect()
    } else {
        Vec::new()
    };

    // Sign each input (index needed for both prevouts[] and tx.input[] mutation)
    #[allow(clippy::needless_range_loop)]
    for i in 0..num_inputs {
        let prevout = match &prevouts[i] {
            Some(p) => p.clone(),
            None => {
                errors.push(json!({
                    "txid": tx.input[i].previous_output.txid.to_string(),
                    "vout": tx.input[i].previous_output.vout,
                    "error": "Input not found or already spent",
                }));
                continue;
            }
        };

        let script = &prevout.script_pubkey;

        if script.is_p2pkh() {
            // P2PKH: legacy signing
            let cache = bitcoin::sighash::SighashCache::new(&tx);
            let sighash = cache
                .legacy_signature_hash(i, script, ecdsa_sighash_type.to_u32())
                .map_err(|e| (-1, format!("Sighash error: {}", e)))?;

            let msg = bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array());
            // Find which key matches the P2PKH address
            let mut signed = false;
            for (pubkey, secret) in &key_map {
                let expected = bitcoin::ScriptBuf::new_p2pkh(&pubkey.pubkey_hash());
                if expected.as_bytes() == script.as_bytes() {
                    let sig = secp.sign_ecdsa(&msg, secret);
                    let ecdsa_sig = bitcoin::ecdsa::Signature::sighash_all(sig);
                    let mut script_sig = bitcoin::script::Builder::new()
                        .push_slice(ecdsa_sig.serialize())
                        .push_key(pubkey)
                        .into_script();
                    // Override sighash type if not ALL
                    if ecdsa_sighash_type != bitcoin::sighash::EcdsaSighashType::All {
                        script_sig = bitcoin::script::Builder::new()
                            .push_slice(
                                bitcoin::ecdsa::Signature {
                                    signature: sig,
                                    sighash_type: ecdsa_sighash_type,
                                }
                                .serialize(),
                            )
                            .push_key(pubkey)
                            .into_script();
                    }
                    tx.input[i].script_sig = script_sig;
                    signed = true;
                    break;
                }
            }
            if !signed {
                errors.push(json!({
                    "txid": tx.input[i].previous_output.txid.to_string(),
                    "vout": tx.input[i].previous_output.vout,
                    "error": "Unable to sign input, no matching key",
                }));
            }
        } else if script.is_p2wpkh() {
            // P2WPKH: segwit v0 signing
            let mut cache = bitcoin::sighash::SighashCache::new(&tx);
            let mut signed = false;
            for (pubkey, secret) in &key_map {
                let Ok(wpkh) = pubkey.wpubkey_hash() else {
                    continue;
                };
                let expected = bitcoin::ScriptBuf::new_p2wpkh(&wpkh);
                if expected.as_bytes() == script.as_bytes() {
                    let sighash = cache
                        .p2wpkh_signature_hash(i, script, prevout.value, ecdsa_sighash_type)
                        .map_err(|e| (-1, format!("Sighash error: {}", e)))?;
                    let msg = bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array());
                    let sig = secp.sign_ecdsa(&msg, secret);
                    let ecdsa_sig = bitcoin::ecdsa::Signature {
                        signature: sig,
                        sighash_type: ecdsa_sighash_type,
                    };
                    let mut witness = Witness::new();
                    witness.push(ecdsa_sig.serialize());
                    witness.push(pubkey.to_bytes());
                    tx.input[i].witness = witness;
                    signed = true;
                    break;
                }
            }
            if !signed {
                errors.push(json!({
                    "txid": tx.input[i].previous_output.txid.to_string(),
                    "vout": tx.input[i].previous_output.vout,
                    "error": "Unable to sign input, no matching key",
                }));
            }
        } else if script.is_p2sh() {
            // P2SH-P2WPKH: check if any key matches wrapped segwit
            let mut signed = false;
            for (pubkey, secret) in &key_map {
                if let Ok(wpkh) = pubkey.wpubkey_hash() {
                    let redeem_script = bitcoin::ScriptBuf::new_p2wpkh(&wpkh);
                    let expected_p2sh = bitcoin::ScriptBuf::new_p2sh(&redeem_script.script_hash());
                    if expected_p2sh.as_bytes() == script.as_bytes() {
                        let mut cache = bitcoin::sighash::SighashCache::new(&tx);
                        let sighash = cache
                            .p2wpkh_signature_hash(
                                i,
                                &redeem_script,
                                prevout.value,
                                ecdsa_sighash_type,
                            )
                            .map_err(|e| (-1, format!("Sighash error: {}", e)))?;
                        let msg = bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array());
                        let sig = secp.sign_ecdsa(&msg, secret);
                        let ecdsa_sig = bitcoin::ecdsa::Signature {
                            signature: sig,
                            sighash_type: ecdsa_sighash_type,
                        };

                        // P2SH scriptSig pushes the redeem script
                        let redeem_bytes =
                            bitcoin::script::PushBytesBuf::try_from(redeem_script.to_bytes())
                                .map_err(|_| (-1, "Redeem script too large".to_string()))?;
                        tx.input[i].script_sig = bitcoin::script::Builder::new()
                            .push_slice(&redeem_bytes)
                            .into_script();
                        let mut witness = Witness::new();
                        witness.push(ecdsa_sig.serialize());
                        witness.push(pubkey.to_bytes());
                        tx.input[i].witness = witness;
                        signed = true;
                        break;
                    }
                }
            }
            if !signed {
                errors.push(json!({
                    "txid": tx.input[i].previous_output.txid.to_string(),
                    "vout": tx.input[i].previous_output.vout,
                    "error": "Unable to sign input, no matching key",
                }));
            }
        } else if script.is_p2tr() {
            // P2TR key-path: taproot signing. Like Core, try two readings of
            // each key in order: first as a BIP 341/86 internal key (taptweak
            // applied), then as the output key itself with no tweak — the
            // shape of a BIP 352 silent-payment output. The tweaked reading
            // must be tried first so BIP 86 spends keep their meaning.
            if !all_prevouts_known {
                errors.push(json!({
                    "txid": tx.input[i].previous_output.txid.to_string(),
                    "vout": tx.input[i].previous_output.vout,
                    "error": "Unable to sign input, missing spent-output data for the taproot sighash",
                }));
                continue;
            }
            let mut cache = bitcoin::sighash::SighashCache::new(&tx);
            // is_p2tr() guarantees the shape OP_1 OP_PUSHBYTES_32 <output key>.
            let output_key = &script.as_bytes()[2..34];
            let mut chosen: Option<(bitcoin::secp256k1::SecretKey, bool)> = None;
            for (xonly_pub, secret) in &xonly_key_map {
                let expected = bitcoin::ScriptBuf::new_p2tr(&secp, *xonly_pub, None);
                if expected.as_bytes() == script.as_bytes() {
                    chosen = Some((*secret, true));
                    break;
                }
            }
            if chosen.is_none() {
                for (xonly_pub, secret) in &xonly_key_map {
                    if xonly_pub.serialize().as_slice() == output_key {
                        chosen = Some((*secret, false));
                        break;
                    }
                }
            }
            let mut signed = false;
            if let Some((secret, apply_tweak)) = chosen {
                let sighash = cache
                    .taproot_key_spend_signature_hash(
                        i,
                        &bitcoin::sighash::Prevouts::All(&all_prevouts),
                        bitcoin::sighash::TapSighashType::Default,
                    )
                    .map_err(|e| (-1, format!("Taproot sighash error: {}", e)))?;
                let msg = bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array());
                let keypair = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret);
                let sig = if apply_tweak {
                    let tweaked = keypair.tap_tweak(&secp, None);
                    secp.sign_schnorr(&msg, &tweaked.to_keypair())
                } else {
                    secp.sign_schnorr(&msg, &keypair)
                };
                let tap_sig = bitcoin::taproot::Signature {
                    signature: sig,
                    sighash_type: bitcoin::sighash::TapSighashType::Default,
                };
                let mut witness = Witness::new();
                witness.push(tap_sig.serialize());
                tx.input[i].witness = witness;
                signed = true;
            }
            if !signed {
                errors.push(json!({
                    "txid": tx.input[i].previous_output.txid.to_string(),
                    "vout": tx.input[i].previous_output.vout,
                    "error": "Unable to sign input, no matching key",
                }));
            }
        } else {
            errors.push(json!({
                "txid": tx.input[i].previous_output.txid.to_string(),
                "vout": tx.input[i].previous_output.vout,
                "error": "Unsupported script type",
            }));
        }
    }

    let complete = errors.is_empty()
        && tx
            .input
            .iter()
            .all(|inp| !inp.script_sig.is_empty() || !inp.witness.is_empty());
    let raw = crate::validation::decode::serialize_transaction(&tx);

    let mut result = json!({
        "hex": hex::encode(raw),
        "complete": complete,
    });
    if !errors.is_empty() {
        result["errors"] = json!(errors);
    }
    Ok(result)
}

/// Classify a script's type: the `TxoutType` name Core's `Solver`
/// (`script/solver.cpp`) gives it, in Core's order.
pub(crate) fn script_type(script: &bitcoin::Script) -> &'static str {
    use bitcoin::opcodes::all::{OP_PUSHNUM_1, OP_PUSHNUM_16, OP_RETURN};
    let b = script.as_bytes();
    if script.is_p2sh() {
        return "scripthash";
    }
    // `CScript::IsWitnessProgram`: a version opcode, then one direct push of
    // 2 to 40 bytes that ends the script.
    let version = match b.first() {
        Some(0) => Some(0),
        Some(&op) if (OP_PUSHNUM_1.to_u8()..=OP_PUSHNUM_16.to_u8()).contains(&op) => {
            Some(op - OP_PUSHNUM_1.to_u8() + 1)
        }
        _ => None,
    };
    if let Some(version) = version
        && (4..=42).contains(&b.len())
        && b[1] as usize + 2 == b.len()
    {
        let program = &b[2..];
        return match (version, program.len()) {
            (0, 20) => "witness_v0_keyhash",
            (0, 32) => "witness_v0_scripthash",
            (1, 32) => "witness_v1_taproot",
            (1, _) if program == [0x4e, 0x73] => "anchor",
            (0, _) => "nonstandard",
            _ => "witness_unknown",
        };
    }
    // Data carrier: OP_RETURN followed only by pushes (`IsPushOnly`, which
    // counts OP_RESERVED and OP_1NEGATE..OP_16 as pushes).
    if b.first() == Some(&OP_RETURN.to_u8())
        && bitcoin::Script::from_bytes(&b[1..])
            .instructions()
            .all(|insn| match insn {
                Ok(bitcoin::script::Instruction::PushBytes(_)) => true,
                Ok(bitcoin::script::Instruction::Op(op)) => op.to_u8() <= OP_PUSHNUM_16.to_u8(),
                Err(_) => false,
            })
    {
        return "nulldata";
    }
    if crate::rpc::descriptor::p2pk_key(script).is_some_and(pubkey_valid_size) {
        return "pubkey";
    }
    if script.is_p2pkh() {
        return "pubkeyhash";
    }
    if crate::rpc::descriptor::bare_multisig(script)
        .is_some_and(|(_, keys)| keys.into_iter().all(pubkey_valid_size))
    {
        return "multisig";
    }
    "nonstandard"
}

/// Core's `CPubKey::ValidSize`: the length the prefix byte calls for, 33 for
/// 0x02/0x03 and 65 for 0x04/0x06/0x07. The key need not be on the curve.
fn pubkey_valid_size(key: &[u8]) -> bool {
    match key.first() {
        Some(0x02 | 0x03) => key.len() == 33,
        Some(0x04 | 0x06 | 0x07) => key.len() == 65,
        _ => false,
    }
}

/// Whether one of `tx`'s outputs is still an unspent coin: how Core tells
/// that a transaction is already confirmed, from the UTXO set alone
/// (`BroadcastTransaction`, src/node/transaction.cpp, and `PreChecks`'
/// `txn-already-known`, src/validation.cpp).
pub fn has_output_in_utxo_set(chain_state: &ChainState, tx: &Transaction) -> bool {
    let txid = tx.compute_txid();
    (0..tx.output.len() as u32).any(|vout| chain_state.get_coin(&OutPoint { txid, vout }).is_some())
}

/// What a transaction's inputs are worth minus what its outputs pay, with
/// each input found in the UTXO set or among the pool's outputs. `None` when
/// an input is found in neither or the outputs pay more than the inputs.
fn fee_from_inputs(chain_state: &ChainState, mempool: &Mempool, tx: &Transaction) -> Option<u64> {
    let mut sum_in: u64 = 0;
    for input in &tx.input {
        let op = input.previous_output;
        let value = match chain_state.get_coin(&op) {
            Some(coin) => coin.amount,
            None => mempool.with_entries(|entries| {
                entries
                    .get(&op.txid)
                    .and_then(|e| e.tx.output.get(op.vout as usize))
                    .map(|o| o.value.to_sat())
            })?,
        };
        sum_in = sum_in.checked_add(value)?;
    }
    let sum_out = tx
        .output
        .iter()
        .try_fold(0u64, |acc, o| acc.checked_add(o.value.to_sat()))?;
    sum_in.checked_sub(sum_out)
}

/// `sendrawtransaction`'s checks before it submits, in the order of Core's
/// `BroadcastTransaction` (src/node/transaction.cpp):
///
/// 1. An output still in the UTXO set means the transaction is confirmed:
///    `-27`. This reads the coins, as Core does, so it holds with or without
///    `-txindex`; the txindex also finds a transaction whose outputs are all
///    spent, which Core answers as missing inputs.
/// 2. With a `maxfeerate` (non-zero `max_fee_rate_sat_per_kvb`), a dry run
///    prices the transaction, and a fee above the cap is `-25`.
///
/// The dry run does not decide acceptance. `test_accept` does not consult
/// the policy engine, so with a ruleset loaded the submission can admit a
/// transaction the dry run refused (an `allow` rule forgiving a standardness
/// failure, or `allowquarantined`). The cap still applies to it: the fee is
/// then worked out from the inputs. Without a ruleset the submission refuses
/// whatever the dry run refused and reports why.
pub fn send_raw_transaction_preflight(
    chain_state: &ChainState,
    mempool: &Mempool,
    tx: &Transaction,
    max_fee_rate_sat_per_kvb: u64,
) -> Result<(), (i32, String)> {
    if has_output_in_utxo_set(chain_state, tx) {
        return Err((-27, "Transaction outputs already in utxo set".to_string()));
    }
    // Core: a zero fee rate makes `max_tx_fee` zero, and it skips the dry run.
    if max_fee_rate_sat_per_kvb == 0 {
        return Ok(());
    }
    use crate::mempool::pool::MempoolError;
    let priced = match mempool.test_accept(tx, chain_state, chain_state.script_verifier()) {
        Ok((_txid, vsize, fee)) => Some((fee, vsize as u64)),
        // Already in the pool: the submission re-announces the resident one.
        Err(MempoolError::AlreadyExists | MempoolError::SameNonWitnessData) => None,
        Err(_) if mempool.has_policy() => fee_from_inputs(chain_state, mempool, tx).map(|fee| {
            (
                fee,
                crate::mempool::policy::weight_to_vsize(tx.weight().to_wu()),
            )
        }),
        Err(_) => None,
    };
    if let Some((fee, vsize)) = priced {
        let feerate_sat_per_kvb = fee.saturating_mul(1000) / vsize.max(1);
        if feerate_sat_per_kvb > max_fee_rate_sat_per_kvb {
            return Err((
                -25,
                "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)".to_string(),
            ));
        }
    }
    Ok(())
}

/// Core's `DEFAULT_MAX_RAW_TX_FEE_RATE` (src/node/transaction.h): 0.10
/// BTC/kvB, `sendrawtransaction`'s and `submitpackage`'s default
/// `maxfeerate`, in sat/kvB.
pub const DEFAULT_MAX_RAW_TX_FEE_RATE_SAT_PER_KVB: u64 = 10_000_000;

/// Core's reason for an unspendable output above `maxburnamount`
/// (`sendrawtransaction` and `submitpackage`, src/rpc/mempool.cpp).
pub const MAX_BURN_EXCEEDED: &str =
    "Unspendable output exceeds maximum configured by user (maxburnamount)";

/// The `maxburnamount` check of `sendrawtransaction` and `submitpackage`:
/// any one unspendable output (see [`is_burn_output`]) worth more than
/// `max_burn_sat` refuses the transaction, `-25`.
pub fn check_max_burn_amount(tx: &Transaction, max_burn_sat: u64) -> Result<(), (i32, String)> {
    if tx
        .output
        .iter()
        .any(|out| is_burn_output(out) && out.value.to_sat() > max_burn_sat)
    {
        return Err((-25, MAX_BURN_EXCEEDED.to_string()));
    }
    Ok(())
}

/// `sendrawtransaction`'s checks with its default arguments, for a surface
/// that has no way to pass them: Electrum `blockchain.transaction.broadcast`
/// and Esplora `POST /tx`. A wallet pointed at a server that forwards to
/// Core's `sendrawtransaction` with its defaults gets these refusals, and
/// gets them from satd too: `maxburnamount` 0, then the confirmed check and
/// `maxfeerate` 0.10 BTC/kvB of [`send_raw_transaction_preflight`].
pub fn broadcast_default_checks(
    chain_state: &ChainState,
    mempool: &Mempool,
    tx: &Transaction,
) -> Result<(), (i32, String)> {
    check_max_burn_amount(tx, 0)?;
    send_raw_transaction_preflight(
        chain_state,
        mempool,
        tx,
        DEFAULT_MAX_RAW_TX_FEE_RATE_SAT_PER_KVB,
    )
}

/// True when an output should be counted toward the burn amount for the
/// `sendrawtransaction` `maxburnamount` check. Matches Core's
/// `(out.scriptPubKey.IsUnspendable() || !out.scriptPubKey.HasValidOps())`
/// (src/rpc/mempool.cpp).
///
/// - `IsUnspendable`: OP_RETURN (first byte == 0x6a), or script > 10,000 bytes
/// - `HasValidOps`: all opcodes in the script are defined (not OP_INVALIDOPCODE
///   0xff or other undefined opcode numbers)
pub fn is_burn_output(txout: &TxOut) -> bool {
    let script = &txout.script_pubkey;
    // OP_RETURN: unspendable.
    if script.is_op_return() {
        return true;
    }
    // Oversized script: unspendable.
    if script.len() > 10_000 {
        return true;
    }
    // Invalid opcodes: !HasValidOps(). Core iterates the script's opcodes
    // and returns false if any `GetOp` produces an opcode >=
    // FIRST_UNDEFINED_OP_VALUE. In practice, the only way to produce an
    // undefined opcode in a raw script is to embed 0xff (OP_INVALIDOPCODE)
    // or other undefined values. We check byte-by-byte for the presence
    // of bytes that represent undefined opcodes when encountered outside
    // of push data.
    !has_valid_ops(script)
}

/// Core's `CScript::HasValidOps` (`src/script/script.cpp`):
///
/// ```cpp
/// while (it < end()) {
///     if (!GetOp(it, opcode, item) || opcode > MAX_OPCODE
///         || item.size() > MAX_SCRIPT_ELEMENT_SIZE) return false;
/// }
/// ```
///
/// Three conditions, and satd checked only a corner of one: it rejected the
/// single byte `0xff` and accepted every other undefined opcode, every
/// truncated push, and every oversized pushed element. `MAX_OPCODE` is
/// `OP_NOP10` (0xb9), so everything above it -- `OP_CHECKSIGADD` at 0xba
/// included -- makes a script invalid-ops in Core.
fn has_valid_ops(script: &bitcoin::Script) -> bool {
    const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;
    for instr in script.instructions() {
        match instr {
            // Core's `GetOp` returned false: a truncated or malformed push.
            Err(_) => return false,
            Ok(bitcoin::script::Instruction::PushBytes(b)) => {
                if b.len() > MAX_SCRIPT_ELEMENT_SIZE {
                    return false;
                }
            }
            Ok(bitcoin::script::Instruction::Op(op)) => {
                if op.to_u8() > MAX_OPCODE {
                    return false;
                }
            }
        }
    }
    true
}

/// `gettxoutproof` — return a hex-encoded merkle-block proof that one or more
/// transactions are included in a block.
///
/// Without an explicit `blockhash`, the block is located by scanning the UTXO
/// set for an unspent output of one of the txids; with `-txindex` the txindex
/// is consulted instead. All txids must reside in the same block.
/// The most outputs one transaction can have and still fit in a block: the
/// serialized form of an output is at least 9 bytes (8-byte value plus an
/// empty script's length prefix), so a 4 MWU block bounds the count.
const MAX_OUTPUTS_PER_BLOCK: u32 = 4_000_000 / 4 / 9;

pub fn get_tx_out_proof(
    chain_state: &ChainState,
    txids: &[String],
    blockhash_str: Option<&str>,
) -> Result<Value, (i32, String)> {
    use crate::storage::blockindex::BlockStatus;
    use bitcoin::consensus::serialize;
    use std::collections::HashSet;

    if txids.is_empty() {
        return Err((-8, "Parameter 'txids' cannot be empty".into()));
    }

    // Parse + validate txids and check for duplicates.
    let mut parsed_txids: Vec<bitcoin::Txid> = Vec::with_capacity(txids.len());
    let mut seen = HashSet::new();
    for raw in txids {
        let txid: bitcoin::Txid = crate::rpc::util::parse_hash_v(raw, "txid")?;
        if !seen.insert(txid) {
            return Err((-8, "Invalid parameter, duplicated txid".into()));
        }
        parsed_txids.push(txid);
    }

    // Resolve the block hash.
    let block_hash: bitcoin::BlockHash = if let Some(bh) = blockhash_str {
        crate::rpc::util::parse_hash_v(bh, "blockhash")?
    } else {
        // No explicit blockhash — try to find the block via txindex or UTXO.
        let mut found_hash: Option<bitcoin::BlockHash> = None;

        // Try txindex first.
        if chain_state.store_ref().has_txindex() {
            for txid in &parsed_txids {
                if let Some(bh) = chain_state.store_ref().get_tx_location(txid) {
                    found_hash = Some(bh);
                    break;
                }
            }
        }

        // Fall back to UTXO set: scan outputs of each txid for an unspent
        // coin, then look up its confirming block.
        //
        // The bound is the most outputs a transaction can have and still fit
        // in a block, not an arbitrary 100. A transaction whose only unspent
        // output is at index 100 or beyond reported "Transaction not yet in
        // block" for a transaction that is very much in one — and a paying
        // transaction with a long output list is exactly the shape a batching
        // service produces.
        if found_hash.is_none() {
            'outer: for txid in &parsed_txids {
                for vout in 0..MAX_OUTPUTS_PER_BLOCK {
                    let outpoint = OutPoint { txid: *txid, vout };
                    if let Some(coin) = chain_state.get_coin(&outpoint) {
                        // The coin is confirmed at `coin.height`; look up the
                        // block at that height. The indexed lookup is enough
                        // here: every requested txid is checked against the
                        // block's actual contents below, so a candidate that
                        // is not the active block fails closed with "Not all
                        // transactions found" rather than producing a proof.
                        if let Some(bh) =
                            chain_state.active_chain_hash_at_height_indexed(coin.height)
                        {
                            found_hash = Some(bh);
                            break 'outer;
                        }
                    }
                }
            }
        }

        found_hash.ok_or_else(|| (-5i32, "Transaction not yet in block".to_string()))?
    };

    // Verify the block index entry exists and has full data.
    let entry = chain_state
        .get_block_index(&block_hash)
        .ok_or((-5i32, "Block not found".to_string()))?;

    if entry.status == BlockStatus::HeaderOnly || entry.status == BlockStatus::Pruned {
        return Err((-1, "Block not available (not fully downloaded)".into()));
    }

    // Load the block. A stripped one still proves: the proof needs only the
    // header and the txids, which its strip record holds.
    let stored = chain_state.get_stored_block(&block_hash).ok_or((
        -1i32,
        "Block not available (not fully downloaded)".to_string(),
    ))?;

    // Build a set of the block's txids for the predicate.
    let block_txids: Vec<bitcoin::Txid> = stored.txids();

    // Verify all requested txids are in this block.
    let block_txid_set: HashSet<bitcoin::Txid> = block_txids.iter().copied().collect();
    for txid in &parsed_txids {
        if !block_txid_set.contains(txid) {
            return Err((
                -5,
                "Not all transactions found in specified or retrieved block".into(),
            ));
        }
    }

    let target_set: HashSet<bitcoin::Txid> = parsed_txids.iter().copied().collect();
    let merkle_block = bitcoin::MerkleBlock::from_header_txids_with_predicate(
        &stored.block.header,
        &block_txids,
        |txid| target_set.contains(txid),
    );

    Ok(Value::String(hex::encode(serialize(&merkle_block))))
}

/// `verifytxoutproof` — verify a merkle-block proof and return the txids it
/// proves, or an empty array if the proof is invalid.
pub fn verify_tx_out_proof(
    chain_state: &ChainState,
    proof_hex: &str,
) -> Result<Value, (i32, String)> {
    use bitcoin::consensus::deserialize;

    let proof_bytes = hex::decode(proof_hex).map_err(|_| (-22i32, "Invalid hex".to_string()))?;
    let merkle_block: bitcoin::MerkleBlock =
        deserialize(&proof_bytes).map_err(|_| (-22i32, "Invalid proof".to_string()))?;

    let mut matches: Vec<bitcoin::Txid> = Vec::new();
    let mut indices: Vec<u32> = Vec::new();

    if merkle_block
        .extract_matches(&mut matches, &mut indices)
        .is_err()
    {
        return Ok(json!([]));
    }

    // Core (`rpc/txoutproof.cpp`) requires the block to be **on the active
    // chain**, not merely indexed, and throws `-5 Block not found in chain`
    // when it is not — a proof against a stale branch proves nothing about
    // the chain the caller is asking about. satd accepted any indexed block
    // and returned the txids, so a proof built on a fork read as valid.
    let block_hash = merkle_block.header.block_hash();
    let entry = chain_state
        .get_block_index(&block_hash)
        .filter(|e| e.num_tx > 0)
        .filter(|e| chain_state.active_chain_contains(&block_hash, e.height))
        .ok_or((-5i32, "Block not found in chain".to_string()))?;

    // Core also requires the proof to cover the whole block:
    // `pindex->nTx == merkleBlock.txn.GetNumTransactions()`. A proof built
    // over a different transaction count describes a different tree.
    if entry.num_tx as usize != merkle_block.txn.num_transactions() as usize {
        return Ok(json!([]));
    }

    // Load the block and verify each matched txid actually exists in it.
    // Without this, a crafted proof that sets nTransactions=1 and
    // vHash=[merkleRoot] would claim the merkle root itself is a
    // transaction — a tree-climbing attack.
    let stored = match chain_state.get_stored_block(&block_hash) {
        Some(b) => b,
        None => return Ok(json!([])),
    };
    let block_txid_set: std::collections::HashSet<bitcoin::Txid> =
        stored.txids().into_iter().collect();
    let verified: Vec<String> = matches
        .iter()
        .filter(|txid| block_txid_set.contains(*txid))
        .map(|t| t.to_string())
        .collect();
    Ok(json!(verified))
}

#[cfg(test)]
#[path = "rawtx_mempoolrpc_tests.rs"]
mod mempoolrpc_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mempool::pool::Mempool;
    use bitcoin::hashes::Hash;

    /// `decodescript.p2sh` is emitted exactly when Core's `can_wrap` says so.
    ///
    /// satd's predicate was "not already P2SH, and at most 520 bytes", which
    /// is wrong in both directions: it minted an address for scripts that can
    /// never be spent, and withheld one for a redeemScript Core reports.
    #[test]
    fn decodescript_p2sh_follows_cores_can_wrap() {
        let net = bitcoin::Network::Regtest;
        let p2sh_of = |hex: &str| -> Option<String> {
            let r = decode_script(hex, net).expect("decodes");
            r.get("p2sh").and_then(|v| v.as_str()).map(str::to_string)
        };

        // Wrappable: Core's MULTISIG / NONSTANDARD / PUBKEY / PUBKEYHASH /
        // WITNESS_V0_* arm.
        assert!(
            p2sh_of("51").is_some(),
            "OP_TRUE is nonstandard and wrappable"
        );
        // P2WPKH output script: OP_0 <20 bytes>.
        assert!(p2sh_of("0014000102030405060708090a0b0c0d0e0f10111213").is_some());

        // The five types Core refuses outright.
        assert_eq!(p2sh_of("6a04deadbeef"), None, "NULL_DATA is unspendable");
        assert_eq!(
            p2sh_of("a914000102030405060708090a0b0c0d0e0f1011121387"),
            None,
            "SCRIPTHASH"
        );
        assert_eq!(
            p2sh_of(&format!("5120{}", "ab".repeat(32))),
            None,
            "WITNESS_V1_TAPROOT"
        );
        assert_eq!(p2sh_of("51024e73"), None, "ANCHOR");
        assert_eq!(
            p2sh_of("5214000102030405060708090a0b0c0d0e0f10111213"),
            None,
            "WITNESS_UNKNOWN"
        );

        // `!HasValidOps()`: a truncated push, and an undefined opcode.
        assert_eq!(p2sh_of("4c"), None, "a truncated PUSHDATA1");
        assert_eq!(p2sh_of("ff"), None, "OP_INVALIDOPCODE");
        assert_eq!(p2sh_of("ba"), None, "OP_CHECKSIGADD is above MAX_OPCODE");

        // `IsOpSuccess` at or below MAX_OPCODE, which HasValidOps lets past.
        assert_eq!(p2sh_of("50"), None, "opcode 80 is OP_SUCCESS");
        assert_eq!(p2sh_of("62"), None, "opcode 98 is OP_SUCCESS");

        // Core has no 520-byte gate here -- its ceiling is `IsUnspendable`'s
        // 10,000 -- so a 600-byte redeemScript gets an address. satd used to
        // swallow rust-bitcoin's refusal into an empty string and drop it,
        // leaving the caller no address and no error.
        assert!(
            p2sh_of(&"51".repeat(600)).is_some(),
            "a 600-byte redeemScript is wrappable"
        );
        assert_eq!(
            p2sh_of(&"51".repeat(10_001)),
            None,
            "over IsUnspendable's 10,000 bytes"
        );
    }

    #[test]
    fn test_getmempoolinfo_empty() {
        let mp = Mempool::new(1_000_000, 0);
        let info = get_mempool_info(&mp);

        assert_eq!(info["size"], 0);
        assert_eq!(info["bytes"], 0);
        // No load has been attempted on a pool built here.
        assert_eq!(info["loaded"], false);
        assert_eq!(info["maxmempool"], 1_000_000);
    }

    #[test]
    fn test_decode_raw_transaction() {
        use bitcoin::blockdata::locktime::absolute::LockTime;

        // Build a simple transaction
        let tx = Transaction {
            version: Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([0xab; 32]),
                    ),
                    vout: 0,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![
                        0x76, 0xa9, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0x88, 0xac,
                    ]),
                },
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                },
            ],
        };

        // Encode to hex
        let raw = bitcoin::consensus::serialize(&tx);
        let hex_tx = hex::encode(&raw);

        // Decode via the RPC function
        let result = decode_raw_transaction(&hex_tx, None, bitcoin::Network::Regtest).unwrap();

        // Verify txid matches
        let expected_txid = tx.compute_txid().to_string();
        assert_eq!(result["txid"], expected_txid);

        // Verify vin and vout counts
        assert_eq!(result["vin"].as_array().unwrap().len(), 1);
        assert_eq!(result["vout"].as_array().unwrap().len(), 2);

        // Verify version
        assert_eq!(result["version"], 2);
    }

    /// Helper: create a chain state for tests that use prevtxs (chain state won't be queried).
    fn make_chain_state() -> (crate::chain::state::ChainState, std::path::PathBuf) {
        crate::chain::state::tests::make_chain_state()
    }

    /// A proof for a block on the active chain verifies; the same proof stops
    /// verifying once that block is reorged off.
    ///
    /// Core's `verifytxoutproof` requires `ActiveChain().Contains(pindex)`
    /// (v31.1 `src/rpc/txoutproof.cpp:161-162`); satd's check is
    /// `ChainState::active_chain_contains`, which reads the height index first
    /// and walks the chain only before answering no. The reorg half is what
    /// proves the check is still a membership test and not just an index
    /// lookup: after the reorg the displaced block is still in the block index,
    /// with data, at a height the new chain also occupies.
    #[test]
    fn verify_tx_out_proof_follows_the_active_chain_across_a_reorg() {
        use crate::chain::state::tests::build_test_block;

        let (cs, dir) = make_chain_state();
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).block_hash();

        // Active chain: genesis -> A1 -> A2.
        let a1 = build_test_block(genesis, 1, 1_300_000_001);
        let a1_hash = cs.accept_block(&a1).expect("accept A1").hash();
        let a2 = build_test_block(a1_hash, 2, 1_300_000_002);
        cs.accept_block(&a2).expect("accept A2");

        let a1_txid = a1.txdata[0].compute_txid().to_string();
        let proof = get_tx_out_proof(
            &cs,
            std::slice::from_ref(&a1_txid),
            Some(&a1_hash.to_string()),
        )
        .expect("proof for an active block");
        let proof_hex = proof.as_str().expect("proof is a hex string").to_string();

        let verified = verify_tx_out_proof(&cs, &proof_hex).expect("verifies on the active chain");
        assert_eq!(
            verified.as_array().expect("array of txids").len(),
            1,
            "the proof covers exactly the coinbase"
        );
        assert_eq!(verified[0], a1_txid);

        // Reorg A off with a heavier B chain: genesis -> B1 -> B2 -> B3.
        let b1 = build_test_block(genesis, 1, 1_300_000_011);
        let b1_hash = cs.accept_block(&b1).expect("accept B1").hash();
        let b2 = build_test_block(b1_hash, 2, 1_300_000_012);
        let b2_hash = cs.accept_block(&b2).expect("accept B2").hash();
        let b3 = build_test_block(b2_hash, 3, 1_300_000_013);
        let b3_hash = cs.accept_block(&b3).expect("accept B3").hash();
        assert_eq!(cs.tip_hash(), b3_hash, "premise: the B chain won");
        assert!(
            cs.get_block_index(&a1_hash).is_some(),
            "premise: A1 is still indexed, just no longer on the chain"
        );

        let err =
            verify_tx_out_proof(&cs, &proof_hex).expect_err("A1 is no longer on the active chain");
        assert_eq!(err.0, -5);
        assert_eq!(err.1, "Block not found in chain");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Helper: generate a key pair and return (WIF, pubkey, secret_key).
    fn test_keypair() -> (String, bitcoin::PublicKey, bitcoin::secp256k1::SecretKey) {
        let secp = Secp256k1::new();
        // Well-known test key: secret = 1
        let mut key_bytes = [0u8; 32];
        key_bytes[31] = 1;
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&key_bytes).unwrap();
        let pk = bitcoin::PublicKey::from_private_key(
            &secp,
            &bitcoin::PrivateKey {
                compressed: true,
                network: bitcoin::NetworkKind::Test,
                inner: sk,
            },
        );
        let wif = bitcoin::PrivateKey {
            compressed: true,
            network: bitcoin::NetworkKind::Test,
            inner: sk,
        }
        .to_wif();
        (wif, pk, sk)
    }

    /// Build an unsigned tx spending a fake outpoint to a burn output.
    fn unsigned_tx(outpoint: OutPoint) -> Transaction {
        Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence(0xffff_fffd),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(49_9900_0000),
                script_pubkey: bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros()),
            }],
        }
    }

    /// `combinerawtransaction` and `signrawtransactionwithkey` read their hex
    /// with Core's `DecodeHexTx`, which takes `version | 00 00 | lock_time`
    /// as a transaction with no inputs (#1242); rust-bitcoin refuses it.
    ///
    /// Both write it back as Core does, without the marker and flag. Both
    /// read only the extended form, as `DecodeHexTx`'s defaults do, so
    /// `createrawtransaction`'s answer with no inputs and an output, which
    /// only the legacy reading makes sense of, is a decode failure, with
    /// Core's message. Every answer is a Core v31.1 regtest node's.
    #[test]
    fn hex_rpcs_read_a_transaction_with_no_inputs_as_core_does() {
        const EMPTY: &str = "02000000000000000000";
        let combined = combine_raw_transaction(&[EMPTY.to_string(), EMPTY.to_string()]);
        assert_eq!(combined, Ok(json!(EMPTY)));
        let (cs, _dir) = make_chain_state();
        let signed = sign_raw_transaction_with_key(&cs, EMPTY, &[], None, None).unwrap();
        assert_eq!(signed["hex"], json!(EMPTY), "{signed}");
        assert_eq!(signed["complete"], json!(true), "{signed}");

        let data = create_raw_transaction(
            &[],
            &json!([{"data": "00"}]),
            None,
            None,
            None,
            bitcoin::Network::Regtest,
        )
        .unwrap();
        let data = data.as_str().unwrap().to_string();
        assert_eq!(data, "0200000000010000000000000000036a010000000000");
        assert_eq!(
            combine_raw_transaction(std::slice::from_ref(&data)),
            Err((
                -22,
                "TX decode failed for tx 0. Make sure the tx has at least one input.".to_string()
            ))
        );
        assert_eq!(
            combine_raw_transaction(&[EMPTY.to_string(), data.clone()]),
            Err((
                -22,
                "TX decode failed for tx 1. Make sure the tx has at least one input.".to_string()
            ))
        );
        assert_eq!(
            sign_raw_transaction_with_key(&cs, &data, &[], None, None),
            Err((
                -22,
                "TX decode failed. Make sure the tx has at least one input.".to_string()
            ))
        );
        assert_eq!(
            sign_raw_transaction_with_key(&cs, "zz", &[], None, None),
            Err((
                -22,
                "TX decode failed. Make sure the tx has at least one input.".to_string()
            ))
        );
    }

    /// `createrawtransaction` with no inputs writes Core's bytes, and
    /// `decoderawtransaction` reads them back (by the legacy reading) and
    /// measures them as Core does: no marker and flag, hash = txid.
    #[test]
    fn a_transaction_with_no_inputs_round_trips_and_is_measured_as_core_does() {
        let net = bitcoin::Network::Regtest;
        let empty = create_raw_transaction(&[], &json!([]), None, None, None, net).unwrap();
        assert_eq!(empty, json!("02000000000000000000"));
        let d = decode_raw_transaction(empty.as_str().unwrap(), None, net).unwrap();
        let txid = "4ebd325a4b394cff8c57e8317ccf5a8d0e2bdf1b8526f8aad6c8e43d8240621a";
        assert_eq!(
            (&d["txid"], &d["hash"]),
            (&json!(txid), &json!(txid)),
            "{d}"
        );
        assert_eq!(
            (&d["size"], &d["vsize"], &d["weight"]),
            (&json!(10), &json!(10), &json!(40)),
            "{d}"
        );

        let data =
            create_raw_transaction(&[], &json!([{"data": "00"}]), None, None, None, net).unwrap();
        let d = decode_raw_transaction(data.as_str().unwrap(), None, net).unwrap();
        let txid = "a3d7f8ae2affadf33258cb830bcccd1451cfc122d766ec5e8e9922c5e4ad60a9";
        assert_eq!(
            (&d["txid"], &d["hash"]),
            (&json!(txid), &json!(txid)),
            "{d}"
        );
        assert_eq!(
            (&d["size"], &d["vsize"], &d["weight"]),
            (&json!(22), &json!(22), &json!(88)),
            "{d}"
        );
        assert_eq!(d["vout"][0]["scriptPubKey"]["hex"], json!("6a0100"), "{d}");
        // Core: forcing the extended reading fails.
        assert_eq!(
            decode_raw_transaction(data.as_str().unwrap(), Some(true), net),
            Err((-22, "TX decode failed".to_string()))
        );
    }

    #[test]
    fn test_sign_p2wpkh() {
        let (cs, _dir) = make_chain_state();
        let (wif, pk, _sk) = test_keypair();

        let outpoint = OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };
        let tx = unsigned_tx(outpoint);
        let hex_tx = hex::encode(bitcoin::consensus::serialize(&tx));

        let script_pubkey = bitcoin::ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap());
        let prevtxs = vec![json!({
            "txid": outpoint.txid.to_string(),
            "vout": 0,
            "scriptPubKey": hex::encode(script_pubkey.as_bytes()),
            "amount": 50.0,
        })];

        let result =
            sign_raw_transaction_with_key(&cs, &hex_tx, &[wif], Some(&prevtxs), None).unwrap();

        assert_eq!(result["complete"], true);
        // The signed tx should be longer than the unsigned tx
        assert!(result["hex"].as_str().unwrap().len() > hex_tx.len());

        // Verify the signed tx deserializes and has a witness
        let signed_bytes = hex::decode(result["hex"].as_str().unwrap()).unwrap();
        let signed_tx: Transaction = bitcoin::consensus::deserialize(&signed_bytes).unwrap();
        assert!(!signed_tx.input[0].witness.is_empty());
        assert_eq!(signed_tx.input[0].witness.len(), 2); // [sig, pubkey]
    }

    #[test]
    fn test_sign_p2pkh() {
        let (cs, _dir) = make_chain_state();
        let (wif, pk, _sk) = test_keypair();

        let outpoint = OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };
        let tx = unsigned_tx(outpoint);
        let hex_tx = hex::encode(bitcoin::consensus::serialize(&tx));

        let script_pubkey = bitcoin::ScriptBuf::new_p2pkh(&pk.pubkey_hash());
        let prevtxs = vec![json!({
            "txid": outpoint.txid.to_string(),
            "vout": 0,
            "scriptPubKey": hex::encode(script_pubkey.as_bytes()),
            "amount": 50.0,
        })];

        let result =
            sign_raw_transaction_with_key(&cs, &hex_tx, &[wif], Some(&prevtxs), None).unwrap();

        assert_eq!(result["complete"], true);

        let signed_bytes = hex::decode(result["hex"].as_str().unwrap()).unwrap();
        let signed_tx: Transaction = bitcoin::consensus::deserialize(&signed_bytes).unwrap();
        assert!(!signed_tx.input[0].script_sig.is_empty());
    }

    #[test]
    fn test_sign_p2tr_keypath() {
        let (cs, _dir) = make_chain_state();
        let (wif, pk, _sk) = test_keypair();

        let secp = Secp256k1::new();
        let (xonly, _parity) = pk.inner.x_only_public_key();
        let script_pubkey = bitcoin::ScriptBuf::new_p2tr(&secp, xonly, None);

        let outpoint = OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };
        let tx = unsigned_tx(outpoint);
        let hex_tx = hex::encode(bitcoin::consensus::serialize(&tx));

        let prevtxs = vec![json!({
            "txid": outpoint.txid.to_string(),
            "vout": 0,
            "scriptPubKey": hex::encode(script_pubkey.as_bytes()),
            "amount": 50.0,
        })];

        let result =
            sign_raw_transaction_with_key(&cs, &hex_tx, &[wif], Some(&prevtxs), None).unwrap();

        assert_eq!(result["complete"], true);

        let signed_bytes = hex::decode(result["hex"].as_str().unwrap()).unwrap();
        let signed_tx: Transaction = bitcoin::consensus::deserialize(&signed_bytes).unwrap();
        assert_eq!(signed_tx.input[0].witness.len(), 1); // [schnorr_sig]
    }

    /// Recompute the key-spend sighash of `signed_tx` input 0 and verify its
    /// witness signature under `expect_key`.
    fn assert_keyspend_sig_verifies(
        signed_tx: &Transaction,
        prevout_spk: &bitcoin::Script,
        expect_key: &bitcoin::key::XOnlyPublicKey,
    ) {
        let secp = Secp256k1::new();
        let prevout = TxOut {
            value: Amount::from_sat(50_0000_0000),
            script_pubkey: prevout_spk.into(),
        };
        let mut cache = bitcoin::sighash::SighashCache::new(signed_tx);
        let sighash = cache
            .taproot_key_spend_signature_hash(
                0,
                &bitcoin::sighash::Prevouts::All(&[prevout]),
                bitcoin::sighash::TapSighashType::Default,
            )
            .unwrap();
        let msg = bitcoin::secp256k1::Message::from_digest(sighash.to_byte_array());
        let sig =
            bitcoin::secp256k1::schnorr::Signature::from_slice(&signed_tx.input[0].witness[0])
                .unwrap();
        secp.verify_schnorr(&sig, &msg, expect_key)
            .expect("signature must verify under the output key");
    }

    #[test]
    fn test_sign_p2tr_untweaked_keypath() {
        // The output key IS the signing key, no taptweak — the shape of a
        // BIP 352 silent-payment output (#609).
        let (cs, _dir) = make_chain_state();
        let (wif, pk, _sk) = test_keypair();

        let (xonly, _parity) = pk.inner.x_only_public_key();
        let script_pubkey = bitcoin::ScriptBuf::new_p2tr_tweaked(
            bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(xonly),
        );

        let outpoint = OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };
        let tx = unsigned_tx(outpoint);
        let hex_tx = hex::encode(bitcoin::consensus::serialize(&tx));

        let prevtxs = vec![json!({
            "txid": outpoint.txid.to_string(),
            "vout": 0,
            "scriptPubKey": hex::encode(script_pubkey.as_bytes()),
            "amount": 50.0,
        })];

        let result =
            sign_raw_transaction_with_key(&cs, &hex_tx, &[wif], Some(&prevtxs), None).unwrap();

        assert_eq!(
            result["complete"], true,
            "untweaked P2TR input did not sign: {}",
            result["errors"]
        );

        let signed_bytes = hex::decode(result["hex"].as_str().unwrap()).unwrap();
        let signed_tx: Transaction = bitcoin::consensus::deserialize(&signed_bytes).unwrap();
        assert_eq!(signed_tx.input[0].witness.len(), 1);
        // A taptweaked signature would verify under taptweak(P), not P.
        assert_keyspend_sig_verifies(&signed_tx, &script_pubkey, &xonly);
    }

    #[test]
    fn test_sign_p2tr_missing_sibling_prevout_leaves_input_unsigned() {
        // The BIP 341 key-spend sighash commits to every input's prevout.
        // With a sibling prevout unknown, a fabricated placeholder would
        // produce a consensus-invalid signature that looks fine in the
        // response — the taproot input must instead stay unsigned with its
        // own error entry, like Core (script/sign.cpp gates schnorr signing
        // on m_spent_outputs_ready).
        let (cs, _dir) = make_chain_state();
        let (wif, pk, _sk) = test_keypair();

        let (xonly, _parity) = pk.inner.x_only_public_key();
        let script_pubkey = bitcoin::ScriptBuf::new_p2tr_tweaked(
            bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(xonly),
        );

        let known = OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };
        let missing = OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 1,
        };
        let mut tx = unsigned_tx(known);
        tx.input.push(TxIn {
            previous_output: missing,
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: Sequence(0xffff_fffd),
            witness: Witness::new(),
        });
        let hex_tx = hex::encode(bitcoin::consensus::serialize(&tx));

        // Only the P2TR input's prevout is supplied.
        let prevtxs = vec![json!({
            "txid": known.txid.to_string(),
            "vout": 0,
            "scriptPubKey": hex::encode(script_pubkey.as_bytes()),
            "amount": 50.0,
        })];

        let result =
            sign_raw_transaction_with_key(&cs, &hex_tx, &[wif], Some(&prevtxs), None).unwrap();

        assert_eq!(result["complete"], false);
        let signed_bytes = hex::decode(result["hex"].as_str().unwrap()).unwrap();
        let signed_tx: Transaction = bitcoin::consensus::deserialize(&signed_bytes).unwrap();
        assert!(
            signed_tx.input[0].witness.is_empty(),
            "taproot input must not be signed over fabricated prevouts"
        );
        let errors = result["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 2, "one error per input: {errors:?}");
        assert!(errors.iter().any(|e| {
            e["vout"] == 0
                && e["error"]
                    .as_str()
                    .unwrap()
                    .contains("missing spent-output data")
        }));
        assert!(
            errors
                .iter()
                .any(|e| e["vout"] == 1 && e["error"] == "Input not found or already spent")
        );
    }

    #[test]
    fn test_sign_p2tr_tweaked_reading_verifies_and_survives_ambiguity() {
        // Script is the BIP 86 form taptweak(P); the keyset holds both the
        // internal key and the tweaked scalar (whose pubkey IS the output
        // key). Both readings resolve to the same signing scalar, so the
        // assertions are that the ambiguity doesn't break signing and the
        // signature verifies under the output key. Also proves the BIP 86
        // path still signs with the untweaked fallback present.
        let (cs, _dir) = make_chain_state();
        let (wif, pk, sk) = test_keypair();

        let secp = Secp256k1::new();
        let (xonly, _parity) = pk.inner.x_only_public_key();
        let script_pubkey = bitcoin::ScriptBuf::new_p2tr(&secp, xonly, None);
        let output_key =
            bitcoin::key::XOnlyPublicKey::from_slice(&script_pubkey.as_bytes()[2..34]).unwrap();

        let keypair = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk);
        let tweaked_sk = keypair.tap_tweak(&secp, None).to_keypair().secret_key();
        let wif_tweaked = bitcoin::PrivateKey {
            compressed: true,
            network: bitcoin::NetworkKind::Test,
            inner: tweaked_sk,
        }
        .to_wif();

        let outpoint = OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };
        let tx = unsigned_tx(outpoint);
        let hex_tx = hex::encode(bitcoin::consensus::serialize(&tx));

        let prevtxs = vec![json!({
            "txid": outpoint.txid.to_string(),
            "vout": 0,
            "scriptPubKey": hex::encode(script_pubkey.as_bytes()),
            "amount": 50.0,
        })];

        let result =
            sign_raw_transaction_with_key(&cs, &hex_tx, &[wif, wif_tweaked], Some(&prevtxs), None)
                .unwrap();

        assert_eq!(
            result["complete"], true,
            "ambiguous keyset did not sign: {}",
            result["errors"]
        );

        let signed_bytes = hex::decode(result["hex"].as_str().unwrap()).unwrap();
        let signed_tx: Transaction = bitcoin::consensus::deserialize(&signed_bytes).unwrap();
        assert_keyspend_sig_verifies(&signed_tx, &script_pubkey, &output_key);
    }

    #[test]
    fn test_sign_wrong_key_returns_error() {
        let (cs, _dir) = make_chain_state();

        // Use key=1 but the scriptPubKey is for key=2
        let (wif, _pk, _sk) = test_keypair();

        let secp = Secp256k1::new();
        let mut key2_bytes = [0u8; 32];
        key2_bytes[31] = 2;
        let sk2 = bitcoin::secp256k1::SecretKey::from_slice(&key2_bytes).unwrap();
        let pk2 = bitcoin::PublicKey::from_private_key(
            &secp,
            &bitcoin::PrivateKey {
                compressed: true,
                network: bitcoin::NetworkKind::Test,
                inner: sk2,
            },
        );
        let script_pubkey = bitcoin::ScriptBuf::new_p2wpkh(&pk2.wpubkey_hash().unwrap());

        let outpoint = OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };
        let tx = unsigned_tx(outpoint);
        let hex_tx = hex::encode(bitcoin::consensus::serialize(&tx));

        let prevtxs = vec![json!({
            "txid": outpoint.txid.to_string(),
            "vout": 0,
            "scriptPubKey": hex::encode(script_pubkey.as_bytes()),
            "amount": 50.0,
        })];

        let result =
            sign_raw_transaction_with_key(&cs, &hex_tx, &[wif], Some(&prevtxs), None).unwrap();

        assert_eq!(result["complete"], false);
        assert!(!result["errors"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_sign_invalid_wif() {
        let (cs, _dir) = make_chain_state();

        let outpoint = OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };
        let tx = unsigned_tx(outpoint);
        let hex_tx = hex::encode(bitcoin::consensus::serialize(&tx));

        let result = sign_raw_transaction_with_key(
            &cs,
            &hex_tx,
            &["not-a-valid-wif".to_string()],
            None,
            None,
        );

        assert!(result.is_err());
        let (code, msg) = result.unwrap_err();
        assert_eq!(code, -5);
        assert!(msg.contains("Invalid private key"));
    }

    #[test]
    fn test_parse_sighash_types() {
        use bitcoin::sighash::EcdsaSighashType;
        assert_eq!(parse_sighash_type(None).unwrap(), EcdsaSighashType::All);
        assert_eq!(
            parse_sighash_type(Some("ALL")).unwrap(),
            EcdsaSighashType::All
        );
        assert_eq!(
            parse_sighash_type(Some("NONE")).unwrap(),
            EcdsaSighashType::None
        );
        assert_eq!(
            parse_sighash_type(Some("SINGLE")).unwrap(),
            EcdsaSighashType::Single
        );
        assert_eq!(
            parse_sighash_type(Some("ALL|ANYONECANPAY")).unwrap(),
            EcdsaSighashType::AllPlusAnyoneCanPay
        );
        assert!(parse_sighash_type(Some("INVALID")).is_err());
    }

    // --- PR 7a: standard-surface invisibility differential (design §6.1/§10) ---

    use crate::mempool::pool::QuarantineScope;

    const RELAY_ONLY: QuarantineScope = QuarantineScope {
        relay: true,
        template: false,
    };
    const TEMPLATE_ONLY: QuarantineScope = QuarantineScope {
        relay: false,
        template: true,
    };
    const RELAY_TEMPLATE: QuarantineScope = QuarantineScope {
        relay: true,
        template: true,
    };

    #[test]
    fn getrawmempool_and_info_invisible_to_quarantine() {
        // Reference: two acting txs only — what a Core node whose relay policy
        // refused the others would hold.
        let reference = Mempool::new(300_000_000, 1_000);
        reference.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        reference.insert_scoped_for_test(2, 100, QuarantineScope::acting());

        // Occupied: the same two acting txs plus a quarantined tx in every scope.
        let occupied = Mempool::new(300_000_000, 1_000);
        occupied.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        occupied.insert_scoped_for_test(2, 100, QuarantineScope::acting());
        occupied.insert_scoped_for_test(3, 100, RELAY_ONLY);
        occupied.insert_scoped_for_test(4, 100, TEMPLATE_ONLY);
        occupied.insert_scoped_for_test(5, 100, RELAY_TEMPLATE);

        // getmempoolinfo is byte-identical.
        assert_eq!(
            get_mempool_info(&reference),
            get_mempool_info(&occupied),
            "getmempoolinfo must not reveal the quarantine class"
        );

        // getrawmempool (non-verbose): identical txid set (sorted — HashMap
        // iteration order is not stable across the two pools).
        let mut a: Vec<String> =
            serde_json::from_value(get_raw_mempool(&reference, false)).unwrap();
        let mut b: Vec<String> = serde_json::from_value(get_raw_mempool(&occupied, false)).unwrap();
        a.sort();
        b.sort();
        assert_eq!(a, b, "getrawmempool must list the acting class only");
        assert_eq!(a.len(), 2);

        // The quarantine class is genuinely occupied — the equalities are
        // load-bearing, not vacuous.
        assert!(occupied.quarantine_bytes() > 0);
    }

    #[test]
    fn getrawmempool_verbose_descendant_count_excludes_quarantine() {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        let mk = |prev: OutPoint, val: u64| Transaction {
            version: Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: prev,
                script_sig: Default::default(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(val),
                script_pubkey: Default::default(),
            }],
        };
        let parent = mk(
            OutPoint {
                txid: bitcoin::Txid::from_raw_hash(
                    bitcoin::hashes::sha256d::Hash::from_byte_array([7; 32]),
                ),
                vout: 0,
            },
            50_000,
        );
        let parent_txid = parent.compute_txid();
        let child = mk(
            OutPoint {
                txid: parent_txid,
                vout: 0,
            },
            40_000,
        );

        let mp = Mempool::new(300_000_000, 1_000);
        mp.insert_tx_scoped_for_test(parent, QuarantineScope::acting());
        mp.insert_tx_scoped_for_test(child, RELAY_TEMPLATE);

        let v = get_raw_mempool(&mp, true);
        let entry = &v[parent_txid.to_string()];
        assert_eq!(
            entry["descendantcount"],
            json!(1),
            "the quarantined child is hidden from the parent's descendantcount"
        );
    }

    /// A mainnet address must not build an output on regtest, and vice
    /// versa. The reverse of the regtest example is what makes this a funds
    /// bug: a testnet address accepted on mainnet pays a scriptPubKey the
    /// sender does not control, and the prefix that would have caught it is
    /// not carried in the script.
    #[test]
    fn create_raw_transaction_rejects_a_foreign_network_address() {
        use bitcoin::Network;

        let inputs = vec![json!({
            "txid": "0000000000000000000000000000000000000000000000000000000000000001",
            "vout": 0
        })];

        // (address, the network it belongs to)
        let cases = [
            ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", Network::Bitcoin),
            (
                "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs",
                Network::Bitcoin,
            ),
            (
                "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202",
                Network::Regtest,
            ),
        ];
        for (addr, home) in cases {
            for network in [Network::Bitcoin, Network::Regtest] {
                let outputs = json!({ addr: 0.01 });
                let got = create_raw_transaction(&inputs, &outputs, None, None, None, network);
                if network == home {
                    assert!(got.is_ok(), "{addr} must build an output on {network}");
                } else {
                    let (code, msg) = got.expect_err("{addr} is not a {network} address");
                    assert_eq!(code, -5, "{addr} on {network}");
                    assert_eq!(
                        msg,
                        format!("Invalid Bitcoin address: {addr}"),
                        "{addr} on {network}"
                    );
                }
            }
        }
    }

    /// `createpsbt` and `createrawtransaction` reach Core's `ParseOutputs`
    /// through the same `ConstructTransaction`, so the address rule cannot
    /// differ between them.
    #[test]
    fn create_psbt_applies_the_same_address_rule() {
        let inputs = vec![json!({
            "txid": "0000000000000000000000000000000000000000000000000000000000000001",
            "vout": 0
        })];
        let outputs = json!({ "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy": 0.01 });
        let (code, msg) = crate::rpc::psbt::create_psbt(
            &inputs,
            &outputs,
            None,
            bitcoin::Network::Regtest,
            None,
            None,
        )
        .expect_err("a mainnet address is not a regtest destination");
        assert_eq!(code, -5);
        assert_eq!(
            msg,
            "Invalid Bitcoin address: 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
        );

        // ...and the shared parser is what gives `createpsbt` the array form
        // and string amounts it did not have when it had its own loop.
        let outputs = json!([
            { "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202": "0.01" },
            { "data": "deadbeef" },
        ]);
        let v = crate::rpc::psbt::create_psbt(
            &inputs,
            &outputs,
            None,
            bitcoin::Network::Regtest,
            None,
            None,
        )
        .expect("array-form outputs");
        assert!(v.as_str().expect("base64").starts_with("cHNidP8"));
    }

    /// Core parses the *decimal text*, exactly. satd round-tripped it through
    /// `f64`, which was wrong in both directions: a wrong value for ordinary
    /// amounts, and a wrong domain for input `f64::from_str` accepts and
    /// Core's grammar does not.
    #[test]
    fn amounts_are_parsed_as_exact_decimals_not_floats() {
        // The value bug. The nearest f64 to 0.29 is below it, so
        // `(0.29_f64 * 1e8) as u64` truncated to 28999999 -- one satoshi
        // short of the decimal the caller wrote. 5.6% of five-decimal
        // amounts landed a satoshi away.
        for (text, sat) in [
            ("0.29", 29_000_000u64),
            ("0.57", 57_000_000),
            ("2.675", 267_500_000),
            ("0.00000001", 1),
            ("21000000", 2_100_000_000_000_000),
            ("1.10", 110_000_000),
            ("1e2", 10_000_000_000),
        ] {
            assert_eq!(
                parse_btc_amount(&json!(text)).expect(text),
                Amount::from_sat(sat),
                "string {text}"
            );
        }
        for (num, sat) in [(json!(0.29), 29_000_000u64), (json!(1), 100_000_000)] {
            assert_eq!(
                parse_btc_amount(&num).unwrap(),
                Amount::from_sat(sat),
                "{num}"
            );
        }

        // The domain bug. `NaN` is the sharp one: it is neither `< 0.0` nor
        // `> 21_000_000.0`, so both range guards fell through and the
        // saturating cast produced a zero-value output with no error at all.
        for bad in [
            "NaN",
            "inf",
            "-inf",
            "1.000000009",
            ".5",
            "1.",
            "01.0",
            "+1.0",
            "",
            " 1",
            "1 ",
        ] {
            assert!(
                parse_btc_amount(&json!(bad)).is_err(),
                "{bad:?} must not parse as an amount"
            );
        }
        assert_eq!(parse_btc_amount(&json!("NaN")).unwrap_err().0, -3);

        // Range, which Core checks after the parse.
        assert_eq!(
            parse_btc_amount(&json!("-1")).unwrap_err(),
            (-3, "Amount out of range".to_string())
        );
        assert_eq!(
            parse_btc_amount(&json!("21000000.00000001")).unwrap_err(),
            (-3, "Amount out of range".to_string())
        );
        assert_eq!(parse_btc_amount(&json!(true)).unwrap_err().0, -3);
    }

    /// `outputs` that is neither an object nor an array is a request error,
    /// not an empty output set. `createpsbt '"hello"'` used to return a
    /// perfectly valid PSBT with no outputs.
    #[test]
    fn a_scalar_outputs_argument_is_refused() {
        let network = bitcoin::Network::Regtest;
        for (bad, ty) in [
            (json!("hello"), "string"),
            (json!(5), "number"),
            (json!(true), "bool"),
        ] {
            let (code, msg) =
                parse_outputs(&bad, network).expect_err("a scalar is not an output set");
            assert_eq!(code, -3, "{bad}");
            assert_eq!(
                msg,
                format!("JSON value of type {ty} is not of expected type array"),
                "{bad}"
            );
        }
        // Core's `NormalizeOutputs` opens by refusing null by name.
        let (code, msg) = parse_outputs(&json!(null), network).expect_err("null");
        assert_eq!(code, -8);
        assert_eq!(msg, "Invalid parameter, output argument must be non-null");

        // Both empty forms are legitimate and produce no outputs.
        assert!(parse_outputs(&json!({}), network).unwrap().is_empty());
        assert!(parse_outputs(&json!([]), network).unwrap().is_empty());
    }

    /// Core's `ParseHexV` reads the literal text and requires non-empty,
    /// even-length hex.
    #[test]
    fn data_outputs_follow_cores_hex_rules() {
        let network = bitcoin::Network::Regtest;
        // A JSON number is its own spelling to Core, and `1234` is valid hex.
        let outs = parse_outputs(&json!({"data": 1234}), network).expect("numeric data");
        assert_eq!(outs.len(), 1);
        // An empty string is not hex; it used to build `OP_RETURN OP_0`.
        for bad in [
            json!({"data": ""}),
            json!({"data": "abc"}),
            json!({"data": "zz"}),
        ] {
            let (code, msg) = parse_outputs(&bad, network).expect_err("{bad}");
            assert_eq!(code, -8, "{bad}");
            assert!(
                msg.starts_with("Data must be hexadecimal string (not '"),
                "{msg}"
            );
        }
    }

    /// Dedup is on the decoded destination, not the address string, so two
    /// spellings of one script collide as they do in Core. Restoring
    /// string-keyed dedup must fail a named test.
    #[test]
    fn two_spellings_of_one_destination_are_a_duplicate() {
        const UPPER: &str = "BCRT1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQDKU202";
        const LOWER: &str = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";
        let (code, msg) = parse_outputs(
            &json!([{ UPPER: 0.01 }, { LOWER: 0.02 }]),
            bitcoin::Network::Regtest,
        )
        .expect_err("one destination, written twice");
        assert_eq!(code, -8);
        assert_eq!(
            msg,
            format!("Invalid parameter, duplicated address: {LOWER}")
        );
    }

    /// Core's `ParseOutputs` decodes, parses the amount, *then* throws on an
    /// undecodable address, and dedupes last. The order is observable through
    /// which of two simultaneous errors comes back.
    #[test]
    fn parse_outputs_reports_errors_in_cores_order() {
        let network = bitcoin::Network::Regtest;
        const ADDR: &str = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";

        // Bad address *and* bad amount: Core reports the amount, because
        // `AmountFromValue` runs before `IsValidDestination`.
        let (code, _) = parse_outputs(&json!({ "notanaddress": "wat" }), network)
            .expect_err("neither the address nor the amount is usable");
        assert_eq!(code, -3, "the amount error precedes the address error");

        // A repeated *invalid* address is an address error, not a duplicate
        // one -- the validity check runs first.
        let (code, msg) = parse_outputs(
            &json!([{ "notanaddress": 0.01 }, { "notanaddress": 0.01 }]),
            network,
        )
        .expect_err("still not an address the second time");
        assert_eq!(code, -5);
        assert_eq!(msg, "Invalid Bitcoin address: notanaddress");

        // A repeated valid address is the duplicate error.
        let (code, msg) = parse_outputs(&json!([{ ADDR: 0.01 }, { ADDR: 0.02 }]), network)
            .expect_err("the same destination twice");
        assert_eq!(code, -8);
        assert_eq!(
            msg,
            format!("Invalid parameter, duplicated address: {ADDR}")
        );
    }

    /// Core reads a repeated key's value as `outputs[name_]`, which is the
    /// *first* member with that key -- so the second occurrence's value is
    /// never parsed, and the answer is the duplicate-address error rather than
    /// whatever the second value happens to be.
    ///
    /// Reading each occurrence's own value reported "Invalid amount" here,
    /// pointing the caller at the wrong half of their request. Deleting the
    /// first-occurrence pass fails this test.
    #[test]
    fn a_repeated_key_is_read_with_its_first_value() {
        let network = bitcoin::Network::Regtest;
        const ADDR: &str = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";

        let (code, msg) = parse_outputs(&json!([{ ADDR: 0.01 }, { ADDR: "wat" }]), network)
            .expect_err("the same destination twice");
        assert_eq!(code, -8, "the unparseable second value is never reached");
        assert_eq!(
            msg,
            format!("Invalid parameter, duplicated address: {ADDR}")
        );

        // And the first value is the one a bad *first* entry is judged on.
        let (code, _) = parse_outputs(&json!([{ ADDR: "wat" }, { ADDR: 0.01 }]), network)
            .expect_err("the first value is unparseable");
        assert_eq!(code, -3);
    }

    /// An explicit `null` is Core's `NormalizeOutputs` refusal, by name. Core
    /// declares `outputs` with `skip_type_check`, so the null reaches the
    /// handler rather than the argument type checker.
    #[test]
    fn a_null_outputs_argument_is_refused_by_name() {
        let (code, msg) = parse_outputs(&json!(null), bitcoin::Network::Regtest)
            .expect_err("null is not an output set");
        assert_eq!(code, -8);
        assert_eq!(msg, "Invalid parameter, output argument must be non-null");
    }

    /// Core's `ConstructTransaction` picks the default sequence from three
    /// cases, not two. The middle one decides whether a requested locktime is
    /// enforceable at all.
    #[test]
    fn create_raw_transaction_sequence_matches_core_three_cases() {
        let inputs = vec![json!({
            "txid": "0000000000000000000000000000000000000000000000000000000000000001",
            "vout": 0
        })];
        let outputs = json!({});

        let seq_of = |locktime: Option<u32>, replaceable: Option<bool>| -> u64 {
            let v = create_raw_transaction(
                &inputs,
                &outputs,
                locktime,
                replaceable,
                None,
                bitcoin::Network::Regtest,
            )
            .expect("well-formed request");
            let hex = v.as_str().expect("hex string");
            let raw = hex::decode(hex).expect("valid hex");
            let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw).expect("valid tx");
            u64::from(tx.input[0].sequence.0)
        };

        // rbf true, or absent (Core's default is true): FINAL - 2.
        assert_eq!(seq_of(None, Some(true)), 0xffff_fffd);
        assert_eq!(seq_of(None, None), 0xffff_fffd);
        assert_eq!(seq_of(Some(500), None), 0xffff_fffd);

        // rbf false with no locktime: FINAL.
        assert_eq!(seq_of(None, Some(false)), 0xffff_ffff);
        assert_eq!(seq_of(Some(0), Some(false)), 0xffff_ffff);

        // rbf false *with* a locktime: FINAL - 1. At FINAL the transaction
        // would be final regardless of nLockTime, so the caller's timelock
        // would not be enforced.
        assert_eq!(
            seq_of(Some(500), Some(false)),
            0xffff_fffe,
            "an explicit locktime must not be silently disabled by a final sequence"
        );
    }

    /// The genesis coinbase txid is answered from network constants rather
    /// than a block read; pin it against the known mainnet value so that
    /// swap can never drift.
    #[test]
    fn genesis_coinbase_txid_matches_the_known_constants() {
        assert_eq!(
            genesis_coinbase_txid(bitcoin::Network::Bitcoin).to_string(),
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
        );
        // Testnet3, signet and regtest reuse Satoshi's coinbase verbatim, so
        // they share mainnet's txid even though their block hashes differ.
        for n in [
            bitcoin::Network::Testnet,
            bitcoin::Network::Signet,
            bitcoin::Network::Regtest,
        ] {
            assert_eq!(
                genesis_coinbase_txid(n),
                genesis_coinbase_txid(bitcoin::Network::Bitcoin),
                "{n:?} reuses the mainnet genesis coinbase"
            );
        }

        // Testnet4 does not: it carries its own coinbase message, which is
        // why the cache is keyed per network rather than computed once.
        assert_eq!(
            genesis_coinbase_txid(bitcoin::Network::Testnet4).to_string(),
            "7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e"
        );
    }

    /// Core's `DecodeTx` reads an ambiguous transaction both ways and picks
    /// with `CheckTxScriptsSanity`. The segwit marker `0x00 0x01` is the
    /// ambiguity: extended serialization calls it a witness flag, legacy
    /// calls it zero inputs and one output.
    #[test]
    fn iswitness_selects_the_serialization_it_says_it_does() {
        use bitcoin::hashes::Hash as _;

        // A real segwit transaction: one input with a witness.
        let mut tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x11; 32]),
                    vout: 0,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        tx.input[0].witness.push([0x02; 72]);
        let bytes = bitcoin::consensus::serialize(&tx);

        // Auto and forced-witness both read the witness.
        for (no_wit, wit) in [(true, true), (false, true)] {
            let decoded = decode_tx(&bytes, no_wit, wit).expect("decodes");
            assert_eq!(decoded.compute_wtxid(), tx.compute_wtxid());
            assert!(!decoded.input[0].witness.is_empty());
        }

        // Forced-legacy must NOT return the witness reading. satd used to
        // call the extended decoder here and merely stop requiring full
        // consumption, so `iswitness=false` returned the witness transaction
        // — the opposite of what the argument asks for.
        let legacy = decode_tx(&bytes, true, false);
        assert!(
            legacy.is_none_or(|t| t.compute_wtxid() != tx.compute_wtxid()),
            "iswitness=false returned the witness reading"
        );
    }

    /// A legacy transaction reads the same under every setting: there is no
    /// marker to be ambiguous about.
    #[test]
    fn a_legacy_transaction_reads_the_same_every_way() {
        use bitcoin::hashes::Hash as _;

        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(1),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x22; 32]),
                    vout: 1,
                },
                script_sig: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(2_000),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let bytes = bitcoin::consensus::serialize(&tx);
        for (no_wit, wit) in [(true, true), (true, false), (false, true)] {
            let decoded = decode_tx(&bytes, no_wit, wit).expect("decodes");
            assert_eq!(decoded.compute_txid(), tx.compute_txid());
        }
    }

    /// Core discards any reading that does not consume the whole input
    /// ("Ignore serializations that do not fully consume the hex string").
    /// satd's forced-legacy path used `deserialize_partial`, which does not,
    /// so trailing bytes were accepted in silence.
    #[test]
    fn trailing_bytes_are_not_a_transaction() {
        use bitcoin::hashes::Hash as _;

        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(1),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x33; 32]),
                    vout: 0,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(3_000),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let mut bytes = bitcoin::consensus::serialize(&tx);
        assert!(
            decode_tx(&bytes, true, true).is_some(),
            "the fixture must decode"
        );
        bytes.push(0xff);
        assert!(
            decode_tx(&bytes, true, true).is_none(),
            "a transaction with a byte glued on the end is not that transaction"
        );
    }

    /// `CheckTxScriptsSanity` is what separates the two readings. A script
    /// that does not parse fails it.
    #[test]
    fn script_sanity_rejects_an_unparseable_script() {
        use bitcoin::hashes::Hash as _;

        let mut tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(1),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0x44; 32]),
                    vout: 0,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        assert!(check_tx_scripts_sanity(&tx));
        // A push that claims more bytes than follow it.
        tx.output[0].script_pubkey = bitcoin::ScriptBuf::from_bytes(vec![0x4c, 0xff, 0x00]);
        assert!(!check_tx_scripts_sanity(&tx));
    }
}
