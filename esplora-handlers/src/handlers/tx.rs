//! Transaction-level handlers (Esplora plan PR 4):
//! - `GET /tx/:txid`        → full tx JSON (vin/vout/status/fee)
//! - `GET /tx/:txid/status` → `{confirmed, block_height?, block_hash?, block_time?}`
//! - `GET /tx/:txid/hex`    → hex-encoded raw tx (text/plain)
//! - `GET /tx/:txid/raw`    → raw tx bytes (application/octet-stream)
//! - `POST /tx`             → broadcast: body is hex-encoded tx, returns txid
//!
//! Outspend (`/tx/:txid/outspend/:vout`, `/tx/:txid/outspends`) and
//! merkle-proof endpoints land in PR 6.

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, Response};
use axum::{Extension, Json};
use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::{Address, Block, BlockHash, Network, Script, Transaction, Txid};
use node::storage::Store;
use node::storage::opreturn_strip::StoredBlock;
use satd_auth::{Capability, Principal};
use serde::{Deserialize, Serialize};

use crate::chain_tip::Pin;
use crate::error::{EsploraError, EsploraResult};
use crate::state::EsploraState;

fn parse_txid(s: &str) -> EsploraResult<Txid> {
    s.parse::<Txid>()
        .map_err(|e| EsploraError::BadRequest(format!("bad txid: {e}")))
}

/// `/tx/:txid` → full tx JSON. Looks up via txindex first; falls back
/// to the mempool when not yet confirmed. Confirmed means at or below the
/// pinned tip (see [`lookup_confirmed_at`]).
pub async fn tx_detail(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(txid): Path<String>,
) -> EsploraResult<Json<TxJson>> {
    let txid = parse_txid(&txid)?;
    if let Some((tx, location)) = lookup_confirmed_at(&state, &txid, &pin)? {
        Ok(Json(build_tx_json(&state, &tx.as_view(), location)?))
    } else if let Some(tx) = lookup_mempool(&state, &txid) {
        Ok(Json(build_tx_json(&state, &TxView::intact(&tx), None)?))
    } else {
        Err(EsploraError::NotFound)
    }
}

/// `/tx/:txid/status` → `{confirmed, block_height?, block_hash?, block_time?}`.
pub async fn tx_status(
    State(state): State<EsploraState>,
    Extension(pin): Extension<Pin>,
    Path(txid): Path<String>,
) -> EsploraResult<Json<TxStatusJson>> {
    let txid = parse_txid(&txid)?;
    if let Some((_, location)) = lookup_confirmed_at(&state, &txid, &pin)? {
        Ok(Json(match location {
            Some(location) => TxStatusJson {
                confirmed: true,
                block_height: Some(location.height),
                block_hash: Some(location.block_hash.to_string()),
                block_time: Some(location.block_time),
            },
            None => unconfirmed_status(),
        }))
    } else if pin.mempool {
        // In the mempool, or not known at all: unconfirmed either way, as
        // Blockstream's electrs and mempool.space answer for any txid they do
        // not know (`esplora-client`'s `get_tx_status` treats a 404 as an
        // error). As of a block (`?asof=`), a transaction only in the mempool
        // is unknown, and so is any other txid not confirmed by then: 404.
        Ok(Json(unconfirmed_status()))
    } else {
        Err(EsploraError::NotFound)
    }
}

/// `/tx/:txid/hex` → hex-encoded serialized tx.
pub async fn tx_hex(
    State(state): State<EsploraState>,
    Path(txid): Path<String>,
) -> EsploraResult<String> {
    let txid = parse_txid(&txid)?;
    let tx = lookup_any(&state, &txid)?.into_intact()?;
    Ok(hex::encode(serialize(&tx)))
}

/// `/tx/:txid/raw` → raw tx bytes.
pub async fn tx_raw(
    State(state): State<EsploraState>,
    Path(txid): Path<String>,
) -> EsploraResult<Response<Body>> {
    let txid = parse_txid(&txid)?;
    let tx = lookup_any(&state, &txid)?.into_intact()?;
    let mut resp = Response::new(Body::from(serialize(&tx)));
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok(resp)
}

/// Query string for `POST /tx`. `allowquarantined` (satd extension, opt-in) is
/// the §6.1 override: hold a relay-quarantined submission locally instead of
/// refusing it. Absent ⇒ false (Core-compatible default).
#[derive(Debug, Default, Deserialize)]
pub struct BroadcastQuery {
    #[serde(default)]
    pub allowquarantined: bool,
}

/// `POST /tx` → broadcast. Body: hex-encoded tx bytes. Returns the
/// txid as plain text, matching upstream Esplora.
///
/// Broadcasting is gated on `rpc:submit`, the same capability
/// `sendrawtransaction` needs on JSON-RPC, on top of the surface-wide
/// `esplora:read` the auth middleware already required. `esplora:read`
/// alone reads; a token that should broadcast holds `rpc:submit` (or
/// `rpc:write`, which implies it). The operator and loopback principals
/// hold every capability and are unaffected.
pub async fn tx_broadcast(
    State(state): State<EsploraState>,
    principal: Option<Extension<Principal>>,
    Query(q): Query<BroadcastQuery>,
    body: String,
) -> EsploraResult<String> {
    require_submit(&state, principal.as_deref())?;
    let bytes =
        hex::decode(body.trim()).map_err(|e| EsploraError::BadRequest(format!("bad hex: {e}")))?;
    let tx: Transaction =
        deserialize(&bytes).map_err(|e| EsploraError::BadRequest(format!("decode: {e}")))?;
    // `sendrawtransaction`'s default `maxburnamount` and `maxfeerate`, which
    // upstream Esplora's `POST /tx` gets by forwarding to Core with the
    // defaults. Refused as a mempool reject.
    node::rpc::rawtx::broadcast_default_checks(&state.chain, &state.mempool, &tx)
        .map_err(|(_code, msg)| EsploraError::BadRequest(format!("mempool reject: {msg}")))?;
    // Accept + announce in one step so the tx actually propagates — a bare
    // mempool accept leaves it sitting on this node, unannounced.
    let txid = state
        .tx_broadcaster
        .submit_and_announce(
            tx,
            node::mempool::pool::TxSource::Esplora,
            q.allowquarantined,
        )
        .map_err(|e| EsploraError::BadRequest(format!("mempool reject: {e}")))?;
    Ok(txid.to_string())
}

/// The `rpc:submit` gate for `POST /tx`.
///
/// With a principal present (auth enabled, request authorized) it must hold
/// `rpc:submit` (→ 403 naming the capability). With no principal we **fail
/// closed if auth is enabled**: a request reaching this handler without one
/// while the `require_auth` layer is installed means the middleware was
/// bypassed (a routing bug), so refuse rather than broadcast unmetered —
/// the same rule the SSE watch handlers apply. With auth disabled there is
/// no identity to check and the loopback-trust default broadcasts as before.
fn require_submit(state: &EsploraState, principal: Option<&Principal>) -> EsploraResult<()> {
    let Some(p) = principal else {
        if crate::auth::esplora_auth_enabled(&state.config.auth, &state.config.auth_bearer) {
            return Err(EsploraError::Forbidden("authentication required".into()));
        }
        return Ok(());
    };
    p.require(Capability::RpcSubmit)
        .map_err(|d| EsploraError::Forbidden(format!("token lacks the {} capability", d.0)))
}

// ── JSON shapes ──

#[derive(Debug, Clone, Serialize)]
pub struct TxStatusJson {
    pub confirmed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_time: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct PrevOutJson {
    pub scriptpubkey: String,
    pub scriptpubkey_asm: String,
    pub scriptpubkey_type: String,
    /// Serialized as `null` for non-standard scripts to match upstream
    /// Esplora's wire shape exactly (review L3).
    pub scriptpubkey_address: Option<String>,
    pub value: u64,
}

#[derive(Debug, Serialize)]
pub struct VinJson {
    /// Outpoint txid. ALWAYS present, including for coinbase inputs —
    /// upstream Esplora emits the all-zeros txid for coinbase, so a
    /// coinbase's `previous_output.txid` (which IS the null txid)
    /// serializes to "0000…0000", byte-for-byte matching upstream.
    /// Must not be omitted: strict typed clients (e.g. BDK's
    /// `esplora_client`) type this as a required field and fail to
    /// deserialize the whole tx if it is absent.
    pub txid: String,
    /// Outpoint vout. ALWAYS present; `4294967295` for coinbase (the
    /// null outpoint's vout). Same required-field rationale as `txid`.
    pub vout: u32,
    /// Resolved previous output, or `null`. Serialized as explicit
    /// `null` (not omitted) for coinbase inputs and for any input whose
    /// prevout could not be resolved — matching upstream Esplora, which
    /// always emits the `prevout` key.
    pub prevout: Option<PrevOutJson>,
    pub scriptsig: String,
    pub scriptsig_asm: String,
    /// Witness stack items, hex. Left out when the input has no witness
    /// (every legacy input), as upstream Esplora does: its `witness` is an
    /// `Option` set only for a non-empty witness.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub witness: Vec<String>,
    pub is_coinbase: bool,
    pub sequence: u32,
}

#[derive(Debug, Serialize)]
pub struct VoutJson {
    pub scriptpubkey: String,
    pub scriptpubkey_asm: String,
    pub scriptpubkey_type: String,
    /// `null` for non-standard scripts (review L3).
    pub scriptpubkey_address: Option<String>,
    pub value: u64,
    /// satd extension, present only on an OP_RETURN-stripped output: the
    /// original scriptPubKey length. The script fields then describe the
    /// bare `OP_RETURN` the output keeps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scriptpubkey_stripped_size: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct TxJson {
    pub txid: String,
    pub version: i32,
    pub locktime: u32,
    pub vin: Vec<VinJson>,
    pub vout: Vec<VoutJson>,
    pub size: u32,
    pub weight: u32,
    /// Total input value − total output value. `null` when at least
    /// one prevout could not be resolved (e.g. txindex disabled, the
    /// previous tx is missing) — distinguishes "actually zero fee"
    /// from "we can't tell" (review L4). `Some(0)` for coinbase txs.
    pub fee: Option<u64>,
    pub status: TxStatusJson,
    /// The transaction's BIP 141 sigop cost, as Bitcoin Core's
    /// `GetTransactionSigOpCost` counts it (see [`sigop_cost`]). Not in
    /// upstream Esplora; rbitcoin's Esplora serves it under this name.
    /// For an OP_RETURN-stripped transaction it is counted over the
    /// stored scripts, so it leaves out any sigop opcodes a stripped
    /// script held outside its pushes (none in a standard one).
    pub sigops: u64,
    /// satd extension, present (and `true`) only on a transaction whose
    /// OP_RETURN payloads were stripped from this node's block files.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub opreturn_stripped: bool,
}

/// The body of a 404 for a stripped transaction's bytes.
pub(crate) const TX_DATA_STRIPPED: &str =
    "transaction data not available (OP_RETURN data stripped)";

/// A transaction as stored. For one in an OP_RETURN-stripped block, `tx` is
/// the filled form: its size, weight, inputs and output values are the
/// original's, but its bytes are not the transaction's, so they are never
/// served. `txid` comes from the strip record, and `stripped` names each
/// stripped output with its original script length.
pub(crate) struct StoredTx {
    pub tx: Transaction,
    pub txid: Txid,
    pub stripped: Option<Vec<(u32, u64)>>,
}

impl StoredTx {
    /// Transaction `i` of `stored`.
    pub(crate) fn take(mut stored: StoredBlock, i: usize) -> Self {
        let txid = stored.txid(i);
        let stripped = stored.tx_is_stripped(i).then(|| stored.stripped_outputs(i));
        Self {
            tx: stored.block.txdata.swap_remove(i),
            txid,
            stripped,
        }
    }

    fn as_view(&self) -> TxView<'_> {
        TxView {
            tx: &self.tx,
            txid: self.txid,
            stripped: self.stripped.as_deref(),
        }
    }

    /// The transaction, if its bytes are its own; a 404 naming the strip
    /// otherwise.
    fn into_intact(self) -> EsploraResult<Transaction> {
        match self.stripped {
            None => Ok(self.tx),
            Some(_) => Err(EsploraError::NotFoundReason(TX_DATA_STRIPPED.to_string())),
        }
    }
}

/// What [`build_tx_json`] renders: a transaction, its txid, and its stripped
/// outputs if any.
pub(crate) struct TxView<'a> {
    tx: &'a Transaction,
    txid: Txid,
    stripped: Option<&'a [(u32, u64)]>,
}

impl<'a> TxView<'a> {
    fn intact(tx: &'a Transaction) -> Self {
        Self {
            tx,
            txid: tx.compute_txid(),
            stripped: None,
        }
    }
}

/// Find `txid` in `stored` by its stored txid.
fn position_in(stored: &StoredBlock, txid: &Txid) -> Option<usize> {
    stored.txids().iter().position(|t| t == txid)
}

// ── Helpers ──

#[derive(Debug, Clone, Copy)]
struct ConfirmedLocation {
    block_hash: BlockHash,
    height: u32,
    block_time: u32,
}

/// Find a tx via the txindex. Returns `Ok(None)` when txindex is
/// disabled or the txid has never been confirmed.
fn lookup_confirmed(
    state: &EsploraState,
    txid: &Txid,
) -> EsploraResult<Option<(StoredTx, ConfirmedLocation)>> {
    if !state.chain.store_ref().has_txindex() {
        return Ok(None);
    }
    let block_hash = match state.chain.store_ref().get_tx_location(txid) {
        Some(h) => h,
        None => return Ok(None),
    };
    let block = state.chain.get_stored_block(&block_hash).ok_or_else(|| {
        EsploraError::Internal(format!(
            "txindex points at {block_hash} but block data is missing"
        ))
    })?;
    let entry = state.chain.get_block_index(&block_hash).ok_or_else(|| {
        EsploraError::Internal(format!(
            "txindex points at {block_hash} but block index entry is missing"
        ))
    })?;
    let i = position_in(&block, txid).ok_or_else(|| {
        EsploraError::Internal(format!(
            "txindex points at {block_hash} but tx {txid} not present in block"
        ))
    })?;
    Ok(Some((
        StoredTx::take(block, i),
        ConfirmedLocation {
            block_hash,
            height: entry.height,
            block_time: entry.header.time,
        },
    )))
}

/// [`lookup_confirmed`] as of `pin`: a transaction confirmed above the pinned
/// tip comes back with no location. It confirmed while the request ran, and
/// as of the pinned tip it was unconfirmed.
fn lookup_confirmed_at(
    state: &EsploraState,
    txid: &Txid,
    pin: &Pin,
) -> EsploraResult<Option<(StoredTx, Option<ConfirmedLocation>)>> {
    Ok(lookup_confirmed(state, txid)?
        .map(|(tx, location)| (tx, Some(location).filter(|l| pin.covers(l.height)))))
}

pub(crate) fn unconfirmed_status() -> TxStatusJson {
    TxStatusJson {
        confirmed: false,
        block_height: None,
        block_hash: None,
        block_time: None,
    }
}

/// Full JSON for a transaction the txindex has confirmed above the pinned
/// tip, as the unconfirmed transaction it was at the pin. `None` if the
/// txindex does not hold it.
pub(crate) fn build_late_tx_json(
    state: &EsploraState,
    txid: &Txid,
) -> EsploraResult<Option<TxJson>> {
    match lookup_confirmed(state, txid)? {
        Some((tx, _)) => Ok(Some(build_tx_json(state, &tx.as_view(), None)?)),
        None => Ok(None),
    }
}

fn lookup_mempool(state: &EsploraState, txid: &Txid) -> Option<Transaction> {
    // Acting-only (design §6.1): a relay-quarantined tx must not be served by
    // txid on any standard read surface, just as it is absent from the Esplora
    // mempool list endpoints and `/outspend`. Mirrors satd's `getrawtransaction`.
    state
        .mempool
        .get(txid)
        .filter(|entry| entry.scope.is_acting())
        .map(|entry| entry.tx)
}

fn lookup_any(state: &EsploraState, txid: &Txid) -> EsploraResult<StoredTx> {
    if let Some((tx, _)) = lookup_confirmed(state, txid)? {
        return Ok(tx);
    }
    if let Some(tx) = lookup_mempool(state, txid) {
        return Ok(StoredTx {
            tx,
            txid: *txid,
            stripped: None,
        });
    }
    Err(EsploraError::NotFound)
}

/// Resolve a previous-output for a given input. Try (in order):
/// 1. The current UTXO set — works only when the input's prev_output is
///    still unspent (not the common case for confirmed inputs). For
///    mempool inputs spending on-chain UTXOs this is the hot path.
/// 2. The txindex → look up the block containing the prev txid, find
///    the prev tx, and return its `output[vout]`. Required for
///    confirmed inputs.
/// 3. The mempool — for child-of-mempool inputs.
fn resolve_prev_output(state: &EsploraState, prev: &bitcoin::OutPoint) -> Option<bitcoin::TxOut> {
    if let Some(coin) = state.chain.get_coin(prev) {
        return Some(bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(coin.amount),
            script_pubkey: coin.script_pubkey,
        });
    }
    // Through the stored block, so a prev tx in an OP_RETURN-stripped block is
    // found by its recorded txid. Its spendable outputs are intact: a stripped
    // output is an OP_RETURN, which nothing can spend.
    if state.chain.store_ref().has_txindex()
        && let Some(block_hash) = state.chain.store_ref().get_tx_location(&prev.txid)
        && let Some(block) = state.chain.get_stored_block(&block_hash)
        && let Some(i) = position_in(&block, &prev.txid)
        && let Some(out) = block.block.txdata[i].output.get(prev.vout as usize)
    {
        return Some(out.clone());
    }
    // Acting-only for the mempool fallback: a child whose parent is a
    // quarantined mempool tx is itself infectious-quarantined (and so hidden),
    // so this never withholds a prevout from a legitimately-visible tx; the
    // filter keeps quarantined parents off the standard surface for consistency.
    if let Some(entry) = state
        .mempool
        .get(&prev.txid)
        .filter(|e| e.scope.is_acting())
        && let Some(out) = entry.tx.output.get(prev.vout as usize)
    {
        return Some(out.clone());
    }
    None
}

/// The Esplora JSON for `view`. A stripped transaction renders from its
/// filled form, whose size, weight, inputs and output values are the
/// original's, with its recorded txid, `opreturn_stripped: true`, and each
/// stripped output described as the bare `OP_RETURN` it keeps plus
/// `scriptpubkey_stripped_size`.
fn build_tx_json(
    state: &EsploraState,
    view: &TxView<'_>,
    location: Option<ConfirmedLocation>,
) -> EsploraResult<TxJson> {
    let (tx, txid) = (view.tx, view.txid);

    let mut vin = Vec::with_capacity(tx.input.len());
    let mut sum_inputs: u64 = 0;
    let mut have_all_prevouts = true;
    // The output each input spends, for the sigop cost.
    let mut spent: Vec<Option<bitcoin::TxOut>> = Vec::with_capacity(tx.input.len());
    for input in &tx.input {
        let is_coinbase = input.previous_output.is_null();
        let spent_output = if is_coinbase {
            None
        } else {
            resolve_prev_output(state, &input.previous_output)
        };
        let prevout = match &spent_output {
            Some(out) => {
                sum_inputs += out.value.to_sat();
                Some(prevout_json(out, state.network))
            }
            None => {
                have_all_prevouts &= is_coinbase;
                None
            }
        };
        spent.push(spent_output);
        let witness: Vec<String> = input.witness.iter().map(hex::encode).collect();
        vin.push(VinJson {
            // Always emit txid/vout from the outpoint. For coinbase the
            // outpoint is null → "0000…0000" / 4294967295, exactly what
            // upstream Esplora returns.
            txid: input.previous_output.txid.to_string(),
            vout: input.previous_output.vout,
            prevout,
            scriptsig: hex::encode(input.script_sig.as_bytes()),
            scriptsig_asm: input.script_sig.to_asm_string(),
            witness,
            is_coinbase,
            sequence: input.sequence.to_consensus_u32(),
        });
    }

    let stripped = view.stripped.unwrap_or_default();
    let bare = bitcoin::ScriptBuf::from_bytes(vec![bitcoin::opcodes::all::OP_RETURN.to_u8()]);
    let vout: Vec<VoutJson> = tx
        .output
        .iter()
        .enumerate()
        .map(|(n, out)| {
            let stripped_size = stripped
                .iter()
                .find(|(v, _)| *v as usize == n)
                .map(|(_, len)| *len);
            let spk = if stripped_size.is_some() {
                bare.as_script()
            } else {
                out.script_pubkey.as_script()
            };
            VoutJson {
                scriptpubkey: hex::encode(spk.as_bytes()),
                scriptpubkey_asm: spk.to_asm_string(),
                scriptpubkey_type: script_type_str(spk).to_string(),
                scriptpubkey_address: derive_address(spk, state.network),
                value: out.value.to_sat(),
                scriptpubkey_stripped_size: stripped_size,
            }
        })
        .collect();

    let sum_outputs: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    let fee = if tx.is_coinbase() {
        Some(0)
    } else if !have_all_prevouts {
        None
    } else {
        Some(sum_inputs.saturating_sub(sum_outputs))
    };

    let status = match location {
        Some(loc) => TxStatusJson {
            confirmed: true,
            block_height: Some(loc.height),
            block_hash: Some(loc.block_hash.to_string()),
            block_time: Some(loc.block_time),
        },
        None => TxStatusJson {
            confirmed: false,
            block_height: None,
            block_hash: None,
            block_time: None,
        },
    };

    Ok(TxJson {
        txid: txid.to_string(),
        version: tx.version.0,
        locktime: tx.lock_time.to_consensus_u32(),
        vin,
        vout,
        size: serialize(tx).len() as u32,
        weight: tx.weight().to_wu() as u32,
        fee,
        status,
        // A stripped output's script is zero-filled past its `OP_RETURN`,
        // which counts no sigops. Pushed data never counted, so this is the
        // original cost unless the script held bare sigop opcodes, which a
        // standard `OP_RETURN` output cannot.
        sigops: sigop_cost(tx, &spent),
        opreturn_stripped: view.stripped.is_some(),
    })
}

/// The `sigops` field: Bitcoin Core's `GetTransactionSigOpCost` under the
/// P2SH and witness rules, from the counter block validation and the mempool
/// use. Legacy sigops (every scriptSig and output script, a multisig opcode
/// counting 20) cost 4 each, the sigops of a P2SH redeem script 4 each, and
/// those of a witness program (1 for P2WPKH, the witness script's for P2WSH,
/// either under P2SH too) 1 each. A taproot spend costs nothing.
///
/// `spent` holds the output each input spends. An input whose output could
/// not be found adds no P2SH or witness sigops, as in rbitcoin's Esplora:
/// the cost is then a lower bound, and the transaction's `fee` is `null`.
/// A coinbase costs its legacy sigops.
fn sigop_cost(tx: &Transaction, spent: &[Option<bitcoin::TxOut>]) -> u64 {
    // An empty script is neither P2SH nor a witness program.
    let prevouts: Vec<bitcoin::TxOut> = spent
        .iter()
        .map(|out| {
            out.clone().unwrap_or(bitcoin::TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: bitcoin::ScriptBuf::new(),
            })
        })
        .collect();
    node::validation::sigops::transaction_sigop_cost(
        tx,
        &prevouts,
        node::validation::sigops::SigOpFlags::P2shWitness,
    )
}

fn prevout_json(out: &bitcoin::TxOut, network: Network) -> PrevOutJson {
    PrevOutJson {
        scriptpubkey: hex::encode(out.script_pubkey.as_bytes()),
        scriptpubkey_asm: out.script_pubkey.to_asm_string(),
        scriptpubkey_type: script_type_str(&out.script_pubkey).to_string(),
        scriptpubkey_address: derive_address(&out.script_pubkey, network),
        value: out.value.to_sat(),
    }
}

/// Map a scriptPubKey to its Esplora-flavored type tag. Strings match
/// upstream `blockstream.info` so consumer tooling parses identically.
fn script_type_str(spk: &Script) -> &'static str {
    if spk.is_p2pk() {
        "p2pk"
    } else if spk.is_p2pkh() {
        "p2pkh"
    } else if spk.is_p2sh() {
        "p2sh"
    } else if spk.is_p2wpkh() {
        "v0_p2wpkh"
    } else if spk.is_p2wsh() {
        "v0_p2wsh"
    } else if spk.is_p2tr() {
        "v1_p2tr"
    } else if spk.is_op_return() {
        "op_return"
    } else if spk.is_multisig() {
        "multisig"
    } else {
        "unknown"
    }
}

fn derive_address(spk: &Script, network: Network) -> Option<String> {
    Address::from_script(spk, network)
        .ok()
        .map(|a| a.to_string())
}

/// Used by `block::block_txs[_page]` so the page handler doesn't
/// re-fetch the containing block once per tx. Returns the same
/// `TxJson` shape as `tx_detail` would for transaction `i` of `block`.
pub fn build_block_tx_json(
    state: &EsploraState,
    block: &StoredBlock,
    i: usize,
    block_hash: BlockHash,
    height: u32,
    block_time: u32,
) -> EsploraResult<TxJson> {
    let stripped = block.tx_is_stripped(i).then(|| block.stripped_outputs(i));
    let view = TxView {
        tx: &block.block.txdata[i],
        txid: block.txid(i),
        stripped: stripped.as_deref(),
    };
    build_tx_json(
        state,
        &view,
        Some(ConfirmedLocation {
            block_hash,
            height,
            block_time,
        }),
    )
}

/// Build a full Esplora-shape JSON for a confirmed tx given only its
/// `txid` and `height`. Used by the address-history pagination paths,
/// which know `(txid, height)` from index rows but not the block.
///
/// Resolves the containing block via `txindex`: if txindex is disabled,
/// returns 503 ServiceUnavailable so the operator sees a clear failure
/// signal rather than a partial result. The daemon reconciliation in
/// `satd/src/config.rs` auto-enables txindex when esplora is on, so a
/// 503 here only fires under operator override (`--txindex=0` with
/// `--esplora=1`).
pub fn build_confirmed_tx_json(
    state: &EsploraState,
    txid: &Txid,
    _height: u32,
) -> EsploraResult<TxJson> {
    if !state.chain.store_ref().has_txindex() {
        return Err(EsploraError::ServiceUnavailable);
    }
    let block_hash = state
        .chain
        .store_ref()
        .get_tx_location(txid)
        .ok_or(EsploraError::NotFound)?;
    let block = state.chain.get_stored_block(&block_hash).ok_or_else(|| {
        EsploraError::Internal(format!(
            "txindex points at {block_hash} but block data is missing"
        ))
    })?;
    let entry = state.chain.get_block_index(&block_hash).ok_or_else(|| {
        EsploraError::Internal(format!(
            "txindex points at {block_hash} but block index entry is missing"
        ))
    })?;
    let i = position_in(&block, txid).ok_or_else(|| {
        EsploraError::Internal(format!(
            "txindex points at {block_hash} but tx {txid} not present in block"
        ))
    })?;
    build_block_tx_json(
        state,
        &block,
        i,
        block_hash,
        entry.height,
        entry.header.time,
    )
}

/// Build a JSON for an unconfirmed mempool tx. `status.confirmed` is
/// `false` and the block fields are absent. Used by the address-history
/// mempool-tx page.
pub fn build_mempool_tx_json(state: &EsploraState, tx: &Transaction) -> EsploraResult<TxJson> {
    build_tx_json(state, &TxView::intact(tx), None)
}

#[allow(dead_code)]
fn _block_unused(_: Block) {}

#[cfg(test)]
#[path = "tx_esplorapaging_tests.rs"]
mod esplorapaging_tests;

#[cfg(test)]
#[path = "tx_sigops_tests.rs"]
mod sigops_tests;
