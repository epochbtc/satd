//! JSON-RPC 2.0 Request / Response types and method-name dispatch.
//!
//! Wire framing (newline-delimited or otherwise) is the transport
//! layer's concern (PR-3). This module turns a parsed [`Request`] into
//! a [`Response`] by routing on `method` and invoking the appropriate
//! handler from [`crate::handlers`].

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use node::chain::pin::{Pin, Pinned};

use crate::error::JsonRpcError;
use crate::extras::ElectrumExtras;
use crate::handlers;
use crate::state::ElectrumState;
use crate::status::compute_status_hash;
use crate::subscribe::{HeadersSource, Subscriptions};
use crate::types::{ScripthashHex, parse_wire_scripthash};
use crate::version::{ProtocolVersion, Session, method_served, negotiate, protocol_min};

/// Inbound JSON-RPC 2.0 request.
///
/// `jsonrpc` is `Option<String>` (not required) because real-world
/// Electrum clients — Sparrow, BlueWallet, the Electrum desktop
/// reference client — routinely omit the field. JSON-RPC 2.0 §4
/// nominally requires `"jsonrpc":"2.0"`, but in the Electrum wire
/// dialect the field is optional and `romanz/electrs` accepts
/// requests without it. Rejecting them would block standard wallet
/// traffic, which is the whole point of the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jsonrpc: Option<String>,
    /// Notifications (no `id`) are valid JSON-RPC; for Electrum we don't
    /// receive any in normal flow but accept them gracefully (the
    /// response is suppressed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// One inbound line — either a single JSON-RPC request or a JSON
/// array of them. Mirrors `romanz/electrs::Requests::{Single, Batch}`.
#[derive(Debug, Clone)]
pub enum Requests {
    Single(Request),
    Batch(Vec<Request>),
}

impl Request {
    /// Parse a single JSON-RPC request from a UTF-8 string. Wraps the
    /// underlying serde error as a JSON-RPC parse error so the
    /// transport can shape a consistent error response.
    pub fn parse(s: &str) -> Result<Self, JsonRpcError> {
        serde_json::from_str(s).map_err(|e| JsonRpcError::parse_error(format!("bad json: {e}")))
    }
}

impl Requests {
    /// Parse either a single request `{...}` or a batch `[{...}, ...]`
    /// from one wire line. JSON-RPC 2.0 §6 (Batch).
    ///
    /// A batch is read one element at a time and refused with
    /// [`JsonRpcError::batch_too_large`] at the first element past
    /// `max_batch`, before the rest of the line is parsed: parsing the
    /// whole line into a value tree first let a 1 MiB line of `[1,1,...]`
    /// build half a million values before the cap was checked (#1419).
    pub fn parse(s: &str, max_batch: usize) -> Result<Self, JsonRpcError> {
        if s.trim_start_matches([' ', '\t', '\n', '\r'])
            .starts_with('[')
        {
            return parse_batch(s, max_batch);
        }
        let v: Value = serde_json::from_str(s)
            .map_err(|e| JsonRpcError::parse_error(format!("bad json: {e}")))?;
        match v {
            Value::Object(_) => {
                let req: Request = serde_json::from_value(v)
                    .map_err(|e| JsonRpcError::invalid_request(format!("request shape: {e}")))?;
                Ok(Requests::Single(req))
            }
            _ => Err(JsonRpcError::invalid_request(
                "request must be an object or batch array",
            )),
        }
    }
}

/// Parse a batch line, element by element. The answers are the ones a
/// whole-line parse gave, with one difference: a batch over the cap is
/// refused as soon as its element `max_batch + 1` is read, whatever
/// follows it.
///
/// - Bad JSON anywhere (up to the cap): `parse error`.
/// - An element that is not a request: `invalid request`. The elements
///   after it are still read, so bad JSON later in the line is still a
///   parse error, but they are skipped without being built.
/// - No elements: `invalid request` (JSON-RPC §6: an empty batch is
///   itself an invalid request; electrs rejects it with -32600).
fn parse_batch(s: &str, max_batch: usize) -> Result<Requests, JsonRpcError> {
    use serde::de::DeserializeSeed;

    let over_cap = std::cell::Cell::new(false);
    let mut de = serde_json::Deserializer::from_str(s);
    let read = BatchReader {
        max: max_batch,
        over_cap: &over_cap,
    }
    .deserialize(&mut de)
    .and_then(|batch| de.end().map(|()| batch));
    match read {
        Err(_) if over_cap.get() => Err(JsonRpcError::batch_too_large(max_batch)),
        Err(e) => Err(JsonRpcError::parse_error(format!("bad json: {e}"))),
        Ok((_, Some(shape))) => Err(JsonRpcError::invalid_request(format!(
            "batch item shape: {shape}"
        ))),
        Ok((reqs, None)) if reqs.is_empty() => Err(JsonRpcError::invalid_request("empty batch")),
        Ok((reqs, None)) => Ok(Requests::Batch(reqs)),
    }
}

/// Reads a batch array, building one element at a time and stopping at
/// the first element past `max`. Yields the requests and the first
/// element's shape error, if any.
struct BatchReader<'a> {
    max: usize,
    over_cap: &'a std::cell::Cell<bool>,
}

impl<'de> serde::de::DeserializeSeed<'de> for BatchReader<'_> {
    type Value = (Vec<Request>, Option<String>);

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> serde::de::Visitor<'de> for BatchReader<'_> {
    type Value = (Vec<Request>, Option<String>);

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a batch of JSON-RPC requests")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        use serde::de::{Error, IgnoredAny};

        let mut reqs = Vec::new();
        let mut shape = None;
        let mut read = 0usize;
        loop {
            if read == self.max {
                // Only the end of the array may follow. Skipping the next
                // element builds nothing.
                return match seq.next_element::<IgnoredAny>()? {
                    None => Ok((reqs, shape)),
                    Some(_) => {
                        self.over_cap.set(true);
                        Err(A::Error::custom("batch over the request cap"))
                    }
                };
            }
            if shape.is_some() {
                // The batch is refused already: check the rest is JSON
                // without building it.
                if seq.next_element::<IgnoredAny>()?.is_none() {
                    return Ok((reqs, shape));
                }
            } else {
                let Some(item) = seq.next_element::<Value>()? else {
                    return Ok((reqs, shape));
                };
                match serde_json::from_value::<Request>(item) {
                    Ok(req) => reqs.push(req),
                    Err(e) => shape = Some(e.to_string()),
                }
            }
            read += 1;
        }
    }
}

/// Outbound JSON-RPC 2.0 response. Exactly one of `result` / `error`
/// is populated; the response always carries `jsonrpc: "2.0"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
    /// The block the answer was read at, display hex: rbitcoin's
    /// `chain_tip` member. Set on every answer of a
    /// [stamped](STAMPED_METHODS) method, on every connection, as rbitcoin
    /// sets it; absent on errors and on every other method. A client that
    /// does not know the member ignores it, as JSON-RPC clients ignore
    /// members they do not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_tip: Option<String>,
    /// That block's height (`chain_tip_height`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_tip_height: Option<u32>,
    /// Close the connection once this response is written. Never on the
    /// wire. Set on a `server.version` with no version in common, which the
    /// spec says ends the connection.
    #[serde(skip)]
    pub close: bool,
}

impl Response {
    pub fn success(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
            chain_tip: None,
            chain_tip_height: None,
            close: false,
        }
    }

    pub fn error(id: Value, err: JsonRpcError) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(err),
            chain_tip: None,
            chain_tip_height: None,
            close: false,
        }
    }

    /// Close the connection after writing this response.
    pub fn closing(mut self) -> Self {
        self.close = true;
        self
    }

    /// Name the block the answer was read at.
    fn stamped(mut self, pin: &Pin) -> Self {
        self.chain_tip = Some(pin.hash.to_string());
        self.chain_tip_height = Some(pin.height);
        self
    }
}

/// Synthesize a server-pushed notification (no `id`). Used by
/// subscription paths in PR-4 to push `blockchain.scripthash.subscribe`
/// / `blockchain.headers.subscribe` updates to clients.
#[derive(Debug, Clone, Serialize)]
pub struct Notification {
    pub jsonrpc: &'static str,
    pub method: String,
    pub params: Value,
}

impl Notification {
    pub fn new(method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            method: method.into(),
            params,
        }
    }
}

/// Route a parsed [`Request`] to its handler and produce a
/// [`Response`]. Errors raised by handlers are converted to
/// [`Response::error`]; an unknown method returns
/// `method_not_found`.
///
/// The transport never hands this a notification (a request with no
/// `id`): it skips them without dispatching (see `process_request`).
///
/// This has no connection: it serves `server.version` statelessly (the
/// answer only, no once-per-connection rule, no close on a failed
/// negotiation) and does not gate methods on a negotiated version. A
/// connection's requests go through [`dispatch_session`], which applies
/// both.
pub fn dispatch(state: &ElectrumState, req: Request) -> Response {
    dispatch_at(state, &protocol_min(), req)
}

/// [`dispatch`] for a connection at `version`: the handlers whose answer's
/// shape changed between versions answer in that version's shape. Whether
/// the method is served at `version` at all is [`dispatch_session`]'s check.
pub fn dispatch_at(state: &ElectrumState, version: &ProtocolVersion, req: Request) -> Response {
    let id = req.id.clone().unwrap_or(Value::Null);
    let params = req.params.unwrap_or(Value::Array(Vec::new()));
    let (params, asof) = match take_trailing_asof(&req.method, params) {
        Ok(taken) => taken,
        Err(err) => return Response::error(id, err),
    };
    if STAMPED_METHODS.contains(&req.method.as_str()) {
        return dispatch_pinned(state, id, &req.method, &params, asof);
    }
    dispatch_unpinned(state, version, id, &req.method, params)
}

/// The prefix of the trailing `asof:<blockhash>` argument, rbitcoin's.
pub const ASOF_PREFIX: &str = "asof:";

/// The error for an `asof` block that is not on the best chain, rbitcoin's.
pub const ASOF_NOT_ON_CHAIN: &str = "asof not on chain";

/// Take a trailing `asof:<blockhash>` argument off `params`: the remaining
/// arguments, and the block when there was one.
///
/// It is recognised by its prefix, after whatever official arguments the
/// method took, so a method's optional arguments are unaffected: no
/// official argument is a string that starts with `asof:`. A client opts in
/// by sending it; negotiating `1.4.2-asof` first, as rbitcoin requires, is
/// accepted but not required. Only the [stamped methods](STAMPED_METHODS)
/// take it; on any other method, and when the hash is malformed, it is an
/// error, never ignored, so a client never mistakes a live answer for an
/// as-of one.
fn take_trailing_asof(
    method: &str,
    params: Value,
) -> Result<(Value, Option<bitcoin::BlockHash>), JsonRpcError> {
    let Value::Array(mut args) = params else {
        return Ok((params, None));
    };
    let Some(hex) = args
        .last()
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix(ASOF_PREFIX))
    else {
        return Ok((Value::Array(args), None));
    };
    if !STAMPED_METHODS.contains(&method) {
        return Err(JsonRpcError::bad_request(format!(
            "asof is not supported by {method}"
        )));
    }
    let hash = hex
        .parse::<bitcoin::BlockHash>()
        .map_err(|_| JsonRpcError::bad_request("asof must be asof:<blockhash>"))?;
    args.pop();
    Ok((Value::Array(args), Some(hash)))
}

/// The methods whose answers read the chain at one block: each runs pinned
/// to the tip it starts at, or to its trailing `asof:` block (see
/// [`node::chain::pin`] and [`take_trailing_asof`]), and its answer names
/// that block in `chain_tip` / `chain_tip_height`. rbitcoin stamps the same
/// methods and takes `asof:` on them, plus `id_from_pos` here.
pub const STAMPED_METHODS: &[&str] = &[
    "blockchain.scripthash.get_history",
    "blockchain.scripthash.get_balance",
    "blockchain.scripthash.listunspent",
    "blockchain.transaction.get",
    "blockchain.transaction.get_merkle",
    "blockchain.transaction.id_from_pos",
];

/// The error for a chain that retreated under every run of a pinned method.
fn chain_view_moved() -> JsonRpcError {
    JsonRpcError::bad_request(node::chain::pin::CHAIN_VIEW_MOVED)
}

/// Run a [stamped](STAMPED_METHODS) method pinned to the tip it starts at,
/// or to `asof`: the answer reads nothing confirmed above that block, and a
/// disconnect while it runs reruns it. The response names the pinned block.
/// An `asof` block not on the best chain, now or after a disconnect, is
/// [`ASOF_NOT_ON_CHAIN`], with no retry onto another block at its height.
fn dispatch_pinned(
    state: &ElectrumState,
    id: Value,
    method: &str,
    params: &Value,
    asof: Option<bitcoin::BlockHash>,
) -> Response {
    let run = node::chain::pin::run_pinned(&state.chain, asof, |pin| {
        let params = params.clone();
        match method {
            "blockchain.scripthash.get_history" => {
                handlers::blockchain::scripthash_get_history(state, params, pin)
            }
            "blockchain.scripthash.get_balance" => {
                handlers::blockchain::scripthash_get_balance(state, params, pin)
            }
            "blockchain.scripthash.listunspent" => {
                handlers::blockchain::scripthash_listunspent(state, params, pin)
            }
            "blockchain.transaction.get" => {
                handlers::blockchain::transaction_get(state, params, pin)
            }
            "blockchain.transaction.get_merkle" => {
                handlers::blockchain::transaction_get_merkle(state, params, pin)
            }
            "blockchain.transaction.id_from_pos" => {
                handlers::blockchain::transaction_id_from_pos(state, params, pin)
            }
            other => unreachable!("{other} is not a stamped method"),
        }
    });
    match run {
        Pinned::Answered(Ok(result), pin) => Response::success(id, result).stamped(&pin),
        Pinned::Answered(Err(err), _) => Response::error(id, err),
        Pinned::NotOnChain => Response::error(id, JsonRpcError::bad_request(ASOF_NOT_ON_CHAIN)),
        Pinned::Moved => Response::error(id, chain_view_moved()),
    }
}

/// The rest of [`dispatch`]: the methods that are not pinned.
fn dispatch_unpinned(
    state: &ElectrumState,
    version: &ProtocolVersion,
    id: Value,
    method: &str,
    params: Value,
) -> Response {
    let outcome: Result<Value, JsonRpcError> = match method {
        // server.*
        "server.version" => handlers::server_methods::version(state, params),
        "server.ping" => handlers::server_methods::ping(),
        "server.banner" => handlers::server_methods::banner(state),
        "server.donation_address" => handlers::server_methods::donation_address(state),
        "server.features" => handlers::server_methods::features(state),
        "server.peers.subscribe" => handlers::server_methods::peers_subscribe(),

        // blockchain.headers.*
        "blockchain.headers.subscribe" => handlers::blockchain::headers_subscribe(state),
        "blockchain.headers.get" => handlers::blockchain::headers_get(state, params),

        // blockchain.block.*
        "blockchain.block.header" => handlers::blockchain::block_header(state, params),
        "blockchain.block.headers" => handlers::blockchain::block_headers(state, params, version),

        // blockchain.scripthash.*
        "blockchain.scripthash.get_mempool" => {
            handlers::blockchain::scripthash_get_mempool(state, params)
        }
        "blockchain.scripthash.get_first_use" => {
            handlers::blockchain::scripthash_get_first_use(state, params)
        }
        "blockchain.scripthash.subscribe" => {
            // Synchronous initial-status response only. The
            // subscription state machine + push-notifications side
            // lands in PR-4; PR-2's surface is the get-current-status
            // half (which clients also use for one-shot polling when
            // they don't keep the connection open).
            handlers::blockchain::scripthash_subscribe(state, params)
        }
        "blockchain.scripthash.unsubscribe" => {
            // Returns true unconditionally for unknown scripthashes
            // — matches electrs and works for both subscribed and
            // never-subscribed inputs. PR-4 wires the actual
            // per-connection cleanup.
            handlers::blockchain::scripthash_unsubscribe(state, params)
        }

        // blockchain.transaction.*
        "blockchain.transaction.broadcast" => {
            handlers::blockchain::transaction_broadcast(state, params)
        }
        "blockchain.transaction.broadcast_package" => {
            handlers::blockchain::transaction_broadcast_package(state, params)
        }

        // fees
        "blockchain.estimatefee" => handlers::blockchain::estimatefee(state, params),
        "blockchain.relayfee" => handlers::blockchain::relayfee(state),

        // mempool.*
        "mempool.get_fee_histogram" => handlers::mempool::get_fee_histogram(state),
        "mempool.get_info" => handlers::mempool::get_info(state),

        unknown => Err(JsonRpcError::method_not_found(unknown)),
    };

    match outcome {
        Ok(result) => Response::success(id, result),
        Err(err) => Response::error(id, err),
    }
}

/// A connection's dispatch: [`dispatch_with_subscriptions`] behind the
/// connection's protocol version.
///
/// - `server.version` negotiates and records the version (see
///   [`crate::version`]). Only the first one that succeeds is accepted;
///   another answers ElectrumX's `server.version already sent`. One with no
///   version in common answers an error and closes the connection, as the
///   spec requires.
/// - Any other method is "method not found" unless it is served at the
///   connection's version: the negotiated one, or the minimum on a
///   connection that never sent `server.version`. `server.version` need not
///   come first.
pub fn dispatch_session(
    state: &ElectrumState,
    session: &mut Session,
    subs: &mut Subscriptions,
    headers_source: &dyn HeadersSource,
    extras: Arc<dyn ElectrumExtras>,
    req: Request,
) -> Response {
    let id = req.id.clone().unwrap_or(Value::Null);
    if req.method == "server.version" {
        if session.negotiated().is_some() {
            return Response::error(id, handlers::server_methods::version_already_sent());
        }
        let params = req.params.unwrap_or_default();
        return match negotiate(&params) {
            Some(negotiated) => {
                let client: String = params
                    .get(0)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .chars()
                    .take(100)
                    .collect();
                tracing::debug!(
                    target: "electrum::session",
                    client = %client,
                    version = %negotiated.answer,
                    "negotiated protocol version",
                );
                let answer = handlers::server_methods::version_answer(state, &negotiated);
                session.set(negotiated);
                Response::success(id, answer)
            }
            None => Response::error(id, handlers::server_methods::no_common_version()).closing(),
        };
    }
    let version = session.version();
    if !method_served(&req.method, &version) {
        return Response::error(id, JsonRpcError::method_not_found(&req.method));
    }
    dispatch_with_subscriptions_at(state, &version, subs, headers_source, extras, req)
}

/// Subscription-aware dispatch. Handles
/// `blockchain.scripthash.subscribe` / `unsubscribe` and
/// `blockchain.headers.subscribe` by registering / cancelling against
/// the per-connection [`Subscriptions`] AND computing the synchronous
/// initial response. All other methods fall through to
/// [`dispatch`].
///
/// `headers_source` is the `ChainState` (or test fake) the headers
/// subscription will read `ChainEvent`s from. It's plumbed in as a
/// trait object so the connection layer can swap the concrete source
/// without coupling this module to `ChainState`.
///
/// This has no connection: it serves `server.version` statelessly (the
/// answer only, no once-per-connection rule, no close on a failed
/// negotiation) and does not gate methods on a negotiated version. A
/// connection's requests go through [`dispatch_session`], which applies
/// both.
pub fn dispatch_with_subscriptions(
    state: &ElectrumState,
    subs: &mut Subscriptions,
    headers_source: &dyn HeadersSource,
    extras: Arc<dyn ElectrumExtras>,
    req: Request,
) -> Response {
    dispatch_with_subscriptions_at(state, &protocol_min(), subs, headers_source, extras, req)
}

/// [`dispatch_with_subscriptions`] for a connection at `version`; see
/// [`dispatch_at`].
pub fn dispatch_with_subscriptions_at(
    state: &ElectrumState,
    version: &ProtocolVersion,
    subs: &mut Subscriptions,
    headers_source: &dyn HeadersSource,
    extras: Arc<dyn ElectrumExtras>,
    req: Request,
) -> Response {
    let id = req.id.clone().unwrap_or(Value::Null);
    let handled_here = matches!(
        req.method.as_str(),
        "blockchain.scripthash.subscribe"
            | "blockchain.scripthash.unsubscribe"
            | "blockchain.headers.subscribe"
            | "blockchain.tweaks.subscribe"
    );
    // None of these takes `asof:`: refuse it rather than read it as a
    // positional argument. [`dispatch`] checks the rest.
    if handled_here
        && let Err(err) = take_trailing_asof(&req.method, req.params.clone().unwrap_or_default())
    {
        return Response::error(id, err);
    }
    let outcome: Result<Value, JsonRpcError> = match req.method.as_str() {
        "blockchain.scripthash.subscribe" => handle_scripthash_subscribe(state, subs, &req),
        "blockchain.scripthash.unsubscribe" => handle_scripthash_unsubscribe(subs, &req),
        "blockchain.headers.subscribe" => {
            handle_headers_subscribe(state, subs, headers_source, extras, &req)
        }
        "blockchain.tweaks.subscribe" => handle_tweaks_subscribe(state, subs, &req),
        _ => return dispatch_at(state, version, req),
    };
    match outcome {
        Ok(result) => Response::success(id, result),
        Err(err) => Response::error(id, err),
    }
}

/// `blockchain.tweaks.subscribe` — a stream, not a call.
///
/// The synchronous half answers with the FIRST height's map; the rest of the
/// requested range is streamed as notifications by a task this registers, ending
/// in `{"message":"done"}`. Splitting it that way is not a satd choice: it is the
/// shape the clients that consume this method (Cake Wallet, kiss-bdk) already
/// expect, and a server that answered the whole range in `result` would leave
/// them waiting for notifications that never come.
fn handle_tweaks_subscribe(
    state: &ElectrumState,
    subs: &mut Subscriptions,
    req: &Request,
) -> Result<Value, JsonRpcError> {
    use crate::handlers::tweaks;

    let params = req.params.clone().unwrap_or(Value::Array(Vec::new()));
    let treq = tweaks::parse_req(&params)?;
    let src = tweaks::TweakSource::from_state(state)?;
    let activation = src.activation_height();

    // One stream per connection at a time. Superseding a live one is not
    // possible safely: aborting the old task cannot retract notification lines
    // it has already pushed into this connection's shared channel, so they
    // would be written after the new subscribe's `result` and a client reading
    // the last key as its progress marker would skip every height in between.
    // Refusing is the safe direction and costs the normal client nothing — by
    // the time it has read `{"message":"done"}` the task that sent it is gone.
    if subs.tweaks_running() {
        return Err(JsonRpcError::invalid_params(
            "a tweak stream is already running on this connection; read it to \
             {\"message\":\"done\"} before subscribing again",
        ));
    }

    // A start above the tip is not an error: the client gets an empty map for
    // that height and an immediate `done`, which is how a caught-up wallet
    // polls. `last < from` makes the stream task a no-op plus `done`.
    let last = treq
        .last_height(state.chain.tip_height())
        .unwrap_or(treq.start);
    // `height_map` is the heaviest read on this surface: one index read, a full
    // block read out of the flat files, and -- under cut-through, which is what
    // Cake sends by default -- one UTXO lookup per taproot output of every
    // eligible transaction in that block. `stream_chunk` already wraps the
    // identical call in `spawn_blocking`. `server.rs` now runs every request on
    // the blocking pool, where `block_in_place` just runs the closure; it stays
    // for a caller that dispatches on a runtime worker, where it moves the
    // worker to the blocking pool for the duration and starts a replacement.
    //
    // Guarded because `block_in_place` panics on a current-thread runtime and
    // outside a runtime altogether -- handler-level tests call this directly.
    //
    // Bounded, not just relocated: nothing can interrupt this read once
    // started. The per-request timeout answers the client and closes the
    // connection, but the read runs on. So the cap has to be at admission.
    // Refusing rather than queueing is the point -- waiting for a slot would
    // hold this connection's request slot for exactly as long, and tell the
    // client nothing.
    let _slot = tweaks::try_claim_scan_slot().ok_or_else(tweaks::scan_slots_busy)?;
    let read_first = || tweaks::height_map(&src, treq.start, treq.cut_through());
    let first = match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(read_first),
        _ => read_first(),
    }?;
    subs.add_tweaks(
        src,
        treq.start.saturating_add(1),
        last,
        treq.cut_through(),
        activation,
    );
    Ok(first)
}

fn handle_scripthash_subscribe(
    state: &ElectrumState,
    subs: &mut Subscriptions,
    req: &Request,
) -> Result<Value, JsonRpcError> {
    let params = req.params.clone().unwrap_or(Value::Array(Vec::new()));
    let arr = require_array_range(&params, 1, 1, "blockchain.scripthash.subscribe")?;
    let s = arr[0]
        .as_str()
        .ok_or_else(|| JsonRpcError::invalid_params("scripthash must be a string"))?;
    // Wire is display-order; convert to natural sha256 order for the
    // index. parse_wire_scripthash also enforces the 64-hex-char shape.
    let sh = parse_wire_scripthash(s)?;

    // Register first so the connection captures any update that happens
    // between this point and the synchronous status read below. The
    // initial status read MAY be slightly stale relative to the next
    // notification — that's fine: clients dedup on status hash, and an
    // extra notification with an unchanged hash is suppressed by
    // `SubscriptionRegistry::maybe_notify`.
    subs.add_scripthash(sh, state.address_index.as_ref())?;

    let h = match compute_status_hash(
        state.address_index.as_ref(),
        state.mempool.as_ref(),
        ScripthashHex(sh),
        state.config.max_history_entries,
    ) {
        Ok(h) => h,
        Err(e) => {
            // A history over the cap is refused, and the refused
            // subscription is dropped: kept, it would hold a slot and have
            // the notifier re-check the cap on every block for a status it
            // can never push.
            if matches!(e, node_index::IndexError::HistoryTooLarge { .. }) {
                let _ = subs.remove_scripthash(&sh);
            }
            return Err(JsonRpcError::from_index(e));
        }
    };
    // Record the answer so the next event that leaves the status
    // unchanged does not push it straight back. The registry only takes
    // it while this connection is the scripthash's sole subscriber.
    state.address_index.seed_status(sh, h);
    Ok(match crate::status::status_hash_to_json(h) {
        Some(s) => Value::String(s),
        None => Value::Null,
    })
}

fn handle_scripthash_unsubscribe(
    subs: &mut Subscriptions,
    req: &Request,
) -> Result<Value, JsonRpcError> {
    let params = req.params.clone().unwrap_or(Value::Array(Vec::new()));
    let arr = require_array_range(&params, 1, 1, "blockchain.scripthash.unsubscribe")?;
    let s = arr[0]
        .as_str()
        .ok_or_else(|| JsonRpcError::invalid_params("scripthash must be a string"))?;
    let sh = parse_wire_scripthash(s)?;
    let _ = subs.remove_scripthash(&sh);
    // Per Electrum spec, return true regardless of whether a
    // subscription existed.
    Ok(Value::Bool(true))
}

fn handle_headers_subscribe(
    state: &ElectrumState,
    subs: &mut Subscriptions,
    headers_source: &dyn HeadersSource,
    extras: Arc<dyn ElectrumExtras>,
    _req: &Request,
) -> Result<Value, JsonRpcError> {
    subs.add_headers(headers_source, extras.clone())?;
    let (height, header) = state.electrum_extras.tip();
    Ok(serde_json::json!({
        "height": height,
        "hex": hex::encode(bitcoin::consensus::encode::serialize(&header)),
    }))
}

// ── Param parsing helpers ──────────────────────────────────────────

/// Parse `params` as a positional array of length exactly `n`.
pub(crate) fn require_array(
    params: &Value,
    n: usize,
    method: &str,
) -> Result<Vec<Value>, JsonRpcError> {
    match params {
        Value::Array(a) if a.len() == n => Ok(a.clone()),
        Value::Array(a) => Err(JsonRpcError::invalid_params(format!(
            "{method} expects {n} positional argument(s), got {}",
            a.len()
        ))),
        _ => Err(JsonRpcError::invalid_params(format!(
            "{method} expects an array of params"
        ))),
    }
}

/// Parse `params` as a positional array of length `min..=max`.
pub(crate) fn require_array_range(
    params: &Value,
    min: usize,
    max: usize,
    method: &str,
) -> Result<Vec<Value>, JsonRpcError> {
    match params {
        Value::Array(a) if (min..=max).contains(&a.len()) => Ok(a.clone()),
        Value::Array(a) => Err(JsonRpcError::invalid_params(format!(
            "{method} expects {min}..={max} positional argument(s), got {}",
            a.len()
        ))),
        _ => Err(JsonRpcError::invalid_params(format!(
            "{method} expects an array of params"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_well_formed_request() {
        let s = r#"{"jsonrpc":"2.0","id":1,"method":"server.ping","params":[]}"#;
        let req = Request::parse(s).unwrap();
        assert_eq!(req.method, "server.ping");
        assert_eq!(req.id, Some(Value::from(1)));
        assert_eq!(req.jsonrpc.as_deref(), Some("2.0"));
    }

    #[test]
    fn parse_request_without_jsonrpc_field() {
        // H1 (review round 1): real-world Electrum clients (Sparrow,
        // Electrum desktop) routinely omit `jsonrpc`. Server MUST
        // accept the request; rejecting it would block standard
        // wallet traffic.
        let s = r#"{"id":1,"method":"server.version","params":["Electrum","1.4"]}"#;
        let req = Request::parse(s).unwrap();
        assert_eq!(req.method, "server.version");
        assert_eq!(req.id, Some(Value::from(1)));
        assert!(req.jsonrpc.is_none());
    }

    #[test]
    fn parse_batch_with_mixed_jsonrpc_fields() {
        // Batch with one item having jsonrpc and one without — both
        // must parse and dispatch.
        let s =
            r#"[{"id":1,"method":"server.ping"},{"jsonrpc":"2.0","id":2,"method":"server.ping"}]"#;
        let parsed = Requests::parse(s, 10).unwrap();
        match parsed {
            Requests::Batch(reqs) => {
                assert_eq!(reqs.len(), 2);
                assert!(reqs[0].jsonrpc.is_none());
                assert_eq!(reqs[1].jsonrpc.as_deref(), Some("2.0"));
            }
            Requests::Single(_) => panic!("expected Batch"),
        }
    }

    /// A batch over the cap is refused while it is read, before it is
    /// built (#1419): a line of 100,000 elements answers `batch too large`
    /// and allocates next to nothing doing it. Perturbation: parse the
    /// whole line into a value tree first and the peak is megabytes.
    #[test]
    fn an_over_long_batch_is_refused_before_it_is_built() {
        let line = format!("[{}1]", "1,".repeat(99_999));
        let (parsed, peak) =
            crate::test_support::peak_allocated_during(|| Requests::parse(&line, 345));
        let err = parsed.unwrap_err();
        assert_eq!(err, JsonRpcError::batch_too_large(345));
        assert!(peak < 64 * 1024, "parsing allocated {peak} bytes");
    }

    /// The batch stops being read at the first element past the cap, so
    /// what follows it, bad JSON included, is never looked at.
    #[test]
    fn a_batch_is_read_no_further_than_one_element_past_the_cap() {
        let req = r#"{"id":1,"method":"server.ping"}"#;
        let line = format!("[{req},{req},{req},{{not json");
        assert_eq!(
            Requests::parse(&line, 2).unwrap_err(),
            JsonRpcError::batch_too_large(2)
        );
        // At the cap itself the batch is read to its end.
        assert_eq!(Requests::parse(&line, 3).unwrap_err().code, -32700);
    }

    /// A batch of exactly the cap parses, and the answers a whole-line
    /// parse gave are kept: bad JSON is a parse error even after a
    /// malformed element, a malformed element is an invalid request, an
    /// empty batch is an invalid request, and the cap still counts
    /// notifications.
    #[test]
    fn a_batch_at_the_cap_parses_and_the_other_answers_are_kept() {
        let req = r#"{"id":1,"method":"server.ping"}"#;
        let full = format!("[{}]", vec![req; 345].join(","));
        match Requests::parse(&full, 345).unwrap() {
            Requests::Batch(reqs) => assert_eq!(reqs.len(), 345),
            Requests::Single(_) => panic!("expected Batch"),
        }
        assert_eq!(
            Requests::parse(&full, 344).unwrap_err(),
            JsonRpcError::batch_too_large(344)
        );
        assert_eq!(
            Requests::parse(&format!("[1,{req},{{"), 10)
                .unwrap_err()
                .code,
            -32700
        );
        assert_eq!(
            Requests::parse(&format!("[1,{req}]"), 10).unwrap_err().code,
            -32600
        );
        assert_eq!(Requests::parse(" [ ] ", 10).unwrap_err().code, -32600);
        assert_eq!(Requests::parse("[1,2", 10).unwrap_err().code, -32700);
        assert_eq!(Requests::parse("[1] x", 10).unwrap_err().code, -32700);
        assert_eq!(Requests::parse("7", 10).unwrap_err().code, -32600);
        assert!(matches!(
            Requests::parse(&format!("\n {req}"), 10),
            Ok(Requests::Single(_))
        ));
    }

    #[test]
    fn parse_bad_json_yields_parse_error() {
        let err = Request::parse("not json").unwrap_err();
        assert_eq!(err.code, -32700);
    }

    #[test]
    fn response_success_serializes_with_result_only() {
        let resp = Response::success(Value::from(7), Value::from("ok"));
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"result\":\"ok\""));
        assert!(!json.contains("\"error\""));
        assert!(json.contains("\"id\":7"));
        assert!(json.contains("\"jsonrpc\":\"2.0\""));
    }

    #[test]
    fn response_error_serializes_with_error_only() {
        let resp = Response::error(Value::from(7), JsonRpcError::method_not_found("foo"));
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"error\""));
        assert!(!json.contains("\"result\""));
    }

    #[test]
    fn notification_has_no_id_field() {
        let n = Notification::new("blockchain.headers.subscribe", Value::Null);
        let json = serde_json::to_string(&n).unwrap();
        assert!(!json.contains("\"id\""));
        assert!(json.contains("\"method\":\"blockchain.headers.subscribe\""));
    }

    #[test]
    fn require_array_arity_check() {
        let p = serde_json::json!([1, 2, 3]);
        assert!(require_array(&p, 3, "x").is_ok());
        assert!(require_array(&p, 2, "x").is_err());
    }

    #[test]
    fn require_array_rejects_object_params() {
        let p = serde_json::json!({"k":1});
        assert!(require_array(&p, 0, "x").is_err());
    }
}
