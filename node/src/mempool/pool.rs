use bitcoin::{Block, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Wtxid};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tokio::sync::broadcast;

use crate::chain::state::ChainState;
use crate::mempool::clusters;
use crate::mempool::events::{EvictReason, MempoolEvent, QuarantineEvent};
use crate::mempool::policy::{self, MAX_STANDARD_TX_WEIGHT, MIN_STANDARD_TX_NONWITNESS_SIZE};
use crate::mempool::policy_engine::{self, PolicyCtx};
use crate::mempool::truc::{self, TrucView};
use crate::validation::script::ScriptVerifier;
use crate::validation::tx::check_transaction;
use node_index::keys::{Scripthash, scripthash_of};
use node_sp_index::{TweakEntry, compute_tweak};

#[cfg(test)]
#[path = "pool_esplorapaging_tests.rs"]
mod esplorapaging_tests;

/// Capacity of the broadcast channel carrying [`MempoolEvent`]s.
///
/// This is not a queue depth. `broadcast::send` never blocks and never
/// fails for want of space — it must not, because the sender is the
/// mempool accept path and `connect_block`, and no subscriber may stall
/// consensus. It overwrites the oldest slot instead. So this number is
/// *how far behind a consumer may fall before it silently loses events*:
/// past it, `recv` yields `RecvError::Lagged(n)` and those `n` events are
/// gone for that receiver, with no replay.
///
/// It must therefore exceed the largest burst the mempool can produce in
/// one go, and that burst is bounded by consensus rather than by consumer
/// behaviour: `remove_for_block` emits one `LeaveConfirmed` per confirmed
/// transaction, so a block connection fires a burst the size of the
/// block's transaction count. At 1024 this was *smaller than a single
/// mainnet block* (3000-4500 txs), and roughly 37% of every block's
/// confirmation burst was dropped — measured on a synced mainnet node,
/// with 100% of lag reports landing inside the block-connection window
/// and none between blocks.
///
/// 32768 is sized from the consensus bound, not from today's average: a
/// block packed with minimal transactions holds several times 4500. The
/// cost is one allocation at startup — `MempoolEvent` is an 88-byte flat
/// enum, so the ring is ~2.8 MiB. The one pointer in
/// it, `Enter`'s `raw_tx`, is `None` unless a Core-compatible `-zmqpubrawtx`
/// publisher is configured; a slot's transaction is freed once every
/// receiver has read it.
///
/// A burst past this bound still drops, and that is by design, not a gap:
/// `docs/api/streaming.md` §10 makes "never backpressure the publisher" a
/// non-negotiable safety invariant, so the channel is deliberately lossy
/// and no finite capacity can promise otherwise. Size this against the
/// largest burst the node can produce; do not reach for a bound that
/// tries to make dropping impossible.
pub const EVENT_BROADCAST_CAPACITY: usize = 32768;

/// Capacity of the in-memory event ring tapped by MCP
/// `subscribe_mempool_snapshot`. Kept small — MCP is request/response,
/// clients pull the last N events, not a long history.
pub const EVENT_RING_CAPACITY: usize = 50;

/// Coinbase maturity: outputs cannot be spent until this many confirmations.
const COINBASE_MATURITY: u32 = 100;

/// Rule name attributed to a quarantine placement whose held scope is *only*
/// inherited from a quarantined ancestor (§3 infectious descendants) — the tx
/// itself matched no rule. Surfaced in the §6.1 refusal error and the
/// `Quarantined` event so the cause is legible.
const INFECTIOUS_RULE: &str = "(infectious: quarantined ancestor)";

/// [`Mempool::persist_snapshot`]: every entry, and the deltas of
/// transactions not in the pool.
pub type PersistSnapshot = (Vec<(Txid, MempoolEntry)>, Vec<(Txid, i64)>);

/// Current Unix time in seconds (saturating to 0 before the epoch). Used for
/// policy-load timestamps; the hot paths inline their own `now`.
fn now_unix_secs() -> u64 {
    crate::time::now_secs()
}

/// The modified fee as Core keeps it (`CTxMemPoolEntry::m_modified_fee`):
/// signed and unclamped, for the RPC rollups that report it.
/// The chunks one RPC call has already computed, by txid, so a verbose
/// view linearizes each cluster once ([`Mempool::get_entry_verbose_cached`]).
#[derive(Default)]
pub struct ChunkCache(HashMap<Txid, crate::mempool::feefrac::FeeFrac>);

fn signed_modified_fee(base_fee: u64, delta: i64) -> i64 {
    (base_fee as i64).saturating_add(delta)
}

/// Format a satoshi amount as a BTC string the way Core's `FormatMoney` does:
/// 8 decimal digits, trailing zeros stripped but keeping at least 2 decimals.
/// Compute the modified fee: base fee adjusted by `prioritisetransaction`
/// delta. A negative delta that exceeds the base fee clamps to 0 — the
/// modified fee is never negative (matching Bitcoin Core).
fn modified_fee(base_fee: u64, delta: i64) -> u64 {
    if delta >= 0 {
        base_fee.saturating_add(delta as u64)
    } else {
        base_fee.saturating_sub(delta.unsigned_abs())
    }
}

fn format_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    let full = format!("{whole}.{frac:08}");
    // Trim trailing zeros, but keep at least 2 decimal digits.
    let dot = full.find('.').unwrap();
    let min_len = dot + 3; // "X.00"
    let trimmed = full.trim_end_matches('0');
    if trimmed.len() < min_len {
        full[..min_len].to_string()
    } else {
        trimmed.to_string()
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum MempoolError {
    #[error("txn-already-in-mempool")]
    AlreadyExists,
    /// Core's `txn-already-known`: an output of the transaction is already
    /// an unspent coin, so it is confirmed.
    #[error("txn-already-known")]
    AlreadyKnown,
    /// A transaction with this txid and another witness is already in the
    /// pool: the same transaction as far as a txid can tell, a different one
    /// by wtxid (BIP 339). Core's `PreChecks` tells the two apart.
    #[error("txn-same-nonwitness-data-in-mempool")]
    SameNonWitnessData,
    #[error("txn-mempool-conflict")]
    ConflictingSpend,
    #[error("bad-txns-inputs-missingorspent")]
    MissingInputs,
    /// The transaction's fee, and the fee the relay floor demands for its
    /// size — both in **satoshis**, as Core's `CheckFeeRate` reports them
    /// (`strprintf("%d < %d", package_fee, ...)`), not as feerates.
    #[error("min relay fee not met")]
    InsufficientFee(u64, u64),
    #[error("mempool full")]
    MempoolFull,
    /// Below the rolling minimum a full pool has raised: the fee, and the fee
    /// that minimum demands for the transaction's size, in satoshis.
    #[error("mempool min fee not met")]
    MempoolMinFeeNotMet(u64, u64),
    #[error("{0}")]
    Validation(String),
    /// A script failure on the *mempool* path. Core reports
    /// `mempool-script-verify-flag-failed (<error>)` here and
    /// `block-script-verify-flag-failed (<error>)` in `ConnectBlock`
    /// (`validation.cpp`), because the two carry different consequences: a
    /// mempool failure is `TX_NOT_STANDARD` and never bans, a block failure is
    /// `TX_CONSENSUS`. `mandatory-script-verify-flag-failed` is neither.
    ///
    /// The second field is Core's `CScriptCheck` debug string naming the
    /// input that failed (`input 0 of <txid> (wtxid <wtxid>), spending
    /// <outpoint>`). Core reports it as the *detail* half of the validation
    /// state, which is what `testmempoolaccept` returns in `reject-details`;
    /// satd reported the reason alone, so a caller could see that a script
    /// failed but not on which input.
    #[error("mempool-script-verify-flag-failed ({0})")]
    Script(String, Option<String>),
    /// A script that is valid under the block's flags but fails one of
    /// Core's policy flags ([`STANDARD_SCRIPT_VERIFY_FLAGS`]): non-standard,
    /// not invalid, so the peer that relayed it is not penalised. Core's
    /// reject string and detail are the same as [`Self::Script`]'s.
    ///
    /// [`STANDARD_SCRIPT_VERIFY_FLAGS`]: crate::validation::script::STANDARD_SCRIPT_VERIFY_FLAGS
    #[error("mempool-script-verify-flag-failed ({0})")]
    PolicyScript(String, Option<String>),
    #[error("bad-txns-in-belowout")]
    BadAmounts,
    /// BIP 54 (testnet5, regtest under `-test=bip54`): a transaction of
    /// exactly 64 bytes without its witness can never be in a block. Core
    /// #35793's `PreChecks` reason; consensus, so `-acceptnonstdtxn` does not
    /// lift it.
    #[error("txn-size-64")]
    Bip54Size64,
    /// Fewer than [`MIN_STANDARD_TX_NONWITNESS_SIZE`] bytes without the
    /// witness: Core's `tx-size-small` (`TX_NOT_STANDARD`), which keeps a
    /// transaction from passing for an inner node of a block's merkle tree
    /// (CVE-2017-12842). Core checks it in `PreChecks` outside
    /// `require_standard`, so `-acceptnonstdtxn` does not lift it.
    #[error("tx-size-small")]
    TxSizeSmall,
    /// BIP 54: more than 2,500 potentially executed legacy sigops over the
    /// inputs. Core #35793's `CheckTxInputs` reason; consensus, as
    /// [`Self::Bip54Size64`]. Other chains count the same limit as policy
    /// (`bad-txns-nonstandard-inputs`).
    #[error("bad-txns-legacy-sigops")]
    Bip54LegacySigops,
    #[error("bad-txns-premature-spend-of-coinbase")]
    PrematureCoinbaseSpend,
    /// The transaction's absolute locktime is not satisfied for the next
    /// block (#588). Core's mempool reject string.
    #[error("non-final")]
    NonFinal,
    /// A BIP 68 relative locktime is not satisfied for the next block
    /// (#588). Core's mempool reject string.
    #[error("non-BIP68-final")]
    NonBip68Final,
    #[error("TX decode failed")]
    DecodeFailed,
    #[error("dust")]
    Dust,
    #[error("datacarrier")]
    NonStandardOpReturn,
    /// Core's `ValidateInputsStandardness`: an input spends an output of an
    /// unknown type or an undefined witness program, a P2SH redeem script
    /// with more than 15 signature checks, or the inputs together exceed
    /// BIP 54's 2500 legacy sigops. The field is Core's detail.
    #[error("bad-txns-nonstandard-inputs")]
    NonStandardInputs(String),
    /// Core's `IsWitnessStandard`.
    #[error("bad-witness-nonstandard")]
    NonStandardWitness,
    /// Core's `MAX_STANDARD_TX_SIGOPS_COST`: the transaction's sigop cost.
    #[error("bad-txns-too-many-sigops")]
    TooManySigops(u64),
    /// RBF: replacement tx does not pay enough additional fee.
    /// Fields: `(new_fee, min_required, replacement_txid, detail)`.
    #[error("insufficient fee")]
    InsufficientReplacementFee(u64, u64, String, String),
    /// RBF: replacement tx spends an output of one of the conflicted txs.
    /// Field: detail message.
    #[error("bad-txns-spends-conflicting-tx")]
    SpendsConflictingTx(String),
    /// RBF: replacement would evict too many conflicting clusters.
    /// Field: detail message.
    #[error("too many potential replacements")]
    TooManyReplacements(String),
    /// RBF: replacement does not improve the feerate diagram.
    /// Field: detail message.
    #[error("insufficient feerate: does not improve feerate diagram")]
    DoesNotImproveFeerateDiagram(String),
    /// A multi-transaction `testmempoolaccept` member conflicts with the
    /// mempool. Core evaluates those with replacement off
    /// (`m_allow_replacement`).
    #[error("bip125-replacement-disallowed")]
    ReplacementDisallowed,
    /// The transaction's connected component would exceed the cluster limit.
    /// Core v31's reject string (`validation.cpp`, `CheckMemPoolPolicyLimits`);
    /// the pre-cluster `too-long-mempool-chain` no longer exists in Core.
    #[error("too-large-cluster")]
    TooLongMempoolChain,
    /// A locally-submitted transaction drew a relay-scoped quarantine verdict
    /// (design §6.1): refused rather than silently held, with the rule named.
    /// Resubmit with `allowquarantined` to hold it locally anyway. P2P-sourced
    /// transactions are never refused — they quarantine as designed.
    #[error(
        "txn-policy-quarantined: held by policy rule '{0}' (would not be relayed); \
         resubmit with allowquarantined=true to hold it locally"
    )]
    Quarantined(String),
    /// Ephemeral dust: a transaction with a dust output must have zero base fee.
    /// Used by `submitpackage` to reject parent txs with dust + nonzero fee.
    #[error("dust, tx with dust output must be 0-fee")]
    EphemeralDustFee,
    /// Ephemeral dust: a child tx in a package did not spend its parent's
    /// ephemeral dust output(s).
    #[error("{0}")]
    MissingEphemeralSpends(String),
    /// BIP 431: a version 3 transaction outside the TRUC topology or size
    /// limits, or a spend across the version 3 boundary. Field: Core's debug
    /// string (`policy/truc_policy.cpp`).
    #[error("TRUC-violation")]
    TrucViolation(String),
    /// A replacement refusal for a TRUC transaction that would also have
    /// evicted its sibling. Core appends " (including sibling eviction)" to
    /// the reason (`validation.cpp`, `ReplacementChecks`).
    #[error("{0} (including sibling eviction)")]
    SiblingEviction(Box<MempoolError>),
    /// Not a verdict about the transaction: `-privatebroadcast` is on and no
    /// private network is reachable, so the submission is refused rather
    /// than announced in the clear. Core's `sendrawtransaction` text, with
    /// `RPC_MISC_ERROR`.
    #[error("{}", crate::net::manager::PRIVATE_BROADCAST_UNREACHABLE)]
    PrivateBroadcastUnreachable,
    /// Not a verdict about the transaction: the private broadcast queue
    /// holds its cap. Core v32.1's `PRIVATE_BROADCAST_FULL`, with
    /// `RPC_LIMIT_EXCEEDED`.
    #[error("Private broadcast queue is full")]
    PrivateBroadcastFull,
}

impl MempoolError {
    /// Core's `sendrawtransaction` error code for this rejection.
    ///
    /// The split is narrower than "consensus vs policy". `HandleATMPError`
    /// (`src/node/transaction.cpp`) turns *every* invalid
    /// `AcceptToMemoryPool` outcome except `TX_MISSING_INPUTS` into
    /// `MEMPOOL_REJECTED`, and `RPCErrorFromTransactionError`
    /// (`src/rpc/util.cpp`) maps that to `-26` (`RPC_VERIFY_REJECTED`). So
    /// the `-25` default is reached, in practice, only by missing inputs.
    ///
    /// Core's own suite says the same thing: `rpc_rawtransaction.py:354` is
    /// the single `sendrawtransaction` case asserting `-25`
    /// (`bad-txns-inputs-missingorspent`), while script, amount, maturity
    /// and standardness failures all assert `-26` (`feature_nulldummy.py`,
    /// `feature_segwit.py`, `feature_rbf.py`).
    pub fn rpc_code(&self) -> i32 {
        match self {
            // Core reaches the `-25` default essentially only here:
            // `TX_MISSING_INPUTS` is the one invalid result `HandleATMPError`
            // does not fold into `MEMPOOL_REJECTED`.
            Self::MissingInputs => -25,

            // satd-only, and not a verdict about the transaction: the node
            // declined to relay it (design §6.1). `satd/tests/policy.rs`
            // pins this code.
            Self::Quarantined(_) => -25,

            // Everything else is an "invalid or rejected" verdict, which
            // Core funnels through `MEMPOOL_REJECTED` -> `-26`.
            Self::BadAmounts
            | Self::Bip54Size64
            | Self::TxSizeSmall
            | Self::Bip54LegacySigops
            | Self::Script(..)
            | Self::PolicyScript(..)
            | Self::DecodeFailed
            | Self::PrematureCoinbaseSpend
            | Self::Validation(_)
            | Self::AlreadyExists
            | Self::AlreadyKnown
            | Self::SameNonWitnessData
            | Self::ConflictingSpend
            | Self::InsufficientFee(..)
            | Self::MempoolFull
            | Self::MempoolMinFeeNotMet(..)
            | Self::NonFinal
            | Self::NonBip68Final
            | Self::Dust
            | Self::NonStandardOpReturn
            | Self::NonStandardInputs(_)
            | Self::NonStandardWitness
            | Self::TooManySigops(_)
            | Self::InsufficientReplacementFee(..)
            | Self::SpendsConflictingTx(..)
            | Self::TooManyReplacements(..)
            | Self::DoesNotImproveFeerateDiagram(..)
            | Self::EphemeralDustFee
            | Self::MissingEphemeralSpends(..)
            | Self::TrucViolation(_)
            | Self::ReplacementDisallowed
            | Self::TooLongMempoolChain => -26,
            Self::SiblingEviction(inner) => inner.rpc_code(),
            Self::PrivateBroadcastUnreachable => -1,
            Self::PrivateBroadcastFull => -37,
        }
    }

    /// The replacement refusals Core marks as including sibling eviction
    /// when there was a sibling; anything else is unchanged.
    fn including_sibling_eviction(self) -> Self {
        match self {
            e @ (Self::InsufficientReplacementFee(..) | Self::TooManyReplacements(_)) => {
                Self::SiblingEviction(Box::new(e))
            }
            e => e,
        }
    }

    /// Short reject reason label for `testmempoolaccept` (Core parity).
    /// This is the `reject-reason` field; the full `Display` form goes
    /// into `reject-details`.
    pub fn reject_reason(&self) -> String {
        match self {
            MempoolError::AlreadyExists => "txn-already-in-mempool".to_string(),
            MempoolError::AlreadyKnown => "txn-already-known".to_string(),
            MempoolError::SameNonWitnessData => "txn-same-nonwitness-data-in-mempool".to_string(),
            MempoolError::ConflictingSpend => "txn-mempool-conflict".to_string(),
            MempoolError::MissingInputs => "bad-txns-inputs-missingorspent".to_string(),
            MempoolError::InsufficientFee(..) => "min relay fee not met".to_string(),
            MempoolError::MempoolFull => "mempool full".to_string(),
            MempoolError::MempoolMinFeeNotMet(..) => "mempool min fee not met".to_string(),
            MempoolError::Validation(s) => s.clone(),
            MempoolError::Script(s, _) | MempoolError::PolicyScript(s, _) => {
                format!("mempool-script-verify-flag-failed ({s})")
            }
            MempoolError::BadAmounts => "bad-txns-in-belowout".to_string(),
            MempoolError::Bip54Size64 => "txn-size-64".to_string(),
            MempoolError::TxSizeSmall => "tx-size-small".to_string(),
            MempoolError::Bip54LegacySigops => "bad-txns-legacy-sigops".to_string(),
            MempoolError::PrematureCoinbaseSpend => {
                "bad-txns-premature-spend-of-coinbase".to_string()
            }
            MempoolError::NonFinal => "non-final".to_string(),
            MempoolError::NonBip68Final => "non-BIP68-final".to_string(),
            MempoolError::DecodeFailed => "TX decode failed".to_string(),
            MempoolError::Dust => "dust".to_string(),
            // `policy.cpp` `IsStandardTx`: a NULL_DATA output over the
            // datacarrier budget reports "datacarrier"; "scriptpubkey" is
            // reserved for an output that is not a standard type at all.
            MempoolError::NonStandardOpReturn => "datacarrier".to_string(),
            MempoolError::NonStandardInputs(_) => "bad-txns-nonstandard-inputs".to_string(),
            MempoolError::NonStandardWitness => "bad-witness-nonstandard".to_string(),
            MempoolError::TooManySigops(_) => "bad-txns-too-many-sigops".to_string(),
            MempoolError::InsufficientReplacementFee(..) => "insufficient fee".to_string(),
            MempoolError::SpendsConflictingTx(..) => "bad-txns-spends-conflicting-tx".to_string(),
            MempoolError::TooManyReplacements(..) => "too many potential replacements".to_string(),
            // Core: `state.Invalid(TX_RECONSIDERABLE, "replacement-failed",
            // err_string)` — the diagram explanation is the *detail*.
            MempoolError::DoesNotImproveFeerateDiagram(..) => "replacement-failed".to_string(),
            MempoolError::TooLongMempoolChain => "too-large-cluster".to_string(),
            MempoolError::ReplacementDisallowed => "bip125-replacement-disallowed".to_string(),
            // `ephemeral_policy.cpp`: reason "dust", debug "tx with dust
            // output must be 0-fee" — the detail goes to `reject_details`.
            MempoolError::EphemeralDustFee => "dust".to_string(),
            MempoolError::MissingEphemeralSpends(_) => "missing-ephemeral-spends".to_string(),
            MempoolError::TrucViolation(_) => "TRUC-violation".to_string(),
            MempoolError::SiblingEviction(inner) => {
                format!("{} (including sibling eviction)", inner.reject_reason())
            }
            MempoolError::Quarantined(rule) => {
                format!("txn-policy-quarantined: held by policy rule '{rule}'")
            }
            MempoolError::PrivateBroadcastUnreachable => {
                crate::net::manager::PRIVATE_BROADCAST_UNREACHABLE.to_string()
            }
            MempoolError::PrivateBroadcastFull => "Private broadcast queue is full".to_string(),
        }
    }

    /// Full detail string for `testmempoolaccept` `reject-details` and
    /// `sendrawtransaction` error messages (Core parity). Returns `None`
    /// when the short reason is sufficient (no extra detail).
    pub fn reject_details(&self) -> Option<String> {
        match self {
            MempoolError::InsufficientReplacementFee(_, _, _, detail) => Some(detail.clone()),
            MempoolError::SpendsConflictingTx(detail) => Some(detail.clone()),
            MempoolError::TooManyReplacements(detail) => Some(detail.clone()),
            MempoolError::DoesNotImproveFeerateDiagram(detail) => Some(detail.clone()),
            MempoolError::EphemeralDustFee => Some("tx with dust output must be 0-fee".to_string()),
            MempoolError::MissingEphemeralSpends(detail) => Some(detail.clone()),
            MempoolError::TrucViolation(detail) => Some(detail.clone()),
            // The replacement details open with their reason; this one's
            // reason is longer.
            MempoolError::SiblingEviction(inner) => inner.reject_details().map(|detail| {
                let reason = inner.reject_reason();
                match detail.strip_prefix(&reason) {
                    Some(rest) => format!("{}{rest}", self.reject_reason()),
                    None => detail,
                }
            }),
            MempoolError::NonStandardInputs(detail) => Some(detail.clone()),
            // Core #35793's debug strings.
            MempoolError::Bip54Size64 => Some(
                "Transactions with a witness-stripped size of exactly 64 bytes are invalid."
                    .to_string(),
            ),
            MempoolError::Bip54LegacySigops => Some("too many legacy sigops (BIP54)".to_string()),
            MempoolError::TooManySigops(cost) => Some(cost.to_string()),
            // Core: `strprintf("%d < %d", package_fee, min_relay_fee)`.
            MempoolError::InsufficientFee(fee, required) => Some(format!("{fee} < {required}")),
            MempoolError::MempoolMinFeeNotMet(fee, required) => Some(format!("{fee} < {required}")),
            // Core's detail for a script failure is the *input* it failed
            // on, not the script error — that is already in the reason.
            MempoolError::Script(_, input) | MempoolError::PolicyScript(_, input) => input.clone(),
            _ => None,
        }
    }

    /// Core's `TxValidationState::ToString()`: the reject reason, then
    /// `, ` and the detail when there is one. It is `sendrawtransaction`'s
    /// error message and `testmempoolaccept`'s `reject-details`. Some details
    /// already open with their reason, and a script failure's reason already
    /// carries its detail in parentheses.
    pub fn state_string(&self) -> String {
        let reason = self.reject_reason();
        match self.reject_details() {
            None => reason,
            Some(detail)
                if matches!(
                    self,
                    MempoolError::Script(..) | MempoolError::PolicyScript(..)
                ) =>
            {
                format!("{reason}, {detail}")
            }
            Some(detail) if detail.starts_with(&reason) => detail,
            Some(detail) => format!("{reason}, {detail}"),
        }
    }

    /// The `sendrawtransaction` error message: [`Self::state_string`].
    pub fn sendrawtransaction_msg(&self) -> String {
        self.state_string()
    }
}

/// How a transaction reached this node — the value behind the policy engine's
/// `tx.source` attribute (design §4.3). Recorded on every [`MempoolEntry`] at
/// admission. As of PR 4a it is *recorded but unused*; PR 4c feeds it to the
/// transaction-policy evaluator and PR 4d uses it to distinguish local from
/// peer submissions for the refusal mapping.
///
/// Mirrors `satd_policy::Source`; the eval point converts between them so the
/// node crate need not depend on the policy crate until PR 4c.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxSource {
    /// Received from a peer over P2P (direct relay or orphan resolution).
    P2p,
    /// Local JSON-RPC `sendrawtransaction`.
    Rpc,
    /// Electrum `transaction.broadcast` / `broadcast_package`.
    Electrum,
    /// Esplora `POST /tx`.
    Esplora,
    /// MCP `send_transaction` tool.
    Mcp,
    /// Re-evaluation of an already-resident transaction: `mempool.dat` reload at
    /// startup, or re-offer of a disconnected block's transactions after a reorg.
    Reload,
}

impl TxSource {
    /// True for the four local submission surfaces (`sendrawtransaction`,
    /// Electrum broadcast, Esplora `POST /tx`, MCP `send_transaction`). These are
    /// subject to the §6.1 relay-quarantine refusal; `P2p` and `Reload` are not
    /// (P2P traffic quarantines as designed; reloaded/reorged txs re-enter
    /// normally).
    pub fn is_local(self) -> bool {
        matches!(
            self,
            TxSource::Rpc | TxSource::Electrum | TxSource::Esplora | TxSource::Mcp
        )
    }
}

/// The relay/template surfaces a quarantined mempool entry is withheld from
/// (design §3, §5). An **empty** scope marks an ordinary "acting" entry — the
/// only kind that exists until a policy is loaded (PR 4c). A non-empty scope
/// marks a held ("quarantine class") entry: `relay` withholds it from
/// announce / serve / rebroadcast, `template` withholds it from blocks this
/// node builds. Mirrors `satd_policy::ScopeSet`; PR 4c maps the policy
/// verdict's scope onto this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuarantineScope {
    pub relay: bool,
    pub template: bool,
}

impl QuarantineScope {
    /// Acting entry — withheld from nothing.
    pub const fn acting() -> Self {
        QuarantineScope {
            relay: false,
            template: false,
        }
    }
    /// True for an acting (non-quarantined) entry.
    pub fn is_acting(self) -> bool {
        !self.relay && !self.template
    }
    /// True for a held (quarantine-class) entry.
    pub fn is_quarantined(self) -> bool {
        !self.is_acting()
    }
    /// True if the entry may be assisted on the **relay** path — announced via
    /// `inv`, BIP35-listed, served via `getdata`, and rebroadcast. False once
    /// the `relay` scope withholds it. (A `quarantine … on template` entry is
    /// still relayed; only the `relay` bit gates this path — design §3.)
    pub fn assists_relay(self) -> bool {
        !self.relay
    }
    /// True if the entry may be assisted on the **template** path — selected
    /// into block templates this node builds *and* counted by the mempool
    /// smart-fee simulator (which simulates what we would mine — design §2.4).
    /// False once the `template` scope withholds it.
    pub fn assists_template(self) -> bool {
        !self.template
    }
}

/// Metadata for a transaction in the mempool.
#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub fee: u64,
    pub weight: usize,
    pub fee_rate: u64,
    pub time: u64,
    /// Chain tip height when the transaction entered the pool: Core's
    /// `CTxMemPoolEntry::entryHeight`, which `getmempoolentry` reports as
    /// `height`.
    pub height: u32,
    /// Miner-adjustable fee delta (satoshis) from `prioritisetransaction`.
    pub fee_delta: i64,
    /// BIP 141 witness-aware sigop cost of this tx. Computed at admission
    /// using the resolved `prev_outputs` so P2SH / P2WSH redeem scripts are
    /// accounted for accurately.
    pub sigop_cost: u64,
    /// `sha256(scriptPubKey)` of each spent prevout, one per input in input
    /// order (`prev_scripthashes[i]` ↔ `tx.input[i]`). Resolved once at
    /// admission from `prev_outputs` (which is otherwise discarded) so the
    /// streaming watch matcher can do **mempool spend-side** matching (exact
    /// script and prefix bucket) — the unconfirmed analogue of the undo-driven
    /// confirmed path — without re-resolving prevouts off the hot path. Hashes
    /// (32 B/input), not full scripts: enough to match, bounded by mempool size.
    /// Empty for entries built outside admission (test fixtures, direct inserts).
    pub prev_scripthashes: Vec<Scripthash>,
    /// Spent prevout values (satoshis), one per input in input order, parallel
    /// to `prev_scripthashes`. Populated only when `streamprevoutmeta` is
    /// `amount` or `full` (see [`PrevoutMetaLevel`]); empty otherwise. Enables a
    /// mempool-input `min_value` floor on spend-side script matches. +8 B/input
    /// when retained.
    pub prev_amounts: Vec<u64>,
    /// Spent prevout `scriptPubKey`s, one per input in input order, parallel to
    /// `prev_scripthashes`. Populated only when `streamprevoutmeta` is `full`;
    /// empty otherwise. Lets a chainstate-less client confirm a mempool prefix
    /// spend without resolving the outpoint. Variable size + one heap
    /// allocation/input when retained. (Silent-payment matching no longer drives
    /// this retention — it reads the cached `sp_tweak` instead; see below.)
    pub prev_scripts: Vec<ScriptBuf>,
    /// Cached BIP 352 public tweak `T = input_hash · A` for this transaction,
    /// computed once at admission from the resolved prevout `scriptPubKey`s
    /// while a silent-payment scan-key watch was live (`sp_gate_hot`). `Some`
    /// only for an SP-eligible tx admitted while the gate was hot; `None`
    /// otherwise — gate cold, or the tx carries no silent payment (coinbase, no
    /// taproot output, no eligible input, …). The unconfirmed SP matcher reads
    /// this directly instead of recomputing from retained prevout scripts, so a
    /// hot SP watch keeps only ~73 bytes here rather than the full per-input
    /// script vector. Byte-identical by construction to the `sp_tweaks` index
    /// row the same tx yields at confirmation (shared `compute_tweak` kernel).
    pub sp_tweak: Option<TweakEntry>,
    /// How this transaction reached the node. Recorded at admission for the
    /// transaction-policy engine (`tx.source`); unused until PR 4c.
    pub source: TxSource,
    /// Quarantine scope. Empty ([`QuarantineScope::acting`]) for every entry
    /// until a policy is loaded (PR 4c); a non-empty scope places the entry in
    /// the quarantine class for per-class accounting and eviction.
    pub scope: QuarantineScope,
    /// Name of the policy rule responsible for the current `scope` (the tx's own
    /// first-match rule, or the infectious-ancestor marker when the scope is
    /// only inherited). `None` for acting entries. Stamped at admission and
    /// re-stamped by the reload re-placement pass; surfaced by the quarantine
    /// observability extension (`listquarantine`/`getquarantineentry`/
    /// `getquarantineinfo`, PR 7b). Never leaks onto a standard surface.
    pub quarantine_rule: Option<String>,
    /// The mempool sequence number when it entered: Core's
    /// `CTxMemPoolEntry::m_sequence`. A peer may fetch it only after an
    /// `inv` sent at a later sequence (`info_for_relay`).
    pub entry_sequence: u64,
}

impl MempoolEntry {
    /// Core's `GetAdjustedWeight`: [`policy::sigops_adjusted_weight`] of
    /// this entry. `weight` is the transaction's own weight; this is the
    /// size every feerate and pool size uses.
    pub fn adjusted_weight(&self) -> u64 {
        policy::sigops_adjusted_weight(self.weight as u64, self.sigop_cost)
    }
}

impl crate::events::publisher::MempoolTweakSource for Mempool {
    fn cached_tweak(&self, txid: &Txid) -> Option<TweakEntry> {
        self.cached_sp_tweak(txid)
    }
}

/// What the acting class says about one outpoint: see
/// [`Mempool::acting_view_of`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActingOutpointView {
    /// An acting transaction spends it.
    Spent,
    /// An acting transaction has its txid. `output` is `None` when that
    /// transaction has no such output. `rests_on` lists every outpoint
    /// outside the pool that the transaction and its in-pool ancestors
    /// spend. The pool trails the chain (a block is committed before
    /// `remove_for_block` takes what it confirmed or conflicted), so the
    /// answer holds at a tip only while each of these is a coin there.
    Created {
        output: Option<TxOut>,
        rests_on: Vec<OutPoint>,
    },
    /// No acting transaction spends or creates it.
    NotInPool,
}

/// Statistics about the mempool.
#[derive(Debug, Clone)]
pub struct MempoolInfo {
    pub size: usize,
    /// Serialized bytes of the acting class: what `-maxmempool` is measured
    /// against, and what `satd_mempool_bytes` exports.
    pub bytes: usize,
    /// Sum of the acting entries' virtual sizes: Core's `GetTotalTxSize`,
    /// which `getmempoolinfo` reports as `bytes`.
    pub vsize: usize,
    /// Sum of the acting entries' base fees, in satoshis, ignoring
    /// `prioritisetransaction` deltas: Core's `GetTotalFee`
    /// (`getmempoolinfo.total_fee`).
    pub total_fee: u64,
    /// Estimated heap memory the acting entries occupy
    /// (`getmempoolinfo.usage`); see `Mempool::estimated_memory_usage`.
    pub usage: usize,
    pub max_size: usize,
    pub min_fee_rate: u64,
    /// Core's `mempoolminfee`: the larger of the rolling minimum and the
    /// relay floor, sat/kvB.
    pub mempool_min_fee: u64,
    pub incremental_relay_fee: u64,
    pub full_rbf: bool,
    /// Count of locally-originated txs not yet confirmed propagated.
    pub unbroadcast: usize,
    /// Effective OP_RETURN relay cap: 0 when `-datacarrier=0`, otherwise
    /// the configured `-datacarriersize` (default: Core v31's uncapped
    /// `MAX_STANDARD_TX_WEIGHT / 4` = 100 000).  Surfaced by
    /// `getmempoolinfo.maxdatacarriersize`.
    pub max_data_carrier_size: usize,
    /// Whether bare multisig outputs are relayed (`-permitbaremultisig`).
    pub permit_bare_multisig: bool,
    /// `-limitclustercount`: the most transactions one cluster may hold
    /// (`getmempoolinfo.limitclustercount`).
    pub limit_cluster_count: usize,
    /// `-limitclustersize` in virtual bytes, as Core reports it
    /// (`getmempoolinfo.limitclustersize`); the option itself is in kvB.
    pub limit_cluster_size: u64,
}

/// Outcome of a ruleset re-placement pass ([`Mempool::reapply_policy`], §8).
/// The caller drives the side effects it owns from these lists: re-announcing
/// `promoted` transactions on the bounded promotion queue and re-arming local
/// rebroadcast (PR 6b). `evicted` are entries dropped only because a class
/// overflowed its budget *after* the moves (the sole lossy outcome permitted by
/// I9). `demoted` is informational (the events already fired).
/// Outcome of a live policy-file reload ([`Mempool::reload_policy_file`], §8).
pub enum PolicyReloadKind {
    /// The file's contents were unchanged (same `sha256`); nothing was swapped
    /// and no re-placement is needed.
    Unchanged,
    /// A new ruleset was compiled and swapped in. The caller should run
    /// [`Mempool::reapply_policy`] and announce the resulting promotions. Carries
    /// the load summary for logging.
    Changed(policy_engine::PolicyLoad),
}

#[derive(Debug, Default, Clone)]
pub struct PolicyTransition {
    /// Quarantine → acting (scope cleared, or it newly assists relay): must be
    /// re-announced to the network.
    pub promoted: Vec<Txid>,
    /// Acting → quarantine (newly withheld by the reloaded ruleset).
    pub demoted: Vec<Txid>,
    /// Removed by per-class budget eviction after the moves.
    pub evicted: Vec<Txid>,
}

/// An `Enter` that a policy reload owes the default event stream, collected
/// under the pool lock and emitted after it is released.
struct StdEnter {
    txid: Txid,
    fee: u64,
    vsize: u64,
    fee_rate: u64,
    time: u64,
    raw_tx: Option<Arc<Transaction>>,
    prev_amounts: Option<Arc<[u64]>>,
}

/// Load metadata for the currently-installed ruleset — the source of
/// `getpolicyinfo`'s static fields (design §10). `None` when no ruleset is
/// loaded. Distinct from the live [`CompiledRuleset`] snapshot (which carries
/// the rules themselves) because the path and load time are node-side facts the
/// compiled form does not retain.
#[derive(Debug, Clone)]
pub struct PolicyMeta {
    /// Source file path, when loaded from disk (`None` for a direct
    /// [`Mempool::set_policy`] install — test/embedding only).
    pub path: Option<std::path::PathBuf>,
    pub sha256: String,
    /// Unix seconds at which this ruleset was installed.
    pub loaded_at: u64,
    pub version: u32,
    pub rules: usize,
    pub total_cost: u64,
    pub has_allow: bool,
}

/// Per-rule and aggregate evaluation counters accumulated **since the current
/// ruleset loaded** (reset on every swap). Feeds `getpolicyinfo` and the
/// Prometheus policy counters (PR 7c). The per-rule map is keyed by rule name;
/// a rule's [`satd_policy::ruleset::Action`] tells whether its count is
/// quarantines or allows, so a single count per rule suffices.
#[derive(Debug, Default)]
struct PolicyStats {
    evaluations: std::sync::atomic::AtomicU64,
    fuel_exhausted: std::sync::atomic::AtomicU64,
    per_rule: Mutex<HashMap<String, u64>>,
}

impl PolicyStats {
    fn reset(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        self.evaluations.store(0, Relaxed);
        self.fuel_exhausted.store(0, Relaxed);
        self.per_rule.lock().clear();
    }

    /// Record one evaluation outcome. Cheap (one atomic + a small map bump on a
    /// match); the `per_rule` mutex is a strict leaf — only ever acquired here
    /// and in [`Mempool::policy_stats_snapshot`], never while it is itself held.
    fn record(&self, verdict: &satd_policy::Verdict) {
        use std::sync::atomic::Ordering::Relaxed;
        self.evaluations.fetch_add(1, Relaxed);
        if let Some(rule) = verdict.rule() {
            *self.per_rule.lock().entry(rule.to_string()).or_insert(0) += 1;
            if rule == satd_policy::verdict::FUEL_RULE {
                self.fuel_exhausted.fetch_add(1, Relaxed);
            }
        }
    }

    fn snapshot(&self) -> PolicyStatsSnapshot {
        use std::sync::atomic::Ordering::Relaxed;
        PolicyStatsSnapshot {
            evaluations: self.evaluations.load(Relaxed),
            fuel_exhausted: self.fuel_exhausted.load(Relaxed),
            per_rule: self.per_rule.lock().clone(),
        }
    }
}

/// A consistent read of [`PolicyStats`] for `getpolicyinfo`.
#[derive(Debug, Clone, Default)]
pub struct PolicyStatsSnapshot {
    pub evaluations: u64,
    pub fuel_exhausted: u64,
    pub per_rule: HashMap<String, u64>,
}

/// One quarantined entry as surfaced by `listquarantine` (design §10).
#[derive(Debug, Clone)]
pub struct QuarantineListEntry {
    pub txid: Txid,
    pub rule: String,
    pub relay: bool,
    pub template: bool,
    pub time: u64,
    pub vsize: u64,
    pub fee: u64,
    pub fee_rate: u64,
}

/// Detailed view of a single quarantined entry — the `getmempoolentry` analogue
/// for the quarantine class (`getquarantineentry`, design §10).
#[derive(Debug, Clone)]
pub struct QuarantineEntryDetail {
    pub txid: Txid,
    pub rule: String,
    pub relay: bool,
    pub template: bool,
    pub time: u64,
    pub vsize: u64,
    pub weight: u64,
    pub fee: u64,
    pub fee_rate: u64,
    /// In-mempool parents (`depends`), regardless of class.
    pub depends: Vec<Txid>,
}

/// Per-rule rollup within the quarantine class.
#[derive(Debug, Clone, Default)]
pub struct QuarantineRuleStat {
    pub count: u64,
    pub bytes: u64,
    pub min_fee_rate: u64,
    pub max_fee_rate: u64,
}

/// The comparison surface for `getquarantineinfo` (design §10): live per-rule
/// rollup of the quarantine class plus the two economic signals — foregone fees
/// and the confirmed-anyway count.
#[derive(Debug, Clone, Default)]
pub struct QuarantineReport {
    pub total_count: u64,
    pub total_bytes: u64,
    pub budget_bytes: u64,
    pub per_rule: HashMap<String, QuarantineRuleStat>,
    /// Sum of fees (sat) of **template-withheld** quarantined txs whose fee rate
    /// exceeds the supplied template floor — what declining to mine them is
    /// costing a miner. Relay-only quarantine is still mined, so it is excluded.
    pub foregone_fees_sat: u64,
    /// Quarantined txs later seen confirmed in a block (process-lifetime; D4's
    /// evidence that filtering cannot prevent confirmation, only decline to
    /// assist it).
    pub confirmed_anyway: u64,
}

/// vsize buckets used by [`Mempool::summary`], as `(min, max)` in vbytes; the
/// final bucket is open-ended (`max == None`). The edges are published on the
/// wire with the counts so a client labels its own axis from the response
/// instead of hardcoding edges that would silently disagree after a change
/// here.
pub const MEMPOOL_VSIZE_BUCKETS: [(u64, Option<u64>); 8] = [
    (0, Some(100)),
    (100, Some(250)),
    (250, Some(500)),
    (500, Some(1_000)),
    (1_000, Some(5_000)),
    (5_000, Some(10_000)),
    (10_000, Some(50_000)),
    (50_000, None),
];

/// One vsize bucket of [`MempoolSummary::vsize_histogram`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct MempoolVsizeBucket {
    pub min_vsize: u64,
    /// `None` for the open-ended top bucket; serializes as JSON `null`.
    pub max_vsize: Option<u64>,
    pub count: u32,
}

/// One row of [`MempoolSummary::top`]. Field names and semantics mirror the
/// `getrawmempool verbose` entry they are derived from — `ancestorcount` and
/// `descendantcount` include the transaction itself, `ancestorsize` and
/// `ancestorfees` include its own vsize and fee.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MempoolSummaryEntry {
    pub txid: String,
    pub vsize: usize,
    pub time: u64,
    pub ancestorcount: usize,
    pub ancestorsize: usize,
    /// Signed: a `prioritisetransaction` delta can make a modified fee
    /// negative.
    pub ancestorfees: i64,
    pub descendantcount: usize,
}

/// Bounded aggregate view of the acting mempool — see [`Mempool::summary`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct MempoolSummary {
    /// Acting-class transaction count, as `getmempoolinfo.size` reports it.
    pub size: usize,
    /// Acting-class virtual size, as `getmempoolinfo.bytes` reports it.
    pub bytes: usize,
    pub vsize_histogram: Vec<MempoolVsizeBucket>,
    pub top: Vec<MempoolSummaryEntry>,
}

/// Internal pre-sort row: keeps the raw [`Txid`] so the whole-mempool pass
/// allocates no per-entry `String`. Only the surviving `top_n` rows are
/// stringified.
struct SummaryRollup {
    txid: Txid,
    vsize: usize,
    time: u64,
    ancestorcount: usize,
    ancestorsize: usize,
    ancestorfees: i64,
}

/// A map keyed by peer-chosen hashes (txids, wtxids, outpoints), hashed
/// with SipHash under keys drawn at random for this process: Core's
/// `SaltedTxidHasher` and `SaltedOutpointHasher`. A double-SHA256 is
/// uniform only for whoever did not choose it; an unkeyed hasher (the
/// `FxHash` this replaced) lets a sender grind txids or outpoints that
/// collide in its buckets and turn each lookup into a walk (#1434).
type SaltedMap<K, V> = HashMap<K, V>;

struct MempoolInner {
    // Keyed by txids, wtxids and outpoints, which whoever builds the
    // transaction chooses and can grind, so every map here is a
    // [`SaltedMap`]: Core's `SaltedTxidHasher` / `SaltedOutpointHasher`.
    entries: EntryMap,
    spends: SaltedMap<OutPoint, Txid>,
    /// Fee deltas from `prioritisetransaction` for txs not yet in the mempool.
    /// Core stores priority deltas regardless of whether the tx is resident;
    /// when the tx is later accepted the delta applies. Entries are moved into
    /// the `MempoolEntry::fee_delta` field on admission and removed here.
    /// Cleared when the delta sums to zero (the "reset" path).
    /// Serialized bytes of **all** entries (acting + quarantine) — the single
    /// physical pool's occupancy. `acting_bytes()` derives the acting class by
    /// subtracting `quarantine_bytes`.
    total_bytes: usize,
    /// Serialized bytes of the **quarantine class** alone (entries whose
    /// [`MempoolEntry::scope`] is non-empty). Maintained in lockstep with
    /// `total_bytes` by [`MempoolInner::account_insert`] /
    /// [`MempoolInner::account_remove`]. Always 0 until a policy is loaded
    /// (PR 4c), so `acting_bytes() == total_bytes` and behavior is unchanged.
    quarantine_bytes: usize,
    /// Locally-originated txs (submitted here via a broadcast surface) that
    /// have not yet been confirmed to have propagated. Maps each txid to the
    /// set of peer IPs that have since demonstrated knowledge of it
    /// (fetched it via `getdata` or announced it back) — evidence it reached
    /// the network. Witnesses are keyed by IP, not per-connection peer id:
    /// peer ids are monotonic and never reused, so a single host
    /// reconnecting could otherwise satisfy any `broadcastconfirmpeers`
    /// threshold with sequential connections. The peer manager rebroadcasts
    /// these on a timer and on new-peer-connect; an entry is dropped once
    /// enough distinct witnesses accrue (see
    /// [`Mempool::record_broadcast_witness`]) or the tx leaves the mempool
    /// (mined/evicted/replaced/expired — every removal path prunes it).
    /// Always a subset of `entries`. This is satd's analogue of Core's
    /// `m_unbroadcast_txids`, surfaced as `getmempoolinfo.unbroadcastcount`.
    unbroadcast: HashMap<Txid, HashSet<std::net::IpAddr>>,
    /// Pre-set fee deltas from `prioritisetransaction` — includes deltas for
    /// txids not (yet) in the pool, matching Bitcoin Core's `mapDeltas`.
    /// When a tx enters the pool any pre-existing delta here is applied to its
    /// `MempoolEntry::fee_delta`; the entry remains so subsequent calls stack.
    fee_deltas: SaltedMap<Txid, i64>,
    /// Core's `m_sequence_number`: starts at 1 and goes up by one for every
    /// transaction added or removed, for any reason. `getrawmempool` reports
    /// it so a client can line a snapshot up with a notification stream.
    sequence: u64,
    /// Core's rolling minimum feerate, raised by eviction and decayed after
    /// blocks. Behind a `Mutex` because reading it *is* a write: see
    /// `RollingMinFee::at`.
    rolling: Mutex<RollingMinFee>,
}

/// Core's `rollingMinimumFeeRate` and its bookkeeping (`txmempool.cpp`).
#[derive(Debug, Clone, Copy, Default)]
struct RollingMinFee {
    /// sat/kvB, fractional between decays as in Core.
    rate: f64,
    last_update: i64,
    block_since_bump: bool,
}

/// Core's `ROLLING_FEE_HALFLIFE`: twelve hours.
const ROLLING_FEE_HALFLIFE: f64 = 60.0 * 60.0 * 12.0;

impl RollingMinFee {
    /// Core's `GetMinFee`, at `now`, for a pool using `usage` of `limit`
    /// bytes. Returns the minimum in sat/kvB.
    ///
    /// Core declares `rollingMinimumFeeRate` and `lastRollingFeeUpdate`
    /// `mutable` and writes them from the const `GetMinFee`, so *every* caller
    /// — a fee check, `getmempoolinfo`, the periodic `feefilter` — banks the
    /// decay it just computed. Taking `&mut self` here keeps that: a caller
    /// that computed decay and dropped it would lose it for good, because
    /// `removeForBlock` moves `last_update` up to the block without applying
    /// anything, so the elapsed time would never be charged against the rate.
    fn at(&mut self, now: i64, usage: usize, limit: usize, incremental: u64) -> u64 {
        if !self.block_since_bump || self.rate == 0.0 {
            return self.rate.round() as u64;
        }
        if now > self.last_update + 10 {
            let mut halflife = ROLLING_FEE_HALFLIFE;
            if usage < limit / 4 {
                halflife /= 4.0;
            } else if usage < limit / 2 {
                halflife /= 2.0;
            }
            self.rate /= 2f64.powf((now - self.last_update) as f64 / halflife);
            self.last_update = now;
            if self.rate < incremental as f64 / 2.0 {
                self.rate = 0.0;
                return 0;
            }
        }
        (self.rate.round() as u64).max(incremental)
    }

    /// Core's `trackPackageRemoved`.
    fn package_removed(&mut self, rate: u64) {
        if rate as f64 > self.rate {
            self.rate = rate as f64;
            self.block_since_bump = false;
        }
    }
}

/// The pool's entries, keyed by txid, with a wtxid index beside them.
///
/// A BIP 339 peer announces and requests transactions by wtxid, so a
/// `getdata` for `MSG_WTX` needs a lookup the txid key cannot give. The index
/// lives in this type, not as a second map on [`MempoolInner`], so that no
/// write path can move an entry without moving its wtxid: [`Self::insert`] and
/// [`Self::remove`] are the only ways in and out, and every read goes through
/// `Deref` to the txid map.
///
/// Each entry is keyed by its own transaction's txid, so no two entries share
/// a wtxid and the two maps are always the same size.
#[derive(Default)]
struct EntryMap {
    by_txid: SaltedMap<Txid, MempoolEntry>,
    by_wtxid: SaltedMap<Wtxid, Txid>,
    /// No entry's `time` is below this. Insertion lowers it, an in-place edit
    /// resets it to 0 (the edit may have moved a `time`), and only the expiry
    /// pass raises it, to the exact minimum it has just seen. It lets that
    /// pass skip the whole-pool walk while nothing can have expired: Core
    /// walks its entry-time index from the oldest (`CTxMemPool::Expire`), so
    /// an admission does not cost a pass over the pool.
    time_floor: u64,
}

impl EntryMap {
    /// Insert or replace the entry for `txid`. A replaced entry with another
    /// witness gives up its wtxid.
    fn insert(&mut self, txid: Txid, entry: MempoolEntry) -> Option<MempoolEntry> {
        let wtxid = crate::validation::decode::wtxid(&entry.tx);
        self.time_floor = self.time_floor.min(entry.time);
        let old = self.by_txid.insert(txid, entry);
        if let Some(old) = &old {
            self.unindex(txid, old);
        }
        self.by_wtxid.insert(wtxid, txid);
        debug_assert_eq!(
            self.by_wtxid.len(),
            self.by_txid.len(),
            "two entries share a wtxid"
        );
        old
    }

    fn remove(&mut self, txid: &Txid) -> Option<MempoolEntry> {
        let entry = self.by_txid.remove(txid)?;
        self.unindex(*txid, &entry);
        debug_assert_eq!(
            self.by_wtxid.len(),
            self.by_txid.len(),
            "an entry left its wtxid behind"
        );
        Some(entry)
    }

    fn unindex(&mut self, txid: Txid, entry: &MempoolEntry) {
        let wtxid = crate::validation::decode::wtxid(&entry.tx);
        if self.by_wtxid.get(&wtxid) == Some(&txid) {
            self.by_wtxid.remove(&wtxid);
        }
    }

    /// The entry's bookkeeping fields, for update in place. Its `tx` must not
    /// change: the wtxid index is keyed on it.
    ///
    /// A hit resets the time floor, since the caller may move `time`. A miss
    /// leaves it alone: `prioritisetransaction` for a transaction not yet in
    /// the pool (every prioritised record of a `mempool.dat` reload) must not
    /// cost the next admission a walk over the pool.
    fn get_mut(&mut self, txid: &Txid) -> Option<&mut MempoolEntry> {
        let entry = self.by_txid.get_mut(txid)?;
        self.time_floor = 0;
        Some(entry)
    }

    /// Whether an entry may have entered before `cutoff`, i.e. whether the
    /// expiry pass has anything to look for.
    fn may_hold_older_than(&self, cutoff: u64) -> bool {
        !self.by_txid.is_empty() && self.time_floor < cutoff
    }

    /// Raise the time floor to the oldest entry's time, after a walk that saw
    /// every entry.
    fn set_time_floor(&mut self, oldest: u64) {
        self.time_floor = oldest;
    }

    /// The txid of the resident transaction whose wtxid is `wtxid`.
    fn txid_of(&self, wtxid: &Wtxid) -> Option<Txid> {
        self.by_wtxid.get(wtxid).copied()
    }

    /// Core's duplicate check in `PreChecks`, in its order: `tx` itself is
    /// already here, or another transaction with its txid and another
    /// witness is.
    fn check_not_resident(&self, txid: &Txid, tx: &Transaction) -> Result<(), MempoolError> {
        if !self.by_txid.contains_key(txid) {
            return Ok(());
        }
        if self
            .by_wtxid
            .contains_key(&crate::validation::decode::wtxid(tx))
        {
            Err(MempoolError::AlreadyExists)
        } else {
            Err(MempoolError::SameNonWitnessData)
        }
    }

    /// Every resident `(txid, wtxid, entry)`, read off the index so that no
    /// transaction is hashed.
    fn iter_with_wtxid(&self) -> impl Iterator<Item = (Txid, Wtxid, &MempoolEntry)> {
        self.by_wtxid
            .iter()
            .filter_map(|(wtxid, txid)| self.by_txid.get(txid).map(|e| (*txid, *wtxid, e)))
    }
}

impl std::ops::Deref for EntryMap {
    type Target = SaltedMap<Txid, MempoolEntry>;

    fn deref(&self) -> &Self::Target {
        &self.by_txid
    }
}

impl<'a> IntoIterator for &'a EntryMap {
    type Item = (&'a Txid, &'a MempoolEntry);
    type IntoIter = std::collections::hash_map::Iter<'a, Txid, MempoolEntry>;

    fn into_iter(self) -> Self::IntoIter {
        self.by_txid.iter()
    }
}

/// The TRUC rules look no further than a parent and a child, so every walk
/// stops at `cap`, however a reorg left the graph.
impl TrucView for MempoolInner {
    fn mempool_tx(&self, txid: &Txid) -> Option<&Transaction> {
        self.entries.get(txid).map(|e| &e.tx)
    }

    fn ancestor_count(&self, txid: &Txid, cap: usize) -> usize {
        if !self.entries.contains_key(txid) {
            return 0;
        }
        let mut seen: HashSet<Txid> = HashSet::from([*txid]);
        let mut queue = vec![*txid];
        while let Some(current) = queue.pop() {
            let Some(entry) = self.entries.get(&current) else {
                continue;
            };
            for input in &entry.tx.input {
                let parent = input.previous_output.txid;
                if self.entries.contains_key(&parent) && seen.insert(parent) {
                    if seen.len() >= cap {
                        return cap;
                    }
                    queue.push(parent);
                }
            }
        }
        seen.len()
    }

    /// Bounded by the ancestor limit every admission enforces.
    fn descends_from(&self, txid: &Txid, ancestor: &Txid) -> bool {
        let mut seen: HashSet<Txid> = HashSet::new();
        let mut queue = vec![*txid];
        while let Some(current) = queue.pop() {
            let Some(entry) = self.entries.get(&current) else {
                continue;
            };
            for input in &entry.tx.input {
                let parent = input.previous_output.txid;
                if parent == *ancestor && self.entries.contains_key(&parent) {
                    return true;
                }
                if self.entries.contains_key(&parent) && seen.insert(parent) {
                    queue.push(parent);
                }
            }
        }
        false
    }

    fn descendants(&self, txid: &Txid, cap: usize) -> Vec<Txid> {
        let mut out: Vec<Txid> = Vec::new();
        let mut queue = vec![*txid];
        let mut children = Vec::new();
        while let Some(current) = queue.pop() {
            children.clear();
            Mempool::collect_children(self, &current, &mut children);
            for child in &children {
                if *child != *txid && !out.contains(child) && self.entries.contains_key(child) {
                    if out.len() >= cap {
                        return out;
                    }
                    out.push(*child);
                    queue.push(*child);
                }
            }
        }
        out
    }
}

impl MempoolInner {
    /// Bytes occupied by the **acting class** (everything not quarantined). The
    /// acting capacity check (`max_size_bytes`) is measured against this, not
    /// the physical `total_bytes`, so the quarantine class never crowds the
    /// acting mempool. Equal to `total_bytes` until a policy is loaded (PR 4c).
    fn acting_bytes(&self) -> usize {
        self.total_bytes.saturating_sub(self.quarantine_bytes)
    }

    /// Account a newly-inserted entry of `tx_size` bytes into the per-class
    /// counters. Call right after `entries.insert`.
    ///
    /// Returns the mempool sequence number the insert took: the counter's
    /// value *before* this insert advanced it. That is the number Core's
    /// `sequence` ZMQ topic attaches to an addition (`CTxMemPool::addNewTransaction`
    /// passes `GetAndIncrementSequence()`), so that a client holding a
    /// `getrawmempool(false, true)` snapshot taken at sequence `n` knows the
    /// snapshot already includes every change numbered below `n`.
    fn account_insert(&mut self, scope: QuarantineScope, tx_size: usize) -> u64 {
        let taken = self.sequence;
        self.sequence += 1;
        self.total_bytes += tx_size;
        if scope.is_quarantined() {
            self.quarantine_bytes += tx_size;
        }
        taken
    }

    /// Reverse [`account_insert`](Self::account_insert) for a removed entry.
    /// Call right after `entries.remove`, passing the removed entry's scope and
    /// serialized size. Returns the sequence number the removal took, as
    /// `account_insert` does.
    fn account_remove(&mut self, scope: QuarantineScope, tx_size: usize) -> u64 {
        let taken = self.sequence;
        self.sequence += 1;
        self.total_bytes = self.total_bytes.saturating_sub(tx_size);
        if scope.is_quarantined() {
            self.quarantine_bytes = self.quarantine_bytes.saturating_sub(tx_size);
        }
        taken
    }
}

/// How much per-input prevout metadata the mempool retains at admission for the
/// streaming watch matcher's **mempool spend-side** path. The prevout
/// `scriptPubKey` is never carried by the spending input itself, so whatever the
/// matcher needs must be captured here — `prev_outputs` is resolved for
/// validation and then dropped, so admission is the one chance to keep it.
///
/// The scripthash is always retained (it is what exact-script and prefix-bucket
/// matching key on); this level governs only the *additional* per-input data:
///
/// - [`Hash`](PrevoutMetaLevel::Hash): scripthash only (32 B/input). Sufficient
///   for any consumer that resolves outpoints against its own UTXO set.
/// - [`Amount`](PrevoutMetaLevel::Amount): adds the prevout value (+8 B/input),
///   enabling a mempool-input `min_value` floor on exact-script watches.
/// - [`Full`](PrevoutMetaLevel::Full): adds the full prevout `scriptPubKey`
///   (variable, one heap allocation/input), letting a chainstate-less client
///   confirm a mempool prefix-bucket spend without resolving any outpoint.
///
/// Retention is paid at admission for every entry regardless of subscribers, so
/// the default is the cheapest tier that makes the headline `min_value` filter
/// work out of the box.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrevoutMetaLevel {
    /// Scripthash only — byte-identical to the pre-feature behavior.
    Hash,
    /// Scripthash + prevout value (default).
    #[default]
    Amount,
    /// Scripthash + prevout value + full prevout `scriptPubKey`.
    Full,
}

impl PrevoutMetaLevel {
    /// Parse the `streamprevoutmeta` config value. Case-insensitive.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hash" => Some(Self::Hash),
            "amount" => Some(Self::Amount),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    /// Config-string form (round-trips with [`parse`](PrevoutMetaLevel::parse)).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::Amount => "amount",
            Self::Full => "full",
        }
    }

    /// Whether this level retains prevout values.
    fn retains_amount(self) -> bool {
        matches!(self, Self::Amount | Self::Full)
    }

    /// Whether this level retains full prevout scripts.
    fn retains_script(self) -> bool {
        matches!(self, Self::Full)
    }
}

/// Configurable mempool policy. All fields map to Bitcoin Core-compatible
/// config flags, with the same defaults (or more permissive where noted).
#[derive(Debug, Clone)]
pub struct MempoolConfig {
    pub max_size_bytes: usize,
    pub min_fee_rate: u64,
    pub full_rbf: bool,
    pub dust_relay_fee: u64,
    pub data_carrier: bool,
    pub data_carrier_size: usize,
    /// Core v31's `-limitclustercount`: the most transactions one mempool
    /// cluster may hold, the new one included.
    pub max_cluster_count: usize,
    /// Core v31's `-limitclustersize`, in vbytes: the most sigop-adjusted
    /// virtual size one mempool cluster may hold.
    pub max_cluster_vsize: u64,
    pub expiry_secs: u64,
    pub permit_bare_multisig: bool,
    /// Bitcoin Core's `-acceptnonstdtxn`: when true, skip the *standardness*
    /// relay checks (oversize, dust, OP_RETURN/datacarrier, non-standard
    /// output scripts) and admit any consensus-valid transaction. Consensus
    /// rules are never relaxed. Default false (standard relay), matching Core.
    pub accept_non_std_txn: bool,
    /// Byte budget for the **quarantine class** (`quarantinemempool`). Held
    /// transactions are accounted and fee-rate-evicted against this, separately
    /// from the acting mempool's `max_size_bytes`. Has no effect until a policy
    /// quarantines something (PR 4c). Default [`policy::DEFAULT_QUARANTINE_MEMPOOL_SIZE`].
    pub quarantine_max_bytes: usize,
    /// `allowdangerousfilters`: opt out of the strict-by-default Lightning-
    /// enforcement danger gate. When false (default), a policy file with a rule
    /// that would **withhold relay** for an L2 enforcement shape is refused at
    /// load (fatal at startup; last-good kept on SIGHUP). When true, such rules
    /// load with a loud warning instead. Template-only matches always warn-only.
    pub allow_dangerous_filters: bool,
    /// `incrementalrelayfee` in sat/kvB — minimum additional feerate a
    /// replacement must pay per relay hop (Core default: 1000 sat/kvB).
    pub incremental_relay_fee: u64,
    /// How much per-input prevout metadata to retain at admission for the
    /// streaming watch matcher (`streamprevoutmeta`). See [`PrevoutMetaLevel`].
    /// Not a Core flag — a satd streaming knob. Default [`PrevoutMetaLevel::Amount`].
    pub prevout_meta: PrevoutMetaLevel,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_size_bytes: policy::DEFAULT_MAX_MEMPOOL_SIZE,
            min_fee_rate: policy::DEFAULT_MIN_RELAY_FEE_RATE,
            full_rbf: true,
            dust_relay_fee: policy::DUST_RELAY_FEE_RATE,
            data_carrier: true,
            data_carrier_size: policy::DEFAULT_DATA_CARRIER_SIZE,
            max_cluster_count: policy::MAX_CLUSTER_COUNT,
            max_cluster_vsize: policy::DEFAULT_CLUSTER_SIZE_LIMIT_KVB * 1_000,
            expiry_secs: policy::MEMPOOL_EXPIRY_SECS,
            permit_bare_multisig: true,
            accept_non_std_txn: false,
            quarantine_max_bytes: policy::DEFAULT_QUARANTINE_MEMPOOL_SIZE,
            allow_dangerous_filters: false,
            incremental_relay_fee: policy::INCREMENTAL_RELAY_FEE,
            prevout_meta: PrevoutMetaLevel::default(),
        }
    }
}

/// See [`Mempool::set_replaced_tx_sink`].
pub type ReplacedTxSink = Box<dyn Fn(Vec<Transaction>) + Send + Sync>;

/// In-memory transaction pool.
pub struct Mempool {
    inner: RwLock<MempoolInner>,
    /// Held for the whole of an admission: one transaction, or every member
    /// of a package. A package admits members one at a time and may take a
    /// parent back out if its child fails; without this, a transaction
    /// admitted in between could spend that parent and be left with no
    /// input. Core holds `cs_main` and the pool's lock across a package for
    /// the same reason.
    admission: Mutex<()>,
    /// Mirror of `inner.unbroadcast.len()`, maintained at every mutation
    /// site (under the `inner` write lock, so it is always coherent with
    /// the map). Lets the hot P2P paths (`inv`/`getdata` handlers asking
    /// "could this be a pending local broadcast?") skip the `inner` lock
    /// entirely in the ~always case where nothing is pending — a relay
    /// node would otherwise pay a write-lock acquisition per inv item.
    unbroadcast_len: std::sync::atomic::AtomicUsize,
    /// Core's `m_load_tried`: whether the startup attempt to load
    /// `mempool.dat` has finished, whatever it found. `getmempoolinfo` reports
    /// it as `loaded`.
    load_tried: std::sync::atomic::AtomicBool,
    /// Bitcoin Core 32's mempool health window, fed by `remove_for_block`.
    /// Lock order: after `inner`, never while acquiring it.
    health: Mutex<crate::mempool::health::HealthWindow>,
    /// When `health` was last written to its file, unix seconds.
    health_flushed: std::sync::atomic::AtomicU64,
    /// Incoming weight per feerate band (`mempool::arrivals`). Lock order:
    /// after `inner`, never while acquiring it.
    arrivals: Mutex<crate::mempool::arrivals::ArrivalTracker>,
    /// Mempool/relay policy. Behind a `RwLock` so SIGHUP config reload can swap
    /// it live (`reload_policy`); `accept_transaction` snapshots it once at
    /// entry so a transaction is judged against a single policy version.
    ///
    /// Lock discipline: this is a **leaf lock** — acquire, read/clone what you
    /// need, release. NEVER hold it while acquiring `inner` (snapshot the needed
    /// fields into locals first, as `remove_expired`/`info` do). This keeps the
    /// lock order uniform so a concurrent `reload_policy` write can never form a
    /// cycle with `inner`.
    config: RwLock<MempoolConfig>,
    /// Live transaction-filtering policy ruleset (the DSL engine, §7). `None`
    /// until a `policyfile` is loaded; an empty ruleset is also possible but the
    /// hot path treats both as "no policy" (I8 — byte-identical to a build with
    /// the engine compiled out). Behind an `ArcSwap` so the admission hot path
    /// reads the pointer lock-free while startup load / SIGHUP reload (PR 6) swap
    /// it atomically. Snapshotted once at the top of `accept_transaction` so a
    /// transaction is judged against a single ruleset version.
    policy: arc_swap::ArcSwapOption<satd_policy::CompiledRuleset>,
    /// `sha256` of the source text of the currently-loaded `policyfile` (the
    /// digest [`policy_engine::load_policy_file`] returns). Lets the SIGHUP
    /// handler ([`Self::reload_policy_file`]) detect a no-op reload — same file
    /// contents — and skip the (bounded but non-trivial) re-placement walk. The
    /// `CompiledRuleset` itself carries no digest, so it is tracked here. `None`
    /// when no ruleset is loaded.
    policy_sha: Mutex<Option<String>>,
    /// Load metadata for the installed ruleset (`getpolicyinfo` static fields).
    /// Set alongside `policy`/`policy_sha`; `None` when no ruleset is loaded.
    policy_meta: Mutex<Option<PolicyMeta>>,
    /// Per-rule and aggregate evaluation counters since the current ruleset
    /// loaded (reset on every swap). Drives `getpolicyinfo` and the Prometheus
    /// policy counters.
    policy_stats: PolicyStats,
    /// Quarantined transactions later observed confirmed in a block — the
    /// confirmed-anyway signal (D4). Process-lifetime, never reset on reload,
    /// so the evidence accumulates across ruleset edits. Surfaced by
    /// `getquarantineinfo`.
    quarantine_confirmed: std::sync::atomic::AtomicU64,
    /// Process-lifetime policy-transition and reload counters for the Prometheus
    /// surface (PR 7c). `promoted`/`demoted` accumulate the re-placement moves
    /// across reloads; `reload_failures` counts SIGHUP reloads that kept
    /// last-good on a compile error.
    policy_promoted_total: std::sync::atomic::AtomicU64,
    policy_demoted_total: std::sync::atomic::AtomicU64,
    policy_reload_failures: std::sync::atomic::AtomicU64,
    /// Broadcast channel fanout for `subscribemempool`. Populated via
    /// `set_event_sender`; remains `None` in tests that don't need
    /// event emission.
    event_tx: Mutex<Option<broadcast::Sender<MempoolEvent>>>,
    /// Receives the transactions an RBF replacement evicts, after the pool's
    /// lock is released. The P2P layer keeps them for compact block
    /// reconstruction (Core's `m_replaced_transactions` →
    /// `AddToCompactExtraTransactions`).
    replaced_tx_sink: Mutex<Option<ReplacedTxSink>>,
    /// Run between a replacing package's parent and child admissions, so a
    /// test can move the chain there.
    #[cfg(test)]
    between_package_members: Mutex<Option<PackageHook>>,
    /// Bounded ring of recent events for MCP snapshot consumption.
    /// Always maintained (cheap) so MCP tools work whether or not
    /// the broadcast sender is wired.
    event_ring: Mutex<VecDeque<MempoolEvent>>,
    /// Separate broadcast channel for quarantine-class lifecycle events
    /// (design §10): the default `event_tx` stream stays acting-class only, so a
    /// quarantined admission emits no `Enter` there — it emits `Quarantined`
    /// here instead. Wired by the opt-in subscription surface (PR 7); `None`
    /// until then, so emission is a no-op exactly like `event_tx`.
    quarantine_event_tx: Mutex<Option<broadcast::Sender<QuarantineEvent>>>,
    /// Shared silent-payment watch gate (D7): a clone of the streaming watch
    /// registry's `sp_items` counter, installed by [`Self::set_sp_gate`]. While
    /// it reads `> 0` at least one connection has a silent-payment scan-key watch
    /// live, so admission retains the full resolved prevout `scriptPubKey`s on
    /// each entry (beyond whatever `streamprevoutmeta` alone would keep) — the
    /// unconfirmed SP matcher needs them to classify eligible inputs and compute
    /// the tweak. Defaults to a private zero counter (never hot) so a mempool
    /// built without the registry — every test, and any non-streaming build —
    /// behaves exactly as before. `ArcSwap` because installation happens once at
    /// startup through `&self` (interior mutability) while admission reads it hot.
    sp_gate: arc_swap::ArcSwap<std::sync::atomic::AtomicUsize>,
    /// Shared mempool-tweak firehose gate (Tier 1.5): a clone of the event
    /// publisher's `mempool_tweak_subscribers` counter, installed by
    /// [`Self::set_mempool_tweaks_gate`]. While it reads `> 0` at least one
    /// streaming subscriber requested `mempool_tweaks`, so admission computes and
    /// caches the tweak even with no Tier-2 SP scan-key watch live — giving the
    /// bridge something to emit. Same private-zero-counter default as `sp_gate`.
    mempool_tweaks_gate: arc_swap::ArcSwap<std::sync::atomic::AtomicUsize>,
    /// Whether `Enter` events carry the admitted transaction (`raw_tx`). Off
    /// unless a Core-compatible `-zmqpubrawtx` publisher is configured, so a
    /// node without one never clones a transaction for an event. See
    /// [`Self::set_emit_raw_tx`].
    emit_raw_tx: std::sync::atomic::AtomicBool,
}

/// The most descendants [`Mempool::descendant_score`] walks; see there.
const DESCENDANT_SCORE_WALK: usize = 100;

/// Bitcoin Core's `MAX_PACKAGE_COUNT` (`src/policy/packages.h`).
pub const MAX_PACKAGE_COUNT: usize = 25;
/// Bitcoin Core's `MAX_PACKAGE_WEIGHT` (`src/policy/packages.h`).
const MAX_PACKAGE_WEIGHT: u64 = 404_000;

/// Core's `IsWellFormedPackage`, returning its exact reject string.
///
/// Every check here bounds work that happens later, so it runs before any of
/// it. Order matches Core's so the reported reason matches too.
pub fn check_well_formed_package<T>(pkg: &[T]) -> Result<(), &'static str>
where
    T: PackageMember,
{
    if pkg.len() > MAX_PACKAGE_COUNT {
        return Err("package-too-many-transactions");
    }

    // Core reports a single oversized transaction against the per-transaction
    // limit instead, which is the more specific message.
    if pkg.len() > 1 {
        let total: u64 = pkg
            .iter()
            .map(|p| crate::validation::decode::weight(p.tx()).to_wu())
            .sum();
        if total > MAX_PACKAGE_WEIGHT {
            return Err("package-too-large");
        }
    }

    // Keyed by txid, so this also catches duplicate wtxids and
    // same-txid-different-witness pairs.
    let mut later: HashSet<Txid> = pkg.iter().map(|p| p.txid()).collect();
    if later.len() != pkg.len() {
        return Err("package-contains-duplicates");
    }

    // Parents must precede children. An unsorted package would fail anyway on
    // missing-inputs, but that reason is ambiguous — it also means an orphan
    // or a nonexistent coin.
    for p in pkg {
        later.remove(&p.txid());
        if p.tx()
            .input
            .iter()
            .any(|i| later.contains(&i.previous_output.txid))
        {
            return Err("package-not-sorted");
        }
    }

    // Two members spending one outpoint would otherwise both be accepted and
    // leave the mempool holding a double spend. A member with no inputs is
    // inconsistent too, as in Core's `IsConsistentPackage`: consistency is
    // judged by inputs, and no unconfirmed transaction may lack them.
    //
    // Each member's inputs are compared against earlier members only, then
    // added as one batch, as Core's `IsConsistentPackage` does
    // (`src/policy/packages.cpp`, v32.1). A member spending one outpoint
    // twice itself is not a package conflict: it reaches the per-transaction
    // checks, which refuse it as `bad-txns-inputs-duplicate`
    // (`CheckTransaction`).
    let mut spent: HashSet<bitcoin::OutPoint> = HashSet::new();
    for p in pkg {
        let inputs = &p.tx().input;
        if inputs.is_empty() {
            return Err("conflict-in-package");
        }
        if inputs.iter().any(|i| spent.contains(&i.previous_output)) {
            return Err("conflict-in-package");
        }
        spent.extend(inputs.iter().map(|i| i.previous_output));
    }

    Ok(())
}

/// Core's `IsChildWithParentsTree` (`src/policy/packages.cpp`): the package is
/// one child and its direct parents, and no parent spends another parent.
///
/// The package is expected to be sorted, so the child is last.
pub fn is_child_with_parents_tree(txs: &[bitcoin::Transaction]) -> bool {
    if txs.len() < 2 {
        return false;
    }
    let (parents, child) = txs.split_at(txs.len() - 1);
    let child = &child[0];
    let child_inputs: std::collections::HashSet<bitcoin::Txid> =
        child.input.iter().map(|i| i.previous_output.txid).collect();
    // Every other member must be a parent of the child…
    let parent_txids: std::collections::HashSet<bitcoin::Txid> =
        parents.iter().map(|t| t.compute_txid()).collect();
    if !parent_txids.iter().all(|t| child_inputs.contains(t)) {
        return false;
    }
    // …and no parent may spend another.
    parents.iter().all(|p| {
        !p.input
            .iter()
            .any(|i| parent_txids.contains(&i.previous_output.txid))
    })
}

/// What `submitpackage` needs to answer with: Core's `package_msg`, one
/// per-transaction result keyed by wtxid, and the txids of everything the
/// package replaced.
///
/// `replaced` used not to be returned at all, so `replaced-transactions` — a
/// field Core always emits — could not be filled.
pub struct PackageResult {
    pub package_msg: String,
    pub tx_results: serde_json::Map<String, serde_json::Value>,
    pub replaced: Vec<Txid>,
    /// The error behind each refused member's `tx-results` entry, by
    /// wtxid, for the P2P package relay to record as Core's
    /// `ProcessPackageResult` records each member's state.
    pub member_errors: HashMap<Wtxid, MempoolError>,
}

impl PackageResult {
    /// `submitpackage`'s answer: `package_msg`, `tx-results` and
    /// `replaced-transactions`.
    pub fn submitpackage_json(&self) -> serde_json::Value {
        serde_json::json!({
            "package_msg": self.package_msg,
            "tx-results": self.tx_results,
            // Core emits this unconditionally, empty when nothing was
            // replaced; a client that reads it had to guess.
            "replaced-transactions": self
                .replaced
                .iter()
                .map(|t| t.to_string())
                .collect::<Vec<_>>(),
        })
    }

    /// The txids of the members this call newly admitted: no `error`, and no
    /// `other-wtxid` (a same-txid transaction already in the pool). These are
    /// the ones to announce to peers.
    pub fn newly_accepted(&self) -> Vec<Txid> {
        self.tx_results
            .values()
            .filter(|entry| entry.get("error").is_none() && entry.get("other-wtxid").is_none())
            .filter_map(|entry| entry.get("txid").and_then(|v| v.as_str()))
            .filter_map(|txid| txid.parse().ok())
            .collect()
    }
}

/// A package member's refusal: the text `submitpackage` reports for it, and
/// the error it stands for.
type Refusal = (String, MempoolError);

/// The answer to a multi-transaction `testmempoolaccept`
/// ([`Mempool::test_accept_package`]).
#[derive(Default)]
pub struct PackageTestResult {
    /// Core's `PCKG_POLICY` refusal, which every member reports as
    /// `package-error`: a TRUC violation or `too-large-cluster`.
    pub package_error: Option<String>,
    /// Each member judged, by wtxid: its vsize and fee, or its refusal.
    /// A member missing here was not judged.
    pub results: HashMap<Wtxid, Result<(usize, u64), MempoolError>>,
}

/// What [`Mempool::test_prechecks`] learned about a transaction, for the
/// script checks and the package checks that follow.
struct TestPrechecked {
    txid: Txid,
    vsize: usize,
    fee: u64,
    fee_rate: u64,
    weight: usize,
    /// Sigop-adjusted weight.
    adj_weight: u64,
    prev_outputs: Vec<TxOut>,
    prev_is_coinbase: Vec<bool>,
    ancestors: HashSet<Txid>,
    mempool_parents: Vec<Txid>,
    /// The mempool transactions it spends an input of.
    conflicts: HashSet<Txid>,
    /// The fee with any `prioritisetransaction` delta.
    modified_fee: u64,
    cfg: MempoolConfig,
    /// A standardness failure an `allow` rule could forgive, held for the
    /// policy dry run in [`Mempool::test_finish_scoped`], as admission holds
    /// its `deferred_nonstd` (§6.2). Only set when the ruleset has an
    /// `allow` rule.
    deferred_nonstd: Option<MempoolError>,
}

/// How [`Mempool::accept_package`] has a member judged, or how a reorg has a
/// transaction it returns judged. The default is a transaction on its own.
#[derive(Default)]
struct PackageAdmit {
    /// Core's `m_package_feerates`: the member's own fee is not held to the
    /// relay floor or the rolling minimum, because the package's combined
    /// feerate already was.
    skip_fee_floor: bool,
    /// Core's `m_package_submission`: no room is made for the member, and the
    /// package trims the pool once it is all in.
    defer_trim: bool,
    /// The opposite of Core's `m_allow_sibling_eviction`: a TRUC member
    /// evaluated with the rest of its package may not evict a sibling.
    no_sibling_eviction: bool,
    /// Core's `m_bypass_limits` as far as TRUC goes: a transaction a reorg
    /// returns is not held to the TRUC rules, which the block it left may
    /// have broken.
    skip_truc: bool,
    /// A member of a package whose replacement `submitpackage` has already
    /// judged as a whole (Core's `PackageRBFChecks`): it evicts its
    /// conflicts and their descendants without being held to the
    /// single-transaction replacement rules, and may be below the floors
    /// with `skip_fee_floor` although it replaces something.
    package_rbf: bool,
    /// Every event of the admission, its replacements' included, is kept in
    /// `held` for the caller, and what it evicts in `evicted_entries`: a
    /// replacing package's parent, which comes back out, its evictions
    /// restored, if the child cannot follow.
    hold_events: bool,
    /// The entries a `hold_events` admission evicted, as they were, each
    /// with its unbroadcast record (the peers that have shown they hold it)
    /// if it had one.
    evicted_entries: Vec<(Txid, MempoolEntry, Option<HashSet<std::net::IpAddr>>)>,
    /// The transactions a `hold_events` admission replaced, kept from the
    /// replaced-transaction sink until the caller commits.
    held_replaced_txs: Vec<Transaction>,
    /// A `hold_events` admission's quarantine-channel event.
    held_quarantine: Vec<QuarantineEvent>,
    /// Set for a transaction a reorg returns: the transactions this reorg
    /// has returned so far. Core links a returned transaction to the
    /// mempool transactions already spending it only once every
    /// disconnected transaction has been offered, so the cluster check does
    /// not step from a returned transaction to one of those.
    reorg_returned: Option<HashSet<Txid>>,
    /// Set when the member was below the floors and let in by
    /// `skip_fee_floor`.
    floor_skipped: bool,
    /// The events of a member let in by `skip_fee_floor`, kept back for the
    /// caller to send with the child that pays for it.
    held: Vec<MempoolEvent>,
    /// Everything the admission replaced: conflicts, their descendants and
    /// any sibling the TRUC rules evicted. Core's `m_replaced_transactions`,
    /// which `submitpackage` reports.
    replaced: Vec<Txid>,
}

/// A test's look at the mempool between a replacing package's parent and
/// child.
#[cfg(test)]
type PackageHook = Box<dyn Fn(&Mempool) + Send + Sync>;

/// The mempool write lock an admission works under: its own, or one its
/// caller holds across several admissions (a replacing package's parent and
/// child, which no reader may see half done).
enum InnerWrite<'a> {
    Own(parking_lot::RwLockWriteGuard<'a, MempoolInner>),
    Held(&'a mut MempoolInner),
}

impl std::ops::Deref for InnerWrite<'_> {
    type Target = MempoolInner;
    fn deref(&self) -> &MempoolInner {
        match self {
            InnerWrite::Own(guard) => guard,
            InnerWrite::Held(inner) => inner,
        }
    }
}

impl std::ops::DerefMut for InnerWrite<'_> {
    fn deref_mut(&mut self) -> &mut MempoolInner {
        match self {
            InnerWrite::Own(guard) => guard,
            InnerWrite::Held(inner) => inner,
        }
    }
}

/// Why [`Mempool::package_rbf_checks`] refused a package.
enum PackageRbfRefusal {
    /// The package as a whole: Core's `PCKG_POLICY`, the `package_msg`.
    Package(String),
    /// One member, by its index among those evaluated: Core's `PCKG_TX`,
    /// that member's error.
    Member(usize, MempoolError),
}

/// How a package member came to be in the mempool — Core's
/// `MempoolAcceptResult::ResultType`, which decides what its `fees` say.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// Already resident when the package arrived (`MEMPOOL_ENTRY`).
    Resident,
    /// Accepted on its own fee (`VALID` from single-transaction validation).
    Individual,
    /// Accepted through the deferred parent/child path, judged together with
    /// every other member that went through it (`VALID` from subpackage
    /// validation).
    Subpackage,
}

/// One accepted package member, as the result assembly needs it.
struct AcceptedMember {
    wtxid: bitcoin::Wtxid,
    txid: Txid,
    weight: u64,
    vsize: usize,
    /// The BIP 141 vsize, with no sigop adjustment (`vsize_bip141`).
    vsize_bip141: u64,
    fee: u64,
    modified_fee: u64,
    admission: Admission,
}

impl AcceptedMember {
    fn from_entry(
        wtxid: bitcoin::Wtxid,
        txid: Txid,
        entry: &MempoolEntry,
        admission: Admission,
    ) -> Self {
        // The sigop-adjusted weight: `submitpackage` reports Core's
        // `GetTxSize` as `vsize`, and the subpackage feerate is over it.
        let weight = entry.adjusted_weight();
        Self {
            wtxid,
            txid,
            weight,
            vsize: policy::weight_to_vsize(weight) as usize,
            vsize_bip141: policy::weight_to_vsize(entry.weight as u64),
            fee: entry.fee,
            modified_fee: modified_fee(entry.fee, entry.fee_delta),
            admission,
        }
    }
}

/// Lets `check_well_formed_package` read the package without knowing the
/// shape of the caller's per-transaction bookkeeping.
pub trait PackageMember {
    fn tx(&self) -> &Transaction;
    fn txid(&self) -> Txid;
}

/// What an admission records from the outputs its transaction spends.
/// Both admission paths build it with [`Mempool::spend_record`], so an
/// entry carries the same sigop cost and prevout metadata however it got in.
struct SpendRecord {
    sigop_cost: u64,
    prev_scripthashes: Vec<Scripthash>,
    prev_amounts: Vec<u64>,
    prev_scripts: Vec<ScriptBuf>,
    sp_tweak: Option<TweakEntry>,
}

/// So the checks can be exercised against a plain transaction list.
impl PackageMember for Transaction {
    fn tx(&self) -> &Transaction {
        self
    }
    fn txid(&self) -> Txid {
        self.compute_txid()
    }
}

impl Mempool {
    pub fn new(max_size_bytes: usize, min_fee_rate: u64) -> Self {
        Self::with_config(MempoolConfig {
            max_size_bytes,
            min_fee_rate,
            ..Default::default()
        })
    }

    pub fn with_config(config: MempoolConfig) -> Self {
        Self {
            inner: RwLock::new(MempoolInner {
                entries: EntryMap::default(),
                spends: SaltedMap::default(),
                total_bytes: 0,
                quarantine_bytes: 0,
                unbroadcast: HashMap::new(),
                fee_deltas: SaltedMap::default(),
                sequence: 1,
                rolling: Mutex::new(RollingMinFee::default()),
            }),
            admission: Mutex::new(()),
            unbroadcast_len: std::sync::atomic::AtomicUsize::new(0),
            load_tried: std::sync::atomic::AtomicBool::new(false),
            health: Mutex::new(crate::mempool::health::HealthWindow::default()),
            health_flushed: std::sync::atomic::AtomicU64::new(0),
            arrivals: Mutex::new(crate::mempool::arrivals::ArrivalTracker::new(
                crate::mempool::estimate::histogram_bands_sat_per_kvb(),
            )),
            config: RwLock::new(config),
            policy: arc_swap::ArcSwapOption::empty(),
            policy_sha: Mutex::new(None),
            policy_meta: Mutex::new(None),
            policy_stats: PolicyStats::default(),
            quarantine_confirmed: std::sync::atomic::AtomicU64::new(0),
            policy_promoted_total: std::sync::atomic::AtomicU64::new(0),
            policy_demoted_total: std::sync::atomic::AtomicU64::new(0),
            policy_reload_failures: std::sync::atomic::AtomicU64::new(0),
            event_tx: Mutex::new(None),
            replaced_tx_sink: Mutex::new(None),
            #[cfg(test)]
            between_package_members: Mutex::new(None),
            event_ring: Mutex::new(VecDeque::with_capacity(EVENT_RING_CAPACITY)),
            quarantine_event_tx: Mutex::new(None),
            sp_gate: arc_swap::ArcSwap::from_pointee(std::sync::atomic::AtomicUsize::new(0)),
            mempool_tweaks_gate: arc_swap::ArcSwap::from_pointee(
                std::sync::atomic::AtomicUsize::new(0),
            ),
            emit_raw_tx: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Make every `Enter` event carry the admitted transaction (`raw_tx`).
    ///
    /// Core's `rawtx` topic publishes every transaction the mempool accepts,
    /// including one that is replaced or evicted a moment later. The
    /// publisher runs behind the event bus, so by the time it reads an
    /// `Enter` the transaction may be gone from the pool; carrying it on the
    /// event is the only way not to lose it. Set once at startup, before the
    /// mempool is loaded from disk, when a `-zmqpubrawtx` publisher is
    /// configured; every other node leaves it off and pays nothing.
    pub fn set_emit_raw_tx(&self, on: bool) {
        self.emit_raw_tx
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// The transaction to put on an `Enter` event: a copy of `tx` while
    /// [`Self::set_emit_raw_tx`] is on, `None` otherwise.
    fn raw_tx_for_event(&self, tx: &Transaction) -> Option<Arc<Transaction>> {
        self.emit_raw_tx
            .load(std::sync::atomic::Ordering::Relaxed)
            .then(|| Arc::new(tx.clone()))
    }

    /// Install the shared silent-payment watch gate (D7). Wired once at startup
    /// from the streaming watch registry (`WatchRegistry::sp_gate`) so admission
    /// can cheaply learn whether any connection has an SP scan-key watch live and
    /// retain resolved prevout scripts accordingly. A mempool that never has this
    /// called keeps its private zero counter and behaves as a node without silent
    /// payments.
    pub fn set_sp_gate(&self, gate: std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        self.sp_gate.store(gate);
    }

    /// `true` while at least one connection has a silent-payment scan-key watch
    /// live (the shared gate reads `> 0`). Admission consults this to decide
    /// whether to retain full resolved prevout scripts for the unconfirmed SP
    /// matcher. Lock-free single atomic load in the common (cold) case.
    fn sp_gate_hot(&self) -> bool {
        self.sp_gate
            .load()
            .load(std::sync::atomic::Ordering::Acquire)
            > 0
    }

    /// Install the shared mempool-tweak firehose gate (Tier 1.5). Wired once at
    /// startup from the event publisher's `mempool_tweaks_gate()` so admission
    /// learns whether any streaming subscriber requested `mempool_tweaks` and
    /// computes the cached tweak accordingly. A mempool without this call keeps
    /// its private zero counter and never computes a tweak for the firehose.
    pub fn set_mempool_tweaks_gate(&self, gate: std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        self.mempool_tweaks_gate.store(gate);
    }

    /// `true` while at least one streaming subscriber requested `mempool_tweaks`
    /// (the shared gate reads `> 0`). Consulted alongside [`sp_gate_hot`] to
    /// decide whether admission computes the BIP 352 tweak. Lock-free.
    fn mempool_tweaks_hot(&self) -> bool {
        self.mempool_tweaks_gate
            .load()
            .load(std::sync::atomic::Ordering::Acquire)
            > 0
    }

    /// The BIP 352 tweak cached at admission for `txid`, if the entry is still in
    /// the mempool and carried one (admitted while a tweak gate was hot). Backs
    /// [`crate::events::publisher::MempoolTweakSource`] for the firehose bridge.
    pub fn cached_sp_tweak(&self, txid: &Txid) -> Option<TweakEntry> {
        self.inner
            .read()
            .entries
            .get(txid)
            .and_then(|e| e.sp_tweak.clone())
    }

    /// The [`SpendRecord`] for `tx`, whose inputs spend `prev_outputs` (input
    /// order).
    ///
    /// The sigop cost is Bitcoin Core's `GetTransactionSigOpCost` with the
    /// standard script flags, which include P2SH and WITNESS (Core's
    /// `PreChecks`, src/validation.cpp): the number the block template budgets
    /// by and getblocktemplate reports.
    ///
    /// `prev_outputs` is dropped after admission, so this is the one chance
    /// to keep prevout data for mempool spend-side matching (exact script +
    /// prefix bucket) without re-resolving prevouts in the (decoupled)
    /// matcher. The scripthash is always kept; value and full script are gated
    /// by `streamprevoutmeta` (see `PrevoutMetaLevel`) so operators pay only
    /// for the matcher capabilities they want. Gate-cold the scripts are empty,
    /// so the event payload is byte-identical to a node without silent
    /// payments.
    ///
    /// Silent-payment tweak: while an SP scan-key watch (D7, Tier 2) OR a
    /// `mempool_tweaks` firehose subscriber (Tier 1.5) is live, compute the
    /// BIP 352 public tweak `T = input_hash · A` once here — the resolved
    /// prevout `scriptPubKey`s (including in-mempool parents) are in hand and
    /// cannot be reconstructed off the hot path. The ~73-byte result is cached
    /// on the entry so the unconfirmed matcher never recomputes it and the
    /// firehose bridge can read it by txid. Gate-cold this is `None` with no
    /// EC work, so a node without silent payments is unchanged.
    fn spend_record(
        &self,
        prevout_meta: PrevoutMetaLevel,
        tx: &Transaction,
        prev_outputs: &[TxOut],
    ) -> SpendRecord {
        let sigop_cost = crate::validation::sigops::transaction_sigop_cost(
            tx,
            prev_outputs,
            crate::validation::sigops::SigOpFlags::P2shWitness,
        );
        let prev_scripthashes: Vec<Scripthash> = prev_outputs
            .iter()
            .map(|o| scripthash_of(&o.script_pubkey))
            .collect();
        let prev_amounts: Vec<u64> = if prevout_meta.retains_amount() {
            prev_outputs.iter().map(|o| o.value.to_sat()).collect()
        } else {
            Vec::new()
        };
        let prev_scripts: Vec<ScriptBuf> = if prevout_meta.retains_script() {
            prev_outputs
                .iter()
                .map(|o| o.script_pubkey.clone())
                .collect()
        } else {
            Vec::new()
        };
        let sp_tweak: Option<TweakEntry> = if self.sp_gate_hot() || self.mempool_tweaks_hot() {
            let spks: Vec<ScriptBuf> = prev_outputs
                .iter()
                .map(|o| o.script_pubkey.clone())
                .collect();
            compute_tweak(tx, &spks)
        } else {
            None
        };
        SpendRecord {
            sigop_cost,
            prev_scripthashes,
            prev_amounts,
            prev_scripts,
            sp_tweak,
        }
    }

    /// Whether the operator authorized emitting full prevout `scriptPubKey`s to
    /// streaming watchers (`streamprevoutmeta = full`). This is the *policy*
    /// signal, distinct from whether scripts happen to be *retained* at
    /// admission: silent-payment matching (D7) retains full scripts via
    /// [`sp_gate_hot`](Self::sp_gate_hot) even under `hash`/`amount`, but those
    /// are for internal matching only and must not be exposed to prefix
    /// watchers. The mempool spend-side matcher gates external `script_pubkey`
    /// emission on this, not on the mere presence of `prev_scripts`.
    pub fn streams_prevout_scripts(&self) -> bool {
        self.config.read().prevout_meta.retains_script()
    }

    /// Wire the receiver for RBF-replaced transactions (see
    /// `replaced_tx_sink`). Replaces any earlier one.
    pub fn set_replaced_tx_sink(&self, sink: ReplacedTxSink) {
        *self.replaced_tx_sink.lock() = Some(sink);
    }

    /// Wire a broadcast sender for mempool events. Must be called
    /// once at startup before any mempool mutations that should be
    /// observed by subscribers.
    pub fn set_event_sender(&self, tx: broadcast::Sender<MempoolEvent>) {
        *self.event_tx.lock() = Some(tx);
    }

    /// Subscribe to live mempool events. Returns `None` if no sender
    /// has been wired (typical in tests that bypass `main.rs`).
    pub fn subscribe_events(&self) -> Option<broadcast::Receiver<MempoolEvent>> {
        self.event_tx.lock().as_ref().map(|tx| tx.subscribe())
    }

    /// Wire the broadcast sender for the separate quarantine-event channel
    /// (design §10). Optional; the opt-in subscription surface (PR 7) installs
    /// it. Until then `Quarantined` emissions are dropped, like default events
    /// with no sender.
    pub fn set_quarantine_event_sender(&self, tx: broadcast::Sender<QuarantineEvent>) {
        *self.quarantine_event_tx.lock() = Some(tx);
    }

    /// Subscribe to quarantine-class lifecycle events. `None` if no sender is
    /// wired.
    pub fn subscribe_quarantine_events(&self) -> Option<broadcast::Receiver<QuarantineEvent>> {
        self.quarantine_event_tx
            .lock()
            .as_ref()
            .map(|tx| tx.subscribe())
    }

    /// Return the most recent `EVENT_RING_CAPACITY` events tapped
    /// off the broadcast. Used by MCP `subscribe_mempool_snapshot`.
    pub fn recent_events(&self) -> Vec<MempoolEvent> {
        self.event_ring.lock().iter().cloned().collect()
    }

    /// Emit an event: push into the ring, then best-effort broadcast.
    /// Never blocks; broadcast backpressure is the subscriber's problem.
    fn emit(&self, event: MempoolEvent) {
        // An admission is a candidate arrival. The startup reload of
        // `mempool.dat` is not new demand, so nothing counts before it is over.
        if let MempoolEvent::Enter { txid, .. } = &event
            && self.load_tried()
        {
            self.arrivals.lock().note(*txid, crate::time::now_secs());
        }
        {
            let mut ring = self.event_ring.lock();
            ring.push_back(event.without_raw_tx());
            while ring.len() > EVENT_RING_CAPACITY {
                ring.pop_front();
            }
        }
        if let Some(tx) = self.event_tx.lock().as_ref() {
            // Counted before the send; see `events::drain`.
            crate::events::drain::mempool_emitted();
            if tx.send(event).is_err() {
                // `broadcast::send` fails only when there are no receivers, so
                // this event can never be published. Count it as processed
                // immediately -- the same treatment a lagged skip gets -- or a
                // waiter that already snapshotted it would wait out the whole
                // drain timeout for something nobody will ever deliver.
                crate::events::drain::mempool_processed(1);
            }
        }
    }

    /// `LeaveEvicted` for each evicted entry that was acting. A held entry
    /// never emitted an `Enter`, so a `Leave` for it would be a phantom that
    /// leaks a withheld txid (§10).
    fn emit_evicted(&self, evicted: &[(Txid, QuarantineScope, u64)], reason: EvictReason) {
        for (txid, scope, seq) in evicted {
            if scope.is_acting() {
                self.emit(MempoolEvent::LeaveEvicted {
                    txid: *txid,
                    reason,
                    mempool_sequence: *seq,
                });
            }
        }
    }

    /// Emit a quarantine-class event on the separate channel (§10). Best-effort,
    /// no-op when no sender is wired.
    fn emit_quarantine(&self, event: QuarantineEvent) {
        if let Some(tx) = self.quarantine_event_tx.lock().as_ref() {
            let _ = tx.send(event);
        }
    }

    /// Get a snapshot of the current mempool policy. Returns a clone because
    /// the policy is behind a lock (live-reloadable via [`Mempool::reload_policy`]).
    pub fn policy(&self) -> MempoolConfig {
        self.config.read().clone()
    }

    /// Current minimum relay fee rate (sat/kvB). Scalar accessor so hot paths
    /// (e.g. per-peer `feefilter`) avoid cloning the whole policy struct.
    pub fn min_fee_rate(&self) -> u64 {
        self.config.read().min_fee_rate
    }

    /// Test-only: raise the rolling minimum as an eviction would, without
    /// having to fill and trim a pool first.
    #[cfg(test)]
    pub(crate) fn raise_rolling_min_for_test(&self, rate: u64) {
        self.inner.read().rolling.lock().package_removed(rate);
    }

    /// Core's `GetMinFee`: the rolling minimum a full pool raised, decayed to
    /// now. Zero once it has decayed away — the static relay floor is a
    /// separate clamp each caller applies, as Core's `filterToSend` does.
    ///
    /// Reading this *writes*: it banks the decay it computed. That is Core's
    /// behaviour, and the periodic `feefilter` send is the caller Core relies
    /// on to keep the clock moving on a node nobody is submitting to.
    pub fn min_fee(&self) -> u64 {
        // Policy first, released before `inner` — the leaf-lock order `info`
        // and `remove_expired` keep.
        let (max_size_bytes, incremental_relay_fee) = {
            let cfg = self.config.read();
            (cfg.max_size_bytes, cfg.incremental_relay_fee)
        };
        let inner = self.inner.read();
        let acting_bytes = inner.acting_bytes();
        inner.rolling.lock().at(
            crate::time::now_secs() as i64,
            acting_bytes,
            max_size_bytes,
            incremental_relay_fee,
        )
    }

    /// Seconds between writes of the health window during block connects.
    /// It is written at shutdown as well; a file left stale by a crash ends
    /// below the active tip and is ignored on the next start.
    pub const HEALTH_FLUSH_INTERVAL_SECS: u64 = 60;

    pub(crate) fn record_block_health(
        &self,
        hash: bitcoin::BlockHash,
        stats: crate::mempool::health::MinedBlockStats,
    ) {
        let job = {
            let mut health = self.health.lock();
            health.record(hash, stats);
            let now = crate::time::now_secs();
            let last = self
                .health_flushed
                .load(std::sync::atomic::Ordering::Relaxed);
            if now >= last + Self::HEALTH_FLUSH_INTERVAL_SECS {
                self.health_flushed
                    .store(now, std::sync::atomic::Ordering::Relaxed);
                health.flush_job()
            } else {
                None
            }
        };
        if let Some((path, bytes)) = job {
            crate::mempool::health::write_flush_job(&path, &bytes);
        }
    }

    /// Bind the health window to `<net_datadir>/fees/mempool_health.dat` and
    /// load it, keeping it only if it ends at `tip` (height, hash).
    pub fn open_health(&self, net_datadir: &std::path::Path, tip: (u64, bitcoin::BlockHash)) {
        self.health.lock().open(net_datadir, tip);
    }

    /// The mempool did not load from `mempool.dat` (or `-persistmempool` is
    /// off): the health rows describe a pool this node no longer has, so
    /// they are cleared, as Core's `MempoolLoadFailed` does, and the window
    /// must refill before the mempool estimator answers.
    pub fn health_load_failed(&self) {
        self.health.lock().clear();
    }

    /// Write the health window to its file now (shutdown).
    pub fn flush_health(&self) {
        let job = self.health.lock().flush_job();
        if let Some((path, bytes)) = job {
            crate::mempool::health::write_flush_job(&path, &bytes);
        }
    }

    /// Core's mempool health verdict over the last six blocks.
    pub fn mempool_health(&self) -> crate::mempool::health::MempoolHealth {
        self.health.lock().health()
    }

    /// The health window's rows, oldest first.
    pub fn health_blocks(&self) -> Vec<crate::mempool::health::MinedBlockStats> {
        self.health.lock().blocks().to_vec()
    }

    /// Count the noted arrivals that have been resident for
    /// `arrivals::MIN_RESIDENCE_SECS` and are still in the template class.
    fn promote_arrivals(&self) {
        self.promote_arrivals_at(crate::time::now_secs());
    }

    pub(crate) fn promote_arrivals_at(&self, now: u64) {
        let inner = self.inner.read();
        self.arrivals.lock().promote(now, |txid| {
            inner
                .entries
                .get(txid)
                .filter(|e| e.scope.assists_template())
                .map(|e| {
                    (
                        crate::mempool::estimate::entry_own_rate(e),
                        e.adjusted_weight(),
                    )
                })
        });
    }

    /// The arrival rates now, per feerate band.
    pub fn arrival_rates(&self) -> crate::mempool::arrivals::ArrivalRates {
        self.promote_arrivals();
        self.arrivals.lock().rates(crate::time::now_secs())
    }

    /// The floor every fee estimate is clamped to (sat/kvB): the rolling
    /// minimum or the relay floor, whichever is higher. See
    /// [`crate::mempool::estimate::estimate_floor_sat_per_kvb`].
    pub fn fee_estimate_floor(&self) -> u64 {
        crate::mempool::estimate::estimate_floor_sat_per_kvb(self.min_fee(), self.min_fee_rate())
    }

    /// Current maximum mempool size in bytes.
    pub fn max_size_bytes(&self) -> usize {
        self.config.read().max_size_bytes
    }

    /// Bytes held by the **quarantine class**. Always 0 until a policy is
    /// loaded (PR 4c). Surfaced for per-class observability (PR 7) and tests.
    pub fn quarantine_bytes(&self) -> usize {
        self.inner.read().quarantine_bytes
    }

    /// Bytes occupied by the **acting class** (total minus quarantine). Equal to
    /// the physical pool size until a policy is loaded.
    pub fn acting_bytes(&self) -> usize {
        self.inner.read().acting_bytes()
    }

    /// Swap in a new mempool/relay policy live (SIGHUP config reload). Takes
    /// effect on the next `accept_transaction` call; already-admitted entries
    /// are not re-evaluated, except that a lower size limit trims the pool to
    /// it at once.
    pub fn reload_policy(&self, new: MempoolConfig) {
        *self.config.write() = new;

        // Core never leaves the pool over `-maxmempool`: every admission ends
        // in `LimitMempoolSize` → `TrimToSize` (src/validation.cpp). Left over a
        // lowered limit, the pool refused every admission until it drained.
        self.trim_to_size();
    }

    /// Load (or replace) the transaction-filtering ruleset from a file. Returns
    /// the load summary on success; on failure the previous ruleset is left
    /// untouched (last-good-wins, §8) and a rendered diagnostic is returned.
    /// Startup wiring treats the error as fatal (fail-loud); SIGHUP reload (PR 6)
    /// will keep last-good.
    pub fn load_policy_file(
        &self,
        path: &std::path::Path,
    ) -> Result<policy_engine::PolicyLoad, String> {
        let (ruleset, load) = policy_engine::load_policy_file(path)?;
        self.danger_gate(&ruleset)?;
        self.policy.store(Some(std::sync::Arc::new(ruleset)));
        *self.policy_sha.lock() = Some(load.sha256.clone());
        *self.policy_meta.lock() = Some(Self::build_policy_meta(Some(path), &load));
        self.policy_stats.reset();
        Ok(load)
    }

    /// The strict-by-default Lightning-enforcement danger gate (§2.5).
    ///
    /// Runs the semantic [`satd_policy::analyze_danger`] over the compiled
    /// ruleset. Template-only matches are logged as warnings (E1 turns on relay
    /// homogeneity, and an `on template` rule still relays). A rule that would
    /// **withhold relay** for an enforcement shape is refused (`Err`) unless
    /// `allowdangerousfilters` is set, in which case it loads with a loud
    /// warning. Returning `Err` makes startup fatal and a SIGHUP reload keep
    /// last-good — exactly the existing fail-loud / last-good behavior.
    fn danger_gate(&self, ruleset: &satd_policy::CompiledRuleset) -> Result<(), String> {
        let findings = satd_policy::analyze_danger(ruleset);
        if findings.is_empty() {
            return Ok(());
        }
        let allow = self.config.read().allow_dangerous_filters;
        let mut relay_rules: Vec<&str> = Vec::new();
        for f in &findings {
            if f.withholds_relay() {
                if !relay_rules.contains(&f.rule.as_str()) {
                    relay_rules.push(f.rule.as_str());
                }
                tracing::warn!(
                    rule = %f.rule, shape = %f.shape.label(), scope = %f.scope,
                    "policy rule withholds relay for a Lightning enforcement shape (E1)"
                );
            } else {
                tracing::warn!(
                    rule = %f.rule, shape = %f.shape.label(),
                    "policy rule declines to mine a Lightning enforcement shape \
                     (on template — still relayed)"
                );
            }
        }
        if relay_rules.is_empty() {
            return Ok(());
        }
        if allow {
            tracing::warn!(
                rules = ?relay_rules,
                "loading policy with relay-withholding Lightning-enforcement rule(s); \
                 allowed by allowdangerousfilters"
            );
            Ok(())
        } else {
            Err(format!(
                "refusing policy: rule(s) [{}] would withhold relay for Lightning \
                 enforcement transactions, degrading L2 enforcement network-wide (E1). \
                 Narrow them, scope them `on template`, or set allowdangerousfilters=1 \
                 to override.",
                relay_rules.join(", ")
            ))
        }
    }

    /// Re-evaluate the danger gate against the *currently loaded* ruleset under
    /// the current config — without the per-rule warning side effects of
    /// [`Self::danger_gate`]. Used on SIGHUP to reconcile an already-loaded
    /// policy with a tightened `allowdangerousfilters` even when the policy file
    /// is unchanged: `reload_policy_file` short-circuits on an unchanged sha and
    /// would otherwise skip the gate, leaving a relay-withholding policy live
    /// while strict mode is reported as on. `Ok` when no policy is loaded, the
    /// flag still permits it, or it has no relay-withholding enforcement match;
    /// `Err` (naming the rules) when it is now disallowed and must be ejected.
    pub fn recheck_loaded_danger_gate(&self) -> Result<(), String> {
        let Some(rs) = self.policy.load_full() else {
            return Ok(());
        };
        if rs.is_empty() || self.config.read().allow_dangerous_filters {
            return Ok(());
        }
        let mut relay_rules: Vec<String> = Vec::new();
        for f in satd_policy::analyze_danger(&rs) {
            if f.withholds_relay() && !relay_rules.contains(&f.rule) {
                relay_rules.push(f.rule);
            }
        }
        if relay_rules.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "loaded policy has rule(s) [{}] that withhold relay for Lightning \
                 enforcement transactions (E1) while allowdangerousfilters is off",
                relay_rules.join(", ")
            ))
        }
    }

    /// Build the [`PolicyMeta`] for a freshly-loaded ruleset (load-time fields +
    /// the node-side path/timestamp).
    fn build_policy_meta(
        path: Option<&std::path::Path>,
        load: &policy_engine::PolicyLoad,
    ) -> PolicyMeta {
        PolicyMeta {
            path: path.map(|p| p.to_path_buf()),
            sha256: load.sha256.clone(),
            loaded_at: now_unix_secs(),
            version: load.version,
            rules: load.rules,
            total_cost: load.total_cost,
            has_allow: load.has_allow,
        }
    }

    /// Live SIGHUP reload of the policy file (§8 — the `TokenStore` precedent:
    /// re-read the external file's *contents* on every signal, recompile, swap).
    /// Detects a no-op reload by comparing the source `sha256` to the loaded
    /// ruleset's, so an unchanged file skips the re-placement walk. On a compile
    /// error the previous ruleset is kept untouched (last-good-wins) and the
    /// error is returned for the caller to log — never a partial apply (I7).
    /// The caller drives re-placement ([`Self::reapply_policy`]) and promotion
    /// announcements when this returns [`PolicyReloadKind::Changed`].
    pub fn reload_policy_file(&self, path: &std::path::Path) -> Result<PolicyReloadKind, String> {
        let (ruleset, load) = match policy_engine::load_policy_file(path) {
            Ok(v) => v,
            Err(e) => {
                // Last-good kept (I7); count the failed reload for the metric.
                self.policy_reload_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(e);
            }
        };
        if self.policy_sha.lock().as_deref() == Some(load.sha256.as_str()) {
            return Ok(PolicyReloadKind::Unchanged);
        }
        // Gate the reload exactly as startup: a relay-withholding enforcement
        // rule keeps last-good (I7) unless allowdangerousfilters is set.
        if let Err(e) = self.danger_gate(&ruleset) {
            self.policy_reload_failures
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err(e);
        }
        self.policy.store(Some(std::sync::Arc::new(ruleset)));
        *self.policy_sha.lock() = Some(load.sha256.clone());
        *self.policy_meta.lock() = Some(Self::build_policy_meta(Some(path), &load));
        self.policy_stats.reset();
        Ok(PolicyReloadKind::Changed(load))
    }

    /// Drop any loaded ruleset — reverts the node to baseline behavior (the
    /// engine compiled out, I8). Used when `policyfile` is removed (PR 6) and in
    /// tests.
    pub fn clear_policy(&self) {
        self.policy.store(None);
        *self.policy_sha.lock() = None;
        *self.policy_meta.lock() = None;
        self.policy_stats.reset();
    }

    /// Install an already-compiled ruleset directly. Test/embedding hook; the
    /// file path is the production entry point.
    pub fn set_policy(&self, ruleset: std::sync::Arc<satd_policy::CompiledRuleset>) {
        *self.policy_meta.lock() = Some(PolicyMeta {
            path: None,
            sha256: String::new(),
            loaded_at: now_unix_secs(),
            version: ruleset.version(),
            rules: ruleset.rules().len(),
            total_cost: ruleset.total_cost().total(),
            has_allow: ruleset.has_allow(),
        });
        self.policy_stats.reset();
        self.policy.store(Some(ruleset));
    }

    /// Whether a non-empty ruleset is currently loaded. When false the admission
    /// path skips policy evaluation entirely (I8).
    pub fn has_policy(&self) -> bool {
        self.policy
            .load()
            .as_ref()
            .map(|r| !r.is_empty())
            .unwrap_or(false)
    }

    /// Snapshot the live ruleset pointer (for `getpolicyinfo`, PR 7).
    pub fn policy_snapshot(&self) -> Option<std::sync::Arc<satd_policy::CompiledRuleset>> {
        self.policy.load_full()
    }

    /// Load metadata for the installed ruleset (`getpolicyinfo` static fields).
    pub fn policy_meta(&self) -> Option<PolicyMeta> {
        self.policy_meta.lock().clone()
    }

    /// Per-rule and aggregate evaluation counters since the current ruleset
    /// loaded (`getpolicyinfo`).
    pub fn policy_stats_snapshot(&self) -> PolicyStatsSnapshot {
        self.policy_stats.snapshot()
    }

    /// Number of transactions currently in the **quarantine class**. Always 0
    /// until a policy quarantines something. Cheap relative to the full
    /// [`Self::quarantine_report`]; used where only the count is needed.
    pub fn quarantine_count(&self) -> usize {
        self.inner
            .read()
            .entries
            .values()
            .filter(|e| !e.scope.is_acting())
            .count()
    }

    /// Count of quarantined transactions later seen confirmed in a block — the
    /// confirmed-anyway signal (process-lifetime).
    pub fn quarantine_confirmed_count(&self) -> u64 {
        self.quarantine_confirmed
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Process-lifetime count of acting→quarantine and quarantine→acting moves
    /// made by the reload re-placement pass, and SIGHUP reloads that failed to
    /// compile (last-good kept). For the Prometheus policy counters (PR 7c).
    pub fn policy_transition_totals(&self) -> (u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.policy_promoted_total.load(Relaxed),
            self.policy_demoted_total.load(Relaxed),
            self.policy_reload_failures.load(Relaxed),
        )
    }

    /// Live `getquarantineinfo` rollup (design §10): per-rule count/bytes/fee-rate
    /// span over the quarantine class, the confirmed-anyway count, and the
    /// foregone-fees estimate against `template_floor` (sat/kvB — the current
    /// template's minimum fee rate; pass the same floor the fee estimator uses).
    pub fn quarantine_report(&self, template_floor: u64) -> QuarantineReport {
        // Snapshot the config (leaf lock) BEFORE taking `inner`, never the
        // reverse — uniform leaf-lock discipline (see `info()`); holding `inner`
        // while acquiring `config` would invert the order every other path uses.
        let budget_bytes = self.config.read().quarantine_max_bytes as u64;
        let confirmed_anyway = self.quarantine_confirmed_count();
        let inner = self.inner.read();
        let mut report = QuarantineReport {
            budget_bytes,
            confirmed_anyway,
            ..Default::default()
        };
        for e in inner.entries.values() {
            if e.scope.is_acting() {
                continue;
            }
            let size = bitcoin::consensus::serialize(&e.tx).len() as u64;
            report.total_count += 1;
            report.total_bytes += size;
            let rule = e
                .quarantine_rule
                .clone()
                .unwrap_or_else(|| "(policy)".to_string());
            let stat = report.per_rule.entry(rule).or_default();
            if stat.count == 0 {
                stat.min_fee_rate = e.fee_rate;
                stat.max_fee_rate = e.fee_rate;
            } else {
                stat.min_fee_rate = stat.min_fee_rate.min(e.fee_rate);
                stat.max_fee_rate = stat.max_fee_rate.max(e.fee_rate);
            }
            stat.count += 1;
            stat.bytes += size;
            // Foregone fees: only entries withheld from the template are a cost
            // to a miner; a relay-only quarantine is still mined.
            if !e.scope.assists_template() && e.fee_rate > template_floor {
                report.foregone_fees_sat = report.foregone_fees_sat.saturating_add(e.fee);
            }
        }
        report
    }

    /// `listquarantine` (design §10): the quarantine class as a paged list,
    /// optionally filtered to one `rule`. Sorted by entry time (newest first) so
    /// paging is stable. `limit == 0` means "no limit".
    pub fn list_quarantine(
        &self,
        rule: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Vec<QuarantineListEntry> {
        let inner = self.inner.read();
        let mut out: Vec<QuarantineListEntry> = inner
            .entries
            .iter()
            .filter(|(_, e)| !e.scope.is_acting())
            .filter(|(_, e)| rule.is_none_or(|want| e.quarantine_rule.as_deref() == Some(want)))
            .map(|(txid, e)| QuarantineListEntry {
                // Use the map key — recomputing the txid per entry re-hashes the
                // whole transaction for no reason.
                txid: *txid,
                rule: e
                    .quarantine_rule
                    .clone()
                    .unwrap_or_else(|| "(policy)".to_string()),
                relay: e.scope.relay,
                template: e.scope.template,
                time: e.time,
                vsize: policy::weight_to_vsize(e.adjusted_weight()),
                fee: e.fee,
                fee_rate: e.fee_rate,
            })
            .collect();
        // Newest first, then txid for a total order (stable paging).
        out.sort_by(|a, b| b.time.cmp(&a.time).then(a.txid.cmp(&b.txid)));
        let out: Vec<_> = out.into_iter().skip(offset).collect();
        if limit == 0 {
            out
        } else {
            out.into_iter().take(limit).collect()
        }
    }

    /// `getquarantineentry` (design §10): the `getmempoolentry` analogue for a
    /// single quarantined transaction. `None` if the txid is absent or acting
    /// (an acting entry is served by `getmempoolentry`).
    pub fn get_quarantine_entry(&self, txid: &Txid) -> Option<QuarantineEntryDetail> {
        let inner = self.inner.read();
        let e = inner.entries.get(txid)?;
        if e.scope.is_acting() {
            return None;
        }
        let mut seen: HashSet<Txid> = HashSet::new();
        let depends: Vec<Txid> =
            e.tx.input
                .iter()
                .map(|i| i.previous_output.txid)
                .filter(|p| inner.entries.contains_key(p) && seen.insert(*p))
                .collect();
        Some(QuarantineEntryDetail {
            txid: *txid,
            rule: e
                .quarantine_rule
                .clone()
                .unwrap_or_else(|| "(policy)".to_string()),
            relay: e.scope.relay,
            template: e.scope.template,
            time: e.time,
            vsize: policy::weight_to_vsize(e.adjusted_weight()),
            weight: e.weight as u64,
            fee: e.fee,
            fee_rate: e.fee_rate,
            depends,
        })
    }

    /// In-mempool dependency order, parents before children (Kahn's algorithm
    /// over the spend edges that stay inside the pool). A transaction DAG has no
    /// cycles, so a single sweep totally orders it; any entry left after the
    /// sweep (impossible without a cycle) is appended so nothing is dropped.
    /// Used by [`Self::reapply_policy`] so a parent's recomputed scope is visible
    /// when its child is re-evaluated (§7 infectious propagation).
    fn topological_order(entries: &SaltedMap<Txid, MempoolEntry>) -> Vec<Txid> {
        // Direct in-mempool parents (deduped) and the reverse child edges.
        let mut parents: HashMap<Txid, HashSet<Txid>> = HashMap::with_capacity(entries.len());
        let mut children: HashMap<Txid, Vec<Txid>> = HashMap::new();
        for (txid, entry) in entries {
            let mut ps: HashSet<Txid> = HashSet::new();
            for input in &entry.tx.input {
                let p = input.previous_output.txid;
                if p != *txid && entries.contains_key(&p) {
                    ps.insert(p);
                }
            }
            for p in &ps {
                children.entry(*p).or_default().push(*txid);
            }
            parents.insert(*txid, ps);
        }

        let mut order: Vec<Txid> = Vec::with_capacity(entries.len());
        let mut indegree: HashMap<Txid, usize> =
            parents.iter().map(|(t, ps)| (*t, ps.len())).collect();
        let mut queue: Vec<Txid> = indegree
            .iter()
            .filter(|(_, d)| **d == 0)
            .map(|(t, _)| *t)
            .collect();
        while let Some(t) = queue.pop() {
            order.push(t);
            if let Some(cs) = children.get(&t) {
                for c in cs {
                    if let Some(d) = indegree.get_mut(c) {
                        *d -= 1;
                        if *d == 0 {
                            queue.push(*c);
                        }
                    }
                }
            }
        }
        // Belt-and-suspenders: append anything a (non-existent) cycle stranded.
        if order.len() != entries.len() {
            for t in entries.keys() {
                if !order.contains(t) {
                    order.push(*t);
                }
            }
        }
        order
    }

    /// Re-evaluate every resident transaction against the current ruleset and
    /// move it between the acting and quarantine classes accordingly — the
    /// synchronous re-placement pass run after a policy reload (§8). Lossless
    /// (I9): nothing is dropped except by the destination class's ordinary
    /// budget eviction; removing a rule promotes everything it was holding back
    /// without re-hearing anything from the network.
    ///
    /// The pool is walked parents-before-children ([`Self::topological_order`])
    /// so each transaction's infectious-ancestor scope (§3/§7) is derived from
    /// its parents' already-recomputed scopes in one sweep. Standardness is
    /// never re-litigated here — an already-admitted entry stays admitted; the
    /// reload only changes *placement*, never validity. Bounded by pool size and
    /// run off the hot path (the reload path), per §8.
    ///
    /// Returns the [`PolicyTransition`] so the caller (PR 6b) can re-announce
    /// promoted txs; emits `Promoted`/`Demoted` quarantine events for streaming
    /// subscribers.
    pub fn reapply_policy(&self, chain_state: &ChainState) -> PolicyTransition {
        let cfg = self.config.read().clone();
        let ruleset = self.policy.load_full();
        let policy_active = ruleset.as_ref().map(|r| !r.is_empty()).unwrap_or(false);
        let tip_height = chain_state.tip_height();
        let chain = chain_state.chain;

        let mut promoted: Vec<Txid> = Vec::new();
        // (txid, new scope, responsible rule) — for the Demoted event.
        let mut demoted: Vec<(Txid, QuarantineScope, String)> = Vec::new();
        // (txid, mempool sequence the eviction took).
        let mut evicted: Vec<(Txid, u64)> = Vec::new();
        // Standard (acting-only) mempool-surface events for txs that cross the
        // acting boundary on this reload. `std_enter` carries the `Enter`
        // fields; `std_leave` is the txids that leave. Their mempool sequence
        // numbers are assigned once both lists are known, below.
        let mut std_enter: Vec<StdEnter> = Vec::new();
        let mut std_leave: Vec<Txid> = Vec::new();
        let std_sequence_base: u64;

        {
            let mut inner = self.inner.write();
            // The default event stream and the address / Electrum / Esplora
            // indexes reflect the ACTING class only — a held tx emits no `Enter`
            // and is absent from them. Snapshot which txs are visible now so we
            // can emit the matching `Enter`/`Leave` for any that cross the acting
            // boundary as the reloaded ruleset is applied below.
            let prior_visible: std::collections::HashSet<Txid> = inner
                .entries
                .iter()
                .filter(|(_, e)| e.scope.is_acting())
                .map(|(t, _)| *t)
                .collect();
            let order = Self::topological_order(&inner.entries);
            // The spent output values of each tx held before the reload, in
            // input order: an `Enter` for one it promotes carries them, as
            // admission's does, for the address index.
            let mut held_amounts: HashMap<Txid, Arc<[u64]>> = HashMap::new();

            for txid in order {
                let (tx, fee, fee_rate, weight, source, old_scope) = match inner.entries.get(&txid)
                {
                    Some(e) => (e.tx.clone(), e.fee, e.fee_rate, e.weight, e.source, e.scope),
                    None => continue,
                };

                // Re-resolve prevouts (confirmed coins or in-mempool parents),
                // exactly as admission does, and note the direct in-mempool
                // parents for infectious propagation. An admitted tx always
                // resolves: every input resolved at admission, a mined parent's
                // outputs become confirmed coins, and removing a parent
                // cascade-removes its children — so a *resident* entry never has
                // a dangling prevout. If one somehow does, it is an invariant
                // violation (the entry is effectively invalid), surfaced below.
                let mut prev_outputs: Vec<TxOut> = Vec::with_capacity(tx.input.len());
                let mut prev_is_coinbase: Vec<bool> = Vec::with_capacity(tx.input.len());
                let mut parents: Vec<Txid> = Vec::new();
                let mut resolved = true;
                for input in &tx.input {
                    if let Some(coin) = chain_state.get_coin(&input.previous_output) {
                        prev_outputs.push(TxOut {
                            value: bitcoin::Amount::from_sat(coin.amount),
                            script_pubkey: coin.script_pubkey.clone(),
                        });
                        prev_is_coinbase.push(coin.coinbase);
                    } else if let Some(parent) = inner.entries.get(&input.previous_output.txid)
                        && let Some(o) = parent.tx.output.get(input.previous_output.vout as usize)
                    {
                        parents.push(input.previous_output.txid);
                        prev_outputs.push(o.clone());
                        prev_is_coinbase.push(false);
                    } else {
                        resolved = false;
                        break;
                    }
                }
                if !resolved {
                    // Cannot re-judge a transaction whose prevouts we can't
                    // resolve (the evaluator needs every prevout to build the
                    // view). Do NOT guess a placement, and do NOT drop the entry
                    // here — re-placement is lossless (I9); reaping a genuinely
                    // dangling entry is owned by the mempool's own maintenance
                    // (block-connect removal, expiry, conflict eviction). But it
                    // is an invariant violation, so warn loudly rather than skip
                    // silently — a recurring line points at a removal-ordering or
                    // chainstate-consistency bug, not a policy issue.
                    tracing::warn!(
                        %txid,
                        "reapply_policy: prevouts unresolvable; leaving placement \
                         unchanged (entry has a dangling parent / missing coin — \
                         it should be reaped by mempool maintenance)"
                    );
                    continue;
                }
                if !prior_visible.contains(&txid) {
                    held_amounts.insert(
                        txid,
                        prev_outputs.iter().map(|o| o.value.to_sat()).collect(),
                    );
                }

                // Own scope from the verdict.
                let (own_scope, own_rule): (QuarantineScope, Option<String>) = if policy_active {
                    let rs = ruleset.as_ref().expect("policy_active ⇒ Some");
                    let ctx = PolicyCtx {
                        chain,
                        height: tip_height,
                        mempool_bytes: inner.total_bytes,
                    };
                    match policy_engine::evaluate(
                        rs,
                        &tx,
                        &txid,
                        &prev_outputs,
                        &prev_is_coinbase,
                        fee,
                        fee_rate,
                        weight,
                        &cfg,
                        ctx,
                        source,
                        false,
                    ) {
                        satd_policy::Verdict::Allow { .. } | satd_policy::Verdict::Pass => {
                            (QuarantineScope::acting(), None)
                        }
                        satd_policy::Verdict::Quarantine { rule, scope } => {
                            (policy_engine::map_scope(scope), Some(rule))
                        }
                    }
                } else {
                    (QuarantineScope::acting(), None)
                };

                // Infectious propagation: union the direct parents' already-
                // recomputed scopes (transitive via the topological order).
                let mut new_scope = own_scope;
                for p in &parents {
                    if let Some(pe) = inner.entries.get(p) {
                        new_scope.relay |= pe.scope.relay;
                        new_scope.template |= pe.scope.template;
                    }
                }

                // The rule responsible for the placement: the tx's own match, or
                // the infectious-ancestor marker when the scope is inherited.
                // Cleared when the entry is acting. Stamped on the entry so
                // `listquarantine`/`getquarantineinfo` (PR 7b) can attribute it.
                let stamped_rule = if new_scope.is_quarantined() {
                    Some(own_rule.unwrap_or_else(|| INFECTIOUS_RULE.to_string()))
                } else {
                    None
                };

                if new_scope == old_scope {
                    // Placement unchanged — but a reload may have RENAMED the
                    // matching rule while keeping its scope; keep the attributed
                    // rule current for the observability surfaces. No accounting
                    // move, and not a promotion/demotion.
                    if let Some(e) = inner.entries.get_mut(&txid)
                        && e.quarantine_rule != stamped_rule
                    {
                        e.quarantine_rule = stamped_rule;
                    }
                    continue;
                }

                // Apply: per-class byte accounting, then stamp the new scope+rule.
                let size = bitcoin::consensus::serialize(&tx).len();
                // A class change moves no transaction in or out of the pool.
                inner.account_remove(old_scope, size);
                inner.account_insert(new_scope, size);
                inner.sequence -= 2;
                if let Some(e) = inner.entries.get_mut(&txid) {
                    e.scope = new_scope;
                    e.quarantine_rule = stamped_rule.clone();
                }

                // Classify the move for the streaming surface. `Promoted` has a
                // strict contract: the scope FULLY cleared and the tx is acting
                // again (I9). A move that recovers *one* path (e.g. relay) while
                // the other stays withheld is NOT a promotion — the tx is still
                // quarantined. Report every still-held outcome via `Demoted`,
                // which carries the resulting held scope (relay/template) so
                // subscribers converge on the correct state instead of being told
                // a still-template-held tx is acting. (When `new_scope.is_acting()`
                // here, `old_scope` was necessarily quarantined: the two differ
                // and the acting scope is unique.)
                if new_scope.is_acting() {
                    promoted.push(txid);
                } else {
                    let rule = stamped_rule.unwrap_or_else(|| INFECTIOUS_RULE.to_string());
                    demoted.push((txid, new_scope, rule));
                }
            }

            // Per-class budget eviction after the moves (§8): only the class
            // that overflowed, only the overflow amount.
            if inner.acting_bytes() > cfg.max_size_bytes {
                let over = inner.acting_bytes() - cfg.max_size_bytes;
                evicted.extend(Self::evict_lowest_fee_entries(
                    &mut inner,
                    over,
                    false,
                    cfg.incremental_relay_fee,
                ));
            }
            if inner.quarantine_bytes > cfg.quarantine_max_bytes {
                let over = inner.quarantine_bytes - cfg.quarantine_max_bytes;
                evicted.extend(Self::evict_lowest_fee_entries(
                    &mut inner,
                    over,
                    true,
                    cfg.incremental_relay_fee,
                ));
            }

            // Net visibility diff for the standard (acting-only) surfaces,
            // computed from before-vs-after so it is correct regardless of how
            // the per-tx moves and the budget eviction interact. A tx now acting
            // that wasn't visible before must `Enter`; a tx that was visible but
            // is now held (and still resident) must `Leave`. Evicted txs are
            // excluded here — the eviction loop below emits their `LeaveEvicted`.
            let gone: std::collections::HashSet<Txid> = evicted.iter().map(|(t, _)| *t).collect();
            for txid in &prior_visible {
                if gone.contains(txid) {
                    continue;
                }
                let still_acting = inner
                    .entries
                    .get(txid)
                    .map(|e| e.scope.is_acting())
                    .unwrap_or(false);
                if !still_acting {
                    std_leave.push(*txid);
                }
            }
            for (txid, e) in inner.entries.iter() {
                if e.scope.is_acting() && !prior_visible.contains(txid) {
                    std_enter.push(StdEnter {
                        txid: *txid,
                        fee: e.fee,
                        vsize: policy::weight_to_vsize(e.adjusted_weight()),
                        fee_rate: e.fee_rate,
                        time: e.time,
                        raw_tx: self.raw_tx_for_event(&e.tx),
                        prev_amounts: held_amounts.remove(txid),
                    });
                }
            }

            // Core's `m_sequence_number` counts entries and exits of the set
            // `getrawmempool(mempool_sequence=true)` reports, which for satd is
            // the acting class. A reload that quarantines a resident
            // transaction (or promotes one back) changes that set without
            // adding or removing anything physically, and the cancelled
            // accounting bumps above leave the counter still. A client would
            // then see two different txid sets carrying the same sequence and
            // nothing to tell it a change had been missed. The diff above is
            // computed over the whole set, so descendants dragged across the
            // boundary are counted with the ancestor that dragged them.

            //
            // Each crossing takes one number, in the order the events go out
            // below: the entries first, then the departures.
            std_sequence_base = inner.sequence;
            inner.sequence += (std_enter.len() + std_leave.len()) as u64;

            self.sync_unbroadcast_len(&inner);
        }

        // A move recorded above can be undone by the post-replacement budget
        // eviction: a tx promoted into an already-full acting class (or demoted
        // into a full quarantine class) can itself be the lowest-fee victim and
        // leave the pool in the same pass. Such a tx is gone — it must surface
        // only `LeaveEvicted`, never a `Promoted`/`Demoted` event, and must not
        // be handed back in `promoted` for PR 6b to re-announce. Drop every
        // evicted txid from the transition lists before emitting/returning.
        if !evicted.is_empty() {
            let gone: std::collections::HashSet<Txid> = evicted.iter().map(|(t, _)| *t).collect();
            promoted.retain(|t| !gone.contains(t));
            demoted.retain(|(t, _, _)| !gone.contains(t));
        }

        let now = crate::time::now_secs();
        for txid in &promoted {
            self.emit_quarantine(QuarantineEvent::Promoted {
                txid: *txid,
                time: now,
            });
        }
        for (txid, scope, rule) in &demoted {
            self.emit_quarantine(QuarantineEvent::Demoted {
                txid: *txid,
                rule: rule.clone(),
                relay: scope.relay,
                template: scope.template,
                time: now,
            });
        }
        for (txid, seq) in &evicted {
            self.emit(MempoolEvent::LeaveEvicted {
                txid: *txid,
                reason: EvictReason::Policy,
                mempool_sequence: *seq,
            });
        }
        // Standard mempool surfaces (address/Electrum/Esplora indexes, the
        // default event stream) track the acting class only, so a reload that
        // moves a tx across the acting boundary must drive them: a promotion
        // (held → acting) enters, a demotion (acting → held) leaves. Without
        // these the indexes would keep showing a now-withheld tx or never learn
        // about a now-relayable one.
        let mut seq = std_sequence_base;
        for e in std_enter {
            self.emit(MempoolEvent::Enter {
                txid: e.txid,
                fee: e.fee,
                vsize: e.vsize,
                fee_rate_sat_per_kvb: e.fee_rate,
                time: e.time,
                mempool_sequence: seq,
                raw_tx: e.raw_tx,
                prev_amounts: e.prev_amounts,
            });
            seq += 1;
        }
        for txid in &std_leave {
            self.emit(MempoolEvent::LeaveEvicted {
                txid: *txid,
                reason: EvictReason::Policy,
                mempool_sequence: seq,
            });
            seq += 1;
        }

        // Accumulate the transition into the process-lifetime Prometheus counters.
        use std::sync::atomic::Ordering::Relaxed;
        self.policy_promoted_total
            .fetch_add(promoted.len() as u64, Relaxed);
        self.policy_demoted_total
            .fetch_add(demoted.len() as u64, Relaxed);

        PolicyTransition {
            promoted,
            demoted: demoted.into_iter().map(|(t, _, _)| t).collect(),
            evicted: evicted.into_iter().map(|(t, _)| t).collect(),
        }
    }

    /// The exemptable standardness set (§6.2 / Core's `-acceptnonstdtxn` family):
    /// oversize, dust, OP_RETURN/datacarrier limits, and non-standard output
    /// scripts. Returns the first failure as the error that *would* be returned
    /// at admission. Pulled out of `accept_transaction` so the deferred-
    /// standardness path (an `allow` rule may forgive these) and the eager path
    /// share one definition and can never drift. Consensus rules are **not** here
    /// — those are never exemptable (§6.2 floor).
    /// The witness-stripped size floor, in Core's `PreChecks` order (#35793):
    /// exactly 64 bytes is BIP 54's consensus `txn-size-64` where the chain
    /// enforces it (testnet5, regtest under `-test=bip54`); anything under
    /// [`MIN_STANDARD_TX_NONWITNESS_SIZE`] is otherwise `tx-size-small` on
    /// every chain. Neither is lifted by `-acceptnonstdtxn` or forgiven by
    /// an `allow` rule.
    fn check_nonwitness_size(
        tx: &Transaction,
        chain: crate::chain::Chain,
    ) -> Result<(), MempoolError> {
        let stripped = tx.base_size();
        if crate::validation::pow::enforces_bip54(chain)
            && stripped == crate::chain::connect::BIP54_INVALID_TX_NONWITNESS_SIZE
        {
            return Err(MempoolError::Bip54Size64);
        }
        if stripped < MIN_STANDARD_TX_NONWITNESS_SIZE {
            return Err(MempoolError::TxSizeSmall);
        }
        Ok(())
    }

    /// BIP 54's legacy sigop limit where the chain enforces it, as consensus
    /// (Core #35793's `CheckTxInputs`, right after the inputs resolve).
    /// Elsewhere the same count stays policy, in
    /// [`Self::check_spend_standardness`].
    fn check_bip54_sigops(
        tx: &Transaction,
        prev_outputs: &[TxOut],
        chain: crate::chain::Chain,
    ) -> Result<(), MempoolError> {
        if crate::validation::pow::enforces_bip54(chain)
            && !crate::validation::sigops::within_bip54_sigop_limit(
                tx,
                prev_outputs.iter().map(|p| p.script_pubkey.as_script()),
            )
        {
            return Err(MempoolError::Bip54LegacySigops);
        }
        Ok(())
    }

    /// Core's `ValidateInputsStandardness` then `IsWitnessStandard`, over the
    /// outputs `tx` spends.
    fn check_spend_standardness(
        tx: &Transaction,
        prev_outputs: &[TxOut],
    ) -> Result<(), MempoolError> {
        super::input_policy::validate_inputs_standardness(tx, prev_outputs)
            .map_err(MempoolError::NonStandardInputs)?;
        if tx.input.iter().any(|i| !i.witness.is_empty())
            && !super::input_policy::is_witness_standard(tx, prev_outputs)
        {
            return Err(MempoolError::NonStandardWitness);
        }
        Ok(())
    }

    /// The sigop cost Core's `GetTransactionSigOpCost` gives under the
    /// standard flags.
    fn sigop_cost_of(tx: &Transaction, prev_outputs: &[TxOut]) -> u64 {
        crate::validation::sigops::transaction_sigop_cost(
            tx,
            prev_outputs,
            crate::validation::sigops::SigOpFlags::P2shWitness,
        )
    }

    /// Core's `MAX_STANDARD_TX_SIGOPS_COST` (16000).
    fn check_sigop_cost(cost: u64) -> Result<(), MempoolError> {
        if cost > super::input_policy::MAX_STANDARD_TX_SIGOPS_COST {
            return Err(MempoolError::TooManySigops(cost));
        }
        Ok(())
    }

    /// Core's `CheckFinalTxAtTip`: `IsFinalTx(tx, tip_height + 1, tip MTP)`.
    /// Final iff the locktime is zero, the locktime is *strictly* below the
    /// cutoff — the next block's height for height locktimes, the tip's MTP
    /// for time locktimes (BIP 113 semantics, which the policy layer applies
    /// unconditionally as Core does) — or every input's sequence is
    /// SEQUENCE_FINAL.
    fn is_final_at_next_block(tx: &Transaction, chain_state: &ChainState) -> bool {
        let next_height = chain_state.tip_height() + 1;
        let locktime = tx.lock_time.to_consensus_u32();
        if locktime == 0
            || tx
                .input
                .iter()
                .all(|i| i.sequence == bitcoin::Sequence::MAX)
        {
            return true;
        }
        let cutoff = if locktime < 500_000_000 {
            next_height
        } else {
            chain_state.get_median_time_past(next_height)
        };
        locktime < cutoff
    }

    fn check_standardness(
        tx: &Transaction,
        cfg: &MempoolConfig,
        weight: usize,
    ) -> Result<(), MempoolError> {
        // Core's `IsStandardTx` checks the version first: below
        // `TX_MIN_STANDARD_VERSION` (1) or above `TX_MAX_STANDARD_VERSION` (3)
        // is non-standard, reason `version` (src/policy/policy.cpp). Core
        // reads the field as `uint32_t`, rust-bitcoin as `i32`, so 0x80000000
        // and above are negative here and caught by the lower bound.
        if !(1..=3).contains(&tx.version.0) {
            return Err(MempoolError::Validation("version".to_string()));
        }

        // Standard tx weight ceiling (oversize relay check).
        if weight > MAX_STANDARD_TX_WEIGHT {
            return Err(MempoolError::Validation("tx-size".to_string()));
        }

        // Output scripts, in output order, as Core's `IsStandardTx`
        // (`src/policy/policy.cpp`): a script `Solver` calls NONSTANDARD is
        // `scriptpubkey`; a NULL_DATA output spends from one datacarrier byte
        // budget shared by every NULL_DATA output in the transaction
        // (`-datacarriersize`, 0 under `-datacarrier=0`), so a transaction may
        // carry several OP_RETURN outputs as long as their scripts fit
        // together (Core v30); a bare multisig under `-permitbaremultisig=0`
        // is `bare-multisig`. The first failing output decides the reason.
        let mut datacarrier_bytes_left = if cfg.data_carrier {
            cfg.data_carrier_size
        } else {
            0
        };
        for output in &tx.output {
            let spk = &output.script_pubkey;
            if !policy::is_standard_output_script(spk, true) {
                return Err(MempoolError::Validation("scriptpubkey".to_string()));
            }
            if policy::is_null_data(spk) {
                if spk.len() > datacarrier_bytes_left {
                    return Err(MempoolError::NonStandardOpReturn);
                }
                datacarrier_bytes_left -= spk.len();
            } else if !cfg.permit_bare_multisig && policy::is_standard_bare_multisig(spk) {
                return Err(MempoolError::Validation("bare-multisig".to_string()));
            }
        }

        // Dust output check, after the outputs as in Core. Core's `IsStandardTx` (`src/policy/policy.cpp`)
        // permits up to `MAX_DUST_OUTPUTS_PER_TX` dust outputs — one — so that
        // a zero-fee ephemeral-dust parent stays standard; the zero-fee
        // requirement on that one output is `PreCheckEphemeralTx`'s job, and
        // the requirement that a child sweep it is `CheckEphemeralSpends`'s.
        // Rejecting every dust output here would make satd refuse
        // transactions Core relays whenever the relay floor is low enough for
        // them to reach this point.
        //
        // `-dustrelayfee=0` needs no special case: every threshold is then 0
        // and no output is dust, which is exactly how Core switches it off.
        if Self::count_dust_outputs(tx, cfg.dust_relay_fee) > policy::MAX_DUST_OUTPUTS_PER_TX {
            return Err(MempoolError::Dust);
        }

        Ok(())
    }

    /// Accept a transaction into the mempool after full validation.
    /// BIP 68 (#588): is `seq`'s relative lock satisfied for a prevout
    /// confirming at `prev_height`, spent by a transaction in a block at
    /// `next_height` whose MTP context is `tip_mtp`? Mirrors the consensus
    /// arithmetic in `chain::connect`: the disable flag (bit 31, which
    /// SEQUENCE_FINAL also carries) skips enforcement; the type flag
    /// (bit 22) selects 512-second units anchored at the prevout block's
    /// MTP context — `get_median_time_past(h)` is the median over the 11
    /// blocks strictly below `h`, i.e. Core's
    /// `GetAncestor(h-1)->GetMedianTimePast()`.
    pub(crate) fn bip68_satisfied(
        chain_state: &ChainState,
        seq: u32,
        prev_height: u32,
        next_height: u32,
        tip_mtp: u32,
    ) -> bool {
        const DISABLE_FLAG: u32 = 1 << 31;
        const TYPE_FLAG: u32 = 1 << 22;
        const MASK: u32 = 0x0000_ffff;
        if seq & DISABLE_FLAG != 0 {
            return true;
        }
        if seq & TYPE_FLAG != 0 {
            let required_seconds = ((seq & MASK) as u64) << 9;
            let prev_mtp = chain_state.get_median_time_past(prev_height) as u64;
            (tip_mtp as u64).saturating_sub(prev_mtp) >= required_seconds
        } else {
            next_height.saturating_sub(prev_height) >= (seq & MASK)
        }
    }

    /// Run `f` over every entry, under one read lock and without copying
    /// any: for callers that need a handful of entries, or something derived
    /// from all of them. `f` must not call back into the mempool.
    pub fn with_entries<R>(&self, f: impl FnOnce(&SaltedMap<Txid, MempoolEntry>) -> R) -> R {
        f(&self.inner.read().entries)
    }

    /// [`Self::with_entries`] without waiting: `None` when a writer holds the
    /// pool, for a caller that would rather skip the work than stall.
    pub fn try_with_entries<R>(
        &self,
        f: impl FnOnce(&SaltedMap<Txid, MempoolEntry>) -> R,
    ) -> Option<R> {
        self.inner.try_read().map(|inner| f(&inner.entries))
    }

    /// Every txid currently in the mempool, regardless of quarantine
    /// scope. Template assembly uses this to distinguish "input is a
    /// confirmed coin" from "input depends on another mempool
    /// transaction" (#589).
    pub fn all_txids(&self) -> std::collections::HashSet<Txid> {
        self.inner.read().entries.keys().copied().collect()
    }

    pub fn accept_transaction(
        &self,
        tx: Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        source: TxSource,
        allow_quarantined: bool,
    ) -> Result<Txid, MempoolError> {
        let _admission = self.admission.lock();
        self.accept_transaction_led(
            tx,
            chain_state,
            script_verifier,
            source,
            allow_quarantined,
            Vec::new(),
            &mut PackageAdmit::default(),
        )
    }

    /// [`Self::accept_transaction`] for a transaction a reorg took out of a
    /// block. Core returns those with `bypass_limits`, which among other
    /// things skips the TRUC rules: the block may have held a TRUC family
    /// larger than they allow, and the mempool takes it back as it was.
    pub fn accept_reorged_transaction(
        &self,
        tx: Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
    ) -> Result<Txid, MempoolError> {
        self.accept_reorged_with(tx, chain_state, script_verifier, &mut HashSet::new())
    }

    /// Offer a reorg's disconnected transactions (oldest first) back, as
    /// [`Self::accept_reorged_transaction`] each, and return the txids of
    /// those accepted. Each is checked against the cluster limits without
    /// the links from an earlier returned transaction to the mempool
    /// transactions already spending it, which Core adds only after the
    /// whole reorg is offered; [`Self::trim_reorged_clusters`] then deals
    /// with what those links make too large.
    pub fn accept_reorged_transactions(
        &self,
        txs: &[Transaction],
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
    ) -> Vec<Txid> {
        let mut returned: HashSet<Txid> = HashSet::new();
        let mut order = Vec::new();
        for tx in txs {
            match self.accept_reorged_with(tx.clone(), chain_state, script_verifier, &mut returned)
            {
                Ok(txid) => order.push(txid),
                Err(e) => tracing::debug!(
                    txid = %tx.compute_txid(),
                    err = ?e,
                    "Reorg: re-add to mempool failed (likely conflict with new chain)"
                ),
            }
        }
        order
    }

    /// One returned transaction, with `returned` the ones before it; it
    /// joins them if accepted.
    fn accept_reorged_with(
        &self,
        tx: Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        returned: &mut HashSet<Txid>,
    ) -> Result<Txid, MempoolError> {
        let _admission = self.admission.lock();
        let mut pkg = PackageAdmit {
            skip_truc: true,
            reorg_returned: Some(std::mem::take(returned)),
            ..Default::default()
        };
        let result = self.accept_transaction_led(
            tx,
            chain_state,
            script_verifier,
            // Reorged-out txs re-enter and quarantine normally; never refused.
            TxSource::Reload,
            false,
            Vec::new(),
            &mut pkg,
        );
        *returned = pkg.reorg_returned.take().unwrap_or_default();
        if let Ok(txid) = &result {
            returned.insert(*txid);
        }
        result
    }

    /// [`Self::accept_transaction`], emitting `lead` ahead of the
    /// transaction's own events if it is accepted and dropping it if not.
    /// [`Self::accept_package`] passes the `Enter` of each parent whose place
    /// in the pool depends on this transaction, and `pkg` says how a package
    /// member is judged.
    #[allow(clippy::too_many_arguments)]
    fn accept_transaction_led(
        &self,
        tx: Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        source: TxSource,
        allow_quarantined: bool,
        lead: Vec<MempoolEvent>,
        pkg: &mut PackageAdmit,
    ) -> Result<Txid, MempoolError> {
        let accepted = self.accept_transaction_unexpired(
            tx,
            chain_state,
            script_verifier,
            source,
            allow_quarantined,
            lead,
            None,
            None,
            pkg,
        )?;
        // Core expires the pool after every acceptance (`LimitMempoolSize` in
        // `MemPoolAccept::Finalize`), so `-mempoolexpiry` is enforced at the
        // moment the pool changes, not up to a timer tick later.
        self.remove_expired();
        Ok(accepted)
    }

    /// [`accept_transaction`](Self::accept_transaction) for a transaction
    /// read back from `mempool.dat`, which keeps the time it first entered.
    /// Core's `LoadMempool` passes the persisted `nTime` to
    /// `AcceptToMemoryPool`, so `getmempoolentry.time` and the
    /// `-mempoolexpiry` clock carry over a restart.
    pub(crate) fn accept_persisted_transaction(
        &self,
        tx: Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        time: u64,
    ) -> Result<Txid, MempoolError> {
        let _admission = self.admission.lock();
        let accepted = self.accept_transaction_unexpired(
            tx,
            chain_state,
            script_verifier,
            TxSource::Reload,
            // mempool.dat reload re-enters and quarantines normally; never refused.
            false,
            Vec::new(),
            Some(time),
            None,
            &mut PackageAdmit::default(),
        )?;
        self.remove_expired();
        Ok(accepted)
    }

    // `lead` (package parent events), `entry_time` (the persisted time of a
    // `mempool.dat` record) and `pkg` (package admission) are independent
    // inputs from different callers.
    #[allow(clippy::too_many_arguments)]
    fn accept_transaction_unexpired(
        &self,
        tx: Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        source: TxSource,
        allow_quarantined: bool,
        lead: Vec<MempoolEvent>,
        entry_time: Option<u64>,
        locked: Option<&mut MempoolInner>,
        pkg: &mut PackageAdmit,
    ) -> Result<Txid, MempoolError> {
        let txid = tx.compute_txid();

        // Snapshot the live policy once so the entire acceptance is judged
        // against a single config version. A concurrent SIGHUP reload can swap
        // `self.config` between calls but never mid-transaction.
        let cfg = self.config.read().clone();

        // Snapshot the policy ruleset pointer once (§7 step 1). `policy_active`
        // gates every engine-touching branch below; when there is no ruleset
        // (the common case, I8) the path is byte-identical to a build with the
        // engine compiled out — `has_allow` stays false (so standardness keeps
        // its early-return) and `scope` stays acting.
        let ruleset = self.policy.load_full();
        let policy_active = ruleset.as_ref().map(|r| !r.is_empty()).unwrap_or(false);
        // Only thread deferred-standardness when an `allow` rule could forgive a
        // failure; otherwise the common case pays nothing (§6.2/§7).
        let has_allow = policy_active && ruleset.as_ref().map(|r| r.has_allow()).unwrap_or(false);

        // Context-free checks
        check_transaction(&tx).map_err(|e| MempoolError::Validation(e.to_string()))?;

        // Must not be coinbase
        if tx.is_coinbase() {
            // Core's `PreChecks`: `coinbase`, `TX_CONSENSUS`.
            return Err(MempoolError::Validation("coinbase".to_string()));
        }

        // BIP 68 gate for the per-input checks during resolution below.
        // The version comparison is unsigned, as in Core's
        // `static_cast<uint32_t>(tx.nVersion) >= 2`.
        let next_height = chain_state.tip_height() + 1;
        let bip68_enforced = (tx.version.0 as u32) >= 2;
        let tip_mtp = chain_state.get_median_time_past(next_height);

        // Standardness relay checks (oversize, dust, OP_RETURN/datacarrier,
        // non-standard output scripts). Bitcoin Core's `-acceptnonstdtxn`
        // bypasses these so any consensus-valid tx is admitted; consensus
        // rules below (check_transaction above, script verification later)
        // are never relaxed. Default keeps standard relay (cfg default false).
        // Transaction weight is needed downstream (ancestor/descendant size,
        // entry accounting) regardless of standardness.
        let weight = tx.weight().to_wu() as usize;

        // §6.2/§7 deferred standardness: when the loaded ruleset contains at
        // least one `allow` rule, a failure in the exemptable standardness set is
        // *recorded* and resolved at the eval point below (an `Allow` match
        // forgives it; `Pass`/`Quarantine` let it stand) — an `allow` rule may
        // key on prevout-derived attributes not known until after input
        // resolution. With no `allow` rules (the common case, `has_allow ==
        // false`, which includes "no policy loaded"), failures reject early
        // exactly as today and nothing is threaded.
        let mut deferred_nonstd: Option<MempoolError> = None;
        if !cfg.accept_non_std_txn
            && let Err(e) = Self::check_standardness(&tx, &cfg, weight)
        {
            if has_allow {
                deferred_nonstd = Some(e);
            } else {
                return Err(e);
            }
        }
        // After `IsStandardTx`, as Core's `PreChecks`; never forgiven.
        Self::check_nonwitness_size(&tx, chain_state.chain)?;

        // Absolute finality with next-block semantics (#588; Core:
        // `CheckFinalTxAtTip` → `IsFinalTx(tx, tip_height + 1, tip MTP)`),
        // after standardness as in Core's `PreChecks`, so a transaction that
        // is both non-standard and non-final reports the standardness reason.
        // A transaction the next block cannot legally include would flow
        // straight into `getblocktemplate` and mine an invalid block.
        if !Self::is_final_at_next_block(&tx, chain_state) {
            return Err(MempoolError::NonFinal);
        }

        let tx_size = bitcoin::consensus::serialize(&tx).len();

        // Take write lock for the rest (prevents TOCTOU races), unless the
        // caller already holds it for more than this one admission.
        let mut inner = match locked {
            Some(held) => InnerWrite::Held(held),
            None => InnerWrite::Own(self.inner.write()),
        };

        // Check not already in mempool
        inner.entries.check_not_resident(&txid, &tx)?;

        // Detect conflicting spends (RBF candidates)
        let mut conflicts: HashSet<Txid> = HashSet::new();
        for input in &tx.input {
            if let Some(conflict_txid) = inner.spends.get(&input.previous_output) {
                conflicts.insert(*conflict_txid);
            }
        }

        // Ephemeral dust (Core: `CheckEphemeralSpends`, `src/policy/ephemeral_policy.cpp`).
        //
        // A dust output is only allowed to exist because something sweeps it in
        // the same breath. Core runs this on the single-transaction path too,
        // gathering dust from in-mempool parents as well as in-package ones,
        // because otherwise a package can put a dust parent in and a *later*,
        // separately submitted child can spend around the dust and strand it.
        //
        // satd cannot reach that state today -- `accept_package` is the only
        // way a dust output enters the mempool, and it unwinds a parent whose
        // sweeper was refused. This is what makes that a property of the code
        // rather than a coincidence of the current call graph.
        let mut checked_parents: HashSet<Txid> = HashSet::new();
        for input in &tx.input {
            let parent_txid = input.previous_output.txid;
            if !checked_parents.insert(parent_txid) {
                continue;
            }
            let Some(parent) = inner.entries.get(&parent_txid) else {
                continue;
            };
            let dust_indices = Self::dust_output_indices(&parent.tx, cfg.dust_relay_fee);
            if dust_indices.is_empty() {
                continue;
            }
            let sweeps_all = dust_indices.iter().all(|&di| {
                tx.input
                    .iter()
                    .any(|i| i.previous_output.txid == parent_txid && i.previous_output.vout == di)
            });
            if !sweeps_all {
                return Err(MempoolError::MissingEphemeralSpends(format!(
                    "missing-ephemeral-spends, tx {txid} (wtxid={}) did not spend parent's \
                     ephemeral dust",
                    crate::validation::decode::wtxid(&tx)
                )));
            }
        }

        // Look up UTXOs and validate inputs (with CPFP support)
        let tip_height = chain_state.tip_height();
        let mut sum_inputs: u64 = 0;
        let mut prev_outputs: Vec<TxOut> = Vec::new();
        // Per-input coinbase flag (input order), for the policy engine's
        // `in.spends_coinbase`. Only populated/consumed when a policy is active.
        let mut prev_is_coinbase: Vec<bool> = Vec::new();
        let mut ancestors: HashSet<Txid> = HashSet::new();

        for input in &tx.input {
            // First try chain state (confirmed UTXOs)
            if let Some(coin) = chain_state.get_coin(&input.previous_output) {
                // Check coinbase maturity. A mempool tx is spent at the next
                // block (tip + 1) at the earliest, so the spend height — to
                // match Bitcoin Core's `CheckTxInputs` (nSpendHeight = tip + 1)
                // and satd's own connect-time check (which uses the connecting
                // block's height) — is `tip_height + 1`. Using `tip_height`
                // here made the mempool reject a coinbase at exactly
                // COINBASE_MATURITY confirmations that consensus would accept
                // in the next block (off-by-one, surfaced by the BDK canary).
                let spend_height = tip_height + 1;
                if coin.coinbase && spend_height - coin.height < COINBASE_MATURITY {
                    return Err(MempoolError::PrematureCoinbaseSpend);
                }
                // BIP 68 (#588): a confirmed prevout anchors its relative
                // lock at its real confirmation height / MTP context.
                if bip68_enforced
                    && !Self::bip68_satisfied(
                        chain_state,
                        input.sequence.0,
                        coin.height,
                        next_height,
                        tip_mtp,
                    )
                {
                    return Err(MempoolError::NonBip68Final);
                }
                sum_inputs += coin.amount;
                prev_outputs.push(TxOut {
                    value: bitcoin::Amount::from_sat(coin.amount),
                    script_pubkey: coin.script_pubkey.clone(),
                });
                prev_is_coinbase.push(coin.coinbase);
                continue;
            }

            // CPFP: check if the input references an output from a mempool transaction
            let parent_txid = input.previous_output.txid;
            let parent_vout = input.previous_output.vout as usize;
            if let Some(parent) = inner.entries.get(&parent_txid)
                && let Some(output) = parent.tx.output.get(parent_vout)
            {
                // BIP 68 (#588): an unconfirmed parent is treated as
                // confirming at `tip + 1` (Core's mempool-height
                // convention), which makes any nonzero height-based
                // relative lock on it unsatisfiable — the property CPFP
                // composition relies on.
                if bip68_enforced
                    && !Self::bip68_satisfied(
                        chain_state,
                        input.sequence.0,
                        next_height,
                        next_height,
                        tip_mtp,
                    )
                {
                    return Err(MempoolError::NonBip68Final);
                }
                ancestors.insert(parent_txid);
                sum_inputs += output.value.to_sat();
                prev_outputs.push(output.clone());
                // A mempool parent is never a coinbase (coinbase is rejected
                // above), so a spend of one never spends a coinbase output.
                prev_is_coinbase.push(false);
                continue;
            }

            return Err(MempoolError::MissingInputs);
        }
        Self::check_bip54_sigops(&tx, &prev_outputs, chain_state.chain)?;

        // Before `ancestors` becomes the transitive set: the TRUC rules read
        // the direct parents.
        let mempool_parents = Self::direct_mempool_parents(&tx, &ancestors);

        // CPFP: build full ancestor set (transitive) and enforce limits.
        Self::expand_ancestors(&inner, &cfg, &mut ancestors);

        // Core's sigop-adjusted weight (`-bytespersigop`): the size every
        // feerate from here on charges. The cap on the cost itself comes
        // later, where Core checks it.
        let sigop_cost = Self::sigop_cost_of(&tx, &prev_outputs);
        let adj_weight = policy::sigops_adjusted_weight(weight as u64, sigop_cost);

        // Check amounts
        let sum_outputs: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        if sum_inputs < sum_outputs {
            return Err(MempoolError::BadAmounts);
        }

        let fee = sum_inputs - sum_outputs;

        // What the transaction spends, and how: Core's
        // `ValidateInputsStandardness` and `IsWitnessStandard`, in `PreChecks`
        // right after `CheckTxInputs`. Gated on `require_standard` and
        // forgivable by an `allow` rule like the rest of the set (§6.2).
        if !cfg.accept_non_std_txn
            && let Err(e) = Self::check_spend_standardness(&tx, &prev_outputs)
        {
            if !has_allow {
                return Err(e);
            }
            deferred_nonstd.get_or_insert(e);
        }

        // Ephemeral dust, parent side (Core: `PreCheckEphemeralTx`, called
        // from `PreChecks` immediately before `CheckFeeRate`). A dusty
        // transaction that pays anything is refused here, so a zero-fee dusty
        // one falls through to the relay floor below and reports "min relay
        // fee not met" exactly as Core does.
        //
        // Core gates it on `require_standard` alongside `IsStandardTx`, so
        // `-acceptnonstdtxn` lifts it, and it joins the exemptable standardness
        // set an `allow` rule can forgive (§6.2). An earlier deferred failure
        // wins: Core reports `IsStandardTx`'s verdict first because it runs
        // first.
        let fee_delta = inner.fee_deltas.get(&txid).copied().unwrap_or(0);
        if !cfg.accept_non_std_txn
            && let Err(e) = Self::pre_check_ephemeral(&tx, fee, fee_delta, cfg.dust_relay_fee)
        {
            if !has_allow {
                return Err(e);
            }
            deferred_nonstd.get_or_insert(e);
        }

        // Core's `MAX_STANDARD_TX_SIGOPS_COST`, after `PreCheckEphemeralTx`.
        // Not gated on `require_standard`: `-acceptnonstdtxn` does not lift
        // it, and no `allow` rule forgives it.
        Self::check_sigop_cost(sigop_cost)?;

        // Check fee rate (sat/kvB, i.e. per virtual byte — matches Core).
        //
        // On the *modified* fee: Core's `CheckFeeRate(ws.m_vsize,
        // ws.m_modified_fees, ...)` counts a `prioritisetransaction` delta
        // toward the relay floor, which is what the RPC is for. This path read
        // the base fee while `test_accept` read the modified one, so
        // `testmempoolaccept` and `sendrawtransaction` disagreed about a
        // prioritised transaction — one of #660's bullets.
        let effective_fee = modified_fee(fee, fee_delta);
        let fee_rate = policy::fee_rate_sat_per_kvb(effective_fee, adj_weight);
        if let Some(e) = Self::fee_floor_failure(&inner, &cfg, effective_fee, adj_weight) {
            // Core's `m_package_feerates`: a package member below the floors
            // is let through on the package's combined feerate, which the
            // caller has already checked. Not when it replaces anything,
            // unless the caller judged that replacement for the package as a
            // whole: the member could not be taken back out once its
            // conflicts were gone.
            if !pkg.skip_fee_floor || (!conflicts.is_empty() && !pkg.package_rbf) {
                return Err(e);
            }
            pkg.floor_skipped = true;
        }

        // Apply any deferred standardness error now that the fee rate check
        // has passed.
        if !has_allow && let Some(e) = deferred_nonstd.take() {
            return Err(e);
        }

        // TRUC, then RBF, as Core's `PreChecks` ends and `ReplacementChecks`
        // follows: a sibling the TRUC rules offer for eviction is replaced
        // under the same rules as a conflict.
        let sibling = Self::truc_admission(
            &inner,
            &tx,
            adj_weight,
            &mempool_parents,
            &mut conflicts,
            pkg,
        )?;
        let mut evicted: HashSet<Txid> = HashSet::new();
        if !conflicts.is_empty() && pkg.package_rbf {
            evicted = Self::rbf_conflict_set(&inner, &conflicts, usize::MAX)
                .expect("an unbounded walk cannot exceed usize::MAX")
                .0;
        } else if !conflicts.is_empty() {
            let new_fee = modified_fee(fee, fee_delta);
            evicted = Self::rbf_check(
                &inner, &cfg, &tx, &txid, adj_weight, new_fee, &conflicts, &ancestors, sibling,
            )
            .map_err(|e| {
                if sibling.is_some() {
                    e.including_sibling_eviction()
                } else {
                    e
                }
            })?;
        }
        // A transaction a reorg returns is held to them too: Core runs
        // `CheckMemPoolPolicyLimits` whatever `bypass_limits` says. The
        // mempool transactions that already spend it are not in its
        // cluster yet, as they are not in Core's, whose `TxGraph` links
        // them after the reorg; `trim_reorged_clusters` then cuts back a
        // cluster that comes out past the limits.
        Self::check_cluster_limits(
            &inner,
            &cfg,
            &mempool_parents,
            adj_weight,
            &evicted,
            pkg.reorg_returned.as_ref(),
        )?;

        // ── DSL evaluation (§7 step 6) ──────────────────────────────────────
        // The single policy eval point: after the DoS floor (fee / RBF / ancestor
        // limits), before per-class capacity and script verification. It computes
        // this transaction's quarantine `scope` and resolves any deferred
        // standardness failure. When no policy is active it is a no-op (acting
        // scope; no deferral is possible) — byte-identical to a build with the
        // engine compiled out (I8).
        // `quarantine_rule` names the rule responsible for any held scope — the
        // tx's own matching `quarantine` rule, or the infectious-ancestor marker
        // when the scope is purely inherited. Used for the §6.1 refusal error and
        // the `Quarantined` event below.
        let (scope, quarantine_rule): (QuarantineScope, Option<String>) = if policy_active {
            let rs = ruleset
                .as_ref()
                .expect("policy_active is set only when the ruleset is Some");
            let ctx = PolicyCtx {
                chain: chain_state.chain,
                height: tip_height,
                mempool_bytes: inner.total_bytes,
            };
            let verdict = policy_engine::evaluate(
                rs,
                &tx,
                &txid,
                &prev_outputs,
                &prev_is_coinbase,
                fee,
                fee_rate,
                weight,
                &cfg,
                ctx,
                source,
                // `tx.from_whitelisted_peer`: peer-whitelist threading into the
                // admission path is deferred (no peer handle here yet); baseline
                // `forcerelay` is unaffected. Conservatively false (§6.3).
                false,
            );

            // Per-rule / aggregate counters since load (getpolicyinfo, PR 7b).
            // Records every evaluation including `Pass`; a match bumps the rule's
            // count and the fuel-backstop counter when the fail-safe fired.
            self.policy_stats.record(&verdict);

            // Resolve the verdict against any deferred standardness failure
            // (§6.2/§7): `Allow` forgives it; `Pass`/`Quarantine` let the
            // baseline rejection stand — the quarantine class is not a dumping
            // ground for nonstandard traffic.
            let (own_scope, own_rule) = match &verdict {
                satd_policy::Verdict::Allow { .. } => (QuarantineScope::acting(), None),
                satd_policy::Verdict::Pass => {
                    if let Some(e) = deferred_nonstd {
                        return Err(e);
                    }
                    (QuarantineScope::acting(), None)
                }
                satd_policy::Verdict::Quarantine { rule, scope } => {
                    if let Some(e) = deferred_nonstd {
                        return Err(e);
                    }
                    if rule.as_str() == satd_policy::verdict::FUEL_RULE {
                        tracing::warn!(
                            %txid,
                            "policy fuel exhausted — fail-safe full-scope quarantine \
                             (a sound static cost model makes this unreachable; firing is a bug signal)"
                        );
                    } else {
                        tracing::debug!(%txid, rule = %rule, scope = %scope, "policy quarantine");
                    }
                    (policy_engine::map_scope(*scope), Some(rule.clone()))
                }
            };

            // Infectious-descendant propagation (§3/§7): a transaction inherits
            // the union of its quarantined in-mempool ancestors' scopes,
            // regardless of its own verdict — announcing or mining a child whose
            // parent we withhold would be incoherent. The ancestor set is already
            // computed above, so this is a flag union, not a traversal.
            let mut final_scope = own_scope;
            for anc in &ancestors {
                if let Some(e) = inner.entries.get(anc)
                    && e.scope.is_quarantined()
                {
                    final_scope.relay |= e.scope.relay;
                    final_scope.template |= e.scope.template;
                }
            }
            // Name the responsible rule: the tx's own match, or — when the held
            // scope is only inherited — the infectious-ancestor marker.
            let rule = if final_scope.is_quarantined() {
                own_rule.or_else(|| Some(INFECTIOUS_RULE.to_string()))
            } else {
                None
            };
            (final_scope, rule)
        } else {
            // No active policy ⇒ `has_allow` is false ⇒ `deferred_nonstd` is None
            // (standardness already rejected early). Acting scope, unconditionally.
            (QuarantineScope::acting(), None)
        };

        // Two-class isolation: a held (quarantined) submission must never
        // displace an acting-class transaction. If this tx draws a quarantine
        // scope but conflicts with any acting-class mempool tx, reject it rather
        // than RBF-evict a relayed tx — letting a withheld submission knock out
        // a tx we are actively relaying would break the acting class's
        // independence from policy (and would emit a phantom `LeaveReplaced` for
        // the displaced acting tx). Acting submissions may still replace either
        // class; acting takes priority over a conflicting held tx.
        if scope.is_quarantined()
            && conflicts
                .iter()
                .any(|c| inner.entries.get(c).is_some_and(|e| e.scope.is_acting()))
        {
            return Err(MempoolError::ConflictingSpend);
        }

        // §6.1 local-submission refusal: a transaction submitted through a local
        // surface that draws a *relay*-scoped quarantine verdict is refused (with
        // the rule named) rather than silently held — a relay-quarantined local
        // tx is dead on arrival (never announced, never mined), so returning a
        // success txid that then never appears in standard mempool queries is a
        // trap for Core-compatible wallets. Three boundaries (§6.1):
        //   • template-only quarantine does NOT refuse (it relays/serves fine);
        //   • `allowquarantined` overrides, submitting into quarantine anyway;
        //   • P2P-sourced traffic is never refused — it quarantines as designed.
        // Refusing here (before placement) keeps a refused tx out of every view.
        if source.is_local() && scope.relay && !allow_quarantined {
            return Err(MempoolError::Quarantined(
                quarantine_rule
                    .clone()
                    .unwrap_or_else(|| "(policy)".to_string()),
            ));
        }

        // Per-class capacity check — the new tx is charged to its own class's
        // budget (acting → `max_size_bytes`, quarantine → `quarantine_max_bytes`)
        // and fee-rate eviction only considers entries in that same class, so
        // neither class can crowd the other out. Until a policy is loaded every
        // tx is acting, `acting_bytes() == total_bytes`, and this reduces to the
        // historical single-pool check (the quarantine branch stays dead-data).
        let quarantined = scope.is_quarantined();
        let class_bytes = if quarantined {
            inner.quarantine_bytes
        } else {
            inner.acting_bytes()
        };
        let class_budget = if quarantined {
            cfg.quarantine_max_bytes
        } else {
            cfg.max_size_bytes
        };
        let evict_reason = if quarantined {
            EvictReason::Policy
        } else {
            EvictReason::FullPool
        };
        // A package member makes no room for itself: Core admits the whole
        // package and trims once, after the last member
        // (`m_package_submission`), so a parent is not evicted before the
        // child that pays for it arrives.
        let needs_room = !pkg.defer_trim && class_bytes + tx_size > class_budget;
        if needs_room {
            // Only evict if the new tx outbids the cheapest entry *in its own
            // class* that it may evict. Its own in-pool ancestors stay (see the
            // eviction below), so they are not that bar. Cheapest by
            // descendant score, the order the eviction takes them in.
            let none = HashSet::new();
            let Some(min_class_fee_rate) = inner
                .entries
                .iter()
                .filter(|(t, e)| e.scope.is_quarantined() == quarantined && !ancestors.contains(*t))
                .filter_map(|(t, _)| Self::descendant_score(&inner, t, &none))
                .min()
            else {
                return Err(MempoolError::MempoolFull);
            };
            if fee_rate <= min_class_fee_rate {
                return Err(MempoolError::MempoolFull);
            }
        }

        // Script verification (all inputs at once for taproot), before
        // anything leaves the pool to make room. Core runs PolicyScriptChecks
        // and ConsensusScriptChecks before it adds the transaction and trims
        // the pool (src/validation.cpp, AcceptSingleTransactionInternal), so a
        // transaction whose scripts fail changes nothing.
        //
        // Two passes, as Core's `PolicyScriptChecks` and `ConsensusScriptChecks`:
        // the node's own verifier under the block's flags, which decides
        // validity, then Core's standard flags on the Rust engine. Core runs
        // policy first; consensus first here tells an invalid script, whose
        // relayer is penalised, from a merely non-standard one, at no cost
        // beyond the two passes an accepted transaction takes anyway.
        // Use tip_height + 1 since the tx will be mined in the next block
        let at = crate::validation::script::ScriptContext::unmined(tip_height + 1);
        if let Err(e) = script_verifier.verify_transaction_unnamed(&tx, &prev_outputs, at) {
            // Naming the script error can mean running the second engine over
            // the input. Nothing has changed in the pool, so release it first.
            drop(inner);
            let e = script_verifier.name_failure(&tx, &prev_outputs, at, e);
            return Err(MempoolError::Script(
                e.reason().to_string(),
                e.core_debug_string(&tx),
            ));
        }
        if let Err(e) = script_verifier.verify_policy(&tx, &prev_outputs) {
            return Err(MempoolError::PolicyScript(
                e.reason().to_string(),
                e.core_debug_string(&tx),
            ));
        }

        let mut evicted_full_pool: Vec<(Txid, QuarantineScope, u64)> = Vec::new();
        if needs_room {
            // Evict lowest-fee-rate entries *of this class* until the pool,
            // with this transaction in it, is back within its limit: Core's
            // `TrimToSize` (src/txmempool.cpp). Freeing only this transaction's
            // size left a pool that was already over (a lowered `-maxmempool`)
            // over, and refused everything. Never this transaction's own
            // ancestors.
            evicted_full_pool = Self::evict_lowest_fee_entries_except(
                &mut inner,
                class_bytes + tx_size - class_budget,
                quarantined,
                cfg.incremental_relay_fee,
                &ancestors,
            );
            self.sync_unbroadcast_len(&inner);
            // If still not enough room after eviction, reject.
            let class_bytes_after = if quarantined {
                inner.quarantine_bytes
            } else {
                inner.acting_bytes()
            };
            if class_bytes_after + tx_size > class_budget {
                drop(inner);
                // The evicted entries are gone whether or not this one gets in.
                self.emit_evicted(&evicted_full_pool, evict_reason);
                return Err(MempoolError::MempoolFull);
            }
        }

        // RBF: remove conflicted transactions before inserting replacement.
        // Collect replaced txids so we can emit LeaveReplaced events after the
        // write lock is dropped. Only *acting* conflicts go on the standard
        // stream: a quarantined conflict never emitted an `Enter`, so a
        // `LeaveReplaced` for it would be a phantom Leave that leaks a withheld
        // txid (§10). (After the isolation guard above, a quarantined submission
        // can't reach here with an acting conflict, so this only filters out
        // quarantined conflicts displaced by an acting replacement.)
        // Collect all txids to evict (conflicts + descendants). The bound was
        // already enforced above, before anything was committed; `usize::MAX`
        // here says so rather than re-deriving a limit that could disagree and
        // leave the replacement half-applied.
        let (all_evicted, _) = Self::rbf_conflict_set(&inner, &conflicts, usize::MAX)
            .expect("an unbounded walk cannot exceed usize::MAX");
        let mut replaced: Vec<(Txid, u64)> = Vec::new();
        let mut replaced_txs: Vec<Transaction> = Vec::new();
        for evict_txid in &all_evicted {
            if let Some(evict_entry) = inner.entries.remove(evict_txid) {
                let was_acting = evict_entry.scope.is_acting();
                let sz = bitcoin::consensus::serialize(&evict_entry.tx).len();
                let seq = inner.account_remove(evict_entry.scope, sz);
                for ci in &evict_entry.tx.input {
                    inner.spends.remove(&ci.previous_output);
                }
                let unbroadcast = inner.unbroadcast.remove(evict_txid);
                if was_acting {
                    replaced.push((*evict_txid, seq));
                }
                tracing::info!(%evict_txid, "RBF: evicted conflicting transaction");
                if pkg.hold_events {
                    pkg.evicted_entries
                        .push((*evict_txid, evict_entry.clone(), unbroadcast));
                }
                replaced_txs.push(evict_entry.tx);
                pkg.replaced.push(*evict_txid);
            }
        }
        self.sync_unbroadcast_len(&inner);

        // Insert
        let now = entry_time.unwrap_or_else(crate::time::now_secs);

        for input in &tx.input {
            inner.spends.insert(input.previous_output, txid);
        }

        // Sigop cost and prevout metadata, the same for every admission path.
        let SpendRecord {
            sigop_cost,
            prev_scripthashes,
            prev_amounts,
            prev_scripts,
            sp_tweak,
        } = self.spend_record(cfg.prevout_meta, &tx, &prev_outputs);

        let vsize_u64 = policy::weight_to_vsize(adj_weight);
        // Apply any pre-set `prioritisetransaction` delta for this txid.
        let preset_delta = inner.fee_deltas.get(&txid).copied().unwrap_or(0);
        // A quarantined admission emits no `Enter`, so it needs no copy.
        let raw_tx = if scope.is_quarantined() {
            None
        } else {
            self.raw_tx_for_event(&tx)
        };
        // The spent output values for the `Enter`, which the address index
        // takes them from (#1459); `prev_amounts` above keeps them on the
        // entry only under `streamprevoutmeta`.
        let enter_amounts: Option<Arc<[u64]>> = (!scope.is_quarantined())
            .then(|| prev_outputs.iter().map(|o| o.value.to_sat()).collect());
        // The number this insert takes (`account_insert` below). A
        // transaction a reorg returns takes 0, as with Core's
        // `bypass_limits`: it was in a block, so a peer may fetch it before
        // it is announced (`mempool_reorg.py`).
        let entry_sequence = if pkg.skip_truc { 0 } else { inner.sequence };
        inner.entries.insert(
            txid,
            MempoolEntry {
                entry_sequence,
                tx,
                fee,
                weight,
                fee_rate,
                time: now,
                // Core's `entryHeight`: the tip when the transaction entered
                // (`PreChecks`, `m_active_chainstate.m_chain.Height()`).
                height: tip_height,
                fee_delta: preset_delta,
                sigop_cost,
                prev_scripthashes,
                prev_amounts,
                prev_scripts,
                sp_tweak,
                source,
                scope,
                quarantine_rule: quarantine_rule.clone(),
            },
        );
        let mempool_sequence = inner.account_insert(scope, tx_size);

        if !conflicts.is_empty() {
            tracing::debug!(%txid, fee, fee_rate, replaced = conflicts.len(), "RBF replacement accepted to mempool");
        } else {
            tracing::debug!(%txid, fee, fee_rate, ancestors = ancestors.len(), "Transaction accepted to mempool");
        }

        // Drop the write lock before emitting events — broadcast sends
        // are best-effort but keeping the lock duration tight is the rule.
        drop(inner);

        // A member let in below the floors stays only if the child paying for
        // it does, so its events go out with that child's, not now.
        let hold = pkg.floor_skipped || pkg.hold_events;
        if hold {
            pkg.held.extend(lead);
        } else {
            // Inserted before anything this acceptance changed, so their
            // sequence numbers are lower.
            for event in lead {
                self.emit(event);
            }
        }
        // Acting-class evictions go on the standard stream as before;
        // quarantine-class ones never emitted an `Enter`, so a `LeaveEvicted`
        // for them would be a phantom Leave leaking a withheld txid (§10).
        self.emit_evicted(&evicted_full_pool, evict_reason);
        for (conflict_txid, seq) in &replaced {
            let leave = MempoolEvent::LeaveReplaced {
                txid: *conflict_txid,
                replacing_txid: txid,
                mempool_sequence: *seq,
            };
            if pkg.hold_events {
                pkg.held.push(leave);
            } else {
                self.emit(leave);
            }
        }
        if pkg.hold_events {
            pkg.held_replaced_txs.extend(replaced_txs);
        } else if !replaced_txs.is_empty()
            && let Some(sink) = self.replaced_tx_sink.lock().as_ref()
        {
            sink(replaced_txs);
        }
        // §10: the default mempool stream reflects the *acting* class only — a
        // quarantined admission emits no `Enter` there. Held placements emit
        // `Quarantined` on the separate channel instead; acting placements emit
        // `Enter` exactly as before.
        if scope.is_quarantined() {
            let event = QuarantineEvent::Quarantined {
                txid,
                rule: quarantine_rule.unwrap_or_else(|| "(policy)".to_string()),
                relay: scope.relay,
                template: scope.template,
                time: now,
            };
            if pkg.hold_events {
                pkg.held_quarantine.push(event);
            } else {
                self.emit_quarantine(event);
            }
        } else {
            let enter = MempoolEvent::Enter {
                txid,
                fee,
                vsize: vsize_u64,
                fee_rate_sat_per_kvb: fee_rate,
                time: now,
                mempool_sequence,
                raw_tx,
                prev_amounts: enter_amounts,
            };
            if hold {
                pkg.held.push(enter);
            } else {
                self.emit(enter);
            }
        }

        Ok(txid)
    }

    /// Remove all transactions confirmed in the given block. Emits
    /// `LeaveConfirmed` events for txids that were in the mempool.
    /// `height` is the connected block's height and is threaded into
    /// the event so subscribers can filter / correlate.
    pub fn remove_for_block(&self, block: &Block, height: u32) {
        self.remove_for_block_reported(block, height, false);
    }

    /// [`Self::remove_for_block`] for the chain itself, which calls it for
    /// each block it connects while holding its connect lock. Only this call
    /// records the block in the mempool health window (Core's
    /// `MempoolTxsRemovedForBlock`). The callers that clean the mempool again
    /// afterwards use [`Self::remove_for_block`], outside that lock, so their
    /// report can only add to the block's existing row.
    pub fn remove_for_connected_block(&self, block: &Block, height: u32) {
        self.remove_for_block_reported(block, height, true);
    }

    fn remove_for_block_reported(&self, block: &Block, height: u32, chain_report: bool) {
        let block_hash = block.block_hash();
        let mut confirmed: Vec<(Txid, u64)> = Vec::new();
        let mut evicted_conflicts: Vec<(Txid, u64)> = Vec::new();
        // Arrivals resident long enough are counted before the block takes
        // them out of the pool.
        self.promote_arrivals();
        // Health window: the block's non-coinbase weight, and how much of it
        // this pool held (Core's `MempoolTxsRemovedForBlock`).
        let block_weight: u64 = block
            .txdata
            .iter()
            .filter(|tx| !tx.is_coinbase())
            .map(|tx| tx.weight().to_wu())
            .sum();
        let mut removed_weight: u64 = 0;
        {
            let mut inner = self.inner.write();
            // Core's `removeForBlock`: the rolling minimum starts decaying.
            {
                let mut rolling = inner.rolling.lock();
                rolling.last_update = crate::time::now_secs() as i64;
                rolling.block_since_bump = true;
            }
            for tx in &block.txdata {
                let txid = tx.compute_txid();
                if let Some(entry) = inner.entries.remove(&txid) {
                    removed_weight = removed_weight.saturating_add(entry.weight as u64);
                    let tx_size = bitcoin::consensus::serialize(&entry.tx).len();
                    let seq = inner.account_remove(entry.scope, tx_size);
                    for input in &entry.tx.input {
                        inner.spends.remove(&input.previous_output);
                    }
                    inner.unbroadcast.remove(&txid);
                    // Confirmed-anyway (D4): a transaction we declined to assist
                    // got mined regardless. Process-lifetime evidence for
                    // getquarantineinfo — filtering cannot prevent confirmation.
                    if entry.scope.is_quarantined() {
                        self.quarantine_confirmed
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        // Acting-class only on the standard stream: a quarantined
                        // tx never emitted an `Enter`, so a `LeaveConfirmed` for
                        // it would be a phantom Leave leaking a withheld txid
                        // (§10). Its confirmation is still recorded above via
                        // `quarantine_confirmed` (the D4 confirmed-anyway signal).
                        confirmed.push((txid, seq));
                    }
                }

                // Also remove any mempool txs whose inputs are now
                // double-spent by the block, and everything that descends
                // from them: Core's `removeConflicts` removes each conflict
                // with `removeRecursive`, since a descendant spends an output
                // that no longer exists anywhere. The chain — not policy —
                // retired these, surfaced as
                // `LeaveEvicted { BlockConflict }` so operators don't
                // read them as mempool pressure.
                if !tx.is_coinbase() {
                    for input in &tx.input {
                        let Some(conflict_txid) = inner.spends.get(&input.previous_output).copied()
                        else {
                            continue;
                        };
                        // Core clears the direct conflict's prioritisation
                        // (`removeConflicts` → `ClearPrioritisation`), not its
                        // descendants'.
                        inner.fee_deltas.remove(&conflict_txid);
                        let mut doomed = vec![conflict_txid];
                        let mut children: Vec<Txid> = Vec::new();
                        while let Some(doomed_txid) = doomed.pop() {
                            Self::collect_children(&inner, &doomed_txid, &mut children);
                            doomed.append(&mut children);
                            let Some(doomed_entry) = inner.entries.remove(&doomed_txid) else {
                                continue;
                            };
                            let sz = bitcoin::consensus::serialize(&doomed_entry.tx).len();
                            let seq = inner.account_remove(doomed_entry.scope, sz);
                            for ci in &doomed_entry.tx.input {
                                inner.spends.remove(&ci.previous_output);
                            }
                            inner.unbroadcast.remove(&doomed_txid);
                            // Acting-class only on the standard stream (§10): a
                            // quarantined conflict never emitted an `Enter`, so a
                            // block-conflict `LeaveEvicted` for it would be a
                            // phantom Leave leaking a withheld txid.
                            if doomed_entry.scope.is_acting() {
                                evicted_conflicts.push((doomed_txid, seq));
                            }
                        }
                    }
                }

                // Core's `removeForBlock` clears every block transaction's
                // prioritisation, resident or not: the delta has done its
                // job, and a transaction reorged back in must not get it again.
                inner.fee_deltas.remove(&txid);
            }
            self.sync_unbroadcast_len(&inner);
        }
        let stats = crate::mempool::health::MinedBlockStats {
            height: height as u64,
            block_weight,
            mempool_txs_weight: removed_weight,
        };
        if chain_report {
            self.record_block_health(block_hash, stats);
        } else {
            self.health.lock().merge(block_hash, stats);
        }

        for (txid, seq) in &confirmed {
            self.emit(MempoolEvent::LeaveConfirmed {
                txid: *txid,
                block_hash,
                height,
                mempool_sequence: *seq,
            });
        }
        for (txid, seq) in &evicted_conflicts {
            self.emit(MempoolEvent::LeaveEvicted {
                txid: *txid,
                reason: EvictReason::BlockConflict,
                mempool_sequence: *seq,
            });
        }
    }

    /// Remove mempool transactions invalidated by a chain reorganization.
    ///
    /// Mirrors Bitcoin Core's `removeForReorg`: after the active chain
    /// changes, some previously-valid mempool transactions may have become
    /// invalid because their locktime is no longer satisfied (MTP moved
    /// backwards), they spend an immature coinbase (tip height decreased),
    /// or their BIP 68 sequence locks are no longer met. This function
    /// evicts those transactions and their in-mempool descendants.
    ///
    /// Called during reorg reconciliation after `remove_for_block` has
    /// already evicted confirmations and conflicts from the reconnected
    /// blocks, and after disconnected-block transactions have been
    /// re-offered to the mempool.
    pub fn remove_for_reorg(&self, chain_state: &ChainState) {
        let tip_height = chain_state.tip_height();
        let next_height = tip_height + 1;
        let tip_mtp = chain_state.get_median_time_past(next_height);

        let mut directly_invalid: Vec<Txid> = Vec::new();
        let mut all_to_remove: HashSet<Txid> = HashSet::new();
        let evicted: Vec<(Txid, u64)>;

        {
            let mut inner = self.inner.write();

            // Pass 1: identify directly invalid transactions.
            for (txid, entry) in &inner.entries {
                let tx = &entry.tx;

                // (a) Locktime finality (Core: CheckFinalTxAtTip).
                let locktime = tx.lock_time.to_consensus_u32();
                if locktime > 0
                    && !tx
                        .input
                        .iter()
                        .all(|i| i.sequence == bitcoin::Sequence::MAX)
                {
                    let cutoff = if locktime < 500_000_000 {
                        next_height
                    } else {
                        tip_mtp
                    };
                    if locktime >= cutoff {
                        directly_invalid.push(*txid);
                        continue;
                    }
                }

                let bip68_enforced = (tx.version.0 as u32) >= 2;
                let mut invalid = false;

                for input in &tx.input {
                    // Inputs referencing mempool parents inherit validity
                    // from the parent — cascade-removal handles them.
                    if inner.entries.contains_key(&input.previous_output.txid) {
                        // BIP 68 against a mempool parent: the unconfirmed
                        // parent is treated as confirming at next_height
                        // (matching accept_transaction's convention).
                        if bip68_enforced
                            && !Self::bip68_satisfied(
                                chain_state,
                                input.sequence.0,
                                next_height,
                                next_height,
                                tip_mtp,
                            )
                        {
                            invalid = true;
                            break;
                        }
                        continue;
                    }

                    // Input from chain state.
                    if let Some(coin) = chain_state.get_coin(&input.previous_output) {
                        // (b) Coinbase maturity.
                        if coin.coinbase
                            && next_height.saturating_sub(coin.height) < COINBASE_MATURITY
                        {
                            invalid = true;
                            break;
                        }
                        // (c) BIP 68 sequence locks.
                        if bip68_enforced
                            && !Self::bip68_satisfied(
                                chain_state,
                                input.sequence.0,
                                coin.height,
                                next_height,
                                tip_mtp,
                            )
                        {
                            invalid = true;
                            break;
                        }
                    } else {
                        // UTXO not found and not a mempool parent — the
                        // input no longer exists after the reorg.
                        invalid = true;
                        break;
                    }
                }

                if invalid {
                    directly_invalid.push(*txid);
                }
            }

            // Pass 2: walk descendants of each directly-invalid tx so
            // the whole subgraph is removed atomically.
            for txid in &directly_invalid {
                all_to_remove.insert(*txid);
                let mut queue = vec![*txid];
                let mut buf: Vec<Txid> = Vec::new();
                while let Some(current) = queue.pop() {
                    buf.clear();
                    Self::collect_children(&inner, &current, &mut buf);
                    for &child in &buf {
                        if inner.entries.contains_key(&child) && all_to_remove.insert(child) {
                            queue.push(child);
                        }
                    }
                }
            }

            // Pass 3: remove.
            evicted = Self::remove_entries_locked(&mut inner, &all_to_remove);
            self.sync_unbroadcast_len(&inner);
        }

        // Emit events outside the lock.
        for (txid, seq) in &evicted {
            self.emit(MempoolEvent::LeaveEvicted {
                txid: *txid,
                reason: EvictReason::Reorg,
                mempool_sequence: *seq,
            });
        }

        if !all_to_remove.is_empty() {
            tracing::info!(
                count = all_to_remove.len(),
                "Removed invalid transactions after reorg"
            );
        }
    }

    /// Remove `txids` (and nothing else: the caller has taken in their
    /// descendants), returning the acting ones with the mempool sequence
    /// each removal took, for their `LeaveEvicted` events.
    fn remove_entries_locked<'a>(
        inner: &mut MempoolInner,
        txids: impl IntoIterator<Item = &'a Txid>,
    ) -> Vec<(Txid, u64)> {
        let mut evicted = Vec::new();
        for txid in txids {
            if let Some(entry) = inner.entries.remove(txid) {
                let tx_size = bitcoin::consensus::serialize(&entry.tx).len();
                let seq = inner.account_remove(entry.scope, tx_size);
                for input in &entry.tx.input {
                    inner.spends.remove(&input.previous_output);
                }
                inner.unbroadcast.remove(txid);
                if entry.scope.is_acting() {
                    evicted.push((*txid, seq));
                }
            }
        }
        evicted
    }

    /// The graph [`clusters`] works on: `txids` (sorted here, so the
    /// result does not depend on the caller's order), each with its parents
    /// among them.
    fn cluster_graph(inner: &MempoolInner, txids: Vec<Txid>) -> clusters::Graph {
        Self::cluster_graph_with(inner, txids, |e| modified_fee(e.fee, e.fee_delta) as i64)
    }

    /// [`Self::cluster_graph`], each transaction's fee given by `fee`.
    fn cluster_graph_with(
        inner: &MempoolInner,
        mut txids: Vec<Txid>,
        fee: impl Fn(&MempoolEntry) -> i64,
    ) -> clusters::Graph {
        txids.sort_unstable();
        let index: HashMap<Txid, usize> = txids.iter().enumerate().map(|(i, t)| (*t, i)).collect();
        let mut ff = Vec::with_capacity(txids.len());
        let mut parents = Vec::with_capacity(txids.len());
        for txid in &txids {
            let e = &inner.entries[txid];
            ff.push(crate::mempool::feefrac::FeeFrac::new(
                fee(e),
                e.adjusted_weight() as i64,
            ));
            let mut mine: Vec<usize> =
                e.tx.input
                    .iter()
                    .filter_map(|i| index.get(&i.previous_output.txid).copied())
                    .collect();
            mine.sort_unstable();
            mine.dedup();
            parents.push(mine);
        }
        clusters::Graph { txids, ff, parents }
    }

    /// The acting transactions in Core's mining order, the order
    /// `getrawmempool` lists them in ([`clusters::mining_order`]). Iterating
    /// the map instead gave an order that changed whenever a reorg put the
    /// same transactions back.
    fn acting_mining_order(inner: &MempoolInner) -> Vec<Txid> {
        let acting: Vec<Txid> = inner
            .entries
            .iter()
            .filter(|(_, v)| v.scope.is_acting())
            .map(|(k, _)| *k)
            .collect();
        let g = Self::cluster_graph(inner, acting);
        clusters::mining_order(&g)
            .into_iter()
            .map(|i| g.txids[i])
            .collect()
    }

    /// [`Self::acting_mining_order`], for `getrawmempool`.
    pub fn acting_txids_in_mining_order(&self) -> Vec<Txid> {
        Self::acting_mining_order(&self.inner.read())
    }

    /// The fee and sigop-adjusted weight of the chunk `txid` is mined in
    /// ([`clusters::chunk_feerates`]), for `getmempoolentry`'s
    /// `fees.chunk` and `chunkweight`. The cluster is every acting
    /// transaction `txid` reaches through spends either way. Fees are
    /// modified fees, signed as Core's `GetModifiedFee` is: Core v32.1
    /// reports a chunk a negative `prioritisetransaction` delta drags below
    /// zero with its negative fee, and the chunk then takes in descendants
    /// a clamped zero would leave out. `None` if `txid` is not an acting
    /// entry.
    ///
    /// One linearization answers for the whole cluster, so every member's
    /// chunk goes into `cache`, and a later member of the same call is
    /// answered from it: the verbose views ask once per entry, and would
    /// otherwise linearize a cluster once per member.
    fn chunk_feerate(
        inner: &MempoolInner,
        txid: &Txid,
        cache: &mut ChunkCache,
    ) -> Option<crate::mempool::feefrac::FeeFrac> {
        let acting = |t: &Txid| inner.entries.get(t).is_some_and(|e| e.scope.is_acting());
        if !acting(txid) {
            return None;
        }
        if let Some(ff) = cache.0.get(txid) {
            return Some(*ff);
        }
        let g = Self::signed_cluster_graph(inner, txid);
        let chunks = clusters::chunk_feerates(&g);
        cache
            .0
            .extend(g.txids.iter().copied().zip(chunks.iter().copied()));
        Some(cache.0[txid])
    }

    /// The cluster of the acting transaction `txid`: every acting
    /// transaction it reaches through spends either way, with modified
    /// fees signed as Core's `GetModifiedFee` is (see
    /// [`Self::chunk_feerate`]).
    fn signed_cluster_graph(inner: &MempoolInner, txid: &Txid) -> clusters::Graph {
        let acting = |t: &Txid| inner.entries.get(t).is_some_and(|e| e.scope.is_acting());
        let mut cluster: HashSet<Txid> = HashSet::from([*txid]);
        let mut queue = vec![*txid];
        let mut buf: Vec<Txid> = Vec::new();
        while let Some(current) = queue.pop() {
            buf.clear();
            Self::collect_children(inner, &current, &mut buf);
            buf.extend(
                inner.entries[&current]
                    .tx
                    .input
                    .iter()
                    .map(|i| i.previous_output.txid),
            );
            for next in buf.drain(..) {
                if acting(&next) && cluster.insert(next) {
                    queue.push(next);
                }
            }
        }
        Self::cluster_graph_with(inner, cluster.into_iter().collect(), |e| {
            signed_modified_fee(e.fee, e.fee_delta)
        })
    }

    /// Core's `getmempoolcluster`: the cluster of the acting transaction
    /// `txid` as its chunks, in linearization order, each with its
    /// transactions and its summed modified fee and sigop-adjusted weight
    /// ([`clusters::cluster_chunks`]). Fees are signed, as for the chunk
    /// fields of `getmempoolentry`. `None` if `txid` is not an acting
    /// entry: a quarantined transaction is as invisible here as in
    /// `getmempoolentry`.
    pub fn mempool_cluster(
        &self,
        txid: &Txid,
    ) -> Option<Vec<(Vec<Txid>, crate::mempool::feefrac::FeeFrac)>> {
        let inner = self.inner.read();
        if !inner.entries.get(txid).is_some_and(|e| e.scope.is_acting()) {
            return None;
        }
        let g = Self::signed_cluster_graph(&inner, txid);
        Some(
            clusters::cluster_chunks(&g)
                .into_iter()
                .map(|(txs, ff)| (txs.into_iter().map(|i| g.txids[i]).collect(), ff))
                .collect(),
        )
    }

    /// Core's `getmempoolfeeratediagram` (`CTxMemPool::GetFeerateDiagram`):
    /// the cumulative modified fee and sigop-adjusted weight after each
    /// chunk of the acting mempool, in mining order, from zero
    /// ([`clusters::feerate_diagram`]). Fees are signed, as Core's are.
    pub fn feerate_diagram(&self) -> Vec<crate::mempool::feefrac::FeeFrac> {
        let inner = self.inner.read();
        let acting: Vec<Txid> = inner
            .entries
            .iter()
            .filter(|(_, v)| v.scope.is_acting())
            .map(|(k, _)| *k)
            .collect();
        let g =
            Self::cluster_graph_with(&inner, acting, |e| signed_modified_fee(e.fee, e.fee_delta));
        clusters::feerate_diagram(&g)
    }

    /// Core's trim after a reorg (`UpdateTransactionsFromBlock`, then
    /// `TxGraph::Trim`): `returned`, the transactions a reorg put back,
    /// now share clusters with the mempool transactions that already spent
    /// them, and a cluster past the cluster limits is cut back as
    /// [`clusters::trim`] describes. Each was within the limits when it
    /// came back; it is joining its spenders that can pass them. Removed
    /// transactions leave as [`EvictReason::Reorg`]. Core removes them as
    /// `SIZELIMIT`, which its notifications do not carry.
    pub fn trim_reorged_clusters(&self, returned: &[Txid]) {
        let (max_count, max_weight) = {
            let cfg = self.config.read();
            (
                cfg.max_cluster_count,
                cfg.max_cluster_vsize.saturating_mul(4),
            )
        };
        let evicted = {
            let mut inner = self.inner.write();
            // The clusters the returned transactions are in.
            let mut region: HashSet<Txid> = HashSet::new();
            let mut queue: Vec<Txid> = returned
                .iter()
                .filter(|t| inner.entries.contains_key(*t) && region.insert(**t))
                .copied()
                .collect();
            let mut buf: Vec<Txid> = Vec::new();
            while let Some(current) = queue.pop() {
                buf.clear();
                Self::collect_children(&inner, &current, &mut buf);
                buf.extend(
                    inner.entries[&current]
                        .tx
                        .input
                        .iter()
                        .map(|i| i.previous_output.txid),
                );
                for next in buf.drain(..) {
                    if inner.entries.contains_key(&next) && region.insert(next) {
                        queue.push(next);
                    }
                }
            }
            if region.is_empty() {
                return;
            }
            let g = Self::cluster_graph(&inner, region.into_iter().collect());
            let returned: HashSet<&Txid> = returned.iter().collect();
            let is_returned: Vec<bool> = g.txids.iter().map(|t| returned.contains(t)).collect();
            let mut doomed: Vec<Txid> = clusters::trim(&g, &is_returned, max_count, max_weight)
                .into_iter()
                .map(|i| g.txids[i])
                .collect();
            doomed.sort_unstable();
            if !doomed.is_empty() {
                tracing::info!(
                    count = doomed.len(),
                    "Removed transactions past the cluster limits after a reorg"
                );
            }
            let evicted = Self::remove_entries_locked(&mut inner, &doomed);
            self.sync_unbroadcast_len(&inner);
            evicted
        };
        for (txid, seq) in evicted {
            self.emit(MempoolEvent::LeaveEvicted {
                txid,
                reason: EvictReason::Reorg,
                mempool_sequence: seq,
            });
        }
    }

    /// Get a transaction by txid.
    pub fn get(&self, txid: &Txid) -> Option<MempoolEntry> {
        self.inner.read().entries.get(txid).cloned()
    }

    /// The admission time (`MempoolEntry::time`) of each of `txids` that is
    /// in the pool, under one read lock and without cloning any transaction.
    /// A txid not in the pool is left out. Lets a reader order a large set of
    /// entries and then fetch only the few it serves.
    pub fn admission_times(&self, txids: &[Txid]) -> Vec<(Txid, u64)> {
        let inner = self.inner.read();
        txids
            .iter()
            .filter_map(|txid| inner.entries.get(txid).map(|entry| (*txid, entry.time)))
            .collect()
    }

    /// Get a transaction, and its txid, by wtxid: the id a BIP 339 peer
    /// announces and requests by. A resident transaction with the same txid
    /// and another witness is not a match.
    pub fn get_by_wtxid(&self, wtxid: &Wtxid) -> Option<(Txid, MempoolEntry)> {
        let inner = self.inner.read();
        let txid = inner.entries.txid_of(wtxid)?;
        inner.entries.get(&txid).map(|e| (txid, e.clone()))
    }

    /// The txid of the resident transaction whose wtxid is `wtxid`, without
    /// cloning it.
    pub fn txid_of_wtxid(&self, wtxid: &Wtxid) -> Option<Txid> {
        self.inner.read().entries.txid_of(wtxid)
    }

    /// Adjust the fee delta for a transaction (for mining priority).
    ///
    /// Matches Bitcoin Core's `PrioritiseTransaction`: the delta is stored
    /// even if the txid is not (yet) in the mempool — it will be applied
    /// when the tx is later admitted. Successive calls stack (saturating).
    ///
    /// `Ok(true)` if the transaction was already in the mempool. Core refuses
    /// to prioritise a transaction carrying dust outputs, because ephemeral
    /// dust is only relayable while the transaction stays 0-fee. The refusal
    /// is decided *before* the delta is stored, so a rejected call leaves no
    /// delta behind to be applied on a later admission.
    pub fn prioritise_transaction(
        &self,
        txid: &Txid,
        fee_delta: i64,
    ) -> Result<bool, MempoolError> {
        // Snapshot the rate before taking `inner`: `config` is a leaf lock and
        // must never be acquired while `inner` is held.
        let dust_relay_fee = self.config.read().dust_relay_fee;
        let mut inner = self.inner.write();
        if let Some(entry) = inner.entries.get(txid)
            && Self::tx_has_dust_outputs(&entry.tx, dust_relay_fee)
        {
            return Err(MempoolError::Validation(
                "Priority is not supported for transactions with dust outputs.".to_string(),
            ));
        }
        // Update the persistent delta map (stacks on previous calls).
        let stored = inner.fee_deltas.entry(*txid).or_insert(0);
        *stored = stored.saturating_add(fee_delta);
        if *stored == 0 {
            inner.fee_deltas.remove(txid);
        }
        // If the tx is already in the pool, update its live entry too.
        if let Some(entry) = inner.entries.get_mut(txid) {
            entry.fee_delta = entry.fee_delta.saturating_add(fee_delta);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Returns all prioritised transactions: both in-mempool entries with a
    /// nonzero fee_delta and pending (not-yet-seen) priority deltas.
    ///
    /// Core's `getprioritisedtransactions` format: `{ txid: { fee_delta, in_mempool } }`.
    /// Every recorded `prioritisetransaction` delta: `(delta, in_mempool,
    /// modified_fee)`. `modified_fee` is the base fee plus the delta, in
    /// satoshis, and is present only for a transaction in the mempool, as in
    /// Core.
    pub fn get_prioritised_transactions(&self) -> HashMap<Txid, (i64, bool, Option<i64>)> {
        let inner = self.inner.read();
        let mut result = HashMap::new();
        // In-mempool entries with a nonzero delta
        for (txid, entry) in &inner.entries {
            if entry.fee_delta != 0 {
                let modified = (entry.fee as i64).saturating_add(entry.fee_delta);
                result.insert(*txid, (entry.fee_delta, true, Some(modified)));
            }
        }
        // Pending deltas for transactions that are *not* in the mempool.
        // `fee_deltas` keeps the delta for a resident transaction too, so an
        // unconditional insert here overwrote the record above and reported
        // `in_mempool: false` for every prioritised transaction in the pool —
        // the opposite of what the field means.
        for (txid, delta) in &inner.fee_deltas {
            if !inner.entries.contains_key(txid) {
                result.insert(*txid, (*delta, false, None));
            }
        }
        result
    }

    /// Check whether a transaction has any dust outputs (below the threshold
    /// for their script type at `dust_relay_fee`). Used by ephemeral dust
    /// policy and the `prioritisetransaction` guard.
    ///
    /// The rate is a parameter rather than `policy::DUST_RELAY_FEE_RATE` so
    /// that `-dustrelayfee` reaches every dust decision. A rate of 0 makes
    /// every threshold 0, which is Core's way of switching dust off.
    fn tx_has_dust_outputs(tx: &Transaction, dust_relay_fee: u64) -> bool {
        for output in &tx.output {
            if output.script_pubkey.is_op_return() {
                continue;
            }
            let threshold = policy::dust_threshold_with_rate(&output.script_pubkey, dust_relay_fee);
            if output.value.to_sat() < threshold {
                return true;
            }
        }
        false
    }

    /// Get all txids in the mempool — the **union** of the acting and
    /// quarantine classes.
    ///
    /// This is the unfiltered view. Only consumers that must see every held
    /// transaction may use it: compact-block reconstruction
    /// ([`crate::net::compact::try_reconstruct`], which reconstructs blocks
    /// from *any* tx we hold), mempool persistence, and the quarantine-aware
    /// observability surfaces. The **assist** paths (relay, BIP35, `getdata`,
    /// rebroadcast, templates, the smart-fee simulator) must NOT use this —
    /// they take a scope-filtered view ([`Self::get_template_entries`] for the
    /// template/fee paths; per-entry [`QuarantineScope::assists_relay`] checks
    /// for the relay paths). Mixing these up is a silent correctness bug
    /// (design §2.4), so the divergence is documented at the source.
    /// What `mempool.dat` holds: every entry, and the `prioritisetransaction`
    /// deltas of transactions not in the pool, read under one lock. Read
    /// separately, an eviction between the two put a delta in both its
    /// entry's record and the deltas list, and the load applied it twice; an
    /// admission between them put it in neither.
    pub fn persist_snapshot(&self) -> PersistSnapshot {
        let inner = self.inner.read();
        let entries = inner.entries.iter().map(|(k, v)| (*k, v.clone())).collect();
        let deltas = inner
            .fee_deltas
            .iter()
            .filter(|(txid, _)| !inner.entries.contains_key(*txid))
            .map(|(txid, delta)| (*txid, *delta))
            .collect();
        (entries, deltas)
    }

    pub fn get_all_entries(&self) -> Vec<(Txid, MempoolEntry)> {
        self.inner
            .read()
            .entries
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// Entries in the **acting class** only — every transaction the node is
    /// fully assisting (`scope.is_acting()`): both relayed and mineable.
    ///
    /// This is the view every **standard wallet-serving read surface** presents
    /// (design §6.1/§10): `getrawmempool`, `getmempoolinfo`, `getmempoolentry`,
    /// the address index, the mempool history snapshot, Electrum/Esplora, the
    /// standard MCP mempool tools. To each of these the node behaves exactly
    /// like a Core node whose relay policy refused the transaction — the
    /// quarantine class is invisible, not even surfaced as extension fields.
    /// Consumers that *want* the quarantine view ask for it by name through the
    /// dedicated extension surfaces (`getquarantineinfo`/`listquarantine`/
    /// `getquarantineentry`, PR 7b). Until a policy is loaded every scope is
    /// empty, so this equals the union and behavior is byte-identical.
    /// The acting txids and the mempool sequence number, read under one
    /// lock so the number describes exactly that set (Core's
    /// `MempoolToJSON` with `mempool_sequence`).
    /// The mempool sequence alone: Core's `GetTransactionsUpdated`, which a
    /// `getblocktemplate` long poll compares.
    pub fn mempool_sequence(&self) -> u64 {
        self.inner.read().sequence
    }

    pub fn acting_txids_with_sequence(&self) -> (Vec<Txid>, u64) {
        let inner = self.inner.read();
        (Self::acting_mining_order(&inner), inner.sequence)
    }

    /// The number of acting-class transactions, without copying any of
    /// them. The unauthenticated Esplora root route counts the mempool on
    /// every request, and [`Self::get_acting_entries`] would deep-copy every
    /// transaction to do it.
    pub fn acting_count(&self) -> usize {
        self.inner
            .read()
            .entries
            .values()
            .filter(|v| v.scope.is_acting())
            .count()
    }

    /// Visit every acting-class entry under one read lock, without copying
    /// it. For read surfaces that need a few fields of each entry: `f` runs
    /// with the lock held, so it must be cheap and must not call back into
    /// the mempool.
    pub fn for_each_acting(&self, mut f: impl FnMut(&Txid, &MempoolEntry)) {
        let inner = self.inner.read();
        for (txid, entry) in inner.entries.iter().filter(|(_, v)| v.scope.is_acting()) {
            f(txid, entry);
        }
    }

    /// The acting-class spender of each of `txid`'s first `n_outputs`
    /// outputs that one has, as `vout -> (spending txid, input index)`, read
    /// under one lock so every output is answered from the same mempool.
    /// Costs one index lookup per output; nothing is copied but the result.
    pub fn acting_spenders_of_outputs(
        &self,
        txid: &Txid,
        n_outputs: u32,
    ) -> HashMap<u32, (Txid, u32)> {
        let inner = self.inner.read();
        let mut out = HashMap::new();
        for vout in 0..n_outputs {
            let outpoint = OutPoint { txid: *txid, vout };
            let Some(spender) = inner.spends.get(&outpoint) else {
                continue;
            };
            let Some(entry) = inner.entries.get(spender).filter(|e| e.scope.is_acting()) else {
                continue;
            };
            if let Some(vin) = entry
                .tx
                .input
                .iter()
                .position(|i| i.previous_output == outpoint)
            {
                out.insert(vout, (*spender, vin as u32));
            }
        }
        out
    }

    pub fn get_acting_entries(&self) -> Vec<(Txid, MempoolEntry)> {
        self.inner
            .read()
            .entries
            .iter()
            .filter(|(_, v)| v.scope.is_acting())
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// Entries eligible for the **template** assist path — block-template
    /// assembly ([`crate::mining::template::create_template`]) and the mempool
    /// smart-fee simulator ([`crate::mempool::fee::FeeEstimator::cached_mempool_estimate`]).
    ///
    /// Filters [`Self::get_all_entries`] down to entries whose scope
    /// [`assists_template`](QuarantineScope::assists_template) — i.e. excludes
    /// transactions quarantined `on template` (those we hold but will never
    /// mine). The fee simulator shares this exact view so it never quotes fees
    /// for transactions the node would not include in a block (design §2.4).
    /// Until a policy is loaded every scope is empty, so this equals the union.
    pub fn get_template_entries(&self) -> Vec<(Txid, MempoolEntry)> {
        self.inner
            .read()
            .entries
            .iter()
            .filter(|(_, v)| v.scope.assists_template())
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// `(txid, wtxid)` of every mempool entry whose fee rate is at least
    /// `min_fee_rate` (sat/kvB). Used to answer a BIP35 `mempool` request
    /// without cloning every entry's transaction; the caller announces by
    /// whichever id the peer relays by (BIP 339).
    ///
    /// BIP35 is a **relay** assist path (we are announcing our mempool to a
    /// peer), so quarantine-relay entries are excluded — the node never
    /// advertises a transaction it has declined to gossip (design §2.4/§6.1).
    pub fn relay_ids_above_feerate(&self, min_fee_rate: u64) -> Vec<(Txid, Wtxid)> {
        self.inner
            .read()
            .entries
            .iter_with_wtxid()
            .filter(|(_, _, e)| e.scope.assists_relay() && e.fee_rate >= min_fee_rate)
            .map(|(txid, wtxid, _)| (txid, wtxid))
            .collect()
    }

    /// For a flush of transaction announcements: each of `wtxids` that is in
    /// the pool and may be relayed, with what orders it (Core's
    /// `CompareDepthAndScore`: ancestor count, then modified feerate) and the
    /// feerate a peer's `feefilter` is checked against. One read lock. A
    /// relay-quarantined entry is left out, as one no longer in the pool is.
    pub fn relay_candidates(&self, wtxids: &[Wtxid]) -> Vec<crate::net::tx_relay::Candidate> {
        let inner = self.inner.read();
        let mut ancestors = HashSet::new();
        let mut queue = Vec::new();
        wtxids
            .iter()
            .filter_map(|wtxid| {
                let txid = inner.entries.txid_of(wtxid)?;
                let entry = inner
                    .entries
                    .get(&txid)
                    .filter(|e| e.scope.assists_relay())?;
                Self::collect_ancestors(&inner, &txid, &mut ancestors, &mut queue);
                Some(crate::net::tx_relay::Candidate {
                    wtxid: *wtxid,
                    txid,
                    ancestors: ancestors.len() as u64 + 1,
                    modified_fee: signed_modified_fee(entry.fee, entry.fee_delta),
                    vsize: Self::entry_vsize(entry) as u64,
                    fee_rate: entry.fee_rate,
                })
            })
            .collect()
    }

    /// Cheap O(1) lookup: which mempool tx (and which input vin) consumes
    /// `outpoint`? Returns `None` if the outpoint is not consumed by any
    /// mempool tx. Used by Esplora's `/tx/:txid/outspend/:vout` so the
    /// single-output path doesn't have to clone the whole mempool to
    /// answer one question (review M4).
    ///
    /// The outer lookup hits the existing `spends` index in O(1); the
    /// inner walk over the spending tx's inputs is bounded by that
    /// tx's own input count, not by mempool size.
    pub fn spending_tx(&self, outpoint: &OutPoint) -> Option<(Txid, u32)> {
        let inner = self.inner.read();
        let spending_txid = *inner.spends.get(outpoint)?;
        let entry = inner.entries.get(&spending_txid)?;
        let vin = entry
            .tx
            .input
            .iter()
            .position(|i| i.previous_output == *outpoint)? as u32;
        Some((spending_txid, vin))
    }

    /// What the acting class says about `outpoint`, read under one lock:
    /// the mempool half of Core's `CCoinsViewMemPool`, which `gettxout`
    /// reads. A quarantined transaction is invisible here, as on every
    /// standard surface (§6.1).
    pub fn acting_view_of(&self, outpoint: &OutPoint) -> ActingOutpointView {
        let inner = self.inner.read();
        if let Some(spender) = inner.spends.get(outpoint)
            && inner
                .entries
                .get(spender)
                .is_some_and(|e| e.scope.is_acting())
        {
            return ActingOutpointView::Spent;
        }
        let Some(entry) = inner
            .entries
            .get(&outpoint.txid)
            .filter(|e| e.scope.is_acting())
        else {
            return ActingOutpointView::NotInPool;
        };
        let output = entry.tx.output.get(outpoint.vout as usize).cloned();
        let mut rests_on = Vec::new();
        let mut seen: HashSet<Txid> = HashSet::from([outpoint.txid]);
        let mut walk = vec![outpoint.txid];
        while let Some(txid) = walk.pop() {
            let Some(e) = inner.entries.get(&txid) else {
                continue;
            };
            for input in &e.tx.input {
                let parent = input.previous_output.txid;
                if inner.entries.contains_key(&parent) {
                    if seen.insert(parent) {
                        walk.push(parent);
                    }
                } else {
                    rests_on.push(input.previous_output);
                }
            }
        }
        ActingOutpointView::Created { output, rests_on }
    }

    /// Like [`spending_tx`](Self::spending_tx) but only reports a spender in the
    /// *acting* class (design §6.1): a relay-quarantined spender must stay
    /// invisible on standard read surfaces, exactly as it is absent from
    /// `getrawmempool` and the batched `/outspends` index
    /// (`build_mempool_spent_index`). Used by Esplora's single-output
    /// `/tx/:txid/outspend/:vout` so the single and batched outspend paths agree.
    /// (Infectious propagation means an acting tx can never have a quarantined
    /// ancestor, so this never hides a legitimately-relayed spend.)
    pub fn spending_tx_acting(&self, outpoint: &OutPoint) -> Option<(Txid, u32)> {
        let inner = self.inner.read();
        let spending_txid = *inner.spends.get(outpoint)?;
        let entry = inner.entries.get(&spending_txid)?;
        if !entry.scope.is_acting() {
            return None;
        }
        let vin = entry
            .tx
            .input
            .iter()
            .position(|i| i.previous_output == *outpoint)? as u32;
        Some((spending_txid, vin))
    }

    /// The acting transaction spending each of `outpoints`, all read under
    /// one lock: Core's `GetConflictTx` over `gettxspendingprevout`'s
    /// outputs, which Core answers holding `mempool.cs` throughout, on the
    /// same acting view as [`Self::spending_tx_acting`]. One snapshot, so a
    /// replacement cannot land between two outputs and name spenders that
    /// were never in the mempool together.
    ///
    /// The spenders come back as txids. With `with_tx`, each distinct
    /// spender's transaction is cloned once, however many of the outputs
    /// it spends: a request naming one output many times must not copy a
    /// large transaction as many times under the lock.
    pub fn spending_transactions_acting(
        &self,
        outpoints: &[OutPoint],
        with_tx: bool,
    ) -> (Vec<Option<Txid>>, HashMap<Txid, Transaction>) {
        let inner = self.inner.read();
        let mut txs: HashMap<Txid, Transaction> = HashMap::new();
        let spenders = outpoints
            .iter()
            .map(|outpoint| {
                let txid = *inner.spends.get(outpoint)?;
                let entry = inner.entries.get(&txid)?;
                if !entry.scope.is_acting() {
                    return None;
                }
                if with_tx {
                    txs.entry(txid).or_insert_with(|| entry.tx.clone());
                }
                Some(txid)
            })
            .collect();
        (spenders, txs)
    }

    /// Remove transactions that have been in the mempool longer than the expiry time.
    /// Returns the number of transactions removed.
    pub fn remove_expired(&self) -> usize {
        let now = crate::time::now_secs();

        // Snapshot the policy field BEFORE locking `inner`, so the policy lock
        // is never held while `inner` is. This keeps the policy lock a leaf
        // (acquire → read → release) and the lock order uniform across the pool,
        // so a concurrent `reload_policy` (config.write) can never form a lock
        // cycle with the mempool lock.
        let expiry_secs = self.config.read().expiry_secs;
        // An entry has expired when it entered before this.
        let cutoff = now.saturating_sub(expiry_secs);
        let mut expired_txids: Vec<(Txid, u64)> = Vec::new();
        {
            let mut inner = self.inner.write();
            if !inner.entries.may_hold_older_than(cutoff) {
                return 0;
            }
            let mut oldest_kept = u64::MAX;
            let mut expired: Vec<Txid> = Vec::new();
            for (txid, entry) in inner.entries.iter() {
                if entry.time < cutoff {
                    expired.push(*txid);
                } else {
                    oldest_kept = oldest_kept.min(entry.time);
                }
            }
            // Every entry left is one of those kept above, or none at all.
            inner.entries.set_time_floor(oldest_kept);
            // An expired transaction takes its descendants with it, as Core's
            // `CTxMemPool::Expire` does: a child left behind spends an output
            // the pool no longer has, and a block template would include it.
            let mut seen: HashSet<Txid> = expired.iter().copied().collect();
            let mut i = 0;
            while i < expired.len() {
                if let Some(entry) = inner.entries.get(&expired[i]) {
                    let parent = expired[i];
                    for vout in 0..entry.tx.output.len() as u32 {
                        if let Some(child) = inner.spends.get(&OutPoint { txid: parent, vout })
                            && seen.insert(*child)
                        {
                            expired.push(*child);
                        }
                    }
                }
                i += 1;
            }

            for txid in &expired {
                if let Some(entry) = inner.entries.remove(txid) {
                    let tx_size = bitcoin::consensus::serialize(&entry.tx).len();
                    let seq = inner.account_remove(entry.scope, tx_size);
                    for input in &entry.tx.input {
                        inner.spends.remove(&input.previous_output);
                    }
                    inner.unbroadcast.remove(txid);
                    expired_txids.push((*txid, seq));
                }
            }
            self.sync_unbroadcast_len(&inner);
        }

        let count = expired_txids.len();
        for (txid, seq) in &expired_txids {
            self.emit(MempoolEvent::LeaveEvicted {
                txid: *txid,
                reason: EvictReason::Expiry,
                mempool_sequence: *seq,
            });
        }

        if count > 0 {
            tracing::info!(count, "Expired transactions removed from mempool");
        }

        count
    }

    /// Fill `out` with the transitive in-mempool ancestors of `txid`, using
    /// `queue` as scratch. Both are cleared on entry so a caller can reuse one
    /// pair of allocations across a whole-mempool sweep.
    ///
    /// The walk is deliberately **not** scope-filtered: it matches the
    /// historical `get_ancestors` shape, where the caller filters the result.
    /// Filtering during the walk would additionally cut off any acting
    /// ancestor reachable only *through* a quarantined one. Infectious
    /// propagation (design §3) says that cannot happen, but the rollups below
    /// are a reporting surface, not a place to lean on an invariant.
    ///
    /// Assumes the caller already holds the inner lock.
    fn collect_ancestors(
        inner: &MempoolInner,
        txid: &Txid,
        out: &mut HashSet<Txid>,
        queue: &mut Vec<Txid>,
    ) {
        out.clear();
        queue.clear();
        let Some(entry) = inner.entries.get(txid) else {
            return;
        };
        for input in &entry.tx.input {
            let parent = input.previous_output.txid;
            if inner.entries.contains_key(&parent) && out.insert(parent) {
                queue.push(parent);
            }
        }
        while let Some(anc_txid) = queue.pop() {
            if let Some(anc) = inner.entries.get(&anc_txid) {
                for input in &anc.tx.input {
                    let grandparent = input.previous_output.txid;
                    if inner.entries.contains_key(&grandparent) && out.insert(grandparent) {
                        queue.push(grandparent);
                    }
                }
            }
        }
    }

    /// Fill `out` with the transitive in-mempool descendants of `txid` via the
    /// `spends` reverse index. `queue` and `buf` are scratch. See
    /// [`Self::collect_ancestors`] for why the walk is not scope-filtered.
    ///
    /// Assumes the caller already holds the inner lock.
    fn collect_descendants(
        inner: &MempoolInner,
        txid: &Txid,
        out: &mut HashSet<Txid>,
        queue: &mut Vec<Txid>,
        buf: &mut Vec<Txid>,
    ) {
        out.clear();
        queue.clear();
        if !inner.entries.contains_key(txid) {
            return;
        }
        queue.push(*txid);
        while let Some(current) = queue.pop() {
            buf.clear();
            Self::collect_children(inner, &current, buf);
            for &child in buf.iter() {
                if child != *txid && inner.entries.contains_key(&child) && out.insert(child) {
                    queue.push(child);
                }
            }
        }
    }

    /// An entry's virtual size as Core reports it (`GetVirtualTransactionSize`,
    /// src/policy/policy.cpp): its weight divided by four, rounded up.
    fn entry_vsize(entry: &MempoolEntry) -> usize {
        policy::weight_to_vsize(entry.adjusted_weight()) as usize
    }

    /// Estimated heap memory one entry occupies, for `getmempoolinfo.usage`.
    ///
    /// Core reports `DynamicMemoryUsage`, which its allocator-aware
    /// `memusage` helpers add up exactly. satd has no such accounting, so
    /// this counts what the entry holds: the entry itself and its slot in
    /// the txid and wtxid maps, each input and output with its script and
    /// witness bytes, the retained prevout metadata, and one `spends` slot
    /// per input. It ignores allocator rounding and spare capacity, so it
    /// is a lower bound, but it moves with the pool the way Core's number
    /// does.
    fn estimated_memory_usage(entry: &MempoolEntry) -> usize {
        use std::mem::size_of;
        let tx = &entry.tx;
        let inputs: usize = tx
            .input
            .iter()
            .map(|i| {
                size_of::<bitcoin::TxIn>()
                    + i.script_sig.len()
                    + i.witness.size()
                    + size_of::<(OutPoint, Txid)>()
            })
            .sum();
        let outputs: usize = tx
            .output
            .iter()
            .map(|o| size_of::<TxOut>() + o.script_pubkey.len())
            .sum();
        let prevouts = entry.prev_scripthashes.len() * size_of::<Scripthash>()
            + entry.prev_amounts.len() * size_of::<u64>()
            + entry
                .prev_scripts
                .iter()
                .map(|s| size_of::<ScriptBuf>() + s.len())
                .sum::<usize>();
        size_of::<(Txid, MempoolEntry)>() + size_of::<(Wtxid, Txid)>() + inputs + outputs + prevouts
    }

    /// Acting-class rollup over a relative set: `(count, vsize, fees)`, where
    /// `vsize` and `fees` include the subject transaction itself and `count`
    /// does not. `fees` are modified fees, as Core's `CalculateAncestorData`
    /// sums them. Quarantined relatives are excluded from all three (design
    /// §6.1): the standard surface must never leak the quarantine class.
    ///
    /// Assumes the caller already holds the inner lock.
    fn acting_rollup(
        inner: &MempoolInner,
        relatives: &HashSet<Txid>,
        self_vsize: usize,
        self_fee: i64,
    ) -> (usize, usize, i64) {
        let mut count = 0usize;
        let mut vsize = self_vsize;
        let mut fees = self_fee;
        for r in relatives {
            if let Some(e) = inner.entries.get(r)
                && e.scope.is_acting()
            {
                count += 1;
                vsize += Self::entry_vsize(e);
                fees = fees.saturating_add(signed_modified_fee(e.fee, e.fee_delta));
            }
        }
        (count, vsize, fees)
    }

    /// Get the set of in-mempool ancestors for a transaction.
    pub fn get_ancestors(&self, txid: &Txid) -> Option<HashSet<Txid>> {
        let inner = self.inner.read();
        if !inner.entries.contains_key(txid) {
            return None;
        }
        let mut ancestors = HashSet::new();
        let mut queue: Vec<Txid> = Vec::new();
        Self::collect_ancestors(&inner, txid, &mut ancestors, &mut queue);
        Some(ancestors)
    }

    /// Get the set of in-mempool descendants for a transaction.
    /// Append the direct in-mempool children of `txid` — transactions that
    /// spend any of its outputs — to `buf`, via the `spends` reverse index.
    /// O(#outputs), no full-mempool scan. May append the same child more than
    /// once (a child can spend several of `txid`'s outputs); callers dedup.
    /// Assumes the caller already holds the inner lock.
    fn collect_children(inner: &MempoolInner, txid: &Txid, buf: &mut Vec<Txid>) {
        let Some(entry) = inner.entries.get(txid) else {
            return;
        };
        let n_outs = entry.tx.output.len() as u32;
        for vout in 0..n_outs {
            if let Some(&child) = inner.spends.get(&OutPoint { txid: *txid, vout }) {
                buf.push(child);
            }
        }
    }

    /// Transitive in-mempool ancestor and descendant counts of `txid`, each
    /// capped: a walk stops as soon as its count exceeds `cap`, so the answer
    /// is exact up to `cap` and means "more than `cap`" beyond it. Core's
    /// `CheckConflictTopology` only asks whether a cluster is bigger than
    /// two, and this runs under the write lock, so counting further would be
    /// work a peer can ask for.
    fn relatives_capped(inner: &MempoolInner, txid: &Txid, cap: usize) -> (usize, usize) {
        let mut ancestors: HashSet<Txid> = HashSet::new();
        let mut queue: Vec<Txid> = vec![*txid];
        'up: while let Some(t) = queue.pop() {
            let Some(e) = inner.entries.get(&t) else {
                continue;
            };
            for input in &e.tx.input {
                let p = input.previous_output.txid;
                if inner.entries.contains_key(&p) && ancestors.insert(p) {
                    if ancestors.len() > cap {
                        break 'up;
                    }
                    queue.push(p);
                }
            }
        }
        let mut descendants: HashSet<Txid> = HashSet::new();
        let mut queue: Vec<Txid> = vec![*txid];
        let mut buf: Vec<Txid> = Vec::new();
        'down: while let Some(t) = queue.pop() {
            Self::collect_children(inner, &t, &mut buf);
            for c in buf.drain(..) {
                if inner.entries.contains_key(&c) && descendants.insert(c) {
                    if descendants.len() > cap {
                        break 'down;
                    }
                    queue.push(c);
                }
            }
        }
        (ancestors.len(), descendants.len())
    }

    /// Every replace-by-fee rule, in Core's order — Rule 5 (cluster count),
    /// the opt-in signalling gate, the eviction set, the
    /// spends-a-conflict refusal, Rules 3 and 4 (`PaysForRBF`), and the
    /// feerate-diagram comparison (`ImprovesFeerateDiagram`).
    ///
    /// `ancestors` must be the *transitive* in-mempool ancestor set, from
    /// [`Self::expand_ancestors`]: the replacement's chunk is built over it.
    ///
    /// One function so `accept_transaction` and `test_accept` cannot answer
    /// differently. They were two near-identical copies, which is the shape a
    /// "`testmempoolaccept` and `sendrawtransaction` disagree" bug takes: any
    /// fix to one is a coin flip on whether the other gets it.
    ///
    /// Returns the set of transactions the replacement would evict.
    /// Expand `ancestors` — a transaction's direct in-mempool parents — to
    /// the full transitive set.
    ///
    /// The walk stops once the set and the transaction pass the cluster
    /// count limit. It refuses nothing: the ancestors are part of the
    /// cluster, so [`Self::check_cluster_limits`] refuses that transaction
    /// later. That is where Core refuses it: after the replacement checks,
    /// or inside them ahead of the diagram, with no ancestor count of its
    /// own ahead of them. A set cut short is never used past that refusal.
    ///
    /// One function for `accept_transaction` and `test_accept`. The RBF
    /// diagram is built over this set, so the two have to hand `rbf_check`
    /// the same one.
    fn expand_ancestors(inner: &MempoolInner, cfg: &MempoolConfig, ancestors: &mut HashSet<Txid>) {
        if ancestors.is_empty() {
            return;
        }
        let mut queue: Vec<Txid> = ancestors.iter().copied().collect();
        while let Some(ancestor_txid) = queue.pop() {
            if let Some(ancestor) = inner.entries.get(&ancestor_txid) {
                for anc_input in &ancestor.tx.input {
                    let grandparent = anc_input.previous_output.txid;
                    if inner.entries.contains_key(&grandparent) && ancestors.insert(grandparent) {
                        queue.push(grandparent);
                    }
                }
            }
            if ancestors.len() + 1 > cfg.max_cluster_count {
                return;
            }
        }
    }

    /// Core v31's cluster limits (`CheckMemPoolPolicyLimits`, after
    /// `ReplacementChecks`): with `tx` in and `evicted` out, the cluster `tx`
    /// joins may hold at most `max_cluster_count` transactions and
    /// `max_cluster_vsize` sigop-adjusted vbytes. Refused as
    /// `too-large-cluster`.
    ///
    /// The cluster is everything connected to `tx` through spends, in either
    /// direction: a parent's other children count, and so do theirs. The
    /// ancestor and descendant sets alone missed that, so a parent took any
    /// number of children. The walk stops as soon as either limit is passed,
    /// so it visits at most `max_cluster_count` transactions.
    fn check_cluster_limits(
        inner: &MempoolInner,
        cfg: &MempoolConfig,
        mempool_parents: &[Txid],
        adj_weight: u64,
        evicted: &HashSet<Txid>,
        reorg_returned: Option<&HashSet<Txid>>,
    ) -> Result<(), MempoolError> {
        // Core's txgraph counts weight against `cluster_size_vbytes * 4`.
        let max_weight = cfg.max_cluster_vsize.saturating_mul(4);
        let mut count = 1usize;
        let mut weight = adj_weight;
        let oversized =
            |count: usize, weight: u64| count > cfg.max_cluster_count || weight > max_weight;
        if oversized(count, weight) {
            return Err(MempoolError::TooLongMempoolChain);
        }
        let mut seen: HashSet<Txid> = HashSet::new();
        let mut queue: Vec<Txid> = Vec::new();
        for p in mempool_parents {
            if !evicted.contains(p) && inner.entries.contains_key(p) && seen.insert(*p) {
                queue.push(*p);
            }
        }
        let mut buf: Vec<Txid> = Vec::new();
        while let Some(current) = queue.pop() {
            let Some(entry) = inner.entries.get(&current) else {
                continue;
            };
            count += 1;
            weight = weight.saturating_add(entry.adjusted_weight());
            if oversized(count, weight) {
                return Err(MempoolError::TooLongMempoolChain);
            }
            buf.clear();
            Self::collect_children(inner, &current, &mut buf);
            // A reorg's returned transaction is not linked to the mempool
            // transactions already spending it until the reorg is offered.
            if let Some(returned) = reorg_returned
                && returned.contains(&current)
            {
                buf.retain(|child| returned.contains(child));
            }
            buf.extend(entry.tx.input.iter().map(|i| i.previous_output.txid));
            for next in buf.drain(..) {
                if !evicted.contains(&next)
                    && inner.entries.contains_key(&next)
                    && seen.insert(next)
                {
                    queue.push(next);
                }
            }
        }
        Ok(())
    }

    /// `tx`'s direct parents in the mempool, in input order. `parents` is the
    /// set of them, before it is widened to every ancestor.
    fn direct_mempool_parents(tx: &Transaction, parents: &HashSet<Txid>) -> Vec<Txid> {
        let mut out: Vec<Txid> = Vec::new();
        for input in &tx.input {
            let parent = input.previous_output.txid;
            if parents.contains(&parent) && !out.contains(&parent) {
                out.push(parent);
            }
        }
        out
    }

    /// Core's `SingleTRUCChecks` on admission. When the only fault is a second
    /// child of a TRUC parent and sibling eviction is allowed, the sibling
    /// joins `conflicts`, to be replaced under the RBF rules, and is returned.
    fn truc_admission(
        inner: &MempoolInner,
        tx: &Transaction,
        adj_weight: u64,
        mempool_parents: &[Txid],
        conflicts: &mut HashSet<Txid>,
        pkg: &PackageAdmit,
    ) -> Result<Option<Txid>, MempoolError> {
        if pkg.skip_truc {
            return Ok(None);
        }
        let vsize = policy::weight_to_vsize(adj_weight);
        let Some(failure) = truc::single_truc_checks(inner, tx, vsize, mempool_parents, conflicts)
        else {
            return Ok(None);
        };
        match failure.sibling {
            Some(sibling) if !pkg.no_sibling_eviction => {
                conflicts.insert(sibling);
                Ok(Some(sibling))
            }
            _ => Err(MempoolError::TrucViolation(failure.detail)),
        }
    }

    /// `sibling` is a conflict only by TRUC sibling eviction, which Core does
    /// not ask to signal replaceability.
    #[allow(clippy::too_many_arguments)]
    fn rbf_check(
        inner: &MempoolInner,
        cfg: &MempoolConfig,
        tx: &Transaction,
        txid: &Txid,
        weight: u64,
        new_fee: u64,
        conflicts: &HashSet<Txid>,
        ancestors: &HashSet<Txid>,
        sibling: Option<Txid>,
    ) -> Result<HashSet<Txid>, MempoolError> {
        // Opt-in RBF: each direct conflict must signal replaceability.
        for conflict_txid in conflicts {
            if sibling == Some(*conflict_txid) {
                continue;
            }
            if let Some(conflict_entry) = inner.entries.get(conflict_txid)
                && !cfg.full_rbf
                && !Self::signals_rbf(&conflict_entry.tx)
            {
                return Err(MempoolError::ConflictingSpend);
            }
        }

        // Rule 5, Core's `PaysForRBF` precondition: reject a replacement that
        // conflicts directly with more than `MAX_REPLACEMENT_CANDIDATES`
        // distinct *clusters*. Counting the conflicts themselves over-counts
        // a package — 101 transactions that all descend from one parent are
        // one cluster, and Core accepts that replacement.
        let clusters = Self::conflicting_cluster_count(
            inner,
            conflicts,
            policy::MAX_REPLACEMENT_CANDIDATES,
            Self::rbf_eviction_bound(cfg),
        );
        if clusters > policy::MAX_REPLACEMENT_CANDIDATES {
            let detail = format!(
                "too many potential replacements, rejecting replacement {}; \
                 too many conflicting clusters ({} > {})",
                txid,
                clusters,
                policy::MAX_REPLACEMENT_CANDIDATES,
            );
            return Err(MempoolError::TooManyReplacements(detail));
        }

        // Everything that would be evicted (conflicts + their descendants),
        // and the modified fees those carry.
        let evict_bound = Self::rbf_eviction_bound(cfg);
        let Some((all_evicted, conflict_fee_total)) =
            Self::rbf_conflict_set(inner, conflicts, evict_bound)
        else {
            let detail = format!(
                "too many potential replacements, rejecting replacement {}; \
                 the eviction set exceeds {} transactions",
                txid, evict_bound,
            );
            return Err(MempoolError::TooManyReplacements(detail));
        };

        // Reject if the replacement spends an output of any evicted tx
        // (direct conflict or descendant).
        for input in &tx.input {
            if all_evicted.contains(&input.previous_output.txid) {
                let detail = format!(
                    "bad-txns-spends-conflicting-tx, {} spends conflicting \
                     transaction {}",
                    txid, input.previous_output.txid,
                );
                return Err(MempoolError::SpendsConflictingTx(detail));
            }
        }

        // Rules 3 and 4.
        Self::pays_for_rbf(
            conflict_fee_total,
            new_fee,
            policy::weight_to_vsize(weight),
            cfg,
            txid,
        )
        .map_err(|(required, err)| {
            MempoolError::InsufficientReplacementFee(
                new_fee,
                required,
                txid.to_string(),
                format!("insufficient fee, {err}"),
            )
        })?;

        // Core's `ReplacementChecks` checks the cluster limits after the fees
        // and before the diagram, and refuses a replacement past them as
        // `too-large-cluster`, as it refuses any other transaction.
        let parents = Self::direct_mempool_parents(tx, ancestors);
        Self::check_cluster_limits(inner, cfg, &parents, weight, &all_evicted, None)?;

        Self::rbf_improves_diagram(
            inner,
            cfg,
            weight,
            new_fee,
            &parents,
            conflicts,
            ancestors,
            &all_evicted,
        )?;

        Ok(all_evicted)
    }

    /// BIP 125 opt-in: a transaction may be replaced under
    /// `-mempoolfullrbf=0` when an input signals it. BIP 431: a TRUC
    /// transaction always may.
    fn signals_rbf(tx: &Transaction) -> bool {
        tx.version.0 == truc::TRUC_VERSION || tx.input.iter().any(|i| i.sequence.0 < 0xffff_fffe)
    }

    /// Core's `PaysForRBF` (`src/policy/rbf.cpp`), rules 3 and 4: a
    /// replacement pays at least what it evicts, and on top of that its own
    /// relay at the incremental feerate. On failure, the fee it needed and
    /// Core's message, which the single and package paths each prefix.
    fn pays_for_rbf(
        original_fees: u64,
        replacement_fees: u64,
        replacement_vsize: u64,
        cfg: &MempoolConfig,
        txid: &Txid,
    ) -> Result<(), (u64, String)> {
        if replacement_fees < original_fees {
            return Err((
                original_fees,
                format!(
                    "rejecting replacement {}, less fees than conflicting txs; {} < {}",
                    txid,
                    format_btc(replacement_fees),
                    format_btc(original_fees),
                ),
            ));
        }
        let additional = replacement_fees - original_fees;
        // Saturating: the release profile has no overflow checks, so a
        // pathological `-incrementalrelayfee` would wrap and produce a *tiny*
        // floor — the opposite of what the operator asked for.
        let min_relay = cfg
            .incremental_relay_fee
            .saturating_mul(replacement_vsize)
            .div_ceil(1000);
        if additional < min_relay {
            return Err((
                original_fees + min_relay,
                format!(
                    "rejecting replacement {}, not enough additional fees to relay; {} < {}",
                    txid,
                    format_btc(additional),
                    format_btc(min_relay),
                ),
            ));
        }
        Ok(())
    }

    /// Core's `ImprovesFeerateDiagram`: the mempool the replacement would
    /// leave behind must be no worse anywhere for a miner, and better
    /// somewhere.
    ///
    /// Why not just "pays a higher feerate than the conflict": a conflicting
    /// transaction can be carrying a high-feerate child, and a miner takes
    /// them together. Comparing feerates one conflict at a time misses the
    /// child entirely, so a replacement that beats a cheap parent but not the
    /// parent-plus-child chunk was accepted — issue #660.
    ///
    /// The diagrams are built as Core built them before the cluster mempool
    /// (`CTxMemPool::CalculateChunksForRBF`, commit `b22901dfa9`): the old one
    /// from the evicted transactions, chunked with their in-mempool relatives;
    /// the new one from the replacement plus any parent of a conflict that
    /// survives. `compare_chunks` is Core's `CompareChunks`, unchanged.
    #[allow(clippy::too_many_arguments)]
    fn rbf_improves_diagram(
        inner: &MempoolInner,
        cfg: &MempoolConfig,
        weight: u64,
        new_fee: u64,
        parents: &[Txid],
        conflicts: &HashSet<Txid>,
        ancestors: &HashSet<Txid>,
        all_evicted: &HashSet<Txid>,
    ) -> Result<(), MempoolError> {
        use crate::mempool::feefrac::{
            DiagramOrdering, FeeFrac, compare_chunks, feerate_compare, sort_chunks,
        };

        let vsize_of = |w: u64| policy::weight_to_vsize(w) as i64;

        // Core computes the diagram only for a topology it can linearize
        // trivially — a conflict with at most one ancestor or one descendant
        // and not both (`CheckConflictTopology`). satd keeps the older
        // per-conflict feerate rule for anything larger rather than refusing
        // the replacement outright: refusing would be stricter than Core,
        // which uses its full cluster linearization there. Recorded in
        // CORE_DIFFERENCES.md.
        let mut simple_topology = true;
        for c in conflicts {
            let Some(entry) = inner.entries.get(c) else {
                continue;
            };
            // Core counts *transitive* relatives (`GetCountWithAncestors`,
            // `GetCountWithDescendants`). Counting direct parents and
            // children let a chain A → B → C through with A the conflict —
            // A has one child, B one parent — and the two-point chunking
            // below then described a cluster of three with a single pair,
            // dropping A's own fee from the old diagram.
            let (n_anc, n_desc) = Self::relatives_capped(inner, c, 1);
            if n_anc > 1 || n_desc > 1 || (n_anc == 1 && n_desc == 1) {
                simple_topology = false;
                break;
            }
            // Core's second half of `CheckConflictTopology`: a conflict with
            // a child must be that child's only ancestor, and one with a
            // parent must be that parent's only descendant — otherwise the
            // cluster is bigger than two and the chunking below does not
            // describe it.
            if n_desc == 1 {
                let mut children: Vec<Txid> = Vec::new();
                Self::collect_children(inner, c, &mut children);
                if let Some(child) = children.first()
                    && Self::relatives_capped(inner, child, 1).0 > 1
                {
                    simple_topology = false;
                    break;
                }
            }
            if n_anc == 1
                && let Some(parent) = entry
                    .tx
                    .input
                    .iter()
                    .map(|i| i.previous_output.txid)
                    .find(|p| inner.entries.contains_key(p))
                && Self::relatives_capped(inner, &parent, 1).1 > 1
            {
                simple_topology = false;
                break;
            }
        }

        // A surviving ancestor of the replacement that is not a parent of
        // anything evicted already sits in the old mempool, and the new
        // diagram counts it inside the replacement's chunk. It has to be on
        // the old side too, or the two sides describe different regions:
        // [P, R] was compared against [C] instead of [P, C], and P's
        // existing fee made a lower-feerate replacement look like an
        // improvement. Standing alone — no in-mempool relatives of its own —
        // it is one chunk on the old side; with relatives it is a cluster
        // this builder cannot chunk, and the fallback applies.
        let mut standalone_ancestors: Vec<FeeFrac> = Vec::new();
        if simple_topology {
            for u in ancestors {
                if all_evicted.contains(u) {
                    continue;
                }
                let Some(ue) = inner.entries.get(u) else {
                    continue;
                };
                let mut children: Vec<Txid> = Vec::new();
                Self::collect_children(inner, u, &mut children);
                if children.iter().any(|ch| all_evicted.contains(ch)) {
                    // `old_diagram` already carries it as that transaction's
                    // parent.
                    continue;
                }
                if Self::relatives_capped(inner, u, 0) != (0, 0) {
                    simple_topology = false;
                    break;
                }
                standalone_ancestors.push(FeeFrac::new(
                    modified_fee(ue.fee, ue.fee_delta) as i64,
                    vsize_of(ue.adjusted_weight()),
                ));
            }
        }

        if !simple_topology {
            // Core v31's diagrams: every cluster the replacement touches,
            // linearized before and after.
            if let Some((old_chunks, new_chunks)) =
                Self::rbf_cluster_diagrams(inner, weight, new_fee, parents, ancestors, all_evicted)
            {
                if compare_chunks(&new_chunks, &old_chunks) != DiagramOrdering::Better {
                    return Err(MempoolError::DoesNotImproveFeerateDiagram(
                        "insufficient feerate: does not improve feerate diagram".to_string(),
                    ));
                }
                return Ok(());
            }
            // A cluster past what `cluster_chunks` takes, which only a reorg
            // leaves: the older per-conflict rule.
            let new_feerate = policy::fee_rate_sat_per_kvb(new_fee, weight);
            let mut anc_fee_total: u64 = new_fee;
            let mut anc_weight_total: u64 = weight;
            for anc_txid in ancestors {
                if !all_evicted.contains(anc_txid)
                    && let Some(ae) = inner.entries.get(anc_txid)
                {
                    anc_fee_total += modified_fee(ae.fee, ae.fee_delta);
                    anc_weight_total += ae.adjusted_weight();
                }
            }
            let ancestor_feerate = policy::fee_rate_sat_per_kvb(anc_fee_total, anc_weight_total);
            let effective_feerate = new_feerate.min(ancestor_feerate);
            for conflict_txid in conflicts {
                if let Some(ce) = inner.entries.get(conflict_txid) {
                    let conflict_mod_feerate = policy::fee_rate_sat_per_kvb(
                        modified_fee(ce.fee, ce.fee_delta),
                        ce.adjusted_weight(),
                    );
                    if effective_feerate <= conflict_mod_feerate {
                        return Err(MempoolError::DoesNotImproveFeerateDiagram(
                            "insufficient feerate: does not improve feerate diagram".to_string(),
                        ));
                    }
                }
            }
            let _ = cfg;
            return Ok(());
        }

        // OLD: the diagram of the region this replacement would displace.
        // The chunking rule itself lives in `feefrac::old_diagram`; this only
        // describes each evicted transaction to it.
        let described: Vec<crate::mempool::feefrac::EvictedTx> = all_evicted
            .iter()
            .filter_map(|evicted| {
                let entry = inner.entries.get(evicted)?;
                let mut children: Vec<Txid> = Vec::new();
                Self::collect_children(inner, evicted, &mut children);
                let has_descendant = children.iter().any(|ch| inner.entries.contains_key(ch));
                let parent = entry
                    .tx
                    .input
                    .iter()
                    .map(|i| i.previous_output.txid)
                    .find_map(|p| inner.entries.get(&p))
                    .map(|pe| {
                        FeeFrac::new(
                            modified_fee(pe.fee, pe.fee_delta) as i64,
                            vsize_of(pe.adjusted_weight()),
                        )
                    });
                Some(crate::mempool::feefrac::EvictedTx {
                    individual: FeeFrac::new(
                        modified_fee(entry.fee, entry.fee_delta) as i64,
                        vsize_of(entry.adjusted_weight()),
                    ),
                    parent,
                    has_descendant,
                })
            })
            .collect();
        let mut old_chunks = crate::mempool::feefrac::old_diagram(&described);
        old_chunks.extend(standalone_ancestors);
        sort_chunks(&mut old_chunks);

        // NEW = OLD - conflicts + the replacement's chunk. A surviving parent
        // of a direct conflict is left over and stands on its own — unless
        // the replacement spends it too, in which case it belongs to the
        // replacement's own cluster below and must not be counted twice. It
        // was: pushed here and again inside the replacement's chunk, which
        // inflated the new diagram by the parent's fee and size and accepted
        // replacements Core refuses.
        let mut new_chunks: Vec<FeeFrac> = Vec::new();
        for c in conflicts {
            let Some(entry) = inner.entries.get(c) else {
                continue;
            };
            for p in entry.tx.input.iter().map(|i| i.previous_output.txid) {
                if all_evicted.contains(&p) || ancestors.contains(&p) {
                    continue;
                }
                if let Some(pe) = inner.entries.get(&p) {
                    new_chunks.push(FeeFrac::new(
                        modified_fee(pe.fee, pe.fee_delta) as i64,
                        vsize_of(pe.adjusted_weight()),
                    ));
                }
            }
        }
        // The replacement with the in-mempool ancestors it would be mined
        // alongside. On this path every surviving ancestor stands alone —
        // the gates above see to that — so the replacement's cluster is a
        // star, and its linearization is: the replacement in one chunk with
        // the parents it pulls up, each remaining parent on its own above
        // it. Merging in ascending feerate order finds that chunk: a parent
        // joins while it pays less than the chunk so far, which can only
        // lower the chunk's feerate, so once one pays at least as much the
        // rest do too. Folding every ancestor into a single pair with the
        // replacement was right for one parent and wrong for two: with a
        // high-feerate P and a dust-feerate Q it built [P+Q, R], where a
        // miner takes [P, Q+R], and refused a replacement that improves the
        // diagram.
        let individual = FeeFrac::new(new_fee as i64, vsize_of(weight));
        let mut parents: Vec<FeeFrac> = ancestors
            .iter()
            .filter(|anc| !all_evicted.contains(*anc))
            .filter_map(|anc| inner.entries.get(anc))
            .map(|ae| {
                FeeFrac::new(
                    modified_fee(ae.fee, ae.fee_delta) as i64,
                    vsize_of(ae.adjusted_weight()),
                )
            })
            .collect();
        parents.sort_by(|a, b| feerate_compare(*a, *b));
        let mut chunk = individual;
        for parent in parents {
            if feerate_compare(parent, chunk) == std::cmp::Ordering::Less {
                chunk = chunk + parent;
            } else {
                new_chunks.push(parent);
            }
        }
        new_chunks.push(chunk);
        sort_chunks(&mut new_chunks);

        if compare_chunks(&new_chunks, &old_chunks) != DiagramOrdering::Better {
            return Err(MempoolError::DoesNotImproveFeerateDiagram(
                "insufficient feerate: does not improve feerate diagram".to_string(),
            ));
        }
        let _ = cfg;
        Ok(())
    }

    /// The diagrams Core v31 compares for a replacement
    /// (`GetMainStagingDiagrams`): the chunks of every cluster the
    /// replacement touches, before and after. The region is the clusters of
    /// what it evicts and of its mempool ancestors. Before, those clusters
    /// as they stand; after, the same transactions less the evicted ones,
    /// plus the replacement spending `parents`, regrouped into the clusters
    /// that leaves. Sizes are sigop-adjusted weight, as in Core's txgraph.
    ///
    /// `None` when a cluster is too large to chunk, which the cluster limits
    /// allow only after a reorg, or the region past what one replacement may
    /// touch.
    fn rbf_cluster_diagrams(
        inner: &MempoolInner,
        weight: u64,
        new_fee: u64,
        parents: &[Txid],
        ancestors: &HashSet<Txid>,
        all_evicted: &HashSet<Txid>,
    ) -> Option<(
        Vec<crate::mempool::feefrac::FeeFrac>,
        Vec<crate::mempool::feefrac::FeeFrac>,
    )> {
        use crate::mempool::feefrac::{
            FeeFrac, MAX_CHUNKED_CLUSTER, chunk_order, feerate_compare, linearize,
            merge_linearizations, sort_chunks,
        };

        // Rule 5 bounds the clusters at MAX_REPLACEMENT_CANDIDATES, and the
        // ancestors add at most one more.
        let region_bound = (policy::MAX_REPLACEMENT_CANDIDATES + 1) * MAX_CHUNKED_CLUSTER;
        let neighbours = |t: &Txid, buf: &mut Vec<Txid>| {
            buf.clear();
            Self::collect_children(inner, t, buf);
            if let Some(e) = inner.entries.get(t) {
                buf.extend(e.tx.input.iter().map(|i| i.previous_output.txid));
            }
            buf.retain(|n| inner.entries.contains_key(n));
        };

        let mut region: HashSet<Txid> = HashSet::new();
        let mut queue: Vec<Txid> = all_evicted
            .iter()
            .chain(ancestors.iter())
            .filter(|t| inner.entries.contains_key(*t))
            .copied()
            .collect();
        region.extend(queue.iter().copied());
        let mut buf: Vec<Txid> = Vec::new();
        while let Some(t) = queue.pop() {
            neighbours(&t, &mut buf);
            for n in buf.drain(..) {
                if region.insert(n) {
                    if region.len() > region_bound {
                        return None;
                    }
                    queue.push(n);
                }
            }
        }

        // `None` stands for the replacement.
        type Node = Option<Txid>;
        let new_ff = FeeFrac::new(new_fee as i64, weight as i64);
        let ff_of = |n: &Node| match n {
            None => new_ff,
            Some(t) => {
                let e = &inner.entries[t];
                FeeFrac::new(
                    modified_fee(e.fee, e.fee_delta) as i64,
                    e.adjusted_weight() as i64,
                )
            }
        };
        let parents_of = |n: &Node| -> Vec<Node> {
            match n {
                None => parents.iter().map(|p| Some(*p)).collect(),
                Some(t) => inner.entries[t]
                    .tx
                    .input
                    .iter()
                    .map(|i| Some(i.previous_output.txid))
                    .collect(),
            }
        };
        let is_evicted = |n: &Node| n.is_some_and(|t| all_evicted.contains(&t));
        // The connected groups of `nodes`.
        let components = |nodes: &HashSet<Node>| -> Vec<Vec<Node>> {
            let mut children: HashMap<Node, Vec<Node>> = HashMap::new();
            for n in nodes {
                for p in parents_of(n) {
                    if nodes.contains(&p) {
                        children.entry(p).or_default().push(*n);
                    }
                }
            }
            let mut out: Vec<Vec<Node>> = Vec::new();
            let mut seen: HashSet<Node> = HashSet::new();
            for start in nodes {
                if !seen.insert(*start) {
                    continue;
                }
                let mut component: Vec<Node> = vec![*start];
                let mut i = 0;
                while i < component.len() {
                    let n = component[i];
                    i += 1;
                    let mut next = parents_of(&n);
                    next.extend(children.get(&n).into_iter().flatten().copied());
                    for m in next {
                        if nodes.contains(&m) && seen.insert(m) {
                            component.push(m);
                        }
                    }
                }
                out.push(component);
            }
            out
        };
        // A group as `feefrac` takes it, with each node's index.
        let cluster_txs = |component: &[Node]| -> (HashMap<Node, usize>, Vec<(FeeFrac, u64)>) {
            let index: HashMap<Node, usize> =
                component.iter().enumerate().map(|(i, n)| (*n, i)).collect();
            let txs = component
                .iter()
                .map(|n| {
                    let mask = parents_of(n)
                        .iter()
                        .filter_map(|p| index.get(p))
                        .fold(0u64, |m, i| m | (1u64 << i));
                    (ff_of(n), mask)
                })
                .collect();
            (index, txs)
        };
        // A sequence's chunks, each with its nodes.
        let chunk_seq = |seq: &[Node]| -> Vec<(Vec<Node>, FeeFrac)> {
            let mut chunks: Vec<(Vec<Node>, FeeFrac)> = Vec::new();
            for n in seq {
                let (mut nodes, mut ff) = (vec![*n], ff_of(n));
                while let Some((_, last)) = chunks.last()
                    && feerate_compare(ff, *last) == std::cmp::Ordering::Greater
                {
                    let (mut prev, last) = chunks.pop().expect("checked");
                    prev.append(&mut nodes);
                    nodes = prev;
                    ff = ff + last;
                }
                chunks.push((nodes, ff));
            }
            chunks
        };

        // Before: each cluster's linearization, kept for the side after.
        let old_nodes: HashSet<Node> = region.iter().map(|t| Some(*t)).collect();
        let mut old_chunks: Vec<FeeFrac> = Vec::new();
        let mut old_orders: Vec<Vec<Node>> = Vec::new();
        let mut group_of: HashMap<Txid, usize> = HashMap::new();
        for component in components(&old_nodes) {
            if component.len() > MAX_CHUNKED_CLUSTER {
                return None;
            }
            let (_, txs) = cluster_txs(&component);
            let order = linearize(&txs);
            old_chunks.extend(chunk_order(&txs, &order));
            let ordered: Vec<Node> = order.iter().map(|&i| component[i]).collect();
            for t in ordered.iter().flatten() {
                group_of.insert(*t, old_orders.len());
            }
            old_orders.push(ordered);
        }

        // After: each new cluster's fresh linearization, merged with what
        // the old orders become: the evicted transactions out, the
        // replacement in the first slot one held, after its parents. A
        // replacement that does better in place then never chunks worse
        // than the original, which a fresh order alone could not promise.
        let mut new_nodes: HashSet<Node> = region
            .iter()
            .filter(|t| !all_evicted.contains(*t))
            .map(|t| Some(*t))
            .collect();
        new_nodes.insert(None);
        let mut new_chunks: Vec<FeeFrac> = Vec::new();
        for component in components(&new_nodes) {
            if component.len() > MAX_CHUNKED_CLUSTER {
                return None;
            }
            let (index, txs) = cluster_txs(&component);
            let fresh = linearize(&txs);
            let here: HashSet<Node> = component.iter().copied().collect();
            let mut groups: Vec<usize> = component
                .iter()
                .flatten()
                .filter_map(|t| group_of.get(t).copied())
                .collect();
            groups.sort_unstable();
            groups.dedup();
            // The old clusters this one draws from, cut to its transactions
            // and the evicted ones, interleaved chunk by chunk by feerate.
            let mut queues: Vec<std::collections::VecDeque<(Vec<Node>, FeeFrac)>> = groups
                .iter()
                .map(|g| {
                    let seq: Vec<Node> = old_orders[*g]
                        .iter()
                        .filter(|n| here.contains(*n) || is_evicted(n))
                        .copied()
                        .collect();
                    chunk_seq(&seq).into()
                })
                .collect();
            let mut seq: Vec<Node> = Vec::with_capacity(component.len());
            loop {
                let mut pick: Option<usize> = None;
                for (q, queue) in queues.iter().enumerate() {
                    if let Some((_, ff)) = queue.front()
                        && pick.is_none_or(|b| {
                            feerate_compare(*ff, queues[b].front().expect("picked").1)
                                == std::cmp::Ordering::Greater
                        })
                    {
                        pick = Some(q);
                    }
                }
                let Some(q) = pick else { break };
                seq.extend(queues[q].pop_front().expect("picked").0);
            }
            if here.contains(&None) {
                // Everything ahead of the first evicted transaction stays.
                let slot = seq.iter().position(is_evicted).unwrap_or(seq.len());
                seq.retain(|n| here.contains(n));
                let after_parents = parents
                    .iter()
                    .filter_map(|p| seq.iter().position(|n| *n == Some(*p)))
                    .map(|i| i + 1)
                    .max()
                    .unwrap_or(0);
                seq.insert(slot.max(after_parents), None);
            } else {
                seq.retain(|n| here.contains(n));
            }
            let substituted: Vec<usize> = seq.iter().map(|n| index[n]).collect();
            let merged = merge_linearizations(&txs, &fresh, &substituted);
            new_chunks.extend(chunk_order(&txs, &merged));
        }
        sort_chunks(&mut old_chunks);
        sort_chunks(&mut new_chunks);
        Some((old_chunks, new_chunks))
    }

    /// Collect all txids that would be evicted by replacing `conflicts` and
    /// sum their **modified** fees (base fee + `prioritisetransaction` delta).
    /// Returns `(all_evicted, total_modified_fee)`. `all_evicted` includes the
    /// direct conflicts and all their descendants.
    ///
    /// Bounded by `limit`: the walk runs under the `inner` write lock, and an
    /// unbounded descendant walk there is a stall a peer can ask for. Core
    /// bounds the same work with the cluster-count rule before it starts
    /// (`policy/rbf.cpp`: "the cluster count limit ensures that we won't do too
    /// much work on a single invocation of this function"), so the caller
    /// checks that first and this is the belt to its braces. Returns `None`
    /// when the set would exceed the limit.
    fn rbf_conflict_set(
        inner: &MempoolInner,
        conflicts: &HashSet<Txid>,
        limit: usize,
    ) -> Option<(HashSet<Txid>, u64)> {
        let mut all = conflicts.clone();
        if all.len() > limit {
            return None;
        }
        let mut queue: Vec<Txid> = conflicts.iter().copied().collect();
        let mut buf: Vec<Txid> = Vec::new();
        while let Some(current) = queue.pop() {
            buf.clear();
            Self::collect_children(inner, &current, &mut buf);
            for &child in &buf {
                if inner.entries.contains_key(&child) && all.insert(child) {
                    if all.len() > limit {
                        return None;
                    }
                    queue.push(child);
                }
            }
        }
        let total_fee: u64 = all
            .iter()
            .filter_map(|txid| inner.entries.get(txid))
            .map(|e| modified_fee(e.fee, e.fee_delta))
            .sum();
        Some((all, total_fee))
    }

    /// The most transactions an RBF may evict before satd calls it unbounded
    /// work rather than a replacement.
    ///
    /// Rule 5 already bounds the *clusters* at
    /// `MAX_REPLACEMENT_CANDIDATES`, and a cluster holds at most
    /// `max_cluster_count` transactions, so their product is a ceiling no
    /// replacement Core would accept can reach. Deriving it that way — rather
    /// than reusing the cluster limit directly — is what keeps this a
    /// backstop against a pathological mempool instead of a second, stricter
    /// policy that refuses replacements Core allows.
    fn rbf_eviction_bound(cfg: &MempoolConfig) -> usize {
        policy::MAX_REPLACEMENT_CANDIDATES.saturating_mul(cfg.max_cluster_count.max(1))
    }

    /// The number of distinct mempool clusters the direct conflicts belong to
    /// (Core's `CTxMemPool::GetUniqueClusterCount`).
    ///
    /// A cluster is the connected component of the mempool's spend graph, so
    /// two conflicts joined by *any* chain of parent/child links — not just a
    /// direct one — count once. satd counted the conflicts themselves, which
    /// over-counts a package: a replacement conflicting with 101 transactions
    /// that all descend from one parent affects a single cluster and Core
    /// accepts it, while satd refused it as "too many potential replacements".
    ///
    /// The walk is bounded by `limit` clusters: once that many distinct
    /// components have been seen the answer can only be "too many", and Rule 5
    /// exists precisely to stop this from being unbounded work.
    fn conflicting_cluster_count(
        inner: &MempoolInner,
        conflicts: &HashSet<Txid>,
        limit: usize,
        visited_limit: usize,
    ) -> usize {
        let mut seen: HashSet<Txid> = HashSet::new();
        let mut clusters = 0usize;
        let mut buf: Vec<Txid> = Vec::new();
        for start in conflicts {
            if seen.contains(start) || !inner.entries.contains_key(start) {
                continue;
            }
            clusters += 1;
            if clusters > limit {
                return clusters;
            }
            // Flood the component in both directions: children through the
            // `spends` reverse index, parents through the entry's own inputs.
            let mut queue = vec![*start];
            seen.insert(*start);
            while let Some(current) = queue.pop() {
                buf.clear();
                Self::collect_children(inner, &current, &mut buf);
                if let Some(entry) = inner.entries.get(&current) {
                    for input in &entry.tx.input {
                        buf.push(input.previous_output.txid);
                    }
                }
                for &next in &buf {
                    if inner.entries.contains_key(&next) && seen.insert(next) {
                        // `limit` counts clusters; the flood inside one is
                        // bounded by the component's size, which satd caps
                        // only per-chain, not per-component. Core cannot hit
                        // this — a cluster there is at most 64 transactions —
                        // so a component past the bound is treated as too
                        // many replacements rather than walked to the end
                        // under the mempool write lock.
                        if seen.len() > visited_limit {
                            return limit + 1;
                        }
                        queue.push(next);
                    }
                }
            }
        }
        clusters
    }

    /// Get all transitive in-mempool descendants of `txid` (every transaction
    /// reachable by following spends downward), excluding `txid` itself.
    /// Walks the `spends` reverse index via [`Self::collect_children`] —
    /// O(descendants × outputs), not the full-mempool scan per hop it used to do.
    pub fn get_descendants(&self, txid: &Txid) -> Option<HashSet<Txid>> {
        let inner = self.inner.read();
        if !inner.entries.contains_key(txid) {
            return None;
        }

        // The `entries` membership check inside the walk restores the old
        // full-scan's invariant (it iterated `entries`, so it could only ever
        // return live txids) and keeps this robust to any future
        // `spends`/`entries` inconsistency rather than trusting it.
        let mut descendants = HashSet::new();
        let mut queue: Vec<Txid> = Vec::new();
        let mut buf: Vec<Txid> = Vec::new();
        Self::collect_descendants(&inner, txid, &mut descendants, &mut queue, &mut buf);

        Some(descendants)
    }

    /// Get the direct in-mempool children of `txid` — transactions
    /// that spend any output of `txid`. Uses the `spends` reverse
    /// index for O(outputs) lookup. Does *not* recurse.
    pub fn get_children(&self, txid: &Txid) -> Option<Vec<Txid>> {
        let inner = self.inner.read();
        if !inner.entries.contains_key(txid) {
            return None;
        }
        let mut raw: Vec<Txid> = Vec::new();
        Self::collect_children(&inner, txid, &mut raw);
        let mut seen: HashSet<Txid> = HashSet::new();
        let mut children: Vec<Txid> = Vec::with_capacity(raw.len());
        for child in raw {
            if seen.insert(child) {
                children.push(child);
            }
        }
        Some(children)
    }

    /// Index into [`MEMPOOL_VSIZE_BUCKETS`] for a vsize in vbytes.
    fn vsize_bucket(vsize: u64) -> usize {
        MEMPOOL_VSIZE_BUCKETS
            .iter()
            .position(|(min, max)| vsize >= *min && max.is_none_or(|m| vsize < m))
            .unwrap_or(MEMPOOL_VSIZE_BUCKETS.len() - 1)
    }

    /// Bounded aggregate view of the acting mempool: a vsize histogram over
    /// every transaction, plus the `top_n` transactions by ancestor feerate
    /// (descending, ties broken by smaller vsize — the order a miner would
    /// consider them in).
    ///
    /// This exists because the only other way to obtain it — `getrawmempool
    /// verbose` — is O(mempool) in reply size *and* in per-entry work, and a
    /// caller rendering an aggregate discards essentially all of it. At a
    /// mainnet-sized mempool that reply runs to tens of MiB and seconds of
    /// CPU, per call. Everything here happens under a single read lock, with
    /// no per-entry transaction clone, witness hash, or relative *list*:
    /// relative sets are walked into two scratch allocations reused across the
    /// whole sweep, and only the surviving rows are stringified.
    ///
    /// `top_n` is clamped by the caller; a value of 0 returns the histogram
    /// with an empty `top`.
    ///
    /// The read lock is held across the whole sweep, where `getrawmempool
    /// verbose` instead clones every entry under the lock and then re-takes it
    /// per entry. That trade is worth making in this direction: the sweep here
    /// is hash lookups and pointer-chasing over pre-sized scratch, so it holds
    /// the lock for a fraction of the time the clone alone costs — and unlike
    /// the re-locking version it sees one consistent mempool rather than a
    /// graph that can shift between walks.
    pub fn summary(&self, top_n: usize) -> MempoolSummary {
        let inner = self.inner.read();

        let mut counts = [0u32; MEMPOOL_VSIZE_BUCKETS.len()];
        let mut rollups: Vec<SummaryRollup> = Vec::with_capacity(inner.entries.len());
        let mut relatives: HashSet<Txid> = HashSet::new();
        let mut queue: Vec<Txid> = Vec::new();
        let mut buf: Vec<Txid> = Vec::new();
        let mut size = 0usize;
        let mut bytes = 0usize;

        for (txid, entry) in inner.entries.iter() {
            if !entry.scope.is_acting() {
                continue;
            }
            size += 1;
            let vsize = Self::entry_vsize(entry);
            bytes += vsize;
            counts[Self::vsize_bucket(vsize as u64)] += 1;

            Self::collect_ancestors(&inner, txid, &mut relatives, &mut queue);
            let (ancestorcount, ancestorsize, ancestorfees) = Self::acting_rollup(
                &inner,
                &relatives,
                vsize,
                signed_modified_fee(entry.fee, entry.fee_delta),
            );

            rollups.push(SummaryRollup {
                txid: *txid,
                vsize,
                time: entry.time,
                // `+ 1`: the transaction itself, matching the
                // `getrawmempool verbose` field this mirrors.
                ancestorcount: ancestorcount + 1,
                ancestorsize,
                ancestorfees,
            });
        }

        // Ancestor feerate, descending. Compared as a cross-multiplied
        // fraction in i128 rather than an f64 division: exact, total, and
        // free of the NaN tiebreak an `f64` comparator would need. A zero
        // `ancestorsize` cannot occur (it includes the subject's own vsize)
        // but sorts as zero feerate if it ever did.
        rollups.sort_unstable_by(|a, b| {
            let lhs = a.ancestorfees as i128 * b.ancestorsize as i128;
            let rhs = b.ancestorfees as i128 * a.ancestorsize as i128;
            rhs.cmp(&lhs).then_with(|| a.vsize.cmp(&b.vsize))
        });
        rollups.truncate(top_n);

        // Descendant counts only for the rows that survived, so the
        // whole-mempool pass above walks each entry's ancestors once and
        // nothing else.
        let top = rollups
            .into_iter()
            .map(|r| {
                Self::collect_descendants(&inner, &r.txid, &mut relatives, &mut queue, &mut buf);
                let (descendantcount, _, _) = Self::acting_rollup(&inner, &relatives, 0, 0);
                MempoolSummaryEntry {
                    txid: r.txid.to_string(),
                    vsize: r.vsize,
                    time: r.time,
                    ancestorcount: r.ancestorcount,
                    ancestorsize: r.ancestorsize,
                    ancestorfees: r.ancestorfees,
                    // `+ 1`: the transaction itself, as above.
                    descendantcount: descendantcount + 1,
                }
            })
            .collect();

        let vsize_histogram = MEMPOOL_VSIZE_BUCKETS
            .iter()
            .zip(counts.iter())
            .map(|(&(min_vsize, max_vsize), &count)| MempoolVsizeBucket {
                min_vsize,
                max_vsize,
                count,
            })
            .collect();

        MempoolSummary {
            size,
            bytes,
            vsize_histogram,
            top,
        }
    }

    /// Get verbose entry data for a single mempool transaction (for RPC).
    pub fn get_entry_verbose(&self, txid: &Txid) -> Option<serde_json::Value> {
        self.get_entry_verbose_cached(txid, &mut ChunkCache::default())
    }

    /// [`Self::get_entry_verbose`] for one of many entries one RPC call
    /// reports: `cache` carries the chunks of the clusters already
    /// linearized for the call's earlier entries.
    pub fn get_entry_verbose_cached(
        &self,
        txid: &Txid,
        cache: &mut ChunkCache,
    ) -> Option<serde_json::Value> {
        let inner = self.inner.read();
        let entry = inner.entries.get(txid)?;
        // Standard surface (design §6.1): a quarantined entry is invisible here —
        // `getmempoolentry` reports it as not-found, exactly as a Core node whose
        // relay policy refused it. The quarantine view is `getquarantineentry`.
        if !entry.scope.is_acting() {
            return None;
        }
        // Core's `GetTxSize`: the sigop-adjusted size, which `vsize` and
        // `vsize_adjusted` both report (`entryToJSON`, src/rpc/mempool.cpp).
        let vsize = Self::entry_vsize(entry);
        // Core's `GetVirtualTransactionSize(tx)`: the BIP 141 vsize, weight
        // / 4 rounded up, with no sigop adjustment.
        let vsize_bip141 = policy::weight_to_vsize(entry.weight as u64);
        let entry_fee = entry.fee;
        let entry_fee_delta = entry.fee_delta;
        // Signed, as Core's `GetModifiedFee`: a negative delta can take it
        // below zero, and the rollups must carry that, not a clamped zero.
        let entry_modified_fee = signed_modified_fee(entry_fee, entry_fee_delta);
        let entry_weight = entry.weight;
        let entry_time = entry.time;
        let entry_height = entry.height;
        let entry_wtxid = crate::validation::decode::wtxid(&entry.tx);
        let entry_tx_inputs: Vec<_> = entry.tx.input.clone();
        let is_unbroadcast = inner.unbroadcast.contains_key(txid);
        drop(inner);

        let ancestors = self.get_ancestors(txid).unwrap_or_default();
        let descendants = self.get_descendants(txid).unwrap_or_default();
        let children = self.get_children(txid).unwrap_or_default();

        let inner = self.inner.read();
        // Core's `GetMainChunkFeerate`. The entry can have left the pool
        // while the lock was released; it is then not in the mempool.
        let chunk = Self::chunk_feerate(&inner, txid, cache)?;

        // Invisibility (design §6.1): the ancestor/descendant graph reported on
        // this standard surface must exclude the quarantine class. Infectious
        // propagation (§3) guarantees an acting entry has no quarantined
        // ancestor, but it can have a quarantined descendant/child (quarantined
        // by its own rule); filter all three so counts and rollups never leak.
        let ancestors: HashSet<Txid> = ancestors
            .into_iter()
            .filter(|a| inner.entries.get(a).is_some_and(|e| e.scope.is_acting()))
            .collect();
        let descendants: HashSet<Txid> = descendants
            .into_iter()
            .filter(|d| inner.entries.get(d).is_some_and(|e| e.scope.is_acting()))
            .collect();
        let children: Vec<Txid> = children
            .into_iter()
            .filter(|c| inner.entries.get(c).is_some_and(|e| e.scope.is_acting()))
            .collect();

        // Core's `CalculateAncestorData` / `CalculateDescendantData`: each
        // relative's vsize and *modified* fee, the transaction's own included.
        let ancestor_count = ancestors.len();
        let ancestor_size: usize = ancestors
            .iter()
            .filter_map(|a| inner.entries.get(a))
            .map(Self::entry_vsize)
            .sum::<usize>()
            + vsize;
        let ancestor_fees: i64 = ancestors
            .iter()
            .filter_map(|a| inner.entries.get(a))
            .map(|e| signed_modified_fee(e.fee, e.fee_delta))
            .fold(entry_modified_fee, i64::saturating_add);

        let descendant_count = descendants.len() + 1; // includes self
        let descendant_size: usize = descendants
            .iter()
            .filter_map(|d| inner.entries.get(d))
            .map(Self::entry_vsize)
            .sum::<usize>()
            + vsize;
        let descendant_fees: i64 = descendants
            .iter()
            .filter_map(|d| inner.entries.get(d))
            .map(|e| signed_modified_fee(e.fee, e.fee_delta))
            .fold(entry_modified_fee, i64::saturating_add);

        // Core's `entryToJSON`: `depends` names the in-mempool transactions
        // this one spends from directly, once each, in string order (a
        // `std::set<std::string>`), not every ancestor.
        let depends: std::collections::BTreeSet<String> = entry_tx_inputs
            .iter()
            .map(|i| i.previous_output.txid)
            .filter(|parent| ancestors.contains(parent))
            .map(|parent| parent.to_string())
            .collect();

        // Core's `IsRBFOptIn` (src/policy/rbf.cpp): the transaction signals
        // BIP 125 itself, or one of its in-mempool ancestors does.
        let signals_rbf =
            |inputs: &[bitcoin::TxIn]| inputs.iter().any(|i| i.sequence.0 < 0xffff_fffe);
        let bip125_replaceable = signals_rbf(&entry_tx_inputs)
            || ancestors
                .iter()
                .filter_map(|a| inner.entries.get(a))
                .any(|e| signals_rbf(&e.tx.input));

        // Every amount goes through `format_amount`, like every other RPC
        // surface: raw `f64` division here meant `getrawmempool verbose` and
        // `getmempoolentry` ignored `-amountunit=sat` — reporting BTC while
        // the rest of the node reported satoshis — and reintroduced the
        // binary-floating-point rounding `btc_fixed_8dp` exists to avoid.
        let unit = crate::rpc::amounts::default_unit();
        let amount = |sats: u64| crate::rpc::amounts::format_amount(sats, unit);
        let signed_amount = |sats: i64| crate::rpc::amounts::format_signed_amount(sats, unit);
        let mut out = serde_json::json!({
            "fees": {
                "base": amount(entry_fee),
                "modified": signed_amount(entry_modified_fee),
                "ancestor": signed_amount(ancestor_fees),
                "descendant": signed_amount(descendant_fees),
                "chunk": signed_amount(chunk.fee),
            },
            "vsize": vsize,
            "vsize_bip141": vsize_bip141,
            "vsize_adjusted": vsize,
            "weight": entry_weight,
            "fee": amount(entry_fee),
            "time": entry_time,
            "height": entry_height,
            "descendantcount": descendant_count,
            "descendantsize": descendant_size,
            "descendantfees": descendant_fees,
            "ancestorcount": ancestor_count + 1,
            "ancestorsize": ancestor_size,
            "ancestorfees": ancestor_fees,
            "chunkweight": chunk.size,
            "depends": depends.into_iter().collect::<Vec<_>>(),
            "spentby": children.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            "bip125-replaceable": bip125_replaceable,
            "unbroadcast": is_unbroadcast,
            // Core's `entryToJSON` carries the witness hash beside the txid.
            "wtxid": entry_wtxid.to_string(),
        });
        crate::rpc::amounts::annotate_units(&mut out, unit);
        Some(out)
    }

    /// Dry-run transaction validation without inserting into the mempool.
    /// Returns (txid, vsize, fee) on success.
    pub fn test_accept(
        &self,
        tx: &Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
    ) -> Result<(Txid, usize, u64), MempoolError> {
        let pre = self.test_prechecks(tx, chain_state, None, false)?;
        self.test_finish(tx, chain_state, script_verifier, pre)
    }

    /// Everything `testmempoolaccept` checks before scripts: Core's
    /// `PreChecks` and, for a single transaction, `ReplacementChecks` and the
    /// cluster limits. `package` is the members ahead of `tx` in a
    /// multi-transaction `testmempoolaccept`: their outputs may be spent,
    /// replacement and sibling eviction are refused, and the cluster limits
    /// are left to the caller, who checks the package as a whole.
    ///
    /// `replacing` is a member of a package that replaces mempool
    /// transactions, as `submitpackage` judges one before committing it
    /// (Core's `PreChecks` under `m_package_feerates`, ahead of
    /// `PackageRBFChecks`): its conflicts are allowed, and neither its own
    /// feerate nor its replacement is judged here, because the caller judges
    /// the package's together.
    fn test_prechecks(
        &self,
        tx: &Transaction,
        chain_state: &ChainState,
        package: Option<&[Transaction]>,
        replacing: bool,
    ) -> Result<TestPrechecked, MempoolError> {
        let txid = tx.compute_txid();
        let cfg = self.config.read().clone();

        // As on admission: with an `allow` rule loaded, a failure in the
        // exemptable standardness set is recorded rather than returned, and
        // the policy dry run in `test_finish_scoped` forgives it on an
        // `Allow` verdict (§6.2). Without one, failures refuse here as
        // before (#999).
        let has_allow = self
            .policy
            .load_full()
            .as_ref()
            .is_some_and(|r| !r.is_empty() && r.has_allow());
        let mut deferred_nonstd: Option<MempoolError> = None;

        crate::validation::tx::check_transaction(tx)
            .map_err(|e| MempoolError::Validation(e.to_string()))?;

        // Core's `PreChecks`: `coinbase`, `TX_CONSENSUS`.
        if tx.is_coinbase() {
            return Err(MempoolError::Validation("coinbase".to_string()));
        }

        // `tx-size` is part of `check_standardness` on admission, so
        // `-acceptnonstdtxn` lifts it here as it does there.
        let weight = tx.weight().to_wu() as usize;
        if weight > MAX_STANDARD_TX_WEIGHT && !cfg.accept_non_std_txn {
            let e = MempoolError::Validation("tx-size".to_string());
            if !has_allow {
                return Err(e);
            }
            deferred_nonstd = Some(e);
        }
        // Admission runs `check_standardness` before the size floor, as
        // Core's `PreChecks` runs `IsStandardTx` before it: a transaction
        // that fails both reports the standardness reason here too.
        if let Err(e) = Self::check_nonwitness_size(tx, chain_state.chain) {
            if !cfg.accept_non_std_txn && !has_allow {
                Self::check_standardness(tx, &cfg, weight)?;
            }
            return Err(e);
        }

        // Standardness checks (dust, etc.) are deferred until after the fee
        // rate check so that a 0-fee tx is rejected as "min relay fee not met"
        // rather than "dust" (Core parity).

        // Absolute finality check (Core parity: locktime against next block).
        // Core's `PreChecks` runs `IsStandardTx` before `CheckFinalTxAtTip`,
        // as admission does: a non-final transaction that is also
        // non-standard reports the standardness reason. (A final one keeps
        // the deferred standardness check below.)
        let next_height = chain_state.tip_height() + 1;
        if !Self::is_final_at_next_block(tx, chain_state) {
            if !cfg.accept_non_std_txn && !has_allow {
                Self::check_standardness(tx, &cfg, weight)?;
            }
            return Err(MempoolError::NonFinal);
        }

        let bip68_enforced = (tx.version.0 as u32) >= 2;
        let tip_mtp = chain_state.get_median_time_past(next_height);

        let inner = self.inner.read();
        inner.entries.check_not_resident(&txid, tx)?;

        // Detect conflicting spends (RBF candidates).
        let mut conflicts: HashSet<Txid> = HashSet::new();
        for input in &tx.input {
            if let Some(conflict_txid) = inner.spends.get(&input.previous_output) {
                conflicts.insert(*conflict_txid);
            }
        }

        // Core's `PreChecks` with `m_allow_replacement` off, as a
        // multi-transaction `testmempoolaccept` runs it.
        if package.is_some() && !conflicts.is_empty() && !replacing {
            return Err(MempoolError::ReplacementDisallowed);
        }

        // Look up inputs
        let mut sum_inputs: u64 = 0;
        let mut prev_outputs: Vec<TxOut> = Vec::new();
        let mut prev_is_coinbase: Vec<bool> = Vec::new();
        let mut ancestors: HashSet<Txid> = HashSet::new();

        for input in &tx.input {
            if let Some(coin) = chain_state.get_coin(&input.previous_output) {
                // Coinbase maturity check.
                let spend_height = next_height;
                if coin.coinbase && spend_height - coin.height < COINBASE_MATURITY {
                    return Err(MempoolError::PrematureCoinbaseSpend);
                }
                // BIP 68 relative locktime.
                if bip68_enforced
                    && !Self::bip68_satisfied(
                        chain_state,
                        input.sequence.0,
                        coin.height,
                        next_height,
                        tip_mtp,
                    )
                {
                    return Err(MempoolError::NonBip68Final);
                }
                sum_inputs += coin.amount;
                prev_outputs.push(TxOut {
                    value: bitcoin::Amount::from_sat(coin.amount),
                    script_pubkey: coin.script_pubkey.clone(),
                });
                prev_is_coinbase.push(coin.coinbase);
            } else {
                // Check mempool parents
                if let Some(parent) = inner.entries.get(&input.previous_output.txid)
                    && let Some(output) = parent.tx.output.get(input.previous_output.vout as usize)
                {
                    // BIP 68 for unconfirmed parent.
                    if bip68_enforced
                        && !Self::bip68_satisfied(
                            chain_state,
                            input.sequence.0,
                            next_height,
                            next_height,
                            tip_mtp,
                        )
                    {
                        return Err(MempoolError::NonBip68Final);
                    }
                    sum_inputs += output.value.to_sat();
                    prev_outputs.push(output.clone());
                    prev_is_coinbase.push(false);
                    ancestors.insert(input.previous_output.txid);
                    continue;
                }
                // An earlier member of the package being tested: unconfirmed,
                // like a mempool parent, but not in the mempool's graph.
                if let Some(output) = package
                    .and_then(|members| {
                        members
                            .iter()
                            .find(|m| m.compute_txid() == input.previous_output.txid)
                    })
                    .and_then(|m| m.output.get(input.previous_output.vout as usize))
                {
                    if bip68_enforced
                        && !Self::bip68_satisfied(
                            chain_state,
                            input.sequence.0,
                            next_height,
                            next_height,
                            tip_mtp,
                        )
                    {
                        return Err(MempoolError::NonBip68Final);
                    }
                    sum_inputs += output.value.to_sat();
                    prev_outputs.push(output.clone());
                    prev_is_coinbase.push(false);
                    continue;
                }
                return Err(MempoolError::MissingInputs);
            }
        }
        Self::check_bip54_sigops(tx, &prev_outputs, chain_state.chain)?;

        let sum_outputs: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        if sum_inputs < sum_outputs {
            return Err(MempoolError::BadAmounts);
        }
        let fee = sum_inputs - sum_outputs;

        // The same transitive ancestor set — and the same chain limit —
        // `accept_transaction` computes. `rbf_check` builds the replacement's
        // chunk over it, so handing it the direct parents alone here made the
        // two paths judge different chunks: a replacement with an unconfirmed
        // grandparent passed `testmempoolaccept` and failed
        // `sendrawtransaction`.
        let mempool_parents = Self::direct_mempool_parents(tx, &ancestors);
        Self::expand_ancestors(&inner, &cfg, &mut ancestors);

        // Core's sigop-adjusted weight, as on admission.
        let sigop_cost = Self::sigop_cost_of(tx, &prev_outputs);
        let weight_u64 = policy::sigops_adjusted_weight(weight as u64, sigop_cost);

        // Fee rate check (sat/kvB), on Core's *modified* fee: a pending
        // `prioritisetransaction` delta counts toward the min-relay gate, so
        // `testmempoolaccept` answers what `sendrawtransaction` would do.
        // `inner` and `cfg` are already held above — do not re-acquire them.
        // `vsize` is Core's `GetTxSize`, the sigop-adjusted one.
        let vsize = policy::weight_to_vsize(weight_u64) as usize;
        let priority_delta = inner.fee_deltas.get(&txid).copied().unwrap_or(0);

        // Ephemeral dust, parent side. Core reaches `PreCheckEphemeralTx` from
        // `PreChecks`, which `testmempoolaccept` goes through as much as
        // `sendrawtransaction` does — so it has to run here too, and in the
        // same place: before the relay floor, so a zero-fee dusty transaction
        // still reports "min relay fee not met".
        //
        // With an `allow` rule each failure is recorded instead, in
        // admission's order: `check_standardness` runs first there, so its
        // failure is the one reported if the verdict does not forgive it.
        if !cfg.accept_non_std_txn {
            if has_allow {
                for result in [
                    Self::check_standardness(tx, &cfg, weight),
                    Self::check_spend_standardness(tx, &prev_outputs),
                    Self::pre_check_ephemeral(tx, fee, priority_delta, cfg.dust_relay_fee),
                ] {
                    if let Err(e) = result {
                        deferred_nonstd.get_or_insert(e);
                    }
                }
            } else {
                Self::check_spend_standardness(tx, &prev_outputs)?;
                Self::pre_check_ephemeral(tx, fee, priority_delta, cfg.dust_relay_fee)?;
            }
        }
        Self::check_sigop_cost(sigop_cost)?;

        let effective_fee = modified_fee(fee, priority_delta);
        let fee_rate = policy::fee_rate_sat_per_kvb(effective_fee, weight_u64);
        let acting_bytes = inner.acting_bytes();
        let min_fee = inner.rolling.lock().at(
            crate::time::now_secs() as i64,
            acting_bytes,
            cfg.max_size_bytes,
            cfg.incremental_relay_fee,
        );
        let required = policy::fee_for_rate(min_fee, weight_u64);
        if required > 0 && effective_fee < required && !replacing {
            return Err(MempoolError::MempoolMinFeeNotMet(effective_fee, required));
        }
        if fee_rate < cfg.min_fee_rate && !replacing {
            return Err(MempoolError::InsufficientFee(
                effective_fee,
                policy::fee_for_rate(cfg.min_fee_rate, weight_u64),
            ));
        }

        // Standardness checks (dust, OP_RETURN, etc.) — deferred until after
        // the fee rate check so 0-fee txs get "min relay fee not met" (Core).
        // With an `allow` rule they were recorded above instead.
        if !cfg.accept_non_std_txn && !has_allow {
            Self::check_standardness(tx, &cfg, weight)?;
        }

        // TRUC, then RBF: the same `truc_admission` and `rbf_check`
        // `accept_transaction` runs, so `testmempoolaccept` and
        // `sendrawtransaction` cannot disagree. Core's single-transaction
        // `testmempoolaccept` allows sibling eviction; a multi-transaction
        // one does not (`m_allow_sibling_eviction`).
        let sibling = Self::truc_admission(
            &inner,
            tx,
            weight_u64,
            &mempool_parents,
            &mut conflicts,
            &PackageAdmit {
                no_sibling_eviction: package.is_some(),
                ..Default::default()
            },
        )?;
        let mut evicted: HashSet<Txid> = HashSet::new();
        if !conflicts.is_empty() && !replacing {
            evicted = Self::rbf_check(
                &inner,
                &cfg,
                tx,
                &txid,
                weight_u64,
                effective_fee,
                &conflicts,
                &ancestors,
                sibling,
            )
            .map_err(|e| {
                if sibling.is_some() {
                    e.including_sibling_eviction()
                } else {
                    e
                }
            })?;
        }
        // A package is held to the limits as a whole, by the caller.
        if package.is_none() {
            Self::check_cluster_limits(&inner, &cfg, &mempool_parents, weight_u64, &evicted, None)?;
        }

        Ok(TestPrechecked {
            txid,
            vsize,
            fee,
            fee_rate,
            weight,
            adj_weight: weight_u64,
            prev_outputs,
            prev_is_coinbase,
            ancestors,
            mempool_parents,
            conflicts,
            modified_fee: effective_fee,
            cfg,
            deferred_nonstd,
        })
    }

    /// Scripts, then the policy dry run: the rest of `testmempoolaccept`
    /// after [`Self::test_prechecks`].
    fn test_finish(
        &self,
        tx: &Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        pre: TestPrechecked,
    ) -> Result<(Txid, usize, u64), MempoolError> {
        self.test_finish_scoped(
            tx,
            chain_state,
            script_verifier,
            pre,
            QuarantineScope::acting(),
            None,
            TxSource::Rpc,
        )
        .map(|(txid, vsize, fee, _)| (txid, vsize, fee))
    }

    /// [`Self::test_finish`], also returning the quarantine scope the policy
    /// would give the transaction. `inherited` is the scope of a parent not
    /// yet in the mempool, which the transaction takes on as it would from a
    /// mempool ancestor. `mempool_bytes` is the mempool size the policy sees
    /// in place of the current one: a package child is judged at admission
    /// after its parent has replaced what it conflicts with. `source` is
    /// what the policy sees, and only a local source is refused a relay
    /// quarantine, as on admission; a peer's transaction is held instead.
    #[allow(clippy::too_many_arguments)]
    fn test_finish_scoped(
        &self,
        tx: &Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        pre: TestPrechecked,
        inherited: QuarantineScope,
        mempool_bytes: Option<usize>,
        source: TxSource,
    ) -> Result<(Txid, usize, u64, QuarantineScope), MempoolError> {
        let mut final_scope = QuarantineScope::acting();
        let TestPrechecked {
            txid,
            vsize,
            fee,
            fee_rate,
            weight,
            prev_outputs,
            prev_is_coinbase,
            mut ancestors,
            cfg,
            mut deferred_nonstd,
            ..
        } = pre;
        // Script verification, consensus then policy, as on admission
        // (tip + 1 = next block height).
        let tip_height = chain_state.tip_height();
        let at = crate::validation::script::ScriptContext::unmined(tip_height + 1);
        script_verifier
            .verify_transaction(tx, &prev_outputs, at)
            .map_err(|e| MempoolError::Script(e.reason().to_string(), e.core_debug_string(tx)))?;
        script_verifier
            .verify_policy(tx, &prev_outputs)
            .map_err(|e| {
                MempoolError::PolicyScript(e.reason().to_string(), e.core_debug_string(tx))
            })?;

        // Policy dry-run (§6.1): `testmempoolaccept` answers "would a local
        // `sendrawtransaction` accept this?", so it must apply the same policy
        // verdict the admission path does — otherwise it reports `allowed: true`
        // for a tx the node would actually refuse. A local submission drawing a
        // *relay*-scoped quarantine verdict (its own, or inherited from a
        // quarantined in-mempool ancestor) is refused, exactly as
        // `accept_transaction` does, with `allowquarantined` defaulting off as
        // for `sendrawtransaction`. A template-only quarantine still relays, so it
        // stays `allowed: true`. A standardness failure `test_prechecks`
        // deferred is resolved here as admission resolves it (§6.2): an
        // `Allow` verdict forgives it, `Pass` and `Quarantine` let it stand
        // (#999). Counters are left untouched: this is not a real eval.
        if let Some(rs) = self.policy.load_full().as_ref().filter(|r| !r.is_empty()) {
            let inner = self.inner.read();
            // Transitive in-mempool ancestor set (for infectious propagation).
            if !ancestors.is_empty() {
                let mut queue: Vec<Txid> = ancestors.iter().copied().collect();
                while let Some(a) = queue.pop() {
                    if let Some(ae) = inner.entries.get(&a) {
                        for ai in &ae.tx.input {
                            let gp = ai.previous_output.txid;
                            if inner.entries.contains_key(&gp) && ancestors.insert(gp) {
                                queue.push(gp);
                            }
                        }
                    }
                }
            }
            let ctx = PolicyCtx {
                chain: chain_state.chain,
                height: tip_height,
                mempool_bytes: mempool_bytes.unwrap_or(inner.total_bytes),
            };
            let verdict = policy_engine::evaluate(
                rs,
                tx,
                &txid,
                &prev_outputs,
                &prev_is_coinbase,
                fee,
                fee_rate,
                weight,
                &cfg,
                ctx,
                source,
                false,
            );
            let (mut scope, own_rule) = match &verdict {
                satd_policy::Verdict::Allow { .. } => {
                    deferred_nonstd = None;
                    (QuarantineScope::acting(), None)
                }
                satd_policy::Verdict::Pass => {
                    if let Some(e) = deferred_nonstd.take() {
                        return Err(e);
                    }
                    (QuarantineScope::acting(), None)
                }
                satd_policy::Verdict::Quarantine { rule, scope } => {
                    if let Some(e) = deferred_nonstd.take() {
                        return Err(e);
                    }
                    (policy_engine::map_scope(*scope), Some(rule.clone()))
                }
            };
            // Infectious union from quarantined ancestors (§3/§7).
            for anc in &ancestors {
                if let Some(ae) = inner.entries.get(anc)
                    && ae.scope.is_quarantined()
                {
                    scope.relay |= ae.scope.relay;
                    scope.template |= ae.scope.template;
                }
            }
            scope.relay |= inherited.relay;
            scope.template |= inherited.template;
            if scope.relay && source.is_local() {
                return Err(MempoolError::Quarantined(
                    own_rule.unwrap_or_else(|| INFECTIOUS_RULE.to_string()),
                ));
            }
            final_scope = scope;
        }
        // A ruleset reloaded since the prechecks without its `allow` rules
        // forgives nothing.
        if let Some(e) = deferred_nonstd {
            return Err(e);
        }

        Ok((txid, vsize, fee, final_scope))
    }

    /// A multi-transaction `testmempoolaccept`: Core's
    /// `AcceptMultipleTransactions` with `PackageTestAccept`'s arguments. The
    /// transactions are judged together, so a member may spend an earlier
    /// one, and in Core's order:
    ///
    /// 1. each member's own checks, in order, with replacement and sibling
    ///    eviction off ([`Self::test_prechecks`]); `already_known` is Core's
    ///    `txn-already-known`, a member whose outputs are already coins;
    /// 2. the TRUC package checks, a refusal of the whole package;
    /// 3. the cluster limits, over the package and its mempool relatives;
    /// 4. the ephemeral dust spends;
    /// 5. each member's scripts.
    ///
    /// The first refusal in 1, 4 or 5 ends the evaluation with that member's
    /// error; the members after it are not judged. Members are judged by
    /// their own feerates (`m_package_feerates` is off).
    ///
    /// The caller has checked the package is well formed.
    pub fn test_accept_package(
        &self,
        txs: &[Transaction],
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        already_known: &dyn Fn(&Transaction) -> bool,
    ) -> PackageTestResult {
        let mut out = PackageTestResult::default();
        let mut pre: Vec<TestPrechecked> = Vec::with_capacity(txs.len());
        for (i, tx) in txs.iter().enumerate() {
            let checked = if already_known(tx) {
                Err(MempoolError::AlreadyKnown)
            } else {
                self.test_prechecks(tx, chain_state, Some(&txs[..i]), false)
            };
            match checked {
                Ok(p) => pre.push(p),
                Err(e) => {
                    out.results
                        .insert(crate::validation::decode::wtxid(tx), Err(e));
                    return out;
                }
            }
        }

        let cfg = self.config.read().clone();
        {
            let inner = self.inner.read();
            let members: Vec<&Transaction> = txs.iter().collect();
            for (tx, p) in txs.iter().zip(&pre) {
                let vsize = policy::weight_to_vsize(p.adj_weight);
                if let Some(detail) =
                    truc::package_truc_checks(&*inner, tx, vsize, &members, &p.mempool_parents)
                {
                    out.package_error = Some(format!("TRUC-violation, {detail}"));
                    return out;
                }
            }
            let weights: Vec<u64> = pre.iter().map(|p| p.adj_weight).collect();
            if Self::check_package_cluster_limits(&inner, &cfg, txs, &weights).is_err() {
                out.package_error = Some("too-large-cluster".to_string());
                return out;
            }
            if !cfg.accept_non_std_txn
                && let Some((i, e)) = Self::package_ephemeral_spends(&inner, &cfg, txs)
            {
                out.results
                    .insert(crate::validation::decode::wtxid(&txs[i]), Err(e));
                return out;
            }
        }

        for (tx, p) in txs.iter().zip(pre) {
            let wtxid = crate::validation::decode::wtxid(tx);
            match self.test_finish(tx, chain_state, script_verifier, p) {
                Ok((_, vsize, fee)) => {
                    out.results.insert(wtxid, Ok((vsize, fee)));
                }
                Err(e) => {
                    out.results.insert(wtxid, Err(e));
                    return out;
                }
            }
        }
        out
    }

    /// The cluster limits over a package and the mempool together: every
    /// group of members and mempool transactions connected through spends
    /// may hold at most `max_cluster_count` transactions and
    /// `max_cluster_vsize` sigop-adjusted vbytes. `weights` are the members'
    /// sigop-adjusted weights. Each walk stops at the first limit passed.
    fn check_package_cluster_limits(
        inner: &MempoolInner,
        cfg: &MempoolConfig,
        txs: &[Transaction],
        weights: &[u64],
    ) -> Result<(), MempoolError> {
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        enum Node {
            Member(usize),
            Pool(Txid),
        }
        let txids: Vec<Txid> = txs.iter().map(|t| t.compute_txid()).collect();
        let member_of = |t: &Txid| txids.iter().position(|m| m == t);
        // The members spending each transaction, by its txid.
        let mut spenders: HashMap<Txid, Vec<usize>> = HashMap::new();
        for (i, tx) in txs.iter().enumerate() {
            for input in &tx.input {
                spenders
                    .entry(input.previous_output.txid)
                    .or_default()
                    .push(i);
            }
        }
        let max_weight = cfg.max_cluster_vsize.saturating_mul(4);
        let mut seen: HashSet<Node> = HashSet::new();
        let mut buf: Vec<Txid> = Vec::new();
        for start in 0..txs.len() {
            if !seen.insert(Node::Member(start)) {
                continue;
            }
            let (mut count, mut weight) = (0usize, 0u64);
            let mut queue = vec![Node::Member(start)];
            while let Some(node) = queue.pop() {
                let mut next: Vec<Node> = Vec::new();
                let txid = match node {
                    Node::Member(i) => {
                        weight = weight.saturating_add(weights[i]);
                        for input in &txs[i].input {
                            let p = input.previous_output.txid;
                            if let Some(j) = member_of(&p) {
                                next.push(Node::Member(j));
                            } else if inner.entries.contains_key(&p) {
                                next.push(Node::Pool(p));
                            }
                        }
                        txids[i]
                    }
                    Node::Pool(t) => {
                        let Some(entry) = inner.entries.get(&t) else {
                            continue;
                        };
                        weight = weight.saturating_add(entry.adjusted_weight());
                        buf.clear();
                        Self::collect_children(inner, &t, &mut buf);
                        buf.extend(entry.tx.input.iter().map(|i| i.previous_output.txid));
                        next.extend(
                            buf.iter()
                                .filter(|n| inner.entries.contains_key(*n))
                                .map(|n| Node::Pool(*n)),
                        );
                        t
                    }
                };
                count += 1;
                if count > cfg.max_cluster_count || weight > max_weight {
                    return Err(MempoolError::TooLongMempoolChain);
                }
                next.extend(
                    spenders
                        .get(&txid)
                        .into_iter()
                        .flatten()
                        .map(|j| Node::Member(*j)),
                );
                for n in next {
                    if seen.insert(n) {
                        queue.push(n);
                    }
                }
            }
        }
        Ok(())
    }

    /// Core's `CheckEphemeralSpends` over a package: a member spending a
    /// parent with dust outputs, in the package or the mempool, must spend
    /// all of them. Returns the first member that does not, and its error.
    fn package_ephemeral_spends(
        inner: &MempoolInner,
        cfg: &MempoolConfig,
        txs: &[Transaction],
    ) -> Option<(usize, MempoolError)> {
        for (i, tx) in txs.iter().enumerate() {
            let mut checked: HashSet<Txid> = HashSet::new();
            for input in &tx.input {
                let parent_txid = input.previous_output.txid;
                if !checked.insert(parent_txid) {
                    continue;
                }
                let parent = txs[..i]
                    .iter()
                    .find(|m| m.compute_txid() == parent_txid)
                    .or_else(|| inner.entries.get(&parent_txid).map(|e| &e.tx));
                let Some(parent) = parent else { continue };
                let dust = Self::dust_output_indices(parent, cfg.dust_relay_fee);
                let sweeps_all = dust.iter().all(|&di| {
                    tx.input.iter().any(|i| {
                        i.previous_output.txid == parent_txid && i.previous_output.vout == di
                    })
                });
                if !sweeps_all {
                    return Some((
                        i,
                        MempoolError::MissingEphemeralSpends(format!(
                            "missing-ephemeral-spends, tx {} (wtxid={}) did not spend parent's ephemeral dust",
                            tx.compute_txid(),
                            crate::validation::decode::wtxid(tx)
                        )),
                    ));
                }
            }
        }
        None
    }

    /// Core's package RBF, everything before the commit
    /// (`AcceptMultipleTransactions` with `m_allow_replacement`): each
    /// member's `PreChecks`, then `PackageRBFChecks`, the cluster limits,
    /// `CheckEphemeralSpends` and the scripts. Nothing is evicted or admitted
    /// here, so a package refused at any step leaves the mempool as it was;
    /// the caller commits a package that passes.
    ///
    /// `members` are the transactions `submitpackage` evaluates together, in
    /// package order, after the rest were admitted or refused on their own,
    /// coming from `source`.
    fn package_rbf_checks(
        &self,
        members: &[Transaction],
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        source: TxSource,
    ) -> Result<(), PackageRbfRefusal> {
        let mut pre = Vec::with_capacity(members.len());
        for (i, tx) in members.iter().enumerate() {
            let checked = self
                .test_prechecks(tx, chain_state, Some(&members[..i]), true)
                .map_err(|e| PackageRbfRefusal::Member(i, e))?;
            pre.push(checked);
        }
        let failed = |reason: &str, detail: Option<String>| {
            PackageRbfRefusal::Package(match detail {
                Some(detail) => format!("package RBF failed: {reason}, {detail}"),
                None => format!("package RBF failed: {reason}"),
            })
        };

        // Only a parent and its child: with more, or with an unconfirmed
        // parent in the mempool, the new cluster would hold more than the
        // two of them, which the checks below do not describe.
        if pre.len() != 2
            || !members[1]
                .input
                .iter()
                .any(|i| i.previous_output.txid == pre[0].txid)
        {
            return Err(failed("package must be 1-parent-1-child", None));
        }
        if pre.iter().any(|p| !p.mempool_parents.is_empty()) {
            return Err(failed(
                "new transaction cannot have mempool ancestors",
                None,
            ));
        }

        let cfg = self.config.read().clone();
        let inner = self.inner.read();
        let child = pre[1].txid;
        let conflicts: HashSet<Txid> = pre
            .iter()
            .flat_map(|p| p.conflicts.iter().copied())
            .collect();

        // `-mempoolfullrbf=0`: every direct conflict must signal, as
        // `rbf_check` asks of a single replacement. Core has no such switch.
        if !cfg.full_rbf {
            for (i, p) in pre.iter().enumerate() {
                if p.conflicts.iter().any(|c| {
                    inner
                        .entries
                        .get(c)
                        .is_some_and(|e| !Self::signals_rbf(&e.tx))
                }) {
                    return Err(PackageRbfRefusal::Member(i, MempoolError::ConflictingSpend));
                }
            }
        }

        // Rule 5 over the conflicts of both, as the child's replacement.
        let bound = Self::rbf_eviction_bound(&cfg);
        let clusters = Self::conflicting_cluster_count(
            &inner,
            &conflicts,
            policy::MAX_REPLACEMENT_CANDIDATES,
            bound,
        );
        if clusters > policy::MAX_REPLACEMENT_CANDIDATES {
            return Err(failed(
                "too many potential replacements",
                Some(format!(
                    "rejecting replacement {child}; too many conflicting clusters ({clusters} > {})",
                    policy::MAX_REPLACEMENT_CANDIDATES
                )),
            ));
        }
        let Some((evicted, conflict_fees)) = Self::rbf_conflict_set(&inner, &conflicts, bound)
        else {
            return Err(failed(
                "too many potential replacements",
                Some(format!(
                    "rejecting replacement {child}; the eviction set exceeds {bound} transactions"
                )),
            ));
        };

        // Rules 3 and 4 over the package: its fees against everything it
        // evicts, and its own relay on top, at its summed vsize.
        let fee: u64 = pre.iter().map(|p| p.modified_fee).sum();
        let vsize: u64 = pre.iter().map(|p| p.vsize as u64).sum();
        let weight: u64 = pre.iter().map(|p| p.adj_weight).sum();
        Self::pays_for_rbf(conflict_fees, fee, vsize, &cfg, &child)
            .map_err(|(_, err)| failed("insufficient anti-DoS fees", Some(err)))?;

        // The two must be one chunk, the child paying for its parent, not
        // only for the replacement's relay. Core's `CFeeRate` comparison is
        // exact; its text is the rate per kvB, rounded down.
        let parent_fee = pre[0].modified_fee;
        let parent_vsize = pre[0].vsize as u64;
        if u128::from(fee) * u128::from(parent_vsize) <= u128::from(parent_fee) * u128::from(vsize)
        {
            let per_kvb = |fee: u64, vsize: u64| {
                let rate = fee.saturating_mul(1000) / vsize.max(1);
                format!("{}.{:08} BTC/kvB", rate / 100_000_000, rate % 100_000_000)
            };
            return Err(failed(
                "package feerate is less than or equal to parent feerate",
                Some(format!(
                    "package feerate {} <= parent feerate is {}",
                    per_kvb(fee, vsize),
                    per_kvb(parent_fee, parent_vsize)
                )),
            ));
        }

        // The two make a cluster of their own: no mempool parent, and
        // nothing in the mempool spends them yet.
        if pre.len() > cfg.max_cluster_count || weight > cfg.max_cluster_vsize.saturating_mul(4) {
            return Err(PackageRbfRefusal::Package(
                MempoolError::TooLongMempoolChain.state_string(),
            ));
        }

        // A single chunk, so the new side of the diagram is the package as
        // one transaction with no mempool parents.
        Self::rbf_improves_diagram(
            &inner,
            &cfg,
            weight,
            fee,
            &[],
            &conflicts,
            &HashSet::new(),
            &evicted,
        )
        .map_err(|e| {
            failed(
                &e.reject_details().unwrap_or_else(|| e.reject_reason()),
                None,
            )
        })?;

        // Unconditionally, unlike `testmempoolaccept`: admission enforces the
        // dust spends whatever `-acceptnonstdtxn` says, and a refusal there
        // would come after the parent had evicted its conflicts.
        if let Some((i, e)) = Self::package_ephemeral_spends(&inner, &cfg, members) {
            return Err(PackageRbfRefusal::Member(i, e));
        }

        // The mempool size the child's policy sees on admission: after the
        // parent has replaced what it conflicts with and gone in.
        let parent_evicted = Self::rbf_conflict_set(&inner, &pre[0].conflicts, usize::MAX)
            .map(|(set, _)| set)
            .unwrap_or_default();
        let freed: usize = parent_evicted
            .iter()
            .filter_map(|t| inner.entries.get(t))
            .map(|e| bitcoin::consensus::serialize(&e.tx).len())
            .sum();
        let child_sees = inner.total_bytes.saturating_sub(freed)
            + bitcoin::consensus::serialize(&members[0]).len();
        drop(inner);

        // Scripts and the policy, the child taking on its parent's scope.
        // A member the policy would hold may not displace an acting
        // transaction, as admission refuses it (two-class isolation); found
        // here, before the parent evicts anything.
        let mut inherited = QuarantineScope::acting();
        for (i, (tx, checked)) in members.iter().zip(pre).enumerate() {
            let own_conflicts = checked.conflicts.clone();
            let (_, _, _, scope) = self
                .test_finish_scoped(
                    tx,
                    chain_state,
                    script_verifier,
                    checked,
                    inherited,
                    (i > 0).then_some(child_sees),
                    source,
                )
                .map_err(|e| PackageRbfRefusal::Member(i, e))?;
            if scope.is_quarantined()
                && own_conflicts.iter().any(|c| {
                    self.inner
                        .read()
                        .entries
                        .get(c)
                        .is_some_and(|e| e.scope.is_acting())
                })
            {
                return Err(PackageRbfRefusal::Member(i, MempoolError::ConflictingSpend));
            }
            inherited.relay |= scope.relay;
            inherited.template |= scope.template;
        }
        Ok(())
    }

    /// Count how many dust outputs a transaction has (below the dust threshold
    /// at `dust_relay_fee`, excluding OP_RETURN).
    fn count_dust_outputs(tx: &Transaction, dust_relay_fee: u64) -> usize {
        tx.output
            .iter()
            .filter(|o| {
                !o.script_pubkey.is_op_return() && {
                    let threshold =
                        policy::dust_threshold_with_rate(&o.script_pubkey, dust_relay_fee);
                    o.value.to_sat() < threshold
                }
            })
            .count()
    }

    /// Identify the indices of dust outputs in a transaction, at
    /// `dust_relay_fee`.
    fn dust_output_indices(tx: &Transaction, dust_relay_fee: u64) -> Vec<u32> {
        tx.output
            .iter()
            .enumerate()
            .filter_map(|(i, o)| {
                if o.script_pubkey.is_op_return() {
                    return None;
                }
                let threshold = policy::dust_threshold_with_rate(&o.script_pubkey, dust_relay_fee);
                if o.value.to_sat() < threshold {
                    Some(i as u32)
                } else {
                    None
                }
            })
            .collect()
    }

    /// A package member's base fee, resolving each input against the UTXO
    /// set, then the package's own outputs, then the mempool — the same three
    /// places the ephemeral-dust branch below resolves them.
    ///
    /// `None` when an input resolves nowhere: the fee is unknowable, and
    /// acceptance will refuse the transaction with a reason that says so.
    fn package_member_fee(
        &self,
        tx: &Transaction,
        chain_state: &ChainState,
        pkg_tx_map: &HashMap<Txid, &Transaction>,
    ) -> Option<(u64, u64)> {
        let mut prev_outputs = Vec::with_capacity(tx.input.len());
        for input in &tx.input {
            let prev = if let Some(coin) = chain_state.get_coin(&input.previous_output) {
                TxOut {
                    value: bitcoin::Amount::from_sat(coin.amount),
                    script_pubkey: coin.script_pubkey,
                }
            } else if let Some(parent) = pkg_tx_map.get(&input.previous_output.txid) {
                parent
                    .output
                    .get(input.previous_output.vout as usize)?
                    .clone()
            } else {
                let inner = self.inner.read();
                let entry = inner.entries.get(&input.previous_output.txid)?;
                entry
                    .tx
                    .output
                    .get(input.previous_output.vout as usize)?
                    .clone()
            };
            prev_outputs.push(prev);
        }
        let sum_in: u64 = prev_outputs
            .iter()
            .map(|o| o.value.to_sat())
            .fold(0, u64::saturating_add);
        let sum_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        let adj_weight = policy::sigops_adjusted_weight(
            tx.weight().to_wu(),
            Self::sigop_cost_of(tx, &prev_outputs),
        );
        Some((sum_in.saturating_sub(sum_out), adj_weight))
    }

    /// Core's `PreCheckEphemeralTx` (`src/policy/ephemeral_policy.cpp`).
    ///
    /// A transaction carrying dust must pay nothing at all — no base fee and
    /// no `prioritisetransaction` delta — because the point of ephemeral dust
    /// is that a miner has no incentive to mine the parent without the child
    /// that sweeps its dust. Core tests `base_fee != 0 || mod_fee != 0`, so a
    /// delta alone disqualifies a transaction whose base fee is zero.
    ///
    /// Runs on both the single-transaction and the package path; Core calls it
    /// from `PreChecks`, which both `AcceptSingleTransaction` and
    /// `AcceptMultipleTransactions` go through.
    fn pre_check_ephemeral(
        tx: &Transaction,
        base_fee: u64,
        modified_fee: i64,
        dust_relay_fee: u64,
    ) -> Result<(), MempoolError> {
        if (base_fee != 0 || modified_fee != 0) && Self::count_dust_outputs(tx, dust_relay_fee) > 0
        {
            return Err(MempoolError::EphemeralDustFee);
        }
        Ok(())
    }

    /// Submit a package of transactions to the mempool. Supports Bitcoin Core's
    /// ephemeral dust policy: a parent with exactly one dust output and zero
    /// base fee is allowed if a child in the same package spends that dust
    /// output.
    ///
    /// Returns `(package_msg, tx_results)` where `package_msg` is "success" on
    /// full acceptance, or an error description otherwise, and `tx_results` is
    /// a per-wtxid map of results.
    pub fn accept_package(
        &self,
        txs: Vec<Transaction>,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
    ) -> (String, serde_json::Map<String, serde_json::Value>) {
        let r = self.accept_package_with(txs, chain_state, script_verifier, None);
        (r.package_msg, r.tx_results)
    }

    /// [`Self::accept_package`] with the caller's own `maxfeerate` ceiling.
    ///
    /// Core threads `submitpackage`'s `maxfeerate` into `PreChecks` as
    /// `m_client_maxfeerate` and refuses a member above it with
    /// `max-fee-exceeded` *before* admitting it. The ceiling is in sat/kvB;
    /// `None` (and Core's `0`) means no check.
    pub fn accept_package_with(
        &self,
        txs: Vec<Transaction>,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        client_maxfeerate: Option<u64>,
    ) -> PackageResult {
        self.accept_package_from(
            txs,
            chain_state,
            script_verifier,
            client_maxfeerate,
            TxSource::Rpc,
        )
    }

    /// [`Self::accept_package_with`] for a package from `source`: a local
    /// surface's, refused where a member would be relay-quarantined, or a
    /// peer's (Core's 1-parent-1-child relay), quarantined as relayed
    /// transactions are.
    pub fn accept_package_from(
        &self,
        txs: Vec<Transaction>,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        client_maxfeerate: Option<u64>,
        source: TxSource,
    ) -> PackageResult {
        use serde_json::json;

        // Until the last member is in or taken back out.
        let _admission = self.admission.lock();
        let cfg = self.config.read().clone();
        let mut tx_results: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();

        // Phase 1: Decode + compute txids, build a lookup of package outputs.
        // Also track which outputs each tx produces so we can check ephemeral
        // dust spending later.
        struct PkgTx {
            tx: Transaction,
            txid: Txid,
            wtxid: bitcoin::Wtxid,
        }
        impl PackageMember for PkgTx {
            fn tx(&self) -> &Transaction {
                &self.tx
            }
            fn txid(&self) -> Txid {
                self.txid
            }
        }
        let pkg: Vec<PkgTx> = txs
            .into_iter()
            .map(|tx| {
                let txid = tx.compute_txid();
                // Core's wtxid, which keys `tx-results` (the txid for a
                // transaction with no inputs).
                let wtxid = crate::validation::decode::wtxid(&tx);
                PkgTx { tx, txid, wtxid }
            })
            .collect();

        // Core's `IsWellFormedPackage` (`src/policy/packages.cpp`), run before
        // any per-transaction work.
        //
        // These are not cosmetic parity: without the count and weight caps, a
        // 10 MiB request body is roughly 80,000 minimal transactions, and the
        // phases below are O(N^2) in the package while repeatedly taking the
        // mempool write lock — on the API runtime shared with Esplora,
        // Electrum and gRPC. Without the sort check, an out-of-order package
        // reports a spurious `missing-inputs` because the child is attempted
        // before its parent. Without the conflict check, two members spending
        // one outpoint reach the accept path together.
        if let Err(reason) = check_well_formed_package(&pkg) {
            // Core still answers with an entry for every submitted wtxid: the
            // package aborted before any per-transaction processing, so each
            // one carries `package-not-validated` (`rpc/mempool.cpp`). A
            // caller keying its own bookkeeping off `tx-results` otherwise
            // sees an empty map and cannot tell which of its transactions the
            // node even looked at.
            for ptx in &pkg {
                tx_results.insert(
                    ptx.wtxid.to_string(),
                    json!({
                        "txid": ptx.txid.to_string(),
                        "error": "package-not-validated",
                    }),
                );
            }
            return PackageResult {
                package_msg: reason.to_string(),
                tx_results,
                replaced: Vec::new(),
                member_errors: HashMap::new(),
            };
        }

        // Build a set of txids in the package for CPFP resolution.
        let _pkg_txids: HashSet<Txid> = pkg.iter().map(|p| p.txid).collect();

        // Track package outputs: txid -> tx, for CPFP within the package.
        let pkg_tx_map: HashMap<Txid, &Transaction> = pkg.iter().map(|p| (p.txid, &p.tx)).collect();

        // `maxfeerate`, Core's `m_client_maxfeerate`: refuse a member above the
        // caller's own ceiling *before* admitting it, so the transaction never
        // reaches the mempool. Core checks it in `PreChecks`, on the modified
        // fee over the vsize.
        let mut over_maxfeerate: HashSet<Txid> = HashSet::new();
        if let Some(limit) = client_maxfeerate.filter(|r| *r > 0) {
            for ptx in &pkg {
                // A member already in the mempool is Core's `MEMPOOL_ENTRY`:
                // it is reported as resident, not re-judged against the
                // caller's ceiling.
                if self.inner.read().entries.contains_key(&ptx.txid) {
                    continue;
                }
                // Core judges the ceiling only after `PreChecks`, which opens
                // with `CheckTransaction` (`AcceptSingleTransactionInternal`,
                // `AcceptMultipleTransactionsInternal`, `src/validation.cpp`
                // v32.1). A member failing it is refused for that instead:
                // one spending a coin twice would otherwise count the coin
                // twice and report `max feerate exceeded`.
                if crate::validation::tx::check_transaction(&ptx.tx).is_err() {
                    continue;
                }
                // Unknowable fee (an input resolves nowhere) — acceptance will
                // refuse it for that instead, and with a better reason.
                let Some((base_fee, adj_weight)) =
                    self.package_member_fee(&ptx.tx, chain_state, &pkg_tx_map)
                else {
                    continue;
                };
                let delta = self
                    .inner
                    .read()
                    .fee_deltas
                    .get(&ptx.txid)
                    .copied()
                    .unwrap_or(0);
                // Core's `CFeeRate(ws.m_modified_fees, ws.m_vsize)`: the
                // sigop-adjusted size.
                let rate = policy::fee_rate_sat_per_kvb(modified_fee(base_fee, delta), adj_weight);
                if rate > limit {
                    over_maxfeerate.insert(ptx.txid);
                    tx_results.insert(
                        ptx.wtxid.to_string(),
                        json!({
                            "txid": ptx.txid.to_string(),
                            // Core's `TxValidationState` string for
                            // `m_client_maxfeerate` (`validation.cpp`);
                            // `max-fee-exceeded` is `testmempoolaccept`'s
                            // reject-reason, a different surface.
                            "error": "max feerate exceeded",
                        }),
                    );
                }
            }
        }

        // Phase 2: Identify ephemeral dust parents. An ephemeral dust parent is
        // a zero-fee transaction with exactly one dust output. It may enter the
        // mempool as part of a package if a child spends its dust output.
        //
        // For each parent tx: check fee=0, exactly 1 dust output. If it has
        // nonzero fee + dust, that's an error.

        // First pass: try to accept each tx normally. Those that fail due to
        // fee or dust are candidates for ephemeral dust handling.
        let mut accepted_txids: HashSet<Txid> = HashSet::new();
        let mut ephemeral_parents: HashMap<Txid, Transaction> = HashMap::new();
        // Parents refused only for their feerate, with no dust: Core's
        // `TX_RECONSIDERABLE`, which a child in the package may pay for. Each
        // with the error it got on its own.
        let mut cpfp_parents: HashMap<Txid, Refusal> = HashMap::new();
        // Members refused on their own only for what their replacement pays:
        // Core's `TX_RECONSIDERABLE` from `ReplacementChecks`, which the
        // package may pay for together (package RBF).
        let mut rbf_members: HashSet<Txid> = HashSet::new();
        // What each deferred member was refused for on its own, which is what
        // Core reports for it if the package is not evaluated together, or
        // fails as a whole for a reason that belongs to another member.
        let mut deferred_err: HashMap<Txid, Refusal> = HashMap::new();
        let mut failed: HashMap<bitcoin::Wtxid, Refusal> = HashMap::new();
        let mut accepted_results: Vec<AcceptedMember> = Vec::new();
        // Members whose txid is resident under a *different* witness: Core's
        // `DIFFERENT_WITNESS` result type, reported as `other-wtxid`.
        let mut same_txid_other_witness: HashMap<Txid, bitcoin::Wtxid> = HashMap::new();
        // Everything in the mempool that any member conflicts with, sampled
        // before the package runs. Whatever is gone afterwards was replaced —
        // `accept_transaction` does the replacing internally and reports only
        // the accepted txid, so this is how the set is recovered for Core's
        // `replaced-transactions`.
        //
        // Core's `m_replaced_transactions` is `m_all_conflicts`: the direct
        // conflicts *and* their descendants, which the replacement evicts
        // too. Sampling only the direct spenders under-reported every
        // replacement of a transaction with children.
        // What the members' own admissions replaced, which includes a
        // sibling a TRUC member evicted: no input of the package touches it,
        // so `conflicts_before` cannot see it.
        let mut member_replaced: HashSet<Txid> = HashSet::new();
        let conflicts_before: HashSet<Txid> = {
            let inner = self.inner.read();
            let direct: HashSet<Txid> = pkg
                .iter()
                .flat_map(|p| p.tx.input.iter())
                .filter_map(|i| inner.spends.get(&i.previous_output).copied())
                .filter(|t| !pkg.iter().any(|p| p.txid == *t))
                .collect();
            Self::rbf_conflict_set(&inner, &direct, usize::MAX)
                .expect("an unbounded walk cannot exceed usize::MAX")
                .0
        };

        for ptx in &pkg {
            if over_maxfeerate.contains(&ptx.txid) {
                continue;
            }
            // Check if already in mempool
            {
                let inner = self.inner.read();
                if let Some(entry) = inner.entries.get(&ptx.txid) {
                    let resident_wtxid = crate::validation::decode::wtxid(&entry.tx);
                    if resident_wtxid != ptx.wtxid {
                        same_txid_other_witness.insert(ptx.txid, resident_wtxid);
                    } else {
                        accepted_results.push(AcceptedMember::from_entry(
                            ptx.wtxid,
                            ptx.txid,
                            entry,
                            Admission::Resident,
                        ));
                    }
                    accepted_txids.insert(ptx.txid);
                    continue;
                }
            }

            // Try normal acceptance. Room is made once the whole package is
            // in, not member by member.
            let mut admit = PackageAdmit {
                defer_trim: true,
                ..Default::default()
            };
            let accepted = self.accept_transaction_led(
                ptx.tx.clone(),
                chain_state,
                script_verifier,
                source,
                false,
                Vec::new(),
                &mut admit,
            );
            member_replaced.extend(admit.replaced);
            match accepted {
                Ok(txid) => {
                    accepted_txids.insert(txid);
                    let inner = self.inner.read();
                    if let Some(entry) = inner.entries.get(&txid) {
                        accepted_results.push(AcceptedMember::from_entry(
                            ptx.wtxid,
                            txid,
                            entry,
                            Admission::Individual,
                        ));
                    }
                }
                // `MempoolMinFeeNotMet` belongs here with the static floor's
                // `InsufficientFee`: a zero-fee ephemeral dust parent fails the
                // relay floor by construction, and which of the two floors
                // refused it is an accident of whether the pool has evicted
                // anything yet. Leaving it out sent every dust parent to the
                // catch-all arm the moment the rolling minimum rose above zero,
                // failing a package form that works on an idle node.
                Err(
                    orig_err @ (MempoolError::InsufficientFee(..)
                    | MempoolError::MempoolMinFeeNotMet(..)
                    | MempoolError::Dust
                    | MempoolError::EphemeralDustFee),
                ) => {
                    // Candidate for ephemeral dust parent: check the conditions.
                    let dust_count = Self::count_dust_outputs(&ptx.tx, cfg.dust_relay_fee);
                    let sum_out: u64 = ptx.tx.output.iter().map(|o| o.value.to_sat()).sum();
                    // Resolve inputs to compute fee (may reference confirmed or
                    // package-internal outputs).
                    let mut sum_in: u64 = 0;
                    let mut inputs_ok = true;
                    for input in &ptx.tx.input {
                        if let Some(coin) = chain_state.get_coin(&input.previous_output) {
                            sum_in += coin.amount;
                        } else if let Some(parent_tx) = pkg_tx_map.get(&input.previous_output.txid)
                        {
                            if let Some(out) =
                                parent_tx.output.get(input.previous_output.vout as usize)
                            {
                                sum_in += out.value.to_sat();
                            } else {
                                inputs_ok = false;
                                break;
                            }
                        } else {
                            let inner = self.inner.read();
                            if let Some(entry) = inner.entries.get(&input.previous_output.txid) {
                                if let Some(out) =
                                    entry.tx.output.get(input.previous_output.vout as usize)
                                {
                                    sum_in += out.value.to_sat();
                                } else {
                                    inputs_ok = false;
                                    break;
                                }
                            } else {
                                inputs_ok = false;
                                break;
                            }
                        }
                    }

                    if !inputs_ok {
                        failed.insert(
                            ptx.wtxid,
                            (
                                "bad-txns-inputs-missingorspent".to_string(),
                                MempoolError::MissingInputs,
                            ),
                        );
                        continue;
                    }

                    let base_fee = sum_in.saturating_sub(sum_out);

                    // Core's ordering: `IsStandardTx` refuses more than one
                    // dust output before anything else, then
                    // `PreCheckEphemeralTx` refuses a dusty transaction that
                    // pays a fee, then the relay floor applies. The strings
                    // come from the error variants so the two admission paths
                    // cannot drift apart.
                    let fee_delta = self
                        .inner
                        .read()
                        .fee_deltas
                        .get(&ptx.txid)
                        .copied()
                        .unwrap_or(0);
                    if dust_count > policy::MAX_DUST_OUTPUTS_PER_TX {
                        failed.insert(
                            ptx.wtxid,
                            (MempoolError::Dust.to_string(), MempoolError::Dust),
                        );
                    } else if let Err(e) =
                        Self::pre_check_ephemeral(&ptx.tx, base_fee, fee_delta, cfg.dust_relay_fee)
                    {
                        failed.insert(ptx.wtxid, (e.to_string(), e));
                    } else if dust_count == 1 && base_fee == 0 {
                        // Valid ephemeral dust candidate — defer acceptance.
                        deferred_err.insert(ptx.txid, (orig_err.state_string(), orig_err.clone()));
                        ephemeral_parents.insert(ptx.txid, ptx.tx.clone());
                    } else if dust_count == 0
                        && matches!(
                            orig_err,
                            MempoolError::InsufficientFee(..)
                                | MempoolError::MempoolMinFeeNotMet(..)
                        )
                    {
                        // Below a floor and nothing else: the child may pay
                        // for it.
                        cpfp_parents.insert(ptx.txid, (orig_err.state_string(), orig_err.clone()));
                    } else if matches!(orig_err, MempoolError::MempoolMinFeeNotMet(..)) {
                        // The rolling minimum refused it and it is not a dust
                        // parent: report what refused it, with Core's
                        // `TxValidationState::ToString()` shape, rather than
                        // re-deriving a static-floor reason that did not fire.
                        failed.insert(ptx.wtxid, (orig_err.state_string(), orig_err));
                    } else {
                        // Not ephemeral dust — propagate original error.
                        // Re-compute the reason.
                        let weight_u64 = ptx.tx.weight().to_wu();
                        let fee_rate = policy::fee_rate_sat_per_kvb(base_fee, weight_u64);
                        if fee_rate < cfg.min_fee_rate {
                            failed.insert(
                                ptx.wtxid,
                                (
                                    format!(
                                        "min relay fee not met. {} < {}",
                                        fee_rate, cfg.min_fee_rate
                                    ),
                                    MempoolError::InsufficientFee(fee_rate, cfg.min_fee_rate),
                                ),
                            );
                        } else {
                            failed.insert(ptx.wtxid, ("dust".to_string(), MempoolError::Dust));
                        }
                    }
                }
                Err(MempoolError::MissingInputs) => {
                    // Might be a child spending from a package parent — defer
                    // and retry after parents are accepted.
                    deferred_err.insert(
                        ptx.txid,
                        (
                            MempoolError::MissingInputs.to_string(),
                            MempoolError::MissingInputs,
                        ),
                    );
                    let dust_count = Self::count_dust_outputs(&ptx.tx, cfg.dust_relay_fee);
                    if dust_count == 1 {
                        // Resolve inputs to check fee
                        let sum_out: u64 = ptx.tx.output.iter().map(|o| o.value.to_sat()).sum();
                        let mut sum_in: u64 = 0;
                        let mut inputs_ok = true;
                        for input in &ptx.tx.input {
                            if let Some(coin) = chain_state.get_coin(&input.previous_output) {
                                sum_in += coin.amount;
                            } else if let Some(parent_tx) =
                                pkg_tx_map.get(&input.previous_output.txid)
                            {
                                if let Some(out) =
                                    parent_tx.output.get(input.previous_output.vout as usize)
                                {
                                    sum_in += out.value.to_sat();
                                } else {
                                    inputs_ok = false;
                                    break;
                                }
                            } else {
                                let inner = self.inner.read();
                                if let Some(entry) = inner.entries.get(&input.previous_output.txid)
                                {
                                    if let Some(out) =
                                        entry.tx.output.get(input.previous_output.vout as usize)
                                    {
                                        sum_in += out.value.to_sat();
                                    } else {
                                        inputs_ok = false;
                                        break;
                                    }
                                } else {
                                    inputs_ok = false;
                                    break;
                                }
                            }
                        }
                        let base_fee = if inputs_ok {
                            sum_in.saturating_sub(sum_out)
                        } else {
                            1
                        };
                        if inputs_ok && base_fee == 0 {
                            ephemeral_parents.insert(ptx.txid, ptx.tx.clone());
                        } else if inputs_ok && base_fee > 0 {
                            failed.insert(
                                ptx.wtxid,
                                (
                                    MempoolError::EphemeralDustFee.to_string(),
                                    MempoolError::EphemeralDustFee,
                                ),
                            );
                        } else {
                            ephemeral_parents.insert(ptx.txid, ptx.tx.clone());
                        }
                    } else if dust_count > 1 {
                        failed.insert(ptx.wtxid, ("dust".to_string(), MempoolError::Dust));
                    } else {
                        // No dust — this is a child needing CPFP from a parent in the package.
                        ephemeral_parents.insert(ptx.txid, ptx.tx.clone());
                    }
                }
                Err(
                    e @ (MempoolError::InsufficientReplacementFee(..)
                    | MempoolError::DoesNotImproveFeerateDiagram(..)),
                ) => {
                    deferred_err.insert(ptx.txid, (e.state_string(), e));
                    rbf_members.insert(ptx.txid);
                }
                Err(e) => {
                    failed.insert(ptx.wtxid, (e.state_string(), e));
                }
            }
        }

        // Core's `AcceptPackage`: the members refused on their own only for
        // their feerate, or for missing inputs a package parent provides, are
        // evaluated together — unless some member was refused for anything
        // else, which no package feerate changes. Then each keeps the reason
        // it was refused for alone.
        let quit_early = !failed.is_empty() || !over_maxfeerate.is_empty();
        let eval: Vec<&PkgTx> = pkg
            .iter()
            .filter(|p| {
                cpfp_parents.contains_key(&p.txid)
                    || ephemeral_parents.contains_key(&p.txid)
                    || rbf_members.contains(&p.txid)
            })
            .collect();
        let refuse_deferred = |failed: &mut HashMap<bitcoin::Wtxid, Refusal>,
                               members: &[&PkgTx]| {
            for p in members {
                if let Some(err) = cpfp_parents
                    .get(&p.txid)
                    .or_else(|| deferred_err.get(&p.txid))
                {
                    failed.insert(p.wtxid, err.clone());
                }
            }
        };
        let mut package_eval = !eval.is_empty();
        // A package-wide refusal, which Core reports as `package_msg`.
        let mut package_error: Option<String> = None;
        if package_eval && quit_early {
            refuse_deferred(&mut failed, &eval);
            package_eval = false;
        }
        if package_eval {
            // The TRUC rules, as `AcceptMultipleTransactions` applies them:
            // each member's own (`PreChecks`), against the mempool alone and
            // without sibling eviction, then the package's together. Before
            // the combined feerate, as in Core.
            let members: Vec<&Transaction> = eval.iter().map(|p| &p.tx).collect();
            let vsizes: Vec<Option<u64>> = eval
                .iter()
                .map(|p| {
                    self.package_member_fee(&p.tx, chain_state, &pkg_tx_map)
                        .map(|(_, w)| policy::weight_to_vsize(w))
                })
                .collect();
            let inner = self.inner.read();
            let parents_in_pool = |tx: &Transaction| {
                let resident: HashSet<Txid> = tx
                    .input
                    .iter()
                    .map(|i| i.previous_output.txid)
                    .filter(|t| inner.entries.contains_key(t))
                    .collect();
                Self::direct_mempool_parents(tx, &resident)
            };
            let member_failure =
                eval.iter()
                    .zip(&vsizes)
                    .enumerate()
                    .find_map(|(i, (p, vsize))| {
                        let conflicts: HashSet<Txid> =
                            p.tx.input
                                .iter()
                                .filter_map(|i| inner.spends.get(&i.previous_output).copied())
                                .collect();
                        truc::single_truc_checks(
                            &*inner,
                            &p.tx,
                            (*vsize)?,
                            &parents_in_pool(&p.tx),
                            &conflicts,
                        )
                        .map(|f| (i, f.detail))
                    });
            let package_failure = || {
                eval.iter().zip(&vsizes).find_map(|(p, vsize)| {
                    truc::package_truc_checks(
                        &*inner,
                        &p.tx,
                        (*vsize)?,
                        &members,
                        &parents_in_pool(&p.tx),
                    )
                })
            };
            if let Some((i, detail)) = member_failure {
                // Core stops at the member; the others keep what they were
                // refused for alone.
                let rest: Vec<&PkgTx> = eval
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, p)| *p)
                    .collect();
                refuse_deferred(&mut failed, &rest);
                let e = MempoolError::TrucViolation(detail);
                failed.insert(eval[i].wtxid, (e.state_string(), e));
                package_eval = false;
            } else if let Some(detail) = package_failure() {
                refuse_deferred(&mut failed, &eval);
                package_error = Some(MempoolError::TrucViolation(detail).state_string());
                package_eval = false;
            }
        }
        if package_eval {
            // `AcceptMultipleTransactions`' `CheckFeeRate` over the subpackage:
            // its total modified fee against the floors for its total size.
            // A fee that cannot be known (an input resolves nowhere) is left
            // for acceptance to refuse, with the reason that says so.
            let totals = eval.iter().try_fold((0u64, 0u64), |(fee, weight), p| {
                let (base, w) = self.package_member_fee(&p.tx, chain_state, &pkg_tx_map)?;
                let delta = self
                    .inner
                    .read()
                    .fee_deltas
                    .get(&p.txid)
                    .copied()
                    .unwrap_or(0);
                Some((fee.saturating_add(modified_fee(base, delta)), weight + w))
            });
            if let Some((fee, weight)) = totals {
                let floor = {
                    let inner = self.inner.read();
                    Self::fee_floor_failure(&inner, &cfg, fee, weight)
                };
                if let Some(e) = floor {
                    // Core's `FeeFailure` goes on the last member; the others
                    // keep what they were refused for alone.
                    let (last, rest) = eval.split_last().expect("eval is not empty");
                    refuse_deferred(&mut failed, rest);
                    failed.insert(last.wtxid, (e.state_string(), e));
                    package_eval = false;
                }
            }
        }
        // Core's package RBF: members evaluated together that replace mempool
        // transactions. Judged whole, scripts included, before anything is
        // evicted; then committed, and the paths below have nothing left.
        let replaces = package_eval && {
            let inner = self.inner.read();
            eval.iter().any(|p| {
                p.tx.input
                    .iter()
                    .any(|i| inner.spends.contains_key(&i.previous_output))
            })
        };
        if replaces {
            let members: Vec<Transaction> = eval.iter().map(|p| p.tx.clone()).collect();
            match self.package_rbf_checks(&members, chain_state, script_verifier, source) {
                Err(PackageRbfRefusal::Package(msg)) => {
                    refuse_deferred(&mut failed, &eval);
                    package_error = Some(msg);
                }
                Err(PackageRbfRefusal::Member(i, err)) => {
                    let rest: Vec<&PkgTx> = eval
                        .iter()
                        .enumerate()
                        .filter(|(j, _)| *j != i)
                        .map(|(_, p)| *p)
                        .collect();
                    refuse_deferred(&mut failed, &rest);
                    failed.insert(eval[i].wtxid, (err.state_string(), err));
                }
                Ok(()) => {
                    // Parent, then child, under one hold of the mempool lock,
                    // so no reader sees the parent in and the child not, as
                    // Core commits a package's changeset at once. A block can
                    // still commit between the two (the chainstate is not
                    // under this lock), and then the child fails; the parent
                    // comes back out and what it evicted is restored, under
                    // the same hold. Every event waits for the lock's release.
                    let (parent, child) = (eval[0], eval[1]);
                    let hold = || PackageAdmit {
                        defer_trim: true,
                        no_sibling_eviction: true,
                        package_rbf: true,
                        hold_events: true,
                        ..Default::default()
                    };
                    let mut parent_admit = PackageAdmit {
                        skip_fee_floor: true,
                        ..hold()
                    };
                    let mut child_admit = hold();
                    let mut gone: Vec<(Txid, QuarantineScope, u64)> = Vec::new();
                    let outcome = {
                        let mut inner = self.inner.write();
                        match self.accept_transaction_unexpired(
                            parent.tx.clone(),
                            chain_state,
                            script_verifier,
                            source,
                            false,
                            Vec::new(),
                            None,
                            Some(&mut inner),
                            &mut parent_admit,
                        ) {
                            Err(e) => Err((parent, e)),
                            Ok(parent_txid) => {
                                #[cfg(test)]
                                if let Some(hook) = self.between_package_members.lock().as_ref() {
                                    hook(self);
                                }
                                match self.accept_transaction_unexpired(
                                    child.tx.clone(),
                                    chain_state,
                                    script_verifier,
                                    source,
                                    false,
                                    Vec::new(),
                                    None,
                                    Some(&mut inner),
                                    &mut child_admit,
                                ) {
                                    Ok(child_txid) => Ok((parent_txid, child_txid)),
                                    Err(e) => {
                                        gone = self.undo_package_parent(
                                            &mut inner,
                                            parent_txid,
                                            std::mem::take(&mut parent_admit.evicted_entries),
                                            &parent_admit.held,
                                            chain_state,
                                        );
                                        Err((child, e))
                                    }
                                }
                            }
                        }
                    };
                    match outcome {
                        Ok((parent_txid, child_txid)) => {
                            for admit in [&mut parent_admit, &mut child_admit] {
                                for event in admit.held.drain(..) {
                                    self.emit(event);
                                }
                                for event in admit.held_quarantine.drain(..) {
                                    self.emit_quarantine(event);
                                }
                                let replaced_txs = std::mem::take(&mut admit.held_replaced_txs);
                                if !replaced_txs.is_empty()
                                    && let Some(sink) = self.replaced_tx_sink.lock().as_ref()
                                {
                                    sink(replaced_txs);
                                }
                                member_replaced.extend(admit.replaced.drain(..));
                            }
                            let inner = self.inner.read();
                            for (p, txid) in [(parent, parent_txid), (child, child_txid)] {
                                accepted_txids.insert(txid);
                                if let Some(entry) = inner.entries.get(&txid) {
                                    accepted_results.push(AcceptedMember::from_entry(
                                        p.wtxid,
                                        txid,
                                        entry,
                                        Admission::Subpackage,
                                    ));
                                }
                            }
                        }
                        Err((member, err)) => {
                            self.emit_evicted(&gone, EvictReason::BlockConflict);
                            failed.insert(member.wtxid, (err.state_string(), err));
                            let other = if member.txid == parent.txid {
                                child
                            } else {
                                parent
                            };
                            refuse_deferred(&mut failed, &[other]);
                        }
                    }
                    self.remove_expired();
                }
            }
            package_eval = false;
        }
        if !package_eval {
            ephemeral_parents.clear();
            cpfp_parents.clear();
        }

        // The parents the child pays for, admitted below the floors. Their
        // events wait for the child's, and they leave again if it does not get
        // in.
        let mut cpfp_admitted: Vec<Txid> = Vec::new();
        let mut cpfp_held: HashMap<Txid, Vec<MempoolEvent>> = HashMap::new();
        for p in pkg.iter().filter(|p| cpfp_parents.contains_key(&p.txid)) {
            let mut admit = PackageAdmit {
                skip_fee_floor: true,
                defer_trim: true,
                no_sibling_eviction: true,
                ..Default::default()
            };
            match self.accept_transaction_led(
                p.tx.clone(),
                chain_state,
                script_verifier,
                source,
                false,
                Vec::new(),
                &mut admit,
            ) {
                Ok(txid) => {
                    member_replaced.extend(admit.replaced.drain(..));
                    accepted_txids.insert(txid);
                    if admit.floor_skipped {
                        cpfp_admitted.push(txid);
                        cpfp_held.insert(txid, admit.held);
                    }
                    let inner = self.inner.read();
                    if let Some(entry) = inner.entries.get(&txid) {
                        accepted_results.push(AcceptedMember::from_entry(
                            p.wtxid,
                            txid,
                            entry,
                            Admission::Subpackage,
                        ));
                    }
                }
                Err(e) => {
                    failed.insert(p.wtxid, (e.state_string(), e));
                }
            }
        }

        // Phase 3: For ephemeral dust parents, check that a child in the
        // package spends their dust output. Then try to accept them with
        // bypass_limits (zero fee allowed).
        let mut parents_to_accept: Vec<Txid> = Vec::new();
        // The mempool sequence number each admitted ephemeral parent took,
        // for its `Enter`, which waits for the child that sweeps its dust.
        let mut parent_sequence: HashMap<Txid, u64> = HashMap::new();
        // The spent output values each admitted dust parent's held `Enter`
        // carried, for the `Enter` announced in its place.
        let mut parent_amounts: HashMap<Txid, Arc<[u64]>> = HashMap::new();
        // The quarantine-channel events of the dust parents, sent for those
        // still in once the package is settled.
        let mut dust_quarantine: HashMap<Txid, Vec<QuarantineEvent>> = HashMap::new();
        // The admitted ephemeral parents whose `Enter` has gone out.
        let mut announced: HashSet<Txid> = HashSet::new();
        let mut children_to_accept: Vec<Txid> = Vec::new();

        // First identify which deferred txs are parents and which are children.
        for (txid, tx) in &ephemeral_parents {
            let dust_indices = Self::dust_output_indices(tx, cfg.dust_relay_fee);
            if dust_indices.is_empty()
                && !tx.input.iter().any(|i| {
                    ephemeral_parents.contains_key(&i.previous_output.txid)
                        || accepted_txids.contains(&i.previous_output.txid)
                })
            {
                // Not a dust parent and not a child — this shouldn't be deferred.
                // It might have been deferred due to MissingInputs with no dust.
                children_to_accept.push(*txid);
            } else if !dust_indices.is_empty() {
                parents_to_accept.push(*txid);
            } else {
                children_to_accept.push(*txid);
            }
        }

        // Now accept parents (bypass fee checks) and check that children spend dust.
        // Accept parents with zero fee via direct insertion (bypass limits).
        for &parent_txid in &parents_to_accept {
            let parent_tx = match ephemeral_parents.get(&parent_txid) {
                Some(tx) => tx,
                None => continue,
            };
            let dust_indices = Self::dust_output_indices(parent_tx, cfg.dust_relay_fee);
            let wtxid = crate::validation::decode::wtxid(parent_tx);

            // Check that a child in the package (accepted or deferred) spends
            // ALL dust outputs.
            let mut dust_spent = vec![false; dust_indices.len()];
            for ptx in &pkg {
                if ptx.txid == parent_txid {
                    continue;
                }
                for input in &ptx.tx.input {
                    if input.previous_output.txid == parent_txid {
                        for (j, &di) in dust_indices.iter().enumerate() {
                            if input.previous_output.vout == di {
                                dust_spent[j] = true;
                            }
                        }
                    }
                }
            }

            if dust_spent.iter().any(|&s| !s) {
                // Look for a child that spends from this parent but not dust
                // — that's the "unspent-dust" case.
                let has_child_spending = pkg.iter().any(|ptx| {
                    ptx.txid != parent_txid
                        && ptx
                            .tx
                            .input
                            .iter()
                            .any(|i| i.previous_output.txid == parent_txid)
                });
                if has_child_spending {
                    // Child exists but doesn't spend all dust — check which child
                    // to tag with the error.
                    for ptx in &pkg {
                        if ptx.txid == parent_txid {
                            continue;
                        }
                        let spends_parent = ptx
                            .tx
                            .input
                            .iter()
                            .any(|i| i.previous_output.txid == parent_txid);
                        // A child that is already in the mempool is not the
                        // reason this parent is stuck. It reaches here when the
                        // parent is *confirmed* rather than in the package: the
                        // parent's inputs no longer resolve, so it is deferred as
                        // an ephemeral candidate, while the child spends its
                        // now-confirmed outputs and is accepted normally. Core
                        // gathers dust only from in-package and in-mempool
                        // parents (`CheckEphemeralSpends`), so a confirmed parent
                        // contributes none and the child is not refused at all.
                        if spends_parent && !accepted_txids.contains(&ptx.txid) {
                            let spends_all_dust = dust_indices.iter().all(|&di| {
                                ptx.tx.input.iter().any(|i| {
                                    i.previous_output.txid == parent_txid
                                        && i.previous_output.vout == di
                                })
                            });
                            if !spends_all_dust {
                                let text = format!(
                                    "missing-ephemeral-spends, tx {} (wtxid={}) did not spend parent's ephemeral dust",
                                    ptx.txid, ptx.wtxid
                                );
                                failed.insert(
                                    ptx.wtxid,
                                    (text.clone(), MempoolError::MissingEphemeralSpends(text)),
                                );
                            }
                        }
                    }
                }
                // The parent itself cannot enter without its dust being spent.
                // If there was no child at all, report "unspent-dust" as the
                // package_msg. Don't add the parent to the failed map — it just
                // doesn't get accepted.
                continue;
            }

            // The parent goes through the ordinary admission, below the
            // floors (Core's `m_package_feerates`) and with every event held:
            // its `Enter` goes out with the child that sweeps its dust, and an
            // unwound parent is never announced. It is judged by the policy
            // like any member, so a peer's dust parent quarantines (and a
            // local one is refused) as its rules say.
            match self.admit_dust_parent(parent_tx.clone(), chain_state, script_verifier, source) {
                Ok((_, mut admit)) => {
                    // An acting parent's `Enter` waits for its child. A held
                    // one has none: it is off the standard stream, and only
                    // its quarantine-channel event goes out, once settled.
                    let held = admit.held.iter().find_map(|e| match e {
                        MempoolEvent::Enter {
                            mempool_sequence,
                            prev_amounts,
                            ..
                        } => Some((*mempool_sequence, prev_amounts.clone())),
                        _ => None,
                    });
                    dust_quarantine.insert(parent_txid, std::mem::take(&mut admit.held_quarantine));
                    if let Some((seq, amounts)) = held {
                        parent_sequence.insert(parent_txid, seq);
                        if let Some(amounts) = amounts {
                            parent_amounts.insert(parent_txid, amounts);
                        }
                    }
                    accepted_txids.insert(parent_txid);
                    let inner = self.inner.read();
                    if let Some(entry) = inner.entries.get(&parent_txid) {
                        accepted_results.push(AcceptedMember::from_entry(
                            wtxid,
                            parent_txid,
                            entry,
                            Admission::Subpackage,
                        ));
                    }
                }
                Err(e) => {
                    failed.insert(wtxid, (e.state_string(), e));
                }
            }
        }

        // Now try to accept children.
        for &child_txid in &children_to_accept {
            let child_tx = match ephemeral_parents.get(&child_txid) {
                Some(tx) => tx,
                None => continue,
            };
            let wtxid = crate::validation::decode::wtxid(child_tx);

            // Already refused above, for a reason that describes the package
            // rather than the transaction: the child left one of its parent's
            // ephemeral dust outputs unspent, so the parent was not accepted.
            // Retrying it here can only fail again -- its parent is not in the
            // mempool -- and would overwrite `missing-ephemeral-spends` with a
            // bare `bad-txns-inputs-missingorspent`, which names a consequence
            // of the real reason and sends the submitter looking in the wrong
            // place. Core reports the ephemeral reason here.
            if failed.contains_key(&wtxid) {
                continue;
            }

            // Check ephemeral dust spending: for each parent this child spends
            // from that has dust, ensure it spends the dust output.
            let mut ephemeral_violation = false;
            for input in &child_tx.input {
                let parent_txid_ref = input.previous_output.txid;
                // Check in-mempool parents for dust outputs.
                let inner = self.inner.read();
                if let Some(parent_entry) = inner.entries.get(&parent_txid_ref) {
                    let dust_indices =
                        Self::dust_output_indices(&parent_entry.tx, cfg.dust_relay_fee);
                    if !dust_indices.is_empty() {
                        // Parent has dust — does this child spend ALL dust outputs?
                        let spends_all = dust_indices.iter().all(|&di| {
                            child_tx.input.iter().any(|i| {
                                i.previous_output.txid == parent_txid_ref
                                    && i.previous_output.vout == di
                            })
                        });
                        if !spends_all {
                            ephemeral_violation = true;
                            break;
                        }
                    }
                }
            }

            if ephemeral_violation {
                let text = format!(
                    "missing-ephemeral-spends, tx {} (wtxid={}) did not spend parent's ephemeral dust",
                    child_txid, wtxid
                );
                failed.insert(
                    wtxid,
                    (text.clone(), MempoolError::MissingEphemeralSpends(text)),
                );
                continue;
            }

            // The admitted dust parents this child sweeps stay in the pool
            // only if it is accepted (the unwind below), so their `Enter`s go
            // out with its own, ahead of them and in the order the parents
            // went in. A subscriber sees each parent before the child that
            // spends it, as Core announces a package, and never sees a parent
            // the unwind removes.
            let mut swept: Vec<(u64, Txid)> = parent_sequence
                .iter()
                .filter(|(parent, _)| !announced.contains(*parent))
                .filter(|(parent, _)| {
                    ephemeral_parents.get(*parent).is_some_and(|parent_tx| {
                        Self::dust_output_indices(parent_tx, cfg.dust_relay_fee)
                            .iter()
                            .all(|&di| {
                                child_tx.input.iter().any(|i| {
                                    i.previous_output.txid == **parent
                                        && i.previous_output.vout == di
                                })
                            })
                    })
                })
                .map(|(parent, seq)| (*seq, *parent))
                .collect();
            swept.sort_unstable();
            let mut lead: Vec<MempoolEvent> = swept
                .iter()
                .filter_map(|(seq, parent)| {
                    self.dust_parent_enter(parent, *seq, parent_amounts.get(parent).cloned())
                })
                .collect();
            // The held events of the below-floor parents it pays for, all in
            // the order the parents went in.
            let paid_for: Vec<Txid> = cpfp_admitted
                .iter()
                .filter(|parent| {
                    child_tx
                        .input
                        .iter()
                        .any(|i| i.previous_output.txid == **parent)
                })
                .copied()
                .collect();
            for parent in &paid_for {
                if let Some(events) = cpfp_held.get(parent) {
                    lead.extend(events.iter().cloned());
                }
            }
            lead.sort_by_key(|event| match event {
                MempoolEvent::Enter {
                    mempool_sequence, ..
                } => *mempool_sequence,
                _ => 0,
            });

            let mut admit = PackageAdmit {
                defer_trim: true,
                no_sibling_eviction: true,
                ..Default::default()
            };
            let accepted = self.accept_transaction_led(
                child_tx.clone(),
                chain_state,
                script_verifier,
                source,
                false,
                lead,
                &mut admit,
            );
            member_replaced.extend(admit.replaced);
            match accepted {
                Ok(txid) => {
                    accepted_txids.insert(txid);
                    for parent in &paid_for {
                        cpfp_held.remove(parent);
                    }
                    announced.extend(swept.iter().map(|(_, parent)| *parent));
                    let inner = self.inner.read();
                    if let Some(entry) = inner.entries.get(&txid) {
                        accepted_results.push(AcceptedMember::from_entry(
                            wtxid,
                            txid,
                            entry,
                            Admission::Subpackage,
                        ));
                    }
                }
                Err(e) => {
                    failed.insert(wtxid, (e.state_string(), e));
                }
            }
        }

        // An ephemeral dust parent is only allowed in because a child is going
        // to sweep its dust. Above, that was decided *structurally* -- some
        // member of the package names the dust outpoint as an input -- and the
        // parent was then admitted before that member had been through
        // acceptance. If the child did not make it, the parent is left in the
        // mempool paying zero fee with its dust stranded in the UTXO set, which
        // is the one state the whole policy exists to prevent.
        //
        // Core cannot reach this because it validates the package first and
        // only then commits: `CheckEphemeralSpends` runs in
        // `AcceptMultipleTransactions` and returns *before* `FinalizeSubpackage`
        // (`src/validation.cpp`), so a failure anywhere leaves the mempool
        // untouched. satd accepts incrementally, so the equivalent has to be
        // undone here.
        let stranded = self.unwind_stranded_dust_parents(
            &pkg,
            &parents_to_accept,
            &mut accepted_txids,
            cfg.dust_relay_fee,
        );
        // An unwound parent is no longer in the mempool, so it must not be
        // reported with a `vsize` and `fees` as though it were. The unwind
        // clears `accepted_txids`, but `accepted_results` is what the result
        // assembly reads, and it kept the entry — so `submitpackage` said
        // `unspent-dust` at the package level while telling the submitter its
        // parent had been accepted.
        accepted_results.retain(|m| !stranded.contains(&m.txid));

        // A parent let in below the floors on its child's fee leaves with that
        // child. Core cannot reach this — it commits the package only once all
        // of it has validated — and reports the parent's own refusal.
        let unpaid: Vec<Txid> = cpfp_admitted
            .iter()
            .filter(|parent| {
                !pkg.iter().any(|m| {
                    accepted_txids.contains(&m.txid)
                        && m.tx
                            .input
                            .iter()
                            .any(|i| i.previous_output.txid == **parent)
                })
            })
            .copied()
            .collect();
        for txid in self.remove_unannounced(&unpaid) {
            accepted_txids.remove(&txid);
            accepted_results.retain(|m| m.txid != txid);
            if let Some(p) = pkg.iter().find(|p| p.txid == txid)
                && let Some(err) = cpfp_parents.get(&txid)
            {
                failed.insert(p.wtxid, err.clone());
            }
        }

        // Announce any ephemeral parent that survived without a child from the
        // loop above announcing it.
        //
        // The parent's admission holds its events, and it has
        // to: at that point the parent's fate still depends on a child that has
        // not been through acceptance. Emitting there and retracting after the
        // unwind would put an Enter/Leave pair on the stream for a transaction
        // that was never really in the mempool. The sweeping child normally
        // carries the `Enter`; a parent whose dust was swept some other way (a
        // shape `submitpackage`'s topology check refuses) is announced here,
        // so every member of an accepted package still gets its `Enter`, which
        // is what a consumer reconstructing mempool membership from the stream
        // needs.
        for parent_txid in &parents_to_accept {
            // Every parent still in `accepted_txids` here was admitted above,
            // which recorded its sequence number.
            if !accepted_txids.contains(parent_txid) || announced.contains(parent_txid) {
                continue;
            }
            let Some(&mempool_sequence) = parent_sequence.get(parent_txid) else {
                continue;
            };
            let amounts = parent_amounts.get(parent_txid).cloned();
            if let Some(event) = self.dust_parent_enter(parent_txid, mempool_sequence, amounts) {
                self.emit(event);
            }
        }
        {
            let inner = self.inner.read();
            let kept: Vec<QuarantineEvent> = dust_quarantine
                .into_iter()
                .filter(|(txid, _)| inner.entries.contains_key(txid))
                .flat_map(|(_, events)| events)
                .collect();
            drop(inner);
            for event in kept {
                self.emit_quarantine(event);
            }
        }

        // Determine package_msg.
        //
        // Core distinguishes the two. An unspent-dust failure is a property of
        // the *package* -- `CheckEphemeralSpends` failing sets
        // `PCKG_TX, "unspent-dust"` -- and it is checked before any per-member
        // policy failure can be reported, so it wins over `transaction failed`
        // whenever both are present (`src/validation.cpp`).
        // Core's `LimitMempoolSize` after the package: one trim, now that every
        // member is in and a parent ranks with the child that pays for it. A
        // member trimmed away is reported as `mempool full`, whether it came
        // in with this package or was already resident.
        let trimmed = self.trim_to_size();
        let mut trimmed_member = false;
        for p in &pkg {
            if trimmed.contains(&p.txid) {
                accepted_results.retain(|m| m.txid != p.txid);
                accepted_txids.remove(&p.txid);
                same_txid_other_witness.remove(&p.txid);
                failed.insert(
                    p.wtxid,
                    (
                        MempoolError::MempoolFull.to_string(),
                        MempoolError::MempoolFull,
                    ),
                );
                trimmed_member = true;
            }
        }

        let unspent_dust = !stranded.is_empty()
            || parents_to_accept
                .iter()
                .any(|txid| !accepted_txids.contains(txid) && !trimmed.contains(txid));
        //
        // A member refused for the caller's `maxfeerate` ceiling never enters
        // the acceptance loop, so it is in `over_maxfeerate` and not `failed`
        // — and Core reports that refusal at package level too
        // (`PCKG_TX, "transaction failed"`, `AcceptMultipleTransactions`).
        // Counting only `failed` answered `success` for a package whose
        // every member was refused.
        let package_msg = if unspent_dust {
            "unspent-dust".to_string()
        } else if let Some(e) = package_error.filter(|_| !trimmed_member) {
            e
        } else if !failed.is_empty() || !over_maxfeerate.is_empty() || trimmed_member {
            "transaction failed".to_string()
        } else {
            "success".to_string()
        };

        // Build per-tx results. Core emits an entry for **every** submitted
        // wtxid (`rpc/mempool.cpp`), so a member that reached neither the
        // accepted nor the failed set still gets one — otherwise a caller
        // keying its bookkeeping off `tx-results` silently loses a
        // transaction it submitted.
        //
        // `effective-feerate` and `effective-includes` are Core's answer to
        // "what did you actually judge this by", and the answer is per result
        // type (`validation.cpp`, `AcceptPackage`): a member accepted on its
        // own is judged by its own modified fee over its own vsize and
        // `effective-includes` is just its wtxid; the members that went
        // through the deferred parent/child path were judged together, so
        // they share one feerate over that set and list every wtxid in it;
        // a member that was already resident gets neither, because the node
        // cannot know what it was judged by when it first came in.
        let replaced: Vec<Txid> = {
            let inner = self.inner.read();
            conflicts_before
                .union(&member_replaced)
                .filter(|t| !inner.entries.contains_key(*t))
                .copied()
                .collect()
        };

        let subpackage: Vec<&AcceptedMember> = accepted_results
            .iter()
            .filter(|m| m.admission == Admission::Subpackage)
            .collect();
        let subpackage_feerate = policy::fee_rate_sat_per_kvb(
            subpackage.iter().map(|m| m.modified_fee).sum(),
            subpackage.iter().map(|m| m.weight).sum(),
        );
        // In package order, as Core lists the subpackage's wtxids.
        let subpackage_includes: Vec<String> = pkg
            .iter()
            .filter(|p| subpackage.iter().any(|m| m.wtxid == p.wtxid))
            .map(|p| p.wtxid.to_string())
            .collect();

        for ptx in &pkg {
            if let Some((err, _)) = failed.get(&ptx.wtxid) {
                tx_results.insert(
                    ptx.wtxid.to_string(),
                    json!({
                        "txid": ptx.txid.to_string(),
                        "error": err,
                    }),
                );
            } else if let Some(m) = accepted_results.iter().find(|m| m.wtxid == ptx.wtxid) {
                let mut fees = json!({
                    "base": crate::rpc::amounts::format_amount(
                        m.fee,
                        crate::rpc::amounts::default_unit(),
                    ),
                });
                let effective = match m.admission {
                    Admission::Resident => None,
                    Admission::Individual => Some((
                        policy::fee_rate_sat_per_kvb(m.modified_fee, m.weight),
                        vec![m.wtxid.to_string()],
                    )),
                    Admission::Subpackage => {
                        Some((subpackage_feerate, subpackage_includes.clone()))
                    }
                };
                if let Some((rate, includes)) = effective {
                    fees["effective-feerate"] = json!(crate::rpc::amounts::format_amount(
                        rate,
                        crate::rpc::amounts::default_unit(),
                    ));
                    fees["effective-includes"] = json!(includes);
                }
                tx_results.insert(
                    ptx.wtxid.to_string(),
                    json!({
                        "txid": ptx.txid.to_string(),
                        // Core's `submitpackage`: `vsize` and
                        // `vsize_adjusted` are the sigop-adjusted size,
                        // `vsize_bip141` the BIP 141 one.
                        "vsize": m.vsize,
                        "vsize_adjusted": m.vsize,
                        "vsize_bip141": m.vsize_bip141,
                        "fees": fees,
                    }),
                );
            } else if let Some(other) = same_txid_other_witness.get(&ptx.txid) {
                // Core's `DIFFERENT_WITNESS`: a transaction with this txid is
                // already in the mempool under another wtxid. Not an error —
                // the submitter's transaction is redundant, and Core points at
                // the one that is resident.
                tx_results.insert(
                    ptx.wtxid.to_string(),
                    json!({
                        "txid": ptx.txid.to_string(),
                        "other-wtxid": other.to_string(),
                    }),
                );
            } else if !tx_results.contains_key(&ptx.wtxid.to_string()) {
                tx_results.insert(
                    ptx.wtxid.to_string(),
                    json!({
                        "txid": ptx.txid.to_string(),
                        "error": "package-not-validated",
                    }),
                );
            }
        }

        let member_errors = failed
            .into_iter()
            .map(|(wtxid, (_, e))| (wtxid, e))
            .collect();
        PackageResult {
            package_msg,
            tx_results,
            replaced,
            member_errors,
        }
    }

    /// Admit an ephemeral dust parent of a package: the ordinary admission,
    /// below the floors (Core's `m_package_feerates`), with every event
    /// held for the caller, so its `Enter` can go out with the child that
    /// sweeps its dust and an unwound parent is never announced.
    fn admit_dust_parent(
        &self,
        tx: Transaction,
        chain_state: &ChainState,
        script_verifier: &dyn ScriptVerifier,
        source: TxSource,
    ) -> Result<(Txid, PackageAdmit), MempoolError> {
        let mut admit = PackageAdmit {
            skip_fee_floor: true,
            defer_trim: true,
            no_sibling_eviction: true,
            hold_events: true,
            ..Default::default()
        };
        let txid = self.accept_transaction_led(
            tx,
            chain_state,
            script_verifier,
            source,
            false,
            Vec::new(),
            &mut admit,
        )?;
        Ok((txid, admit))
    }

    /// The `Enter` of an ephemeral dust parent, whose admission held it back,
    /// with the sequence number its insert took and the spent output values
    /// its held `Enter` carried. `None` if it is no longer in the pool.
    fn dust_parent_enter(
        &self,
        txid: &Txid,
        mempool_sequence: u64,
        prev_amounts: Option<Arc<[u64]>>,
    ) -> Option<MempoolEvent> {
        let entry = self.get(txid)?;
        Some(MempoolEvent::Enter {
            txid: *txid,
            fee: entry.fee,
            vsize: policy::weight_to_vsize(entry.adjusted_weight()),
            fee_rate_sat_per_kvb: entry.fee_rate,
            time: entry.time,
            mempool_sequence,
            raw_tx: self.raw_tx_for_event(&entry.tx),
            prev_amounts,
        })
    }

    /// Core's `CheckFeeRate`: the rolling minimum a full pool raised, then the
    /// static relay floor, for a modified `fee` over a sigop-adjusted
    /// `adj_weight` — one transaction's, or a package's totals.
    fn fee_floor_failure(
        inner: &MempoolInner,
        cfg: &MempoolConfig,
        fee: u64,
        adj_weight: u64,
    ) -> Option<MempoolError> {
        let min_fee = inner.rolling.lock().at(
            crate::time::now_secs() as i64,
            inner.acting_bytes(),
            cfg.max_size_bytes,
            cfg.incremental_relay_fee,
        );
        let required = policy::fee_for_rate(min_fee, adj_weight);
        if required > 0 && fee < required {
            return Some(MempoolError::MempoolMinFeeNotMet(fee, required));
        }
        if policy::fee_rate_sat_per_kvb(fee, adj_weight) < cfg.min_fee_rate {
            return Some(MempoolError::InsufficientFee(
                fee,
                policy::fee_for_rate(cfg.min_fee_rate, adj_weight),
            ));
        }
        None
    }

    /// Take package members back out of the pool without a `Leave`: their
    /// `Enter` was never sent. Returns the txids that were in the pool.
    fn remove_unannounced(&self, txids: &[Txid]) -> Vec<Txid> {
        if txids.is_empty() {
            return Vec::new();
        }
        let mut inner = self.inner.write();
        let removed = Self::remove_unannounced_locked(&mut inner, txids);
        self.sync_unbroadcast_len(&inner);
        removed
    }

    /// [`Self::remove_unannounced`] under a lock the caller holds; the
    /// caller syncs the unbroadcast count.
    fn remove_unannounced_locked(inner: &mut MempoolInner, txids: &[Txid]) -> Vec<Txid> {
        let mut removed: Vec<Txid> = Vec::new();
        for txid in txids {
            if let Some(entry) = inner.entries.remove(txid) {
                let tx_size = bitcoin::consensus::serialize(&entry.tx).len();
                inner.account_remove(entry.scope, tx_size);
                for input in &entry.tx.input {
                    inner.spends.remove(&input.previous_output);
                }
                inner.unbroadcast.remove(txid);
                removed.push(*txid);
            }
        }
        removed
    }

    /// Take a replacing package's parent back out after its child failed,
    /// and put back what it evicted. Nothing about the parent was announced
    /// (`PackageAdmit::hold_events`), so the mempool is as it was, less what
    /// the chain has since made invalid: an evicted transaction whose input
    /// is gone or now spent is left out, with its descendants, and returned
    /// for the caller to announce as a block conflict, under the sequence
    /// number its eviction took, once it has released the lock.
    fn undo_package_parent(
        &self,
        inner: &mut MempoolInner,
        parent: Txid,
        evicted: Vec<(Txid, MempoolEntry, Option<HashSet<std::net::IpAddr>>)>,
        held: &[MempoolEvent],
        chain_state: &ChainState,
    ) -> Vec<(Txid, QuarantineScope, u64)> {
        Self::remove_unannounced_locked(inner, &[parent]);
        let left_at: HashMap<Txid, u64> = held
            .iter()
            .filter_map(|event| match event {
                MempoolEvent::LeaveReplaced {
                    txid,
                    mempool_sequence,
                    ..
                } => Some((*txid, *mempool_sequence)),
                _ => None,
            })
            .collect();
        let mut unbroadcast: HashMap<Txid, HashSet<std::net::IpAddr>> = HashMap::new();
        let mut entries: SaltedMap<Txid, MempoolEntry> = SaltedMap::default();
        for (txid, entry, record) in evicted {
            if let Some(record) = record {
                unbroadcast.insert(txid, record);
            }
            entries.insert(txid, entry);
        }
        let order = Self::topological_order(&entries);
        let mut gone: Vec<(Txid, QuarantineScope, u64)> = Vec::new();
        for txid in order {
            let Some(entry) = entries.remove(&txid) else {
                continue;
            };
            let valid =
                !inner.entries.contains_key(&txid)
                    && entry.tx.input.iter().all(|i| {
                        !inner.spends.contains_key(&i.previous_output)
                            && (inner.entries.get(&i.previous_output.txid).is_some_and(|p| {
                                (i.previous_output.vout as usize) < p.tx.output.len()
                            }) || chain_state.get_coin(&i.previous_output).is_some())
                    });
            if valid {
                for input in &entry.tx.input {
                    inner.spends.insert(input.previous_output, txid);
                }
                let size = bitcoin::consensus::serialize(&entry.tx).len();
                inner.account_insert(entry.scope, size);
                inner.entries.insert(txid, entry);
                if let Some(record) = unbroadcast.remove(&txid) {
                    inner.unbroadcast.insert(txid, record);
                }
            } else if entry.scope.is_acting() {
                gone.push((txid, entry.scope, left_at.get(&txid).copied().unwrap_or(0)));
            }
        }
        self.sync_unbroadcast_len(inner);
        gone
    }

    /// Core's `TrimToSize`: evict, lowest descendant score first, until each
    /// class is within its budget, and announce what went. Returns every
    /// txid evicted.
    fn trim_to_size(&self) -> HashSet<Txid> {
        let (max_size_bytes, quarantine_max_bytes, incremental_relay_fee) = {
            let cfg = self.config.read();
            (
                cfg.max_size_bytes,
                cfg.quarantine_max_bytes,
                cfg.incremental_relay_fee,
            )
        };
        let none = HashSet::new();
        let (acting, held) = {
            let mut inner = self.inner.write();
            let over = inner.acting_bytes().saturating_sub(max_size_bytes);
            let acting = Self::evict_lowest_fee_entries_except(
                &mut inner,
                over,
                false,
                incremental_relay_fee,
                &none,
            );
            let over = inner.quarantine_bytes.saturating_sub(quarantine_max_bytes);
            let held = Self::evict_lowest_fee_entries_except(
                &mut inner,
                over,
                true,
                incremental_relay_fee,
                &none,
            );
            self.sync_unbroadcast_len(&inner);
            (acting, held)
        };
        // Reported as admission reports them: only what was acting.
        self.emit_evicted(&acting, EvictReason::FullPool);
        self.emit_evicted(&held, EvictReason::Policy);
        acting
            .iter()
            .chain(held.iter())
            .map(|(txid, _, _)| *txid)
            .collect()
    }

    /// Remove any ephemeral dust parent that made it into the mempool without
    /// the child that was supposed to sweep its dust.
    ///
    /// Called at the end of [`Self::accept_package`], where the parents were
    /// admitted on the strength of a child that merely *existed* in the
    /// package. Acceptance can still refuse that child afterwards -- for its
    /// fee, its scripts, a chain limit, anything -- and the parent must not
    /// outlive it: a zero-fee transaction with an unspendable-in-practice dust
    /// output would sit in the mempool with nothing paying for it.
    ///
    /// The parent alone is enough: no descendant of it can be resident. The
    /// children loop above refuses any child that does not sweep every dust
    /// output of an in-mempool parent, so a sibling spending only the parent's
    /// ordinary outputs is already gone -- and if a child *did* sweep the dust
    /// and was accepted, the parent is not stranded in the first place.
    /// `unwinding_a_dust_parent_leaves_no_orphan_behind` pins that.
    ///
    /// Returns the parents removed, and clears them from `accepted_txids` so
    /// the caller does not report them as accepted.
    fn unwind_stranded_dust_parents(
        &self,
        pkg: &[impl PackageMember],
        parents_to_accept: &[Txid],
        accepted_txids: &mut HashSet<Txid>,
        dust_relay_fee: u64,
    ) -> Vec<Txid> {
        let mut stranded: Vec<Txid> = Vec::new();
        for parent_txid in parents_to_accept {
            if !accepted_txids.contains(parent_txid) {
                continue;
            }
            let Some(parent_tx) = self.get(parent_txid).map(|e| e.tx) else {
                continue;
            };
            let dust_indices = Self::dust_output_indices(&parent_tx, dust_relay_fee);
            // Every dust output must be spent by a member that was *accepted*,
            // not merely present in the package.
            let all_swept = dust_indices.iter().all(|&di| {
                pkg.iter().any(|member| {
                    accepted_txids.contains(&member.txid())
                        && member.tx().input.iter().any(|i| {
                            i.previous_output.txid == *parent_txid && i.previous_output.vout == di
                        })
                })
            });
            if !all_swept {
                stranded.push(*parent_txid);
            }
        }
        if stranded.is_empty() {
            return stranded;
        }

        let removed = self.remove_unannounced(&stranded);

        // No `LeaveEvicted`: the caller emits a parent's `Enter` only with the
        // accepted child that sweeps its dust, or *after* this runs, precisely
        // so an unwound parent is never announced in the first place. A
        // subscriber sees nothing rather than a pair it has to reconcile.
        for txid in &removed {
            accepted_txids.remove(txid);
        }
        if !removed.is_empty() {
            tracing::debug!(
                count = removed.len(),
                "Unwound ephemeral dust parents whose sweeping child was not accepted"
            );
        }
        stranded
    }

    /// Evict lowest-fee-rate entries **of one class** (acting if
    /// `want_quarantined` is false, the quarantine class if true) to free at
    /// least `bytes_needed` bytes. Descendants of an evicted entry are removed
    /// regardless of class (graph integrity) — but under the infectious-
    /// descendant rule (PR 4c) a held entry's descendants are themselves held,
    /// so within a class the freed bytes track that class. Returns the evicted
    /// txids, each with the mempool sequence number its removal took, so the
    /// caller can emit `LeaveEvicted` with the appropriate reason after
    /// dropping the write lock. Until a policy is loaded `want_quarantined` is
    /// always false and this is the historical pool-wide eviction.
    fn evict_lowest_fee_entries(
        inner: &mut MempoolInner,
        bytes_needed: usize,
        want_quarantined: bool,
        incremental_relay_fee: u64,
    ) -> Vec<(Txid, u64)> {
        Self::evict_lowest_fee_entries_except(
            inner,
            bytes_needed,
            want_quarantined,
            incremental_relay_fee,
            &HashSet::new(),
        )
        .into_iter()
        .map(|(txid, _, seq)| (txid, seq))
        .collect()
    }

    /// Core's descendant score (`CompareTxMemPoolEntryByDescendantScore`):
    /// the higher of an entry's own modified feerate and the modified feerate
    /// of the entry with all its in-pool descendants, leaving out those in
    /// `excluded`. `None` if the entry is not in the pool.
    ///
    /// An entry with more than [`DESCENDANT_SCORE_WALK`] descendants is
    /// scored by its own feerate. satd does not limit descendants (Core's
    /// v30 limit is 25), and a trim re-scores every ancestor of each package
    /// it evicts, under the pool's write lock: an unbounded family would make
    /// that cost grow with the square of its size.
    fn descendant_score(
        inner: &MempoolInner,
        txid: &Txid,
        excluded: &HashSet<Txid>,
    ) -> Option<u64> {
        let entry = inner.entries.get(txid)?;
        let own_fee = modified_fee(entry.fee, entry.fee_delta);
        let own_weight = entry.adjusted_weight();
        let own_rate = policy::fee_rate_sat_per_kvb(own_fee, own_weight);
        let mut children: Vec<Txid> = Vec::new();
        Self::collect_children(inner, txid, &mut children);
        // Most entries have no children; they need no walk.
        if children.is_empty() {
            return Some(own_rate);
        }
        let (mut fee, mut weight) = (own_fee, own_weight);
        let mut seen: HashSet<Txid> = HashSet::new();
        let mut queue: Vec<Txid> = Vec::new();
        loop {
            for child in children.drain(..) {
                if excluded.contains(&child) || !seen.insert(child) {
                    continue;
                }
                if seen.len() > DESCENDANT_SCORE_WALK {
                    return Some(own_rate);
                }
                if let Some(e) = inner.entries.get(&child) {
                    fee = fee.saturating_add(modified_fee(e.fee, e.fee_delta));
                    weight += e.adjusted_weight();
                    queue.push(child);
                }
            }
            let Some(next) = queue.pop() else { break };
            Self::collect_children(inner, &next, &mut children);
        }
        Some(own_rate.max(policy::fee_rate_sat_per_kvb(fee, weight)))
    }

    /// [`evict_lowest_fee_entries`](Self::evict_lowest_fee_entries), never
    /// choosing an entry in `keep`. Admission passes the incoming
    /// transaction's in-pool ancestors: evicting one would leave that
    /// transaction spending an output nothing provides. An ancestor set is
    /// closed under "parent of", so no kept entry descends from an evicted one
    /// either.
    ///
    /// The cost follows what is evicted, not the size of the pool: one pass
    /// builds a heap of the class, each eviction pops it, and descendants come
    /// from the `spends` index.
    ///
    /// Each evicted txid comes with the scope it had and the mempool sequence
    /// number its removal took: a held descendant of an evicted acting entry
    /// goes with it, but never emitted an `Enter`, so it gets no
    /// `LeaveEvicted` (§10).
    fn evict_lowest_fee_entries_except(
        inner: &mut MempoolInner,
        bytes_needed: usize,
        want_quarantined: bool,
        incremental_relay_fee: u64,
        keep: &HashSet<Txid>,
    ) -> Vec<(Txid, QuarantineScope, u64)> {
        if bytes_needed == 0 {
            return Vec::new();
        }
        // *This class's* entries, lowest descendant score first; the other
        // class is never an eviction candidate (its own budget governs it).
        //
        // On the *modified* fee rate. `entry.fee_rate` is the rate as of
        // admission and `prioritisetransaction` never rewrites it, so a
        // transaction an operator deliberately lifted was evicted as if the
        // delta did not exist — which defeats the point of the RPC.
        //
        // And on the descendant score, not the entry's own rate, as Core's
        // `CTxMemPool::TrimToSize` sorts. Ranking a parent by its own rate
        // evicted a parent a child pays for — the package `submitpackage`
        // just admitted by its combined feerate — at the next trim.
        let none = HashSet::new();
        let mut by_score: std::collections::BinaryHeap<std::cmp::Reverse<(u64, Txid)>> = inner
            .entries
            .iter()
            .filter(|(txid, entry)| {
                entry.scope.is_quarantined() == want_quarantined && !keep.contains(*txid)
            })
            .filter_map(|(txid, _)| {
                Self::descendant_score(inner, txid, &none)
                    .map(|score| std::cmp::Reverse((score, *txid)))
            })
            .collect();
        // Each candidate's current score. A heap entry whose key differs is
        // stale and skipped.
        let mut current: HashMap<Txid, u64> = by_score
            .iter()
            .map(|std::cmp::Reverse((score, txid))| (*txid, *score))
            .collect();

        let mut freed = 0usize;
        let mut to_remove: Vec<Txid> = Vec::new();
        // What `to_remove` holds, for membership tests.
        let mut removing: HashSet<Txid> = HashSet::new();
        let mut children: Vec<Txid> = Vec::new();

        while freed < bytes_needed {
            let Some(std::cmp::Reverse((score, txid))) = by_score.pop() else {
                break;
            };
            if removing.contains(&txid) || current.get(&txid) != Some(&score) {
                continue;
            }
            removing.insert(txid);
            let package_start = to_remove.len();
            to_remove.push(txid);
            if let Some(entry) = inner.entries.get(&txid) {
                freed += bitcoin::consensus::serialize(&entry.tx).len();
            }
            // Also collect descendants of the evicted entry
            let mut desc_queue = vec![txid];
            while let Some(current) = desc_queue.pop() {
                Self::collect_children(inner, &current, &mut children);
                for child in children.drain(..) {
                    if !removing.insert(child) {
                        continue;
                    }
                    if let Some(child_entry) = inner.entries.get(&child) {
                        // A cross-class descendant (e.g. a quarantined child of an
                        // evicted acting parent) must still be removed for graph
                        // integrity — its input vanishes with the parent — but its
                        // bytes belong to the *other* class's budget. Counting them
                        // toward this class's `bytes_needed` would stop eviction
                        // early and leave the acting class over budget, so only
                        // same-class bytes count toward the goal.
                        if child_entry.scope.is_quarantined() == want_quarantined {
                            freed += bitcoin::consensus::serialize(&child_entry.tx).len();
                        }
                    }
                    to_remove.push(child);
                    desc_queue.push(child);
                }
            }
            // Evicting a package changes the score of every ancestor it leaves
            // behind, up or down: a child shared with another parent goes
            // with this one. Re-rank them now, as Core's index does on
            // removal, so the next pick is by what they pay without it.
            let mut up: Vec<Txid> = to_remove[package_start..].to_vec();
            let mut walked: HashSet<Txid> = HashSet::new();
            while let Some(t) = up.pop() {
                let Some(entry) = inner.entries.get(&t) else {
                    continue;
                };
                for input in &entry.tx.input {
                    let parent = input.previous_output.txid;
                    if removing.contains(&parent) || !walked.insert(parent) {
                        continue;
                    }
                    if current.contains_key(&parent)
                        && let Some(score) = Self::descendant_score(inner, &parent, &removing)
                    {
                        current.insert(parent, score);
                        by_score.push(std::cmp::Reverse((score, parent)));
                    }
                    up.push(parent);
                }
            }
            // Core's `TrimToSize`: the rolling minimum rises to the evicted
            // package's feerate plus the incremental relay fee, so nothing
            // paying what was just evicted gets back in before a block.
            if !want_quarantined {
                let (fees, weight) = to_remove[package_start..]
                    .iter()
                    .filter_map(|t| inner.entries.get(t))
                    .fold((0u64, 0u64), |(f, w), e| {
                        (
                            f + modified_fee(e.fee, e.fee_delta),
                            w + e.adjusted_weight(),
                        )
                    });
                let removed = policy::fee_rate_sat_per_kvb(fees, weight) + incremental_relay_fee;
                inner.rolling.lock().package_removed(removed);
            }
        }

        let mut evicted = Vec::with_capacity(to_remove.len());
        for txid in &to_remove {
            if let Some(entry) = inner.entries.remove(txid) {
                let tx_size = bitcoin::consensus::serialize(&entry.tx).len();
                let seq = inner.account_remove(entry.scope, tx_size);
                for input in &entry.tx.input {
                    inner.spends.remove(&input.previous_output);
                }
                inner.unbroadcast.remove(txid);
                tracing::debug!(%txid, fee_rate = entry.fee_rate, "Evicted low-fee tx from mempool");
                evicted.push((*txid, entry.scope, seq));
            }
        }

        if !evicted.is_empty() {
            if want_quarantined {
                tracing::info!(evicted = evicted.len(), "Mempool eviction complete");
            } else {
                // Core's wording (`TrimToSize`), which its tests look for.
                let rate = inner.rolling.lock().rate;
                tracing::info!(
                    "Removed {} txn, rolling minimum fee bumped to {} sat/kvB",
                    evicted.len(),
                    rate as u64
                );
            }
        }
        evicted
    }

    /// Keep the lock-free `unbroadcast_len` mirror coherent with the map.
    /// Must be called (with the `inner` write lock still held) after any
    /// mutation of `inner.unbroadcast`.
    fn sync_unbroadcast_len(&self, inner: &MempoolInner) {
        self.unbroadcast_len.store(
            inner.unbroadcast.len(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Whether any local tx is pending propagation confirmation. Lock-free
    /// fast path for the hot P2P handlers (`inv`/`getdata`): on a node
    /// that isn't actively broadcasting this is `false` and the caller can
    /// skip [`record_broadcast_witness`](Self::record_broadcast_witness)'s
    /// write-lock acquisition entirely.
    pub fn has_unbroadcast(&self) -> bool {
        self.unbroadcast_len
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0
    }

    /// Mark a locally-originated tx as unbroadcast (pending propagation
    /// confirmation). No-op if the tx isn't currently in the mempool.
    pub fn mark_unbroadcast(&self, txid: Txid) {
        let mut inner = self.inner.write();
        if inner.entries.contains_key(&txid) {
            inner.unbroadcast.entry(txid).or_default();
            self.sync_unbroadcast_len(&inner);
        }
    }

    /// Record that the peer at `witness` (its IP) demonstrated knowledge of
    /// `txid` — evidence the tx propagated into the network. Returns `true`
    /// once at least `confirm_threshold` distinct IPs have witnessed it, at
    /// which point the tx is dropped from the unbroadcast set (we stop
    /// rebroadcasting it). Witnesses are keyed by IP so a reconnecting host
    /// (fresh peer id each time) cannot stack the count. `confirm_threshold`
    /// is clamped to a minimum of 1. Returns `false` for a txid that isn't
    /// pending broadcast.
    pub fn record_broadcast_witness(
        &self,
        txid: &Txid,
        witness: std::net::IpAddr,
        confirm_threshold: usize,
    ) -> bool {
        let threshold = confirm_threshold.max(1);
        let mut inner = self.inner.write();
        if let Some(witnesses) = inner.unbroadcast.get_mut(txid) {
            witnesses.insert(witness);
            if witnesses.len() >= threshold {
                inner.unbroadcast.remove(txid);
                self.sync_unbroadcast_len(&inner);
                return true;
            }
        }
        false
    }

    /// Live unbroadcast txids (those still resident in the mempool), for
    /// persistence. Every mempool removal path prunes `unbroadcast` inline;
    /// the retain here is a cheap second line of defense.
    pub fn unbroadcast_txids(&self) -> Vec<Txid> {
        let mut inner = self.inner.write();
        let MempoolInner {
            entries,
            unbroadcast,
            ..
        } = &mut *inner;
        unbroadcast.retain(|txid, _| entries.contains_key(txid));
        let txids = unbroadcast.keys().copied().collect();
        self.sync_unbroadcast_len(&inner);
        txids
    }

    /// Live unbroadcast `(txid, wtxid, fee_rate)` triples, for the announce
    /// paths — the wtxid (for BIP 339 peers) and fee rate are captured here so
    /// callers never have to re-enter the mempool lock (or clone whole
    /// entries) while holding the peers lock.
    ///
    /// Rebroadcast and announce-to-new-peer are **relay** assist paths, so
    /// quarantine-relay entries are excluded: a local tx that became
    /// relay-quarantined (via `allowquarantined` opt-in or a later ruleset
    /// demotion — design §6.1/§8) stays in the unbroadcast set for promotion
    /// on reload but is never put on the wire while withheld. The `retain`
    /// still prunes departed txids regardless of scope.
    pub fn unbroadcast_entries(&self) -> Vec<(Txid, Wtxid, u64)> {
        let mut inner = self.inner.write();
        let MempoolInner {
            entries,
            unbroadcast,
            ..
        } = &mut *inner;
        unbroadcast.retain(|txid, _| entries.contains_key(txid));
        let pairs = unbroadcast
            .keys()
            .filter_map(|txid| {
                let e = entries.get(txid)?;
                e.scope
                    .assists_relay()
                    .then(|| (*txid, crate::validation::decode::wtxid(&e.tx), e.fee_rate))
            })
            .collect();
        self.sync_unbroadcast_len(&inner);
        pairs
    }

    /// Count of live unbroadcast txs — Core's `getmempoolinfo.unbroadcastcount`.
    pub fn unbroadcast_count(&self) -> usize {
        let mut inner = self.inner.write();
        let MempoolInner {
            entries,
            unbroadcast,
            ..
        } = &mut *inner;
        unbroadcast.retain(|txid, _| entries.contains_key(txid));
        let count = unbroadcast.len();
        self.sync_unbroadcast_len(&inner);
        count
    }

    /// Record that the startup load of `mempool.dat` has finished (Core's
    /// `SetLoadTried`, which runs whether or not `-persistmempool` is on and
    /// whether or not the file loaded).
    pub fn set_load_tried(&self, tried: bool) {
        self.load_tried
            .store(tried, std::sync::atomic::Ordering::Release);
    }

    /// Whether the startup load of `mempool.dat` has finished.
    pub fn load_tried(&self) -> bool {
        self.load_tried.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether `txid` is a pending-broadcast local tx still in the mempool.
    pub fn is_unbroadcast(&self, txid: &Txid) -> bool {
        let inner = self.inner.read();
        inner.unbroadcast.contains_key(txid) && inner.entries.contains_key(txid)
    }

    /// Get mempool statistics.
    pub fn info(&self) -> MempoolInfo {
        // Snapshot policy first (lock released) so the policy lock is never held
        // while `inner` is — uniform leaf-lock discipline (see `remove_expired`).
        let (
            max_size,
            min_fee_rate,
            incremental_relay_fee,
            full_rbf,
            max_data_carrier_size,
            permit_bare_multisig,
            limit_cluster_count,
            limit_cluster_size,
        ) = {
            let cfg = self.config.read();
            let dcs = if cfg.data_carrier {
                cfg.data_carrier_size
            } else {
                0
            };
            (
                cfg.max_size_bytes,
                cfg.min_fee_rate,
                cfg.incremental_relay_fee,
                cfg.full_rbf,
                dcs,
                cfg.permit_bare_multisig,
                cfg.max_cluster_count,
                cfg.max_cluster_vsize,
            )
        };
        let inner = self.inner.read();
        // Standard surface (design §6.1/§10): report the **acting class** only,
        // so `getmempoolinfo` is byte-identical to a node whose relay policy
        // refused the quarantined transactions. Until a policy is loaded every
        // entry is acting, so this equals the physical pool and is unchanged.
        // Core's `GetTotalTxSize` (virtual sizes), `GetTotalFee` (base fees)
        // and `DynamicMemoryUsage` (an estimate here; see
        // `estimated_memory_usage`), over the same acting class.
        let mut size = 0usize;
        let mut vsize = 0usize;
        let mut total_fee = 0u64;
        let mut usage = 0usize;
        for entry in inner.entries.values().filter(|e| e.scope.is_acting()) {
            size += 1;
            vsize += Self::entry_vsize(entry);
            total_fee = total_fee.saturating_add(entry.fee);
            usage += Self::estimated_memory_usage(entry);
        }
        // Count only acting unbroadcast entries still resident (read-only belt —
        // the removal paths prune inline). A quarantined-relay entry is never
        // announced, so it never belongs to the broadcast-confirmation set.
        let unbroadcast = inner
            .unbroadcast
            .keys()
            .filter(|txid| {
                inner
                    .entries
                    .get(*txid)
                    .is_some_and(|e| e.scope.is_acting())
            })
            .count();
        let acting_bytes = inner.acting_bytes();
        let rolling_min = inner.rolling.lock().at(
            crate::time::now_secs() as i64,
            acting_bytes,
            max_size,
            incremental_relay_fee,
        );
        MempoolInfo {
            size,
            bytes: inner.acting_bytes(),
            vsize,
            total_fee,
            usage,
            max_size,
            min_fee_rate,
            mempool_min_fee: rolling_min.max(min_fee_rate),
            incremental_relay_fee,
            full_rbf,
            unbroadcast,
            max_data_carrier_size,
            permit_bare_multisig,
            limit_cluster_count,
            limit_cluster_size,
        }
    }

    /// Test-only: override the OP_RETURN size cap.
    #[cfg(test)]
    pub(crate) fn set_data_carrier_size(&self, size: usize) {
        self.config.write().data_carrier_size = size;
    }

    /// Test-only: insert a synthetic entry keyed by `txid` so unit tests can
    /// exercise already-in-mempool paths without building a fully valid tx.
    #[cfg(test)]
    pub(crate) fn insert_entry_for_test(&self, txid: Txid, tx: Transaction, fee_rate: u64) {
        let mut inner = self.inner.write();
        // Every admission indexes the entry's spends, and eviction finds
        // descendants through them.
        for input in &tx.input {
            inner.spends.insert(input.previous_output, txid);
        }
        inner.entries.insert(
            txid,
            MempoolEntry {
                entry_sequence: 0,
                tx,
                fee: fee_rate,
                weight: 4,
                fee_rate,
                time: 0,
                height: 0,
                fee_delta: 0,
                sigop_cost: 0,
                prev_scripthashes: Vec::new(),
                source: TxSource::Rpc,
                scope: QuarantineScope::acting(),
                quarantine_rule: None,
                prev_amounts: Vec::new(),
                prev_scripts: Vec::new(),
                sp_tweak: None,
            },
        );
    }
}

#[cfg(test)]
impl Mempool {
    /// Test-only: insert a minimal entry for `txid` (with `fee_rate`) and mark
    /// it unbroadcast. Lets cross-module tests (the peer manager) exercise the
    /// rebroadcast path without standing up a funded UTXO set.
    pub(crate) fn insert_unbroadcast_for_test(&self, txid: Txid, fee_rate: u64) {
        use bitcoin::hashes::Hash as _;
        // The key is not this tx's txid, but the tx still has to be unique
        // to it: the pool's wtxid index holds one entry per transaction.
        let tx = Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return(txid.to_byte_array()),
            }],
        };
        let mut inner = self.inner.write();
        inner.entries.insert(
            txid,
            MempoolEntry {
                entry_sequence: 0,
                tx,
                fee: 0,
                weight: 4,
                fee_rate,
                time: 0,
                height: 0,
                fee_delta: 0,
                sigop_cost: 0,
                prev_scripthashes: Vec::new(),
                source: TxSource::Rpc,
                scope: QuarantineScope::acting(),
                quarantine_rule: None,
                prev_amounts: Vec::new(),
                prev_scripts: Vec::new(),
                sp_tweak: None,
            },
        );
        inner.unbroadcast.entry(txid).or_default();
        self.sync_unbroadcast_len(&inner);
    }

    /// Test-only: drop an entry inserted by `insert_tx_weighted_for_test`.
    pub(crate) fn remove_for_test(&self, txid: &Txid) {
        let mut inner = self.inner.write();
        if let Some(entry) = inner.entries.remove(txid) {
            for input in &entry.tx.input {
                inner.spends.remove(&input.previous_output);
            }
        }
    }

    /// Test-only: set an entry's sigop cost, which `insert_tx_weighted_for_test`
    /// leaves at zero.
    pub(crate) fn set_sigop_cost_for_test(&self, txid: &Txid, sigop_cost: u64) {
        self.inner
            .write()
            .entries
            .get_mut(txid)
            .expect("entry")
            .sigop_cost = sigop_cost;
    }

    /// Test-only: set the scripthashes an entry's inputs spend, which
    /// admission records and `insert_entry_for_test` leaves empty.
    pub(crate) fn set_prev_scripthashes_for_test(&self, txid: &Txid, prevs: Vec<Scripthash>) {
        let mut inner = self.inner.write();
        inner
            .entries
            .get_mut(txid)
            .expect("entry")
            .prev_scripthashes = prevs;
    }

    /// Test-only: insert a fully-formed entry for `tx` with the given fee,
    /// weight and quarantine `scope`, bypassing admission. Template tests
    /// use this to stage shapes admission would refuse (#588) or fee-rate
    /// inversions between dependent transactions (#589).
    pub(crate) fn insert_tx_weighted_for_test(
        &self,
        tx: Transaction,
        fee: u64,
        weight: usize,
        scope: QuarantineScope,
    ) -> Txid {
        let txid = tx.compute_txid();
        let fee_rate = fee * 1000 / weight.max(1) as u64;
        let mut inner = self.inner.write();
        for input in &tx.input {
            inner.spends.insert(input.previous_output, txid);
        }
        inner.entries.insert(
            txid,
            MempoolEntry {
                entry_sequence: 0,
                tx,
                fee,
                weight,
                fee_rate,
                time: 0,
                height: 0,
                fee_delta: 0,
                sigop_cost: 0,
                prev_scripthashes: Vec::new(),
                source: TxSource::Rpc,
                scope,
                quarantine_rule: None,
                prev_amounts: Vec::new(),
                prev_scripts: Vec::new(),
                sp_tweak: None,
            },
        );
        txid
    }

    /// Test-only: insert a minimal entry with an explicit quarantine `scope`,
    /// routed through the real per-class accounting (`account_insert`), so the
    /// quarantine-class mechanics can be exercised without the (not-yet-wired)
    /// policy engine. `nonce` varies the txid/serialized size slightly.
    pub(crate) fn insert_scoped_for_test(
        &self,
        nonce: u64,
        fee_rate: u64,
        scope: QuarantineScope,
    ) -> Txid {
        use bitcoin::{Amount, ScriptBuf, TxOut};
        let tx = Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: Amount::from_sat(nonce),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let txid = tx.compute_txid();
        let tx_size = bitcoin::consensus::serialize(&tx).len();
        let mut inner = self.inner.write();
        inner.entries.insert(
            txid,
            MempoolEntry {
                entry_sequence: 0,
                tx,
                fee: fee_rate,
                weight: 4,
                fee_rate,
                time: 0,
                height: 0,
                fee_delta: 0,
                sigop_cost: 0,
                prev_scripthashes: Vec::new(),
                prev_amounts: Vec::new(),
                prev_scripts: Vec::new(),
                sp_tweak: None,
                source: TxSource::Rpc,
                scope,
                quarantine_rule: None,
            },
        );
        inner.account_insert(scope, tx_size);
        txid
    }

    /// Test-only: stamp every entry with the mempool's current sequence, as
    /// if each had just entered, and move the sequence past it as an insert
    /// does.
    pub(crate) fn resequence_for_test(&self) {
        let mut inner = self.inner.write();
        let sequence = inner.sequence;
        let txids: Vec<Txid> = inner.entries.keys().copied().collect();
        for txid in txids {
            if let Some(entry) = inner.entries.get_mut(&txid) {
                entry.entry_sequence = sequence;
            }
        }
        inner.sequence += 1;
    }

    /// Test-only: insert a caller-provided `tx` with an explicit quarantine
    /// `scope`, through the real per-class accounting. Lets the compact-block
    /// reconstruction test place a *specific* (quarantined) transaction in the
    /// pool so it can be looked up by its wtxid.
    pub(crate) fn insert_tx_scoped_for_test(
        &self,
        tx: Transaction,
        scope: QuarantineScope,
    ) -> Txid {
        let txid = tx.compute_txid();
        let tx_size = bitcoin::consensus::serialize(&tx).len();
        let mut inner = self.inner.write();
        // Every admission indexes the entry's spends, and eviction finds
        // descendants through them.
        for input in &tx.input {
            inner.spends.insert(input.previous_output, txid);
        }
        inner.entries.insert(
            txid,
            MempoolEntry {
                entry_sequence: 0,
                tx,
                fee: 0,
                weight: 4,
                fee_rate: 0,
                time: 0,
                height: 0,
                fee_delta: 0,
                sigop_cost: 0,
                prev_scripthashes: Vec::new(),
                prev_amounts: Vec::new(),
                prev_scripts: Vec::new(),
                sp_tweak: None,
                source: TxSource::Rpc,
                scope,
                quarantine_rule: None,
            },
        );
        inner.account_insert(scope, tx_size);
        txid
    }
}

#[cfg(test)]
#[path = "pool_sigops_tests.rs"]
mod sigops_tests;

#[cfg(test)]
#[path = "pool_bip54_tests.rs"]
mod bip54_tests;

#[cfg(test)]
#[path = "pool_tx_size_small_tests.rs"]
mod tx_size_small_tests;

#[cfg(test)]
#[path = "pool_policy_tests.rs"]
mod policy_tests;

#[cfg(test)]
#[path = "pool_sigopsize_tests.rs"]
mod sigopsize_tests;

#[cfg(test)]
#[path = "pool_fullpool_tests.rs"]
mod fullpool_tests;

#[cfg(test)]
#[path = "pool_package_rbf_tests.rs"]
mod package_rbf_tests;

#[cfg(test)]
#[path = "pool_cpfp_tests.rs"]
mod cpfp_tests;

#[cfg(test)]
#[path = "pool_truc_tests.rs"]
mod truc_tests;

#[cfg(test)]
#[path = "pool_cluster_tests.rs"]
mod cluster_tests;

#[cfg(test)]
#[path = "pool_rbf_cluster_tests.rs"]
mod rbf_cluster_tests;

#[cfg(test)]
#[path = "pool_package_test_tests.rs"]
mod package_test_tests;

#[cfg(test)]
#[path = "pool_mempoolrpc_tests.rs"]
mod mempoolrpc_tests;

#[cfg(test)]
mod tests {
    use crate::chain::Chain;

    /// Core's `IsWellFormedPackage`, check by check. Each of these bounds work
    /// that happens after it, so a missing one is a DoS or a wrong answer, not
    /// a cosmetic divergence.
    #[test]
    fn package_well_formedness_matches_core() {
        use bitcoin::hashes::Hash as _;
        fn tx_spending(prevs: &[(u8, u32)], out_value: u64) -> Transaction {
            Transaction {
                version: bitcoin::transaction::Version(2),
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: prevs
                    .iter()
                    .map(|(seed, vout)| bitcoin::TxIn {
                        previous_output: OutPoint {
                            txid: Txid::from_raw_hash(
                                bitcoin::hashes::sha256d::Hash::from_byte_array([*seed; 32]),
                            ),
                            vout: *vout,
                        },
                        script_sig: bitcoin::ScriptBuf::new(),
                        sequence: bitcoin::Sequence::MAX,
                        witness: bitcoin::Witness::new(),
                    })
                    .collect(),
                output: vec![bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(out_value),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }],
            }
        }

        // A plain parent-then-child package is well formed.
        let parent = tx_spending(&[(1, 0)], 1000);
        let child = Transaction {
            input: vec![bitcoin::TxIn {
                previous_output: OutPoint {
                    txid: parent.compute_txid(),
                    vout: 0,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            ..tx_spending(&[(2, 0)], 900)
        };
        assert!(check_well_formed_package(&[parent.clone(), child.clone()]).is_ok());

        // Child before parent: Core reports the sort, not the ambiguous
        // missing-inputs the attempt would otherwise produce.
        assert_eq!(
            check_well_formed_package(&[child.clone(), parent.clone()]),
            Err("package-not-sorted")
        );

        // Two members spending one outpoint. Without this the accept path
        // takes both and the mempool holds a double spend.
        let a = tx_spending(&[(9, 0)], 500);
        let b = tx_spending(&[(9, 0)], 400);
        assert_ne!(a.compute_txid(), b.compute_txid());
        assert_eq!(
            check_well_formed_package(&[a.clone(), b]),
            Err("conflict-in-package")
        );

        // One member spending one outpoint twice is not a package conflict:
        // Core adds a member's inputs as one batch (`IsConsistentPackage`)
        // and leaves the duplicate to `CheckTransaction`'s
        // `bad-txns-inputs-duplicate`. Alone, first or after another member.
        let dup = tx_spending(&[(8, 0), (8, 0)], 500);
        assert_eq!(
            check_well_formed_package(std::slice::from_ref(&dup)),
            Ok(())
        );
        assert_eq!(check_well_formed_package(&[dup.clone(), a.clone()]), Ok(()));
        assert_eq!(check_well_formed_package(&[a.clone(), dup.clone()]), Ok(()));
        // It still conflicts with another member spending that outpoint.
        let c = tx_spending(&[(8, 0)], 400);
        assert_eq!(
            check_well_formed_package(&[dup, c]),
            Err("conflict-in-package")
        );

        // Duplicates are caught by txid, which also covers a same-txid,
        // different-witness pair.
        assert_eq!(
            check_well_formed_package(&[parent.clone(), parent.clone()]),
            Err("package-contains-duplicates")
        );

        // 26 distinct transactions is one over MAX_PACKAGE_COUNT.
        let many: Vec<Transaction> = (0u8..26).map(|i| tx_spending(&[(i, 0)], 100)).collect();
        assert_eq!(
            check_well_formed_package(&many),
            Err("package-too-many-transactions")
        );
        assert!(check_well_formed_package(&many[..25]).is_ok());

        // Weight: many inputs, still under the count cap. Core reports a lone
        // oversized transaction against the per-tx limit instead, so the
        // package cap only applies from two members up.
        let heavy: Vec<Transaction> = (0u8..2)
            .map(|i| {
                let prevs: Vec<(u8, u32)> = (0..1600).map(|v| (i, v)).collect();
                tx_spending(&prevs, 100)
            })
            .collect();
        assert_eq!(check_well_formed_package(&heavy), Err("package-too-large"));
        assert!(check_well_formed_package(&heavy[..1]).is_ok());

        // A member with no inputs, alone or not: Core's `IsConsistentPackage`
        // refuses it, and `submitpackage` answers `conflict-in-package`.
        let empty = tx_spending(&[], 0);
        assert!(empty.input.is_empty());
        assert_eq!(
            check_well_formed_package(std::slice::from_ref(&empty)),
            Err("conflict-in-package")
        );
        assert_eq!(
            check_well_formed_package(&[parent.clone(), empty]),
            Err("conflict-in-package")
        );
    }
    use super::*;
    use crate::chain::state::AssumeValid;
    use crate::storage::db::InMemoryStore;
    use crate::storage::flatfile::FlatFileManager;
    use crate::validation::script::NoopVerifier;

    fn make_test_env() -> (ChainState, Mempool, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "satd-mempool-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let blocks_dir = dir.join("blocks");
        let store = Box::new(InMemoryStore::new());
        let flat_files = FlatFileManager::new(&blocks_dir).unwrap();
        let cs = ChainState::new(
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
        .unwrap();
        let mp = Mempool::new(1_000_000, 0); // 1MB, no min fee for tests
        (cs, mp, dir)
    }

    #[test]
    fn test_mempool_info_empty() {
        let (_cs, mp, dir) = make_test_env();
        let info = mp.info();
        assert_eq!(info.size, 0);
        assert_eq!(info.bytes, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mempool_eviction_low_fee_evicted() {
        // Create a tiny mempool and verify low-fee txs get evicted for higher-fee ones
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        // Make an extremely small pool so we can fill it easily
        let mp = Mempool::with_config(MempoolConfig {
            max_size_bytes: 500, // Very small
            min_fee_rate: 0,
            ..Default::default()
        });

        let mut inner = mp.inner.write();

        // Insert a low-fee "transaction" directly (bypass validation for unit test)
        let low_fee_tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([1u8; 32]),
                    ),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let low_txid = low_fee_tx.compute_txid();
        let low_size = bitcoin::consensus::serialize(&low_fee_tx).len();
        for input in &low_fee_tx.input {
            inner.spends.insert(input.previous_output, low_txid);
        }
        inner.entries.insert(
            low_txid,
            MempoolEntry {
                entry_sequence: 0,
                tx: low_fee_tx,
                fee: 10,
                weight: 400,
                fee_rate: 25, // very low fee rate
                time: 0,
                height: 0,
                fee_delta: 0,
                sigop_cost: 0,
                prev_scripthashes: Vec::new(),
                source: TxSource::Rpc,
                scope: QuarantineScope::acting(),
                quarantine_rule: None,
                prev_amounts: Vec::new(),
                prev_scripts: Vec::new(),
                sp_tweak: None,
            },
        );
        inner.total_bytes = low_size;

        // Pool should have 1 entry
        assert_eq!(inner.entries.len(), 1);
        let original_bytes = inner.total_bytes;

        // Evict to free space
        Mempool::evict_lowest_fee_entries(&mut inner, original_bytes, false, 0);

        // The low-fee tx should be gone
        assert_eq!(inner.entries.len(), 0);
        assert!(!inner.entries.contains_key(&low_txid));
        assert_eq!(inner.total_bytes, 0);
    }

    #[test]
    fn test_mempool_full_rejects_lower_fee() {
        // Verify that when pool is full, a tx with lower fee rate than minimum
        // is rejected with MempoolFull
        let mp = Mempool::with_config(MempoolConfig {
            max_size_bytes: 1, // 1 byte = always "full" for any tx
            min_fee_rate: 0,
            ..Default::default()
        });

        let dir = std::env::temp_dir().join(format!(
            "satd-mempool-evict-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let blocks_dir = dir.join("blocks");
        let store = Box::new(InMemoryStore::new());
        let flat_files = FlatFileManager::new(&blocks_dir).unwrap();
        let cs = ChainState::new(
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
        .unwrap();

        // Create a minimal tx (will fail on missing inputs, but we check MempoolFull first)
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([1u8; 32]),
                    ),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let result = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        // Should fail (either MempoolFull or MissingInputs, depending on order)
        assert!(result.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_policy_swaps_live() {
        // SIGHUP config reload swaps the policy behind the RwLock; every read
        // path (the scalar accessors, policy(), and info() — which shares the
        // exact `self.config.read()` path accept_transaction snapshots) must
        // observe the new values immediately.
        let mp = Mempool::with_config(MempoolConfig {
            min_fee_rate: 1_000,
            max_size_bytes: 1_000_000,
            full_rbf: true,
            ..Default::default()
        });
        assert_eq!(mp.min_fee_rate(), 1_000);
        assert_eq!(mp.max_size_bytes(), 1_000_000);
        assert!(mp.info().full_rbf);

        mp.reload_policy(MempoolConfig {
            min_fee_rate: 5_000,
            max_size_bytes: 2_000_000,
            full_rbf: false,
            ..Default::default()
        });
        assert_eq!(
            mp.min_fee_rate(),
            5_000,
            "scalar accessor must read the reloaded policy"
        );
        assert_eq!(mp.max_size_bytes(), 2_000_000);
        assert_eq!(
            mp.policy().min_fee_rate,
            5_000,
            "policy() must read the reloaded policy"
        );
        let info = mp.info();
        assert_eq!(
            info.min_fee_rate, 5_000,
            "info() must read the reloaded policy"
        );
        assert_eq!(info.max_size, 2_000_000);
        assert!(!info.full_rbf, "info() must reflect the reloaded full_rbf");
    }

    #[test]
    fn prevout_meta_level_parse_roundtrip() {
        for (s, lvl) in [
            ("hash", PrevoutMetaLevel::Hash),
            ("amount", PrevoutMetaLevel::Amount),
            ("full", PrevoutMetaLevel::Full),
        ] {
            assert_eq!(PrevoutMetaLevel::parse(s), Some(lvl));
            assert_eq!(lvl.as_str(), s);
            assert_eq!(PrevoutMetaLevel::parse(lvl.as_str()), Some(lvl));
        }
        // Case-insensitive + whitespace-tolerant.
        assert_eq!(
            PrevoutMetaLevel::parse("  FULL "),
            Some(PrevoutMetaLevel::Full)
        );
        // Unknown values are rejected (caller decides the fallback).
        assert_eq!(PrevoutMetaLevel::parse("script"), None);
        assert_eq!(PrevoutMetaLevel::parse(""), None);
    }

    #[test]
    fn prevout_meta_level_retention_gating() {
        // Hash: neither amounts nor scripts.
        assert!(!PrevoutMetaLevel::Hash.retains_amount());
        assert!(!PrevoutMetaLevel::Hash.retains_script());
        // Amount: amounts only.
        assert!(PrevoutMetaLevel::Amount.retains_amount());
        assert!(!PrevoutMetaLevel::Amount.retains_script());
        // Full: both.
        assert!(PrevoutMetaLevel::Full.retains_amount());
        assert!(PrevoutMetaLevel::Full.retains_script());
    }

    #[test]
    fn prevout_meta_default_is_amount() {
        // The locked default: `amount` makes mempool-input min_value work out of
        // the box at ~8 B/input. Changing this default is a deliberate decision.
        assert_eq!(PrevoutMetaLevel::default(), PrevoutMetaLevel::Amount);
        assert_eq!(
            MempoolConfig::default().prevout_meta,
            PrevoutMetaLevel::Amount
        );
    }

    #[test]
    fn test_coinbase_rejected() {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let (cs, mp, dir) = make_test_env();

        // Build a coinbase transaction (input with null outpoint)
        let coinbase_tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(5_000_000_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let result = mp.accept_transaction(coinbase_tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("coinbase"),
            "Expected coinbase rejection, got: {}",
            err
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_missing_inputs() {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let (cs, mp, dir) = make_test_env();

        // Build a tx referencing a non-existent UTXO
        let tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([0xaa; 32]),
                    ),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000_000),
                script_pubkey: ScriptBuf::from_bytes(vec![
                    0x76, 0xa9, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0x88, 0xac,
                ]),
            }],
        };

        let result = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(matches!(result, Err(MempoolError::MissingInputs)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_dust_output_rejected() {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        // Fund a UTXO so the tx reaches the deferred dust check.
        let input_op = OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [0xbb; 32],
            )),
            vout: 0,
        };
        let coin = crate::storage::coinview::Coin {
            amount: 100_000,
            // A standard type to spend (P2TR), so the transaction reaches the
            // dust check rather than Core's input standardness.
            script_pubkey: ScriptBuf::from_bytes([&[0x51, 0x20][..], &[0x11; 32]].concat()),
            height: 1,
            coinbase: false,
            txseq: node_index::TXSEQ_UNKNOWN,
        };
        let (cs, _mp, dir) = make_funded_env(&[(input_op, coin)]);
        let mp = Mempool::with_config(MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 0,
            dust_relay_fee: 3_000, // 3 sat/vB — standard dust relay fee
            ..Default::default()
        });

        // Build a tx with a tiny (1 sat) P2PKH output — well below dust threshold
        let tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: input_op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1), // 1 sat — definitely dust
                script_pubkey: ScriptBuf::from_bytes(vec![
                    0x76, 0xa9, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0x88, 0xac,
                ]),
            }],
        };

        // The transaction pays 99_999 sats in fee and carries a dust output,
        // so Core's `PreCheckEphemeralTx` refuses it: the point of ephemeral
        // dust is that the parent must be worthless to mine on its own.
        // Core's reject reason is `dust` either way, so pin the detail too —
        // it is the only thing that distinguishes this from the
        // more-than-one-dust standardness rule.
        let err = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        assert!(
            matches!(err, MempoolError::EphemeralDustFee),
            "expected EphemeralDustFee, got {err:?}"
        );
        assert_eq!(err.reject_reason(), "dust");
        assert_eq!(
            err.reject_details().as_deref(),
            Some("tx with dust output must be 0-fee")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core's `IsStandardTx` version range, 1 to 3 (src/policy/policy.cpp):
    /// 0, 4 and 0xffffffff are refused with reason `version`, through the
    /// admission path as well as the check itself, and `-acceptnonstdtxn`
    /// lifts the rule.
    #[test]
    fn standardness_refuses_versions_outside_one_to_three() {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let tx_with = |version: i32| Transaction {
            version: transaction::Version(version),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([0xcc; 32]),
                    ),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                    [7; 20],
                )),
            }],
        };
        let cfg = MempoolConfig::default();
        let is_version = |r: &Result<(), MempoolError>| matches!(r, Err(MempoolError::Validation(reason)) if reason == "version");
        for (version, standard) in [
            (0, false),
            (1, true),
            (2, true),
            (3, true),
            (4, false),
            (-1, false),
        ] {
            let tx = tx_with(version);
            let weight = tx.weight().to_wu() as usize;
            let result = Mempool::check_standardness(&tx, &cfg, weight);
            assert_eq!(
                !is_version(&result),
                standard,
                "version {version:#x}: {result:?}",
                version = version as u32
            );
            if standard {
                assert!(result.is_ok(), "version {version}: {result:?}");
            }
        }

        let (cs, mp, dir) = make_test_env();
        let result = mp.accept_transaction(tx_with(4), &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            matches!(&result, Err(MempoolError::Validation(reason)) if reason == "version"),
            "version 4 must be refused as non-standard, got {result:?}"
        );
        let nonstd = Mempool::with_config(MempoolConfig {
            accept_non_std_txn: true,
            ..Default::default()
        });
        let result =
            nonstd.accept_transaction(tx_with(4), &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            !matches!(&result, Err(MempoolError::Validation(reason)) if reason == "version"),
            "-acceptnonstdtxn must lift the version rule, got {result:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accept_non_std_txn_bypasses_standardness_checks() {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let (cs, _mp, dir) = make_test_env();
        // Same dust-relay policy as the rejection test, but with
        // -acceptnonstdtxn on: the standardness checks (including dust) are
        // skipped, so admission proceeds past them to input validation.
        let mp = Mempool::with_config(MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 0,
            dust_relay_fee: 3_000,
            accept_non_std_txn: true,
            ..Default::default()
        });

        let tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([0xbb; 32]),
                    ),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1), // dust under standard relay
                script_pubkey: ScriptBuf::from_bytes(vec![
                    0x76, 0xa9, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0x88, 0xac,
                ]),
            }],
        };

        // The dust gate must NOT fire (it's bypassed). The tx still fails
        // later on the missing/unspendable input — that's a non-standardness
        // path, which is exactly the point: consensus/input rules still apply.
        let result = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            !matches!(result, Err(MempoolError::Dust)),
            "acceptnonstdtxn must bypass the dust standardness check, got {result:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The reject strings Bitcoin Core v31 actually emits, for the errors
    /// where satd once emitted a different one. Core's functional suite
    /// asserts on these by substring, but its `run` job is nightly, so
    /// nothing in a pull request would otherwise catch a change here.
    #[test]
    fn reject_reasons_match_core_v31_strings() {
        // `policy.cpp` `IsStandardTx`: a NULL_DATA output over the
        // datacarrier budget is "datacarrier". "scriptpubkey" is reserved
        // for an output that is not a standard type at all -- reporting it
        // here tells a client its script was unrecognised when in fact its
        // data was merely too big (mempool_datacarrier.py).
        assert_eq!(
            MempoolError::NonStandardOpReturn.reject_reason(),
            "datacarrier"
        );

        // `validation.cpp` `CheckMemPoolPolicyLimits`. The pre-cluster
        // "too-long-mempool-chain" does not appear anywhere in Core v31's
        // source (feature_rbf.py).
        assert_eq!(
            MempoolError::TooLongMempoolChain.reject_reason(),
            "too-large-cluster"
        );

        // `validation.cpp:2120`. Core splits the script-failure reason by
        // path: `mempool-script-verify-flag-failed` is `TX_NOT_STANDARD` and
        // never bans, `block-script-verify-flag-failed` is `TX_CONSENSUS` and
        // does. `mandatory-script-verify-flag-failed`, which satd reported for
        // both, is neither, and told a client the wrong thing about whether
        // its transaction had broken a consensus rule.
        let script_err = MempoolError::Script("SIG_DER".to_string(), None);
        assert_eq!(
            script_err.reject_reason(),
            "mempool-script-verify-flag-failed (SIG_DER)"
        );
        // The `Display` string and the reject reason are written out
        // separately and are read by different surfaces (`submitpackage`
        // formats the error, `sendrawtransaction` the reason), so pin that
        // they agree.
        assert_eq!(script_err.to_string(), script_err.reject_reason());
        assert_eq!(
            crate::chain::connect::ConnectError::ScriptFailed("SIG_DER".to_string()).to_string(),
            "block-script-verify-flag-failed (SIG_DER)"
        );

        // `validation.cpp:1031`: the reason is `replacement-failed`; the
        // diagram explanation is the debug message, not the reason.
        let diagram = MempoolError::DoesNotImproveFeerateDiagram(
            "insufficient feerate: does not improve feerate diagram".to_string(),
        );
        assert_eq!(diagram.reject_reason(), "replacement-failed");
        assert_eq!(
            diagram.reject_details().as_deref(),
            Some("insufficient feerate: does not improve feerate diagram")
        );

        // `validation.cpp:709` `CheckFeeRate`: `strprintf("%d < %d",
        // package_fee, min_relay_fee)` — absolute satoshis for this
        // transaction's size, not the two feerates satd used to carry.
        let low = MempoolError::InsufficientFee(140, 1_000);
        assert_eq!(low.reject_reason(), "min relay fee not met");
        assert_eq!(low.reject_details().as_deref(), Some("140 < 1000"));

        // Both are policy failures, so both carry -26. Only missing inputs
        // (and satd's own quarantine verdict) answer -25.
        assert_eq!(MempoolError::NonStandardOpReturn.rpc_code(), -26);
        assert_eq!(MempoolError::TooLongMempoolChain.rpc_code(), -26);
    }

    /// Rule 5 counts distinct mempool *clusters*, not conflicts. A replacement
    /// that conflicts with a hundred and one transactions which all descend
    /// from one parent affects a single cluster, and Core accepts it; satd
    /// counted the conflicts and refused.
    #[test]
    fn rule_five_counts_clusters_not_conflicts() {
        let op = outpoint(0xE0);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(10_000_000))]);
        // A cluster this big gets past the cluster limit only through a
        // reorg, which is where Rule 5 can see one.
        mp.config.write().max_cluster_count = 1_000;

        // A parent with 120 outputs, and a child spending each one: 121
        // transactions in one connected component.
        let fanout: Vec<(u64, u8)> = (0..120).map(|i| (50_000, 0x90 + (i % 16) as u8)).collect();
        let parent = tx_from(&[op], &fanout);
        let parent_txid = parent.compute_txid();
        mp.accept_transaction(parent, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("parent");
        for vout in 0..120u32 {
            let child = tx_from(
                &[OutPoint {
                    txid: parent_txid,
                    vout,
                }],
                &[(40_000, 0xA0)],
            );
            mp.accept_transaction(child, &cs, &NoopVerifier, TxSource::Rpc, false)
                .expect("child");
        }

        let inner = mp.inner.read();
        let conflicts: HashSet<Txid> = inner
            .entries
            .keys()
            .copied()
            .filter(|t| *t != parent_txid)
            .collect();
        assert_eq!(conflicts.len(), 120, "the fixture needs > 100 conflicts");
        assert_eq!(
            Mempool::conflicting_cluster_count(&inner, &conflicts, 100, usize::MAX),
            1,
            "120 children of one parent are one cluster"
        );
        // …and the flood inside that one cluster is bounded: past the
        // visited limit it answers "too many" rather than walking the whole
        // component under the write lock.
        assert!(
            Mempool::conflicting_cluster_count(&inner, &conflicts, 100, 50) > 100,
            "a component past the visited bound must read as too many"
        );
        drop(inner);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// …and genuinely distinct clusters are counted separately, so the rule
    /// still fires. Without this the test above would also pass against a
    /// function that always answered 1.
    #[test]
    fn rule_five_counts_distinct_clusters_separately() {
        let coins: Vec<(OutPoint, Coin)> = (0..5u8)
            .map(|i| (outpoint(0xE1 + i), coin(100_000)))
            .collect();
        let (cs, mp, dir) = make_funded_env(&coins);

        let mut txids = HashSet::new();
        for (op, _) in &coins {
            let tx = tx_from(&[*op], &[(90_000, 0xB0)]);
            txids.insert(
                mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
                    .expect("independent tx"),
            );
        }
        let inner = mp.inner.read();
        assert_eq!(
            Mempool::conflicting_cluster_count(&inner, &txids, 100, usize::MAX),
            5,
            "five unrelated transactions are five clusters"
        );
        // …and the bound short-circuits rather than walking them all.
        assert!(Mempool::conflicting_cluster_count(&inner, &txids, 2, usize::MAX) > 2);
        drop(inner);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `testmempoolaccept` and `sendrawtransaction` share `rbf_check`, but
    /// the check is only as shared as its inputs: the replacement's chunk is
    /// built over the *transitive* in-mempool ancestor set, and `test_accept`
    /// used to hand it the direct parents alone — so a replacement with an
    /// unconfirmed grandparent was judged against a different chunk on each
    /// path. The same expansion also carries `too-long-mempool-chain`, which
    /// `testmempoolaccept` did not report at all.
    #[test]
    fn test_accept_expands_ancestors_the_way_accept_transaction_does() {
        let op = outpoint(0xD1);
        let (cs, _, dir) = make_funded_env(&[(op, coin(100_000))]);
        let mp = Mempool::with_config(MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 0,
            dust_relay_fee: 3_000,
            max_cluster_count: 3,
            ..Default::default()
        });

        // A → B → C is two ancestors for C: at the limit, accepted.
        let a = tx_from(&[op], &[(90_000, 0xD2)]);
        let a_txid = mp
            .accept_transaction(a, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("a");
        let b = tx_from(
            &[OutPoint {
                txid: a_txid,
                vout: 0,
            }],
            &[(80_000, 0xD3)],
        );
        let b_txid = mp
            .accept_transaction(b, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("b");
        let c = tx_from(
            &[OutPoint {
                txid: b_txid,
                vout: 0,
            }],
            &[(70_000, 0xD4)],
        );
        let c_txid = mp
            .accept_transaction(c, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("c");

        // D has three. Both paths must say so.
        let d = tx_from(
            &[OutPoint {
                txid: c_txid,
                vout: 0,
            }],
            &[(60_000, 0xD5)],
        );
        assert!(matches!(
            mp.test_accept(&d, &cs, &NoopVerifier),
            Err(MempoolError::TooLongMempoolChain)
        ));
        assert!(matches!(
            mp.accept_transaction(d, &cs, &NoopVerifier, TxSource::Rpc, false),
            Err(MempoolError::TooLongMempoolChain)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A conflict's surviving parent that the replacement *also* spends was
    /// counted twice in the new diagram: once as "left over", and again
    /// inside the replacement's chunk. The inflated diagram accepted a
    /// replacement whose own chunk is worth less to a miner than the one it
    /// displaces.
    ///
    /// P pays 20 000 sat; its child C pays 5 000 over 82 vB. R spends both of
    /// P's outputs, pays 5 300 over ~123 vB — more fee than C, at a lower
    /// feerate. Old diagram: [P], [C]. New, counted once: [P], [R], which
    /// lies *below* the old at C's endpoint. Counted twice it was [P],
    /// [P+R], which lies above it.
    #[test]
    fn a_parent_shared_with_the_replacement_is_counted_once() {
        let op = outpoint(0xD6);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);

        let parent = tx_from(&[op], &[(60_000, 0xD7), (20_000, 0xD8)]);
        let parent_txid = mp
            .accept_transaction(parent, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("parent");
        let conflict = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 0,
            }],
            &[(55_000, 0xD9)],
        );
        let conflict_txid = mp
            .accept_transaction(conflict, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("conflict");

        let replacement = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(74_700, 0xDA)],
        );
        let verdict = mp.accept_transaction(replacement, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            matches!(verdict, Err(MempoolError::DoesNotImproveFeerateDiagram(_))),
            "a lower-feerate replacement must not improve the diagram: {verdict:?}"
        );
        assert!(in_pool(&mp, &conflict_txid), "the conflict stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core's `CheckConflictTopology` counts *transitive* relatives; the gate
    /// counted direct ones. A → B → C with A the conflict passed — A has one
    /// child, B one parent — and the old diagram then held C with B alone,
    /// because a transaction with a descendant is folded into it. A's fee
    /// vanished from the comparison, and a replacement worth a third of A
    /// to a miner won it.
    ///
    /// A pays 50 000 over ~82 vB; B and C 300 each. R pays 51 000 — every
    /// evicted fee plus relay — over ~206 vB.
    #[test]
    fn a_conflict_inside_a_chain_of_three_is_not_a_simple_topology() {
        let op = outpoint(0xDB);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);

        let mut a = tx_from(&[op], &[(50_000, 0xDC)]);
        a.input[0].sequence = bitcoin::Sequence::from_consensus(0xffff_fffd);
        let a_weight = a.weight().to_wu();
        let a_txid = mp
            .accept_transaction(a, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("a");
        let b = tx_from(
            &[OutPoint {
                txid: a_txid,
                vout: 0,
            }],
            &[(49_700, 0xDD)],
        );
        let b_txid = mp
            .accept_transaction(b, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("b");
        let c = tx_from(
            &[OutPoint {
                txid: b_txid,
                vout: 0,
            }],
            &[(49_400, 0xDE)],
        );
        mp.accept_transaction(c, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("c");

        let outs: Vec<(u64, u8)> = (0..5).map(|i| (9_800, 0xE0 + i)).collect();
        let r = tx_from(&[op], &outs);
        let rate = crate::mempool::policy::fee_rate_sat_per_kvb;
        assert!(
            rate(51_000, r.weight().to_wu()) < rate(50_000, a_weight),
            "the fixture must pay a lower feerate than the conflict it evicts"
        );
        let verdict = mp.accept_transaction(r, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            matches!(verdict, Err(MempoolError::DoesNotImproveFeerateDiagram(_))),
            "a lower-feerate replacement of the head of a chain must be refused: {verdict:?}"
        );
        assert!(in_pool(&mp, &a_txid), "the conflict stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A surviving ancestor of the replacement that has nothing to do with
    /// the conflict was on the new side only — inside the replacement's
    /// chunk — and absent from the old, though it already sat in the
    /// mempool. Its fee then paid for the replacement's: [P, R] beat [C],
    /// where the true comparison, [P, R] against [P, C], loses.
    ///
    /// P pays 20 000 over ~113 vB on its own. C pays 1 000 over ~82 vB. R
    /// spends C's input and one of P's outputs, and pays 1 300 over ~123 vB —
    /// more than C, at a lower feerate.
    #[test]
    fn an_unrelated_ancestor_of_the_replacement_is_on_both_sides_of_the_diagram() {
        let op_p = outpoint(0xE7);
        let op_c = outpoint(0xE8);
        let (cs, mp, dir) = make_funded_env(&[(op_p, coin(100_000)), (op_c, coin(100_000))]);

        let p = tx_from(&[op_p], &[(60_000, 0xE9), (20_000, 0xEA)]);
        let p_txid = mp
            .accept_transaction(p, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("p");
        let mut c = tx_from(&[op_c], &[(99_000, 0xEB)]);
        c.input[0].sequence = bitcoin::Sequence::from_consensus(0xffff_fffd);
        let c_weight = c.weight().to_wu();
        let c_txid = mp
            .accept_transaction(c, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("c");

        let r = tx_from(
            &[
                op_c,
                OutPoint {
                    txid: p_txid,
                    vout: 1,
                },
            ],
            &[(118_700, 0xEC)],
        );
        let rate = crate::mempool::policy::fee_rate_sat_per_kvb;
        assert!(
            rate(1_300, r.weight().to_wu()) < rate(1_000, c_weight),
            "the fixture must pay a lower feerate than the conflict it evicts"
        );
        let verdict = mp.accept_transaction(r, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            matches!(verdict, Err(MempoolError::DoesNotImproveFeerateDiagram(_))),
            "an ancestor's existing fee must not pay for the replacement: {verdict:?}"
        );
        assert!(in_pool(&mp, &c_txid), "the conflict stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The other direction: two independent ancestors must not be folded
    /// into one aggregate with the replacement. P pays 10 000 over ~113 vB,
    /// Q 100 over ~113 vB, and R — conflicting with C (1 000 over ~82 vB) —
    /// spends an output of each and pays 4 000 over ~164 vB. A miner takes
    /// [P, Q+R], which beats [P, C, Q] everywhere; folded, [P+Q, R] earns
    /// half of P's fee at P's size and the replacement was refused.
    #[test]
    fn independent_ancestors_are_chunked_separately_on_the_new_side() {
        let op_p = outpoint(0xED);
        let op_q = outpoint(0xEE);
        let op_c = outpoint(0xEF);
        let (cs, mp, dir) = make_funded_env(&[
            (op_p, coin(100_000)),
            (op_q, coin(100_000)),
            (op_c, coin(100_000)),
        ]);

        let p = tx_from(&[op_p], &[(70_000, 0xF0), (20_000, 0xF1)]);
        let p_txid = mp
            .accept_transaction(p, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("p");
        let q = tx_from(&[op_q], &[(80_000, 0xF2), (19_900, 0xF3)]);
        let q_txid = mp
            .accept_transaction(q, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("q");
        let mut c = tx_from(&[op_c], &[(99_000, 0xF4)]);
        c.input[0].sequence = bitcoin::Sequence::from_consensus(0xffff_fffd);
        let c_txid = mp
            .accept_transaction(c, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("c");

        let r = tx_from(
            &[
                op_c,
                OutPoint {
                    txid: p_txid,
                    vout: 1,
                },
                OutPoint {
                    txid: q_txid,
                    vout: 1,
                },
            ],
            &[(135_900, 0xF5)],
        );
        let r_txid = r.compute_txid();
        let verdict = mp.accept_transaction(r, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            verdict.is_ok(),
            "a replacement that improves the diagram must be accepted: {verdict:?}"
        );
        assert!(in_pool(&mp, &r_txid));
        assert!(!in_pool(&mp, &c_txid), "the conflict is evicted");
        assert!(
            in_pool(&mp, &p_txid) && in_pool(&mp, &q_txid),
            "the ancestors stay"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// End to end: a replacement that conflicts with more than
    /// `MAX_REPLACEMENT_CANDIDATES` transactions in a *single* cluster is
    /// accepted, because Rule 5 bounds clusters and not conflicts. Counting
    /// the conflicts refused it as "too many potential replacements".
    #[test]
    fn a_replacement_conflicting_with_one_big_cluster_is_accepted() {
        let op = outpoint(0xED);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(20_000_000))]);
        // A cluster this big gets past the cluster limit only through a
        // reorg, which is where Rule 5 can see one.
        mp.config.write().max_cluster_count = 1_000;

        // A parent with 120 outputs, and a child on each: 120 conflicts, one
        // cluster.
        const N: u32 = 120;
        let outs: Vec<(u64, u8)> = (0..N).map(|i| (100_000, 0x90 + (i % 16) as u8)).collect();
        let parent = tx_from(&[op], &outs);
        let parent_txid = parent.compute_txid();
        mp.accept_transaction(parent, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("parent");
        for vout in 0..N {
            // Signal RBF so the replacement below is allowed to displace them.
            let mut child = tx_from(
                &[OutPoint {
                    txid: parent_txid,
                    vout,
                }],
                &[(90_000, 0xA0)],
            );
            child.input[0].sequence = bitcoin::Sequence::from_consensus(0xffff_fffd);
            mp.accept_transaction(child, &cs, &NoopVerifier, TxSource::Rpc, false)
                .expect("child");
        }

        // One transaction spending every one of the parent's outputs conflicts
        // with all 120 children at once, and pays far more than they do.
        let ins: Vec<OutPoint> = (0..N)
            .map(|vout| OutPoint {
                txid: parent_txid,
                vout,
            })
            .collect();
        let replacement = tx_from(&ins, &[(1_000_000, 0xA1)]);
        let r = mp.accept_transaction(replacement, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            !matches!(r, Err(MempoolError::TooManyReplacements(_))),
            "Rule 5 fired on one cluster of {N} conflicts: {r:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The incremental-relay-fee floor multiplies a configured rate by the
    /// replacement's vsize. Both are `u64` and the release profile has no
    /// overflow checks, so an operator-set rate near the money ceiling would
    /// wrap and produce a *tiny* floor — the opposite of what was asked for.
    /// A debug build panics on the same expression, which is what this pins.
    #[test]
    fn a_huge_incremental_relay_fee_does_not_overflow_the_floor() {
        let op = outpoint(0xEE);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(10_000_000))]);
        mp.reload_policy(MempoolConfig {
            max_size_bytes: 10_000_000,
            min_fee_rate: 0,
            // The largest value `parse_fee_rate_value` will accept.
            incremental_relay_fee: 21_000_000 * 100_000_000,
            ..Default::default()
        });

        let mut original = tx_from(&[op], &[(9_000_000, 0xA2)]);
        original.input[0].sequence = bitcoin::Sequence::from_consensus(0xffff_fffd);
        mp.accept_transaction(original, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("original");

        // ~40_000 weight (10_000 vbytes): 2.1e15 × 1e4 overflows a u64.
        let outs: Vec<(u64, u8)> = (0..320).map(|i| (25_000, 0xB0 + (i % 16) as u8)).collect();
        let replacement = tx_from(&[op], &outs);
        assert!(
            replacement.weight().to_wu() > 35_000,
            "the fixture must be big enough for the product to overflow"
        );
        // The refusal itself is expected — what must not happen is a panic, or
        // a wrapped floor small enough to let it through.
        let r = mp.accept_transaction(replacement, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(r.is_err(), "a saturated floor cannot be met: {r:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `getprioritisedtransactions` reports whether the transaction is in the
    /// mempool. The pending-delta loop overwrote the in-mempool record, so
    /// every prioritised transaction *in* the pool reported `in_mempool:
    /// false` — the opposite of the truth.
    #[test]
    fn a_prioritised_transaction_in_the_mempool_says_so() {
        let op = outpoint(0xE9);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);

        let tx = tx_from(&[op], &[(90_000, 0xC0)]);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("admitted");
        mp.prioritise_transaction(&txid, 5_000).expect("delta");

        let absent = outpoint(0xEA).txid;
        mp.prioritise_transaction(&absent, 7_000).expect("delta");

        let listed = mp.get_prioritised_transactions();
        // 100_000 in, 90_000 out: a 10_000 base fee, lifted by the delta.
        assert_eq!(
            listed.get(&txid),
            Some(&(5_000, true, Some(15_000))),
            "{listed:?}"
        );
        assert_eq!(
            listed.get(&absent),
            Some(&(7_000, false, None)),
            "{listed:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An expired transaction takes its in-mempool descendants with it (Core's
    /// `CTxMemPool::Expire`). `remove_expired` removed only the aged entries,
    /// leaving a child spending an output the pool no longer had.
    #[test]
    fn expiry_removes_the_descendants_of_an_expired_transaction() {
        let op = outpoint(0xED);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);

        let parent = tx_from(&[op], &[(90_000, 0xC2)]);
        let parent_txid = mp
            .accept_transaction(parent, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("parent admitted");
        let child = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 0,
            }],
            &[(80_000, 0xC3)],
        );
        let child_txid = mp
            .accept_transaction(child, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("child admitted");

        // Age only the parent past the expiry.
        mp.inner.write().entries.get_mut(&parent_txid).unwrap().time = 0;

        assert_eq!(mp.remove_expired(), 2);
        assert!(mp.get_entry_verbose(&parent_txid).is_none());
        assert!(
            mp.get_entry_verbose(&child_txid).is_none(),
            "the child must not outlive its parent"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core's `GetMinFee`: eviction raises the minimum, it holds until a
    /// block, then halves every twelve hours (sooner in an emptier pool) and
    /// drops to zero below half the incremental relay fee.
    #[test]
    fn the_rolling_minimum_holds_until_a_block_then_decays() {
        let limit = 1_000_000;
        let mut r = RollingMinFee::default();
        assert_eq!(r.at(0, limit, limit, 1_000), 0);

        r.package_removed(8_000);
        assert_eq!(
            r.at(1_000_000, limit, limit, 1_000),
            8_000,
            "no decay before a block"
        );

        r.last_update = 100;
        r.block_since_bump = true;
        let half_day = ROLLING_FEE_HALFLIFE as i64;
        let min = r.at(100 + half_day, limit, limit, 1_000);
        assert_eq!(min, 4_000, "one halflife with the pool full");
        let min = r.at(100 + half_day + half_day / 4, limit / 5, limit, 1_000);
        assert_eq!(min, 2_000, "a quarter-full pool decays four times as fast");
        let min = r.at(100 + 4 * half_day, limit, limit, 1_000);
        assert_eq!(
            (min, r.rate),
            (0, 0.0),
            "below half the incremental fee it is gone"
        );
    }

    /// Core's `GetMinFee` writes the decay it computed through `mutable`
    /// members, so a read banks it. It has to: `removeForBlock` moves
    /// `lastRollingFeeUpdate` up to the block without charging the elapsed
    /// time against the rate, so decay a reader computed and dropped is gone
    /// for good. Reading and dropping leaves the floor pinned at the evicted
    /// rate through any number of blocks — an empty pool still demanding
    /// 8,000 sat/kvB half a day later.
    #[test]
    fn a_read_banks_the_decay_a_block_would_otherwise_erase() {
        let limit = 1_000_000;
        // The reviewer's shape: eviction raises the floor, then twelve hours
        // pass with reads (`getmempoolinfo`, the periodic `feefilter`) and a
        // block every ten minutes, and nothing submitted.
        let mut full = RollingMinFee::default();
        full.package_removed(8_000);
        full.last_update = 0;
        full.block_since_bump = true;
        let mut empty = full;

        let mut now = 0;
        for _ in 0..72 {
            now += 600;
            let _ = full.at(now, limit, limit, 1_000);
            let _ = empty.at(now, 0, limit, 1_000);
            // Core's `removeForBlock`, once per block.
            full.last_update = now;
            full.block_since_bump = true;
            empty.last_update = now;
            empty.block_since_bump = true;
        }

        assert_eq!(now, ROLLING_FEE_HALFLIFE as i64, "twelve hours of blocks");
        assert_eq!(
            full.at(now, limit, limit, 1_000),
            4_000,
            "a full pool decays one halflife in twelve hours"
        );
        assert_eq!(
            empty.at(now, 0, limit, 1_000),
            1_000,
            "an empty pool decays four times as fast and lands back on the incremental fee"
        );
    }

    /// Core's `trackPackageRemoved` bumps on a strictly higher rate only
    /// (`txmempool.cpp`). An eviction at the current rate leaves the decay
    /// running: clearing `block_since_bump` would hold the floor until the
    /// next block.
    #[test]
    fn an_eviction_at_the_current_rate_keeps_the_decay_running() {
        let mut r = RollingMinFee {
            rate: 20_000.0,
            last_update: 0,
            block_since_bump: true,
        };
        r.package_removed(20_000);
        assert!(r.block_since_bump);
        r.package_removed(20_001);
        assert_eq!((r.rate, r.block_since_bump), (20_001.0, false));
    }

    /// Core's `FormatMoney`: trailing zeros go, but two decimals stay, and
    /// every satoshi shows.
    #[test]
    fn format_btc_keeps_two_decimals_and_every_satoshi() {
        assert_eq!(format_btc(4_999), "0.00004999");
        assert_eq!(format_btc(100_000_000), "1.00");
        assert_eq!(format_btc(150_000_000), "1.50");
        assert_eq!(format_btc(0), "0.00");
    }

    /// `relatives_capped` counts in-mempool relatives only: a confirmed
    /// input is no ancestor.
    #[test]
    fn relatives_capped_counts_only_mempool_relatives() {
        let (a, b, c) = (outpoint(0xD1), outpoint(0xD2), outpoint(0xD3));
        let (cs, mp, dir) =
            make_funded_env(&[(a, coin(100_000)), (b, coin(100_000)), (c, coin(100_000))]);
        let parent = tx_from(&[a, b], &[(190_000, 0xD4)]);
        let parent_txid = mp
            .accept_transaction(parent, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("parent admitted");
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                c,
            ],
            &[(280_000, 0xD5)],
        );
        let child_txid = mp
            .accept_transaction(child, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("child admitted");
        let inner = mp.inner.read();
        assert_eq!(Mempool::relatives_capped(&inner, &child_txid, 8), (1, 0));
        assert_eq!(Mempool::relatives_capped(&inner, &parent_txid, 8), (0, 1));
        drop(inner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `remove_for_block` records the block's non-coinbase weight and the
    /// weight this pool held, for the health window, and a second report of
    /// the same block keeps that coverage.
    #[test]
    fn remove_for_block_records_the_mempool_coverage_of_the_block() {
        let held_op = outpoint(0xC1);
        let other_op = outpoint(0xC2);
        let (cs, mp, _dir) =
            make_funded_env(&[(held_op, coin(100_000)), (other_op, coin(100_000))]);
        let held = tx_from(&[held_op], &[(90_000, 0xC3)]);
        mp.accept_transaction(held.clone(), &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("held");
        let unseen = tx_from(&[other_op], &[(90_000, 0xC4)]);
        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block.txdata.push(held.clone());
        block.txdata.push(unseen.clone());
        let block_weight = held.weight().to_wu() + unseen.weight().to_wu();

        // A caller's cleanup alone records nothing: only the chain's does.
        let lone = Mempool::new(300_000_000, 1_000);
        lone.remove_for_block(&block, 5);
        assert!(lone.health_blocks().is_empty());

        mp.remove_for_connected_block(&block, 5);
        let want = crate::mempool::health::MinedBlockStats {
            height: 5,
            block_weight,
            mempool_txs_weight: held.weight().to_wu(),
        };
        assert_eq!(mp.health_blocks(), vec![want]);
        // The caller then cleans up again and finds nothing left to remove.
        mp.remove_for_block(&block, 5);
        assert_eq!(
            mp.health_blocks(),
            vec![want],
            "the second report removed nothing"
        );
    }

    /// Arrivals count only once resident for ten seconds, and only while in
    /// the template class: a transaction quarantined from templates, or
    /// gone, adds nothing.
    #[test]
    fn arrivals_count_only_resident_template_class_transactions() {
        let mp = Mempool::new(300_000_000, 1_000);
        let acting = mp.insert_tx_weighted_for_test(
            tx_from(&[outpoint(0xD1)], &[(1_000, 0xD1)]),
            100_000,
            4_000,
            QuarantineScope::acting(),
        );
        let quarantined = mp.insert_tx_weighted_for_test(
            tx_from(&[outpoint(0xD2)], &[(1_000, 0xD2)]),
            100_000,
            4_000,
            QuarantineScope {
                relay: false,
                template: true,
            },
        );
        let gone = <Txid as bitcoin::hashes::Hash>::from_byte_array([0xD3; 32]);
        let t0 = 1_000_000;
        for t in [acting, quarantined, gone] {
            mp.arrivals.lock().note(t, t0);
        }
        mp.promote_arrivals_at(t0 + 9);
        let total = |mp: &Mempool| -> f64 {
            mp.arrivals
                .lock()
                .rates(t0 + 10)
                .bands
                .iter()
                .map(|(_, r)| r)
                .sum()
        };
        assert_eq!(total(&mp), 0.0, "nothing counts before 10 s");
        mp.promote_arrivals_at(t0 + 10);
        // One arrival's impulse, decayed over the ten seconds since it entered.
        let half_life = crate::mempool::arrivals::RATE_HALF_LIFE_SECS;
        let one = 4_000.0 * std::f64::consts::LN_2 / half_life * 0.5f64.powf(10.0 / half_life);
        let got = total(&mp);
        assert!(
            (got - one).abs() < 1e-9,
            "only the acting entry counts: {got} vs {one}"
        );
    }

    /// A full mempool floors `estimatesmartfee` at the rolling minimum: the
    /// history answer would name a rate this node refuses to relay. The same
    /// call on the uncongested pool returns the history value untouched.
    #[test]
    fn a_full_mempool_floors_estimatesmartfee_at_the_rolling_minimum() {
        use crate::mempool::estimate::{
            EstimateMode, EstimateSource, FeeRateEstimator, estimate_smart_fee,
        };
        use crate::mempool::fee::FeeEstimator;

        let cheap_op = outpoint(0xE1);
        let rich_op = outpoint(0xE2);
        let (cs, mp, _dir) =
            make_funded_env(&[(cheap_op, coin(100_000)), (rich_op, coin(100_000))]);
        mp.accept_transaction(
            tx_from(&[cheap_op], &[(99_000, 0xD1)]),
            &cs,
            &NoopVerifier,
            TxSource::Rpc,
            false,
        )
        .expect("cheap");
        mp.accept_transaction(
            tx_from(&[rich_op], &[(50_000, 0xD2)]),
            &cs,
            &NoopVerifier,
            TxSource::Rpc,
            false,
        )
        .expect("rich");

        let history = FeeEstimator::new();
        history.record_block(&[5_000; 50]); // 5 sat/vB at every percentile

        let calm = estimate_smart_fee(
            &mp,
            &history,
            6,
            EstimateMode::Historical,
            FeeRateEstimator::Auto,
            false,
        )
        .expect("history answers");
        assert_eq!(
            calm.feerate_sat_per_kvb, 5_000,
            "uncongested: the history value"
        );
        assert_eq!(calm.estimator, EstimateSource::BlockPolicy);

        let mut inner = mp.inner.write();
        let half = inner.total_bytes / 2;
        Mempool::evict_lowest_fee_entries(&mut inner, half, false, 1_000);
        drop(inner);
        let rolling = mp.info().mempool_min_fee;
        assert!(
            rolling > 5_000,
            "the eviction must lift the minimum past history ({rolling})"
        );

        let full = estimate_smart_fee(
            &mp,
            &history,
            6,
            EstimateMode::Historical,
            FeeRateEstimator::Auto,
            false,
        )
        .expect("history answers");
        assert_eq!(
            full.feerate_sat_per_kvb, rolling,
            "full: the rolling minimum"
        );
        assert_eq!(full.estimator, EstimateSource::Floor);
        assert_eq!(full.blocks, 6);
    }

    /// Eviction sets the rolling minimum to the evicted package's feerate plus
    /// the incremental relay fee, and a transaction below it is refused with
    /// Core's reason.
    #[test]
    fn eviction_raises_the_mempool_minimum_fee() {
        let cheap_op = outpoint(0xE1);
        let rich_op = outpoint(0xE2);
        let low_op = outpoint(0xE3);
        let (cs, mp, dir) = make_funded_env(&[
            (cheap_op, coin(100_000)),
            (rich_op, coin(100_000)),
            (low_op, coin(100_000)),
        ]);
        let cheap = tx_from(&[cheap_op], &[(99_000, 0xD1)]);
        let cheap_fee_rate = {
            let txid = mp
                .accept_transaction(cheap, &cs, &NoopVerifier, TxSource::Rpc, false)
                .expect("cheap");
            let inner = mp.inner.read();
            let e = &inner.entries[&txid];
            policy::fee_rate_sat_per_kvb(e.fee, e.weight as u64)
        };
        mp.accept_transaction(
            tx_from(&[rich_op], &[(50_000, 0xD2)]),
            &cs,
            &NoopVerifier,
            TxSource::Rpc,
            false,
        )
        .expect("rich");
        let min_relay = mp.info().min_fee_rate;
        assert_eq!(mp.info().mempool_min_fee, min_relay);

        let mut inner = mp.inner.write();
        let one = inner.total_bytes / 2;
        Mempool::evict_lowest_fee_entries(&mut inner, one, false, 1_000);
        drop(inner);
        assert_eq!(mp.info().mempool_min_fee, cheap_fee_rate + 1_000);

        let low = tx_from(&[low_op], &[(99_000, 0xD3)]);
        let err = mp
            .accept_transaction(low, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect_err("below the raised minimum");
        assert!(
            matches!(err, MempoolError::MempoolMinFeeNotMet(..)),
            "{err:?}"
        );
        assert!(
            err.state_string()
                .starts_with("mempool min fee not met, 1000 < "),
            "{}",
            err.state_string()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core's mempool sequence starts at 1 and counts every transaction in
    /// and out, whatever took it out.
    #[test]
    fn the_mempool_sequence_counts_every_add_and_removal() {
        let op = outpoint(0xEE);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        assert_eq!(mp.acting_txids_with_sequence(), (vec![], 1));

        let parent = tx_from(&[op], &[(90_000, 0xC4)]);
        let parent_txid = mp
            .accept_transaction(parent, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("parent admitted");
        let child = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 0,
            }],
            &[(80_000, 0xC5)],
        );
        mp.accept_transaction(child, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("child admitted");
        let (txids, sequence) = mp.acting_txids_with_sequence();
        assert_eq!((txids.len(), sequence), (2, 3));

        mp.inner.write().entries.get_mut(&parent_txid).unwrap().time = 0;
        assert_eq!(mp.remove_expired(), 2);
        assert_eq!(mp.acting_txids_with_sequence(), (vec![], 5));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every event's `(kind, txid, mempool_sequence)`, in emission order.
    fn drain_sequenced(
        rx: &mut broadcast::Receiver<MempoolEvent>,
    ) -> Vec<(&'static str, Txid, u64)> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            let kind = match &ev {
                MempoolEvent::Enter { .. } => "enter",
                MempoolEvent::LeaveConfirmed { .. } => "confirmed",
                MempoolEvent::LeaveEvicted { reason, .. } => reason.as_str(),
                MempoolEvent::LeaveReplaced { .. } => "replaced",
            };
            out.push((kind, *ev.txid(), ev.mempool_sequence()));
        }
        out
    }

    /// Each event carries the sequence number its change took: the counter
    /// before the change advanced it, as Core's `sequence` ZMQ topic reports
    /// it. A client that synced with `getrawmempool(false, true)` at `n` then
    /// knows exactly which notifications its snapshot already reflects.
    #[test]
    fn mempool_event_carries_pre_increment_sequence() {
        let ops: Vec<OutPoint> = (0xA0..0xA6).map(outpoint).collect();
        let funded: Vec<(OutPoint, Coin)> = ops.iter().map(|op| (*op, coin(100_000))).collect();
        let (cs, mp, dir) = make_funded_env(&funded);
        let (event_tx, mut rx) = broadcast::channel::<MempoolEvent>(64);
        mp.set_event_sender(event_tx);
        let seq = |mp: &Mempool| mp.acting_txids_with_sequence().1;

        // The first addition takes 1, and the snapshot then reports 2.
        let a = mp
            .accept_transaction(
                tx_from(&[ops[0]], &[(90_000, 0xB0)]),
                &cs,
                &NoopVerifier,
                TxSource::Rpc,
                false,
            )
            .expect("a");
        assert_eq!(drain_sequenced(&mut rx), vec![("enter", a, 1)]);
        assert_eq!(seq(&mp), 2);

        // A replacement: the conflict leaves with 2, the replacement enters
        // with 3.
        let a2 = mp
            .accept_transaction(
                tx_from(&[ops[0]], &[(80_000, 0xB1)]),
                &cs,
                &NoopVerifier,
                TxSource::Rpc,
                false,
            )
            .expect("replacement");
        assert_eq!(
            drain_sequenced(&mut rx),
            vec![("replaced", a, 2), ("enter", a2, 3)]
        );
        assert_eq!(seq(&mp), 4);

        // Expiry.
        mp.inner.write().entries.get_mut(&a2).unwrap().time = 0;
        assert_eq!(mp.remove_expired(), 1);
        assert_eq!(drain_sequenced(&mut rx), vec![("expiry", a2, 4)]);
        assert_eq!(seq(&mp), 5);

        // A block that confirms one resident transaction and conflicts
        // another: each removal takes its own number, in block order.
        let confirmed = tx_from(&[ops[1]], &[(90_000, 0xB2)]);
        let c = mp
            .accept_transaction(confirmed.clone(), &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("c");
        let d = mp
            .accept_transaction(
                tx_from(&[ops[2]], &[(90_000, 0xB3)]),
                &cs,
                &NoopVerifier,
                TxSource::Rpc,
                false,
            )
            .expect("d");
        assert_eq!(
            drain_sequenced(&mut rx),
            vec![("enter", c, 5), ("enter", d, 6)]
        );
        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block.txdata.push(confirmed);
        block.txdata.push(tx_from(&[ops[2]], &[(70_000, 0xB4)]));
        mp.remove_for_block(&block, 1);
        assert_eq!(
            drain_sequenced(&mut rx),
            vec![("confirmed", c, 7), ("block_conflict", d, 8)]
        );
        assert_eq!(seq(&mp), 9);

        // A reorg sweep. `insert_raw` places the entry without touching the
        // counter, so only the removal counts.
        let gone = insert_raw(&mp, spend(outpoint(0xAF), 40_000, 0xB5));
        mp.remove_for_reorg(&cs);
        assert_eq!(drain_sequenced(&mut rx), vec![("reorg", gone, 9)]);
        assert_eq!(seq(&mp), 10);

        // Full-pool eviction: room for one transaction, and a better-paying
        // second one pushes the first out. The eviction takes its number
        // before the newcomer's insert does.
        let low = mp
            .accept_transaction(
                tx_from(&[ops[3]], &[(99_000, 0xB6)]),
                &cs,
                &NoopVerifier,
                TxSource::Rpc,
                false,
            )
            .expect("low");
        assert_eq!(drain_sequenced(&mut rx), vec![("enter", low, 10)]);
        let one_tx = mp.inner.read().total_bytes;
        mp.config.write().max_size_bytes = one_tx;
        let high = mp
            .accept_transaction(
                tx_from(&[ops[4]], &[(50_000, 0xB7)]),
                &cs,
                &NoopVerifier,
                TxSource::Rpc,
                false,
            )
            .expect("high evicts low");
        assert_eq!(
            drain_sequenced(&mut rx),
            vec![("full_pool", low, 11), ("enter", high, 12)]
        );
        assert_eq!(mp.acting_txids_with_sequence(), (vec![high], 13));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `raw_tx` costs a clone per admission, so it is off until a publisher
    /// that needs it asks for it, and then it is exactly the admitted
    /// transaction.
    #[test]
    fn mempool_event_raw_tx_only_when_enabled() {
        let (op1, op2) = (outpoint(0xC0), outpoint(0xC1));
        let (cs, mp, dir) = make_funded_env(&[(op1, coin(100_000)), (op2, coin(100_000))]);
        let (event_tx, mut rx) = broadcast::channel::<MempoolEvent>(16);
        mp.set_event_sender(event_tx);

        mp.accept_transaction(
            tx_from(&[op1], &[(90_000, 0xC2)]),
            &cs,
            &NoopVerifier,
            TxSource::Rpc,
            false,
        )
        .expect("first");
        match rx.try_recv() {
            Ok(MempoolEvent::Enter { raw_tx, .. }) => {
                assert!(raw_tx.is_none(), "raw_tx is off by default")
            }
            other => panic!("expected Enter, got {other:?}"),
        }

        mp.set_emit_raw_tx(true);
        let tx = tx_from(&[op2], &[(90_000, 0xC3)]);
        let txid = mp
            .accept_transaction(tx.clone(), &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("second");
        match rx.try_recv() {
            Ok(MempoolEvent::Enter {
                txid: t,
                raw_tx: Some(raw),
                ..
            }) => {
                assert_eq!(t, txid);
                assert_eq!(*raw, tx, "the event carries the admitted transaction");
            }
            other => panic!("expected Enter with raw_tx, got {other:?}"),
        }
        // The MCP ring keeps the event, but not the transaction.
        assert!(
            mp.recent_events()
                .iter()
                .all(|e| matches!(e, MempoolEvent::Enter { raw_tx: None, .. }))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `prioritisetransaction` has to move the transaction's place in the
    /// eviction order too. The stored `fee_rate` is the rate as of admission
    /// and the delta never rewrote it, so an operator could lift a
    /// transaction's fee and watch it evicted anyway.
    #[test]
    fn a_prioritised_transaction_survives_eviction() {
        let cheap_op = outpoint(0xEB);
        let rich_op = outpoint(0xEC);
        let (cs, mp, dir) = make_funded_env(&[(cheap_op, coin(100_000)), (rich_op, coin(100_000))]);

        let cheap = tx_from(&[cheap_op], &[(99_800, 0xC1)]);
        let cheap_txid = mp
            .accept_transaction(cheap, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("cheap");
        let rich = tx_from(&[rich_op], &[(90_000, 0xC2)]);
        let rich_txid = mp
            .accept_transaction(rich, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("rich");

        // Lift the cheap one well above the rich one.
        mp.prioritise_transaction(&cheap_txid, 1_000_000)
            .expect("delta");

        // Squeeze the pool until exactly one entry can stay.
        let mut inner = mp.inner.write();
        let half = inner.total_bytes / 2;
        let evicted: Vec<Txid> = Mempool::evict_lowest_fee_entries(&mut inner, half, false, 0)
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        drop(inner);

        assert!(
            evicted.contains(&rich_txid),
            "the unprioritised transaction should have gone first: {evicted:?}"
        );
        assert!(
            !evicted.contains(&cheap_txid),
            "a prioritised transaction was evicted as if the delta did not exist"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core v31 gates admission on the cluster limit, not on the deprecated
    /// ancestor/descendant counts. 64 is both the default and the maximum
    /// (`txgraph.h` `MAX_CLUSTER_COUNT_LIMIT`), so a chain of 40 -- which
    /// feature_rbf.py builds -- has to be accepted.
    #[test]
    fn default_chain_limit_is_the_cluster_limit() {
        assert_eq!(policy::MAX_CLUSTER_COUNT, 64);
        let cfg = MempoolConfig::default();
        assert_eq!(cfg.max_cluster_count, policy::MAX_CLUSTER_COUNT);
        assert_eq!(cfg.max_cluster_vsize, 101_000);
    }

    #[test]
    fn test_op_return_too_large() {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        // Create mempool with data_carrier_size = 83 so a 91-byte
        // OP_RETURN exceeds the limit without exceeding MAX_STANDARD_TX_WEIGHT.
        let (cs, mp, dir) = make_test_env();
        mp.reload_policy(MempoolConfig {
            data_carrier_size: 83,
            ..Default::default()
        });

        // Set a strict OP_RETURN size limit for this test (the global default
        // is 100 000, matching Core v31's uncapped behaviour).
        mp.set_data_carrier_size(83);

        // Build an OP_RETURN output > 83 bytes
        let mut op_return_script = vec![0x6a]; // OP_RETURN
        op_return_script.extend_from_slice(&[0x00; 90]); // 91 bytes total > 83

        let tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([0xcc; 32]),
                    ),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(op_return_script),
            }],
        };

        let result = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(matches!(result, Err(MempoolError::NonStandardOpReturn)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A transaction with the given outputs and one dummy input, for the
    /// output half of `check_standardness`.
    fn tx_with_outputs(outputs: Vec<bitcoin::ScriptBuf>) -> Transaction {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::{Amount, Sequence, TxIn, TxOut, Witness};
        Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([0xdd; 32]),
                    ),
                    vout: 0,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: outputs
                .into_iter()
                .map(|script_pubkey| TxOut {
                    // Zero for OP_RETURN, well above dust for the rest.
                    value: if script_pubkey.as_bytes().first() == Some(&0x6a) {
                        Amount::ZERO
                    } else {
                        Amount::from_sat(100_000)
                    },
                    script_pubkey,
                })
                .collect(),
        }
    }

    fn standardness_reason(tx: &Transaction, cfg: &MempoolConfig) -> Option<String> {
        let weight = tx.weight().to_wu() as usize;
        Mempool::check_standardness(tx, cfg, weight)
            .err()
            .map(|e| e.reject_reason())
    }

    fn data_output(len: usize) -> bitcoin::ScriptBuf {
        // OP_RETURN, then OP_PUSHDATA1 of the rest: `len` bytes in all.
        assert!(len >= 3 && len - 3 <= 0xff);
        let mut v = vec![0x6a, 0x4c, (len - 3) as u8];
        v.resize(len, 0xab);
        bitcoin::ScriptBuf::from_bytes(v)
    }

    fn p2wpkh_output() -> bitcoin::ScriptBuf {
        let mut v = vec![0x00, 0x14];
        v.extend_from_slice(&[0x11; 20]);
        bitcoin::ScriptBuf::from_bytes(v)
    }

    /// Core v30's `IsStandardTx`: every NULL_DATA output draws on one
    /// `-datacarriersize` budget, so several OP_RETURN outputs are standard
    /// while their scripts fit together. satd used to refuse the second
    /// OP_RETURN output whatever its size.
    #[test]
    fn op_return_outputs_share_one_datacarrier_budget() {
        let tx = tx_with_outputs(vec![data_output(40), p2wpkh_output(), data_output(43)]);
        let at = |size| MempoolConfig {
            data_carrier_size: size,
            ..Default::default()
        };
        assert_eq!(standardness_reason(&tx, &MempoolConfig::default()), None);
        assert_eq!(
            standardness_reason(&tx, &at(83)),
            None,
            "40 + 43 fits a budget of 83"
        );
        assert_eq!(
            standardness_reason(&tx, &at(82)).as_deref(),
            Some("datacarrier"),
            "40 + 43 does not fit 82, though each fits alone"
        );
        let three = tx_with_outputs(vec![data_output(10), data_output(10), data_output(10)]);
        assert_eq!(standardness_reason(&three, &at(30)), None);
        assert_eq!(
            standardness_reason(&three, &at(29)).as_deref(),
            Some("datacarrier")
        );
    }

    /// `-datacarrier=0` leaves a budget of 0: even a bare `OP_RETURN` is
    /// refused, as in Core.
    #[test]
    fn datacarrier_off_refuses_a_bare_op_return() {
        let cfg = MempoolConfig {
            data_carrier: false,
            ..Default::default()
        };
        let tx = tx_with_outputs(vec![bitcoin::ScriptBuf::from_bytes(vec![0x6a])]);
        assert_eq!(
            standardness_reason(&tx, &cfg).as_deref(),
            Some("datacarrier")
        );
        let plain = tx_with_outputs(vec![p2wpkh_output()]);
        assert_eq!(standardness_reason(&plain, &cfg), None);
    }

    /// Core's NULL_DATA is `OP_RETURN` followed by pushes only; anything else
    /// after it is NONSTANDARD, refused as `scriptpubkey`, and draws nothing
    /// from the datacarrier budget.
    #[test]
    fn op_return_followed_by_a_non_push_is_scriptpubkey() {
        let tx = tx_with_outputs(vec![bitcoin::ScriptBuf::from_bytes(vec![0x6a, 0xac])]);
        assert_eq!(
            standardness_reason(&tx, &MempoolConfig::default()).as_deref(),
            Some("scriptpubkey")
        );
        // OP_RESERVED (0x50) and the small-number opcodes count as pushes.
        let pushes = tx_with_outputs(vec![bitcoin::ScriptBuf::from_bytes(vec![
            0x6a, 0x50, 0x51, 0x00,
        ])]);
        assert_eq!(
            standardness_reason(&pushes, &MempoolConfig::default()),
            None
        );
    }

    /// Core checks outputs in order, and the first failing one decides the
    /// reason; the dust count comes after every output has passed.
    #[test]
    fn first_failing_output_decides_the_reason_before_dust() {
        let cfg = MempoolConfig {
            data_carrier_size: 83,
            ..Default::default()
        };
        let junk = bitcoin::ScriptBuf::from_bytes(vec![0xff; 10]);
        let a = tx_with_outputs(vec![junk.clone(), data_output(100)]);
        assert_eq!(
            standardness_reason(&a, &cfg).as_deref(),
            Some("scriptpubkey")
        );
        let b = tx_with_outputs(vec![data_output(100), junk]);
        assert_eq!(
            standardness_reason(&b, &cfg).as_deref(),
            Some("datacarrier")
        );

        // Two dust outputs (one is allowed) and an oversize OP_RETURN: Core's
        // output loop refuses it as `datacarrier` before it counts dust.
        let mut dusty = tx_with_outputs(vec![p2wpkh_output(), p2wpkh_output(), data_output(100)]);
        dusty.output[0].value = bitcoin::Amount::from_sat(1);
        dusty.output[1].value = bitcoin::Amount::from_sat(1);
        assert_eq!(
            standardness_reason(&dusty, &cfg).as_deref(),
            Some("datacarrier")
        );
        dusty.output.pop();
        assert_eq!(standardness_reason(&dusty, &cfg).as_deref(), Some("dust"));
    }

    /// Under `-permitbaremultisig=0` Core refuses an x-of-3 bare multisig as
    /// `bare-multisig`; past x-of-3 it is NONSTANDARD, `scriptpubkey`, either
    /// way.
    #[test]
    fn bare_multisig_reasons_match_core() {
        fn multisig(m: u8, n: u8) -> bitcoin::ScriptBuf {
            let mut v = vec![0x50 + m];
            for _ in 0..n {
                v.push(33);
                v.push(0x02);
                v.extend_from_slice(&[0x11; 32]);
            }
            v.push(0x50 + n);
            v.push(0xae);
            bitcoin::ScriptBuf::from_bytes(v)
        }
        let off = MempoolConfig {
            permit_bare_multisig: false,
            ..Default::default()
        };
        let on = MempoolConfig::default();
        let one_of_two = tx_with_outputs(vec![multisig(1, 2)]);
        assert_eq!(standardness_reason(&one_of_two, &on), None);
        assert_eq!(
            standardness_reason(&one_of_two, &off).as_deref(),
            Some("bare-multisig")
        );
        let four = tx_with_outputs(vec![multisig(1, 4)]);
        assert_eq!(
            standardness_reason(&four, &on).as_deref(),
            Some("scriptpubkey")
        );
        assert_eq!(
            standardness_reason(&four, &off).as_deref(),
            Some("scriptpubkey")
        );
    }

    #[test]
    fn test_data_carrier_disabled() {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        // Create mempool with data_carrier disabled
        let (cs, _mp, dir) = make_test_env();
        let mp = Mempool::with_config(MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 0,
            data_carrier: false,
            ..Default::default()
        });

        // A small, valid OP_RETURN output
        let op_return_script = ScriptBuf::from_bytes(vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef]);

        let tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([0xee; 32]),
                    ),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: op_return_script,
            }],
        };

        let result = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(matches!(result, Err(MempoolError::NonStandardOpReturn)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_remove_for_block_empty_pool() {
        let (_cs, mp, dir) = make_test_env();

        // Verify remove_for_block on an empty pool is a no-op and doesn't panic
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        mp.remove_for_block(&genesis, 0);

        let info = mp.info();
        assert_eq!(info.size, 0);
        assert_eq!(info.bytes, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_for_block_conflict_emits_block_conflict_not_full_pool() {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness, transaction};

        let (_cs, mp, dir) = make_test_env();
        let (event_tx, mut event_rx) = tokio::sync::broadcast::channel::<MempoolEvent>(64);
        mp.set_event_sender(event_tx);

        // A mempool tx spending UTXO X. We bypass accept_transaction
        // validation and wire the state by hand — the scenario we need
        // is "tx is in the mempool, a conflicting block arrives" and
        // that state is awkward to reach through the public API.
        let contested = OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [7u8; 32],
            )),
            vout: 0,
        };
        let mempool_tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: contested,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let mempool_txid = mempool_tx.compute_txid();
        {
            let mut inner = mp.inner.write();
            inner.spends.insert(contested, mempool_txid);
            inner.entries.insert(
                mempool_txid,
                MempoolEntry {
                    entry_sequence: 0,
                    tx: mempool_tx,
                    fee: 500,
                    weight: 400,
                    fee_rate: 1_250,
                    time: 0,
                    height: 0,
                    fee_delta: 0,
                    sigop_cost: 0,
                    prev_scripthashes: Vec::new(),
                    source: TxSource::Rpc,
                    scope: QuarantineScope::acting(),
                    quarantine_rule: None,
                    prev_amounts: Vec::new(),
                    prev_scripts: Vec::new(),
                    sp_tweak: None,
                },
            );
        }

        // Build a block containing a different tx that spends the same
        // UTXO X — chain-induced conflict.
        let block_tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: contested,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(900),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        // Minimum-viable block: take regtest genesis and append our tx.
        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block.txdata.push(block_tx);

        mp.remove_for_block(&block, 123);

        // Consume events until we see the LeaveEvicted for mempool_txid.
        // The broadcast is synchronous in-process; a handful of recv
        // iterations is enough.
        let mut saw_block_conflict = false;
        for _ in 0..8 {
            match event_rx.try_recv() {
                Ok(MempoolEvent::LeaveEvicted { txid, reason, .. }) if txid == mempool_txid => {
                    assert_eq!(
                        reason,
                        EvictReason::BlockConflict,
                        "chain-induced removal must be BlockConflict, not {:?}",
                        reason
                    );
                    saw_block_conflict = true;
                    break;
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        assert!(
            saw_block_conflict,
            "expected a LeaveEvicted{{BlockConflict}} event for the conflicting mempool tx"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn getrawmempool_verbose_includes_ancestor_descendant_fields() {
        // Regression guard: the sat-tui mempool pane reads
        // `ancestorfees` / `ancestorsize` / `descendantcount` from
        // getrawmempool verbose to build its top-N table. If those
        // fields are ever dropped from the response, the TUI silently
        // displays an empty table on real nodes.
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::transaction;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};

        let mp = Mempool::new(1_000_000, 0);

        // Build a parent tx spending some synthetic prevout.
        let parent_tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([0x11; 32]),
                    ),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let parent_txid = parent_tx.compute_txid();

        // Build a child spending parent:0 — establishes an ancestor link
        // inside the mempool so the rollup stats exceed the self values.
        let child_tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(8_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let child_txid = child_tx.compute_txid();

        {
            let mut inner = mp.inner.write();
            for input in &parent_tx.input {
                inner.spends.insert(input.previous_output, parent_txid);
            }
            inner.entries.insert(
                parent_txid,
                MempoolEntry {
                    entry_sequence: 0,
                    tx: parent_tx,
                    fee: 1_000,
                    weight: 400,
                    fee_rate: 10_000,
                    time: 0,
                    height: 0,
                    fee_delta: 0,
                    sigop_cost: 0,
                    prev_scripthashes: Vec::new(),
                    source: TxSource::Rpc,
                    scope: QuarantineScope::acting(),
                    quarantine_rule: None,
                    prev_amounts: Vec::new(),
                    prev_scripts: Vec::new(),
                    sp_tweak: None,
                },
            );
            for input in &child_tx.input {
                inner.spends.insert(input.previous_output, child_txid);
            }
            inner.entries.insert(
                child_txid,
                MempoolEntry {
                    entry_sequence: 0,
                    tx: child_tx,
                    fee: 2_000,
                    weight: 400,
                    fee_rate: 20_000,
                    time: 0,
                    height: 0,
                    fee_delta: 0,
                    sigop_cost: 0,
                    prev_scripthashes: Vec::new(),
                    source: TxSource::Rpc,
                    scope: QuarantineScope::acting(),
                    quarantine_rule: None,
                    prev_amounts: Vec::new(),
                    prev_scripts: Vec::new(),
                    sp_tweak: None,
                },
            );
        }

        let resp = crate::rpc::rawtx::get_raw_mempool(&mp, true);
        let map = resp.as_object().expect("verbose response is a map");
        let parent_v = &map[&parent_txid.to_string()];
        let child_v = &map[&child_txid.to_string()];

        // Self-only: parent has no ancestors, child has parent as ancestor.
        assert_eq!(parent_v["ancestorcount"].as_u64(), Some(1));
        assert_eq!(child_v["ancestorcount"].as_u64(), Some(2));

        // Descendants: parent has the child, child has none.
        assert_eq!(parent_v["descendantcount"].as_u64(), Some(2));
        assert_eq!(child_v["descendantcount"].as_u64(), Some(1));

        // Fee rollups include the entry itself.
        assert_eq!(child_v["ancestorfees"].as_u64(), Some(1_000 + 2_000));
        assert_eq!(parent_v["descendantfees"].as_u64(), Some(1_000 + 2_000));

        // Sizes in vbytes (weight/4 ceil).
        assert_eq!(parent_v["ancestorsize"].as_u64(), Some(100));
        assert_eq!(child_v["ancestorsize"].as_u64(), Some(200));

        // Confirm the tui-critical shape: fields are u64 integers, not strings.
        assert!(parent_v["ancestorfees"].is_u64());
        assert!(parent_v["ancestorsize"].is_u64());
        assert!(parent_v["descendantcount"].is_u64());
    }

    #[test]
    fn mempool_entry_retains_prev_scripthashes() {
        // Admission must hash each spent prevout's scriptPubKey (input order)
        // onto the entry so the streaming matcher can prefix-match mempool
        // spends without re-resolving prevouts. Exercise the real admission
        // path via CPFP: a parent already in the pool supplies the child's
        // prevout script, so accept_transaction resolves it from the mempool.
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness, transaction};

        let (cs, mp, dir) = make_test_env();

        // A distinctive *standard* prevout script (P2WPKH) the child will spend
        // — admission enforces output standardness, so it can't be arbitrary.
        let prevout_spk = {
            let mut b = vec![0x00, 0x14];
            b.extend_from_slice(&[0xab; 20]);
            ScriptBuf::from(b)
        };
        let child_spk = {
            let mut b = vec![0x00, 0x14];
            b.extend_from_slice(&[0xcd; 20]);
            ScriptBuf::from(b)
        };
        let parent_tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_raw_hash(
                        bitcoin::hashes::sha256d::Hash::from_byte_array([9u8; 32]),
                    ),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: prevout_spk.clone(),
            }],
        };
        let parent_txid = parent_tx.compute_txid();

        // Seed the parent directly (bypass its own input resolution); the child
        // then goes through the public accept path, which is what we test.
        {
            let mut inner = mp.inner.write();
            inner.entries.insert(
                parent_txid,
                MempoolEntry {
                    entry_sequence: 0,
                    tx: parent_tx,
                    fee: 0,
                    weight: 400,
                    fee_rate: 0,
                    time: crate::time::now_secs(), // unexpired: acceptance runs expiry
                    height: 0,
                    fee_delta: 0,
                    sigop_cost: 0,
                    prev_scripthashes: Vec::new(),
                    source: TxSource::Rpc,
                    scope: QuarantineScope::acting(),
                    quarantine_rule: None,
                    prev_amounts: Vec::new(),
                    prev_scripts: Vec::new(),
                    sp_tweak: None,
                },
            );
        }

        let child_tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: child_spk,
            }],
        };
        let child_txid = child_tx.compute_txid();

        mp.accept_transaction(child_tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("child admits via CPFP");

        let entry = mp.get(&child_txid).expect("child in mempool");
        assert_eq!(
            entry.prev_scripthashes,
            vec![scripthash_of(&prevout_spk)],
            "entry retains the spent prevout's scripthash in input order"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mempool_entry_retains_prevout_meta_by_level() {
        // The amount/script vectors are gated by `streamprevoutmeta`: hash keeps
        // only the scripthash, amount adds the value, full adds the script.
        // scripthashes are retained at every level. Exercises the real admission
        // path via the same CPFP harness as the scripthash test.
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness, transaction};

        let prevout_spk = {
            let mut b = vec![0x00, 0x14];
            b.extend_from_slice(&[0xab; 20]);
            ScriptBuf::from(b)
        };
        const PREVOUT_VALUE: u64 = 10_000;

        for level in [
            PrevoutMetaLevel::Hash,
            PrevoutMetaLevel::Amount,
            PrevoutMetaLevel::Full,
        ] {
            let (cs, _mp, dir) = make_test_env();
            let mp = Mempool::with_config(MempoolConfig {
                max_size_bytes: 1_000_000,
                min_fee_rate: 0,
                prevout_meta: level,
                ..Default::default()
            });

            let parent_tx = Transaction {
                version: transaction::Version(2),
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint {
                        txid: bitcoin::Txid::from_raw_hash(
                            bitcoin::hashes::sha256d::Hash::from_byte_array([9u8; 32]),
                        ),
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(PREVOUT_VALUE),
                    script_pubkey: prevout_spk.clone(),
                }],
            };
            let parent_txid = parent_tx.compute_txid();
            {
                let mut inner = mp.inner.write();
                inner.entries.insert(
                    parent_txid,
                    MempoolEntry {
                        entry_sequence: 0,
                        tx: parent_tx,
                        fee: 0,
                        weight: 400,
                        fee_rate: 0,
                        time: crate::time::now_secs(), // unexpired: acceptance runs expiry
                        height: 0,
                        fee_delta: 0,
                        sigop_cost: 0,
                        prev_scripthashes: Vec::new(),
                        prev_amounts: Vec::new(),
                        prev_scripts: Vec::new(),
                        sp_tweak: None,
                        source: TxSource::P2p,
                        scope: QuarantineScope::acting(),
                        quarantine_rule: None,
                    },
                );
            }

            let child_tx = Transaction {
                version: transaction::Version(2),
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint {
                        txid: parent_txid,
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(9_000),
                    script_pubkey: prevout_spk.clone(),
                }],
            };
            let child_txid = child_tx.compute_txid();
            mp.accept_transaction(child_tx, &cs, &NoopVerifier, TxSource::P2p, false)
                .expect("child admits via CPFP");
            let entry = mp.get(&child_txid).expect("child in mempool");

            // Scripthash is always retained.
            assert_eq!(
                entry.prev_scripthashes,
                vec![scripthash_of(&prevout_spk)],
                "{level:?}: scripthash always retained"
            );
            // Amounts: present iff amount/full.
            if level.retains_amount() {
                assert_eq!(
                    entry.prev_amounts,
                    vec![PREVOUT_VALUE],
                    "{level:?}: prevout value retained"
                );
            } else {
                assert!(entry.prev_amounts.is_empty(), "{level:?}: no amounts");
            }
            // Scripts: present iff full.
            if level.retains_script() {
                assert_eq!(
                    entry.prev_scripts,
                    vec![prevout_spk.clone()],
                    "{level:?}: full prevout script retained"
                );
            } else {
                assert!(entry.prev_scripts.is_empty(), "{level:?}: no scripts");
            }

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn mempool_sp_gate_caches_tweak_not_scripts() {
        // D7 (revised): while the shared silent-payment gate is hot, admission
        // computes and caches the BIP 352 tweak on the entry (`sp_tweak`) rather
        // than retaining the full prevout scripts. At the `Hash` tier no scripts
        // are ever retained now (gate hot or cold); the cached tweak is
        // byte-identical to a fresh `compute_tweak` over the same tx + prevout
        // script, and `None` when the gate is cold. Same CPFP admission harness
        // as `mempool_entry_retains_prevout_meta_by_level`, but with an
        // SP-eligible child: a taproot key-path spend into a taproot output.
        // The `mempool_tweaks` firehose gate alone caches the tweak too.
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness, transaction};

        // A real P2TR scriptPubKey (0x51 0x20 <x-only>) so the input contributes
        // a liftable pubkey and the output is a taproot sink.
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x0a; 32]).unwrap();
        let (xonly, _) = sk.x_only_public_key(&secp);
        let p2tr_spk = {
            let mut b = vec![0x51, 0x20];
            b.extend_from_slice(&xonly.serialize());
            ScriptBuf::from(b)
        };
        const PREVOUT_VALUE: u64 = 10_000;

        // (silent-payment gate hot, `mempool_tweaks` gate hot)
        for (sp_hot, tweaks_hot) in [(false, false), (true, false), (false, true)] {
            let hot = sp_hot || tweaks_hot;
            let (cs, _mp, dir) = make_test_env();
            let mp = Mempool::with_config(MempoolConfig {
                max_size_bytes: 1_000_000,
                min_fee_rate: 0,
                prevout_meta: PrevoutMetaLevel::Hash, // no scripts on its own
                ..Default::default()
            });
            if sp_hot {
                let gate = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(1));
                mp.set_sp_gate(gate);
            }
            if tweaks_hot {
                let gate = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(1));
                mp.set_mempool_tweaks_gate(gate);
            }

            let parent_tx = Transaction {
                version: transaction::Version(2),
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint {
                        txid: bitcoin::Txid::from_raw_hash(
                            bitcoin::hashes::sha256d::Hash::from_byte_array([0x7a; 32]),
                        ),
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(PREVOUT_VALUE),
                    script_pubkey: p2tr_spk.clone(),
                }],
            };
            let parent_txid = parent_tx.compute_txid();
            {
                let mut inner = mp.inner.write();
                inner.entries.insert(
                    parent_txid,
                    MempoolEntry {
                        entry_sequence: 0,
                        tx: parent_tx,
                        fee: 0,
                        weight: 400,
                        fee_rate: 0,
                        time: crate::time::now_secs(), // unexpired: acceptance runs expiry
                        height: 0,
                        fee_delta: 0,
                        sigop_cost: 0,
                        prev_scripthashes: Vec::new(),
                        prev_amounts: Vec::new(),
                        prev_scripts: Vec::new(),
                        sp_tweak: None,
                        source: TxSource::P2p,
                        scope: QuarantineScope::acting(),
                        quarantine_rule: None,
                    },
                );
            }

            // Key-path spend: a single (dummy) witness element makes the input a
            // key-path taproot spend, so it contributes the prevout's x-only key.
            let child_tx = Transaction {
                version: transaction::Version(2),
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint {
                        txid: parent_txid,
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: {
                        let mut w = Witness::new();
                        w.push(vec![0u8; 64]);
                        w
                    },
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(9_000),
                    script_pubkey: p2tr_spk.clone(),
                }],
            };
            let child_txid = child_tx.compute_txid();
            let expected = compute_tweak(&child_tx, std::slice::from_ref(&p2tr_spk))
                .expect("eligible child yields a tweak");
            mp.accept_transaction(child_tx, &cs, &NoopVerifier, TxSource::P2p, false)
                .expect("child admits via CPFP");
            let entry = mp.get(&child_txid).expect("child in mempool");

            // Scripts are never retained at the Hash tier now, regardless of gate.
            assert!(
                entry.prev_scripts.is_empty(),
                "SP gate no longer forces prevout-script retention",
            );
            if hot {
                assert_eq!(
                    entry.sp_tweak.as_ref(),
                    Some(&expected),
                    "gate hot ⇒ tweak cached, byte-identical to compute_tweak",
                );
            } else {
                assert!(entry.sp_tweak.is_none(), "gate cold ⇒ no tweak computed");
            }
            // Scripthash retention is unchanged by the gate.
            assert_eq!(entry.prev_scripthashes, vec![scripthash_of(&p2tr_spk)]);

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    fn dummy_txid(byte: u8) -> Txid {
        use bitcoin::hashes::Hash;
        Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array([byte; 32]))
    }

    #[test]
    fn unbroadcast_mark_witness_threshold_and_count() {
        let mp = Mempool::new(1_000_000, 0);
        let txid = dummy_txid(1);

        // Marking a tx not in the mempool is a no-op.
        mp.mark_unbroadcast(txid);
        assert!(!mp.is_unbroadcast(&txid));
        assert_eq!(mp.unbroadcast_count(), 0);

        mp.insert_unbroadcast_for_test(txid, 0);
        assert!(mp.is_unbroadcast(&txid));
        assert_eq!(mp.unbroadcast_count(), 1);
        assert_eq!(mp.unbroadcast_txids(), vec![txid]);

        // Witnesses key on IP: the same host twice is one distinct witness,
        // no matter how many times it reconnects.
        let ip7: std::net::IpAddr = "10.0.0.7".parse().unwrap();
        let ip8: std::net::IpAddr = "10.0.0.8".parse().unwrap();
        let ip9: std::net::IpAddr = "10.0.0.9".parse().unwrap();
        assert!(!mp.record_broadcast_witness(&txid, ip7, 2));
        assert!(!mp.record_broadcast_witness(&txid, ip7, 2));
        assert!(
            mp.is_unbroadcast(&txid),
            "one distinct witness < threshold 2"
        );
        assert!(mp.has_unbroadcast());

        // A second distinct host crosses the threshold → dropped.
        assert!(mp.record_broadcast_witness(&txid, ip8, 2));
        assert!(!mp.is_unbroadcast(&txid));
        assert_eq!(mp.unbroadcast_count(), 0);
        assert!(!mp.has_unbroadcast(), "lock-free mirror tracks the map");

        // Recording against an unknown/cleared txid is false, not a panic.
        assert!(!mp.record_broadcast_witness(&txid, ip9, 1));
    }

    #[test]
    fn unbroadcast_pruned_when_tx_leaves_mempool() {
        let mp = Mempool::new(1_000_000, 0);
        let txid = dummy_txid(2);
        mp.insert_unbroadcast_for_test(txid, 0);
        assert_eq!(mp.unbroadcast_count(), 1);

        // Simulate the tx being mined/evicted: it leaves `entries`.
        mp.inner.write().entries.remove(&txid);

        // The unbroadcast view self-prunes against live entries.
        assert_eq!(mp.unbroadcast_count(), 0);
        assert!(mp.unbroadcast_txids().is_empty());
        assert!(!mp.is_unbroadcast(&txid));
        assert_eq!(mp.info().unbroadcast, 0);
    }

    // --- PR 4b: quarantine-class mechanics (engine not yet wired) ---

    const RELAY_TEMPLATE: QuarantineScope = QuarantineScope {
        relay: true,
        template: true,
    };

    #[test]
    fn per_class_byte_accounting_tracks_both_classes() {
        let mp = Mempool::new(1_000_000, 0);
        let a1 = mp.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        let _a2 = mp.insert_scoped_for_test(2, 100, QuarantineScope::acting());
        let q1 = mp.insert_scoped_for_test(3, 100, RELAY_TEMPLATE);

        let total = mp.inner.read().total_bytes;
        let qbytes = mp.quarantine_bytes();
        assert!(qbytes > 0, "quarantine bytes should be nonzero");
        assert_eq!(
            mp.acting_bytes() + qbytes,
            total,
            "acting + quarantine must equal the physical pool size"
        );
        // Two acting entries vs one quarantined ⇒ acting bytes ≈ 2× quarantine.
        assert!(mp.acting_bytes() > qbytes);

        // Removing the quarantine entry zeroes the quarantine class only.
        {
            let mut inner = mp.inner.write();
            let e = inner.entries.remove(&q1).unwrap();
            let sz = bitcoin::consensus::serialize(&e.tx).len();
            inner.account_remove(e.scope, sz);
        }
        assert_eq!(mp.quarantine_bytes(), 0);
        assert!(mp.acting_bytes() > 0);
        assert!(mp.inner.read().entries.contains_key(&a1));
    }

    #[test]
    fn acting_eviction_never_touches_quarantine_class() {
        // The 4b safety invariant: filling/evicting the acting class must leave
        // held transactions alone, even when they are the cheapest in the pool.
        let mp = Mempool::new(1_000_000, 0);
        let cheap_q = mp.insert_scoped_for_test(1, 1, RELAY_TEMPLATE); // lowest fee overall
        let a_lo = mp.insert_scoped_for_test(2, 10, QuarantineScope::acting());
        let _a_hi = mp.insert_scoped_for_test(3, 1000, QuarantineScope::acting());

        let evicted = {
            let mut inner = mp.inner.write();
            // Free a large amount from the ACTING class.
            Mempool::evict_lowest_fee_entries(&mut inner, 10_000_000, false, 0)
                .into_iter()
                .map(|(t, _)| t)
                .collect::<Vec<_>>()
        };
        assert!(
            evicted.contains(&a_lo),
            "cheapest acting entry must be evicted"
        );
        assert!(
            !evicted.contains(&cheap_q),
            "a quarantined entry must NOT be evicted by acting-class pressure"
        );
        assert!(mp.inner.read().entries.contains_key(&cheap_q));
        assert!(mp.quarantine_bytes() > 0);
    }

    #[test]
    fn quarantine_eviction_only_evicts_held_lowest_fee_first() {
        let mp = Mempool::new(1_000_000, 0);
        let q_lo = mp.insert_scoped_for_test(1, 5, RELAY_TEMPLATE);
        let q_hi = mp.insert_scoped_for_test(2, 5000, RELAY_TEMPLATE);
        let acting = mp.insert_scoped_for_test(3, 1, QuarantineScope::acting()); // cheapest overall

        // Free just enough to drop one held entry — the cheapest held one.
        let one_entry =
            bitcoin::consensus::serialize(&mp.inner.read().entries.get(&q_lo).unwrap().tx).len();
        let evicted = {
            let mut inner = mp.inner.write();
            Mempool::evict_lowest_fee_entries(&mut inner, one_entry, true, 0)
                .into_iter()
                .map(|(t, _)| t)
                .collect::<Vec<_>>()
        };
        assert!(evicted.contains(&q_lo), "cheapest held entry evicted first");
        assert!(!evicted.contains(&q_hi), "higher-fee held entry retained");
        assert!(
            !evicted.contains(&acting),
            "acting entry untouched by quarantine-class eviction"
        );
        assert_eq!(mp.acting_bytes(), {
            let inner = mp.inner.read();
            bitcoin::consensus::serialize(&inner.entries.get(&acting).unwrap().tx).len()
        });
    }

    #[test]
    fn acting_eviction_counts_only_same_class_bytes_toward_goal() {
        // A quarantined child of an evicted acting parent must be removed for
        // graph integrity (its input vanishes with the parent) — but its bytes
        // belong to the quarantine class, so they must NOT count toward the
        // acting class's eviction goal. Otherwise eviction stops early and leaves
        // the acting class over budget.
        use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
        let mp = Mempool::new(1_000_000, 0);

        let insert =
            |inputs: Vec<OutPoint>, nonce: u64, fee_rate: u64, scope: QuarantineScope| -> Txid {
                let tx = Transaction {
                    version: bitcoin::transaction::Version(2),
                    lock_time: bitcoin::absolute::LockTime::ZERO,
                    input: inputs
                        .into_iter()
                        .map(|o| TxIn {
                            previous_output: o,
                            script_sig: ScriptBuf::new(),
                            sequence: Sequence::MAX,
                            witness: Witness::new(),
                        })
                        .collect(),
                    output: vec![TxOut {
                        value: Amount::from_sat(nonce),
                        script_pubkey: ScriptBuf::new(),
                    }],
                };
                let txid = tx.compute_txid();
                let tx_size = bitcoin::consensus::serialize(&tx).len();
                let mut inner = mp.inner.write();
                // Index the spends as every admission does: eviction finds a
                // descendant through them.
                for i in &tx.input {
                    inner.spends.insert(i.previous_output, txid);
                }
                inner.entries.insert(
                    txid,
                    MempoolEntry {
                        entry_sequence: 0,
                        tx,
                        fee: 0,
                        weight: 4,
                        fee_rate,
                        time: 0,
                        height: 0,
                        fee_delta: 0,
                        sigop_cost: 0,
                        prev_scripthashes: Vec::new(),
                        prev_amounts: Vec::new(),
                        prev_scripts: Vec::new(),
                        sp_tweak: None,
                        source: TxSource::Rpc,
                        scope,
                        quarantine_rule: None,
                    },
                );
                inner.account_insert(scope, tx_size);
                txid
            };

        // Acting parent P (cheapest), a quarantined child C spending P, and a
        // second acting entry that also has to go to meet the goal.
        let p = insert(vec![], 1, 1, QuarantineScope::acting());
        let c = insert(vec![OutPoint { txid: p, vout: 0 }], 2, 1, RELAY_TEMPLATE);
        let a_other = insert(vec![], 3, 2, QuarantineScope::acting());

        let p_size = {
            let inner = mp.inner.read();
            bitcoin::consensus::serialize(&inner.entries.get(&p).unwrap().tx).len()
        };

        // Just one byte past the parent alone: only by *excluding* C's bytes from
        // the acting goal does eviction continue on to `a_other`.
        let evicted = {
            let mut inner = mp.inner.write();
            Mempool::evict_lowest_fee_entries(&mut inner, p_size + 1, false, 0)
                .into_iter()
                .map(|(t, _)| t)
                .collect::<Vec<_>>()
        };

        assert!(evicted.contains(&p), "acting parent evicted");
        assert!(
            evicted.contains(&c),
            "quarantined child removed for graph integrity (its parent is gone)"
        );
        assert!(
            evicted.contains(&a_other),
            "cross-class child bytes must not satisfy the acting goal — the second \
             acting entry must still be evicted"
        );
    }

    // ───────────────────────── PR 4c: the eval point ─────────────────────────
    //
    // These exercise the policy engine wired into `accept_transaction`: the I8
    // no-op, quarantine placement, the deferred-standardness matrix (§6.2/§7),
    // and infectious-descendant propagation (§3/§7). They fund confirmed UTXOs
    // directly in the backing store (the `CoinCache` reads through on miss) so a
    // transaction can pass input resolution and reach the eval point.

    use crate::storage::Store as _;
    use crate::storage::coinview::Coin;

    /// Build a test env with a set of confirmed (non-coinbase) UTXOs pre-funded
    /// in the backing store. `dust_relay_fee` is on (3000) so the dust
    /// standardness check is live for the deferred-standardness tests.
    fn make_funded_env(coins: &[(OutPoint, Coin)]) -> (ChainState, Mempool, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "satd-evalpoint-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let blocks_dir = dir.join("blocks");
        let store = Box::new(InMemoryStore::new());
        if !coins.is_empty() {
            let mut batch = crate::storage::StoreBatch::default();
            for (op, c) in coins {
                batch.coin_puts.push((*op, c.clone()));
            }
            store.write_batch(batch).unwrap();
        }
        let flat_files = FlatFileManager::new(&blocks_dir).unwrap();
        let cs = ChainState::new(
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
        .unwrap();
        let mp = Mempool::with_config(MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 0,
            dust_relay_fee: 3_000,
            ..Default::default()
        });
        (cs, mp, dir)
    }

    fn outpoint(tag: u8) -> OutPoint {
        use bitcoin::hashes::Hash;
        OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [tag; 32],
            )),
            vout: 0,
        }
    }

    fn coin(amount: u64) -> Coin {
        // Standard P2WPKH so the prevout classifies cleanly; non-coinbase so
        // maturity never blocks the spend.
        Coin {
            amount,
            script_pubkey: p2wpkh_spk(0x11),
            height: 1,
            coinbase: false,
            txseq: node_index::TXSEQ_UNKNOWN,
        }
    }

    fn p2wpkh_spk(tag: u8) -> bitcoin::ScriptBuf {
        let mut v = vec![0x00, 0x14];
        v.extend_from_slice(&[tag; 20]);
        bitcoin::ScriptBuf::from_bytes(v)
    }

    /// 1-in / 1-out spend of `prev`, paying `out_value` to a P2WPKH output.
    fn spend(prev: OutPoint, out_value: u64, out_tag: u8) -> Transaction {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness, transaction};
        Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: prev,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(out_value),
                script_pubkey: p2wpkh_spk(out_tag),
            }],
        }
    }

    /// A zero-fee spend of `prev` (worth `input_value`) carrying **two** dust
    /// outputs.
    ///
    /// One dust output is standard — Core's `MAX_DUST_OUTPUTS_PER_TX` is 1, so
    /// that an ephemeral-dust parent stays relayable — so a fixture that needs
    /// a genuine standardness failure has to carry two. Zero fee keeps
    /// `PreCheckEphemeralTx` out of the way, leaving the standardness rule as
    /// the only thing that can reject it.
    fn two_dust_spend(prev: OutPoint, input_value: u64) -> Transaction {
        tx_from(&[prev], &[(1, 0x22), (1, 0x23), (input_value - 2, 0x24)])
    }

    fn set_ruleset(mp: &Mempool, src: &str) {
        let rs = satd_policy::parse_ruleset(src).expect("test ruleset must compile");
        mp.set_policy(std::sync::Arc::new(rs));
    }

    fn write_policy(tag: &str, src: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "satd-danger-{tag}-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.policy");
        std::fs::write(&path, src).unwrap();
        (dir, path)
    }

    const CSV_RULE: &str = "version 1\nquarantine csv when any inputs (in.leaf_script.count_op(OP_CHECKSEQUENCEVERIFY) > 0)\n";

    #[test]
    fn danger_gate_refuses_relay_withholding_rule_unless_allowed() {
        let (dir, path) = write_policy("refuse", CSV_RULE);

        // Strict (default): the relay-withholding enforcement rule is refused.
        let mp = Mempool::with_config(MempoolConfig::default());
        let err = mp.load_policy_file(&path).unwrap_err();
        assert!(err.contains("refusing"), "{err}");
        assert!(!mp.has_policy(), "nothing loaded on refusal");

        // allowdangerousfilters: loads with a warning.
        let mp2 = Mempool::with_config(MempoolConfig {
            allow_dangerous_filters: true,
            ..Default::default()
        });
        mp2.load_policy_file(&path)
            .expect("loads with allowdangerousfilters");
        assert!(mp2.has_policy());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn danger_gate_allows_template_only_match() {
        // The same enforcement matcher scoped `on template` still relays, so it
        // is not gated even in strict mode.
        let (dir, path) = write_policy(
            "tmpl",
            "version 1\nquarantine csv on template when any inputs (in.leaf_script.count_op(OP_CHECKSEQUENCEVERIFY) > 0)\n",
        );
        let mp = Mempool::with_config(MempoolConfig::default());
        mp.load_policy_file(&path)
            .expect("template-only enforcement match must not be gated");
        assert!(mp.has_policy());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn danger_gate_reload_keeps_last_good() {
        // A safe ruleset loads; a dangerous reload is refused and the safe one
        // stays installed (I7 last-good).
        let (dir, safe) = write_policy(
            "safe",
            "version 1\nquarantine cheap when tx.fee_rate < 1000\n",
        );
        let danger = dir.join("danger.policy");
        std::fs::write(&danger, CSV_RULE).unwrap();

        let mp = Mempool::with_config(MempoolConfig::default());
        mp.load_policy_file(&safe).expect("safe loads");
        let before = mp.policy_snapshot().map(|rs| rs.rules()[0].name.clone());

        let err = match mp.reload_policy_file(&danger) {
            Err(e) => e,
            Ok(_) => panic!("dangerous reload must be refused"),
        };
        assert!(err.contains("refusing"), "{err}");
        let after = mp.policy_snapshot().map(|rs| rs.rules()[0].name.clone());
        assert_eq!(before, after, "dangerous reload must keep last-good");
        assert_eq!(before.as_deref(), Some("cheap"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recheck_flags_loaded_policy_when_flag_tightened() {
        // Review round 1 (PR 410): tightening allowdangerousfilters true→false
        // with an unchanged dangerous policy loaded must be detected so the SIGHUP
        // handler can eject it — the sha-dedup would otherwise skip the gate.
        let (dir, path) = write_policy("recheck", CSV_RULE);

        // Loaded with the flag on: passes recheck.
        let mp = Mempool::with_config(MempoolConfig {
            allow_dangerous_filters: true,
            ..Default::default()
        });
        mp.load_policy_file(&path).expect("loads with flag on");
        assert!(mp.has_policy());
        assert!(
            mp.recheck_loaded_danger_gate().is_ok(),
            "allowed ⇒ recheck passes"
        );

        // Tighten the flag (as the live! reload does) WITHOUT touching the file:
        // recheck must now flag the still-loaded relay-withholding rule.
        mp.reload_policy(MempoolConfig::default());
        let err = mp
            .recheck_loaded_danger_gate()
            .expect_err("tightened flag ⇒ loaded dangerous policy is now disallowed");
        assert!(err.contains("withhold relay"), "{err}");

        // A safe policy never trips the recheck regardless of the flag.
        let (sdir, safe) = write_policy(
            "recheck-safe",
            "version 1\nquarantine cheap when tx.fee_rate < 1000\n",
        );
        let mp2 = Mempool::with_config(MempoolConfig::default());
        mp2.load_policy_file(&safe).expect("safe loads");
        assert!(mp2.recheck_loaded_danger_gate().is_ok());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&sdir);
    }

    #[test]
    fn tightened_flag_ejects_live_dangerous_policy_and_promotes() {
        // Deep-review (PR 410): exercise the FULL fail-safe eject sequence the
        // SIGHUP handler runs in `apply_policyfile_reload` — recheck → clear →
        // reapply → promote — not just `recheck_loaded_danger_gate` in isolation.
        // A `tx.version == 2` rule is relay-withholding (every danger probe is
        // version 2) AND matches a plain test spend, so it both trips the gate
        // and actually quarantines a transaction we can watch get promoted.
        let op = outpoint(0xb7);
        let (cs, _discard, dir) = make_funded_env(&[(op, coin(100_000))]);
        let cfg = MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 0,
            dust_relay_fee: 3_000,
            allow_dangerous_filters: true,
            ..Default::default()
        };
        let mp = Mempool::with_config(cfg.clone());

        let (pdir, path) = write_policy(
            "eject",
            "version 1\nquarantine catch when tx.version == 2\n",
        );
        mp.load_policy_file(&path)
            .expect("dangerous policy loads with the flag on");
        assert!(mp.has_policy());

        // A matching tx is admitted into the quarantine (relay-withheld) class.
        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted into quarantine");
        assert!(
            mp.inner
                .read()
                .entries
                .get(&txid)
                .unwrap()
                .scope
                .is_quarantined(),
            "tx is held under the dangerous policy"
        );

        // Tighten the flag (as the live! reload does) with the file unchanged.
        mp.reload_policy(MempoolConfig {
            allow_dangerous_filters: false,
            ..cfg
        });

        // The unified post-reload recheck flags the now-disallowed live policy …
        let err = mp
            .recheck_loaded_danger_gate()
            .expect_err("tightened flag ⇒ live dangerous policy is disallowed");
        assert!(err.contains("withhold relay"), "{err}");

        // … and the eject sequence drops the engine and promotes the held tx.
        mp.clear_policy();
        let t = mp.reapply_policy(&cs);
        assert!(!mp.has_policy(), "dangerous policy ejected");
        assert!(
            t.promoted.contains(&txid),
            "held tx promoted to acting on eject: {:?}",
            t.promoted
        );
        assert!(
            mp.inner
                .read()
                .entries
                .get(&txid)
                .unwrap()
                .scope
                .is_acting(),
            "tx is acting after the eject"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&pdir);
    }

    #[test]
    fn no_policy_is_byte_identical_to_engine_compiled_out() {
        // I8: with no ruleset (and with an *empty* ruleset, which the hot path
        // treats identically), a tx is admitted to the acting class and the
        // quarantine class stays empty.
        let op = outpoint(0xa1);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        assert!(!mp.has_policy());

        // Empty ruleset ⇒ still "no policy" for the hot path.
        set_ruleset(&mp, "version 1");
        assert!(!mp.has_policy(), "an empty ruleset is inert (I8)");

        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("admitted");
        let inner = mp.inner.read();
        assert!(inner.entries.get(&txid).unwrap().scope.is_acting());
        assert_eq!(inner.quarantine_bytes, 0);
        drop(inner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_rule_places_entry_in_quarantine_class() {
        let op = outpoint(0xa2);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        // Match every version-2 transaction → full-scope quarantine (default).
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        assert!(mp.has_policy());

        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted into quarantine");
        let inner = mp.inner.read();
        let entry = inner.entries.get(&txid).unwrap();
        assert!(entry.scope.is_quarantined(), "held in quarantine class");
        assert!(
            entry.scope.relay && entry.scope.template,
            "default full scope"
        );
        assert!(inner.quarantine_bytes > 0);
        // The held entry must NOT count against the acting class.
        assert_eq!(inner.acting_bytes(), 0);
        drop(inner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deferred_standardness_allow_match_admits_to_acting() {
        // Two dust outputs are nonstandard, but an `allow` matching the
        // submission forgives it (§6.2) → admitted to the acting class.
        let op = outpoint(0xa3);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nallow mine when tx.source == rpc");

        let tx = two_dust_spend(op, 100_000);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("allow forgives the dust nonstandardness");
        let inner = mp.inner.read();
        assert!(inner.entries.get(&txid).unwrap().scope.is_acting());
        assert_eq!(inner.quarantine_bytes, 0);
        drop(inner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deferred_standardness_pass_lets_rejection_stand() {
        // Dust + a ruleset that *has* an allow rule (so deferral happens) but the
        // allow doesn't match this submission and nothing quarantines ⇒ Pass ⇒
        // the baseline dust rejection stands.
        let op = outpoint(0xa4);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nallow mine when tx.source == mcp");

        let tx = two_dust_spend(op, 100_000);
        let err = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        assert!(matches!(err, MempoolError::Dust), "got {err:?}");
        assert_eq!(mp.quarantine_bytes(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deferred_standardness_quarantine_is_not_a_dumping_ground() {
        // Dust + an allow rule (deferral on) + a quarantine rule that matches:
        // the deferred baseline rejection still stands — a nonstandard tx is
        // rejected, NOT quarantined (§6.2).
        let op = outpoint(0xa5);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(
            &mp,
            "version 1\nallow mine when tx.source == mcp\nquarantine catch when tx.version == 2",
        );

        // Version 2, so it would match the quarantine rule.
        let tx = two_dust_spend(op, 100_000);
        let err = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        assert!(matches!(err, MempoolError::Dust), "got {err:?}");
        assert_eq!(
            mp.quarantine_bytes(),
            0,
            "nonstandard tx must not land in quarantine"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_accept_agrees_with_admission_under_allow_rule() {
        // #999: `testmempoolaccept` answers "would `sendrawtransaction`
        // accept this?", so under an `allow` rule that forgives a
        // standardness failure the two must agree. The same two-dust
        // transaction goes through both, on one mempool.
        let op = outpoint(0xa6);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nallow mine when tx.source == rpc");

        let tx = two_dust_spend(op, 100_000);
        let (tested, _, _) = mp
            .test_accept(&tx, &cs, &NoopVerifier)
            .expect("test_accept must forgive what the allow rule forgives on admission");
        let admitted = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("allow forgives the dust nonstandardness");
        assert_eq!(tested, admitted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_accept_refuses_nonstandard_the_allow_rule_does_not_forgive() {
        // The must-still-refuse side of #999, and the same answer from both
        // paths each time: with no policy, and with an `allow` rule that
        // does not match (deferral on, verdict `Pass`), the dust refusal
        // stands.
        let op = outpoint(0xa7);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        let tx = two_dust_spend(op, 100_000);

        for rules in [None, Some("version 1\nallow mine when tx.source == mcp")] {
            match rules {
                Some(r) => set_ruleset(&mp, r),
                None => mp.clear_policy(),
            }
            let tested = mp.test_accept(&tx, &cs, &NoopVerifier).unwrap_err();
            assert!(
                matches!(tested, MempoolError::Dust),
                "{rules:?}: test_accept got {tested:?}"
            );
            let admitted = mp
                .accept_transaction(tx.clone(), &cs, &NoopVerifier, TxSource::Rpc, false)
                .unwrap_err();
            assert!(
                matches!(admitted, MempoolError::Dust),
                "{rules:?}: admission got {admitted:?}"
            );
        }

        // A matching quarantine rule does not forgive it either: the
        // quarantine class is not a dumping ground (§6.2).
        set_ruleset(
            &mp,
            "version 1\nallow mine when tx.source == mcp\nquarantine catch when tx.version == 2",
        );
        let tested = mp.test_accept(&tx, &cs, &NoopVerifier).unwrap_err();
        assert!(
            matches!(tested, MempoolError::Dust),
            "quarantine: test_accept got {tested:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_accept_agrees_with_admission_on_oversize_under_acceptnonstdtxn() {
        // `-acceptnonstdtxn` lifts `tx-size` on admission (it lives in
        // `check_standardness`), so `testmempoolaccept` must lift it too:
        // with no policy, and with an `allow` rule that does not match.
        use bitcoin::{Amount, ScriptBuf, TxOut};
        for (tag, rules) in [
            (0xa8u8, None),
            (0xa9, Some("version 1\nallow mine when tx.source == mcp")),
        ] {
            let op = outpoint(tag);
            let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
            mp.config.write().accept_non_std_txn = true;
            if let Some(r) = rules {
                set_ruleset(&mp, r);
            }
            let mut tx = spend(op, 99_000, 0x22);
            let mut data = vec![0x6a, 0x4e];
            data.extend_from_slice(&(100_300u32).to_le_bytes());
            data.extend(std::iter::repeat_n(0u8, 100_300));
            tx.output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(data),
            });
            // Over the standard weight, under the 101 kvB cluster limit.
            let w = tx.weight().to_wu() as usize;
            assert!(
                w > MAX_STANDARD_TX_WEIGHT && w < 404_000,
                "fixture: oversize, weight {w}"
            );

            let tested = mp.test_accept(&tx, &cs, &NoopVerifier);
            let admitted = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
            assert!(tested.is_ok(), "{rules:?}: test_accept got {tested:?}");
            assert!(admitted.is_ok(), "{rules:?}: admission got {admitted:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn test_accept_refuses_an_oversize_tx_as_tx_size_before_its_fee() {
        // Without `-acceptnonstdtxn` and with no `allow` rule, `tx-size`
        // refuses at once, ahead of a relay fee the transaction also fails,
        // as Core's `IsStandardTx` runs in `PreChecks` before the fees. A
        // transaction of exactly the standard weight is standard.
        use bitcoin::{Amount, ScriptBuf, TxOut};
        let with_data = |mut tx: Transaction, len: usize| {
            let mut data = vec![0x6a, 0x4e];
            data.extend_from_slice(&(len as u32).to_le_bytes());
            data.extend(std::iter::repeat_n(0u8, len));
            tx.output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(data),
            });
            tx
        };

        let op = outpoint(0xab);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        mp.config.write().min_fee_rate = 1_000;
        let over = with_data(spend(op, 99_000, 0x22), 99_900);
        assert_eq!(
            over.weight().to_wu(),
            MAX_STANDARD_TX_WEIGHT as u64 + 4,
            "fixture"
        );
        let r = mp.test_accept(&over, &cs, &NoopVerifier);
        assert!(
            matches!(r, Err(MempoolError::Validation(ref e)) if e == "tx-size"),
            "{r:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        let at = with_data(spend(op, 99_000, 0x22), 99_899);
        assert_eq!(
            at.weight().to_wu(),
            MAX_STANDARD_TX_WEIGHT as u64,
            "fixture"
        );
        mp.test_accept(&at, &cs, &NoopVerifier)
            .expect("the standard weight itself is standard");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_allow_rules_rejects_nonstandard_early() {
        // A single dust output is standard (Core's MAX_DUST_OUTPUTS_PER_TX),
        // so nothing is deferred here at all and input resolution is the first
        // thing that can fail.
        let (cs, mp, dir) = make_funded_env(&[]); // no coins funded
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");

        let tx = spend(outpoint(0xde), 1, 0x22); // one dust output, unfunded input
        let err = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .unwrap_err();
        assert!(
            matches!(err, MempoolError::MissingInputs),
            "an unfunded input surfaces before any fee-dependent rule: got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantine_is_infectious_to_descendants() {
        // A child that matches no rule still inherits its quarantined parent's
        // scope (§3/§7): announcing a child whose parent we withhold would be
        // incoherent.
        let op = outpoint(0xa6);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        // Match only the parent: its 90k output trips the threshold; the child's
        // 50k output does not.
        set_ruleset(
            &mp,
            "version 1\nquarantine big when any output (out.value > 80000)",
        );

        let parent = spend(op, 90_000, 0x22);
        let parent_txid = parent.compute_txid();
        mp.accept_transaction(parent, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("parent admitted (quarantined)");
        assert!(
            mp.inner
                .read()
                .entries
                .get(&parent_txid)
                .unwrap()
                .scope
                .is_quarantined(),
            "parent is quarantined"
        );

        // Child spends the parent's output; it matches no rule on its own.
        let child = spend(
            OutPoint {
                txid: parent_txid,
                vout: 0,
            },
            50_000,
            0x33,
        );
        let child_txid = child.compute_txid();
        mp.accept_transaction(child, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("child admitted");
        let inner = mp.inner.read();
        let child_entry = inner.entries.get(&child_txid).unwrap();
        assert!(
            child_entry.scope.is_quarantined(),
            "child inherits the parent's quarantine scope"
        );
        assert!(
            child_entry.scope.relay && child_entry.scope.template,
            "inherited the parent's full scope"
        );
        drop(inner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ───────────────────── PR 4d: local-submission refusal + events ──────────

    #[test]
    fn local_relay_quarantine_is_refused_with_rule_named() {
        // A local (RPC) submission drawing a relay-scoped quarantine verdict is
        // refused (§6.1), naming the rule, and is NOT placed.
        let op = outpoint(0xb1);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");

        let tx = spend(op, 99_000, 0x22);
        let err = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        match &err {
            MempoolError::Quarantined(rule) => assert_eq!(rule, "catch"),
            other => panic!("expected Quarantined, got {other:?}"),
        }
        // Refused ⇒ never placed.
        assert_eq!(mp.quarantine_bytes(), 0);
        assert_eq!(mp.info().size, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn allowquarantined_override_admits_local_into_quarantine() {
        let op = outpoint(0xb2);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");

        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, true)
            .expect("override admits into quarantine");
        let inner = mp.inner.read();
        assert!(inner.entries.get(&txid).unwrap().scope.is_quarantined());
        assert!(inner.quarantine_bytes > 0);
        drop(inner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn template_only_quarantine_is_not_refused() {
        // `on template` withholds only from block building — the tx still relays,
        // so a local submission succeeds (§6.1) and carries only the template bit.
        let op = outpoint(0xb3);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(
            &mp,
            "version 1\nquarantine no-mine on template when tx.version == 2",
        );

        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("template-only quarantine submits normally");
        let inner = mp.inner.read();
        let scope = inner.entries.get(&txid).unwrap().scope;
        assert!(scope.template && !scope.relay, "template-only scope");
        drop(inner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2p_relay_quarantine_is_never_refused() {
        // The refusal is local-only: a P2P-sourced tx quarantines as designed.
        let op = outpoint(0xb4);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");

        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("p2p quarantine is admitted, not refused");
        assert!(
            mp.inner
                .read()
                .entries
                .get(&txid)
                .unwrap()
                .scope
                .is_quarantined()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantined_admission_emits_quarantined_not_enter() {
        // §10: a quarantined admission emits no `Enter` on the default stream; it
        // emits `Quarantined` on the separate channel instead.
        let op = outpoint(0xb5);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");

        let (etx, mut erx) = broadcast::channel::<MempoolEvent>(16);
        let (qtx, mut qrx) = broadcast::channel::<QuarantineEvent>(16);
        mp.set_event_sender(etx);
        mp.set_quarantine_event_sender(qtx);

        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted to quarantine");

        // No default-stream Enter for a held tx.
        assert!(
            matches!(erx.try_recv(), Err(broadcast::error::TryRecvError::Empty)),
            "quarantined admission must emit no Enter on the default stream"
        );
        // Exactly one Quarantined event on the separate channel, naming the rule.
        match qrx.try_recv() {
            Ok(QuarantineEvent::Quarantined {
                txid: t,
                rule,
                relay,
                template,
                ..
            }) => {
                assert_eq!(t, txid);
                assert_eq!(rule, "catch");
                assert!(relay && template, "full default scope");
            }
            other => panic!("expected one Quarantined event, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spending_tx_acting_hides_quarantined_spender() {
        // §6.1: a quarantined spender must not surface on the single-output
        // Esplora `/outspend` path (`spending_tx_acting`), matching the batched
        // `/outspends` index and `getrawmempool`. The unfiltered `spending_tx`
        // (Electrum's conservative "is this UTXO consumed" guard) still sees it.
        let op = outpoint(0xc1);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");

        let tx = spend(op, 99_000, 0x22); // version 2 ⇒ quarantined
        mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted into quarantine");

        assert!(
            mp.spending_tx(&op).is_some(),
            "unfiltered accessor still reports the spender (conservative path)"
        );
        assert!(
            mp.spending_tx_acting(&op).is_none(),
            "quarantined spender must be hidden from the acting-only /outspend path"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quarantined_confirmation_emits_no_phantom_leave() {
        // §10: a quarantined tx never emitted `Enter` on the standard stream, so
        // its confirmation must not emit a phantom `LeaveConfirmed` either — the
        // confirmed-anyway counter still ticks (D4).
        let op = outpoint(0xc8);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");

        let (etx, mut erx) = broadcast::channel::<MempoolEvent>(16);
        mp.set_event_sender(etx);

        let tx = spend(op, 99_000, 0x22);
        mp.accept_transaction(tx.clone(), &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted to quarantine");
        // No Enter for the held admission.
        assert!(matches!(
            erx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));

        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block.txdata.push(tx);
        mp.remove_for_block(&block, 7);

        assert!(
            matches!(erx.try_recv(), Err(broadcast::error::TryRecvError::Empty)),
            "quarantined confirmation must not emit a phantom LeaveConfirmed"
        );
        assert_eq!(mp.quarantine_confirmed_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A block connection emits one `LeaveConfirmed` per confirmed transaction
    /// in a tight loop (`remove_for_block`), so the broadcast ring has to hold a
    /// whole block's worth of events or every subscriber loses part of every
    /// block. At the old capacity of 1024 the ring was smaller than a single
    /// mainnet block and dropped roughly 37% of each block's burst.
    #[test]
    fn broadcast_ring_absorbs_a_whole_block_of_confirmations() {
        use bitcoin::hashes::Hash;

        // Larger than any block mainnet has produced, and well past the ~4500
        // the measurement in EVENT_BROADCAST_CAPACITY's doc comment was taken
        // against. Consensus bounds this by block weight; consumer behaviour
        // does not enter into it.
        const BURST: usize = 12_000;

        let txid_at = |i: usize| {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(raw))
        };

        let (tx, mut rx) = broadcast::channel::<MempoolEvent>(EVENT_BROADCAST_CAPACITY);
        let block_hash = bitcoin::BlockHash::from_raw_hash(
            bitcoin::hashes::sha256d::Hash::from_byte_array([0xab; 32]),
        );
        for i in 0..BURST {
            tx.send(MempoolEvent::LeaveConfirmed {
                txid: txid_at(i),
                block_hash,
                height: 965_509,
                mempool_sequence: i as u64,
            })
            .expect("receiver is alive");
        }

        // Nothing was read while the burst was in flight — exactly the position
        // a consumer descheduled across `connect_block` is in.
        for i in 0..BURST {
            match rx.try_recv() {
                Ok(MempoolEvent::LeaveConfirmed { txid, .. }) => {
                    assert_eq!(txid, txid_at(i), "event {i} arrived out of order");
                }
                Ok(other) => panic!("event {i} was not a LeaveConfirmed: {other:?}"),
                Err(broadcast::error::TryRecvError::Lagged(n)) => panic!(
                    "dropped {n} events at {i}: ring holds {EVENT_BROADCAST_CAPACITY}, \
                     burst was {BURST}"
                ),
                Err(e) => panic!("event {i} missing: {e:?}"),
            }
        }
    }

    #[test]
    fn quarantined_submission_cannot_rbf_evict_acting() {
        // Two-class isolation: a held (quarantined) submission must never RBF-evict
        // an acting-class tx, even with a higher fee — it is rejected so a withheld
        // tx can't displace one we are actively relaying.
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness, transaction};

        let op = outpoint(0xc7);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(1_000_000))]);
        // Quarantine txs with a small output; a large output stays acting.
        set_ruleset(
            &mp,
            "version 1\nquarantine small when any output (out.value < 200000)",
        );

        let rbf_spend = |value: u64, tag: u8| Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffff_fffd), // signals replaceability
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: p2wpkh_spk(tag),
            }],
        };

        // Acting tx: large output (fee 100k), admitted to the acting class.
        let acting_id = mp
            .accept_transaction(
                rbf_spend(900_000, 0x01),
                &cs,
                &NoopVerifier,
                TxSource::P2p,
                false,
            )
            .expect("acting tx admitted");
        assert!(mp.get(&acting_id).unwrap().scope.is_acting());

        // Conflicting quarantined replacement: small output ⇒ higher fee (900k),
        // which clears the RBF fee bar, but the two-class guard rejects it.
        let err = mp
            .accept_transaction(
                rbf_spend(100_000, 0x02),
                &cs,
                &NoopVerifier,
                TxSource::P2p,
                false,
            )
            .unwrap_err();
        assert!(
            matches!(err, MempoolError::ConflictingSpend),
            "held replacement must not evict an acting tx: got {err:?}"
        );
        assert!(
            mp.get(&acting_id).is_some(),
            "acting tx must survive the rejected held replacement"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- PR 5: assist-path scope filtering (the three-consumer split, §2.4) ---

    const RELAY_ONLY: QuarantineScope = QuarantineScope {
        relay: true,
        template: false,
    };
    const TEMPLATE_ONLY: QuarantineScope = QuarantineScope {
        relay: false,
        template: true,
    };

    #[test]
    fn scope_assist_predicates() {
        // The two gates the assist paths read.
        assert!(QuarantineScope::acting().assists_relay());
        assert!(QuarantineScope::acting().assists_template());
        // `on template`: still relayed, never mined.
        assert!(TEMPLATE_ONLY.assists_relay());
        assert!(!TEMPLATE_ONLY.assists_template());
        // `on relay`: never gossiped, still mineable by us.
        assert!(!RELAY_ONLY.assists_relay());
        assert!(RELAY_ONLY.assists_template());
        // Full quarantine: assisted on neither path.
        assert!(!RELAY_TEMPLATE.assists_relay());
        assert!(!RELAY_TEMPLATE.assists_template());
    }

    #[test]
    fn template_entries_exclude_template_quarantined() {
        let mp = Mempool::new(1_000_000, 0);
        let acting = mp.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        let relay_only = mp.insert_scoped_for_test(2, 100, RELAY_ONLY);
        let template_only = mp.insert_scoped_for_test(3, 100, TEMPLATE_ONLY);
        let full = mp.insert_scoped_for_test(4, 100, RELAY_TEMPLATE);

        let ids: std::collections::HashSet<Txid> = mp
            .get_template_entries()
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        // The template (and the smart-fee simulator that shares this view)
        // mine what we would build: acting + relay-only-quarantined.
        assert!(ids.contains(&acting));
        assert!(
            ids.contains(&relay_only),
            "on-relay txs are still mineable by us"
        );
        assert!(
            !ids.contains(&template_only),
            "on-template txs are withheld from blocks"
        );
        assert!(!ids.contains(&full));
        // The union still has everything (reconstruction / observability rely on it).
        assert_eq!(mp.get_all_entries().len(), 4);
    }

    #[test]
    fn bip35_txids_exclude_relay_quarantined() {
        let mp = Mempool::new(1_000_000, 0);
        let acting = mp.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        let relay_only = mp.insert_scoped_for_test(2, 100, RELAY_ONLY);
        let template_only = mp.insert_scoped_for_test(3, 100, TEMPLATE_ONLY);
        let full = mp.insert_scoped_for_test(4, 100, RELAY_TEMPLATE);

        let ids: std::collections::HashSet<Txid> = mp
            .relay_ids_above_feerate(0)
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        // BIP35 is a relay path: announce only what we gossip.
        assert!(ids.contains(&acting));
        assert!(
            ids.contains(&template_only),
            "on-template txs are still relayed"
        );
        assert!(
            !ids.contains(&relay_only),
            "on-relay txs are withheld from announcement"
        );
        assert!(!ids.contains(&full));
    }

    #[test]
    fn unbroadcast_entries_exclude_relay_quarantined() {
        let mp = Mempool::new(1_000_000, 0);
        // Insert scoped entries, then mark each unbroadcast.
        let acting = mp.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        let relay_only = mp.insert_scoped_for_test(2, 100, RELAY_ONLY);
        mp.mark_unbroadcast(acting);
        mp.mark_unbroadcast(relay_only);

        let ids: std::collections::HashSet<Txid> = mp
            .unbroadcast_entries()
            .into_iter()
            .map(|(t, _, _)| t)
            .collect();
        assert!(ids.contains(&acting));
        assert!(
            !ids.contains(&relay_only),
            "relay-quarantined local tx stays in the set but is never put on the wire"
        );
        // It is still tracked for promotion-on-reload, just not rebroadcast.
        assert!(mp.is_unbroadcast(&relay_only));
    }

    /// A transaction with a witness, so its wtxid is not its txid. Two calls
    /// that differ only in `witness_byte` give the same txid.
    fn witness_tx(seed: u8, witness_byte: u8) -> Transaction {
        use bitcoin::hashes::Hash as _;
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([seed; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::from_slice(&[vec![witness_byte]]),
            }],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_op_return([seed]),
            }],
        }
    }

    fn entry_of(tx: Transaction) -> MempoolEntry {
        MempoolEntry {
            entry_sequence: 0,
            tx,
            fee: 0,
            weight: 4,
            fee_rate: 0,
            time: 0,
            height: 0,
            fee_delta: 0,
            sigop_cost: 0,
            prev_scripthashes: Vec::new(),
            prev_amounts: Vec::new(),
            prev_scripts: Vec::new(),
            sp_tweak: None,
            source: TxSource::Rpc,
            scope: QuarantineScope::acting(),
            quarantine_rule: None,
        }
    }

    /// BIP 339: a `getdata` for `MSG_WTX` is answered from this index, so it
    /// has to follow the txid map through every way in and out -- including
    /// a same-txid entry with another witness taking the slot, which must
    /// not leave the old wtxid resolving to the new transaction.
    #[test]
    fn the_wtxid_index_follows_every_insert_replace_and_remove() {
        let a = witness_tx(1, 0xaa);
        let a_other = witness_tx(1, 0xbb);
        let b = witness_tx(2, 0xaa);
        let txid = a.compute_txid();
        assert_eq!(a_other.compute_txid(), txid, "fixture: same txid");
        assert_ne!(
            a.compute_wtxid(),
            a_other.compute_wtxid(),
            "fixture: other witness"
        );
        assert_ne!(
            a.compute_wtxid().to_raw_hash(),
            txid.to_raw_hash(),
            "fixture: wtxid is not the txid"
        );

        let mut map = EntryMap::default();
        assert!(map.insert(txid, entry_of(a.clone())).is_none());
        map.insert(b.compute_txid(), entry_of(b.clone()));
        assert_eq!(map.txid_of(&a.compute_wtxid()), Some(txid));
        assert_eq!(map.txid_of(&b.compute_wtxid()), Some(b.compute_txid()));
        assert_eq!(
            map.txid_of(&a_other.compute_wtxid()),
            None,
            "another witness is another transaction"
        );

        let replaced = map
            .insert(txid, entry_of(a_other.clone()))
            .expect("same txid replaces");
        assert_eq!(replaced.tx.compute_wtxid(), a.compute_wtxid());
        assert_eq!(map.txid_of(&a_other.compute_wtxid()), Some(txid));
        assert_eq!(
            map.txid_of(&a.compute_wtxid()),
            None,
            "the replaced witness no longer resolves"
        );

        map.remove(&txid).expect("resident");
        assert_eq!(
            map.txid_of(&a_other.compute_wtxid()),
            None,
            "a removed entry takes its wtxid with it"
        );
        assert_eq!(
            map.txid_of(&b.compute_wtxid()),
            Some(b.compute_txid()),
            "the other entry is untouched"
        );
        assert_eq!(map.by_wtxid.len(), map.len());

        let ids: Vec<(Txid, Wtxid)> = map.iter_with_wtxid().map(|(t, w, _)| (t, w)).collect();
        assert_eq!(ids, vec![(b.compute_txid(), b.compute_wtxid())]);
    }

    /// The pool's own lookups and the announce paths read the index, so a
    /// BIP 339 peer is offered and served the wtxid, never the txid.
    #[test]
    fn the_pool_answers_by_wtxid_and_hands_the_announce_paths_the_wtxid() {
        let mp = Mempool::new(1_000_000, 0);
        let tx = witness_tx(3, 0xaa);
        let txid = mp.insert_tx_scoped_for_test(tx.clone(), QuarantineScope::acting());
        let wtxid = tx.compute_wtxid();

        let (found_txid, entry) = mp.get_by_wtxid(&wtxid).expect("found by wtxid");
        assert_eq!(found_txid, txid);
        assert_eq!(entry.tx, tx);
        assert_eq!(mp.txid_of_wtxid(&wtxid), Some(txid));
        assert!(
            mp.get_by_wtxid(&Wtxid::from_raw_hash(txid.to_raw_hash()))
                .is_none(),
            "a txid is not a wtxid for a witness transaction"
        );
        assert!(
            mp.get_by_wtxid(&witness_tx(3, 0xbb).compute_wtxid())
                .is_none()
        );

        assert_eq!(mp.relay_ids_above_feerate(0), vec![(txid, wtxid)]);
        mp.mark_unbroadcast(txid);
        assert_eq!(mp.unbroadcast_entries(), vec![(txid, wtxid, 0)]);

        mp.remove_for_test(&txid);
        assert!(mp.get_by_wtxid(&wtxid).is_none());
        assert!(mp.relay_ids_above_feerate(0).is_empty());
    }

    /// Core's duplicate check in `PreChecks`, on both admission paths:
    /// resubmitting the resident transaction is `txn-already-in-mempool`,
    /// the same txid with another witness is
    /// `txn-same-nonwitness-data-in-mempool`, and the resident one stays.
    #[test]
    fn the_same_txid_with_another_witness_is_its_own_rejection() {
        let op = outpoint(0xE7);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        let mut one = spend(op, 90_000, 0x31);
        one.input[0].witness = bitcoin::Witness::from_slice(&[vec![0x01; 71], vec![0x02; 33]]);
        let mut two = one.clone();
        two.input[0].witness = bitcoin::Witness::from_slice(&[vec![0x03; 71], vec![0x02; 33]]);
        assert_eq!(one.compute_txid(), two.compute_txid(), "fixture: same txid");
        let txid = mp
            .accept_transaction(one.clone(), &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("admitted");

        for (tx, want) in [
            (&one, "txn-already-in-mempool"),
            (&two, "txn-same-nonwitness-data-in-mempool"),
        ] {
            let accepted =
                mp.accept_transaction(tx.clone(), &cs, &NoopVerifier, TxSource::Rpc, false);
            assert_eq!(
                accepted.unwrap_err().reject_reason(),
                want,
                "accept_transaction"
            );
            let tested = mp.test_accept(tx, &cs, &NoopVerifier);
            assert_eq!(tested.unwrap_err().reject_reason(), want, "test_accept");
        }
        assert_eq!(
            mp.get_by_wtxid(&one.compute_wtxid()).map(|(t, _)| t),
            Some(txid),
            "the resident witness stays"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    // --- PR 6a: ruleset reload re-placement (§8, I9) ---

    fn scope_of(mp: &Mempool, txid: &Txid) -> QuarantineScope {
        mp.inner.read().entries.get(txid).unwrap().scope
    }

    #[test]
    fn reapply_demotes_acting_into_quarantine() {
        // A tx admitted with no policy is acting; loading a ruleset that matches
        // it and reapplying demotes it into the quarantine class.
        let op = outpoint(0xc1);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted to acting");
        assert!(scope_of(&mp, &txid).is_acting());

        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        let t = mp.reapply_policy(&cs);

        assert_eq!(t.demoted, vec![txid]);
        assert!(t.promoted.is_empty());
        assert!(scope_of(&mp, &txid).is_quarantined());
        assert!(mp.quarantine_bytes() > 0);
        assert_eq!(mp.acting_bytes(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reapply_promotes_quarantine_back_to_acting_on_rule_removal() {
        // I9: removing the rule (clear_policy) recovers everything it held —
        // losslessly, with nothing re-heard from the network.
        let op = outpoint(0xc2);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted to quarantine");
        assert!(scope_of(&mp, &txid).is_quarantined());

        mp.clear_policy();
        let t = mp.reapply_policy(&cs);

        assert_eq!(t.promoted, vec![txid]);
        assert!(t.demoted.is_empty());
        assert!(scope_of(&mp, &txid).is_acting());
        assert_eq!(mp.quarantine_bytes(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `getrawmempool(mempool_sequence=true)` returns the acting set and the
    /// counter that describes it, so the counter has to move whenever that set
    /// does. A policy reload moves transactions across the acting boundary
    /// without adding or removing anything physically, and the class change
    /// cancels its own accounting bumps — leaving two different txid sets
    /// sharing one sequence number, which a client reads as "nothing changed".
    #[test]
    fn a_reload_that_changes_the_acting_set_advances_the_sequence() {
        let op = outpoint(0xdb);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);

        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("admitted");
        let (acting, seq) = mp.acting_txids_with_sequence();
        assert_eq!(acting, vec![txid]);

        // Quarantine it: it leaves the acting set, so the sequence must move.
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        let t = mp.reapply_policy(&cs);
        assert_eq!(t.demoted, vec![txid]);
        let (acting_after, seq_after) = mp.acting_txids_with_sequence();
        assert!(
            acting_after.is_empty(),
            "the tx is still visible: {acting_after:?}"
        );
        assert!(
            seq_after > seq,
            "the acting set emptied at the same sequence ({seq} -> {seq_after})"
        );

        // Promote it back: it re-enters, so the sequence must move again.
        mp.clear_policy();
        let t = mp.reapply_policy(&cs);
        assert_eq!(t.promoted, vec![txid]);
        let (acting_back, seq_back) = mp.acting_txids_with_sequence();
        assert_eq!(acting_back, vec![txid]);
        assert!(
            seq_back > seq_after,
            "the tx reappeared at the same sequence ({seq_after} -> {seq_back})"
        );

        // A reload that moves nothing must not move the counter.
        let _ = mp.reapply_policy(&cs);
        assert_eq!(
            mp.acting_txids_with_sequence().1,
            seq_back,
            "a no-op reload advanced the sequence"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reapply_emits_standard_enter_on_promote_and_leave_on_demote() {
        // Deep-review (PR 417): the standard acting-only surfaces — address /
        // Electrum / Esplora indexes and the default event stream — must be
        // driven by reload moves across the acting boundary: a promotion emits
        // `Enter`, a demotion emits `Leave`. Without these the indexes go stale
        // (a demoted tx stays visible; a promoted tx never appears).
        let op = outpoint(0xd9);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        let (etx, mut erx) = broadcast::channel::<MempoolEvent>(16);
        mp.set_event_sender(etx);

        // Admit under a relay-quarantine rule via P2P (held, not refused): no
        // `Enter` on the default stream.
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted to quarantine");
        assert!(scope_of(&mp, &txid).is_quarantined());
        assert!(matches!(
            erx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));

        // Remove the rule and reapply → promoted → the standard stream Enters.
        mp.clear_policy();
        let t = mp.reapply_policy(&cs);
        assert_eq!(t.promoted, vec![txid]);
        // The quarantined admission took sequence 1 without an event (a gap
        // on the stream); crossing into the acting set takes the next one.
        match erx.try_recv() {
            Ok(MempoolEvent::Enter {
                txid: e,
                mempool_sequence,
                ..
            }) => {
                assert_eq!(e, txid);
                assert_eq!(mempool_sequence, 2);
            }
            other => panic!("promotion must emit a standard Enter, got {other:?}"),
        }

        // Re-add the rule and reapply → demoted → the standard stream Leaves.
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        let t = mp.reapply_policy(&cs);
        assert_eq!(t.demoted, vec![txid]);
        match erx.try_recv() {
            Ok(MempoolEvent::LeaveEvicted {
                txid: e,
                reason,
                mempool_sequence,
            }) => {
                assert_eq!(e, txid);
                assert_eq!(reason, EvictReason::Policy);
                assert_eq!(mempool_sequence, 3);
                assert_eq!(mp.acting_txids_with_sequence().1, 4);
            }
            other => panic!("demotion must emit a standard Leave, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_accept_applies_policy_relay_refusal() {
        // Deep-review (PR 417): testmempoolaccept must reflect the verdict a local
        // sendrawtransaction would apply — a relay-scoped quarantine refuses, a
        // template-only quarantine still passes.
        let op = outpoint(0xda);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        let tx = spend(op, 99_000, 0x22);

        // No policy → accepted.
        assert!(mp.test_accept(&tx, &cs, &NoopVerifier).is_ok());

        // Relay-scoped quarantine → refused, naming the rule.
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        match mp.test_accept(&tx, &cs, &NoopVerifier) {
            Err(MempoolError::Quarantined(rule)) => assert_eq!(rule, "catch"),
            other => panic!("relay quarantine must refuse in test_accept, got {other:?}"),
        }

        // Template-only quarantine still relays → accepted.
        set_ruleset(
            &mp,
            "version 1\nquarantine catch on template when tx.version == 2",
        );
        assert!(
            mp.test_accept(&tx, &cs, &NoopVerifier).is_ok(),
            "template-only quarantine is still accepted by test_accept"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reapply_round_trip_is_lossless_i9() {
        // The headline I9 test: add a rule → remove the rule → the pool is
        // byte-for-byte where it started (same entries, same acting scope, same
        // class accounting). Nothing was dropped or re-downloaded.
        let op = outpoint(0xc3);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        let tx = spend(op, 99_000, 0x22);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted");

        let before_total = mp.inner.read().total_bytes;
        let before_acting = mp.acting_bytes();
        assert!(scope_of(&mp, &txid).is_acting());

        // Add a quarantine rule and reapply → demoted.
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        mp.reapply_policy(&cs);
        assert!(scope_of(&mp, &txid).is_quarantined());

        // Remove it and reapply → promoted back, identical to the start.
        mp.clear_policy();
        mp.reapply_policy(&cs);
        assert!(scope_of(&mp, &txid).is_acting());
        assert!(
            mp.inner.read().entries.contains_key(&txid),
            "nothing dropped"
        );
        assert_eq!(mp.inner.read().total_bytes, before_total);
        assert_eq!(mp.acting_bytes(), before_acting);
        assert_eq!(mp.quarantine_bytes(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reapply_partial_relay_recovery_is_demoted_not_promoted() {
        // Regression: a move that recovers relay assistance but leaves the tx
        // template-held must NOT be reported as `Promoted` (whose contract is a
        // FULL scope clear → acting again). It must surface as a `Demoted`-class
        // move carrying the new held scope, so subscribers don't believe a
        // still-template-held tx is acting.
        let op = outpoint(0xc7);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        let tx = spend(op, 99_000, 0x55);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted");

        // First ruleset: full quarantine (default scope = relay + template).
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        let t = mp.reapply_policy(&cs);
        assert_eq!(t.demoted, vec![txid]);
        let s = scope_of(&mp, &txid);
        assert!(s.relay && s.template, "withheld from both paths");

        // Reload to template-only quarantine: relay is recovered, template stays
        // held. Net result is still quarantined → this is a Demoted move, never a
        // Promoted one.
        set_ruleset(
            &mp,
            "version 1\nquarantine catch on template when tx.version == 2",
        );
        let t = mp.reapply_policy(&cs);
        assert!(
            t.promoted.is_empty(),
            "still template-held ⇒ not a promotion"
        );
        assert_eq!(
            t.demoted,
            vec![txid],
            "partial recovery reported as a scope change"
        );
        let s = scope_of(&mp, &txid);
        assert!(!s.relay && s.template, "now relay-assisting, template-held");
        assert!(s.is_quarantined(), "still quarantined overall");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reapply_promotion_evicted_in_same_pass_is_not_reported_promoted() {
        // Regression: a tx promoted into an already-full acting class can be the
        // lowest-fee victim of the post-replacement budget eviction in the SAME
        // pass. It left the pool entirely, so it must surface only as `evicted` —
        // never in `promoted` (which PR 6b re-announces) and never via a
        // `Promoted` event for a tx that no longer exists.
        let op_keep = outpoint(0xd1);
        let op_q = outpoint(0xd2);
        let (cs, mp, dir) = make_funded_env(&[(op_keep, coin(100_000)), (op_q, coin(100_000))]);

        // High-fee acting tx to keep; low-fee tx that will be quarantined then
        // promoted. Both are 1-in/1-out and serialize to the same length.
        let tx_keep = spend(op_keep, 90_000, 0x33); // fee 10_000 — high rate
        let tx_q = spend(op_q, 99_900, 0x44); // fee 100 — low rate, evict victim
        let l = bitcoin::consensus::serialize(&tx_keep).len();
        assert_eq!(l, bitcoin::consensus::serialize(&tx_q).len());

        // Quarantine only tx_q (match its 99_900 output); admit both.
        set_ruleset(
            &mp,
            "version 1\nquarantine onlyq when any outputs (out.value == 99900)",
        );
        let keep_txid = mp
            .accept_transaction(tx_keep, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("keep admitted");
        let q_txid = mp
            .accept_transaction(tx_q, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("q admitted");
        assert!(scope_of(&mp, &keep_txid).is_acting());
        assert!(scope_of(&mp, &q_txid).is_quarantined());

        // Tighten the acting budget so it fits exactly one tx, and remove the
        // rule: reapply promotes tx_q into acting → acting holds two txs → over
        // budget → the lowest-fee tx (tx_q) is evicted in the same pass.
        mp.clear_policy();
        mp.reload_policy(MempoolConfig {
            max_size_bytes: l + l / 2,
            min_fee_rate: 0,
            dust_relay_fee: 3_000,
            ..Default::default()
        });
        let t = mp.reapply_policy(&cs);

        assert!(
            t.evicted.contains(&q_txid),
            "the promoted-then-overflowing tx must be evicted"
        );
        assert!(
            !t.promoted.contains(&q_txid),
            "an evicted tx must not be reported as promoted (no phantom re-announce)"
        );
        assert!(
            !mp.inner.read().entries.contains_key(&q_txid),
            "evicted tx is gone from the pool"
        );
        assert!(
            mp.inner.read().entries.contains_key(&keep_txid),
            "the high-fee acting tx survives"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reapply_propagates_infectiously_in_topological_order() {
        // A parent matched by the rule and its (rule-unmatched) child: on reload
        // the child inherits the parent's held scope, derived from the parent's
        // already-recomputed scope in the same sweep.
        let op = outpoint(0xc4);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(200_000))]);
        // Parent: version 2, will match the rule. Child spends the parent.
        let parent = spend(op, 150_000, 0x33);
        let parent_txid = parent.compute_txid();
        let parent_out = OutPoint {
            txid: parent_txid,
            vout: 0,
        };
        let child = spend(parent_out, 100_000, 0x44);
        let child_txid = child.compute_txid();

        mp.accept_transaction(parent, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("parent admitted");
        mp.accept_transaction(child, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("child admitted");
        assert!(scope_of(&mp, &parent_txid).is_acting());
        assert!(scope_of(&mp, &child_txid).is_acting());

        // Quarantine only the parent (match its 150_000 output value); the child
        // pays 100_000 and is not matched directly.
        set_ruleset(
            &mp,
            "version 1\nquarantine big on template when any outputs (out.value == 150000)",
        );
        mp.reapply_policy(&cs);

        let pscope = scope_of(&mp, &parent_txid);
        let cscope = scope_of(&mp, &child_txid);
        assert!(pscope.template && !pscope.relay, "parent held on template");
        assert!(
            cscope.template,
            "child inherits the parent's template hold (infectious, §3/§7)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reapply_propagates_a_relay_hold_infectiously() {
        // The same as the template case, for the other path: a child of a
        // relay-held parent may not be relayed either, and is attributed to
        // the infectious marker since no rule matched it directly.
        let op = outpoint(0xc5);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(200_000))]);
        let parent = spend(op, 150_000, 0x33);
        let parent_txid = parent.compute_txid();
        let child = spend(
            OutPoint {
                txid: parent_txid,
                vout: 0,
            },
            100_000,
            0x44,
        );
        let child_txid = child.compute_txid();

        mp.accept_transaction(parent, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("parent admitted");
        mp.accept_transaction(child, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("child admitted");

        set_ruleset(
            &mp,
            "version 1\nquarantine big on relay when any outputs (out.value == 150000)",
        );
        mp.reapply_policy(&cs);

        let pscope = scope_of(&mp, &parent_txid);
        assert!(pscope.relay && !pscope.template, "parent held on relay");
        let cscope = scope_of(&mp, &child_txid);
        assert!(
            cscope.relay,
            "child inherits the parent's relay hold (infectious, §3/§7)"
        );
        assert_eq!(
            mp.inner.read().entries[&child_txid]
                .quarantine_rule
                .as_deref(),
            Some(INFECTIOUS_RULE)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reapply_evicts_only_the_quarantine_overflow() {
        // §8 for the quarantine class: a reload that moves more into
        // quarantine than its budget holds evicts the overflow, lowest fee
        // first, and keeps the rest held.
        let ops = [outpoint(0xd5), outpoint(0xd6), outpoint(0xd7)];
        let (cs, mp, dir) = make_funded_env(&ops.map(|op| (op, coin(100_000))));
        // Fees 100, 200 and 300; all 1-in/1-out, so the same size.
        let txs: Vec<Transaction> = ops
            .iter()
            .zip([100u64, 200, 300])
            .map(|(op, fee)| spend(*op, 100_000 - fee, 0x33))
            .collect();
        let l = bitcoin::consensus::serialize(&txs[0]).len();
        assert!(
            txs.iter()
                .all(|t| bitcoin::consensus::serialize(t).len() == l)
        );
        let ids: Vec<Txid> = txs
            .iter()
            .map(|t| {
                mp.accept_transaction(t.clone(), &cs, &NoopVerifier, TxSource::P2p, false)
                    .expect("admitted to acting")
            })
            .collect();

        // Room for two and a half of them in quarantine.
        mp.reload_policy(MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 0,
            dust_relay_fee: 3_000,
            quarantine_max_bytes: 2 * l + l / 2,
            ..Default::default()
        });
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        let t = mp.reapply_policy(&cs);

        assert_eq!(t.evicted, vec![ids[0]], "only the lowest-fee overflow goes");
        for txid in &ids[1..] {
            assert!(scope_of(&mp, txid).is_quarantined(), "the rest stay, held");
        }
        assert_eq!(mp.quarantine_bytes(), 2 * l);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_policy_file_detects_noop_vs_change() {
        let mp = Mempool::new(1_000_000, 0);
        let path = std::env::temp_dir().join(format!(
            "satd-policy-reload-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        // `tx.version == 3` is gate-safe (the danger vectors are version 2, like
        // real commitments) while staying distinct from the edited rule below.
        std::fs::write(&path, "version 1\nquarantine a when tx.version == 3\n").unwrap();
        // First load is a change (was none).
        assert!(matches!(
            mp.reload_policy_file(&path).unwrap(),
            PolicyReloadKind::Changed(_)
        ));
        assert!(mp.has_policy());
        // Same contents ⇒ no-op (skips the re-placement walk).
        assert!(matches!(
            mp.reload_policy_file(&path).unwrap(),
            PolicyReloadKind::Unchanged
        ));
        // Edited contents ⇒ change.
        std::fs::write(&path, "version 1\nquarantine a when tx.version == 1\n").unwrap();
        assert!(matches!(
            mp.reload_policy_file(&path).unwrap(),
            PolicyReloadKind::Changed(_)
        ));
        // A compile error keeps last-good and returns Err (I7).
        std::fs::write(&path, "version 1\nthis is not valid\n").unwrap();
        assert!(mp.reload_policy_file(&path).is_err());
        assert!(mp.has_policy(), "last-good ruleset survives a bad reload");
        // clear_policy resets the tracked sha so a later identical file reloads.
        mp.clear_policy();
        assert!(!mp.has_policy());
        std::fs::write(&path, "version 1\nquarantine a when tx.version == 1\n").unwrap();
        assert!(matches!(
            mp.reload_policy_file(&path).unwrap(),
            PolicyReloadKind::Changed(_)
        ));

        let _ = std::fs::remove_file(&path);
    }

    // --- PR 7a: standard-surface invisibility (design §6.1/§10) ---
    //
    // Every standard wallet-serving read surface presents the acting class
    // only — byte-identical to a node whose relay policy refused the
    // quarantined transactions. These cover the mempool-level views; the
    // RPC byte-identity differential lives in `crate::rpc::rawtx`.

    #[test]
    fn get_acting_entries_excludes_quarantine() {
        let mp = Mempool::new(300_000_000, 1_000);
        let a = mp.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        mp.insert_scoped_for_test(2, 100, RELAY_ONLY);
        mp.insert_scoped_for_test(3, 100, TEMPLATE_ONLY);
        mp.insert_scoped_for_test(4, 100, RELAY_TEMPLATE);
        let acting: Vec<Txid> = mp
            .get_acting_entries()
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        assert_eq!(acting, vec![a], "only the fully-acting tx is visible");
        assert_eq!(
            mp.get_all_entries().len(),
            4,
            "all four are physically held"
        );
    }

    /// The borrowing accessors the unauthenticated Esplora routes use see
    /// exactly what `get_acting_entries` sees, the acting class only, and
    /// the per-output spender lookup skips a quarantined spender as
    /// `spending_tx_acting` does. Each spender is indexed under the output it
    /// spends; an output nobody spends, and one past the asked range, are
    /// absent.
    #[test]
    fn borrowing_acting_accessors_match_get_acting_entries() {
        let mp = Mempool::new(300_000_000, 1_000);
        let funding = mp.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        mp.insert_scoped_for_test(2, 100, RELAY_ONLY);
        mp.insert_scoped_for_test(3, 100, TEMPLATE_ONLY);
        let spend = |vout: u32, nonce: u64, scope: QuarantineScope| -> Txid {
            let mut tx = Transaction {
                version: bitcoin::transaction::Version(2),
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: OutPoint {
                        txid: funding,
                        vout,
                    },
                    ..Default::default()
                }],
                output: vec![bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(nonce),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }],
            };
            // A second, unrelated input first, so the spender's input index
            // is 1, not 0.
            tx.input.insert(
                0,
                bitcoin::TxIn {
                    previous_output: OutPoint {
                        txid: <Txid as bitcoin::hashes::Hash>::all_zeros(),
                        vout: nonce as u32,
                    },
                    ..Default::default()
                },
            );
            let txid = tx.compute_txid();
            let mut inner = mp.inner.write();
            let mut entry = inner.entries.get(&funding).unwrap().clone();
            entry.tx = tx;
            entry.scope = scope;
            inner.entries.insert(txid, entry);
            inner.spends.insert(
                OutPoint {
                    txid: funding,
                    vout,
                },
                txid,
            );
            txid
        };
        let acting_spender = spend(0, 10, QuarantineScope::acting());
        spend(1, 11, RELAY_ONLY);

        let mut cloned: Vec<Txid> = mp
            .get_acting_entries()
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        cloned.sort();
        let mut borrowed = Vec::new();
        mp.for_each_acting(|t, _| borrowed.push(*t));
        borrowed.sort();
        assert_eq!(borrowed, cloned);
        assert_eq!(mp.acting_count(), cloned.len());
        assert_eq!(
            mp.acting_count(),
            2,
            "the funding tx and its acting spender"
        );

        let spenders = mp.acting_spenders_of_outputs(&funding, 3);
        assert_eq!(spenders.get(&0), Some(&(acting_spender, 1)));
        assert_eq!(spenders.get(&1), None, "a quarantined spender is invisible");
        assert_eq!(spenders.len(), 1);
        assert_eq!(
            spenders.get(&0).copied(),
            mp.spending_tx_acting(&OutPoint {
                txid: funding,
                vout: 0
            }),
            "agrees with the single-output lookup"
        );
        assert!(mp.acting_spenders_of_outputs(&funding, 0).is_empty());
    }

    #[test]
    fn info_reports_acting_class_only() {
        // Reference pool: one acting tx, no policy.
        let reference = Mempool::new(300_000_000, 1_000);
        reference.insert_scoped_for_test(1, 100, QuarantineScope::acting());

        // Same acting tx plus a quarantined tx in every scope.
        let occupied = Mempool::new(300_000_000, 1_000);
        occupied.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        occupied.insert_scoped_for_test(2, 100, RELAY_ONLY);
        occupied.insert_scoped_for_test(3, 100, TEMPLATE_ONLY);
        occupied.insert_scoped_for_test(4, 100, RELAY_TEMPLATE);

        let r = reference.info();
        let q = occupied.info();
        assert_eq!(
            r.size, q.size,
            "getmempoolinfo.size counts the acting class only"
        );
        assert_eq!(
            r.bytes, q.bytes,
            "getmempoolinfo.bytes counts the acting class only"
        );
        assert_eq!(q.size, 1);
        assert!(
            occupied.quarantine_bytes() > 0,
            "the quarantine class is genuinely occupied — the equality is load-bearing"
        );
    }

    #[test]
    fn get_entry_verbose_hides_quarantined_txid() {
        let mp = Mempool::new(300_000_000, 1_000);
        let a = mp.insert_scoped_for_test(1, 100, QuarantineScope::acting());
        let r = mp.insert_scoped_for_test(2, 100, RELAY_ONLY);
        let t = mp.insert_scoped_for_test(3, 100, TEMPLATE_ONLY);
        assert!(
            mp.get_entry_verbose(&a).is_some(),
            "acting entry is visible"
        );
        assert!(
            mp.get_entry_verbose(&r).is_none(),
            "relay-quarantined entry is not-found on getmempoolentry"
        );
        assert!(
            mp.get_entry_verbose(&t).is_none(),
            "template-quarantined entry is not-found on getmempoolentry"
        );
    }

    #[test]
    fn get_entry_verbose_descendant_rollup_excludes_quarantined_child() {
        // parent (acting) → child (quarantined by its own rule). The child must
        // not appear in the parent's descendant rollup on this standard surface.
        let mp = Mempool::new(300_000_000, 1_000);
        let parent = spend(outpoint(1), 50_000, 2);
        let parent_txid = parent.compute_txid();
        mp.insert_tx_scoped_for_test(parent, QuarantineScope::acting());
        let child = spend(
            OutPoint {
                txid: parent_txid,
                vout: 0,
            },
            40_000,
            3,
        );
        mp.insert_tx_scoped_for_test(child, RELAY_TEMPLATE);

        let v = mp
            .get_entry_verbose(&parent_txid)
            .expect("parent is acting, so visible");
        assert_eq!(
            v["descendantcount"],
            serde_json::json!(1),
            "self only — the quarantined child is hidden"
        );
        assert_eq!(
            v["spentby"].as_array().unwrap().len(),
            0,
            "the quarantined child is not listed in spentby"
        );
    }

    // --- PR 7b: observability data model (rule attribution, confirmed-anyway) ---

    #[test]
    fn reapply_stamps_quarantine_rule_name() {
        // A re-placement pass must stamp the responsible rule name onto the
        // entry so listquarantine / getquarantineentry can attribute it.
        let op = outpoint(0xd4);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        let tx = spend(op, 99_000, 0x33);
        let txid = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted to acting");

        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        mp.reapply_policy(&cs);

        let entry = mp.get_quarantine_entry(&txid).expect("now quarantined");
        assert_eq!(entry.rule, "catch");
        let list = mp.list_quarantine(Some("catch"), 0, 0);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].txid, txid);
        // A filter on a different rule yields nothing.
        assert!(mp.list_quarantine(Some("other"), 0, 0).is_empty());

        // Deep-review regression: a reload that RENAMES the matching rule but
        // keeps its scope must re-stamp the attributed rule (placement is
        // unchanged, so the byte-accounting move is correctly skipped).
        set_ruleset(&mp, "version 1\nquarantine renamed when tx.version == 2");
        let t = mp.reapply_policy(&cs);
        assert!(
            t.promoted.is_empty() && t.demoted.is_empty(),
            "scope unchanged ⇒ no move"
        );
        assert_eq!(
            mp.get_quarantine_entry(&txid)
                .expect("still quarantined")
                .rule,
            "renamed",
            "rename with same scope must update the attributed rule"
        );
        assert!(mp.list_quarantine(Some("catch"), 0, 0).is_empty());
        assert_eq!(mp.list_quarantine(Some("renamed"), 0, 0).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirmed_anyway_counts_quarantined_tx_when_mined() {
        let mp = Mempool::new(300_000_000, 1_000);
        // A held (quarantined) tx, then the same tx appears in a block.
        let tx = spend(outpoint(0xe5), 40_000, 0x44);
        let txid = mp.insert_tx_scoped_for_test(tx.clone(), RELAY_TEMPLATE);
        assert_eq!(mp.quarantine_confirmed_count(), 0);

        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block.txdata.push(tx);
        mp.remove_for_block(&block, 101);

        assert!(mp.get(&txid).is_none(), "mined tx left the pool");
        assert_eq!(
            mp.quarantine_confirmed_count(),
            1,
            "a quarantined tx that got mined is counted as confirmed-anyway"
        );

        // An acting tx mined does NOT bump the confirmed-anyway counter.
        let tx2 = spend(outpoint(0xe6), 40_000, 0x45);
        mp.insert_tx_scoped_for_test(tx2.clone(), QuarantineScope::acting());
        let mut block2 = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block2.txdata.push(tx2);
        mp.remove_for_block(&block2, 102);
        assert_eq!(
            mp.quarantine_confirmed_count(),
            1,
            "acting confirmation is not counted"
        );
    }

    #[test]
    fn policy_test_rpc_traces_and_places() {
        // policytest dry-run against the loaded ruleset: per-rule trace + the
        // placement the tx would receive. The tx is NOT admitted.
        let op = outpoint(0xab);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(
            &mp,
            "version 1\nquarantine catch on relay when tx.version == 2",
        );
        let tx = spend(op, 99_000, 0x66);
        let hex_tx = hex::encode(bitcoin::consensus::serialize(&tx));

        let v = crate::rpc::policy::policy_test(&cs, &mp, &hex_tx).expect("dry-run ok");
        assert_eq!(v["loaded"], serde_json::json!(true));
        assert_eq!(v["verdict"], serde_json::json!("quarantine"));
        assert_eq!(v["decisive_rule"], serde_json::json!("catch"));
        assert_eq!(v["placement"]["class"], serde_json::json!("quarantine"));
        assert_eq!(v["placement"]["scope"]["relay"], serde_json::json!(true));
        assert_eq!(
            v["placement"]["scope"]["template"],
            serde_json::json!(false)
        );
        assert_eq!(v["rules"][0]["name"], serde_json::json!("catch"));
        assert_eq!(v["rules"][0]["decisive"], serde_json::json!(true));
        // Dry-run only: nothing was admitted.
        assert!(mp.get(&tx.compute_txid()).is_none());

        // With no ruleset loaded, policytest reports unloaded.
        mp.clear_policy();
        let v = crate::rpc::policy::policy_test(&cs, &mp, &hex_tx).expect("ok");
        assert_eq!(v["loaded"], serde_json::json!(false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_stats_reset_on_swap() {
        // Counters accumulate at the admission eval point and reset on reload.
        let op = outpoint(0xf7);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(100_000))]);
        set_ruleset(&mp, "version 1\nquarantine catch when tx.version == 2");
        let tx = spend(op, 99_000, 0x55);
        mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::P2p, false)
            .expect("admitted (into quarantine)");

        let s = mp.policy_stats_snapshot();
        assert_eq!(s.evaluations, 1);
        assert_eq!(s.per_rule.get("catch").copied(), Some(1));

        // Swapping the ruleset resets the counters.
        set_ruleset(&mp, "version 1\nquarantine other when tx.version == 2");
        let s = mp.policy_stats_snapshot();
        assert_eq!(s.evaluations, 0);
        assert!(s.per_rule.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- get_descendants / get_children traversal (spends-index rewrite) ----

    /// Insert a tx spending `parents` (each a `(txid, vout)`), with `n_outputs`
    /// outputs, into `mp` while maintaining the `spends` reverse index exactly
    /// as admission does. `tag` makes the txid unique (via `lock_time`).
    /// Returns the new txid.
    fn insert_tx_linked(mp: &Mempool, parents: &[(Txid, u32)], n_outputs: u32, tag: u32) -> Txid {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness, transaction};

        let input: Vec<TxIn> = if parents.is_empty() {
            // Root: spend a synthetic external prevout (unique per `tag`).
            vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                        [0x11; 32],
                    )),
                    vout: tag,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }]
        } else {
            parents
                .iter()
                .map(|&(txid, vout)| TxIn {
                    previous_output: OutPoint { txid, vout },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect()
        };

        let tx = Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::from_consensus(tag),
            input,
            output: (0..n_outputs)
                .map(|_| TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::new(),
                })
                .collect(),
        };
        let txid = tx.compute_txid();

        let mut inner = mp.inner.write();
        for i in &tx.input {
            inner.spends.insert(i.previous_output, txid);
        }
        inner.entries.insert(
            txid,
            MempoolEntry {
                entry_sequence: 0,
                tx,
                fee: 1_000,
                weight: 400,
                fee_rate: 2_500,
                time: 0,
                height: 0,
                fee_delta: 0,
                sigop_cost: 0,
                prev_scripthashes: Vec::new(),
                source: TxSource::P2p,
                scope: QuarantineScope::acting(),
                quarantine_rule: None,
                prev_amounts: Vec::new(),
                prev_scripts: Vec::new(),
                sp_tweak: None,
            },
        );
        txid
    }

    /// Reference implementation: the pre-rewrite O(N) full-mempool scan.
    /// Used only to prove the fast `spends`-index walk returns identical sets.
    fn brute_descendants(mp: &Mempool, txid: &Txid) -> Option<HashSet<Txid>> {
        let inner = mp.inner.read();
        if !inner.entries.contains_key(txid) {
            return None;
        }
        let mut descendants = HashSet::new();
        let mut queue = vec![*txid];
        while let Some(current) = queue.pop() {
            if let Some(current_entry) = inner.entries.get(&current) {
                let current_txid = current_entry.tx.compute_txid();
                for (child_txid, child_entry) in &inner.entries {
                    if *child_txid != *txid
                        && !descendants.contains(child_txid)
                        && child_entry
                            .tx
                            .input
                            .iter()
                            .any(|i| i.previous_output.txid == current_txid)
                    {
                        descendants.insert(*child_txid);
                        queue.push(*child_txid);
                    }
                }
            }
        }
        Some(descendants)
    }

    #[test]
    fn get_descendants_absent_txid_is_none() {
        let mp = Mempool::new(1_000_000, 0);
        assert!(mp.get_descendants(&dummy_txid(7)).is_none());
        assert!(mp.get_children(&dummy_txid(7)).is_none());
    }

    #[test]
    fn get_descendants_walks_a_chain() {
        // a -> b -> c -> d
        let mp = Mempool::new(1_000_000, 0);
        let a = insert_tx_linked(&mp, &[], 1, 1);
        let b = insert_tx_linked(&mp, &[(a, 0)], 1, 2);
        let c = insert_tx_linked(&mp, &[(b, 0)], 1, 3);
        let d = insert_tx_linked(&mp, &[(c, 0)], 1, 4);

        assert_eq!(mp.get_descendants(&a).unwrap(), HashSet::from([b, c, d]));
        assert_eq!(mp.get_descendants(&b).unwrap(), HashSet::from([c, d]));
        assert_eq!(mp.get_descendants(&d).unwrap(), HashSet::new());
        assert_eq!(mp.get_children(&a).unwrap(), vec![b]);
        assert!(mp.get_children(&d).unwrap().is_empty());
    }

    #[test]
    fn get_descendants_handles_fanout_and_diamond() {
        // a has 2 outputs; b spends a:0, c spends a:1; d spends both b:0 and c:0.
        // d is reachable from a via two paths and must appear exactly once.
        let mp = Mempool::new(1_000_000, 0);
        let a = insert_tx_linked(&mp, &[], 2, 1);
        let b = insert_tx_linked(&mp, &[(a, 0)], 1, 2);
        let c = insert_tx_linked(&mp, &[(a, 1)], 1, 3);
        let d = insert_tx_linked(&mp, &[(b, 0), (c, 0)], 1, 4);

        assert_eq!(mp.get_descendants(&a).unwrap(), HashSet::from([b, c, d]));
        assert_eq!(mp.get_descendants(&b).unwrap(), HashSet::from([d]));
        assert_eq!(mp.get_descendants(&c).unwrap(), HashSet::from([d]));
        // Direct children of a, in vout order.
        assert_eq!(mp.get_children(&a).unwrap(), vec![b, c]);
    }

    #[test]
    fn get_children_dedups_multi_output_spend() {
        // child spends two different outputs of the same parent.
        let mp = Mempool::new(1_000_000, 0);
        let a = insert_tx_linked(&mp, &[], 2, 1);
        let child = insert_tx_linked(&mp, &[(a, 0), (a, 1)], 1, 2);
        assert_eq!(mp.get_children(&a).unwrap(), vec![child]);
        assert_eq!(mp.get_descendants(&a).unwrap(), HashSet::from([child]));
    }

    #[test]
    fn get_descendants_matches_brute_force_reference() {
        // A mixed graph: independent roots, a chain, a fan-out, and a diamond.
        let mp = Mempool::new(1_000_000, 0);
        let r1 = insert_tx_linked(&mp, &[], 3, 1);
        let _r2 = insert_tx_linked(&mp, &[], 1, 2); // unconnected singleton
        let c1 = insert_tx_linked(&mp, &[(r1, 0)], 2, 3);
        let c2 = insert_tx_linked(&mp, &[(r1, 1)], 1, 4);
        let _g1 = insert_tx_linked(&mp, &[(c1, 0)], 1, 5);
        let _diamond = insert_tx_linked(&mp, &[(c1, 1), (c2, 0)], 1, 6);

        let all: Vec<Txid> = mp.get_all_entries().into_iter().map(|(t, _)| t).collect();
        assert_eq!(all.len(), 6);
        for t in &all {
            assert_eq!(
                mp.get_descendants(t),
                brute_descendants(&mp, t),
                "fast and brute-force descendant sets diverged for {t}"
            );
        }
    }

    #[test]
    fn spends_index_and_descendants_survive_block_confirmation() {
        // Exercises the real removal path (`remove_for_block`), not just direct
        // map inserts, to guard the `spends` ⊆ `entries` invariant that the
        // `spends`-index walk relies on. a has two outputs; a -> b -> c is a
        // chain and d spends a's second output.
        let mp = Mempool::new(1_000_000, 0);
        let a = insert_tx_linked(&mp, &[], 2, 1);
        let b = insert_tx_linked(&mp, &[(a, 0)], 1, 2);
        let c = insert_tx_linked(&mp, &[(b, 0)], 1, 3);
        let d = insert_tx_linked(&mp, &[(a, 1)], 1, 4);
        assert_eq!(mp.get_descendants(&a).unwrap(), HashSet::from([b, c, d]));

        // Confirm `a` in a block — the standard "tx mined" eviction path.
        let a_tx = mp
            .get_all_entries()
            .into_iter()
            .find(|(t, _)| *t == a)
            .map(|(_, e)| e.tx)
            .expect("a is in the mempool");
        let mut block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        block.txdata.push(a_tx);
        mp.remove_for_block(&block, 1);

        // `a` is gone; its children remain (now spending a confirmed output).
        assert!(mp.get_descendants(&a).is_none());
        assert_eq!(mp.get_descendants(&b).unwrap(), HashSet::from([c]));
        assert!(mp.get_descendants(&d).unwrap().is_empty());

        // Invariant: removal cleaned the spends index — no value dangles outside
        // `entries`. (Independent of the defensive check inside get_descendants.)
        {
            let inner = mp.inner.read();
            for spender in inner.spends.values() {
                assert!(
                    inner.entries.contains_key(spender),
                    "spends index points at a txid absent from entries after confirmation"
                );
            }
        }

        // And the fast walk still matches the brute-force reference for survivors.
        for t in mp.get_all_entries().into_iter().map(|(t, _)| t) {
            assert_eq!(mp.get_descendants(&t), brute_descendants(&mp, &t));
        }
    }

    // ───────────── Finality & BIP 68 at admission (#588) ─────────────
    //
    // Environment facts these lean on: `make_funded_env` sits at the
    // regtest genesis (tip 0, next block height 1), so the tip's MTP is
    // the genesis timestamp, and `get_median_time_past(0)` — an empty
    // window — is 0.

    /// `spend` with explicit version / sequence / locktime.
    fn spend_with(
        prev: OutPoint,
        out_value: u64,
        out_tag: u8,
        version: i32,
        sequence: u32,
        locktime: u32,
    ) -> Transaction {
        let mut tx = spend(prev, out_value, out_tag);
        tx.version = bitcoin::transaction::Version(version);
        tx.lock_time = bitcoin::absolute::LockTime::from_consensus(locktime);
        tx.input[0].sequence = bitcoin::Sequence(sequence);
        tx
    }

    fn coin_at(amount: u64, height: u32) -> Coin {
        Coin {
            amount,
            script_pubkey: p2wpkh_spk(0x11),
            height,
            coinbase: false,
            txseq: node_index::TXSEQ_UNKNOWN,
        }
    }

    #[test]
    fn a_locktime_the_next_block_cannot_satisfy_is_nonfinal() {
        // locktime == next height (strict cutoff: not final), non-final
        // sequence → rejected `non-final`, Core's mempool verdict.
        let op = outpoint(0xE1);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000))]);
        let tx = spend_with(op, 40_000, 0x21, 2, 0, 1);
        let r = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(matches!(r, Err(MempoolError::NonFinal)), "{r:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_nonstandard_nonfinal_tx_reports_standardness_first() {
        // Core's `PreChecks` runs `IsStandardTx` before `CheckFinalTxAtTip`:
        // a transaction that is both non-standard (version 4) and non-final
        // is refused for its version, on admission and on test-accept alike.
        let op = outpoint(0xE4);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000))]);
        let tx = spend_with(op, 40_000, 0x24, 4, 0, 1);
        let tested = mp.test_accept(&tx, &cs, &NoopVerifier).unwrap_err();
        assert_eq!(tested.reject_reason(), "version", "{tested:?}");
        let r = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        assert_eq!(r.reject_reason(), "version", "{r:?}");
        // Standard but non-final is still `non-final` on both paths.
        let tx = spend_with(op, 40_000, 0x24, 2, 0, 1);
        let tested = mp.test_accept(&tx, &cs, &NoopVerifier).unwrap_err();
        assert!(matches!(tested, MempoolError::NonFinal), "{tested:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_loose_coinbase_is_refused_with_cores_reason() {
        // Core's `PreChecks`: `coinbase` (TX_CONSENSUS), on both paths.
        let (cs, mp, dir) = make_funded_env(&[]);
        let mut cb = spend(OutPoint::null(), 40_000, 0x25);
        cb.input[0].script_sig = bitcoin::ScriptBuf::from_bytes(vec![0x51, 0x51]);
        assert!(cb.is_coinbase());
        let tested = mp.test_accept(&cb, &cs, &NoopVerifier).unwrap_err();
        assert_eq!(tested.reject_reason(), "coinbase", "{tested:?}");
        let r = mp
            .accept_transaction(cb, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        assert_eq!(r.reject_reason(), "coinbase", "{r:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_final_sequence_makes_any_locktime_final() {
        // Same unsatisfied locktime, but SEQUENCE_FINAL on every input
        // disables locktime entirely (Core's IsFinalTx escape hatch).
        let op = outpoint(0xE2);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000))]);
        let tx = spend_with(op, 40_000, 0x22, 2, 0xffff_ffff, 1_000_000);
        mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("final-sequence tx admits despite its locktime");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_time_locktime_at_the_tip_mtp_is_nonfinal() {
        // Time locktimes cut off at the tip's MTP, strictly: equal is
        // non-final, one below is final.
        let op = outpoint(0xE3);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000))]);
        let tip_mtp = cs.get_median_time_past(1);
        assert!(
            tip_mtp >= 500_000_000,
            "regtest genesis time is a time-locktime"
        );

        let at = spend_with(op, 40_000, 0x23, 2, 0, tip_mtp);
        let r = mp.accept_transaction(at, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(matches!(r, Err(MempoolError::NonFinal)), "{r:?}");

        let below = spend_with(op, 40_000, 0x23, 2, 0, tip_mtp - 1);
        mp.accept_transaction(below, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("locktime strictly below the tip MTP is final");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unmet_bip68_height_lock_is_rejected() {
        // Coin confirmed at height 1, spend evaluated at height 1: zero
        // blocks elapsed, so a 1-block relative lock is unmet. The same
        // lock on a coin from height 0 has 1 block elapsed and admits.
        let op = outpoint(0xE4);
        let (cs, mp, dir) = make_funded_env(&[(op, coin_at(50_000, 1))]);
        let tx = spend_with(op, 40_000, 0x24, 2, 1, 0);
        let r = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(matches!(r, Err(MempoolError::NonBip68Final)), "{r:?}");
        let _ = std::fs::remove_dir_all(&dir);

        let op2 = outpoint(0xE5);
        let (cs, mp, dir) = make_funded_env(&[(op2, coin_at(50_000, 0))]);
        let tx = spend_with(op2, 40_000, 0x25, 2, 1, 0);
        mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("1-block lock on a height-0 coin is met at height 1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unmet_bip68_time_lock_is_rejected() {
        // Coin at height 1: its MTP anchor equals the tip's MTP, so zero
        // seconds have elapsed and one 512s unit is unmet. A coin at
        // height 0 anchors at MTP 0 (empty window), so the whole genesis
        // timestamp has "elapsed" and the same lock is met.
        let op = outpoint(0xE6);
        let (cs, mp, dir) = make_funded_env(&[(op, coin_at(50_000, 1))]);
        let seq_time_1 = (1u32 << 22) | 1;
        let tx = spend_with(op, 40_000, 0x26, 2, seq_time_1, 0);
        let r = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(matches!(r, Err(MempoolError::NonBip68Final)), "{r:?}");
        let _ = std::fs::remove_dir_all(&dir);

        let op2 = outpoint(0xE7);
        let (cs, mp, dir) = make_funded_env(&[(op2, coin_at(50_000, 0))]);
        let tx = spend_with(op2, 40_000, 0x27, 2, seq_time_1, 0);
        mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("time lock anchored at an empty MTP window is met");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_bip68_disable_flag_and_v1_both_skip_enforcement() {
        // Disable flag set → no enforcement even with a lock value.
        let op = outpoint(0xE8);
        let (cs, mp, dir) = make_funded_env(&[(op, coin_at(50_000, 1))]);
        let tx = spend_with(op, 40_000, 0x28, 2, (1 << 31) | 5, 0);
        mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("disable flag skips BIP 68");
        let _ = std::fs::remove_dir_all(&dir);

        // Version 1 → BIP 68 does not apply.
        let op2 = outpoint(0xE9);
        let (cs, mp, dir) = make_funded_env(&[(op2, coin_at(50_000, 1))]);
        let tx = spend_with(op2, 40_000, 0x29, 1, 1, 0);
        mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("version-1 tx skips BIP 68");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_high_bit_version_still_enforces_bip68_at_admission() {
        // Core's version gate is unsigned; 0x80000002 enforces. Such a version
        // is non-standard (`IsStandardTx`, reason `version`, #1070), so the
        // pool takes non-standard transactions to reach the BIP 68 check,
        // which `-acceptnonstdtxn` does not lift.
        let op = outpoint(0xEA);
        let (cs, _, dir) = make_funded_env(&[(op, coin_at(50_000, 1))]);
        let mp = Mempool::with_config(MempoolConfig {
            accept_non_std_txn: true,
            ..Default::default()
        });
        let tx = spend_with(op, 40_000, 0x2A, 0x8000_0002u32 as i32, 1, 0);
        let r = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(matches!(r, Err(MempoolError::NonBip68Final)), "{r:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bip68_time_lock_counts_512_second_units_not_blocks() {
        // The type flag (bit 22) makes the lock value a count of 512-second
        // units from the prevout's MTP context. Read as a block count, one
        // unit would be met two blocks on, however little time had passed.
        let (cs, _, dir) = make_funded_env(&[]);
        let seq_time_1 = (1u32 << 22) | 1;
        let anchor = cs.get_median_time_past(0);
        assert!(
            !Mempool::bip68_satisfied(&cs, seq_time_1, 0, 2, anchor),
            "two blocks, no time"
        );
        assert!(
            !Mempool::bip68_satisfied(&cs, seq_time_1, 0, 2, anchor + 511),
            "one second short"
        );
        assert!(
            Mempool::bip68_satisfied(&cs, seq_time_1, 0, 0, anchor + 512),
            "512 seconds, no blocks"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_immature_coinbase_spend_is_rejected_at_admission() {
        // Coinbase maturity is enforced at mempool admission, not only at
        // block connect. Tip is at height 0, so a mempool tx would confirm at
        // height 1; a coinbase coin from height 0 has 1 < 100 confirmations
        // and must be refused. A final, BIP68-disabled spend (sequence MAX)
        // isolates the maturity check.
        let op = outpoint(0xEB);
        let cb_coin = Coin {
            amount: 50_000,
            script_pubkey: p2wpkh_spk(0x11),
            height: 0,
            coinbase: true,
            txseq: node_index::TXSEQ_UNKNOWN,
        };
        let (cs, mp, dir) = make_funded_env(&[(op, cb_coin)]);
        let tx = spend_with(op, 40_000, 0x2B, 2, 0xffff_ffff, 0);
        let r = mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            matches!(r, Err(MempoolError::PrematureCoinbaseSpend)),
            "{r:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_immature_coinbase_spend_is_rejected_by_test_accept() {
        // `testmempoolaccept` holds a coinbase spend to the same maturity as
        // admission: a height-0 coinbase coin spent at height 1 is refused.
        let op = outpoint(0xEC);
        let cb_coin = Coin {
            amount: 50_000,
            script_pubkey: p2wpkh_spk(0x11),
            height: 0,
            coinbase: true,
            txseq: node_index::TXSEQ_UNKNOWN,
        };
        let (cs, mp, dir) = make_funded_env(&[(op, cb_coin)]);
        let tx = spend_with(op, 40_000, 0x2C, 2, 0xffff_ffff, 0);
        let r = mp.test_accept(&tx, &cs, &NoopVerifier);
        assert!(
            matches!(r, Err(MempoolError::PrematureCoinbaseSpend)),
            "{r:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_height_lock_on_an_unconfirmed_parent_is_unsatisfiable() {
        // A mempool parent is treated as confirming at tip+1, so any
        // nonzero height-based relative lock on it is unmet — the CPFP
        // property. The same spend with a zero lock value admits.
        let op = outpoint(0xEB);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000))]);
        let parent = spend(op, 40_000, 0x2B);
        let parent_txid = mp
            .accept_transaction(parent, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("parent admits");

        let child_prev = OutPoint {
            txid: parent_txid,
            vout: 0,
        };
        let locked_child = spend_with(child_prev, 30_000, 0x2C, 2, 1, 0);
        let r = mp.accept_transaction(locked_child, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(matches!(r, Err(MempoolError::NonBip68Final)), "{r:?}");

        let free_child = spend_with(child_prev, 30_000, 0x2C, 2, 0, 0);
        mp.accept_transaction(free_child, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("zero lock value on a mempool parent admits");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- remove_for_reorg (Core's removeForReorg) ----
    //
    // Every case below inserts its transaction into the pool *directly* rather
    // than through `accept_transaction`. That is the situation the function
    // exists for and the only way to reach it: each of these transactions was
    // admissible against the chain it was accepted on, and the reorg is what
    // made it invalid. Admission would refuse them now, so building the
    // fixture through admission would test nothing.
    //
    // The chain state is regtest genesis (tip 0, so a mempool transaction
    // would confirm at height 1), which is enough to put each guard on the
    // wrong side of its cutoff without also having to fabricate a reorg.

    /// Insert `tx` into the pool with the `spends` reverse index maintained,
    /// the way admission maintains it.
    ///
    /// Not a stand-in for admission in general: it does not populate the
    /// prevout metadata, and the caller owns the byte accounting (see
    /// `reorg_eviction_clears_the_spends_index_and_byte_accounting`, the one
    /// case that reads it). `remove_for_reorg` touches neither, so the entry
    /// is faithful for these tests. The fee/weight/fee-rate triple is
    /// internally consistent with what admission would store, so nothing built
    /// on this helper later pins a fee rate the pool never produces.
    fn insert_raw(mp: &Mempool, tx: Transaction) -> Txid {
        let txid = tx.compute_txid();
        let mut inner = mp.inner.write();
        for i in &tx.input {
            inner.spends.insert(i.previous_output, txid);
        }
        inner.entries.insert(
            txid,
            MempoolEntry {
                entry_sequence: 0,
                tx,
                fee: 1_000,
                weight: 400,
                fee_rate: policy::fee_rate_sat_per_kvb(1_000, 400),
                time: 0,
                height: 0,
                fee_delta: 0,
                sigop_cost: 0,
                prev_scripthashes: Vec::new(),
                source: TxSource::P2p,
                scope: QuarantineScope::acting(),
                quarantine_rule: None,
                prev_amounts: Vec::new(),
                prev_scripts: Vec::new(),
                sp_tweak: None,
            },
        );
        txid
    }

    fn in_pool(mp: &Mempool, txid: &Txid) -> bool {
        mp.inner.read().entries.contains_key(txid)
    }

    /// A transaction nothing has invalidated must survive the sweep. Without
    /// this every other case here would also pass against a `remove_for_reorg`
    /// that simply emptied the pool.
    #[test]
    fn reorg_leaves_a_still_valid_transaction_alone() {
        let op = outpoint(0xF0);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000))]);
        let txid = insert_raw(&mp, spend(op, 40_000, 0x30));
        mp.remove_for_reorg(&cs);
        assert!(
            in_pool(&mp, &txid),
            "a valid transaction was evicted by the reorg sweep"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mine `n` blocks onto the env's chain, so a case can sit at a tip above
    /// genesis. At tip 0 the only locktime below the cutoff is 0, which the
    /// `locktime > 0` guard short-circuits before the comparison — so the
    /// cutoff itself is unobservable there.
    fn advance_tip(cs: &ChainState, mp: &Mempool, n: usize) {
        for _ in 0..n {
            crate::mining::miner::mine_block_to_script(cs, mp, p2wpkh_spk(0x11))
                .expect("regtest block mines");
        }
    }

    /// (a) Locktime finality on the height branch. A locktime the next block
    /// cannot satisfy evicts — the case a reorg creates by moving the tip
    /// backwards past a transaction's locktime — and one the next block *can*
    /// satisfy does not.
    ///
    /// Both sides are needed, and both need a tip above genesis: the cutoff is
    /// `next_height`, so the value that separates it from `tip_height` is
    /// `locktime == tip_height`, and at tip 0 that is `0`, which never reaches
    /// the comparison.
    #[test]
    fn reorg_evicts_a_height_locktime_the_new_tip_cannot_satisfy() {
        let op = outpoint(0xF1);
        let op2 = outpoint(0xF2);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000)), (op2, coin(50_000))]);
        advance_tip(&cs, &mp, 1);
        let tip = cs.tip_height();
        assert_eq!(tip, 1, "the fixture needs a tip above genesis");

        // At the cutoff (locktime == next_height): non-final, evicted.
        let evicted = insert_raw(&mp, spend_with(op, 40_000, 0x31, 2, 0, tip + 1));
        // One below it (locktime == tip_height): final, kept. This is the
        // assertion that fails if the cutoff is loosened to `tip_height`.
        let kept = insert_raw(&mp, spend_with(op2, 40_000, 0x32, 2, 0, tip));

        mp.remove_for_reorg(&cs);

        assert!(
            !in_pool(&mp, &evicted),
            "an unsatisfiable height locktime survived the reorg"
        );
        assert!(
            in_pool(&mp, &kept),
            "a locktime the next block satisfies was evicted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// (a) again, on the time branch: a locktime at or above the new tip's MTP
    /// is non-final. The two branches take different cutoffs and a sweep that
    /// applied the height cutoff to both would pass the test above.
    #[test]
    fn reorg_evicts_a_time_locktime_at_the_new_tip_mtp() {
        // Two funded outpoints, not one: sharing an outpoint would put a
        // double spend in the pool, and pass 3's `spends.remove` would then
        // delete the surviving transaction's index row.
        let op = outpoint(0xF3);
        let op2 = outpoint(0xFE);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000)), (op2, coin(50_000))]);
        let tip_mtp = cs.get_median_time_past(1);
        assert!(
            tip_mtp >= 500_000_000,
            "regtest genesis time is a time locktime"
        );
        let evicted = insert_raw(&mp, spend_with(op, 40_000, 0x33, 2, 0, tip_mtp));
        let kept = insert_raw(&mp, spend_with(op2, 40_000, 0x34, 2, 0, tip_mtp - 1));

        mp.remove_for_reorg(&cs);

        assert!(
            !in_pool(&mp, &evicted),
            "a time locktime at the tip MTP survived the reorg"
        );
        assert!(
            in_pool(&mp, &kept),
            "a time locktime below the tip MTP was evicted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// (a) The `SEQUENCE_FINAL` escape hatch. Core's `IsFinalTx` disables
    /// locktime outright when every input is final, and the reorg sweep has to
    /// honour that too or it evicts transactions that are still valid.
    #[test]
    fn reorg_keeps_a_final_sequence_transaction_whatever_its_locktime() {
        let op = outpoint(0xF4);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000))]);
        let txid = insert_raw(&mp, spend_with(op, 40_000, 0x35, 2, 0xffff_ffff, 1_000_000));
        mp.remove_for_reorg(&cs);
        assert!(
            in_pool(&mp, &txid),
            "a final-sequence transaction was evicted for its locktime"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// (b) Coinbase maturity — the case #670 is about. A reorg that shortens
    /// the chain can leave a mempool transaction spending a coinbase that no
    /// longer has 100 confirmations.
    #[test]
    fn reorg_evicts_a_spend_of_a_now_immature_coinbase() {
        let op = outpoint(0xF5);
        let cb = Coin {
            amount: 50_000,
            script_pubkey: p2wpkh_spk(0x11),
            height: 0,
            coinbase: true,
            txseq: node_index::TXSEQ_UNKNOWN,
        };
        let (cs, mp, dir) = make_funded_env(&[(op, cb)]);
        // Sequence MAX and locktime 0 isolate maturity from the other guards.
        let txid = insert_raw(&mp, spend_with(op, 40_000, 0x36, 2, 0xffff_ffff, 0));
        mp.remove_for_reorg(&cs);
        assert!(
            !in_pool(&mp, &txid),
            "an immature coinbase spend survived the reorg"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// (b) The same coin, non-coinbase, must not be touched: maturity applies
    /// to coinbase outputs alone.
    #[test]
    fn reorg_keeps_a_spend_of_a_shallow_non_coinbase_coin() {
        let op = outpoint(0xF6);
        let (cs, mp, dir) = make_funded_env(&[(op, coin_at(50_000, 0))]);
        let txid = insert_raw(&mp, spend_with(op, 40_000, 0x37, 2, 0xffff_ffff, 0));
        mp.remove_for_reorg(&cs);
        assert!(
            in_pool(&mp, &txid),
            "a shallow non-coinbase spend was evicted as immature"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// (c) BIP 68 relative locks, which a reorg can unmeet by moving the
    /// spent coin's confirmation height forward relative to the new tip.
    #[test]
    fn reorg_evicts_an_unmet_bip68_height_lock() {
        let op = outpoint(0xF7);
        let (cs, mp, dir) = make_funded_env(&[(op, coin_at(50_000, 1))]);
        // Coin at height 1 evaluated at height 1: zero blocks elapsed.
        let evicted = insert_raw(&mp, spend_with(op, 40_000, 0x38, 2, 1, 0));
        mp.remove_for_reorg(&cs);
        assert!(
            !in_pool(&mp, &evicted),
            "an unmet BIP 68 height lock survived the reorg"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // The same lock against a coin one block older is met.
        let op2 = outpoint(0xF8);
        let (cs2, mp2, dir2) = make_funded_env(&[(op2, coin_at(50_000, 0))]);
        let kept = insert_raw(&mp2, spend_with(op2, 40_000, 0x39, 2, 1, 0));
        mp2.remove_for_reorg(&cs2);
        assert!(in_pool(&mp2, &kept), "a met BIP 68 height lock was evicted");
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// (c) BIP 68 against an *unconfirmed* parent, a separate branch from the
    /// confirmed-coin one above: an in-mempool parent is treated as confirming
    /// at `next_height`, so any nonzero height lock on it is unmet. The parent
    /// itself must survive, which is what isolates this from the descendant
    /// walk.
    #[test]
    fn reorg_evicts_an_unmet_bip68_lock_against_a_mempool_parent() {
        let op = outpoint(0xB0);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000))]);
        let parent = insert_raw(&mp, spend(op, 45_000, 0xA0));
        let prev = OutPoint {
            txid: parent,
            vout: 0,
        };
        let evicted = insert_raw(&mp, spend_with(prev, 40_000, 0xA1, 2, 1, 0));

        mp.remove_for_reorg(&cs);

        assert!(in_pool(&mp, &parent), "the valid parent was evicted");
        assert!(
            !in_pool(&mp, &evicted),
            "a height lock against an unconfirmed parent is unsatisfiable, but survived"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Control: a zero lock value on the same shape is met.
        let op2 = outpoint(0xB1);
        let (cs2, mp2, dir2) = make_funded_env(&[(op2, coin(50_000))]);
        let parent2 = insert_raw(&mp2, spend(op2, 45_000, 0xA2));
        let free = insert_raw(
            &mp2,
            spend_with(
                OutPoint {
                    txid: parent2,
                    vout: 0,
                },
                40_000,
                0xA3,
                2,
                0,
                0,
            ),
        );
        mp2.remove_for_reorg(&cs2);
        assert!(
            in_pool(&mp2, &free),
            "a zero lock value against a mempool parent was evicted"
        );
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// (c) BIP 68's *time* type (bit 22), which anchors on the spent coin's MTP
    /// rather than its height — a separate branch again, and the one a reorg
    /// disturbs by moving MTP backwards.
    #[test]
    fn reorg_evicts_an_unmet_bip68_time_lock() {
        // Coin at height 1: its MTP anchor equals the tip's, so zero seconds
        // have elapsed and one 512-second unit is unmet.
        let seq_time_1 = (1u32 << 22) | 1;
        let op = outpoint(0xB2);
        let (cs, mp, dir) = make_funded_env(&[(op, coin_at(50_000, 1))]);
        let evicted = insert_raw(&mp, spend_with(op, 40_000, 0xA4, 2, seq_time_1, 0));
        mp.remove_for_reorg(&cs);
        assert!(
            !in_pool(&mp, &evicted),
            "an unmet BIP 68 time lock survived the reorg"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // A coin at height 0 anchors at an empty MTP window, so the whole
        // genesis timestamp has "elapsed" and the same lock is met.
        let op2 = outpoint(0xB3);
        let (cs2, mp2, dir2) = make_funded_env(&[(op2, coin_at(50_000, 0))]);
        let kept = insert_raw(&mp2, spend_with(op2, 40_000, 0xA5, 2, seq_time_1, 0));
        mp2.remove_for_reorg(&cs2);
        assert!(in_pool(&mp2, &kept), "a met BIP 68 time lock was evicted");
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// (c) BIP 68 does not apply below version 2, so a version-1 transaction
    /// carrying the identical sequence must survive.
    #[test]
    fn reorg_does_not_apply_bip68_to_a_version_1_transaction() {
        let op = outpoint(0xF9);
        let (cs, mp, dir) = make_funded_env(&[(op, coin_at(50_000, 1))]);
        let txid = insert_raw(&mp, spend_with(op, 40_000, 0x3A, 1, 1, 0));
        mp.remove_for_reorg(&cs);
        assert!(
            in_pool(&mp, &txid),
            "BIP 68 was enforced against a version-1 transaction"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// (d) The input is simply gone: the coin was created by a block the
    /// reorg disconnected and never reappeared. Nothing else in the sweep
    /// covers this, and it is the most common real cause.
    #[test]
    fn reorg_evicts_a_spend_of_a_coin_the_reorg_removed() {
        // No coins funded at all, so the prevout resolves nowhere.
        let (cs, mp, dir) = make_funded_env(&[]);
        let txid = insert_raw(&mp, spend(outpoint(0xFA), 40_000, 0x3B));
        mp.remove_for_reorg(&cs);
        assert!(
            !in_pool(&mp, &txid),
            "a spend of a vanished coin survived the reorg"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pass 2: descendants go with their ancestor. A child is not individually
    /// invalid — its parent is in the mempool, so it inherits — and would be
    /// left behind spending a transaction that no longer exists.
    #[test]
    fn reorg_evicts_the_whole_descendant_subgraph() {
        let (cs, mp, dir) = make_funded_env(&[]);
        // Parent spends a coin that does not exist -> directly invalid.
        let parent_tx = spend(outpoint(0xFB), 40_000, 0x3C);
        let parent = insert_raw(&mp, parent_tx);
        let child = insert_raw(
            &mp,
            spend(
                OutPoint {
                    txid: parent,
                    vout: 0,
                },
                30_000,
                0x3D,
            ),
        );
        let grandchild = insert_raw(
            &mp,
            spend(
                OutPoint {
                    txid: child,
                    vout: 0,
                },
                20_000,
                0x3E,
            ),
        );

        mp.remove_for_reorg(&cs);

        assert!(!in_pool(&mp, &parent), "the invalid parent survived");
        assert!(
            !in_pool(&mp, &child),
            "the child of an evicted parent survived"
        );
        assert!(
            !in_pool(&mp, &grandchild),
            "the descendant walk stopped after one level"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pass 3: eviction has to undo the bookkeeping, not just drop the entry.
    /// A stale `spends` row makes the outpoint look double-spent to the next
    /// admission, so a valid replacement would be refused as a conflict.
    #[test]
    fn reorg_eviction_clears_the_spends_index_and_byte_accounting() {
        let op = outpoint(0xFC);
        let (cs, mp, dir) = make_funded_env(&[]);
        let tx = spend(op, 40_000, 0x3F);
        let txid = insert_raw(&mp, tx.clone());
        // Seed with slack, and assert the sweep lands on exactly the slack.
        // `account_remove` saturates, so `total_bytes == 0` would also hold for
        // any subtrahend at or above the real size -- a size/weight confusion
        // would pass. Releasing too much has to fail here, not just too little.
        const SLACK: usize = 10_000;
        let size = bitcoin::consensus::serialize(&tx).len();
        {
            let mut inner = mp.inner.write();
            inner.total_bytes = size + SLACK;
        }

        mp.remove_for_reorg(&cs);

        let inner = mp.inner.read();
        assert!(!inner.entries.contains_key(&txid));
        assert!(
            !inner.spends.contains_key(&op),
            "the evicted transaction left its outpoint marked as spent"
        );
        assert_eq!(
            inner.total_bytes,
            SLACK,
            "eviction released {} bytes, not the transaction's {size}",
            (size + SLACK).saturating_sub(inner.total_bytes)
        );
        drop(inner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The eviction must be reported. `EvictReason::Reorg` is what tells a
    /// streaming client its transaction is gone for a reason it can act on,
    /// as opposed to having been mined.
    #[test]
    fn reorg_eviction_emits_a_reorg_evict_event() {
        let (cs, mp, dir) = make_funded_env(&[]);
        let (event_tx, mut rx) = tokio::sync::broadcast::channel::<MempoolEvent>(16);
        mp.set_event_sender(event_tx);
        let txid = insert_raw(&mp, spend(outpoint(0xFD), 40_000, 0x40));

        mp.remove_for_reorg(&cs);

        let mut seen = None;
        while let Ok(ev) = rx.try_recv() {
            if let MempoolEvent::LeaveEvicted {
                txid: t, reason, ..
            } = ev
            {
                seen = Some((t, reason));
            }
        }
        assert_eq!(
            seen,
            Some((txid, EvictReason::Reorg)),
            "the reorg sweep evicted silently"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- accept_package / ephemeral dust (Core's ephemeral_policy.cpp) ----
    //
    // `accept_package` had no test of its own: `package_well_formedness_matches_core`
    // covers the pre-flight shape checks, and nothing at all reached the
    // ephemeral-dust policy those checks guard. The whole point of that policy
    // is that it relaxes the dust rule *conditionally*, so a test that only
    // shows the happy path would also pass against a version that relaxed it
    // unconditionally -- which is why every refusal below is a case of its own.

    /// A transaction spending `prevs` and paying `outs` as `(value, tag)`.
    fn tx_from(prevs: &[OutPoint], outs: &[(u64, u8)]) -> Transaction {
        use bitcoin::blockdata::locktime::absolute::LockTime;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness, transaction};
        Transaction {
            version: transaction::Version(2),
            lock_time: LockTime::ZERO,
            input: prevs
                .iter()
                .map(|p| TxIn {
                    previous_output: *p,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: outs
                .iter()
                .map(|&(value, tag)| TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: p2wpkh_spk(tag),
                })
                .collect(),
        }
    }

    /// Like [`make_funded_env`] but with a real minimum relay fee.
    ///
    /// `make_funded_env` sets `min_fee_rate: 0`, which makes the generic
    /// fallback in `accept_package` report a bare `"dust"` — the same string
    /// the at-most-one-dust rule reports. With a real floor the fallback says
    /// `min relay fee not met` instead, so the two are distinguishable and a
    /// test can pin which one fired.
    fn make_package_env(coins: &[(OutPoint, Coin)]) -> (ChainState, Mempool, std::path::PathBuf) {
        let (cs, mp, dir) = make_funded_env(coins);
        mp.reload_policy(MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 1_000,
            dust_relay_fee: 3_000,
            ..Default::default()
        });
        (cs, mp, dir)
    }

    /// A P2WPKH output below this is dust; at or above it is not. Derived from
    /// the policy the pool actually applies rather than restated, so a change
    /// to the threshold moves these fixtures with it instead of silently
    /// turning the dust in them into ordinary outputs.
    fn p2wpkh_dust_threshold() -> u64 {
        policy::dust_threshold(&p2wpkh_spk(0x11))
    }

    /// `tx` with a one-block relative lock on every input: final only once
    /// what it spends has a confirmation, so acceptance refuses it as
    /// `non-BIP68-final` while its parent is in the mempool.
    fn bip68_locked(mut tx: Transaction) -> Transaction {
        for input in &mut tx.input {
            input.sequence = bitcoin::Sequence(1);
        }
        tx
    }

    fn err_of(results: &serde_json::Map<String, serde_json::Value>, tx: &Transaction) -> String {
        results
            .get(&tx.compute_wtxid().to_string())
            .and_then(|v| v.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("<no error reported>")
            .to_string()
    }

    /// The policy itself: a zero-fee parent carrying one dust output is
    /// admitted when a child in the same package spends that dust.
    #[test]
    fn a_zero_fee_dust_parent_is_accepted_when_its_child_spends_the_dust() {
        let op = outpoint(0xC0);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        // Zero fee: the outputs sum to the input exactly.
        let parent = tx_from(&[op], &[(dust, 0x50), (50_000 - dust, 0x51)]);
        let parent_txid = parent.compute_txid();
        // The child sweeps the dust along with the parent's other output, and
        // pays the package's fee.
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(40_000, 0x52)],
        );
        let child_txid = child.compute_txid();

        let (msg, results) =
            mp.accept_package(vec![parent.clone(), child.clone()], &cs, &NoopVerifier);

        assert_eq!(msg, "success", "package rejected: {results:?}");
        assert!(
            in_pool(&mp, &parent_txid),
            "the ephemeral dust parent was not accepted"
        );
        assert!(in_pool(&mp, &child_txid), "the child was not accepted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The child only has to sweep the dust. One that spends nothing else of
    /// the parent, and funds itself from a coin of its own, keeps its parent:
    /// unwinding it would leave the accepted child spending an output nothing
    /// provides.
    #[test]
    fn a_child_sweeping_only_the_dust_keeps_its_parent() {
        let op = outpoint(0xCA);
        let funding = outpoint(0xCB);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000)), (funding, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(&[op], &[(dust, 0x50), (50_000 - dust, 0x51)]);
        let parent_txid = parent.compute_txid();
        // Output 0 is the dust; output 1 is left for later.
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                funding,
            ],
            &[(dust + 50_000 - 2_000, 0x52)],
        );
        let child_txid = child.compute_txid();

        let (msg, results) =
            mp.accept_package(vec![parent.clone(), child.clone()], &cs, &NoopVerifier);

        assert_eq!(msg, "success", "package rejected: {results:?}");
        assert!(
            in_pool(&mp, &parent_txid),
            "the parent was unwound: {results:?}"
        );
        assert!(
            in_pool(&mp, &child_txid),
            "the child was not accepted: {results:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A dust parent that is already confirmed has no dust left to strand.
    /// Resubmitted with a child that spends only its ordinary output, the
    /// parent cannot enter (its input is spent), and the child, accepted on
    /// its own, is not refused for the dust. In Core the parent fails
    /// `PreChecks` (`txn-already-known`), so `CheckEphemeralSpends` never
    /// judges the child. Only the child's outcome is pinned here: satd's
    /// package-level answer for the parent differs from Core's.
    #[test]
    fn an_accepted_child_of_a_confirmed_dust_parent_is_not_refused() {
        let op = outpoint(0xCC);
        let dust = p2wpkh_dust_threshold() - 1;
        let parent = tx_from(&[op], &[(dust, 0x50), (50_000 - dust, 0x51)]);
        let parent_txid = parent.compute_txid();
        let (dust_out, rest_out) = (
            OutPoint {
                txid: parent_txid,
                vout: 0,
            },
            OutPoint {
                txid: parent_txid,
                vout: 1,
            },
        );
        // Mined: its outputs are coins, and the coin it spent is gone.
        let (cs, mp, dir) =
            make_package_env(&[(dust_out, coin(dust)), (rest_out, coin(50_000 - dust))]);
        let child = tx_from(&[rest_out], &[(40_000, 0x55)]);
        let child_txid = child.compute_txid();

        let (_msg, results) =
            mp.accept_package(vec![parent.clone(), child.clone()], &cs, &NoopVerifier);

        assert!(
            in_pool(&mp, &child_txid),
            "the child was not accepted: {results:?}"
        );
        assert!(
            !in_pool(&mp, &parent_txid),
            "a confirmed parent entered the mempool"
        );
        assert_eq!(
            err_of(&results, &child),
            "<no error reported>",
            "{results:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #981: the dust parent, admitted through the fee-bypass path, takes
    /// its entry time from the pool's clock like the child does, so under
    /// `setmocktime` both read the mock. It used the system clock.
    #[test]
    fn a_zero_fee_dust_parent_takes_its_entry_time_from_the_mock_clock() {
        let op = outpoint(0xC4);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;
        let parent = tx_from(&[op], &[(dust, 0x56), (50_000 - dust, 0x57)]);
        let parent_txid = parent.compute_txid();
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(40_000, 0x58)],
        );
        let child_txid = child.compute_txid();

        // A mock just in the past, and held as briefly as possible: see
        // `time::tests` for why a concurrent test cannot be harmed by one.
        let mock = crate::time::now_secs() - 60;
        let times = {
            let _clock = crate::time::CLOCK_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            crate::time::set_mock_time(Some(mock));
            let (msg, results) = mp.accept_package(vec![parent, child], &cs, &NoopVerifier);
            crate::time::set_mock_time(None);
            assert_eq!(msg, "success", "package rejected: {results:?}");
            let inner = mp.inner.read();
            (
                inner.entries[&parent_txid].time,
                inner.entries[&child_txid].time,
            )
        };
        assert_eq!(
            times,
            (mock, mock),
            "(parent, child) entry times under setmocktime"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The condition the policy hangs on. A child that spends the parent but
    /// leaves the dust behind is exactly what ephemeral dust exists to
    /// prevent: the dust would be stranded in the UTXO set forever.
    #[test]
    fn a_child_that_leaves_the_dust_unspent_fails_the_package() {
        let op = outpoint(0xC1);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(&[op], &[(dust, 0x53), (50_000 - dust, 0x54)]);
        let parent_txid = parent.compute_txid();
        // Spends output 1 only, leaving the dust at output 0.
        let child = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 1,
            }],
            &[(40_000, 0x55)],
        );

        let (msg, results) =
            mp.accept_package(vec![parent.clone(), child.clone()], &cs, &NoopVerifier);

        // Core reports this as a property of the package, not of one member:
        // `CheckEphemeralSpends` failing sets `PCKG_TX, "unspent-dust"`, and it
        // is checked before any per-member policy failure can be reported.
        assert_eq!(msg, "unspent-dust", "{results:?}");
        assert!(
            err_of(&results, &child).contains("missing-ephemeral-spends"),
            "wrong reason: {}",
            err_of(&results, &child)
        );
        assert!(
            !in_pool(&mp, &parent_txid),
            "the dust parent entered with its dust unspent"
        );
        assert!(
            !in_pool(&mp, &child.compute_txid()),
            "the offending child entered"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core requires the dust-carrying transaction to be zero-fee, so that the
    /// child is the only thing paying for it and therefore has to exist. A
    /// dust parent that pays its own way could sit in the mempool alone.
    #[test]
    fn a_dust_parent_that_pays_a_fee_is_refused() {
        let op = outpoint(0xC2);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        // 900 sat short of the input: a real fee.
        let parent = tx_from(&[op], &[(dust, 0x56), (50_000 - dust - 900, 0x57)]);
        let parent_txid = parent.compute_txid();
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(40_000, 0x58)],
        );

        let (msg, results) = mp.accept_package(vec![parent.clone(), child], &cs, &NoopVerifier);

        assert_eq!(msg, "transaction failed", "{results:?}");
        assert!(
            err_of(&results, &parent).contains("must be 0-fee"),
            "wrong reason: {}",
            err_of(&results, &parent)
        );
        assert!(
            !in_pool(&mp, &parent_txid),
            "a fee-paying dust parent entered the mempool"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core allows at most one ephemeral dust output. Two is an ordinary dust
    /// violation again, however the package is shaped.
    #[test]
    fn a_parent_with_two_dust_outputs_is_refused() {
        let op = outpoint(0xC3);
        // A real min relay fee, so the generic fallback would say
        // `min relay fee not met` rather than the same bare `"dust"` this rule
        // reports — without that, deleting the rule leaves the test green.
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(
            &[op],
            &[(dust, 0x59), (dust, 0x5A), (50_000 - 2 * dust, 0x5B)],
        );
        let parent_txid = parent.compute_txid();
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 2,
                },
            ],
            &[(40_000, 0x5C)],
        );

        let (msg, results) = mp.accept_package(vec![parent.clone(), child], &cs, &NoopVerifier);

        assert_eq!(msg, "transaction failed", "{results:?}");
        assert_eq!(err_of(&results, &parent), "dust");
        assert!(
            !in_pool(&mp, &parent_txid),
            "a two-dust parent entered the mempool"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A dust parent submitted on its own has no child to spend the dust, so
    /// it must not enter -- and the package reports why rather than claiming
    /// success over an empty result. Core judges a one-transaction package as
    /// that transaction, so it is refused for its zero fee
    /// (`AcceptPackage`'s `package.size() == 1`), before any dust check.
    #[test]
    fn a_lone_dust_parent_is_not_accepted() {
        let op = outpoint(0xC4);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(&[op], &[(dust, 0x5D), (50_000 - dust, 0x5E)]);
        let parent_txid = parent.compute_txid();

        let (msg, results) = mp.accept_package(vec![parent.clone()], &cs, &NoopVerifier);

        assert_eq!(msg, "transaction failed", "{results:?}");
        assert!(
            err_of(&results, &parent).starts_with("min relay fee not met, 0 < "),
            "{results:?}"
        );
        assert!(
            !in_pool(&mp, &parent_txid),
            "a lone dust parent entered the mempool"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The parent is admitted on the strength of a child that has not been
    /// through acceptance yet. If that child is then refused, the parent must
    /// not be left behind: a zero-fee transaction sitting in the mempool with
    /// its dust stranded in the UTXO set is the one outcome the whole policy
    /// exists to prevent, and nothing pays to have it there.
    ///
    /// Core cannot reach this state — it validates the package and only then
    /// commits — so this is satd's incremental acceptance having to undo
    /// itself.
    #[test]
    fn a_dust_parent_does_not_outlive_the_child_that_was_to_sweep_it() {
        let op = outpoint(0xC6);
        // A real min relay fee is what refuses the child here.
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(&[op], &[(dust, 0x61), (50_000 - dust, 0x62)]);
        let parent_txid = parent.compute_txid();
        // Sweeps the dust and pays for both, so the parent is admitted — but
        // a relative lock on its unconfirmed parent makes it non-final, which
        // acceptance finds only once the parent is in the pool.
        let child = bip68_locked(tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(40_000, 0x63)],
        ));
        let child_txid = child.compute_txid();

        let (msg, results) = mp.accept_package(vec![parent, child.clone()], &cs, &NoopVerifier);

        assert!(
            !in_pool(&mp, &child_txid),
            "the non-final child was accepted: {results:?}"
        );
        assert_eq!(err_of(&results, &child), "non-BIP68-final", "{results:?}");
        assert!(
            !in_pool(&mp, &parent_txid),
            "a zero-fee dust parent was left in the mempool with its dust unswept: {results:?}"
        );
        assert_eq!(msg, "unspent-dust", "{results:?}");

        // The bookkeeping has to be undone with it, or the parent's outpoint
        // stays marked spent and a replacement reads as a conflict.
        let inner = mp.inner.read();
        assert!(
            !inner.spends.contains_key(&op),
            "the unwound parent left its input marked as spent"
        );
        assert_eq!(
            inner.total_bytes, 0,
            "the unwound parent's bytes were not released"
        );
        drop(inner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Why unwinding the parent alone is enough: a sibling that spends the
    /// parent's ordinary output without sweeping its dust is refused by the
    /// children loop, so it never becomes an orphan when the parent goes. That
    /// is also Core's rule -- `CheckEphemeralSpends` gathers dust from
    /// in-mempool parents too, not just in-package ones.
    #[test]
    fn unwinding_a_dust_parent_leaves_no_orphan_behind() {
        let op = outpoint(0xC7);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        // Three outputs, so the sweeper and the sibling spend different ones.
        // Sharing one would be `conflict-in-package`, and the package would be
        // refused before any of this ran.
        let parent = tx_from(
            &[op],
            &[(dust, 0x64), (25_000, 0x65), (50_000 - dust - 25_000, 0x66)],
        );
        let parent_txid = parent.compute_txid();
        // Names the dust, so the parent is admitted — then refused for its fee.
        let sweeper = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(dust + 25_000 - 1, 0x67)],
        );
        // Pays properly and conflicts with nobody, but leaves the dust alone.
        let sibling = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 2,
            }],
            &[(20_000, 0x68)],
        );
        let sibling_txid = sibling.compute_txid();

        let (msg, results) =
            mp.accept_package(vec![parent, sweeper, sibling.clone()], &cs, &NoopVerifier);

        // Guards the fixture: any well-formedness refusal would short-circuit
        // the whole function and make every assertion below vacuously true.
        assert_eq!(
            msg, "unspent-dust",
            "the package never reached the dust policy: {results:?}"
        );
        assert!(
            err_of(&results, &sibling).contains("missing-ephemeral-spends"),
            "the sibling was not refused for leaving the dust: {}",
            err_of(&results, &sibling)
        );
        assert!(
            !in_pool(&mp, &parent_txid),
            "the dust parent survived: {results:?}"
        );
        assert!(
            !in_pool(&mp, &sibling_txid),
            "a transaction that left the dust unswept was accepted: {results:?}"
        );
        // Nothing at all is left, so unwinding the parent cannot orphan anyone.
        assert_eq!(mp.inner.read().entries.len(), 0, "{results:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The rolling minimum must not break the ephemeral-dust package form.
    /// A zero-fee dust parent fails *some* fee floor by construction — which
    /// one is an accident of whether the pool has evicted anything yet — and
    /// the deferral that lets its sweeping child pay for it keyed on the
    /// static floor's rejection alone. Once an eviction raised the rolling
    /// minimum, the parent took a different exit and was failed outright,
    /// stranding a funded child with no input.
    #[test]
    fn an_ephemeral_dust_package_still_lands_after_eviction_raised_the_floor() {
        let op = outpoint(0xC9);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        // An eviction has raised the rolling minimum well above the parent's
        // (zero) feerate, as `TrimToSize` does on a full pool.
        mp.inner.write().rolling.lock().package_removed(20_000);
        assert!(mp.min_fee() >= 20_000, "the fixture needs a raised floor");

        let parent = tx_from(
            &[op],
            &[(dust, 0x75), (25_000, 0x76), (50_000 - dust - 25_000, 0x77)],
        );
        let parent_txid = parent.compute_txid();
        // Pays for both at the raised floor: Core holds the package's
        // combined feerate to it.
        let sweeper = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(10_000, 0x78)],
        );
        let sweeper_txid = sweeper.compute_txid();
        let (msg, results) = mp.accept_package(vec![parent, sweeper], &cs, &NoopVerifier);
        assert_eq!(msg, "success", "{results:?}");
        assert!(
            in_pool(&mp, &parent_txid),
            "the dust parent was refused: {results:?}"
        );
        assert!(
            in_pool(&mp, &sweeper_txid),
            "the sweeping child was stranded: {results:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core runs `CheckEphemeralSpends` on the single-transaction path too, so
    /// a transaction submitted on its own cannot spend around a resident dust
    /// parent's dust. Without it, the invariant the package path maintains
    /// holds only by coincidence of the current call graph.
    #[test]
    fn a_lone_transaction_cannot_spend_around_a_resident_parents_dust() {
        let op = outpoint(0xC8);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        // Get a dust parent legitimately resident, via a package that sweeps.
        let parent = tx_from(
            &[op],
            &[(dust, 0x70), (25_000, 0x71), (50_000 - dust - 25_000, 0x72)],
        );
        let parent_txid = parent.compute_txid();
        let sweeper = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(20_000, 0x73)],
        );
        let (msg, results) = mp.accept_package(vec![parent, sweeper], &cs, &NoopVerifier);
        assert_eq!(msg, "success", "{results:?}");
        assert!(
            in_pool(&mp, &parent_txid),
            "the fixture needs a resident dust parent"
        );

        // Now, separately: a transaction spending the parent's *other* output
        // and leaving the dust behind.
        let around = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 2,
            }],
            &[(20_000, 0x74)],
        );
        let r = mp.accept_transaction(around, &cs, &NoopVerifier, TxSource::Rpc, false);
        assert!(
            matches!(r, Err(MempoolError::MissingEphemeralSpends(_))),
            "a lone transaction spent around the parent's dust: {r:?}"
        );
        assert_eq!(
            r.unwrap_err().reject_reason(),
            "missing-ephemeral-spends",
            "wrong reject reason"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core answers with an entry for **every** submitted wtxid. When the
    /// package aborts before any per-transaction work, each carries
    /// `package-not-validated` (`rpc/mempool.cpp`); satd returned an empty
    /// map, so a caller keying its bookkeeping off `tx-results` could not tell
    /// which of its transactions the node had even looked at.
    #[test]
    fn a_package_that_never_ran_still_reports_every_member() {
        let op = outpoint(0xF0);
        let (cs, mp, dir) = make_package_env(&[(op, coin(100_000))]);

        // Two members spending one outpoint: refused as `conflict-in-package`
        // before anything is validated.
        let a = tx_from(&[op], &[(90_000, 0xC5)]);
        let b = tx_from(&[op], &[(80_000, 0xC6)]);
        let r = mp.accept_package_with(vec![a.clone(), b.clone()], &cs, &NoopVerifier, None);

        assert_eq!(r.package_msg, "conflict-in-package");
        assert_eq!(r.tx_results.len(), 2, "{:?}", r.tx_results);
        for tx in [&a, &b] {
            let entry = &r.tx_results[&tx.compute_wtxid().to_string()];
            assert_eq!(entry["error"], serde_json::json!("package-not-validated"));
            assert_eq!(
                entry["txid"],
                serde_json::json!(tx.compute_txid().to_string())
            );
        }
        assert!(r.replaced.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An accepted member carries Core's `effective-feerate` and
    /// `effective-includes` — what the package was actually judged by, and the
    /// wtxids that went into it. satd reported only `base`.
    ///
    /// Both members here pay their own way, so each is accepted on its own
    /// (`AcceptSubPackage({tx})` in Core's `AcceptPackage`) and its
    /// `effective-includes` is its own wtxid alone. One package-wide feerate
    /// stamped on every member was the first shape of this, and it is wrong:
    /// Core's is per result.
    #[test]
    fn an_accepted_member_reports_the_effective_feerate() {
        let op = outpoint(0xF1);
        let (cs, mp, dir) = make_package_env(&[(op, coin(100_000))]);

        let parent = tx_from(&[op], &[(90_000, 0xC7)]);
        let parent_txid = parent.compute_txid();
        let child = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 0,
            }],
            &[(80_000, 0xC8)],
        );
        let wtxids: Vec<String> = [&parent, &child]
            .iter()
            .map(|t| t.compute_wtxid().to_string())
            .collect();

        let r = mp.accept_package_with(
            vec![parent.clone(), child.clone()],
            &cs,
            &NoopVerifier,
            None,
        );
        assert_eq!(r.package_msg, "success", "{:?}", r.tx_results);
        for w in &wtxids {
            let fees = &r.tx_results[w]["fees"];
            assert!(!fees["base"].is_null(), "{fees}");
            assert!(
                !fees["effective-feerate"].is_null(),
                "no effective-feerate: {fees}"
            );
            assert_eq!(
                fees["effective-includes"],
                serde_json::json!([w]),
                "a member accepted on its own is judged by itself alone"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The members that go through the deferred parent/child path are judged
    /// together — Core's subpackage evaluation — so they share one
    /// `effective-feerate` over the set and `effective-includes` names every
    /// wtxid in it. The fixture is the ephemeral-dust 1P1C: the parent pays
    /// nothing and is only in because of the child.
    #[test]
    fn deferred_members_share_the_subpackage_feerate() {
        let op = outpoint(0xF4);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(&[op], &[(dust, 0xD0), (50_000 - dust, 0xD1)]);
        let parent_txid = parent.compute_txid();
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(40_000, 0xD2)],
        );
        let wtxids: HashSet<String> = [&parent, &child]
            .iter()
            .map(|t| t.compute_wtxid().to_string())
            .collect();

        let r = mp.accept_package_with(
            vec![parent.clone(), child.clone()],
            &cs,
            &NoopVerifier,
            None,
        );
        assert_eq!(r.package_msg, "success", "{:?}", r.tx_results);

        let mut rates = HashSet::new();
        for w in &wtxids {
            let fees = &r.tx_results[w]["fees"];
            let listed: HashSet<String> = fees["effective-includes"]
                .as_array()
                .expect("array")
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            assert_eq!(listed, wtxids, "both were judged together: {fees}");
            rates.insert(fees["effective-feerate"].to_string());
        }
        assert_eq!(rates.len(), 1, "one feerate for the set: {rates:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A member already in the mempool is Core's `MEMPOOL_ENTRY`: `vsize` and
    /// `fees.base` are reported, `effective-feerate` and `effective-includes`
    /// are not, because the node cannot know what it was judged by when it
    /// first came in (`rpc/mempool.cpp`). And it is not held to the caller's
    /// `maxfeerate`, which is a ceiling on what the call may *admit*.
    #[test]
    fn a_resident_member_reports_base_but_not_an_effective_feerate() {
        let op = outpoint(0xF5);
        let (cs, mp, dir) = make_package_env(&[(op, coin(100_000))]);

        // 50_000 sats over ~113 vbytes is ~440_000 sat/kvB — far above the
        // ceiling the package is submitted under.
        let parent = tx_from(&[op], &[(50_000, 0xD3)]);
        let parent_txid = parent.compute_txid();
        let parent_wtxid = parent.compute_wtxid().to_string();
        mp.accept_transaction(parent.clone(), &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("parent");

        let child = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 0,
            }],
            &[(49_000, 0xD4)],
        );
        let child_wtxid = child.compute_wtxid().to_string();
        let r = mp.accept_package_with(vec![parent, child], &cs, &NoopVerifier, Some(100_000));
        assert_eq!(r.package_msg, "success", "{:?}", r.tx_results);

        let resident = &r.tx_results[&parent_wtxid];
        assert!(
            resident["error"].is_null(),
            "a resident member is not refused: {resident}"
        );
        assert!(!resident["vsize"].is_null(), "{resident}");
        assert!(!resident["fees"]["base"].is_null(), "{resident}");
        assert!(
            resident["fees"]["effective-feerate"].is_null()
                && resident["fees"]["effective-includes"].is_null(),
            "a resident member has no effective feerate: {resident}"
        );

        let fresh = &r.tx_results[&child_wtxid]["fees"];
        assert_eq!(
            fresh["effective-includes"],
            serde_json::json!([child_wtxid]),
            "{fresh}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `maxfeerate` is the caller's own ceiling. Core threads it into
    /// `PreChecks` as `m_client_maxfeerate` and refuses the member *before*
    /// admitting it; satd parsed the argument and answered `-8 not yet
    /// applied`, so a client asking for protection got none.
    #[test]
    fn maxfeerate_refuses_a_member_before_it_reaches_the_mempool() {
        let op = outpoint(0xF2);
        let (cs, mp, dir) = make_package_env(&[(op, coin(100_000))]);

        // 50_000 sats over ~113 vbytes is ~440_000 sat/kvB.
        let tx = tx_from(&[op], &[(50_000, 0xC9)]);
        let txid = tx.compute_txid();
        let r = mp.accept_package_with(vec![tx.clone()], &cs, &NoopVerifier, Some(1_000));

        // Core's string is its `TxValidationState` one (`validation.cpp`);
        // `rpc_packages.py` asserts it verbatim.
        assert_eq!(
            r.tx_results[&tx.compute_wtxid().to_string()]["error"],
            serde_json::json!("max feerate exceeded")
        );
        assert!(
            !in_pool(&mp, &txid),
            "a refused transaction reached the mempool"
        );
        // The refusal is the package's verdict as well: Core sets `PCKG_TX,
        // "transaction failed"` alongside the member's error, and
        // `rpc_packages.py` asserts both. A caller that keys "retry?" off
        // `package_msg` read `success` here for a package nothing of which
        // was admitted.
        assert_eq!(r.package_msg, "transaction failed", "{:?}", r.tx_results);

        // …and the same package under a ceiling it clears is accepted, so the
        // refusal is the ceiling and not the transaction.
        let r = mp.accept_package_with(vec![tx], &cs, &NoopVerifier, Some(10_000_000));
        assert_eq!(r.package_msg, "success", "{:?}", r.tx_results);
        assert!(in_pool(&mp, &txid));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The ceiling is judged per member, so an ordinary parent under it is
    /// admitted on its own while its child above it is refused — Core's
    /// `AcceptPackage` admits the parent in single-transaction evaluation and
    /// quits early on the child. The package's verdict is still
    /// `transaction failed`: half a package is not `success`.
    #[test]
    fn maxfeerate_refusing_one_member_fails_the_package() {
        let op = outpoint(0xF6);
        let (cs, mp, dir) = make_package_env(&[(op, coin(100_000))]);

        // 1_000 sats over ~82 vbytes is ~12_000 sat/kvB: under the ceiling.
        let parent = tx_from(&[op], &[(99_000, 0xD5)]);
        let parent_txid = parent.compute_txid();
        let parent_wtxid = parent.compute_wtxid().to_string();
        // 50_000 sats over ~82 vbytes is ~610_000 sat/kvB: over it.
        let child = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 0,
            }],
            &[(49_000, 0xD6)],
        );
        let child_txid = child.compute_txid();
        let child_wtxid = child.compute_wtxid().to_string();

        let r = mp.accept_package_with(vec![parent, child], &cs, &NoopVerifier, Some(100_000));
        assert_eq!(r.package_msg, "transaction failed", "{:?}", r.tx_results);
        assert!(
            r.tx_results[&parent_wtxid]["error"].is_null(),
            "{:?}",
            r.tx_results
        );
        assert_eq!(
            r.tx_results[&child_wtxid]["error"],
            serde_json::json!("max feerate exceeded"),
            "{:?}",
            r.tx_results
        );
        assert!(
            in_pool(&mp, &parent_txid),
            "the parent under the ceiling is admitted"
        );
        assert!(
            !in_pool(&mp, &child_txid),
            "the child over the ceiling is not"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `replaced-transactions` is a field Core always emits.
    /// `accept_package` returned no replaced set at all, so it could not be
    /// filled.
    #[test]
    fn a_package_reports_what_it_replaced() {
        let op = outpoint(0xF3);
        let (cs, mp, dir) = make_package_env(&[(op, coin(100_000))]);

        let mut original = tx_from(&[op], &[(95_000, 0xCA)]);
        original.input[0].sequence = bitcoin::Sequence::from_consensus(0xffff_fffd);
        let original_txid = original.compute_txid();
        mp.accept_transaction(original, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("original");

        // A child of the original goes with it: Core's set is
        // `m_all_conflicts`, conflicts and descendants, and the child is in
        // fact gone afterwards.
        let child = tx_from(
            &[OutPoint {
                txid: original_txid,
                vout: 0,
            }],
            &[(90_000, 0xCC)],
        );
        let child_txid = child.compute_txid();
        mp.accept_transaction(child, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("child");

        // Same outpoint, far more fee.
        let replacement = tx_from(&[op], &[(50_000, 0xCB)]);
        let r = mp.accept_package_with(vec![replacement], &cs, &NoopVerifier, None);

        assert_eq!(r.package_msg, "success", "{:?}", r.tx_results);
        assert_eq!(
            r.replaced.iter().copied().collect::<HashSet<_>>(),
            HashSet::from([original_txid, child_txid]),
            "{:?}",
            r.replaced
        );
        assert!(!in_pool(&mp, &original_txid));
        assert!(!in_pool(&mp, &child_txid));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unwound ephemeral parent is not in the mempool, so it must not be
    /// reported with a `vsize` and `fees` as though it were. The unwind
    /// cleared `accepted_txids` but not `accepted_results`, which is what the
    /// result assembly reads — so `submitpackage` answered `unspent-dust` at
    /// the package level while telling the submitter its parent had gone in.
    ///
    /// The fixture is `unwinding_a_dust_parent_leaves_no_orphan_behind`'s: the
    /// parent *is* admitted, on the strength of a sweeper that names its dust,
    /// and the sweeper is then refused for its fee. A parent whose dust no
    /// package member names is never admitted in the first place, so it never
    /// reaches the unwind and would prove nothing here.
    #[test]
    fn an_unwound_dust_parent_is_not_reported_as_accepted() {
        let op = outpoint(0xF4);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(
            &[op],
            &[(dust, 0xCC), (25_000, 0xCD), (50_000 - dust - 25_000, 0xCE)],
        );
        let parent_txid = parent.compute_txid();
        // Names the dust, so the parent is admitted — then refused for its fee.
        let sweeper = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(dust + 25_000 - 1, 0xCF)],
        );
        let sibling = tx_from(
            &[OutPoint {
                txid: parent_txid,
                vout: 2,
            }],
            &[(20_000, 0xD9)],
        );

        let r = mp.accept_package_with(
            vec![parent.clone(), sweeper, sibling],
            &cs,
            &NoopVerifier,
            None,
        );
        assert_eq!(r.package_msg, "unspent-dust", "{:?}", r.tx_results);
        assert!(
            !in_pool(&mp, &parent_txid),
            "the parent survived: {:?}",
            r.tx_results
        );

        let entry = &r.tx_results[&parent.compute_wtxid().to_string()];
        assert!(
            entry.get("vsize").is_none() && entry.get("fees").is_none(),
            "an unwound parent was reported as accepted: {entry}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core runs `PreCheckEphemeralTx` from `PreChecks`, which both
    /// `AcceptSingleTransaction` and `AcceptMultipleTransactions` go through,
    /// so `sendrawtransaction` refuses a fee-paying dusty transaction exactly
    /// as `submitpackage` does. satd used to enforce this only inside
    /// `accept_package`, leaving the single-transaction path to reject *all*
    /// dust for an unrelated reason.
    #[test]
    fn a_fee_paying_dust_transaction_is_refused_on_the_single_tx_path() {
        let op = outpoint(0xD0);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        // One dust output, and a 5_000-sat fee.
        let tx = tx_from(&[op], &[(dust, 0x80), (45_000 - dust, 0x81)]);
        let err = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        assert_eq!(err.reject_reason(), "dust");
        assert_eq!(
            err.reject_details().as_deref(),
            Some("tx with dust output must be 0-fee"),
            "the ephemeral-fee rule and the multi-dust rule share the reject \
             reason `dust`; only the detail tells them apart"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The other branch that reports `dust`: more outputs than
    /// `MAX_DUST_OUTPUTS_PER_TX`. It carries no detail, which is the only
    /// observable difference from the rule above — the trap that let a deleted
    /// guard pass its own test in #700.
    #[test]
    fn two_dust_outputs_are_nonstandard_on_the_single_tx_path() {
        let op = outpoint(0xD1);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        // Zero fee, so the ephemeral rule above cannot be what fires.
        let tx = tx_from(
            &[op],
            &[(dust, 0x82), (dust, 0x83), (50_000 - 2 * dust, 0x84)],
        );
        let err = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        assert!(matches!(err, MempoolError::Dust), "got {err:?}");
        assert_eq!(err.reject_reason(), "dust");
        assert_eq!(err.reject_details(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A zero-fee transaction with one dust output is *standard*: Core's
    /// `MAX_DUST_OUTPUTS_PER_TX` is 1 and `PreCheckEphemeralTx` is satisfied by
    /// the zero fee, so the relay floor is what refuses it. Core's
    /// `mempool_ephemeral_dust.py` asserts exactly this string.
    #[test]
    fn a_zero_fee_dust_transaction_reports_the_relay_floor_not_dust() {
        let op = outpoint(0xD2);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        let tx = tx_from(&[op], &[(dust, 0x85), (50_000 - dust, 0x86)]);
        let err = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        assert!(
            matches!(err, MempoolError::InsufficientFee(..)),
            "got {err:?}"
        );
        assert_eq!(err.reject_reason(), "min relay fee not met");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core tests `base_fee != 0 || mod_fee != 0`, so a `prioritisetransaction`
    /// delta on a not-yet-resident txid disqualifies it before it ever arrives.
    /// Reading only the base fee would let the delta through.
    #[test]
    fn a_prioritise_delta_alone_disqualifies_a_dust_transaction() {
        let op = outpoint(0xD3);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        // Zero fee: without the delta this is the relay-floor case above.
        let tx = tx_from(&[op], &[(dust, 0x87), (50_000 - dust, 0x88)]);
        let txid = tx.compute_txid();
        mp.prioritise_transaction(&txid, 1_000_000)
            .expect("a delta on an absent txid is allowed");

        let err = mp
            .accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .unwrap_err();
        assert!(matches!(err, MempoolError::EphemeralDustFee), "got {err:?}");
        assert_eq!(
            err.reject_details().as_deref(),
            Some("tx with dust output must be 0-fee")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `-dustrelayfee=0` is how an operator switches dust policy off. Every
    /// threshold becomes 0, so nothing is dust, and each of the paths that
    /// classifies dust has to read the configured rate rather than the
    /// `DUST_RELAY_FEE_RATE` constant.
    #[test]
    fn dustrelayfee_zero_reaches_every_dust_decision() {
        let op = outpoint(0xD4);
        let (cs, mp, dir) = make_funded_env(&[(op, coin(50_000))]);
        mp.reload_policy(MempoolConfig {
            max_size_bytes: 1_000_000,
            min_fee_rate: 1_000,
            dust_relay_fee: 0,
            ..Default::default()
        });
        // 200 sats is well under the 294-sat P2WPKH threshold at the default
        // rate, so every one of these would be dust if the rate were ignored.
        assert!(200 < policy::dust_threshold(&p2wpkh_spk(0x11)));

        // The single-transaction path: admitted, and the ephemeral-fee rule
        // does not fire even though the transaction pays 4_800 sats.
        let tx = tx_from(&[op], &[(200, 0x89), (45_000, 0x8A)]);
        let txid = tx.compute_txid();
        mp.accept_transaction(tx, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("with dust policy off, a 200-sat output is an ordinary output");
        assert!(in_pool(&mp, &txid));

        // …and `prioritisetransaction`, whose guard also has to see the rate.
        mp.prioritise_transaction(&txid, 1_000)
            .expect("no output is dust, so nothing blocks a delta");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every member of an accepted package has to reach the event stream, or a
    /// consumer reconstructing mempool membership from it silently disagrees
    /// with `getrawmempool`. The ephemeral parent goes in through a path that
    /// bypasses the usual admission, so it needs its own announcement.
    #[test]
    fn an_accepted_package_emits_enter_for_every_member() {
        let op = outpoint(0xC9);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let (event_tx, mut rx) = tokio::sync::broadcast::channel::<MempoolEvent>(16);
        mp.set_event_sender(event_tx);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(&[op], &[(dust, 0x75), (50_000 - dust, 0x76)]);
        let parent_txid = parent.compute_txid();
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(40_000, 0x77)],
        );
        let child_txid = child.compute_txid();

        let (msg, results) = mp.accept_package(vec![parent, child], &cs, &NoopVerifier);
        assert_eq!(msg, "success", "{results:?}");

        let mut entered: HashMap<Txid, u64> = HashMap::new();
        while let Ok(ev) = rx.try_recv() {
            if let MempoolEvent::Enter {
                txid,
                mempool_sequence,
                ..
            } = ev
            {
                entered.insert(txid, mempool_sequence);
            }
        }
        assert!(
            entered.contains_key(&parent_txid),
            "the dust parent entered silently"
        );
        assert!(
            entered.contains_key(&child_txid),
            "the child entered silently"
        );
        // The parent went in first and keeps the number it took then.
        assert_eq!(
            (entered[&parent_txid], entered[&child_txid]),
            (1, 2),
            "each member carries the sequence number its insert took"
        );
        assert_eq!(mp.acting_txids_with_sequence().1, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every mempool event a package caused, in the order it was emitted.
    fn drain_events(rx: &mut tokio::sync::broadcast::Receiver<MempoolEvent>) -> Vec<MempoolEvent> {
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        events
    }

    /// Core announces a package's parent before its child (`SubmitPackage`
    /// notifies in package order), and a consumer replaying the stream into
    /// a mempool expects a transaction's inputs to be there when it arrives.
    /// The dust parent is admitted silently, so its `Enter` has to be put
    /// back in front of the child's, and exactly once.
    #[test]
    fn a_dust_parent_is_announced_before_its_child() {
        let op = outpoint(0xCB);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let (event_tx, mut rx) = tokio::sync::broadcast::channel::<MempoolEvent>(16);
        mp.set_event_sender(event_tx);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(&[op], &[(dust, 0x7B), (50_000 - dust, 0x7C)]);
        let parent_txid = parent.compute_txid();
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(40_000, 0x7D)],
        );
        let child_txid = child.compute_txid();

        let (msg, results) = mp.accept_package(vec![parent, child], &cs, &NoopVerifier);
        assert_eq!(msg, "success", "{results:?}");

        let stream: Vec<(Txid, u64)> = drain_events(&mut rx)
            .iter()
            .map(|ev| (*ev.txid(), ev.mempool_sequence()))
            .collect();
        assert_eq!(stream, vec![(parent_txid, 1), (child_txid, 2)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The parent goes in before the child's acceptance replaces anything, so
    /// its `Enter` also goes ahead of the child's `LeaveReplaced`: the stream
    /// stays in sequence order.
    #[test]
    fn a_dust_parent_is_announced_ahead_of_what_its_child_replaces() {
        let op = outpoint(0xCC);
        let op2 = outpoint(0xCD);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000)), (op2, coin(50_000))]);
        let (event_tx, mut rx) = tokio::sync::broadcast::channel::<MempoolEvent>(16);
        mp.set_event_sender(event_tx);
        let dust = p2wpkh_dust_threshold() - 1;

        let original = tx_from(&[op2], &[(49_000, 0x7E)]);
        let original_txid = original.compute_txid();
        mp.accept_transaction(original, &cs, &NoopVerifier, TxSource::Rpc, false)
            .expect("original");

        let parent = tx_from(&[op], &[(dust, 0x7F), (50_000 - dust, 0x80)]);
        let parent_txid = parent.compute_txid();
        // Sweeps the dust and spends `original`'s coin with far more fee.
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
                op2,
            ],
            &[(90_000, 0x81)],
        );
        let child_txid = child.compute_txid();

        let r = mp.accept_package_with(vec![parent, child], &cs, &NoopVerifier, None);
        assert_eq!(r.package_msg, "success", "{:?}", r.tx_results);
        assert_eq!(r.replaced, vec![original_txid]);

        let stream: Vec<(&'static str, Txid, u64)> = drain_events(&mut rx)
            .iter()
            .map(|ev| {
                let kind = match ev {
                    MempoolEvent::Enter { .. } => "enter",
                    MempoolEvent::LeaveReplaced { .. } => "replaced",
                    _ => "other",
                };
                (kind, *ev.txid(), ev.mempool_sequence())
            })
            .collect();
        assert_eq!(
            stream,
            vec![
                ("enter", original_txid, 1),
                ("enter", parent_txid, 2),
                ("replaced", original_txid, 3),
                ("enter", child_txid, 4),
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core's early exit (`AcceptPackage`, `quit_early`): once a member is
    /// refused for something no package feerate changes, the rest are not
    /// evaluated together. The dust parent keeps its own refusal instead of
    /// going in on the strength of a child that cannot get in anyway.
    #[test]
    fn a_member_refused_outright_stops_the_package_evaluation() {
        let op = outpoint(0xCB);
        let op2 = outpoint(0xCC);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000)), (op2, coin(50_000))]);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(&[op], &[(dust, 0x80), (50_000 - dust, 0x81)]);
        let parent_txid = parent.compute_txid();
        // Pays out more than it spends.
        let invalid = tx_from(&[op2], &[(60_000, 0x82)]);
        let child = tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
                OutPoint {
                    txid: invalid.compute_txid(),
                    vout: 0,
                },
            ],
            &[(100_000, 0x83)],
        );

        let (msg, results) = mp.accept_package(
            vec![parent.clone(), invalid, child.clone()],
            &cs,
            &NoopVerifier,
        );

        assert_eq!(msg, "transaction failed", "{results:?}");
        assert!(
            err_of(&results, &parent).starts_with("min relay fee not met, 0 < "),
            "{results:?}"
        );
        assert_eq!(err_of(&results, &child), "bad-txns-inputs-missingorspent");
        assert!(!in_pool(&mp, &parent_txid), "{results:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The other half: a parent that does *not* survive must never be
    /// announced. Emitting on admission and retracting after the unwind would
    /// put an Enter/Leave pair on the stream for a transaction that was never
    /// really in the mempool.
    #[test]
    fn an_unwound_dust_parent_is_never_announced() {
        let op = outpoint(0xCA);
        let (cs, mp, dir) = make_package_env(&[(op, coin(50_000))]);
        let (event_tx, mut rx) = tokio::sync::broadcast::channel::<MempoolEvent>(16);
        mp.set_event_sender(event_tx);
        let dust = p2wpkh_dust_threshold() - 1;

        let parent = tx_from(&[op], &[(dust, 0x78), (50_000 - dust, 0x79)]);
        let parent_txid = parent.compute_txid();
        // Sweeps the dust, so the parent is admitted — then refused as
        // non-final.
        let child = bip68_locked(tx_from(
            &[
                OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                OutPoint {
                    txid: parent_txid,
                    vout: 1,
                },
            ],
            &[(40_000, 0x7A)],
        ));

        let (msg, results) = mp.accept_package(vec![parent, child], &cs, &NoopVerifier);
        assert_eq!(msg, "unspent-dust", "{results:?}");
        assert!(!in_pool(&mp, &parent_txid));

        while let Ok(ev) = rx.try_recv() {
            assert!(
                ev.txid() != &parent_txid,
                "an unwound parent was announced: {ev:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An output one satoshi above the threshold is not dust, so the same
    /// package shape is an ordinary zero-fee parent and gets no relaxation.
    /// Without this the fixtures above could stop being dust -- if the
    /// threshold moved, or if `dust_output_indices` classified everything as
    /// dust -- and every assertion would still hold for the wrong reason.
    #[test]
    fn an_output_at_the_dust_threshold_is_not_ephemeral_dust() {
        // No chain state needed: this is the classifier alone.
        let op = outpoint(0xC5);
        let at_threshold = p2wpkh_dust_threshold();

        let parent = tx_from(
            &[op],
            &[(at_threshold, 0x5F), (50_000 - at_threshold, 0x60)],
        );
        assert_eq!(
            Mempool::count_dust_outputs(&parent, policy::DUST_RELAY_FEE_RATE),
            0,
            "an output at the threshold was counted as dust"
        );
        let below = tx_from(
            &[op],
            &[(at_threshold - 1, 0x5F), (50_000 - at_threshold, 0x60)],
        );
        assert_eq!(
            Mempool::count_dust_outputs(&below, policy::DUST_RELAY_FEE_RATE),
            1,
            "an output below the threshold was not counted as dust"
        );
    }

    /// Bucket edges are half-open `[min, max)`, so a vsize sitting exactly on
    /// an edge belongs to the bucket above. Off-by-one here would silently
    /// shift a histogram column, which is the kind of thing nobody notices.
    #[test]
    fn vsize_buckets_are_half_open_and_total() {
        // Every edge value lands in the bucket it opens, not the one it closes.
        assert_eq!(Mempool::vsize_bucket(0), 0);
        assert_eq!(Mempool::vsize_bucket(99), 0);
        assert_eq!(Mempool::vsize_bucket(100), 1);
        assert_eq!(Mempool::vsize_bucket(249), 1);
        assert_eq!(Mempool::vsize_bucket(250), 2);
        assert_eq!(Mempool::vsize_bucket(499), 2);
        assert_eq!(Mempool::vsize_bucket(500), 3);
        assert_eq!(Mempool::vsize_bucket(999), 3);
        assert_eq!(Mempool::vsize_bucket(1_000), 4);
        assert_eq!(Mempool::vsize_bucket(4_999), 4);
        assert_eq!(Mempool::vsize_bucket(5_000), 5);
        assert_eq!(Mempool::vsize_bucket(9_999), 5);
        assert_eq!(Mempool::vsize_bucket(10_000), 6);
        assert_eq!(Mempool::vsize_bucket(49_999), 6);
        assert_eq!(Mempool::vsize_bucket(50_000), 7);
        // The top bucket is open-ended: nothing falls off the end.
        assert_eq!(Mempool::vsize_bucket(u64::MAX), 7);

        // And the table itself is contiguous — no gap, no overlap.
        for w in MEMPOOL_VSIZE_BUCKETS.windows(2) {
            assert_eq!(
                w[0].1,
                Some(w[1].0),
                "bucket {:?} must end exactly where {:?} begins",
                w[0],
                w[1]
            );
        }
        assert!(
            MEMPOOL_VSIZE_BUCKETS.last().unwrap().1.is_none(),
            "the last bucket must be open-ended"
        );
    }

    /// Every map keyed by a peer-chosen hash is keyed per instance, as Core
    /// salts its txid and outpoint hashers: two mempools (two processes, as
    /// far as an attacker is concerned) bucket the same key differently, so
    /// a set of colliding txids ground against one does not collide in
    /// another. An unkeyed hasher gives both the same value (#1434).
    #[test]
    fn mempool_maps_hash_peer_chosen_keys_under_a_random_key() {
        use bitcoin::hashes::Hash as _;
        use std::hash::BuildHasher as _;
        let txid = Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::hash(b"ground"));
        let wtxid = Wtxid::from_raw_hash(txid.to_raw_hash());
        let outpoint = OutPoint { txid, vout: 7 };
        let (a, b) = (Mempool::new(1_000_000, 0), Mempool::new(1_000_000, 0));
        let (a, b) = (a.inner.read(), b.inner.read());
        assert_ne!(
            a.spends.hasher().hash_one(outpoint),
            b.spends.hasher().hash_one(outpoint)
        );
        assert_ne!(
            a.entries.by_txid.hasher().hash_one(txid),
            b.entries.by_txid.hasher().hash_one(txid)
        );
        assert_ne!(
            a.entries.by_wtxid.hasher().hash_one(wtxid),
            b.entries.by_wtxid.hasher().hash_one(wtxid)
        );
        assert_ne!(
            a.fee_deltas.hasher().hash_one(txid),
            b.fee_deltas.hasher().hash_one(txid)
        );
    }
}
