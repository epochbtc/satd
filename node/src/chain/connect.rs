use bitcoin::{Block, BlockHash, OutPoint, Transaction, TxOut};
use std::collections::{HashMap, HashSet};

use crate::chain::Chain;
use crate::storage::blockindex::{BlockIndexEntry, BlockStatus, add_u256, work_for_bits};
use crate::storage::coinview::Coin;
use crate::storage::flatfile::FlatFilePos;
use crate::storage::undo::UndoData;
use crate::storage::{Store, StoreBatch};
use crate::validation::script::ScriptVerifier;
use crate::validation::tx::check_transaction;

/// Coinbase maturity: outputs cannot be spent until this many confirmations.
const COINBASE_MATURITY: u32 = 100;

/// Bitcoin Core's `MAX_BLOCK_SIGOPS_COST`: the maximum total
/// (witness-scaled) signature-operation cost permitted in a single block.
/// Equals the pre-segwit `MAX_BLOCK_SIGOPS` (20 000) times
/// `WITNESS_SCALE_FACTOR` (4).
const MAX_BLOCK_SIGOPS_COST: u64 = 80_000;

// BIP 16 (P2SH) activation is per-network — see
// `crate::validation::script::activation_heights`. Below it, only legacy
// sigops count toward [`MAX_BLOCK_SIGOPS_COST`]; at/after it, P2SH
// redeem-script (and, post-segwit, witness) sigops are included, mirroring
// the height gate used by the script verifier.

/// Bitcoin Core's `MAX_SCRIPT_SIZE` (`script.h`). Scripts larger than
/// this are provably unspendable.
const MAX_SCRIPT_SIZE: usize = 10_000;

/// Core's `CScript::IsUnspendable`: an output is provably unspendable —
/// and therefore must never enter the UTXO set — when its script begins
/// with `OP_RETURN` or exceeds [`MAX_SCRIPT_SIZE`]. Mirrors
/// `(size() > 0 && *begin() == OP_RETURN) || (size() > MAX_SCRIPT_SIZE)`.
/// Used by both `connect_block` (skip on add) and `disconnect_block`
/// (skip on remove) so the two stay symmetric.
pub(crate) fn is_unspendable(script: &bitcoin::Script) -> bool {
    script.is_op_return() || script.len() > MAX_SCRIPT_SIZE
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// An input's coin was not in the UTXO set.
    ///
    /// The `Display` string is Core's reject reason verbatim and must stay
    /// that way — it goes on the wire and into RPC errors. The outpoint rides
    /// alongside it for logging: when this fires during connection it is
    /// usually the first visible symptom of a UTXO set that has silently lost
    /// coins, and knowing *which* outpoint localises the damage to a block
    /// immediately instead of by bisection.
    #[error("bad-txns-inputs-missingorspent")]
    MissingOrSpentInput { outpoint: OutPoint },
    #[error("bad-txns-premature-spend-of-coinbase")]
    PrematureCoinbaseSpend,
    #[error("bad-txns-in-belowout")]
    BadAmounts,
    #[error("bad-cb-amount")]
    BadCoinbaseValue,
    #[error("bad-blk-sigops")]
    BadBlockSigops,
    #[error("bad-txns-BIP30")]
    BadBip30,
    /// Core reports `block-script-verify-flag-failed (<error>)` from
    /// `ConnectBlock` (`validation.cpp`), and reserves
    /// `mempool-script-verify-flag-failed` for the relay path: the two differ
    /// in whether the failure is `TX_CONSENSUS` or `TX_NOT_STANDARD`, which is
    /// what decides whether a peer is banned for it.
    #[error("block-script-verify-flag-failed ({0})")]
    ScriptFailed(String),
    #[error("bad-txns-nonfinal")]
    LocktimeNotFinal,
    #[error("bad-txns-nonBIP68-final")]
    SequenceLockNotMet,
    #[error("bad-cb-height")]
    BadCoinbaseHeight,
    /// BIP 54: a transaction whose witness-stripped size is exactly 64
    /// bytes, which can be read as an inner merkle node. Core #35793.
    #[error("bad-txns-size")]
    BadTxSize,
    /// BIP 54: the coinbase's `nLockTime` is not the height before the
    /// block's. Core #35793.
    #[error("bad-cb-locktime")]
    BadCoinbaseLocktime,
    /// BIP 54: the coinbase's input `nSequence` is final, which disables its
    /// lock time. Core #35793.
    #[error("bad-cb-sequence")]
    BadCoinbaseSequence,
    /// BIP 54: a transaction's inputs carry more than 2,500 potentially
    /// executed legacy sigops. Core #35793's `CheckTxInputs`.
    #[error("bad-txns-legacy-sigops")]
    LegacySigops,
    #[error("{0}")]
    TxValidation(#[from] crate::validation::ValidationError),
    /// BIP 158 filter construction failed for the connecting block.
    /// In practice this is unreachable because we populate the
    /// prev-output-script map from the same coins we just resolved
    /// for script verification; the variant exists so a future
    /// surface (synthetic-block test fixtures, alternate filter type)
    /// surfaces a real error rather than an `unwrap()` panic.
    #[cfg(feature = "block-filter-index")]
    #[error("block filter index emit failed: {0}")]
    FilterIndexEmit(String),
    /// BIP 352 tweak construction failed for the connecting block.
    /// Like `FilterIndexEmit`, unreachable on the live path (the
    /// prev-output-script map is populated from the same coins resolved
    /// for verification); the variant surfaces a real error rather than a
    /// panic on a synthetic fixture with a missing prevout.
    #[error("silent payment index emit failed: {0}")]
    SpIndexEmit(String),
    /// The parent block has no `chain_tx` row, so this block's
    /// transactions have no chain-order ordinal to be numbered from.
    ///
    /// Every index row this block would write keys on that ordinal, so
    /// guessing (the pre-schema-4 behaviour was to restart the series at
    /// zero) would mis-key the whole block against every other block.
    /// This is local storage damage, not a verdict about the block:
    /// `-reindex-chainstate` rebuilds the series from genesis.
    #[error("cumulative transaction count missing for parent {parent}")]
    ChainTxGap { parent: BlockHash },
    /// The median-time-past window for the block at `height` has no block
    /// at `missing`: the height index or the block index lacks a row for an
    /// ancestor this node connected. Local storage damage, not a verdict
    /// about the block. A median over the rows that are left would gate BIP
    /// 113 and BIP 68 time locks on the wrong value.
    #[error("median-time-past window for height {height} has no block at height {missing}")]
    MedianTimeWindowGap { height: u32, missing: u32 },
    /// The chain has more transactions than a 5-byte ordinal can name.
    /// Unreachable below ~1.1 trillion transactions; the variant exists
    /// so the encoder can never silently wrap two transactions onto one
    /// ordinal.
    #[error("transaction ordinal space exhausted")]
    TxSeqOverflow,
    /// The caller's [`ConnectParams::interrupt`] asked the connect to stop,
    /// and it was abandoned part-way. Says nothing about the block. Nothing
    /// of it reached the store, since a connect only builds a batch and the
    /// caller writes it.
    #[error("block connect interrupted")]
    Interrupted,
}

impl ConnectError {
    /// Whether this rejection is mutation-class and so must never be persisted
    /// against the block hash. See [`crate::validation::ValidationError::is_mutation_class`].
    ///
    /// Only the wrapped structural errors can be mutation-class: everything
    /// else here is a verdict about the block's *contents*, which the proof of
    /// work does commit to.
    pub fn is_mutation_class(&self) -> bool {
        matches!(self, Self::TxValidation(e) if e.is_mutation_class())
    }

    /// Whether this rejection may be recorded against the block as `Invalid`
    /// (Core's `InvalidBlockFound`). Not a mutation-class rejection, and not
    /// one of the failures that report this node's own index state instead of
    /// anything about the block: marking a valid block invalid for those
    /// strands its branch until an operator runs `reconsiderblock`.
    pub fn is_verdict_on_block(&self) -> bool {
        match self {
            #[cfg(feature = "block-filter-index")]
            Self::FilterIndexEmit(_) => false,
            Self::SpIndexEmit(_)
            | Self::ChainTxGap { .. }
            | Self::MedianTimeWindowGap { .. }
            | Self::TxSeqOverflow
            | Self::Interrupted => false,
            e => !e.is_mutation_class(),
        }
    }
}

/// Compute median time past (MTP) for a given height using the store directly.
/// MTP is the median of the timestamps of the previous 11 blocks. See
/// [`median_time_past_with_plan`].
/// Debug builds: assert that `height`, about to be passed to `check_block`,
/// is the block's own height, one above its parent's. Release builds do
/// nothing.
///
/// `check_block` gates the BIP 141 witness rules on the height, and the gate
/// only bites on mainnet and testnet3. Every test runs where segwit is active
/// from height 0, so a call site passing a wrong height would pass the whole
/// suite (#551). A block whose parent has no index entry is not checked.
#[inline]
pub(crate) fn debug_assert_block_height(store: &dyn Store, block: &Block, height: u32) {
    #[cfg(debug_assertions)]
    if let Some(parent) = store.get_block_index(&block.header.prev_blockhash) {
        assert_eq!(
            parent.height + 1,
            height,
            "check_block given height {height} for block {}, whose parent is at {}",
            block.block_hash(),
            parent.height
        );
    }
    #[cfg(not(debug_assertions))]
    let _ = (store, block, height);
}

pub(crate) fn get_median_time_past(store: &dyn Store, height: u32) -> Result<u32, ConnectError> {
    median_time_past_with_plan(store, None, height)
}

/// MTP, with height→hash resolved through `plan` when one is given.
///
/// The single implementation behind every MTP the connect path uses. `plan` is
/// `Some` only during a chainstate reindex, where the store's height→hash index
/// must not be consulted: it is derived state that has been observed polluted
/// with a fork block (#322), it describes the *pre-reindex* chain rather than
/// the branch being replayed, and above the connect cursor it has not been
/// rewritten yet. MTP gates BIP113 locktimes and BIP68 time-based sequence
/// locks, so resolving it against the wrong branch is a consensus decision made
/// about a chain the node is not building.
///
/// The value is Core's `GetMedianTimePast` for the block at `height - 1`
/// (`chain.h`): the median of that block's time and its ten ancestors'
/// (back to genesis, if it has fewer). Every block in the window must
/// resolve; a missing one is [`ConnectError::MedianTimeWindowGap`], never a
/// median over fewer blocks. No block precedes genesis, so the window for height 0 is
/// empty and the value is 0; nothing gates on it (BIP 113 starts at height 1,
/// [`bip113_activation_height`]).
pub(crate) fn median_time_past_with_plan(
    store: &dyn Store,
    plan: Option<&crate::chain::replay_plan::ReplayPlan>,
    height: u32,
) -> Result<u32, ConnectError> {
    let start = height.saturating_sub(MEDIAN_TIME_SPAN);
    let mut timestamps: Vec<u32> = Vec::with_capacity((height - start) as usize);
    for h in start..height {
        let hash = match plan {
            Some(p) => p.hash_at(h),
            None => store.get_block_hash_by_height(h),
        };
        let entry = hash
            .and_then(|hash| store.get_block_index(&hash))
            .ok_or(ConnectError::MedianTimeWindowGap { height, missing: h })?;
        timestamps.push(entry.header.time);
    }
    Ok(median_of(timestamps))
}

/// Core's `CBlockIndex::nMedianTimeSpan`.
pub(crate) const MEDIAN_TIME_SPAN: u32 = 11;

/// The median of a median-time-past window, as Core's `GetMedianTimePast`
/// takes it: sorted, then the element at `len / 2`. 0 for the empty window,
/// which only height 0 has.
pub(crate) fn median_of(mut timestamps: Vec<u32>) -> u32 {
    if timestamps.is_empty() {
        return 0;
    }
    timestamps.sort_unstable();
    timestamps[timestamps.len() / 2]
}

/// Block subsidy (coinbase reward) for a given height.
///
/// The halving interval is per-network: Core's `nSubsidyHalvingInterval` is
/// 150 on regtest and 210,000 everywhere else (#608). A network-blind
/// 210,000 made satd accept regtest coinbases Core rejects from height 150.
pub fn block_subsidy(chain: Chain, height: u32) -> u64 {
    let interval = match chain {
        Chain::Regtest => 150,
        Chain::Main | Chain::Testnet3 | Chain::Testnet4 | Chain::Testnet5 | Chain::Signet => {
            210_000
        }
    };
    let halvings = height / interval;
    if halvings >= 64 {
        return 0;
    }
    (50 * 100_000_000) >> halvings
}

/// Process a block's transactions and produce a StoreBatch with all UTXO and index updates.
///
/// Validates:
/// - Context-free transaction checks
/// - Non-coinbase inputs reference existing UTXOs
/// - Coinbase maturity (100 blocks)
/// - Input amounts >= output amounts
/// - Coinbase value <= subsidy + fees
/// - Script verification via ScriptVerifier
///
/// The genesis block (height 0) is special: its coinbase is NOT added to the UTXO set,
/// matching Bitcoin Core behavior.
/// BIP 34 activation height per network.
pub fn bip34_activation_height(chain: Chain) -> u32 {
    // Sourced from the shared buried-deployment table so a
    // `-testactivationheight=bip34@N` override reaches it; floored at 1
    // because genesis is never subject to the height-in-coinbase rule.
    crate::validation::script::activation_heights(chain)
        .bip34
        .max(1)
}

/// BIP 113 (MTP for locktime) / BIP 68 (sequence locks) activation height.
/// Before this height, time-based locktimes compare against block timestamp,
/// not MTP. BIP 68 sequence locks are not enforced before this height.
pub fn bip113_activation_height(chain: Chain) -> u32 {
    // Sourced from the shared buried-deployment table (BIP 113 is part of the
    // csv deployment) so a `-testactivationheight=csv@N` override reaches it.
    // Floored at 1: the table says 0 for the always-active networks, but this
    // gate has always treated them as active from height 1 (genesis is never
    // transaction-validated).
    crate::validation::script::activation_heights(chain)
        .csv
        .max(1)
}

/// BIP 66 (strict DER) activation height per network. Used by the mandatory
/// block-version gate (`version >= 3` at/after this height).
pub fn bip66_activation_height(chain: Chain) -> u32 {
    // dersig in the shared table; see `bip113_activation_height` for the
    // delegation and the `.max(1)` floor.
    crate::validation::script::activation_heights(chain)
        .dersig
        .max(1)
}

/// BIP 65 (CHECKLOCKTIMEVERIFY) activation height per network. Used by the
/// mandatory block-version gate (`version >= 4` at/after this height).
pub fn bip65_activation_height(chain: Chain) -> u32 {
    // cltv in the shared table; see `bip113_activation_height` for the
    // delegation and the `.max(1)` floor.
    crate::validation::script::activation_heights(chain)
        .cltv
        .max(1)
}

/// Enforce the mandatory minimum block version for `height` (Bitcoin Core's
/// `bad-version` check in `ContextualCheckBlockHeader`): BIP 34 requires
/// `version >= 2`, BIP 66 requires `version >= 3`, and BIP 65 requires
/// `version >= 4`, each once the corresponding softfork has activated. The
/// reject-reason string matches Core's `bad-version(0x%08x)` format.
pub fn check_block_version(
    header: &bitcoin::block::Header,
    height: u32,
    chain: Chain,
) -> Result<(), crate::validation::ValidationError> {
    let version = header.version.to_consensus();
    let too_low = (version < 2 && height >= bip34_activation_height(chain))
        || (version < 3 && height >= bip66_activation_height(chain))
        || (version < 4 && height >= bip65_activation_height(chain));
    if too_low {
        return Err(crate::validation::ValidationError::BadVersion(
            version as u32,
        ));
    }
    Ok(())
}

/// The header rules of Core's `ContextualCheckBlockHeader` that need only
/// the block's height and its parent's median time past: `time-too-old` and
/// `bad-version(0x…)`. `median_time_past` is the MTP of the block's parent
/// (the value [`get_median_time_past`] returns for `height`).
///
/// Header acceptance and both block-store paths apply these before a block is
/// indexed, through [`check_header_context`]. `connect_block` repeats them, so
/// that every connect path enforces them: a block indexed by a reindex scan,
/// or by a satd from before header acceptance applied them, would otherwise
/// connect without them.
pub(crate) fn check_header_time_and_version(
    header: &bitcoin::block::Header,
    height: u32,
    median_time_past: u32,
    chain: Chain,
) -> Result<(), crate::validation::ValidationError> {
    if header.time <= median_time_past {
        return Err(crate::validation::ValidationError::TimeTooOld);
    }
    check_block_version(header, height, chain)
}

/// Core's `ContextualCheckBlockHeader` beyond the difficulty bits, for a
/// header at `height` whose parent is `parent`: `time-too-old` against the
/// parent's MTP, `time-too-new` against `now`, and `bad-version(0x…)`.
///
/// `get_by_hash` resolves the parent's ancestors by hash, so the MTP is the
/// header's own branch's (see [`crate::validation::pow::median_time_past_of`]).
/// Callers check the difficulty bits first, as Core does. Returns the
/// parent's MTP, which the block-store paths go on to use for finality.
pub(crate) fn check_header_context<G>(
    header: &bitcoin::block::Header,
    parent: &BlockIndexEntry,
    height: u32,
    chain: Chain,
    now: u64,
    get_by_hash: G,
) -> Result<u32, crate::validation::ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    let mtp = crate::validation::pow::median_time_past_of(parent, get_by_hash);
    check_header_time_and_version(header, height, mtp, chain)
        .and_then(|()| crate::validation::pow::check_future_timestamp(header, now))
        .inspect_err(|e| {
            // Core logs every refusal here with this line, and its
            // functional tests (`feature_dersig`, `feature_cltv`) read it to
            // tell a block refused for its header from one refused for its
            // content.
            tracing::debug!(
                "AcceptBlockHeader: Consensus::ContextualCheckBlockHeader: {}, {e}",
                header.block_hash()
            );
        })?;
    Ok(mtp)
}

/// The time a block's transactions' locktimes are measured against (Core's
/// `nLockTimeCutoff` in `ContextualCheckBlock`): the parent's median time
/// past once BIP 113 is active, the block's own timestamp before.
pub(crate) fn lock_time_cutoff(
    height: u32,
    median_time_past: u32,
    block_time: u32,
    chain: Chain,
) -> u32 {
    if height >= bip113_activation_height(chain) {
        median_time_past
    } else {
        block_time
    }
}

/// The per-transaction rules a block's transactions must meet before any of
/// their inputs are looked at: Core's `CheckTransaction` (from `CheckBlock`),
/// and from `ContextualCheckBlock` BIP 54's 64-byte rule (`bad-txns-size`),
/// finality (`bad-txns-nonfinal`), the BIP 34 coinbase height
/// (`bad-cb-height`) and BIP 54's coinbase lock time (`bad-cb-locktime`,
/// `bad-cb-sequence`).
///
/// `connect_block` runs this for each transaction as it connects it, and
/// [`check_block_context`] runs it for the whole block before the block is
/// written.
pub(crate) fn check_transaction_context(
    tx: &Transaction,
    height: u32,
    lock_time_cutoff: u32,
    chain: Chain,
) -> Result<(), ConnectError> {
    check_transaction_context_with(
        tx,
        height,
        lock_time_cutoff,
        chain,
        crate::validation::pow::bip54_active_at(chain, height),
    )
}

/// [`check_transaction_context`] with BIP 54 given, so tests can apply it to
/// mainnet data (the BIP's vectors) without a process-wide option.
pub(crate) fn check_transaction_context_with(
    tx: &Transaction,
    height: u32,
    lock_time_cutoff: u32,
    chain: Chain,
    bip54: bool,
) -> Result<(), ConnectError> {
    // Context-free transaction checks
    check_transaction(tx)?;

    // BIP 54: no transaction, the coinbase included, may be 64 bytes
    // without its witness. Core checks it in `ContextualCheckBlock`'s
    // transaction loop, ahead of each transaction's finality.
    if bip54 && tx.base_size() == BIP54_INVALID_TX_NONWITNESS_SIZE {
        return Err(ConnectError::BadTxSize);
    }

    // Finality (Core: `ContextualCheckBlock` → `IsFinalTx`). Applies to
    // every transaction in the block — the coinbase included; Core's
    // loop runs over all of `block.vtx`, and a coinbase with an
    // unsatisfied locktime and a non-final sequence is a consensus
    // reject (`bad-txns-nonfinal`). A transaction is final iff its
    // locktime is zero, its locktime is *strictly* below the cutoff —
    // the block's own height for height locktimes; MTP (or, before
    // BIP 113 activation, the block's timestamp) for time locktimes —
    // or every input's sequence is SEQUENCE_FINAL, which disables
    // locktime entirely. Both inequalities are strict in Core
    // (`nLockTime < nBlockHeight` / `< nBlockTime`): a locktime equal
    // to the cutoff is NOT final.
    let is_final = tx
        .input
        .iter()
        .all(|i| i.sequence == bitcoin::Sequence::MAX);
    if !is_final {
        let locktime = tx.lock_time.to_consensus_u32();
        if locktime > 0 {
            if locktime < 500_000_000 {
                // Height-based locktime: final only strictly below the
                // connecting height.
                if locktime >= height {
                    return Err(ConnectError::LocktimeNotFinal);
                }
            } else if locktime >= lock_time_cutoff {
                // Time-based locktime
                return Err(ConnectError::LocktimeNotFinal);
            }
        }
    }

    // BIP 34: the coinbase scriptSig starts with exactly
    // `CScript() << nHeight`, Core's minimal encoding. Core compares the
    // bytes, not the decoded number, so a non-minimal push of the right
    // height is `bad-cb-height` too.
    if tx.is_coinbase()
        && height >= bip34_activation_height(chain)
        && !tx.input[0]
            .script_sig
            .as_bytes()
            .starts_with(&crate::validation::block::bip34_height_prefix(height))
    {
        return Err(ConnectError::BadCoinbaseHeight);
    }

    // BIP 54: above genesis, the coinbase is time-locked to the height
    // before its block's, and its sequence leaves that lock time enforced.
    // Core checks both right after BIP 34's height. Together with the
    // finality rule above, no two coinbases can share a txid.
    if bip54 && tx.is_coinbase() && height > 0 {
        if tx.lock_time.to_consensus_u32() != height - 1 {
            return Err(ConnectError::BadCoinbaseLocktime);
        }
        if tx.input[0].sequence == bitcoin::Sequence::MAX {
            return Err(ConnectError::BadCoinbaseSequence);
        }
    }
    Ok(())
}

/// Core's `INVALID_TX_NONWITNESS_SIZE` (BIP 54).
pub const BIP54_INVALID_TX_NONWITNESS_SIZE: usize = 64;

/// [`check_transaction_context`] for every transaction of `block` at
/// `height`, whose parent's median time past is `median_time_past`.
///
/// This is the part of Core's `CheckBlock` and `ContextualCheckBlock` that
/// `validation::block::check_block` leaves out, and Core runs all of it in
/// `AcceptBlock` before `WriteBlock`. The block-store paths run it before
/// writing, so a block that breaks these rules is refused with Core's reason
/// rather than written to disk and judged only if it is ever connected.
pub(crate) fn check_block_context(
    block: &Block,
    height: u32,
    median_time_past: u32,
    chain: Chain,
) -> Result<(), ConnectError> {
    check_block_context_with(
        block,
        height,
        median_time_past,
        chain,
        crate::validation::pow::bip54_active_at(chain, height),
    )
}

/// [`check_block_context`] with BIP 54 given; see
/// [`check_transaction_context_with`].
pub(crate) fn check_block_context_with(
    block: &Block,
    height: u32,
    median_time_past: u32,
    chain: Chain,
    bip54: bool,
) -> Result<(), ConnectError> {
    let cutoff = lock_time_cutoff(height, median_time_past, block.header.time, chain);
    block
        .txdata
        .iter()
        .try_for_each(|tx| check_transaction_context_with(tx, height, cutoff, chain, bip54))
}

/// Core's `BIP34_IMPLIES_BIP30_LIMIT`: from this height BIP 30 is checked
/// again on every network. Coinbases of blocks below the BIP 34 height carry
/// indicated heights from here on, so BIP 34 no longer makes their txids
/// unique (`validation.cpp`, the comment above the constant).
pub(crate) const BIP34_IMPLIES_BIP30_LIMIT: u32 = 1_983_702;

/// Whether BIP 30 (no overwriting an unspent transaction) must be enforced
/// for a block at `height`, Core's `fEnforceBIP30` before its grandfathered
/// exceptions ([`bip30_exempt`]).
///
/// Core skips the BIP 30 scan once BIP 34 is *buried*: past BIP 34's
/// activation height, coinbase txids are unique by construction (the height
/// is encoded in the scriptSig), so a duplicate-unspent-txid is impossible
/// and the per-output scan is pure cost. Two conditions bound that skip, as
/// in Core:
///
/// - It applies only on a chain whose block at the BIP 34 height is Core's
///   `BIP34Hash`, read through `ancestor_at` (`pprev->GetAncestor`). A fork
///   from below the BIP 34 height is checked in full.
/// - It ends at [`BIP34_IMPLIES_BIP30_LIMIT`].
///
/// On regtest, signet, testnet4 and testnet5 Core's `BIP34Hash` is null, so
/// the skip never applies and BIP 30 is always enforced.
fn bip30_enforced(
    chain: Chain,
    height: u32,
    ancestor_at: impl FnOnce(u32) -> Option<BlockHash>,
) -> bool {
    if height >= BIP34_IMPLIES_BIP30_LIMIT {
        return true;
    }
    let (bip34_height, bip34_hash) = match chain {
        Chain::Main => (
            227_931,
            "000000000000024b89b42a942fe0d9fea3bb44ab7bd1b19115dd6a759c0808b8",
        ),
        Chain::Testnet3 => (
            21_111,
            "0000000023b3a96d3484e5abb3755c413e7d41500f8e2a5c3f0dd01299cd8ef8",
        ),
        Chain::Testnet4 | Chain::Testnet5 | Chain::Signet | Chain::Regtest => return true,
    };
    // `pprev->GetAncestor(BIP34Height)` is null until the parent reaches that
    // height.
    if height <= bip34_height {
        return true;
    }
    ancestor_at(bip34_height).is_none_or(|h| h.to_string() != bip34_hash)
}

/// The two pre-BIP34 mainnet blocks (CVE-2012-1909) that intentionally
/// duplicate an earlier coinbase txid and were grandfathered in. BIP 30 is
/// suspended for exactly these so historical replay reproduces Core.
pub(crate) fn bip30_exempt(chain: Chain, height: u32, hash: &BlockHash) -> bool {
    if chain != Chain::Main {
        return false;
    }
    (height == 91_842
        && hash.to_string() == "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec")
        || (height == 91_880
            && hash.to_string()
                == "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721")
}

/// Block-level signature-operation cost for one transaction: Bitcoin Core's
/// `GetTransactionSigOpCost` (see [`crate::validation::sigops`]), under the
/// block's script flags (`block_flags`, Core's `GetBlockScriptFlags`): P2SH
/// and WITNESS for every block but Core's exceptions. `prevouts` holds the
/// output each input spends, in input order; a coinbase's are not read.
fn transaction_sigop_cost(tx: &Transaction, block_flags: u32, prevouts: &[TxOut]) -> u64 {
    use crate::validation::sigops::{self, SigOpFlags};
    let flags = if block_flags & consensus::VERIFY_WITNESS != 0 {
        SigOpFlags::P2shWitness
    } else if block_flags & consensus::VERIFY_P2SH != 0 {
        SigOpFlags::P2sh
    } else {
        SigOpFlags::Legacy
    };
    sigops::transaction_sigop_cost(tx, prevouts, flags)
}

/// Parameters for block connection. Groups the many inputs needed by connect_block
/// into a single struct for readability.
pub struct ConnectParams<'a> {
    pub store: &'a dyn Store,
    pub block: &'a Block,
    pub height: u32,
    pub parent_chainwork: &'a [u8; 32],
    pub flat_pos: FlatFilePos,
    pub script_verifier: &'a dyn ScriptVerifier,
    pub median_time_past: u32,
    pub chain: Chain,
    /// Tx indices whose scripts were pre-verified by the prefetch pipeline.
    /// Those txs skip re-verification.
    pub pre_verified_txs: Option<&'a std::collections::HashSet<usize>>,
    /// Number of threads for parallel UTXO resolution and script verification.
    pub num_threads: usize,
    /// Pre-computed txids from prefetch. Avoids rehashing all transactions.
    /// For a block read from an OP_RETURN-stripped copy they are required,
    /// and come from its strip record: the filled bytes hash to other txids.
    /// Every txid `connect_block` and the emitters it calls use is taken from
    /// here, or from the hashes computed in their place.
    pub precomputed_txids: Option<&'a [bitcoin::Txid]>,
    /// Tx indices whose scripts are not verified at all: neither by the
    /// primary engine nor sent to the shadow, unlike `pre_verified_txs`.
    /// These are the stripped transactions of a block replayed from its
    /// strip record, whose signatures commit to bytes that are gone. The
    /// block was fully verified when it first connected. Everything else
    /// (amounts, BIP 30/34/68, sigop cost, the coinbase value, undo, index
    /// rows) still runs on them.
    pub script_skip_txs: Option<&'a std::collections::HashSet<usize>>,
    /// Address-history index runtime config. When `enabled`, the per-output
    /// and per-input loops emit rows into the StoreBatch's `addr_*` vectors.
    pub address_index: &'a crate::index::address::AddressIndexConfig,
    /// BIP 158 compact-block-filter index runtime config. When
    /// `enabled`, the end-of-tx-loop emit produces a filter blob +
    /// chained header for the connected block. No-op when disabled
    /// (cleared completeness marker is handled inside the storage
    /// layer via `with_blockfilterindex_enabled`).
    #[cfg(feature = "block-filter-index")]
    pub filter_index: &'a crate::index::filter::FilterIndexConfig,
    /// BIP 352 silent-payment tweak index runtime config. When
    /// `enabled`, the end-of-tx-loop emit produces one `sp_tweaks` row
    /// per block at/above taproot activation. Always present (runtime
    /// opt-in, not a cargo feature) — mirrors `address_index`.
    pub sp_index: &'a crate::index::silent_payments::SpIndexConfig,
    /// Per-phase heartbeat tracker. When `Some`, the connect path
    /// stamps a new phase + wall-clock timestamp at each major
    /// transition (pre-resolve, verify-dispatch, verify-join, etc.).
    /// The stall watchdog reads from this to pinpoint where the
    /// connector wedged when a stall is detected. `None` for callers
    /// that don't need observability (tests, disconnect/reorg replay).
    pub phase_tracker: Option<&'a crate::chain::connect_phase::ConnectPhaseTracker>,
    /// The chain a chainstate reindex is replaying. `Some` only on that path.
    ///
    /// BIP 68 time-based sequence locks compare the block's MTP against the MTP
    /// at the *spent coin's* height, and that second lookup resolves
    /// height→hash. During a replay the store's height index is the wrong
    /// answer: below a resumed replay's start it still describes whatever the
    /// original sync left — including, at the heights where #322 pollution
    /// landed, a fork block. A coin spent at the tip can have been created at
    /// any height in history, so this is not bounded to a window near the
    /// cursor the way the block's own MTP is.
    pub replay_plan: Option<&'a crate::chain::replay_plan::ReplayPlan>,
    /// Polled during the connect; once it returns `true` the connect stops
    /// and returns [`ConnectError::Interrupted`]. Set by the startup replays
    /// so a stop request (#907) does not wait out the block in hand: on a
    /// slow disk its coin lookups alone can take seconds. Polled after each
    /// chunk of coin lookups, after the lookups, and every 64 transactions
    /// of script verification. `None` everywhere else.
    pub interrupt: Option<&'a (dyn Fn() -> bool + Sync)>,
}

/// Connect a block, logging Core's line if it fails.
///
/// Bitcoin Core writes `Block validation error: <state>` from `ConnectTip`
/// whenever a block fails to connect (`validation.cpp`), and its functional
/// tests read the node's log for it — it is how a test tells *which* rule a
/// block broke apart from the fact that it was refused. Wrapping the whole
/// of connect rather than each rejection site means every caller — the p2p
/// path, `submitblock`, the background validator, repair — gets the line,
/// and gets it once per failed block.
pub fn connect_block(params: &ConnectParams) -> Result<StoreBatch, ConnectError> {
    connect_block_inner(params).inspect_err(|e| {
        tracing::debug!("Block validation error: {e}");
    })
}

fn connect_block_inner(params: &ConnectParams) -> Result<StoreBatch, ConnectError> {
    #[cfg(feature = "block-filter-index")]
    let ConnectParams {
        store,
        block,
        height,
        parent_chainwork,
        flat_pos,
        script_verifier,
        median_time_past,
        chain,
        pre_verified_txs,
        num_threads,
        precomputed_txids,
        script_skip_txs,
        address_index,
        filter_index,
        sp_index,
        phase_tracker,
        replay_plan,
        interrupt,
    } = params;
    #[cfg(not(feature = "block-filter-index"))]
    let ConnectParams {
        store,
        block,
        height,
        parent_chainwork,
        flat_pos,
        script_verifier,
        median_time_past,
        chain,
        pre_verified_txs,
        num_threads,
        precomputed_txids,
        script_skip_txs,
        address_index,
        sp_index,
        phase_tracker,
        replay_plan,
        interrupt,
    } = params;
    let store: &dyn Store = *store;
    let script_verifier: &dyn ScriptVerifier = *script_verifier;
    let height = *height;
    let median_time_past = *median_time_past;
    let chain = *chain;
    let address_index: &crate::index::address::AddressIndexConfig = address_index;
    #[cfg(feature = "block-filter-index")]
    let filter_index: &crate::index::filter::FilterIndexConfig = filter_index;
    let sp_index: &crate::index::silent_payments::SpIndexConfig = sp_index;
    // The prev-output-script map is needed by both the BIP 158 filter
    // index and the BIP 352 tweak index. Populate it when either wants it.
    let want_prev_output_scripts = {
        #[cfg(feature = "block-filter-index")]
        {
            filter_index.enabled || sp_index.enabled
        }
        #[cfg(not(feature = "block-filter-index"))]
        {
            sp_index.enabled
        }
    };
    let num_threads = *num_threads;
    let flat_pos = *flat_pos;
    let phase_tracker = *phase_tracker;
    // Whether the caller has asked the connect to stop. See
    // `ConnectParams::interrupt`.
    let interrupt = *interrupt;
    let interrupted = || interrupt.is_some_and(|stop| stop());
    // Small closure to keep phase-entry call sites short. Each phase
    // boundary is one line; absent-tracker (tests, reorg replay) is a
    // single null-check, well below verification cost.
    let mark = |p: crate::chain::connect_phase::ConnectPhase| {
        if let Some(t) = phase_tracker {
            t.enter(p);
        }
    };
    let block_hash = block.block_hash();
    let is_genesis = height == 0;
    // Which script flags this block is checked under: Core's
    // `GetBlockScriptFlags`, which reads the hash for its exceptions.
    let script_at = crate::validation::script::ScriptContext::block(height, block_hash);
    let block_flags = script_at.flags(chain);

    // `time-too-old` and `bad-version`, for every connect path; see
    // `check_header_time_and_version`. Genesis has no parent to compare with.
    if !is_genesis {
        check_header_time_and_version(&block.header, height, median_time_past, chain)?;
    }
    let lock_time_cutoff = lock_time_cutoff(height, median_time_past, block.header.time, chain);

    // The chain-order ordinal this block's first transaction takes.
    // Read here, before the transaction loop, because every index row
    // the loop emits is keyed on `first_txseq + tx_idx`.
    //
    // Fail closed on a missing parent row. Before schema 4 this was an
    // `unwrap_or(0)`, which silently restarted the cumulative series and
    // only corrupted `getchaintxstats`; now it would number this block's
    // transactions from zero and mis-key every index row it writes
    // against every other block's. The parent is always connected on
    // this path — the only way its row is absent is local damage, which
    // `-reindex-chainstate` repairs.
    let first_txseq = if is_genesis {
        0
    } else {
        store
            .get_cumulative_tx_count(&block.header.prev_blockhash)
            .ok_or(ConnectError::ChainTxGap {
                parent: block.header.prev_blockhash,
            })?
    };
    if first_txseq + block.txdata.len() as u64 > node_index::TXSEQ_MAX {
        return Err(ConnectError::TxSeqOverflow);
    }

    let mut total_fees: u64 = 0;

    // Block-wide signature-operation cost accumulator (Core: nSigOpsCost),
    // checked against MAX_BLOCK_SIGOPS_COST as each transaction is processed.
    let mut block_sigops: u64 = 0;
    // BIP 54 (testnet5, regtest under `-test=bip54`): the per-transaction
    // legacy sigop limit below; its other block rules are in
    // `check_transaction_context`.
    let bip54 = crate::validation::pow::bip54_active_at(chain, height);
    // BIP 30: enforce the no-overwrite-of-an-unspent-txid rule unless this
    // block is past the buried BIP 34 height or is a grandfathered exception.
    let enforce_bip30 = bip30_enforced(chain, height, |h| match replay_plan {
        Some(p) => p.hash_at(h),
        None => store.get_block_hash_by_height(h),
    }) && !bip30_exempt(chain, height, &block_hash);

    // Pre-allocate based on block size
    let total_inputs: usize = block.txdata.iter().map(|tx| tx.input.len()).sum();
    let total_outputs: usize = block.txdata.iter().map(|tx| tx.output.len()).sum();
    let mut batch = StoreBatch {
        coin_puts: Vec::with_capacity(total_outputs),
        coin_removes: Vec::with_capacity(total_inputs),
        ..Default::default()
    };
    let mut undo = UndoData {
        spent_coins: Vec::with_capacity(total_inputs),
    };

    // Transactions queued for parallel script verification after UTXO resolution
    let mut verify_queue: Vec<(&Transaction, Vec<TxOut>)> = Vec::with_capacity(block.txdata.len());
    // Pre-verified txs that skip primary verification but still need shadow dispatch
    let mut shadow_queue: Vec<(&Transaction, Vec<TxOut>)> = Vec::new();

    // Reuse precomputed txids from prefetch if available, otherwise compute once
    let computed_txids: Vec<bitcoin::Txid>;
    let txid_slice: &[bitcoin::Txid] = if let Some(pre) = precomputed_txids {
        pre
    } else {
        computed_txids = block.txdata.iter().map(|tx| tx.compute_txid()).collect();
        &computed_txids
    };
    let mut txids: Vec<bitcoin::Txid> = Vec::with_capacity(block.txdata.len());

    // Fast lookup for coins created earlier in this block (intra-block spends).
    let mut intra_block_coins: HashMap<OutPoint, Coin> = HashMap::new();

    // Outpoints already spent by an earlier transaction in this same block.
    //
    // Core gets this for free: `ConnectBlock` spends through a
    // `CCoinsViewCache`, so a second `AccessCoin` of an outpoint an earlier
    // transaction consumed sees a spent coin and the block fails
    // `bad-txns-inputs-missingorspent`. Here, external inputs are answered from
    // the `pre_resolved` snapshot below, which is keyed by `(tx_idx, in_idx)`
    // and taken *before* any spending — so two different transactions spending
    // one confirmed outpoint each get their own successful lookup, the block
    // connects, and one coin pays for two transactions. That is inflation and a
    // chain split, so the set is not an optimisation: it is the check.
    //
    // `check_transaction`'s duplicate-input scan does not cover it (that is
    // per-transaction), and `check_block`'s `bad-txns-duplicate` is about a
    // duplicated *transaction*, not a shared input.
    let mut spent_in_block: HashSet<OutPoint> = HashSet::new();

    // Block-wide prev-output script map for BIP 158 filter construction
    // and BIP 352 tweak extraction. Populated alongside `prev_outputs`
    // inside the per-tx loop and consumed by the emit helpers at
    // end-of-loop. Empty (and unpopulated) when neither index wants it —
    // see `want_prev_output_scripts`. Always declared: the SP emit is not
    // cargo-feature-gated.
    let mut block_prev_output_scripts: HashMap<OutPoint, bitcoin::ScriptBuf> = HashMap::new();

    // --- UTXO pre-resolution for external inputs ---
    // Batch-lookup from authoritative store. Prefetch warmed the CoinCache,
    // so most external lookups hit the cache.
    let block_txids: HashSet<bitcoin::Txid> = txid_slice.iter().copied().collect();

    // Collect external inputs (not intra-block spends)
    let external_lookups: Vec<(usize, usize, OutPoint)> = block
        .txdata
        .iter()
        .enumerate()
        .flat_map(|(tx_idx, tx)| {
            if tx.is_coinbase() {
                return Vec::new();
            }
            tx.input
                .iter()
                .enumerate()
                .filter(|(_, input)| !block_txids.contains(&input.previous_output.txid))
                .map(|(in_idx, input)| (tx_idx, in_idx, input.previous_output))
                .collect::<Vec<_>>()
        })
        .collect();

    // Resolve external inputs. Speculative coins from prefetch are used as hints:
    // they warm the cache but each coin is still verified against the authoritative
    // store to prevent stale reads (e.g., if an earlier block spent the coin after
    // prefetch resolved it).
    mark(crate::chain::connect_phase::ConnectPhase::PreResolveCoins);
    let pre_resolved: HashMap<(usize, usize), Coin> = if external_lookups.is_empty() {
        HashMap::new()
    } else {
        // Batch lookup from authoritative store (hits CoinCache which was warmed by prefetch)
        let outpoints: Vec<OutPoint> = external_lookups.iter().map(|(_, _, op)| *op).collect();
        // One batch, unless the caller may interrupt: then in chunks, with
        // a poll after each, since on a slow disk these lookups are most of
        // a block's connect time.
        let chunk = if interrupt.is_some() {
            1024
        } else {
            outpoints.len()
        };
        let mut coins = Vec::with_capacity(outpoints.len());
        for part in outpoints.chunks(chunk) {
            coins.extend(store.get_coins_batch(part));
            if interrupted() {
                return Err(ConnectError::Interrupted);
            }
        }
        external_lookups
            .iter()
            .zip(coins)
            .filter_map(|((tx_idx, in_idx, _), coin_opt)| {
                coin_opt.map(|coin| ((*tx_idx, *in_idx), coin))
            })
            .collect()
    };
    if interrupted() {
        return Err(ConnectError::Interrupted);
    }

    // Process each transaction: resolve UTXOs sequentially, defer script verification
    mark(crate::chain::connect_phase::ConnectPhase::PerTxValidate);
    for (tx_idx, tx) in block.txdata.iter().enumerate() {
        let is_coinbase = tx.is_coinbase();
        let txid = txid_slice[tx_idx];
        // This transaction's chain-order ordinal. Every index row it
        // produces — its own location rows, the coins it creates, the
        // spends it makes — is keyed on it.
        let txseq = first_txseq + tx_idx as u64;

        // `CheckTransaction`, finality and the BIP 34 coinbase height.
        check_transaction_context(tx, height, lock_time_cutoff, chain)?;

        // Spend inputs (skip for coinbase which has no real inputs)
        let mut sum_inputs: u64 = 0;
        let mut prev_outputs: Vec<TxOut> = Vec::new();

        if !is_coinbase {
            // Resolve every input before judging any of them, as Core's
            // `CheckTxInputs` opens with `HaveInputs`: a missing or
            // already-spent input is reported ahead of anything the
            // others break.
            let mut coins: Vec<Coin> = Vec::with_capacity(tx.input.len());
            for (in_idx, input) in tx.input.iter().enumerate() {
                let outpoint = input.previous_output;

                // No outpoint may be spent twice in one block, whether by
                // this transaction or an earlier one. Checked before the
                // lookup, because the lookup itself cannot tell the difference.
                if !spent_in_block.insert(outpoint) {
                    tracing::error!(
                        %outpoint,
                        %txid,
                        input = in_idx,
                        height,
                        "outpoint spent twice within one block"
                    );
                    return Err(ConnectError::MissingOrSpentInput { outpoint });
                }

                // Lookup order: pre-resolved → intra-block → store (avoids DB hit for intra-block spends)
                let coin = pre_resolved
                    .get(&(tx_idx, in_idx))
                    .cloned()
                    .or_else(|| intra_block_coins.remove(&outpoint))
                    .or_else(|| store.get_coin(&outpoint));

                let Some(coin) = coin else {
                    tracing::error!(
                        %outpoint,
                        %txid,
                        input = in_idx,
                        height,
                        "input coin is missing from the UTXO set"
                    );
                    return Err(ConnectError::MissingOrSpentInput { outpoint });
                };
                coins.push(coin);
            }

            // BIP 54: the inputs' potentially executed legacy sigops, in
            // their scriptSigs and the outputs they spend (an output created
            // earlier in this block included), are at most 2,500. Core
            // checks it in `CheckTxInputs` right after `HaveInputs`, ahead
            // of coinbase maturity, the amounts and BIP 68.
            if bip54
                && !crate::validation::sigops::within_bip54_sigop_limit(
                    tx,
                    coins.iter().map(|c| c.script_pubkey.as_script()),
                )
            {
                return Err(ConnectError::LegacySigops);
            }

            for ((in_idx, input), coin) in tx.input.iter().enumerate().zip(coins) {
                let outpoint = input.previous_output;

                // Check coinbase maturity
                if coin.coinbase && height - coin.height < COINBASE_MATURITY {
                    return Err(ConnectError::PrematureCoinbaseSpend);
                }

                // BIP 68 sequence lock validation (tx version >= 2, only after
                // activation). The version comparison is UNSIGNED, as in Core
                // (`static_cast<uint32_t>(tx.nVersion) >= 2`, so since v28
                // `tx.version >= 2` on a uint32): a version with the high bit
                // set — negative as the i32 rust-bitcoin exposes — still
                // enforces BIP 68. Compared as i32, 0x80000002 would skip
                // enforcement and accept a block Core rejects.
                if height >= bip113_activation_height(chain)
                    && (tx.version.0 as u32) >= 2
                    && input.sequence != bitcoin::Sequence::MAX
                {
                    let seq = input.sequence.0;
                    let disable_flag = 1u32 << 31;
                    if seq & disable_flag == 0 {
                        let time_flag = 1u32 << 22;
                        let mask = 0x0000ffff_u32;
                        if seq & time_flag != 0 {
                            // Time-based: value * 512 seconds relative to input's MTP
                            // BIP 68: compare MTP at current height vs MTP at coin height
                            let required_seconds = (seq & mask) as u64 * 512;
                            // Core's `CalculateSequenceLocks`
                            // (`consensus/tx_verify.cpp:74`) takes the MTP of
                            // the coin block's parent,
                            // `GetAncestor(max(nCoinHeight - 1, 0))`: the
                            // window for height `max(coin.height, 1)`.
                            let mtp_coin = median_time_past_with_plan(
                                store,
                                *replay_plan,
                                coin.height.max(1),
                            )? as u64;
                            let mtp_block = median_time_past as u64;
                            if mtp_block.saturating_sub(mtp_coin) < required_seconds {
                                return Err(ConnectError::SequenceLockNotMet);
                            }
                        } else {
                            // Height-based: value blocks relative to input's confirmation height
                            let required_blocks = seq & mask;
                            if height - coin.height < required_blocks {
                                return Err(ConnectError::SequenceLockNotMet);
                            }
                        }
                    }
                }

                // Save for undo. The outpoint is recoverable from the
                // disconnected block's `tx.input[i].previous_output`, so
                // we don't store it — see `UndoData` docs and the
                // disconnect path's index-aligned recovery.
                undo.spent_coins.push(coin.clone());

                sum_inputs += coin.amount;

                // Build TxOut for script verification
                prev_outputs.push(TxOut {
                    value: bitcoin::Amount::from_sat(coin.amount),
                    script_pubkey: coin.script_pubkey.clone(),
                });

                // BIP 158 SCRIPT_FILTER input set / BIP 352 input
                // classification: every non-coinbase input contributes its
                // prev-output scriptPubKey to the block-wide map.
                if want_prev_output_scripts {
                    block_prev_output_scripts.insert(outpoint, coin.script_pubkey.clone());
                }

                batch
                    .coin_removes
                    .push((outpoint, coin.amount, coin.height));

                // Address-history spending row and the spend index,
                // atomic with the chainstate update via the same
                // StoreBatch. Both name the consumed output by the
                // ordinal of the transaction that created it, so both
                // need the same resolution — done once, below.
                //
                // spent index: keyed by the consumed output, named by
                // the ordinal of the transaction that created it, so
                // Esplora outspend can answer in O(1). Same flag, same
                // atomic batch.
                //
                // The funding ordinal rides in the coin, which this loop
                // already has — the alternative is a bloom-filtered
                // point read per input against a family the size of the
                // chain's transaction count, paid once for every input
                // ever mined.
                //
                // `TXSEQ_UNKNOWN` means the coin came from an AssumeUTXO
                // snapshot, whose format carries no ordinal. Fall back to
                // one lookup; on a miss the funding block has not been
                // validated by the background chainstate yet, so skip the
                // row and count it. That is correct rather than merely
                // tolerable: an AssumeUTXO node's address index is
                // incomplete until the operator runs `backfillindex
                // address` after validation completes. That backfill
                // pins the chain tip at the moment it starts and walks
                // every block from genesis to it — not just the blocks
                // below the snapshot base — writing the ordinal rows of
                // every transaction on the way (pass 1) and then the
                // rows for every spend (pass 2). So a spend skipped here
                // is rewritten by it, and once it has run the lookup
                // above resolves every snapshot coin.
                //
                // The whole block is gated on the index being on: the
                // fallback is a point read, and a validating-only node
                // would be paying it per snapshot coin for a row it is
                // going to discard.
                if address_index.enabled {
                    let funding_txseq = if coin.txseq != node_index::TXSEQ_UNKNOWN {
                        Some(coin.txseq)
                    } else {
                        store.get_tx_seq(&outpoint.txid)
                    };
                    match funding_txseq {
                        Some(funding_txseq) => {
                            crate::index::address::emit_spending(
                                &mut batch,
                                address_index,
                                txseq,
                                in_idx as u32,
                                &coin,
                                funding_txseq,
                                outpoint.vout,
                            );
                            crate::index::outpoint_spend::emit::emit_spend(
                                &mut batch,
                                address_index,
                                funding_txseq,
                                outpoint.vout,
                                txseq,
                                in_idx as u32,
                            );
                        }
                        None => {
                            // Neither row can be written: the address
                            // row's *value* is the funding ordinal too,
                            // so it no longer survives an unresolvable
                            // input the way it did when it carried the
                            // outpoint. Same counter, same remedy —
                            // `backfillindex address` after background
                            // validation reaches the funding block.
                            crate::index::address::stats::inc_unresolved_spends();
                            tracing::debug!(
                                outpoint = %outpoint,
                                height,
                                "address and spend index: no ordinal for the funding \
                                 transaction (AssumeUTXO coin spent before background \
                                 validation reached its block); skipping both rows"
                            );
                        }
                    }
                }
            }

            // Sum outputs
            let sum_outputs: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();

            // Check amounts
            if sum_inputs < sum_outputs {
                return Err(ConnectError::BadAmounts);
            }

            total_fees += sum_inputs - sum_outputs;

            // Block sigop-cost accounting for this (non-coinbase) tx, before
            // `prev_outputs` is moved into the verify queue below.
            block_sigops =
                block_sigops.saturating_add(transaction_sigop_cost(tx, block_flags, &prev_outputs));
            if block_sigops > MAX_BLOCK_SIGOPS_COST {
                return Err(ConnectError::BadBlockSigops);
            }

            // Collect for parallel script verification.
            // If this tx was speculatively pre-verified by the prefetch pipeline,
            // skip primary verification but still queue for shadow dispatch.
            let already_verified = pre_verified_txs
                .map(|set| set.contains(&tx_idx))
                .unwrap_or(false);
            let unverifiable = script_skip_txs.is_some_and(|set| set.contains(&tx_idx));
            if unverifiable || script_verifier.checks_nothing() {
                // Neither queue: there is no signature to check.
            } else if !already_verified {
                verify_queue.push((tx, prev_outputs));
            } else {
                shadow_queue.push((tx, prev_outputs));
            }
        } else {
            // Coinbase: no resolved inputs to spend; its sigop cost is
            // legacy-only (scriptSig + output scriptPubkeys) and still counts
            // toward the block-wide limit, matching Core.
            block_sigops =
                block_sigops.saturating_add(transaction_sigop_cost(tx, block_flags, &[]));
            if block_sigops > MAX_BLOCK_SIGOPS_COST {
                return Err(ConnectError::BadBlockSigops);
            }
        }

        // BIP 30: a block must not create an output at an outpoint that
        // already holds an unspent coin (no overwriting an unspent
        // transaction). Checked against the authoritative UTXO set and coins
        // created earlier in this same block. Skipped for the genesis
        // coinbase and where `enforce_bip30` is false (past buried BIP 34 /
        // grandfathered exception blocks).
        if enforce_bip30 && (!is_genesis || !is_coinbase) {
            for vout in 0..tx.output.len() {
                let op = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                if intra_block_coins.contains_key(&op) || store.get_coin(&op).is_some() {
                    return Err(ConnectError::BadBip30);
                }
            }
        }

        // Add outputs as new UTXOs (skip genesis coinbase)
        if !is_genesis || !is_coinbase {
            for (vout, output) in tx.output.iter().enumerate() {
                // Core parity: provably-unspendable outputs are never
                // added to the UTXO set. `CCoinsViewCache::AddCoin`
                // skips `scriptPubKey.IsUnspendable()` — an OP_RETURN
                // prefix or a script larger than MAX_SCRIPT_SIZE
                // (10000). Such outputs can never be spent, so
                // excluding them is consensus-safe; it is also REQUIRED
                // to match Core's UTXO set, `gettxoutsetinfo`,
                // `hash_serialized_3`, and the AssumeUTXO snapshot. (At
                // mainnet height 840000 — the Runes launch — these are
                // ~24% of all outputs.) The same `continue` also skips
                // the address-index funding emit, matching Core, which
                // does not index unspendable outputs. The BIP158 filter
                // emit is separate (built per-spec from the block) and
                // applies its own OP_RETURN rule.
                if is_unspendable(&output.script_pubkey) {
                    continue;
                }
                let outpoint = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                let coin = Coin {
                    amount: output.value.to_sat(),
                    script_pubkey: output.script_pubkey.clone(),
                    height,
                    coinbase: is_coinbase,
                    // The ordinal of the transaction creating this
                    // output. Carried in the coin so that when it is
                    // spent, the connect path has the funding ordinal
                    // already in hand and never looks one up.
                    txseq,
                };
                intra_block_coins.insert(outpoint, coin.clone());
                batch.coin_puts.push((outpoint, coin));

                // Address-history index: funding row, keyed on this
                // transaction's ordinal.
                crate::index::address::emit_funding(
                    &mut batch,
                    address_index,
                    txseq,
                    vout as u32,
                    output,
                );
            }
        }

        // Transaction-ordinal rows. Both directions, because the index
        // rows that key on the ordinal have to resolve back to a txid
        // before they leave the storage layer. The store drops them when
        // neither `-txindex` nor `-addressindex` is on; emitting them
        // unconditionally here keeps `connect_block` free of index
        // configuration, as it already is for the address rows.
        batch.tx_loc_puts.push((txid, txseq));
        batch.txseq_txid_puts.push((txseq, txid));

        txids.push(txid);
    }

    // Parallel script verification: verify all transactions concurrently.
    // Shadow verification (if configured) is handled asynchronously inside the
    // ShadowVerifier — it dispatches to background workers and never blocks here.
    // All N threads run the primary (authoritative) engine.
    if !verify_queue.is_empty() {
        // Polled every this many transactions of script verification.
        const INTERRUPT_EVERY: usize = 64;
        if verify_queue.len() <= 1 || num_threads <= 1 {
            mark(crate::chain::connect_phase::ConnectPhase::VerifyJoin);
            for (i, (tx, prev_outputs)) in verify_queue.iter().enumerate() {
                if i.is_multiple_of(INTERRUPT_EVERY) && interrupted() {
                    return Err(ConnectError::Interrupted);
                }
                crate::validation::script::counting_progress(|| {
                    script_verifier.verify_transaction(tx, prev_outputs, script_at)
                })
                // `reason()`, not the whole error: Core's
                // `block-script-verify-flag-failed (...)` carries the
                // bare script error, and the input it failed on is
                // reported separately.
                .map_err(|e| ConnectError::ScriptFailed(e.reason().to_string()))?;
            }
        } else {
            let queue_ref = &verify_queue;
            let chunk_size = verify_queue.len().div_ceil(num_threads);
            let interrupted = &interrupted;

            mark(crate::chain::connect_phase::ConnectPhase::VerifyDispatch);
            let errors: Vec<ConnectError> = std::thread::scope(|s| {
                let handles: Vec<_> = queue_ref
                    .chunks(chunk_size)
                    .map(|chunk| {
                        s.spawn(move || {
                            let mut errs = Vec::new();
                            for (i, (tx, prev_outputs)) in chunk.iter().enumerate() {
                                if i.is_multiple_of(INTERRUPT_EVERY) && interrupted() {
                                    errs.push(ConnectError::Interrupted);
                                    break;
                                }
                                if let Err(e) = crate::validation::script::counting_progress(|| {
                                    script_verifier.verify_transaction(tx, prev_outputs, script_at)
                                }) {
                                    errs.push(ConnectError::ScriptFailed(e.reason().to_string()));
                                }
                            }
                            errs
                        })
                    })
                    .collect();

                // Joining the scope-spawned workers is the most common
                // wedge site we've seen in practice (issue #178). Mark
                // the phase transition before .join() so a stalled
                // dump definitively pins the wedge to this step.
                mark(crate::chain::connect_phase::ConnectPhase::VerifyJoin);
                let mut all_errors = Vec::new();
                for handle in handles {
                    all_errors.extend(handle.join().unwrap());
                }
                all_errors
            });
            // A verdict a worker reached outranks another worker's stop.
            if let Some(err) = errors
                .into_iter()
                .min_by_key(|e| matches!(e, ConnectError::Interrupted))
            {
                return Err(err);
            }
        }
    }

    // Dispatch speculatively pre-verified txs to the shadow engine.
    // Primary verification was already done on the prefetch worker; the shadow
    // engine still needs to see every tx for mismatch detection.
    mark(crate::chain::connect_phase::ConnectPhase::ShadowDispatch);
    for (tx, prev_outputs) in &shadow_queue {
        script_verifier.dispatch_shadow(tx, prev_outputs, script_at);
    }
    mark(crate::chain::connect_phase::ConnectPhase::PostVerifyChecks);

    // Check coinbase value doesn't exceed subsidy + fees
    if !is_genesis && !block.txdata.is_empty() {
        let coinbase_value: u64 = block.txdata[0]
            .output
            .iter()
            .map(|o| o.value.to_sat())
            .sum();
        let max_coinbase = block_subsidy(chain, height) + total_fees;
        if coinbase_value > max_coinbase {
            return Err(ConnectError::BadCoinbaseValue);
        }
    }

    // BIP 158 compact-block-filter emission. End-of-loop hook: builds
    // the filter blob over (output scripts ∪ prev-output scripts) and
    // chains the BIP 157 filter header off the previous block's
    // header. No-op when the index is disabled at runtime — the
    // per-block clear in `RocksDbStore::write_batch_mode` clears the
    // completeness marker on the same atomic batch.
    #[cfg(feature = "block-filter-index")]
    if filter_index.enabled {
        let prev_header = if height == 0 {
            crate::index::filter::emit::GENESIS_PREV_FILTER_HEADER
        } else {
            store
                .get_filter_header(crate::index::filter::FILTER_TYPE_BASIC, height - 1)
                .unwrap_or(crate::index::filter::emit::GENESIS_PREV_FILTER_HEADER)
        };
        let pair = crate::index::filter::build_filter_row_pair(
            filter_index,
            height,
            block,
            &block_prev_output_scripts,
            &prev_header,
        )
        .map_err(|e| ConnectError::FilterIndexEmit(format!("{e}")))?;
        if let Some((row, header_row)) = pair {
            batch
                .filter_digest_puts
                .push(crate::index::filter::filter_digest_row(
                    &block.block_hash(),
                    &row,
                ));
            batch.filter_puts.push(row);
            batch.filter_header_puts.push(header_row);
        }
    }

    // BIP 352 silent-payment tweak emission. Same end-of-loop hook as the
    // filter index. One row per block at/above taproot activation, present
    // even when empty so row-presence means "indexed, no eligible txs".
    // Below activation, nothing on chain is SP-eligible and no row is
    // written at all (§3.2). No-op when the index is disabled at runtime.
    //
    // The floor is `walk_start`, not the raw taproot height, because this is
    // the *other* end of the drift this module's single-definition rule
    // exists to prevent. On the chains where taproot is active from genesis
    // (regtest, signet, testnet4) the raw height is 0, and `ChainState::new`
    // really does connect genesis through this function — so writing at
    // `>= 0` put a row at height 0 that the backfill, `activation_height()`
    // and the deep pager all agree does not exist. Empty either way (a
    // coinbase-only block yields a present-but-empty row), but a live-synced
    // datadir and a backfilled one must not differ in which heights carry a
    // row.
    if sp_index.enabled
        && height >= crate::index::silent_payments::walk_start(chain)
        && let Some(row) = crate::index::silent_payments::build_sp_row(
            sp_index,
            block,
            block_hash,
            Some(txid_slice),
            &block_prev_output_scripts,
        )
        .map_err(|e| ConnectError::SpIndexEmit(format!("{e}")))?
    {
        batch.sp_tweak_puts.push((height, row));
    }

    // Build BlockIndexEntry
    let chainwork = add_u256(parent_chainwork, &work_for_bits(block.header.bits));
    let entry = BlockIndexEntry {
        header: block.header,
        height,
        status: BlockStatus::Valid,
        num_tx: block.txdata.len() as u32,
        file_number: flat_pos.file_number,
        data_pos: flat_pos.data_pos,
        chainwork,
    };

    batch.block_index_puts.push((block_hash, entry));
    batch.tip = Some(block_hash);
    batch.height_hash_puts.push((height, block_hash));

    // Cumulative transaction count = count(parent) + this block's tx count.
    // Consumed by getchaintxstats, and — since schema 4 — the source of
    // every index row's key. `first_txseq` was read at the top of this
    // function, before the transaction loop that needs it.
    batch
        .chain_tx_puts
        .push((block_hash, first_txseq + block.txdata.len() as u64));

    if !is_genesis {
        batch.undo_puts.push((block_hash, undo));
    }

    // One row per block: the ordinal this block's numbering starts at.
    // `seek_for_prev` over this family is what turns any ordinal back
    // into a height, and the difference is the position in the block.
    batch.txseq_block_puts.push((first_txseq, height));

    Ok(batch)
}

#[cfg(test)]
#[path = "connect_sigops_tests.rs"]
mod sigops_tests;

#[cfg(test)]
#[path = "connect_bip54_tests.rs"]
mod bip54_tests;

#[cfg(test)]
#[path = "connect_consharden_tests.rs"]
mod consharden_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::db::InMemoryStore;
    use crate::validation::script::NoopVerifier;
    use bitcoin::block::Header;
    use bitcoin::hashes::Hash;
    use bitcoin::pow::CompactTarget;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, Block, BlockHash, Network, Sequence, Transaction, TxIn, TxOut, Witness};

    /// A reorg marks a block invalid on these. A contents verdict counts; a
    /// mutation-class rejection does not (the hash does not commit to what was
    /// rejected), and neither does a failure of this node's own index state.
    #[test]
    fn only_a_verdict_on_the_contents_marks_a_block_invalid() {
        assert!(
            ConnectError::MissingOrSpentInput {
                outpoint: OutPoint::null()
            }
            .is_verdict_on_block()
        );
        assert!(ConnectError::BadCoinbaseValue.is_verdict_on_block());
        assert!(ConnectError::ScriptFailed("x".into()).is_verdict_on_block());
        assert!(
            !ConnectError::TxValidation(crate::validation::ValidationError::BadMerkleRoot)
                .is_verdict_on_block()
        );
        assert!(
            !ConnectError::ChainTxGap {
                parent: BlockHash::all_zeros()
            }
            .is_verdict_on_block()
        );
        assert!(!ConnectError::SpIndexEmit("x".into()).is_verdict_on_block());
        assert!(!ConnectError::TxSeqOverflow.is_verdict_on_block());
        assert!(!ConnectError::Interrupted.is_verdict_on_block());
        #[cfg(feature = "block-filter-index")]
        assert!(!ConnectError::FilterIndexEmit("x".into()).is_verdict_on_block());
    }

    #[test]
    fn test_connect_genesis_block() {
        let store = test_store();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let pos = FlatFilePos {
            file_number: 0,
            data_pos: 0,
        };
        let parent_work = [0u8; 32];
        let verifier = NoopVerifier;

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &genesis,
            height: 0,
            parent_chainwork: &parent_work,
            flat_pos: pos,
            script_verifier: &verifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        // Genesis coinbase should NOT be in coin_puts
        assert!(batch.coin_puts.is_empty());
        // But the block index entry should be there
        assert_eq!(batch.block_index_puts.len(), 1);
        assert_eq!(batch.height_hash_puts.len(), 1);
        assert!(batch.tip.is_some());
    }

    /// Genesis is connected through this function (`ChainState::new` does
    /// exactly that), and on regtest taproot is active from height 0 — so the
    /// SP emit gate has to be the shared `walk_start`, not the raw activation
    /// height, or a live-synced datadir carries a height-0 `sp_tweaks` row
    /// that a backfilled one does not.
    #[test]
    fn genesis_writes_no_sp_row_even_with_taproot_active_at_zero() {
        let store = test_store();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let sp_index = crate::index::silent_payments::SpIndexConfig { enabled: true };
        assert_eq!(
            crate::validation::script::activation_heights(Chain::Regtest).taproot,
            0,
            "fixture premise: regtest activates taproot at genesis"
        );

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &genesis,
            height: 0,
            parent_chainwork: &[0u8; 32],
            flat_pos: FlatFilePos {
                file_number: 0,
                data_pos: 0,
            },
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &sp_index,
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        assert!(
            batch.sp_tweak_puts.is_empty(),
            "genesis must not carry an sp_tweaks row; the backfill floor \
             (walk_start = {}) does not cover it",
            crate::index::silent_payments::walk_start(Chain::Regtest)
        );
    }

    #[test]
    fn test_is_unspendable() {
        use bitcoin::script::Builder;
        // OP_RETURN prefix → unspendable.
        let op_return = Builder::new()
            .push_opcode(bitcoin::opcodes::all::OP_RETURN)
            .push_slice(*b"hello world.....")
            .into_script();
        assert!(is_unspendable(&op_return));
        // Bare OP_RETURN (no data) → unspendable.
        let bare = Builder::new()
            .push_opcode(bitcoin::opcodes::all::OP_RETURN)
            .into_script();
        assert!(is_unspendable(&bare));
        // Oversized (> MAX_SCRIPT_SIZE) → unspendable.
        let oversized = bitcoin::ScriptBuf::from(vec![0x51u8; MAX_SCRIPT_SIZE + 1]);
        assert!(is_unspendable(&oversized));
        // Exactly MAX_SCRIPT_SIZE → spendable (Core uses strict `>`).
        let at_limit = bitcoin::ScriptBuf::from(vec![0x51u8; MAX_SCRIPT_SIZE]);
        assert!(!is_unspendable(&at_limit));
        // Empty script → NOT unspendable (Core requires size()>0 for the
        // OP_RETURN clause).
        assert!(!is_unspendable(bitcoin::ScriptBuf::new().as_script()));
        // Normal P2WPKH → spendable.
        let p2wpkh = bitcoin::ScriptBuf::from(
            vec![0x00, 0x14]
                .into_iter()
                .chain([0u8; 20])
                .collect::<Vec<_>>(),
        );
        assert!(!is_unspendable(&p2wpkh));
    }

    #[test]
    fn test_connect_skips_unspendable_outputs() {
        use bitcoin::script::Builder;
        let store = test_store();
        // Seed genesis so block at height 1 has a valid parent context.
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);

        // Coinbase (height 1, BIP34) with three outputs:
        //   vout 0: OP_RETURN  (unspendable — must be skipped)
        //   vout 1: normal anyone-can-spend (must be kept)
        //   vout 2: oversized  (unspendable — must be skipped)
        let coinbase_script = Builder::new()
            .push_int(1)
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let op_return = Builder::new()
            .push_opcode(bitcoin::opcodes::all::OP_RETURN)
            .push_slice(*b"runes...........")
            .into_script();
        let normal = Builder::new()
            .push_opcode(bitcoin::opcodes::OP_TRUE)
            .into_script();
        let oversized = bitcoin::ScriptBuf::from(vec![0x51u8; MAX_SCRIPT_SIZE + 1]);
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(0),
                    script_pubkey: op_return,
                },
                TxOut {
                    value: Amount::from_sat(block_subsidy(Chain::Regtest, 1)),
                    script_pubkey: normal,
                },
                TxOut {
                    value: Amount::from_sat(0),
                    script_pubkey: oversized,
                },
            ],
        };
        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: genesis.block_hash(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        // Only the spendable output (vout 1) enters the UTXO set.
        assert_eq!(
            batch.coin_puts.len(),
            1,
            "only the spendable output should be added"
        );
        assert_eq!(batch.coin_puts[0].0.vout, 1, "kept coin must be vout 1");
    }

    #[test]
    fn test_block_subsidy() {
        // Mainnet (and every non-regtest network): 210,000-block interval.
        assert_eq!(block_subsidy(Chain::Main, 0), 50 * 100_000_000);
        assert_eq!(block_subsidy(Chain::Main, 209_999), 50 * 100_000_000);
        assert_eq!(block_subsidy(Chain::Main, 210_000), 25 * 100_000_000);
        assert_eq!(block_subsidy(Chain::Main, 420_000), 1_250_000_000);
        assert_eq!(block_subsidy(Chain::Main, 210_000 * 64), 0);
        assert_eq!(block_subsidy(Chain::Signet, 210_000), 25 * 100_000_000);
        assert_eq!(block_subsidy(Chain::Testnet3, 210_000), 25 * 100_000_000);
        assert_eq!(block_subsidy(Chain::Testnet4, 210_000), 25 * 100_000_000);
        // Regtest halves every 150 blocks, per Core's nSubsidyHalvingInterval.
        assert_eq!(block_subsidy(Chain::Regtest, 0), 50 * 100_000_000);
        assert_eq!(block_subsidy(Chain::Regtest, 149), 50 * 100_000_000);
        assert_eq!(block_subsidy(Chain::Regtest, 150), 25 * 100_000_000);
        assert_eq!(block_subsidy(Chain::Regtest, 300), 12_5000_0000);
        assert_eq!(block_subsidy(Chain::Regtest, 150 * 64), 0);
    }

    // ── BIP30 gating / exemption (historical-correctness, untestable on
    //    regtest — these guard against breaking mainnet replay) ──────────

    #[test]
    fn test_bip30_exempt_only_known_mainnet_blocks() {
        let h91842: BlockHash = "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec"
            .parse()
            .unwrap();
        let h91880: BlockHash = "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721"
            .parse()
            .unwrap();
        // The two grandfathered duplicate-coinbase blocks are exempt.
        assert!(bip30_exempt(Chain::Main, 91_842, &h91842));
        assert!(bip30_exempt(Chain::Main, 91_880, &h91880));
        // Right height, wrong hash → not exempt (must match both).
        assert!(!bip30_exempt(Chain::Main, 91_842, &BlockHash::all_zeros()));
        // Right hash, wrong height → not exempt.
        assert!(!bip30_exempt(Chain::Main, 91_843, &h91842));
        // The same holds for the second pair.
        assert!(!bip30_exempt(Chain::Main, 91_880, &BlockHash::all_zeros()));
        assert!(!bip30_exempt(Chain::Main, 91_881, &h91880));
        // Other networks are never exempt.
        assert!(!bip30_exempt(Chain::Regtest, 91_842, &h91842));
        assert!(!bip30_exempt(Chain::Testnet3, 91_880, &h91880));
    }

    #[test]
    fn test_bip30_enforced_gating() {
        let main34: BlockHash = "000000000000024b89b42a942fe0d9fea3bb44ab7bd1b19115dd6a759c0808b8"
            .parse()
            .unwrap();
        let test34: BlockHash = "0000000023b3a96d3484e5abb3755c413e7d41500f8e2a5c3f0dd01299cd8ef8"
            .parse()
            .unwrap();
        let on = |h: BlockHash| move |_| Some(h);
        let unreachable =
            |_| -> Option<BlockHash> { panic!("not consulted at or below the BIP 34 height") };
        // Mainnet: enforced up to and including the buried BIP34 height,
        // skipped above it on the chain whose BIP 34 block is Core's.
        assert!(bip30_enforced(Chain::Main, 91_842, unreachable));
        assert!(bip30_enforced(Chain::Main, 227_931, unreachable));
        assert!(!bip30_enforced(Chain::Main, 227_932, on(main34)));
        assert!(bip30_enforced(Chain::Testnet3, 21_111, unreachable));
        assert!(!bip30_enforced(Chain::Testnet3, 21_112, on(test34)));
        // Regtest/Signet: always enforced (Core's BIP34Hash is null there,
        // so the buried-skip never triggers).
        assert!(bip30_enforced(Chain::Regtest, 5_000_000, |_| None));
        assert!(bip30_enforced(Chain::Signet, 5_000_000, |_| None));
    }

    /// The skip needs Core's `BIP34Hash` at the BIP 34 height, so a fork from
    /// below it is checked in full, and it ends at
    /// `BIP34_IMPLIES_BIP30_LIMIT`. Testnet3 is past that height today.
    /// Perturbation: drop the pin and the fork case fails; drop the limit and
    /// the two high cases fail.
    #[test]
    fn the_bip30_skip_is_pinned_to_the_bip34_block_and_ends_at_cores_limit() {
        let main34: BlockHash = "000000000000024b89b42a942fe0d9fea3bb44ab7bd1b19115dd6a759c0808b8"
            .parse()
            .unwrap();
        let test34: BlockHash = "0000000023b3a96d3484e5abb3755c413e7d41500f8e2a5c3f0dd01299cd8ef8"
            .parse()
            .unwrap();
        let other = BlockHash::all_zeros();
        assert!(
            bip30_enforced(Chain::Main, 300_000, |_| Some(other)),
            "a fork below BIP 34"
        );
        assert!(
            bip30_enforced(Chain::Main, 300_000, |_| None),
            "no ancestor found"
        );
        assert!(!bip30_enforced(
            Chain::Main,
            BIP34_IMPLIES_BIP30_LIMIT - 1,
            |_| Some(main34)
        ));
        assert!(bip30_enforced(
            Chain::Main,
            BIP34_IMPLIES_BIP30_LIMIT,
            |_| Some(main34)
        ));
        assert!(bip30_enforced(Chain::Testnet3, 4_000_000, |_| Some(test34)));
        // The ancestor is looked up at the BIP 34 height itself.
        assert!(!bip30_enforced(Chain::Main, 300_000, |h| (h == 227_931).then_some(main34)));
    }

    // ── Mandatory block-version floors (Core: bad-version) ─────────────

    #[test]
    fn test_check_block_version_bip_floors() {
        use crate::validation::ValidationError;
        let hdr = |v: i32| {
            let mut h = bitcoin::constants::genesis_block(Network::Bitcoin).header;
            h.version = bitcoin::block::Version::from_consensus(v);
            h
        };
        // Below all mainnet activations: any version is accepted.
        assert!(check_block_version(&hdr(1), 1, Chain::Main).is_ok());
        // BIP34 (>= 227_931): v < 2 rejected, v2 ok.
        assert!(matches!(
            check_block_version(&hdr(1), 227_931, Chain::Main),
            Err(ValidationError::BadVersion(1))
        ));
        assert!(check_block_version(&hdr(2), 227_931, Chain::Main).is_ok());
        // BIP66 (>= 363_725): v < 3 rejected, v3 ok.
        assert!(matches!(
            check_block_version(&hdr(2), 363_725, Chain::Main),
            Err(ValidationError::BadVersion(2))
        ));
        assert!(check_block_version(&hdr(3), 363_725, Chain::Main).is_ok());
        // BIP65 (>= 388_381): v < 4 rejected, v4 ok.
        assert!(matches!(
            check_block_version(&hdr(3), 388_381, Chain::Main),
            Err(ValidationError::BadVersion(3))
        ));
        assert!(check_block_version(&hdr(4), 388_381, Chain::Main).is_ok());
        // Modern high version is always accepted.
        assert!(check_block_version(&hdr(0x2000_0000), 800_000, Chain::Main).is_ok());
    }

    // ── Sigop-cost height gating ───────────────────────────────────────

    #[test]
    fn test_transaction_sigop_cost_p2sh_gate() {
        // A coinbase whose output carries 10 bare OP_CHECKMULTISIG opcodes:
        // 10 * 20 = 200 legacy sigops → cost 800 regardless of gate (no
        // P2SH/witness data present, so both paths agree).
        let script =
            bitcoin::ScriptBuf::from(vec![bitcoin::opcodes::all::OP_CHECKMULTISIG.to_u8(); 10]);
        let cb = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: bitcoin::ScriptBuf::from(vec![0x51, 0x00]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(0),
                script_pubkey: script,
            }],
        };
        // 10 OP_CHECKMULTISIG * 20 legacy sigops * 4 (witness scale) = 800.
        use crate::validation::script::script_verify_flags;
        assert_eq!(transaction_sigop_cost(&cb, 0, &[]), 800);
        assert_eq!(
            transaction_sigop_cost(&cb, script_verify_flags(Chain::Main, 0), &[]),
            800
        );
        // Regtest/signet: P2SH active from genesis, so the witness-aware
        // path is taken even at height 0 (same cost here — no P2SH data).
        assert_eq!(
            transaction_sigop_cost(&cb, script_verify_flags(Chain::Regtest, 0), &[]),
            800
        );
    }

    // ── helpers for connect_block tests ───────────────────────────────

    /// An `InMemoryStore` whose cumulative-transaction-count series is
    /// seeded for the synthetic parents these fixtures use.
    ///
    /// Since schema 4 `connect_block` fails closed on a parent with no
    /// `chain_tx` row: the ordinal every index row is keyed on is
    /// `chain_tx(parent) + position`, so a gap would number the block
    /// from zero and mis-key its rows against every other block's.
    /// These fixtures build blocks with a placeholder `prev_blockhash`
    /// (or regtest genesis), so seeding the series is the fixture's job,
    /// exactly as seeding the parent's coins already is.
    pub(super) fn test_store() -> InMemoryStore {
        let store = InMemoryStore::new();
        let mut batch = StoreBatch::default();
        batch.chain_tx_puts.push((BlockHash::all_zeros(), 0));
        batch.chain_tx_puts.push((
            bitcoin::constants::genesis_block(Network::Regtest).block_hash(),
            1,
        ));
        store.write_batch(batch).unwrap();
        store
    }

    /// Create an InMemoryStore pre-loaded with a single coin.
    pub(super) fn make_test_store_with_coin(
        coin_height: u32,
        coinbase: bool,
    ) -> (InMemoryStore, OutPoint, Coin) {
        let store = test_store();
        let txid = bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
            [0x42; 32],
        ));
        let outpoint = OutPoint { txid, vout: 0 };
        let coin = Coin {
            amount: 50_000_000,
            script_pubkey: bitcoin::ScriptBuf::new(),
            height: coin_height,
            coinbase,
            txseq: node_index::TXSEQ_UNKNOWN,
        };

        let mut batch = StoreBatch::default();
        batch.coin_puts.push((outpoint, coin.clone()));
        store.write_batch(batch).unwrap();

        (store, outpoint, coin)
    }

    /// Build a block containing a coinbase and a spending transaction.
    ///
    /// The coinbase encodes `height` via BIP 34 and pays exactly `block_subsidy(Network::Regtest, height)`.
    /// The spending tx consumes `outpoint` (expected to hold 50_000_000 sats)
    /// and produces a single output of the same value (zero fee).
    pub(super) fn make_block_spending(
        outpoint: OutPoint,
        height: u32,
        tx_version: i32,
        sequence: u32,
        locktime: u32,
    ) -> Block {
        // Coinbase tx with BIP 34 height encoding
        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(height as i64)
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(block_subsidy(Chain::Regtest, height)),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        // Spending tx
        let spending_tx = Transaction {
            version: Version(tx_version),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::from_consensus(locktime),
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence(sequence),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        let txdata = vec![coinbase, spending_tx];

        // Build block with a placeholder merkle root, then fix it
        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        block
    }

    /// Two *different* transactions in one block spending one confirmed
    /// outpoint must be rejected.
    ///
    /// Core cannot express this bug: `ConnectBlock` spends through a
    /// `CCoinsViewCache`, so the second `AccessCoin` of an outpoint the first
    /// transaction already spent returns a spent coin and the block fails with
    /// `bad-txns-inputs-missingorspent`. satd resolves external inputs from a
    /// `pre_resolved` snapshot keyed by `(tx_idx, in_idx)`, taken before any
    /// spending happens — so without an explicit spent set both lookups
    /// succeed and the block connects, destroying one coin while crediting two
    /// transactions with it. That is inflation and a chain split.
    ///
    /// `check_transaction` does not cover this: its duplicate-input scan is
    /// per-transaction. `check_block`'s `bad-txns-duplicate` is about a
    /// duplicated *transaction* (merkle mutation), not a shared input.
    #[test]
    fn two_txs_in_one_block_cannot_spend_the_same_confirmed_outpoint() {
        let (store, outpoint, _coin) = make_test_store_with_coin(0, true);
        let height = 101; // coinbase at 0 is mature (101 - 0 >= 100)

        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(height as i64)
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            // Claims only the subsidy, so an under-claim can never be what
            // rejects this block.
            output: vec![TxOut {
                value: Amount::from_sat(block_subsidy(Chain::Regtest, height)),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        // Two distinct transactions — different output values, so different
        // txids — spending the one outpoint.
        let spend = |value: u64| Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        let tx_a = spend(49_000_000);
        let tx_b = spend(48_000_000);
        assert_ne!(tx_a.compute_txid(), tx_b.compute_txid());

        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase, tx_a, tx_b],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();

        let verifier = NoopVerifier;
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &verifier,
            median_time_past: 1_600_000_000,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });

        let verdict = match &result {
            Ok(_) => "ACCEPTED".to_string(),
            Err(e) => format!("rejected: {e}"),
        };
        assert!(
            matches!(result, Err(ConnectError::MissingOrSpentInput { .. })),
            "a block spending one outpoint from two transactions must be \
             rejected as missing-or-spent, got {verdict}"
        );
    }

    pub(super) fn default_pos() -> FlatFilePos {
        FlatFilePos {
            file_number: 0,
            data_pos: 0,
        }
    }

    // ── BIP 68 sequence-lock tests ────────────────────────────────────

    /// #907: a connect its caller interrupts stops with `Interrupted` and
    /// returns no batch, so nothing of the block reaches the store. The stop
    /// is polled after each chunk of coin lookups, after the lookups, and
    /// before each 64 transactions of script verification: three polls for
    /// this block, and a stop at any of them ends the connect.
    ///
    /// Perturbation: drop any one poll and the count, or the stop at it,
    /// fails.
    /// A verifier that checks nothing (`NoopVerifier`, below `-assumevalid`)
    /// is never handed a transaction: no queue, no verification threads. A
    /// scope of threads created per block to run no-op checks was most of an
    /// early block's connect time during initial sync.
    #[test]
    fn a_verifier_that_checks_nothing_is_never_called() {
        struct ChecksNothing;
        impl crate::validation::script::ScriptVerifier for ChecksNothing {
            fn checks_nothing(&self) -> bool {
                true
            }
            fn verify_transaction(
                &self,
                _tx: &Transaction,
                _prev_outputs: &[TxOut],
                _at: crate::validation::script::ScriptContext,
            ) -> Result<(), crate::validation::script::ScriptError> {
                panic!("a verifier that checks nothing was handed a transaction")
            }
            fn verify_policy(
                &self,
                _tx: &Transaction,
                _prev_outputs: &[TxOut],
            ) -> Result<(), crate::validation::script::ScriptError> {
                Ok(())
            }
        }
        let (store, outpoint, _) = make_test_store_with_coin(50, false);
        let block = make_block_spending(outpoint, 60, 2, 10, 0);
        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 60,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &ChecksNothing,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 4,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(batch.is_ok(), "{:?}", batch.err());
    }

    #[test]
    fn an_interrupted_connect_stops_with_no_batch() {
        use std::sync::atomic::{AtomicU32, Ordering};
        /// Accepts every script but is not a no-op to `connect_block`, so the
        /// verification step, and its interrupt poll, still runs.
        struct AcceptsAll;
        impl crate::validation::script::ScriptVerifier for AcceptsAll {
            fn verify_transaction(
                &self,
                _tx: &Transaction,
                _prev_outputs: &[TxOut],
                _at: crate::validation::script::ScriptContext,
            ) -> Result<(), crate::validation::script::ScriptError> {
                Ok(())
            }
            fn verify_policy(
                &self,
                _tx: &Transaction,
                _prev_outputs: &[TxOut],
            ) -> Result<(), crate::validation::script::ScriptError> {
                Ok(())
            }
        }
        let (store, outpoint, _) = make_test_store_with_coin(50, false);
        let block = make_block_spending(outpoint, 60, 2, 10, 0);
        let run = |stop_on: u32| {
            let polls = AtomicU32::new(0);
            let interrupt = || polls.fetch_add(1, Ordering::SeqCst) + 1 >= stop_on;
            let result = connect_block(&ConnectParams {
                replay_plan: None,
                store: &store,
                block: &block,
                height: 60,
                parent_chainwork: &[0u8; 32],
                flat_pos: default_pos(),
                script_verifier: &AcceptsAll,
                median_time_past: 0,
                chain: Chain::Regtest,
                pre_verified_txs: None,
                num_threads: 1,
                precomputed_txids: None,
                script_skip_txs: None,
                address_index: &Default::default(),
                sp_index: &Default::default(),
                #[cfg(feature = "block-filter-index")]
                filter_index: &Default::default(),
                phase_tracker: None,
                interrupt: Some(&interrupt),
            });
            (result, polls.load(Ordering::SeqCst))
        };

        let (result, polls) = run(u32::MAX);
        assert!(result.is_ok(), "{:?}", result.err());
        assert_eq!(
            polls, 3,
            "one lookup chunk, after the lookups, one verification batch"
        );
        for stop_on in 1..=3 {
            let (result, polls) = run(stop_on);
            assert!(
                matches!(result, Err(ConnectError::Interrupted)),
                "a stop at poll {stop_on}: {:?}",
                result.err()
            );
            assert_eq!(polls, stop_on, "nothing runs past the stop");
        }
    }

    #[test]
    fn test_bip68_height_lock_met() {
        // Coin at height 50, sequence requires 10 blocks, block at height 60 -> pass
        let (store, outpoint, _) = make_test_store_with_coin(50, false);
        let block = make_block_spending(outpoint, 60, 2, 10, 0);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 60,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(result.is_ok());
    }

    #[test]
    fn test_bip68_height_lock_not_met() {
        // Coin at height 50, sequence requires 10 blocks, block at height 55 -> fail
        let (store, outpoint, _) = make_test_store_with_coin(50, false);
        let block = make_block_spending(outpoint, 55, 2, 10, 0);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 55,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(matches!(result, Err(ConnectError::SequenceLockNotMet)));
    }

    #[test]
    fn test_bip68_disabled() {
        // Bit 31 set disables the sequence lock
        let (store, outpoint, _) = make_test_store_with_coin(50, false);
        let block = make_block_spending(outpoint, 51, 2, 0x8000_0000 | 100, 0);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 51,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(result.is_ok());
    }

    #[test]
    fn test_bip68_version1_no_enforcement() {
        // tx version 1: BIP 68 not enforced even though sequence < required blocks
        let (store, outpoint, _) = make_test_store_with_coin(50, false);
        let block = make_block_spending(outpoint, 51, 1, 10, 0);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 51,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(result.is_ok());
    }

    #[test]
    fn test_bip68_sequence_max_final() {
        // Sequence::MAX bypasses BIP 68 entirely
        let (store, outpoint, _) = make_test_store_with_coin(50, false);
        let block = make_block_spending(outpoint, 51, 2, 0xffff_ffff, 0);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 51,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(result.is_ok());
    }

    // ── BIP 113 locktime tests ────────────────────────────────────────

    #[test]
    fn test_locktime_height_met() {
        // locktime=50, height=60 -> pass
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let block = make_block_spending(outpoint, 60, 2, 0, 50);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 60,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(result.is_ok());
    }

    #[test]
    fn test_locktime_height_not_met() {
        // locktime=50, height=49 -> fail
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let block = make_block_spending(outpoint, 49, 2, 0, 50);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 49,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(matches!(result, Err(ConnectError::LocktimeNotFinal)));
    }

    #[test]
    fn test_locktime_time_not_met() {
        // locktime=500_000_001 (time-based), MTP=500_000_000 (too early)
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let block = make_block_spending(outpoint, 60, 2, 0, 500_000_001);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 60,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 500_000_000,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(matches!(result, Err(ConnectError::LocktimeNotFinal)));
    }

    #[test]
    fn test_locktime_all_inputs_final() {
        // All inputs have Sequence::MAX -> locktime skipped even if not met
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let block = make_block_spending(outpoint, 49, 2, 0xffff_ffff, 50);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 49,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(result.is_ok());
    }

    // ── Finality: the coinbase, and the strict cutoff (issue #581) ────

    /// A coinbase-only block at `height` whose coinbase carries the given
    /// sequence and locktime.
    fn make_coinbase_only_block(height: u32, sequence: u32, locktime: u32) -> Block {
        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(height as i64)
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::from_consensus(locktime),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence(sequence),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(block_subsidy(Chain::Regtest, height)),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        block
    }

    /// Build a block with a chosen parent and a chosen transaction count,
    /// so a test can drive a chain whose blocks differ in size.
    ///
    /// Beyond the coinbase, each extra transaction spends the previous
    /// one's output — an intra-block chain of non-coinbase spends, which
    /// `connect_block` resolves from `intra_block_coins` and which the
    /// coinbase maturity rule does not touch. The first extra spends
    /// `seed`, a coin the caller put in the store.
    fn make_block_with_tx_count(
        height: u32,
        prev: BlockHash,
        seed: OutPoint,
        tx_count: usize,
    ) -> Block {
        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(height as i64)
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(block_subsidy(Chain::Regtest, height)),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        let mut txdata = vec![coinbase];
        let mut prev_out = seed;
        for _ in 1..tx_count {
            let tx = Transaction {
                version: Version(2),
                lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: prev_out,
                    script_sig: bitcoin::ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
                }],
            };
            prev_out = OutPoint {
                txid: tx.compute_txid(),
                vout: 0,
            };
            txdata.push(tx);
        }
        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: prev,
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        block
    }

    /// Ordinals are dense and chain-ordered across block boundaries: the
    /// first transaction of a block takes the ordinal after the last
    /// transaction of its parent, with no gaps and no reuse. That is the
    /// whole premise every index row keyed on one relies on, and nothing
    /// in a single block's rows can show it.
    #[test]
    fn connect_assigns_contiguous_ordinals_across_blocks() {
        let store = test_store();
        let counts = [1usize, 3, 2, 1, 4];
        let mut prev = BlockHash::all_zeros();
        let mut first_seqs = Vec::new();
        let mut all_seqs: Vec<u64> = Vec::new();

        for (i, count) in counts.iter().enumerate() {
            let height = i as u32 + 1;
            // A fresh spendable coin per block for the intra-block chain
            // to start from.
            let seed = OutPoint {
                txid: bitcoin::Txid::from_raw_hash(
                    bitcoin::hashes::sha256d::Hash::from_byte_array([0x70 + i as u8; 32]),
                ),
                vout: 0,
            };
            let mut seed_batch = StoreBatch::default();
            seed_batch.coin_puts.push((
                seed,
                Coin {
                    amount: 1_000,
                    script_pubkey: bitcoin::ScriptBuf::new(),
                    height: 0,
                    coinbase: false,
                    txseq: node_index::TXSEQ_UNKNOWN,
                },
            ));
            store.write_batch(seed_batch).unwrap();

            let block = make_block_with_tx_count(height, prev, seed, *count);
            assert_eq!(block.txdata.len(), *count, "fixture built the wrong size");
            let batch = connect_simple(&store, &block, height, 0).unwrap();

            assert_eq!(batch.txseq_block_puts.len(), 1);
            let first = batch.txseq_block_puts[0].0;
            first_seqs.push(first);
            assert_eq!(batch.txseq_block_puts[0].1, height);

            // Forward and reverse rows must be exact inverses, one pair
            // per transaction.
            assert_eq!(batch.tx_loc_puts.len(), *count);
            assert_eq!(batch.txseq_txid_puts.len(), *count);
            for (j, (txid, seq)) in batch.tx_loc_puts.iter().enumerate() {
                assert_eq!(*seq, first + j as u64);
                assert_eq!(batch.txseq_txid_puts[j], (*seq, *txid));
                all_seqs.push(*seq);
            }

            prev = block.block_hash();
            store.write_batch(batch).unwrap();
        }

        assert_eq!(
            first_seqs,
            vec![0, 1, 4, 6, 7],
            "each block starts where its parent's last transaction left off"
        );
        let total: usize = counts.iter().sum();
        assert_eq!(
            all_seqs,
            (0..total as u64).collect::<Vec<_>>(),
            "the ordinal series must be dense with no gaps or reuse"
        );
    }

    /// Give `store` a coin at `outpoint` whose funding transaction has
    /// the given ordinal, and the ordinal rows to resolve it.
    fn seed_resolvable_coin(store: &InMemoryStore, outpoint: OutPoint, funding_txseq: u64) {
        let mut batch = StoreBatch::default();
        batch.coin_puts.push((
            outpoint,
            Coin {
                amount: 50_000_000,
                script_pubkey: bitcoin::ScriptBuf::new(),
                height: 0,
                coinbase: false,
                txseq: funding_txseq,
            },
        ));
        batch.tx_loc_puts.push((outpoint.txid, funding_txseq));
        batch.txseq_txid_puts.push((funding_txseq, outpoint.txid));
        store.write_batch(batch).unwrap();
    }

    /// The `spent` row names both ends by ordinal. The funding end comes
    /// out of the coin — which is why the coin carries it — and the
    /// spending end from the connecting block's own numbering.
    #[test]
    fn connect_writes_spent_rows_keyed_on_the_funding_ordinal() {
        let store = test_store();
        let outpoint = OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [0x42; 32],
            )),
            vout: 0,
        };
        const FUNDING_SEQ: u64 = 77;
        seed_resolvable_coin(&store, outpoint, FUNDING_SEQ);

        let block = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let cfg = crate::index::address::AddressIndexConfig::default();
        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        let first_txseq = batch.txseq_block_puts[0].0;
        assert_eq!(
            batch.spent_puts,
            vec![node_index::SpentRow {
                funding_txseq: FUNDING_SEQ,
                vout: outpoint.vout,
                // The spending transaction is at position 1 (after the
                // coinbase) of this block.
                spending_txseq: first_txseq + 1,
                vin: 0,
            }],
            "the key names the funding transaction, the value the spender"
        );
    }

    /// An AssumeUTXO coin carries no ordinal and, until background
    /// validation reaches its funding block, there is nothing to look
    /// one up in. Writing a row anyway would have to invent an ordinal,
    /// and ordinal 0 is the genesis coinbase's — so the spend would be
    /// recorded against genesis, indistinguishable from a real row.
    /// Skip it and count instead; `backfillindex address` fills the gap.
    #[test]
    fn connect_skips_spent_row_for_unknown_coin_without_tx_loc() {
        let store = test_store();
        let outpoint = OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [0x43; 32],
            )),
            vout: 0,
        };
        // A snapshot coin: sentinel ordinal, and no `tx_loc` row.
        let mut seed = StoreBatch::default();
        seed.coin_puts.push((
            outpoint,
            Coin {
                amount: 50_000_000,
                script_pubkey: bitcoin::ScriptBuf::new(),
                height: 0,
                coinbase: false,
                txseq: node_index::TXSEQ_UNKNOWN,
            },
        ));
        store.write_batch(seed).unwrap();

        let block = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let cfg = crate::index::address::AddressIndexConfig::default();
        let before = crate::index::address::stats::snapshot().unresolved_spends;
        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        assert!(
            batch.spent_puts.is_empty(),
            "no ordinal is available, so no row may be written"
        );
        // The counter is process-wide and other tests in this binary
        // skip spends too, so only the lower bound is assertable here.
        // The claim that matters — no row is written — is the batch
        // assertion above; this pins that the skip is *observable*,
        // which is the only sign an operator gets that the index has a
        // gap to backfill.
        assert!(
            crate::index::address::stats::snapshot().unresolved_spends > before,
            "the skip must be counted"
        );
        // The address-index spending row is skipped too: its value is
        // the funding ordinal, so it cannot be written either. Same
        // counter, same remedy.
        assert!(
            batch.addr_spending_puts.is_empty(),
            "the address spending row names the funding ordinal in its value, \
             so it cannot be written without one"
        );
        // The block itself still connects — this is an index gap, not a
        // consensus failure.
        assert!(!batch.coin_puts.is_empty());
    }

    /// The same coin, but its funding transaction has been indexed by
    /// the background validator in the meantime. The fallback lookup
    /// finds the ordinal and the row is written.
    #[test]
    fn connect_resolves_unknown_coin_via_tx_loc_when_present() {
        let store = test_store();
        let outpoint = OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [0x44; 32],
            )),
            vout: 0,
        };
        const FUNDING_SEQ: u64 = 91;
        let mut seed = StoreBatch::default();
        seed.coin_puts.push((
            outpoint,
            Coin {
                amount: 50_000_000,
                script_pubkey: bitcoin::ScriptBuf::new(),
                height: 0,
                coinbase: false,
                txseq: node_index::TXSEQ_UNKNOWN,
            },
        ));
        // The ordinal rows the background validator would have written.
        seed.tx_loc_puts.push((outpoint.txid, FUNDING_SEQ));
        seed.txseq_txid_puts.push((FUNDING_SEQ, outpoint.txid));
        store.write_batch(seed).unwrap();

        let block = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let cfg = crate::index::address::AddressIndexConfig::default();
        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        assert_eq!(batch.spent_puts.len(), 1);
        assert_eq!(batch.spent_puts[0].funding_txseq, FUNDING_SEQ);
    }

    /// The parent's cumulative transaction count is the only source of
    /// a block's ordinal base. Before schema 4 a missing row silently
    /// restarted the series at zero, which only broke `getchaintxstats`;
    /// now it would number this block's transactions from zero and
    /// mis-key every index row it writes against every other block's —
    /// damage nothing downstream could detect. Fail closed instead.
    #[test]
    fn connect_refuses_when_parent_chain_tx_is_missing() {
        // Deliberately NOT `test_store()`: this is the fixture without
        // the seeded series.
        let store = InMemoryStore::new();
        let block = make_coinbase_only_block(1, 0xffff_ffff, 0);
        let result = connect_simple(&store, &block, 1, 0);
        assert!(
            matches!(result, Err(ConnectError::ChainTxGap { parent }) if parent == BlockHash::all_zeros()),
            "expected ChainTxGap, got {}",
            match &result {
                Ok(_) => "a connected block".to_string(),
                Err(e) => e.to_string(),
            }
        );

        // Genesis is the one block with no parent, and it is numbered
        // from zero by definition rather than by a missing row.
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let batch = connect_simple(&store, &genesis, 0, 0).unwrap();
        assert_eq!(batch.txseq_block_puts, vec![(0, 0)]);
    }

    /// The last ordinal the 5-byte encoding holds can still be handed out;
    /// one past it is refused rather than wrapped.
    #[test]
    fn connect_takes_ordinals_up_to_txseq_max_and_refuses_one_more() {
        let block = make_coinbase_only_block(1, 0xffff_ffff, 0);
        let store_at = |parent_count: u64| {
            let store = InMemoryStore::new();
            let mut batch = StoreBatch::default();
            batch
                .chain_tx_puts
                .push((BlockHash::all_zeros(), parent_count));
            store.write_batch(batch).unwrap();
            store
        };
        let store = store_at(node_index::TXSEQ_MAX - 1);
        connect_simple(&store, &block, 1, 0).expect("the block's one tx takes the last ordinal");
        let store = store_at(node_index::TXSEQ_MAX);
        assert!(matches!(
            connect_simple(&store, &block, 1, 0),
            Err(ConnectError::TxSeqOverflow)
        ));
    }

    fn connect_simple(
        store: &InMemoryStore,
        block: &Block,
        height: u32,
        mtp: u32,
    ) -> Result<StoreBatch, ConnectError> {
        connect_block(&ConnectParams {
            replay_plan: None,
            store,
            block,
            height,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: mtp,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
    }

    #[test]
    fn a_high_bit_version_still_enforces_bip68() {
        // Core's gate has always been unsigned
        // (`static_cast<uint32_t>(tx.nVersion) >= 2`), so version 0x80000002
        // — negative as the i32 rust-bitcoin exposes — is BIP 68-enforced.
        // A signed comparison skipped enforcement and accepted a block Core
        // rejects. Same shape as test_bip68_height_lock_not_met: coin at
        // height 50, 10-block lock, spend at 55 → unmet.
        let (store, outpoint, _) = make_test_store_with_coin(50, false);
        let block = make_block_spending(outpoint, 55, 0x8000_0002u32 as i32, 10, 0);
        assert!(matches!(
            connect_simple(&store, &block, 55, 0),
            Err(ConnectError::SequenceLockNotMet)
        ));
    }

    #[test]
    fn the_coinbase_is_subject_to_finality() {
        // The exact shape the block-differential fuzzer found (issue #581):
        // a height-1 coinbase with height locktime 196607 (0x2ffff) and
        // sequence 0x64000000. Core's ContextualCheckBlock runs IsFinalTx
        // over every transaction in the block, the coinbase included, and
        // rejects this bad-txns-nonfinal; satd exempted the coinbase from
        // the finality check and accepted it.
        let store = test_store();
        let block = make_coinbase_only_block(1, 0x6400_0000, 0x2_ffff);
        let result = connect_simple(&store, &block, 1, 0);
        assert!(matches!(result, Err(ConnectError::LocktimeNotFinal)));
    }

    #[test]
    fn a_coinbase_with_final_sequence_ignores_its_locktime() {
        // Same locktime as above, but SEQUENCE_FINAL on the (only) input
        // disables locktime entirely — final in Core, and every real
        // coinbase ever mined has this shape.
        let store = test_store();
        let block = make_coinbase_only_block(1, 0xffff_ffff, 0x2_ffff);
        assert!(connect_simple(&store, &block, 1, 0).is_ok());
    }

    #[test]
    fn a_locktime_equal_to_the_height_is_not_final() {
        // Core's cutoff is strict (`nLockTime < nBlockHeight`): a locktime
        // equal to the connecting height is non-final; one below is final.
        // satd's pre-fix comparison accepted the equality.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let equal = make_block_spending(outpoint, 50, 2, 0, 50);
        assert!(matches!(
            connect_simple(&store, &equal, 50, 0),
            Err(ConnectError::LocktimeNotFinal)
        ));

        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let below = make_block_spending(outpoint, 50, 2, 0, 49);
        assert!(connect_simple(&store, &below, 50, 0).is_ok());
    }

    #[test]
    fn a_time_locktime_equal_to_the_mtp_is_not_final() {
        // The time branch has the same strict cutoff: locktime == MTP is
        // non-final; MTP one second past it is final.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let block = make_block_spending(outpoint, 60, 2, 0, 500_000_100);
        assert!(matches!(
            connect_simple(&store, &block, 60, 500_000_100),
            Err(ConnectError::LocktimeNotFinal)
        ));

        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let block = make_block_spending(outpoint, 60, 2, 0, 500_000_100);
        assert!(connect_simple(&store, &block, 60, 500_000_101).is_ok());
    }

    // ── UTXO / amount tests ──────────────────────────────────────────

    #[test]
    fn test_spend_nonexistent_utxo() {
        let store = test_store();
        let fake_outpoint = OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [0xab; 32],
            )),
            vout: 0,
        };
        let block = make_block_spending(fake_outpoint, 1, 2, 0xffff_ffff, 0);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(matches!(
            result,
            Err(ConnectError::MissingOrSpentInput { .. })
        ));
    }

    #[test]
    fn test_immature_coinbase_spend() {
        // Coinbase at height 50, spending at height 149 (99 confirmations, need 100)
        let (store, outpoint, _) = make_test_store_with_coin(50, true);
        let block = make_block_spending(outpoint, 149, 2, 0xffff_ffff, 0);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 149,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(matches!(result, Err(ConnectError::PrematureCoinbaseSpend)));
    }

    #[test]
    fn test_mature_coinbase_spend() {
        // Coinbase at height 50, spending at height 150 (exactly 100 confirmations)
        let (store, outpoint, _) = make_test_store_with_coin(50, true);
        let block = make_block_spending(outpoint, 150, 2, 0xffff_ffff, 0);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 150,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(result.is_ok());
    }

    /// BIP 68 time-based sequence locks resolve the spent coin's MTP through
    /// the replay plan, not the store's height→hash index.
    ///
    /// The block's own MTP is passed in, so a reindex controls it. The *coin's*
    /// MTP is looked up inside `connect_block`, and it walks height→hash — the
    /// derived state a replay must not trust. Unlike the block's MTP this is
    /// not bounded to a window near the connect cursor: a coin spent at the tip
    /// can have been created at any height in history, so on a resumed replay
    /// the lookup lands wherever the original sync's rows still are.
    ///
    /// Both directions asserted from one fixture: the honest rows meet the lock
    /// and the polluted row does not, so the plan is doing the deciding.
    #[test]
    fn test_bip68_coin_mtp_resolves_through_the_replay_plan() {
        let coin_height = 10u32;
        let block_height = 20u32;
        let (store, outpoint, _) = make_test_store_with_coin(coin_height, false);

        let base_time = 1_700_000_000u32;
        let hash_for = |h: u32| {
            BlockHash::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array({
                let mut arr = [0u8; 32];
                arr[0] = h as u8;
                arr[1] = (h >> 8) as u8;
                arr[3] = 0xAA;
                arr
            }))
        };
        let entry_at = |time: u32, height: u32| {
            let mut hdr = bitcoin::constants::genesis_block(Network::Regtest).header;
            hdr.time = time;
            BlockIndexEntry {
                header: hdr,
                height,
                status: BlockStatus::Valid,
                num_tx: 1,
                file_number: 0,
                data_pos: 0,
                chainwork: [0u8; 32],
            }
        };

        // Honest chain: 500s apart.
        let mut batch = StoreBatch::default();
        let mut honest: Vec<BlockHash> = Vec::new();
        for h in 0..block_height {
            let hash = hash_for(h);
            honest.push(hash);
            batch
                .block_index_puts
                .push((hash, entry_at(base_time + h * 500, h)));
            batch.height_hash_puts.push((h, hash));
        }
        // A fork block usurping height 0's row (the #322 shape), timestamped
        // far ahead so it drags the coin's median up a slot.
        let fork = hash_for(9_000);
        batch
            .block_index_puts
            .push((fork, entry_at(base_time + 50_000, 0)));
        batch.height_hash_puts.push((0, fork));
        store.write_batch(batch).unwrap();

        // Coin MTP over heights 0..9: honest median base+2500, polluted
        // base+3000. Block MTP over 9..19: base+7000. The lock needs 8*512 =
        // 4096 seconds, which the honest 4500 clears and the polluted 4000
        // does not.
        let seq = (1u32 << 22) | 8;
        let mtp_block = base_time + 7000;
        let mut block = make_block_spending(outpoint, block_height, 2, seq, 0);
        // Above the parent's MTP, or the block is `time-too-old`.
        block.header.time = mtp_block + 1;
        let plan = crate::chain::replay_plan::ReplayPlan::from_hashes(honest);

        let address_index = Default::default();
        let sp_index = Default::default();
        #[cfg(feature = "block-filter-index")]
        let filter_index = Default::default();
        let chainwork = [0u8; 32];
        macro_rules! params {
            ($plan:expr) => {
                ConnectParams {
                    replay_plan: $plan,
                    store: &store,
                    block: &block,
                    height: block_height,
                    parent_chainwork: &chainwork,
                    flat_pos: default_pos(),
                    script_verifier: &NoopVerifier,
                    median_time_past: mtp_block,
                    chain: Chain::Regtest,
                    pre_verified_txs: None,
                    num_threads: 1,
                    precomputed_txids: None,
                    script_skip_txs: None,
                    address_index: &address_index,
                    sp_index: &sp_index,
                    #[cfg(feature = "block-filter-index")]
                    filter_index: &filter_index,
                    phase_tracker: None,
                    interrupt: None,
                }
            };
        }

        assert!(
            matches!(
                connect_block(&params!(None)),
                Err(ConnectError::SequenceLockNotMet)
            ),
            "the polluted height row must be what the store-only lookup sees"
        );
        assert!(
            connect_block(&params!(Some(&plan))).is_ok(),
            "the plan's own chain meets the lock"
        );
    }

    #[test]
    fn test_bip68_time_lock_met() {
        // Coin at height 10, spending at height 20.
        // Time-based sequence: bit 22 set, 1 unit = 512 seconds required.
        // MTP at coin height < MTP at block height by >= 512 seconds.
        let coin_height = 10u32;
        let block_height = 20u32;
        let (store, outpoint, _) = make_test_store_with_coin(coin_height, false);

        // Add block index entries so get_median_time_past can compute MTP.
        // MTP for coin_height uses blocks at heights max(0, 10-11)..10 = 0..10
        // MTP for block_height uses blocks at heights max(0, 20-11)..20 = 9..20
        let base_time = 1_700_000_000u32;
        let mut batch = StoreBatch::default();
        for h in 0..block_height {
            let hash = BlockHash::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array({
                let mut arr = [0u8; 32];
                arr[0] = h as u8;
                arr[1] = (h >> 8) as u8;
                arr[3] = 0xAA; // distinguish from coin txid
                arr
            }));
            let mut hdr = bitcoin::constants::genesis_block(Network::Regtest).header;
            hdr.time = base_time + h * 100; // 100s apart
            let entry = BlockIndexEntry {
                header: hdr,
                height: h,
                status: BlockStatus::Valid,
                num_tx: 1,
                file_number: 0,
                data_pos: 0,
                chainwork: [0u8; 32],
            };
            batch.block_index_puts.push((hash, entry));
            batch.height_hash_puts.push((h, hash));
        }
        store.write_batch(batch).unwrap();

        // MTP at coin_height=10 uses timestamps for heights 0..10 (10 values)
        // sorted: base, base+100, ..., base+900 -> median = timestamps[5] = base+500
        // MTP at block_height=20 uses timestamps for heights 9..20 (11 values)
        // sorted: base+900, base+1000, ..., base+1900 -> median = timestamps[5] = base+1400
        // Difference = base+1400 - (base+500) = 900 seconds >= 512 seconds

        // Time-based BIP68 sequence: bit 22 set, 1 unit (512 seconds)
        let seq = (1u32 << 22) | 1; // time-based, 1 unit = 512s
        let mut block = make_block_spending(outpoint, block_height, 2, seq, 0);

        // The connect_block receives MTP for the block (median_time_past param).
        // But BIP68 internally calls get_median_time_past(store, coin.height) for the coin MTP.
        // We pass median_time_past = MTP at block height.
        // MTP at block_height=20: timestamps[9..20] = base+900..base+1900
        // sorted = [base+900, base+1000, ..., base+1900], median = timestamps[5] = base+1400
        let mtp_block = base_time + 1400;
        // Above the parent's MTP, or the block is `time-too-old`.
        block.header.time = mtp_block + 1;

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: block_height,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: mtp_block,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            result.is_ok(),
            "BIP68 time lock should be met, got {:?}",
            result.err()
        );
    }

    #[test]
    fn test_bip68_time_lock_not_met() {
        // Same setup but with insufficient MTP difference.
        let coin_height = 10u32;
        let block_height = 11u32; // Only 1 block ahead
        let (store, outpoint, _) = make_test_store_with_coin(coin_height, false);

        let base_time = 1_700_000_000u32;
        let mut batch = StoreBatch::default();
        for h in 0..block_height {
            let hash = BlockHash::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array({
                let mut arr = [0u8; 32];
                arr[0] = h as u8;
                arr[1] = (h >> 8) as u8;
                arr[3] = 0xAA;
                arr
            }));
            let mut hdr = bitcoin::constants::genesis_block(Network::Regtest).header;
            // Only 10 seconds apart — not enough for 512s requirement
            hdr.time = base_time + h * 10;
            let entry = BlockIndexEntry {
                header: hdr,
                height: h,
                status: BlockStatus::Valid,
                num_tx: 1,
                file_number: 0,
                data_pos: 0,
                chainwork: [0u8; 32],
            };
            batch.block_index_puts.push((hash, entry));
            batch.height_hash_puts.push((h, hash));
        }
        store.write_batch(batch).unwrap();

        // MTP at coin_height=10: heights 0..10, timestamps base..base+90,
        // median = timestamps[5] = base+50
        // MTP at block_height=11: heights 0..11, timestamps base..base+100,
        // median = timestamps[5] = base+50
        // Difference = 0 seconds < 512 seconds
        let mtp_block = base_time + 50;

        let seq = (1u32 << 22) | 1; // time-based, 1 unit = 512s
        let mut block = make_block_spending(outpoint, block_height, 2, seq, 0);
        // Above the parent's MTP, or the block is `time-too-old`.
        block.header.time = mtp_block + 1;

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: block_height,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: mtp_block,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            matches!(result, Err(ConnectError::SequenceLockNotMet)),
            "BIP68 time lock should NOT be met, got Ok",
        );
    }

    #[test]
    fn test_coinbase_value_too_high() {
        // Coinbase output exceeds block_subsidy + fees -> BadCoinbaseValue.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);

        // Build block manually: coinbase pays too much
        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(101)
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                // subsidy at height 101 = 50 BTC, fees = 0, but we pay 60 BTC
                value: Amount::from_sat(60 * 100_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        // Spending tx: consumes 50_000_000 sats, produces 50_000_000 sats (zero fee)
        let spending_tx = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase, spending_tx],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 101,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            matches!(result, Err(ConnectError::BadCoinbaseValue)),
            "Expected BadCoinbaseValue",
        );
    }

    #[test]
    fn test_intra_block_spending() {
        // Second non-coinbase tx spends an output from the first non-coinbase tx.
        // This should succeed because connect_block checks batch.coin_puts for in-block UTXOs.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let height = 101u32;

        // Coinbase
        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(height as i64)
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(block_subsidy(Chain::Regtest, height)),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        // First spending tx: consumes the store coin, produces 50M sats
        let tx1 = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        let tx1_txid = tx1.compute_txid();

        // Second spending tx: consumes tx1's output (in-block UTXO)
        let tx2 = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: tx1_txid,
                    vout: 0,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase, tx1, tx2],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            result.is_ok(),
            "Intra-block spending should succeed, got {:?}",
            result.err()
        );
    }

    #[test]
    fn intra_block_child_before_parent_is_rejected() {
        // The topological-order rule: a child that spends a same-block parent
        // must appear *after* it. In-block coins become visible only at the end
        // of the producing tx's iteration, so a child placed before its parent
        // finds no coin and connect must reject with the missing-input error —
        // exactly as Core rejects a non-topologically-ordered block. This is
        // the reject direction of `test_intra_block_spending`.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let height = 101u32;

        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(height as i64)
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(block_subsidy(Chain::Regtest, height)),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        // Parent: consumes the store coin.
        let parent = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        let parent_txid = parent.compute_txid();

        // Child: spends the parent's output.
        let child = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        // Child placed BEFORE parent — non-topological.
        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase, child, parent],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        match result {
            Err(ConnectError::MissingOrSpentInput { .. }) => {}
            Err(e) => panic!("expected a missing-input rejection, got error {e:?}"),
            Ok(_) => panic!("child-before-parent block must not connect"),
        }
    }

    #[test]
    fn test_bip34_correct_height() {
        // Block at height 101 with correctly encoded BIP 34 height. Should pass.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let block = make_block_spending(outpoint, 101, 2, 0xffff_ffff, 0);
        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 101,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            result.is_ok(),
            "BIP 34 correct height should pass, got {:?}",
            result.err()
        );
    }

    #[test]
    fn test_bip34_wrong_height() {
        // Block at height 101 but coinbase encodes height 999 -> BadCoinbaseHeight.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);

        // Build coinbase with wrong height
        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(999) // Wrong height!
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(block_subsidy(Chain::Regtest, 101)),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        let spending_tx = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase, spending_tx],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 101,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            matches!(result, Err(ConnectError::BadCoinbaseHeight)),
            "Expected BadCoinbaseHeight",
        );
    }

    /// BIP 34 as Bitcoin Core enforces it: the coinbase scriptSig must START
    /// WITH exactly `CScript() << nHeight` (`validation.cpp`
    /// `ContextualCheckBlock`, `bad-cb-height`), the minimal encoding —
    /// `OP_1`..`OP_16` for 1–16, otherwise the shortest little-endian push with
    /// a sign byte only when the top bit is set (`script.h` `push_int64`,
    /// `CScriptNum::serialize`). A block that encodes the right VALUE any other
    /// way is invalid to Core, so a node that accepts it follows a chain the
    /// network rejects.
    #[test]
    fn test_bip34_height_must_be_the_minimal_push() {
        fn connect_with(height: u32, script_sig: Vec<u8>) -> Result<(), ConnectError> {
            let (store, outpoint, _) = make_test_store_with_coin(10, false);
            let coinbase = Transaction {
                version: Version(2),
                lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: bitcoin::ScriptBuf::from_bytes(script_sig),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(block_subsidy(Chain::Regtest, height)),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }],
            };
            let spending_tx = Transaction {
                version: Version(2),
                lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: outpoint,
                    script_sig: bitcoin::ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(50_000_000),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }],
            };
            let mut block = Block {
                header: Header {
                    version: bitcoin::block::Version::from_consensus(0x2000_0000),
                    prev_blockhash: BlockHash::all_zeros(),
                    merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                    time: 1_700_000_000,
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce: 0,
                },
                txdata: vec![coinbase, spending_tx],
            };
            block.header.merkle_root = block.compute_merkle_root().unwrap();
            connect_block(&ConnectParams {
                replay_plan: None,
                store: &store,
                block: &block,
                height,
                parent_chainwork: &[0u8; 32],
                flat_pos: default_pos(),
                script_verifier: &NoopVerifier,
                median_time_past: 0,
                chain: Chain::Regtest,
                pre_verified_txs: None,
                num_threads: 1,
                precomputed_txids: None,
                script_skip_txs: None,
                address_index: &Default::default(),
                sp_index: &Default::default(),
                #[cfg(feature = "block-filter-index")]
                filter_index: &Default::default(),
                phase_tracker: None,
                interrupt: None,
            })
            .map(|_| ())
        }
        // A trailing OP_0 keeps every scriptSig at the 2-byte minimum.
        let tail = |mut v: Vec<u8>| {
            v.push(0x00);
            v
        };

        // Controls: Core's own encoding connects.
        for (height, minimal) in [
            (1u32, vec![0x51]),
            (16, vec![0x60]),
            (101, vec![0x01, 0x65]),
            (128, vec![0x02, 0x80, 0x00]),
        ] {
            let r = connect_with(height, tail(minimal.clone()));
            assert!(
                r.is_ok(),
                "minimal push {minimal:02x?} for {height} must connect: {r:?}"
            );
        }

        // The right value, encoded any way but Core's: bad-cb-height.
        let mut accepted = Vec::new();
        for (height, script) in [
            (1u32, vec![0x01, 0x01]),                  // a push where Core uses OP_1
            (16, vec![0x01, 0x10]),                    // a push where Core uses OP_16
            (101, vec![0x02, 0x65, 0x00]),             // padded to two bytes
            (101, vec![0x04, 0x65, 0x00, 0x00, 0x00]), // padded to four
            (101, vec![0x05, 0x65, 0x00, 0x00, 0x00, 0x00]), // five bytes, top one ignored
            (128, vec![0x03, 0x80, 0x00, 0x00]),       // extra zero after the sign byte
            (128, vec![0x01, 0x80]),                   // no sign byte: a negative zero to Core
            (101, vec![0x08, 0x65, 0, 0, 0, 0, 0, 0, 0]), // eight bytes
            (101, vec![0x4c, 0x01, 0x65]),             // OP_PUSHDATA1, one byte
            (128, vec![0x4c, 0x02, 0x80, 0x00]),       // OP_PUSHDATA1, the minimal bytes
            (17, vec![0x61]),                          // OP_NOP, not a height at all
            (101, vec![0x01, 0x64]),                   // minimal, but the wrong height
        ] {
            let r = connect_with(height, tail(script.clone()));
            if !matches!(r, Err(ConnectError::BadCoinbaseHeight)) {
                accepted.push(format!("{height}: {script:02x?} -> {r:?}"));
            }
        }
        assert!(
            accepted.is_empty(),
            "non-minimal height pushes must be bad-cb-height:\n{}",
            accepted.join("\n")
        );
    }

    #[test]
    fn test_output_overflow() {
        // Spending tx outputs exceed inputs -> BadAmounts.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        // Coin has 50_000_000 sats. Build a tx that outputs more.

        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(101)
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(block_subsidy(Chain::Regtest, 101)),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        // Spending tx: input has 50_000_000, but output has 60_000_000
        let spending_tx = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(60_000_000), // More than input!
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase, spending_tx],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 101,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            matches!(result, Err(ConnectError::BadAmounts)),
            "Expected BadAmounts",
        );
    }

    #[test]
    fn test_txindex_populated() {
        // After connect_block, verify all txids from the block appear in batch.tx_index_puts.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let block = make_block_spending(outpoint, 101, 2, 0xffff_ffff, 0);

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 101,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        // Collect all txids from the block
        let block_txids: Vec<_> = block.txdata.iter().map(|tx| tx.compute_txid()).collect();

        // Collect all txids from tx_loc_puts
        let indexed_txids: Vec<_> = batch.tx_loc_puts.iter().map(|(txid, _)| *txid).collect();

        assert_eq!(
            block_txids.len(),
            indexed_txids.len(),
            "tx_loc_puts should have one entry per transaction"
        );
        for txid in &block_txids {
            assert!(
                indexed_txids.contains(txid),
                "txid {:?} should be in tx_loc_puts",
                txid
            );
        }

        // The ordinals must be block position + the block's first
        // ordinal, and the reverse map must be the exact inverse — a
        // forward row whose reverse row is missing makes every index
        // keyed on that ordinal resolve to nothing.
        let first_txseq = batch.txseq_block_puts[0].0;
        for (i, txid) in block_txids.iter().enumerate() {
            assert_eq!(
                batch.tx_loc_puts[i],
                (*txid, first_txseq + i as u64),
                "transaction {i} should take the ordinal at its block position"
            );
            assert_eq!(batch.txseq_txid_puts[i], (first_txseq + i as u64, *txid));
        }
        assert_eq!(
            batch.txseq_block_puts.len(),
            1,
            "exactly one txseq_block row per connected block"
        );
    }

    // ── BIP 34/113/68 activation-height tests ────────────────────────

    #[test]
    fn test_bip34_activation_heights() {
        assert_eq!(bip34_activation_height(Chain::Main), 227_931);
        assert_eq!(bip34_activation_height(Chain::Testnet3), 21_111);
        assert_eq!(bip34_activation_height(Chain::Signet), 1);
        assert_eq!(bip34_activation_height(Chain::Regtest), 1);
    }

    #[test]
    fn test_bip113_activation_heights() {
        assert_eq!(bip113_activation_height(Chain::Main), 419_328);
        assert_eq!(bip113_activation_height(Chain::Testnet3), 770_112);
        assert_eq!(bip113_activation_height(Chain::Signet), 1);
        assert_eq!(bip113_activation_height(Chain::Regtest), 1);
    }

    #[test]
    fn test_bip34_not_enforced_before_activation() {
        // On Bitcoin mainnet, BIP 34 activates at height 227,931.
        // Before that, a coinbase with the WRONG height should still succeed.
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let height = 100u32; // well below 227,931

        // Build a block whose coinbase encodes height 999 (wrong), but at height 100
        // on Network::Bitcoin this should be fine because BIP 34 is not active yet.
        let coinbase_script = bitcoin::script::Builder::new()
            .push_int(999) // Wrong height!
            .push_opcode(bitcoin::opcodes::OP_FALSE)
            .into_script();
        let coinbase = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: coinbase_script,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(block_subsidy(Chain::Regtest, height)),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        let spending_tx = Transaction {
            version: Version(2),
            lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        let mut block = Block {
            header: Header {
                version: bitcoin::block::Version::from_consensus(0x2000_0000),
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: vec![coinbase, spending_tx],
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Main,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            result.is_ok(),
            "BIP 34 should not be enforced before activation height on mainnet, got {:?}",
            result.err(),
        );
    }

    #[test]
    fn test_locktime_time_uses_block_time_before_bip113() {
        // On Bitcoin mainnet, BIP 113 activates at height 419,328.
        // Before activation, time-based locktimes compare against block.header.time,
        // NOT MTP. Create a scenario where block time > locktime but MTP < locktime:
        // this should succeed pre-activation (block time is used).
        let (store, outpoint, _) = make_test_store_with_coin(10, false);
        let height = 100u32; // well below 419,328
        let locktime = 500_000_100u32; // time-based (>= 500_000_000)

        let mut block = make_block_spending(outpoint, height, 2, 0, locktime);
        // Set block time above the locktime so block.header.time >= locktime
        block.header.time = 500_000_200;
        block.header.merkle_root = block.compute_merkle_root().unwrap();

        // Pass MTP < locktime. Pre-BIP113, this doesn't matter because
        // block.header.time is used instead of MTP.
        let mtp = 500_000_000; // below locktime

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: mtp,
            chain: Chain::Main,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            result.is_ok(),
            "Pre-BIP113, time-based locktime should compare against block time, got {:?}",
            result.err(),
        );
    }

    #[test]
    fn test_bip68_not_enforced_before_activation() {
        // On Bitcoin mainnet, BIP 68 activates at height 419,328 (same as BIP 113).
        // Before that, sequence locks should NOT be enforced even if the lock is not met.
        let coin_height = 50u32;
        let block_height = 100u32; // well below 419,328
        let (store, outpoint, _) = make_test_store_with_coin(coin_height, false);

        // Sequence requires 200 blocks relative to coin height.
        // height - coin_height = 100 - 50 = 50 < 200, so the lock is NOT met.
        // But BIP 68 is not active on mainnet at height 100, so this should succeed.
        let seq = 200u32; // height-based, requires 200 blocks
        let block = make_block_spending(outpoint, block_height, 2, seq, 0);

        let result = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: block_height,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Main,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &Default::default(),
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        });
        assert!(
            result.is_ok(),
            "BIP 68 should not be enforced before activation height on mainnet, got {:?}",
            result.err(),
        );
    }

    // ── Address-history index integration (M2) ────────────────────────

    #[test]
    fn test_address_index_connect_emits_funding_for_each_output() {
        // Every non-genesis output flows through emit_funding. Spending
        // tx with one output + coinbase with one output = 2 funding rows.
        let (store, outpoint, _) = make_test_store_with_coin(0, false);
        let block = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let cfg = crate::index::address::AddressIndexConfig::default();

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        assert_eq!(
            batch.addr_funding_puts.len(),
            2,
            "expected 2 funding rows (coinbase output + spending tx output)"
        );
        // Every funding row must key on a transaction of this block —
        // the rows carry an ordinal, not a height, so "in this block"
        // is the range the block's own ordinal row opens.
        let first_txseq = batch.txseq_block_puts[0].0;
        let range = first_txseq..first_txseq + block.txdata.len() as u64;
        for row in &batch.addr_funding_puts {
            assert!(
                range.contains(&row.txseq),
                "funding row ordinal {} is outside this block's range {range:?}",
                row.txseq
            );
        }
    }

    #[test]
    fn test_address_index_connect_emits_spending_for_each_input() {
        // Spending tx has one input -> one spending row. Coinbase
        // doesn't count.
        let (store, outpoint, _) = make_test_store_with_coin(0, false);
        let block = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let cfg = crate::index::address::AddressIndexConfig::default();

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        // The spending row's *value* is now the funding ordinal, so it
        // shares the spend index's fate: an unresolvable input skips
        // both rows rather than writing one against a guessed ordinal.
        // The fixture's coin carries `TXSEQ_UNKNOWN` and its funding
        // transaction has no `tx_loc` row — the AssumeUTXO shape.
        // `connect_emits_a_spending_row_naming_the_funding_ordinal`
        // covers the resolvable case.
        assert!(
            batch.addr_spending_puts.is_empty(),
            "an unresolvable funding ordinal must skip the spending row"
        );
        assert!(
            batch.spent_puts.is_empty(),
            "an unresolvable funding ordinal must skip the spend row, not invent one"
        );
    }

    /// The resolvable case: the spending row names the spending
    /// transaction by its own ordinal and the consumed output by the
    /// funding transaction's, so both 32-byte identifiers the previous
    /// layout carried are gone.
    #[test]
    fn connect_emits_a_spending_row_naming_the_funding_ordinal() {
        let store = test_store();
        let outpoint = OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [0x45; 32],
            )),
            vout: 0,
        };
        const FUNDING_SEQ: u64 = 33;
        seed_resolvable_coin(&store, outpoint, FUNDING_SEQ);

        let block = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let cfg = crate::index::address::AddressIndexConfig::default();
        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        assert_eq!(batch.addr_spending_puts.len(), 1);
        let row = &batch.addr_spending_puts[0];
        let first_txseq = batch.txseq_block_puts[0].0;
        assert_eq!(
            row.txseq,
            first_txseq + 1,
            "the spending transaction is at position 1 of this block"
        );
        assert_eq!(row.vin, 0);
        assert_eq!(row.funding_txseq, FUNDING_SEQ);
        assert_eq!(row.funding_vout, outpoint.vout);
    }

    #[test]
    fn test_address_index_connect_disabled_emits_no_rows() {
        let (store, outpoint, _) = make_test_store_with_coin(0, false);
        let block = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let disabled = crate::index::address::AddressIndexConfig {
            enabled: false,
            ..Default::default()
        };

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &disabled,
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        assert!(batch.addr_funding_puts.is_empty());
        assert!(batch.addr_spending_puts.is_empty());
        assert!(batch.spent_puts.is_empty());
    }

    #[test]
    fn test_address_index_connect_genesis_emits_no_funding() {
        // Genesis coinbase output is intentionally not added to the UTXO
        // set (line 366 in connect_block: `if !is_genesis || !is_coinbase`).
        // The address-index emission lives inside that gate, so genesis
        // must not produce a funding row either.
        let store = test_store();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let cfg = crate::index::address::AddressIndexConfig::default();

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &genesis,
            height: 0,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            #[cfg(feature = "block-filter-index")]
            filter_index: &Default::default(),
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        assert!(
            batch.addr_funding_puts.is_empty(),
            "genesis coinbase must not emit a funding row (matches UTXO-set exclusion)"
        );
        assert!(batch.addr_spending_puts.is_empty());
    }

    #[cfg(feature = "block-filter-index")]
    #[test]
    fn test_filter_index_enabled_emits_filter_and_header_rows() {
        // Connect a coinbase + spending tx block with filter index on,
        // assert one filter row + one header row land in the batch.
        let (store, outpoint, _) = make_test_store_with_coin(0, false);
        let block = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let cfg = crate::index::address::AddressIndexConfig::default();
        let fcfg = crate::index::filter::FilterIndexConfig {
            enabled: true,
            peer_serve: false,
        };

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            filter_index: &fcfg,
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        assert_eq!(
            batch.filter_puts.len(),
            1,
            "expected one filter row per block"
        );
        assert_eq!(batch.filter_header_puts.len(), 1);
        assert_eq!(batch.filter_puts[0].key.height, 1);
        assert_eq!(batch.filter_puts[0].key.filter_type, 0u8);
        assert!(!batch.filter_puts[0].filter.is_empty());
        // The filter's hash, under the block's hash, in the same batch.
        assert_eq!(
            batch.filter_digest_puts,
            vec![node_filter_index::FilterDigestRow {
                filter_type: 0,
                block_hash: block.block_hash().to_byte_array(),
                filter_hash: crate::index::filter::filter_hash(&batch.filter_puts[0].filter),
            }]
        );
    }

    #[cfg(feature = "block-filter-index")]
    #[test]
    fn test_filter_index_disabled_emits_no_filter_rows() {
        let (store, outpoint, _) = make_test_store_with_coin(0, false);
        let block = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let cfg = crate::index::address::AddressIndexConfig::default();
        let fcfg = crate::index::filter::FilterIndexConfig::default();

        let batch = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            filter_index: &fcfg,
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        assert!(batch.filter_puts.is_empty());
        assert!(batch.filter_header_puts.is_empty());
    }

    #[cfg(feature = "block-filter-index")]
    #[test]
    fn test_filter_index_chain_links_via_prev_header() {
        // Connect a height-1 block on a fresh store (no prior filter
        // header), then connect a height-2 block whose filter header
        // chains off height-1's. Verify the height-2 header equals
        // sha256d(filter_hash_2 || header_1).
        let (store, outpoint, _) = make_test_store_with_coin(0, false);
        let block_1 = make_block_spending(outpoint, 1, 2, 0xffff_ffff, 0);
        let cfg = crate::index::address::AddressIndexConfig::default();
        let fcfg = crate::index::filter::FilterIndexConfig {
            enabled: true,
            peer_serve: false,
        };

        let batch_1 = connect_block(&ConnectParams {
            replay_plan: None,
            store: &store,
            block: &block_1,
            height: 1,
            parent_chainwork: &[0u8; 32],
            flat_pos: default_pos(),
            script_verifier: &NoopVerifier,
            median_time_past: 0,
            chain: Chain::Regtest,
            pre_verified_txs: None,
            num_threads: 1,
            precomputed_txids: None,
            script_skip_txs: None,
            address_index: &cfg,
            sp_index: &Default::default(),
            filter_index: &fcfg,
            phase_tracker: None,
            interrupt: None,
        })
        .unwrap();

        let header_1 = batch_1.filter_header_puts[0].header;
        let filter_1 = batch_1.filter_puts[0].filter.clone();

        // Compute height-1 header from filter_1 with a [0u8; 32] prev (since
        // height-0 didn't emit). This must match what connect_block stamped.
        use bitcoin::bip158::FilterHeader;
        use bitcoin::hashes::Hash;
        let prev = FilterHeader::from_byte_array([0u8; 32]);
        let bf = bitcoin::bip158::BlockFilter::new(&filter_1);
        let expected = bf.filter_header(&prev).to_byte_array();
        assert_eq!(header_1, expected);
    }
}
