use bitcoin::BlockHash;
use bitcoin::block::Header;
use bitcoin::pow::{CompactTarget, Target};

use crate::chain::Chain;

use crate::storage::blockindex::{BlockIndexEntry, compact_from_target, target_from_compact};
use crate::validation::ValidationError;

/// Mainnet minimum difficulty target.
const MAINNET_POWLIMIT_BITS: u32 = 0x1d00ffff;
/// Regtest minimum difficulty target.
const REGTEST_POWLIMIT_BITS: u32 = 0x207fffff;
/// Testnet minimum difficulty target (same as mainnet).
const TESTNET_POWLIMIT_BITS: u32 = 0x1d00ffff;
/// Signet minimum difficulty target (Core's signet `powLimit`,
/// `00000377ae…`). The retarget clamp in [`next_bits`] and the bound in
/// [`check_proof_of_work_bounded`] read it, and signet `nBits` is checked
/// against the retarget schedule like every chain's, as in Core.
const SIGNET_POWLIMIT_BITS: u32 = 0x1e0377ae;
/// Testnet5 minimum difficulty target (BIP 95: the genesis block's bits,
/// about a million times testnet4's minimum difficulty). Exact: Core's
/// `powLimit` is `0000000000000fffff00…00`.
const TESTNET5_POWLIMIT_BITS: u32 = 0x1a0fffff;
/// Bitcoin's difficulty adjustment interval, in blocks (Core's
/// `Consensus::Params::DifficultyAdjustmentInterval()`) on every network but
/// regtest; see [`difficulty_adjustment_interval`].
pub const RETARGET_INTERVAL: u32 = 2016;
/// Regtest's difficulty adjustment interval: its `nPowTargetTimespan` is one
/// day, so 144 ten-minute blocks (Core v28 and later).
const REGTEST_RETARGET_INTERVAL: u32 = 144;
/// Target time span for one retarget period (14 days in seconds).
const TARGET_TIMESPAN: u32 = 14 * 24 * 60 * 60;
/// Testnet: allow minimum difficulty if block is >20 minutes after previous.
const TESTNET_ALLOW_MIN_DIFF_AFTER: u32 = 20 * 60;
/// BIP 94 timewarp guard (testnet4, and regtest under `-test=bip94`): the
/// first block of a retarget period may not have a timestamp more than this
/// many seconds before its parent.
pub const MAX_TIMEWARP: u32 = 600;
/// BIP 54's timewarp bound (Core's `MAX_TIMEWARP_BIP54`): where BIP 54 is
/// enforced and BIP 94 is not, the first block of a retarget period may not
/// have a timestamp more than this many seconds before its parent.
pub const MAX_TIMEWARP_BIP54: u32 = 2 * 60 * 60;
/// Bitcoin Core's `MAX_FUTURE_BLOCK_TIME` (2 hours): a block whose timestamp
/// is more than this far ahead of the node's current time is rejected.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

static REGTEST_BIP94: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Enforce BIP 94 on regtest, Core's `-test=bip94` (`enforce_BIP94`). Called
/// once at daemon startup, before any validation runs, and only when the
/// chain is regtest: the config layer refuses the option elsewhere, and
/// [`enforces_bip94`] only consults it for [`Chain::Regtest`]. Returns
/// `Err` if it was already set.
pub fn set_regtest_bip94() -> Result<(), &'static str> {
    REGTEST_BIP94
        .set(())
        .map_err(|_| "regtest BIP 94 already set")
}

/// Whether `chain` enforces BIP 94's timewarp guard: testnet4 always,
/// regtest under `-test=bip94` (Core's `consensus.enforce_BIP94`). Regtest
/// never retargets, so on regtest the option has no effect on `nBits`.
pub fn enforces_bip94(chain: Chain) -> bool {
    match chain {
        Chain::Testnet4 => true,
        Chain::Regtest => REGTEST_BIP94.get().is_some(),
        Chain::Main | Chain::Testnet3 | Chain::Testnet5 | Chain::Signet => false,
    }
}

static REGTEST_BIP54: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Enforce BIP 54 on regtest, satd's `-test=bip54`. Called once at daemon
/// startup, before any validation runs, and only when the chain is regtest,
/// as [`set_regtest_bip94`]. Returns `Err` if it was already set.
pub fn set_regtest_bip54() -> Result<(), &'static str> {
    REGTEST_BIP54
        .set(())
        .map_err(|_| "regtest BIP 54 already set")
}

/// Whether `chain` enforces BIP 54 (the consensus cleanup): testnet5 from
/// block 1 (BIP 95), regtest under `-test=bip54`. No other chain has it;
/// BIP 54 has no deployment on mainnet. Core #35793 makes it always active
/// on regtest; satd keeps it behind the switch until Core releases it.
pub fn enforces_bip54(chain: Chain) -> bool {
    match chain {
        Chain::Testnet5 => true,
        Chain::Regtest => REGTEST_BIP54.get().is_some(),
        Chain::Main | Chain::Testnet3 | Chain::Testnet4 | Chain::Signet => false,
    }
}

/// Whether BIP 54's block rules apply to a block at `height` on `chain`:
/// every block above genesis where [`enforces_bip54`] holds (Core's
/// `DeploymentActiveAfter(pindexPrev, DEPLOYMENT_CONSENSUSCLEANUP)`; the
/// genesis block is never validated).
pub fn bip54_active_at(chain: Chain, height: u32) -> bool {
    height > 0 && enforces_bip54(chain)
}

/// Check that the block header hash meets the proof-of-work target.
pub fn check_proof_of_work(header: &Header) -> Result<(), ValidationError> {
    let target = header.target();
    header
        .validate_pow(target)
        .map_err(|_| ValidationError::BadProofOfWork)?;
    Ok(())
}

/// The network's proof-of-work limit, as compact bits: Core's
/// `consensus.powLimit`. No valid block on the network may claim an easier
/// target than this.
pub fn pow_limit_bits(chain: Chain) -> u32 {
    match chain {
        Chain::Regtest => REGTEST_POWLIMIT_BITS,
        Chain::Signet => SIGNET_POWLIMIT_BITS,
        Chain::Testnet3 | Chain::Testnet4 => TESTNET_POWLIMIT_BITS,
        Chain::Testnet5 => TESTNET5_POWLIMIT_BITS,
        Chain::Main => MAINNET_POWLIMIT_BITS,
    }
}

/// Bitcoin Core's `DeriveTarget`: the target `bits` encodes, or `None` if it
/// is not one a block on `network` could legitimately claim.
///
/// Rejects, in Core's order, a negative encoding, a zero target, an encoding
/// that overflows 256 bits, and a target easier than the network's
/// `powLimit`. The last two matter most: [`Header::target`] decodes whatever
/// the header says, its shift wraps on an overflowing exponent, and nothing
/// stops a header claiming `0x20ffffff` — a target near 2^256 that essentially
/// any nonce meets. A check that trusts the header's own `bits` therefore
/// bounds nothing; this is what makes "the hash meets the target" mean the
/// header cost real work.
pub fn derive_target(bits: CompactTarget, chain: Chain) -> Option<Target> {
    let raw = bits.to_consensus();
    let size = raw >> 24;
    let word = raw & 0x007f_ffff;
    let negative = word != 0 && raw & 0x0080_0000 != 0;
    let overflow =
        word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    if negative || overflow {
        return None;
    }
    let target = Target::from_compact(bits);
    let limit = Target::from_compact(CompactTarget::from_consensus(pow_limit_bits(chain)));
    if target == Target::ZERO || target > limit {
        return None;
    }
    Some(target)
}

/// Bitcoin Core's `CheckProofOfWork`: the header's hash meets its claimed
/// target, *and* that target is one the network allows.
///
/// [`check_proof_of_work`] checks only the first half, and the second is
/// what gives the first any weight — see [`derive_target`]. On accepted
/// blocks the gap is covered by [`check_difficulty`], which pins `bits` to
/// the chain's schedule; this is for the places that must judge a header
/// before, or without, knowing where it sits in the chain.
pub fn check_proof_of_work_bounded(header: &Header, chain: Chain) -> Result<(), ValidationError> {
    let target = derive_target(header.bits, chain).ok_or(ValidationError::BadProofOfWork)?;
    if target.is_met_by(header.block_hash()) {
        Ok(())
    } else {
        Err(ValidationError::BadProofOfWork)
    }
}

/// Core's `DifficultyAdjustmentInterval()`: `nPowTargetTimespan /
/// nPowTargetSpacing`. Two weeks of ten-minute blocks (2016) everywhere but
/// regtest, whose timespan is one day (144, `chainparams.cpp`). Regtest never
/// retargets, but BIP 94's timewarp rule under `-test=bip94`, a template's
/// `mintime` and `getnetworkhashps -1` all count periods in these units.
pub fn difficulty_adjustment_interval(chain: Chain) -> u32 {
    match chain {
        Chain::Regtest => REGTEST_RETARGET_INTERVAL,
        Chain::Main | Chain::Testnet3 | Chain::Testnet4 | Chain::Testnet5 | Chain::Signet => {
            RETARGET_INTERVAL
        }
    }
}

/// Check that the block's difficulty bits match the expected value for this network.
/// `get_by_hash` looks up a block index entry by hash; every ancestor the
/// rules need is reached through `prev`'s parent links.
pub fn check_difficulty<G>(
    header: &Header,
    prev: &BlockIndexEntry,
    chain: Chain,
    get_by_hash: G,
) -> Result<(), ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    check_difficulty_with(
        header,
        prev,
        chain,
        enforces_bip94(chain),
        enforces_bip54(chain),
        get_by_hash,
    )
}

/// [`check_difficulty`] with BIP 94 and BIP 54 enforcement given, so tests
/// can cover regtest under `-test=bip94` or `-test=bip54`, and BIP 54 on
/// mainnet data (its test vectors), without installing a process-wide
/// option.
pub(crate) fn check_difficulty_with<G>(
    header: &Header,
    prev: &BlockIndexEntry,
    chain: Chain,
    bip94: bool,
    bip54: bool,
    get_by_hash: G,
) -> Result<(), ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    // Signet retargets as mainnet does, against its own proof-of-work
    // limit, with no minimum-difficulty exception. Core checks it like
    // every chain, and so does satd (#838), on top of the block signature.
    // BIP 94 and BIP 54 add bounds on the timestamps at the edges of a
    // retarget period; see `check_period_times`. BIP 94's seeding change
    // lives in `next_bits`, and only testnet4 retargets that way.
    check_period_times(header, prev, chain, bip94, bip54, &get_by_hash)?;

    let expected = next_bits(chain, prev, header.time, get_by_hash)?;
    if header.bits != expected {
        return Err(ValidationError::BadDifficulty);
    }
    Ok(())
}

/// The timestamp rules at the edges of a retarget period, from Core's
/// `ContextualCheckBlockHeader` (#35793), for a header building on `prev`:
///
/// - The first block of a period (height a multiple of
///   [`difficulty_adjustment_interval`]) may not be timestamped more than a
///   bound before its parent: [`MAX_TIMEWARP`] under BIP 94 (testnet4,
///   regtest under `-test=bip94`), else [`MAX_TIMEWARP_BIP54`] under BIP 54
///   (`time-timewarp-attack`). BIP 94's bound is the tighter one and wins
///   when both are on, as in Core.
/// - Under BIP 54, the last block of a period may not be timestamped before
///   the period's first block (`time-negative-interval`, the Murch-Zawy
///   fix). The first block is the header's ancestor at
///   `height - interval + 1`, reached through parent links (Core's
///   `pindexPrev->GetAncestor`), so a header on any branch is judged against
///   its own branch. A missing link fails closed (`bad-diffbits`), as
///   [`period_first`] does.
///
/// Every header path reaches this through [`check_difficulty`].
fn check_period_times<G>(
    header: &Header,
    prev: &BlockIndexEntry,
    chain: Chain,
    bip94: bool,
    bip54: bool,
    get_by_hash: &G,
) -> Result<(), ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    let height = prev.height + 1;
    let interval = difficulty_adjustment_interval(chain);
    if height.is_multiple_of(interval) {
        let max_timewarp = if bip94 {
            Some(MAX_TIMEWARP)
        } else if bip54 {
            Some(MAX_TIMEWARP_BIP54)
        } else {
            None
        };
        if let Some(max) = max_timewarp
            && header.time < prev.header.time.saturating_sub(max)
        {
            return Err(ValidationError::TimewarpAttack);
        }
    }
    if bip54 && height % interval == interval - 1 {
        let first = ancestor_at(prev, height + 1 - interval, get_by_hash)?;
        if header.time < first.header.time {
            return Err(ValidationError::NegativeInterval);
        }
    }
    Ok(())
}

/// `prev`'s ancestor at `height` (at most `prev.height`), reached through
/// parent links. Fails closed (`BadDifficulty`) if a link is missing or
/// inconsistent.
pub(crate) fn ancestor_at<G>(
    prev: &BlockIndexEntry,
    height: u32,
    get_by_hash: &G,
) -> Result<BlockIndexEntry, ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    if height > prev.height {
        return Err(ValidationError::BadDifficulty);
    }
    let mut current = prev.clone();
    while current.height > height {
        let parent =
            get_by_hash(&current.header.prev_blockhash).ok_or(ValidationError::BadDifficulty)?;
        if parent.height + 1 != current.height {
            return Err(ValidationError::BadDifficulty);
        }
        current = parent;
    }
    Ok(current)
}

/// The `nBits` a block building on `prev` with timestamp `header_time` must
/// carry — Core's `GetNextWorkRequired`.
///
/// [`check_difficulty`] compares a received header against this; block
/// template assembly calls it directly so a template is valid at a retarget
/// boundary. The timestamp matters only on testnet3 and testnet4, where a
/// block more than 20 minutes after its parent may use the minimum
/// difficulty. `get_by_hash` looks up an entry by hash: the retarget seed
/// and the testnet walk-back both follow `prev`'s parent links, as Core's
/// `pindexLast->GetAncestor()` and `pprev` walk do, so a block on any branch
/// is judged against its own ancestors.
///
/// Signet and testnet5 retarget with the mainnet rules against their own
/// proof-of-work limits.
pub fn next_bits<G>(
    chain: Chain,
    prev: &BlockIndexEntry,
    header_time: u32,
    get_by_hash: G,
) -> Result<CompactTarget, ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    let height = prev.height + 1;
    let bits = match chain {
        Chain::Regtest => REGTEST_POWLIMIT_BITS,
        Chain::Testnet3 => {
            calculate_next_bits_testnet(height, header_time, prev, &get_by_hash, false)?
        }
        // Testnet4 uses testnet3's 20-minute min-difficulty rule, with the
        // retarget seeded from the first block of the period (see
        // calculate_next_bits_bip94), so an end-of-period min-difficulty
        // block can't reset the real difficulty.
        Chain::Testnet4 => {
            calculate_next_bits_testnet(height, header_time, prev, &get_by_hash, true)?
        }
        Chain::Signet => calculate_next_bits(height, prev, &get_by_hash, SIGNET_POWLIMIT_BITS)?,
        // BIP 95: mainnet's retarget, with no minimum-difficulty exception
        // and no BIP 94 seed.
        Chain::Testnet5 => calculate_next_bits(height, prev, &get_by_hash, TESTNET5_POWLIMIT_BITS)?,
        Chain::Main => calculate_next_bits(height, prev, &get_by_hash, MAINNET_POWLIMIT_BITS)?,
    };
    Ok(CompactTarget::from_consensus(bits))
}

/// Calculate expected difficulty bits for mainnet.
///
/// Fails closed (`BadDifficulty`) if the retarget-period seed block cannot be
/// found: a missing seed means we cannot compute the expected difficulty, so we
/// must reject rather than substitute `prev`'s bits (which would let an
/// under-difficulty block through at a retarget boundary on a damaged index).
fn calculate_next_bits<G>(
    height: u32,
    prev: &BlockIndexEntry,
    get_by_hash: &G,
    powlimit_bits: u32,
) -> Result<u32, ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    // If not at a retarget boundary, bits must match parent
    if !height.is_multiple_of(RETARGET_INTERVAL) {
        return Ok(prev.header.bits.to_consensus());
    }

    // At retarget boundary: calculate new target
    let first_entry = period_first(prev, get_by_hash)?;

    let actual_timespan = prev.header.time.saturating_sub(first_entry.header.time);

    // Clamp to [TARGET_TIMESPAN/4, TARGET_TIMESPAN*4]
    let actual_timespan = actual_timespan.clamp(TARGET_TIMESPAN / 4, TARGET_TIMESPAN * 4);

    Ok(retarget(prev.header.bits, actual_timespan, powlimit_bits))
}

/// Retarget calculation under BIP 94 (testnet4). Identical to
/// [`calculate_next_bits`] except the new target is seeded from the
/// *first* block of the difficulty period (`pindexFirst->nBits` in
/// Core's `CalculateNextWorkRequired` when `enforce_BIP94`), not the
/// previous block. This prevents a testnet min-difficulty block at the
/// end of a period from resetting the period's real difficulty.
fn calculate_next_bits_bip94<G>(
    height: u32,
    prev: &BlockIndexEntry,
    get_by_hash: &G,
) -> Result<u32, ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    if !height.is_multiple_of(RETARGET_INTERVAL) {
        return Ok(prev.header.bits.to_consensus());
    }
    // Fail closed if the period's first block is missing (see `calculate_next_bits`).
    let first_entry = period_first(prev, get_by_hash)?;
    let actual_timespan = prev.header.time.saturating_sub(first_entry.header.time);
    let actual_timespan = actual_timespan.clamp(TARGET_TIMESPAN / 4, TARGET_TIMESPAN * 4);
    // BIP 94: seed from the first block of the period, not `prev`.
    Ok(retarget(
        first_entry.header.bits,
        actual_timespan,
        MAINNET_POWLIMIT_BITS,
    ))
}

/// Calculate expected difficulty bits for testnet (with special min-difficulty rule).
///
/// The retarget-boundary seed ([`period_first`]) and the min-difficulty
/// walk-back both follow **parent pointers** (`prev_blockhash`) via
/// `get_by_hash`, mirroring Bitcoin Core's `GetAncestor` and `pindex->pprev` walk. This must NOT
/// use the height→hash index: that index is the *active chain* and can have gaps
/// (reorg artifacts, or the corruption class fixed in the block-index hardening
/// work). A single missing height there would stop the walk-back early and
/// return powlimit instead of the period's real difficulty — rejecting a valid
/// block as `bad-diffbits`. Parent pointers are always present for any ancestor
/// we hold, so the walk is gap-immune.
fn calculate_next_bits_testnet<G>(
    height: u32,
    header_time: u32,
    prev: &BlockIndexEntry,
    get_by_hash: &G,
    bip94: bool,
) -> Result<u32, ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    // At retarget boundary: use standard algorithm. Under BIP 94
    // (testnet4) the retarget is seeded from the *first* block of the
    // period rather than the previous block, so a min-difficulty block at
    // the end of the period cannot reset the period's real difficulty.
    if height.is_multiple_of(RETARGET_INTERVAL) {
        if bip94 {
            return calculate_next_bits_bip94(height, prev, get_by_hash);
        }
        return calculate_next_bits(height, prev, get_by_hash, TESTNET_POWLIMIT_BITS);
    }

    // Testnet special rule: if >20 minutes since last block, allow min
    // difficulty. Compared in 64 bits, as Core's `int64_t` block times are,
    // so a parent timestamp near `u32::MAX` cannot wrap the sum.
    if u64::from(header_time)
        > u64::from(prev.header.time) + u64::from(TESTNET_ALLOW_MIN_DIFF_AFTER)
    {
        return Ok(TESTNET_POWLIMIT_BITS);
    }

    // Otherwise, walk back (via parent pointers) to the last block that is
    // either a retarget boundary or not a min-difficulty (powlimit) block, and
    // use its bits — exactly Core's testnet `pprev` walk.
    let mut current = prev.clone();
    loop {
        if current.height.is_multiple_of(RETARGET_INTERVAL) {
            break;
        }
        if current.header.bits.to_consensus() != TESTNET_POWLIMIT_BITS {
            break;
        }
        if current.height == 0 {
            break;
        }
        match get_by_hash(&current.header.prev_blockhash) {
            Some(e) => current = e,
            // Fail closed. A non-boundary, non-genesis, min-difficulty block
            // whose parent we cannot resolve by hash means we are missing an
            // ancestor we should hold (a store-integrity violation, not a mere
            // height-index gap). Returning here would otherwise yield powlimit
            // and accept an under-difficulty block — reject instead.
            None => return Err(ValidationError::BadDifficulty),
        }
    }

    Ok(current.header.bits.to_consensus())
}

/// The first block of the retarget period that ends at `prev`: its ancestor
/// at height `prev.height + 1 - RETARGET_INTERVAL`, reached through parent
/// links. Core takes the same block as `pindexLast->GetAncestor(nHeightFirst)`
/// (`GetNextWorkRequired`), on the candidate's own branch. A lookup by height
/// would read whichever chain the height index follows, and judge a block on
/// a branch that forked before the period against the other chain's
/// timestamps.
///
/// Fails closed (`BadDifficulty`) if a link is missing or inconsistent.
fn period_first<G>(
    prev: &BlockIndexEntry,
    get_by_hash: &G,
) -> Result<BlockIndexEntry, ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    let first_height = (prev.height + 1)
        .checked_sub(RETARGET_INTERVAL)
        .ok_or(ValidationError::BadDifficulty)?;
    ancestor_at(prev, first_height, get_by_hash)
}

/// Compute new target bits after retarget.
/// new_target = old_target * actual_timespan / TARGET_TIMESPAN
/// Clamped to not exceed powlimit.
fn retarget(old_bits: CompactTarget, actual_timespan: u32, powlimit_bits: u32) -> u32 {
    use crate::storage::blockindex::{div_u256_u32, mul_u256_u32};

    let old_target = target_from_compact(old_bits);

    // new_target = old_target * actual_timespan / TARGET_TIMESPAN
    let scaled = mul_u256_u32(&old_target, actual_timespan);
    let new_target = div_u256_u32(&scaled, TARGET_TIMESPAN);

    // Clamp to powlimit
    let powlimit = target_from_compact(CompactTarget::from_consensus(powlimit_bits));
    let clamped = if compare_targets(&new_target, &powlimit) > 0 {
        powlimit
    } else {
        new_target
    };

    compact_from_target(&clamped)
}

/// Compare two big-endian U256 values. Returns 1 if a > b, -1 if a < b, 0 if equal.
fn compare_targets(a: &[u8; 32], b: &[u8; 32]) -> i32 {
    for i in 0..32 {
        if a[i] > b[i] {
            return 1;
        }
        if a[i] < b[i] {
            return -1;
        }
    }
    0
}

/// Check that the block timestamp is greater than the median time past of its
/// own ancestors — Bitcoin Core's `block.GetBlockTime() > pindexPrev->GetMedianTimePast()`.
///
/// The median is taken over `prev` and up to its 10 ancestors, reached by
/// walking **parent pointers** (`prev_blockhash`) via `get_by_hash` — exactly
/// Core's `pindex->pprev` walk in `GetMedianTimePast`.
///
/// This must NOT resolve ancestors through the height→hash index. That index
/// tracks the *active chain*, so for a block on a competing branch it returns
/// the active chain's blocks at those heights rather than the candidate block's
/// real ancestors. On testnet4's min-difficulty timestamp sawtooth a competing
/// branch routinely carries timestamps lower than the current fork tip, so a
/// height-indexed MTP would spuriously reject the branch as `time-too-old` and
/// permanently block the reorg onto it. Parent pointers are always present for
/// any ancestor we hold, so the walk is immune to active-chain index gaps —
/// the same hazard already avoided in the difficulty walk-back above.
pub fn check_timestamp<G>(
    header: &Header,
    prev: &BlockIndexEntry,
    get_by_hash: G,
) -> Result<(), ValidationError>
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    if header.time <= median_time_past_of(prev, get_by_hash) {
        return Err(ValidationError::TimeTooOld);
    }
    Ok(())
}

/// Core's `GetMedianTimePast` for `prev`: the median of its timestamp and its
/// ten nearest ancestors' (fewer near genesis, or where `get_by_hash` has no
/// entry for an ancestor), found by walking parent pointers. See [`check_timestamp`] for why the walk
/// must not use the height index.
pub fn median_time_past_of<G>(prev: &BlockIndexEntry, get_by_hash: G) -> u32
where
    G: Fn(&BlockHash) -> Option<BlockIndexEntry>,
{
    const MEDIAN_TIME_SPAN: usize = 11;

    let mut timestamps: Vec<u32> = Vec::with_capacity(MEDIAN_TIME_SPAN);
    let mut current = Some(prev.clone());
    while let Some(entry) = current {
        timestamps.push(entry.header.time);
        if timestamps.len() == MEDIAN_TIME_SPAN || entry.height == 0 {
            break;
        }
        current = get_by_hash(&entry.header.prev_blockhash);
    }
    timestamps.sort_unstable();
    timestamps[timestamps.len() / 2]
}

/// Reject a header whose timestamp is more than `MAX_FUTURE_BLOCK_TIME`
/// (2 hours) ahead of `now` (seconds since the Unix epoch). Mirrors Bitcoin
/// Core's `time-too-new` check in `ContextualCheckBlockHeader`.
///
/// `now` is the node's current/adjusted time; live callers pass wall-clock.
/// Historical replay (IBD, reindex, background validation) is unaffected:
/// past blocks are never ahead of the present, so this check is a no-op
/// for them. Core uses median-of-peers adjusted time; satd uses system
/// time, which Core's own `MAX_FUTURE_BLOCK_TIME` slack (2h) absorbs.
pub fn check_future_timestamp(header: &Header, now: u64) -> Result<(), ValidationError> {
    if header.time as u64 > now.saturating_add(MAX_FUTURE_BLOCK_TIME) {
        return Err(ValidationError::TimeTooNew);
    }
    Ok(())
}

/// Core's `fPowAllowMinDifficultyBlocks`: testnet3, testnet4 and regtest,
/// where a block may fall back to the minimum difficulty.
pub fn allows_min_difficulty_blocks(chain: Chain) -> bool {
    match chain {
        Chain::Testnet3 | Chain::Testnet4 | Chain::Regtest => true,
        Chain::Main | Chain::Testnet5 | Chain::Signet => false,
    }
}

/// Core's `consensus.powLimit` as a full 256-bit value, big-endian. On
/// mainnet it is `00000000ffff…ff`, which the compact form `0x1d00ffff`
/// rounds down; everywhere else the compact form is exact.
fn pow_limit_target(chain: Chain) -> [u8; 32] {
    match chain {
        Chain::Main => {
            let mut limit = [0xffu8; 32];
            limit[..4].fill(0);
            limit
        }
        Chain::Testnet3 | Chain::Testnet4 | Chain::Testnet5 | Chain::Signet | Chain::Regtest => {
            target_from_compact(CompactTarget::from_consensus(pow_limit_bits(chain)))
        }
    }
}

/// Core's `PermittedDifficultyTransition` (v32.1 `pow.cpp`): whether a
/// header at `height` may carry `new_bits` after a parent with `old_bits`,
/// judged without the parent's ancestors. Off a retarget boundary the bits
/// may not change; on one the target may move by at most the factor of four
/// the retarget clamp allows. Networks that allow minimum-difficulty blocks
/// skip the check. Headers presync runs it on headers it does not store
/// ([`crate::net::headerssync`]), so a chain cannot pack its work into a few
/// blocks of very high difficulty.
pub fn permitted_difficulty_transition(
    chain: Chain,
    height: u32,
    old_bits: u32,
    new_bits: u32,
) -> bool {
    use crate::storage::blockindex::{div_u256_u32, mul_u256_u32};
    if allows_min_difficulty_blocks(chain) {
        return true;
    }
    if height.is_multiple_of(difficulty_adjustment_interval(chain)) {
        let pow_limit = pow_limit_target(chain);
        let observed = target_from_compact(CompactTarget::from_consensus(new_bits));
        let old = target_from_compact(CompactTarget::from_consensus(old_bits));
        // The target the bits round to after scaling by `timespan`, capped
        // at the limit: Core's `SetCompact(target.GetCompact())`.
        let bound = |timespan: u32| {
            let mut scaled = div_u256_u32(&mul_u256_u32(&old, timespan), TARGET_TIMESPAN);
            if scaled > pow_limit {
                scaled = pow_limit;
            }
            target_from_compact(CompactTarget::from_consensus(compact_from_target(&scaled)))
        };
        // Both big-endian, so byte order is numeric order.
        if bound(TARGET_TIMESPAN * 4) < observed {
            return false;
        }
        if bound(TARGET_TIMESPAN / 4) > observed {
            return false;
        }
    } else if old_bits != new_bits {
        return false;
    }
    true
}

#[cfg(test)]
#[path = "pow_hdrsync_tests.rs"]
mod hdrsync_tests;

#[cfg(test)]
mod tests {
    use bitcoin::pow::Target;

    /// First nonce under 64 at which `check` accepts `header` with these
    /// `bits` — a stand-in for "how much work does it take".
    fn cheap_nonce(bits: u32, check: impl Fn(&Header) -> bool) -> Option<u32> {
        let mut h = Chain::Main.genesis_block().header;
        h.bits = CompactTarget::from_consensus(bits);
        (0..64).find(|&n| {
            h.nonce = n;
            check(&h)
        })
    }

    #[test]
    fn a_header_that_names_its_own_easy_target_costs_nothing_until_bounded() {
        // The gap: the hash against the header's *own* bits. Two encodings
        // that pass it on the first nonce tried —
        //   0x207fffff  a target near 2^255, the easiest honest encoding;
        //   0x2101ffff  overflows 256 bits, and the decoder's shift wraps it
        //               to a target near 2^256.
        // (The encoding one might reach for first, 0x20ffffff, is not one of
        // them: its mantissa sign bit is set, so it decodes to zero and meets
        // nothing. The free ones are the non-negative ones.)
        let unbounded = |h: &Header| check_proof_of_work(h).is_ok();
        let bounded = |h: &Header| check_proof_of_work_bounded(h, Chain::Main).is_ok();
        for bits in [0x207f_ffff, 0x2101_ffff] {
            assert!(
                cheap_nonce(bits, unbounded).is_some(),
                "{bits:08x}: expected the unbounded check to be free, which is the defect"
            );
            assert_eq!(
                cheap_nonce(bits, bounded),
                None,
                "{bits:08x}: bounded by mainnet's powLimit it must not be"
            );
        }

        // And real work still passes, so the bound is not refusing everything.
        let genesis = Chain::Main.genesis_block().header;
        assert!(check_proof_of_work_bounded(&genesis, Chain::Main).is_ok());
    }

    #[test]
    fn derive_target_follows_core_derive_target() {
        let t = |bits: u32, net| derive_target(CompactTarget::from_consensus(bits), net);

        // Each network's own limit is allowed, exactly.
        for (net, limit) in [
            (Chain::Main, MAINNET_POWLIMIT_BITS),
            (Chain::Testnet3, TESTNET_POWLIMIT_BITS),
            (Chain::Testnet4, TESTNET_POWLIMIT_BITS),
            (Chain::Testnet5, TESTNET5_POWLIMIT_BITS),
            (Chain::Signet, SIGNET_POWLIMIT_BITS),
            (Chain::Regtest, REGTEST_POWLIMIT_BITS),
        ] {
            assert!(t(limit, net).is_some(), "{net:?} accepts its own powLimit");
        }
        // One mantissa step easier than mainnet's limit is not.
        assert!(t(0x1d01_0000, Chain::Main).is_none(), "above powLimit");
        // Regtest's limit is regtest's alone.
        assert!(t(REGTEST_POWLIMIT_BITS, Chain::Main).is_none());

        // Harder than the limit is always fine.
        assert!(t(0x1c00_ffff, Chain::Main).is_some());

        // Core's encoding rejections, each on a network where the limit
        // would otherwise allow the value.
        assert!(t(0x0492_3456, Chain::Regtest).is_none(), "negative");
        assert!(t(0x0000_0000, Chain::Regtest).is_none(), "zero");
        assert!(
            t(0x2101_ffff, Chain::Regtest).is_none(),
            "overflow past 256 bits"
        );
        assert!(
            t(0x2300_0001, Chain::Regtest).is_none(),
            "overflow by exponent alone"
        );
        // Each size bound is strict: a 33-byte encoding may carry a 2-byte
        // mantissa (0x100 << 240 = 2^248, inside regtest's limit), as Core's
        // `nWord > 0xff && nSize > 33` allows.
        assert!(
            t(0x2100_0100, Chain::Regtest).is_some(),
            "size 33, two-byte word"
        );
        // A zero mantissa with the sign bit set is zero, not negative.
        assert!(t(0x0480_0000, Chain::Regtest).is_none());

        // The value itself matches the unchecked decode when it is valid.
        assert_eq!(
            t(MAINNET_POWLIMIT_BITS, Chain::Main),
            Some(Target::from_compact(CompactTarget::from_consensus(
                MAINNET_POWLIMIT_BITS
            )))
        );
    }
    use super::*;
    use crate::storage::blockindex::BlockStatus;

    #[test]
    fn test_future_timestamp_2h_window() {
        let now = 1_700_000_000u64;
        let mut h = Chain::Regtest.genesis_block().header;
        // Exactly at the 2-hour boundary is accepted (Core uses strict `>`).
        h.time = (now + MAX_FUTURE_BLOCK_TIME) as u32;
        assert!(check_future_timestamp(&h, now).is_ok());
        // One second past the window is rejected.
        h.time = (now + MAX_FUTURE_BLOCK_TIME + 1) as u32;
        assert!(matches!(
            check_future_timestamp(&h, now),
            Err(ValidationError::TimeTooNew)
        ));
        // A historical block (timestamp in the past) always passes — this is
        // why the check is a no-op during IBD / background replay.
        h.time = 1_500_000_000;
        assert!(check_future_timestamp(&h, now).is_ok());
    }

    fn entry(header: Header, height: u32) -> BlockIndexEntry {
        BlockIndexEntry {
            header,
            height,
            status: BlockStatus::Valid,
            num_tx: 1,
            file_number: 0,
            data_pos: 0,
            chainwork: [0u8; 32],
        }
    }

    /// Link `prev` back to `first` through parent pointers: filler entries
    /// for the heights between them, all in the returned by-hash map with
    /// `first`. Returns `prev` re-pointed at the last filler.
    fn link_period(
        first: &BlockIndexEntry,
        prev: &BlockIndexEntry,
    ) -> (
        BlockIndexEntry,
        std::collections::HashMap<BlockHash, BlockIndexEntry>,
    ) {
        let mut by_hash = std::collections::HashMap::new();
        by_hash.insert(first.header.block_hash(), first.clone());
        let mut parent = first.header.block_hash();
        for h in (first.height + 1)..prev.height {
            let mut hdr = first.header;
            hdr.prev_blockhash = parent;
            hdr.nonce = h;
            parent = hdr.block_hash();
            by_hash.insert(parent, entry(hdr, h));
        }
        let mut linked = prev.clone();
        linked.header.prev_blockhash = parent;
        (linked, by_hash)
    }

    #[test]
    fn testnet4_timewarp_rejected_at_retarget_boundary() {
        // BIP 94: the first block of a retarget period (height % 2016 == 0)
        // may not be timestamped more than 600s before its parent.
        let genesis = Chain::Testnet4.genesis_block();
        let mut prev_header = genesis.header;
        prev_header.time = 1_700_000_000;
        let prev = entry(prev_header, 2015); // child height 2016 = boundary

        let mut new_header = genesis.header;
        new_header.time = prev_header.time - 601; // 601s before parent → violation
        let res = check_difficulty(&new_header, &prev, Chain::Testnet4, |_| None);
        assert!(
            matches!(res, Err(ValidationError::TimewarpAttack)),
            "got {res:?}"
        );

        // Exactly 600s before is allowed by the timewarp rule.
        new_header.time = prev_header.time - 600;
        let res = check_difficulty(&new_header, &prev, Chain::Testnet4, |_| None);
        assert!(
            !matches!(res, Err(ValidationError::TimewarpAttack)),
            "600s must pass timewarp"
        );
    }

    /// Core's `-test=bip94` gives regtest testnet4's timewarp guard and
    /// nothing else: regtest never retargets, so `nBits` stays the limit.
    /// Without the option, regtest accepts the same block.
    #[test]
    fn regtest_timewarp_rejected_only_under_test_bip94() {
        let genesis = Chain::Regtest.genesis_block();
        let mut prev_header = genesis.header;
        prev_header.time = 1_700_000_000;
        // Regtest's period is 144 blocks, so 144 starts one.
        let prev = entry(prev_header, 143);

        let mut new_header = genesis.header;
        new_header.time = prev_header.time - 601;
        let res = check_difficulty_with(&new_header, &prev, Chain::Regtest, true, false, |_| None);
        assert!(
            matches!(res, Err(ValidationError::TimewarpAttack)),
            "got {res:?}"
        );
        let res = check_difficulty_with(&new_header, &prev, Chain::Regtest, false, false, |_| None);
        assert!(
            res.is_ok(),
            "regtest without -test=bip94 has no timewarp guard: {res:?}"
        );

        // Only the first block of a period is guarded.
        for mid_height in [144, 2014] {
            let mut mid = prev.clone();
            mid.height = mid_height;
            let res =
                check_difficulty_with(&new_header, &mid, Chain::Regtest, true, false, |_| None);
            assert!(
                res.is_ok(),
                "height {} is not a period start: {res:?}",
                mid_height + 1
            );
        }
        // 2016 = 14 x 144 starts a period on regtest too.
        let mut late = prev.clone();
        late.height = 2015;
        let res = check_difficulty_with(&new_header, &late, Chain::Regtest, true, false, |_| None);
        assert!(
            matches!(res, Err(ValidationError::TimewarpAttack)),
            "got {res:?}"
        );
        new_header.time = prev_header.time - 600;
        let res = check_difficulty_with(&new_header, &prev, Chain::Regtest, true, false, |_| None);
        assert!(res.is_ok(), "600s before the parent passes: {res:?}");
    }

    /// Regression for the live testnet4 wedge (node stuck at 138567): the
    /// min-difficulty walk-back must follow PARENT POINTERS, not the height→hash
    /// index. A run of min-difficulty blocks sits between the block being
    /// validated and the last real-difficulty block; if the walk used the
    /// height index and that index had a gap (here at height 105), it stopped
    /// early and returned powlimit, rejecting a valid real-difficulty block as
    /// `bad-diffbits`. Parent pointers are gap-immune.
    #[test]
    fn testnet_min_difficulty_walkback_is_immune_to_height_index_gaps() {
        use std::collections::HashMap;
        let real_bits = 0x1a00ffffu32; // any non-powlimit difficulty
        let pow = TESTNET_POWLIMIT_BITS;

        // Linked chain: height 100 = real-difficulty, 101..=110 = min-difficulty.
        let mut by_height: HashMap<u32, BlockIndexEntry> = HashMap::new();
        let mut by_hash: HashMap<BlockHash, BlockIndexEntry> = HashMap::new();
        let mut prev_hash = Chain::Testnet4.genesis_block().block_hash();
        let base_time = 1_700_000_000u32;
        for h in 100..=110u32 {
            let mut hdr = Chain::Testnet4.genesis_block().header;
            hdr.prev_blockhash = prev_hash;
            hdr.time = base_time + (h - 100) * 100; // <20min apart
            hdr.bits = CompactTarget::from_consensus(if h == 100 { real_bits } else { pow });
            let e = entry(hdr, h);
            let hash = hdr.block_hash();
            by_height.insert(h, e.clone());
            by_hash.insert(hash, e);
            prev_hash = hash;
        }

        // Block 111: <20min after parent → not min-difficulty → walk-back runs.
        let prev = by_height[&110].clone();
        let mut new_header = Chain::Testnet4.genesis_block().header;
        new_header.prev_blockhash = prev.header.block_hash();
        new_header.time = prev.header.time + 100;
        new_header.bits = CompactTarget::from_consensus(real_bits);

        // Height index has a GAP at 105 (the live corruption); parent pointers don't.
        let get_by_hash = |hsh: &BlockHash| by_hash.get(hsh).cloned();

        assert!(
            check_difficulty(&new_header, &prev, Chain::Testnet4, get_by_hash).is_ok(),
            "walk-back must follow parent pointers and survive the height-index gap"
        );
    }

    /// Companion to the walk-back gap test: if the by-hash walk itself cannot
    /// resolve a mid-walk ancestor (a store-integrity violation, not merely a
    /// height-index gap), difficulty computation must FAIL CLOSED — reject as
    /// `BadDifficulty` rather than fall through to powlimit and accept an
    /// under-difficulty block.
    #[test]
    fn testnet_min_difficulty_walkback_missing_ancestor_is_fail_closed() {
        use std::collections::HashMap;
        let pow = TESTNET_POWLIMIT_BITS;

        let mut by_height: HashMap<u32, BlockIndexEntry> = HashMap::new();
        let mut by_hash: HashMap<BlockHash, BlockIndexEntry> = HashMap::new();
        let mut prev_hash = Chain::Testnet4.genesis_block().block_hash();
        let base_time = 1_700_000_000u32;
        for h in 100..=110u32 {
            let mut hdr = Chain::Testnet4.genesis_block().header;
            hdr.prev_blockhash = prev_hash;
            hdr.time = base_time + (h - 100) * 100; // <20min apart
            hdr.bits = CompactTarget::from_consensus(if h == 100 { 0x1a00ffff } else { pow });
            let e = entry(hdr, h);
            let hash = hdr.block_hash();
            by_height.insert(h, e.clone());
            // Height 105 is genuinely absent from the by-hash store: the walk
            // (110→…→106) must request 105 by parent hash and find nothing.
            if h != 105 {
                by_hash.insert(hash, e);
            }
            prev_hash = hash;
        }

        let prev = by_height[&110].clone();
        let mut new_header = Chain::Testnet4.genesis_block().header;
        new_header.prev_blockhash = prev.header.block_hash();
        new_header.time = prev.header.time + 100; // <20min → walk-back runs
        new_header.bits = CompactTarget::from_consensus(0x1a00ffff);

        let get_by_hash = |hsh: &BlockHash| by_hash.get(hsh).cloned();

        assert!(
            matches!(
                check_difficulty(&new_header, &prev, Chain::Testnet4, get_by_hash),
                Err(ValidationError::BadDifficulty)
            ),
            "a missing by-hash ancestor mid-walk must fail closed, not return powlimit"
        );
    }

    /// Mainnet retarget must fail closed if the period's seed block is missing
    /// from the index, rather than substituting `prev`'s bits — which would
    /// accept an under-difficulty block at the boundary on a damaged index.
    #[test]
    fn mainnet_retarget_missing_seed_is_fail_closed() {
        // prev at height 2015 → child height 2016 is a retarget boundary.
        let genesis = Chain::Main.genesis_block();
        let mut prev_header = genesis.header;
        prev_header.bits = CompactTarget::from_consensus(0x1a00ffff);
        let prev = entry(prev_header, 2015);

        let mut new_header = genesis.header;
        new_header.bits = prev_header.bits;

        // The seed lookup (height 0) returns None → retarget cannot be computed.
        let res = check_difficulty(&new_header, &prev, Chain::Main, |_| None);
        assert!(
            matches!(res, Err(ValidationError::BadDifficulty)),
            "missing retarget seed must fail closed, got {res:?}"
        );
    }

    /// BIP 95: testnet5 has no minimum-difficulty exception. A block more
    /// than 20 minutes after its parent claiming the network's minimum
    /// difficulty mid-period is refused, where testnet4 takes the same block
    /// at its own minimum.
    #[test]
    fn testnet5_rejects_a_min_difficulty_block() {
        let period_bits = 0x1a00_ffffu32; // harder than testnet5's limit
        for (chain, limit, accepted) in [
            (Chain::Testnet5, TESTNET5_POWLIMIT_BITS, false),
            (Chain::Testnet4, TESTNET_POWLIMIT_BITS, true),
        ] {
            let genesis = chain.genesis_block();
            let mut prev_header = genesis.header;
            prev_header.time = 1_700_000_000;
            prev_header.bits = CompactTarget::from_consensus(period_bits);
            let prev = entry(prev_header, 100); // child height 101, not a boundary

            let mut new_header = genesis.header;
            new_header.time = prev_header.time + TESTNET_ALLOW_MIN_DIFF_AFTER + 1;
            new_header.bits = CompactTarget::from_consensus(limit);
            let res = check_difficulty(&new_header, &prev, chain, |_| None);
            if accepted {
                assert!(res.is_ok(), "{chain:?}: got {res:?}");
            } else {
                assert!(
                    matches!(res, Err(ValidationError::BadDifficulty)),
                    "{chain:?}: got {res:?}"
                );
            }
            // However late the block, testnet5 expects the period's bits.
            let expected = next_bits(chain, &prev, new_header.time, |_| None).unwrap();
            if !accepted {
                assert_eq!(expected.to_consensus(), period_bits);
                new_header.bits = expected;
                assert!(check_difficulty(&new_header, &prev, chain, |_| None).is_ok());
            }
        }
        assert!(!allows_min_difficulty_blocks(Chain::Testnet5));
    }

    /// Testnet5's proof-of-work limit is BIP 95's `0x1a0fffff`: its genesis
    /// meets it, and testnet4's minimum difficulty is far easier than it
    /// allows.
    #[test]
    fn testnet5_pow_limit_is_bip95s() {
        let t = |bits: u32| derive_target(CompactTarget::from_consensus(bits), Chain::Testnet5);
        assert!(t(TESTNET5_POWLIMIT_BITS).is_some());
        assert!(t(0x1a10_0000).is_none(), "one step past the limit");
        assert!(t(TESTNET_POWLIMIT_BITS).is_none(), "testnet4's minimum");
        let genesis = Chain::Testnet5.genesis_block().header;
        assert!(check_proof_of_work_bounded(&genesis, Chain::Testnet5).is_ok());
        // The full 256-bit limit is the compact form exactly (Core's
        // `0000000000000fffff00…00`).
        let mut limit = [0u8; 32];
        limit[6..9].copy_from_slice(&[0x0f, 0xff, 0xff]);
        assert_eq!(pow_limit_target(Chain::Testnet5), limit);
    }

    /// The first headers on testnet5 follow the genesis: block 1 must carry
    /// the genesis bits however late it comes, and any other bits are
    /// refused, the minimum included (it is the genesis's own).
    #[test]
    fn testnet5_headers_from_genesis_keep_the_genesis_bits() {
        let genesis = Chain::Testnet5.genesis_block();
        let g = entry(genesis.header, 0);
        let mut h1 = genesis.header;
        h1.prev_blockhash = genesis.block_hash();
        for gap in [600, 3 * 3600] {
            h1.time = genesis.header.time + gap;
            h1.bits = genesis.header.bits;
            assert!(check_difficulty(&h1, &g, Chain::Testnet5, |_| None).is_ok());
            h1.bits = CompactTarget::from_consensus(0x1a00_ffff);
            assert!(matches!(
                check_difficulty(&h1, &g, Chain::Testnet5, |_| None),
                Err(ValidationError::BadDifficulty)
            ));
        }
    }

    /// Testnet5 retargets as mainnet does, against its own limit, with no
    /// BIP 94: a fast period halves the target, a slow one from the limit
    /// stays at the limit, and the boundary block is not held to BIP 94's
    /// 600-second guard. The headers-presync transition bound applies.
    #[test]
    fn testnet5_retargets_as_mainnet_against_its_limit() {
        let t0 = 1_700_000_000u32;
        let genesis = Chain::Testnet5.genesis_block();
        for (period_bits, span, want) in [
            // Twice as fast: the target halves (mantissa 0x00ffff → 0x7fff8).
            (0x1a00_ffffu32, TARGET_TIMESPAN / 2, 0x197f_ff80u32),
            // Four times slower from the limit: capped at the limit.
            (
                TESTNET5_POWLIMIT_BITS,
                TARGET_TIMESPAN * 4,
                TESTNET5_POWLIMIT_BITS,
            ),
        ] {
            let mut first_header = genesis.header;
            first_header.time = t0;
            first_header.bits = CompactTarget::from_consensus(period_bits);
            let first_entry = entry(first_header, 2016);
            let mut prev_header = genesis.header;
            prev_header.time = t0 + span;
            prev_header.bits = CompactTarget::from_consensus(period_bits);
            let prev = entry(prev_header, 4031);
            let (prev, by_hash) = link_period(&first_entry, &prev);
            let get_by_hash = |h: &BlockHash| by_hash.get(h).cloned();

            let bits = next_bits(Chain::Testnet5, &prev, prev_header.time + 600, get_by_hash)
                .expect("the seed is present");
            let mainnet_rule = retarget(
                CompactTarget::from_consensus(period_bits),
                span,
                TESTNET5_POWLIMIT_BITS,
            );
            assert_eq!(bits.to_consensus(), mainnet_rule, "{period_bits:08x}");
            assert_eq!(bits.to_consensus(), want, "{period_bits:08x}");

            // A boundary block 601 s before its parent: no BIP 94 guard.
            let mut header = genesis.header;
            header.time = prev_header.time - 601;
            header.bits = next_bits(Chain::Testnet5, &prev, header.time, get_by_hash).unwrap();
            assert!(check_difficulty(&header, &prev, Chain::Testnet5, get_by_hash).is_ok());
        }
        assert!(!enforces_bip94(Chain::Testnet5));
        assert_eq!(difficulty_adjustment_interval(Chain::Testnet5), 2016);

        // Presync's transition bound is on, as on mainnet.
        assert!(permitted_difficulty_transition(
            Chain::Testnet5,
            4032,
            TESTNET5_POWLIMIT_BITS,
            0x1a03_ffff
        ));
        assert!(!permitted_difficulty_transition(
            Chain::Testnet5,
            4032,
            TESTNET5_POWLIMIT_BITS,
            0x1a01_0000
        ));
        assert!(!permitted_difficulty_transition(
            Chain::Testnet5,
            4033,
            TESTNET5_POWLIMIT_BITS,
            0x1a03_ffff
        ));
    }

    /// BIP 54 rule 1 on testnet5: the first block of a period (2016, 4032)
    /// may be up to two hours before its parent, not one second more
    /// (`time-timewarp-attack`). Other heights are not bound by it, and
    /// mainnet, testnet3 and signet are not bound at all.
    #[test]
    fn bip54_timewarp_bound_is_two_hours_on_testnet5() {
        let t = 1_800_000_000u32;
        let genesis = Chain::Testnet5.genesis_block();
        for boundary in [2016u32, 4032] {
            let mut first_header = genesis.header;
            first_header.time = t - TARGET_TIMESPAN;
            let first = entry(first_header, boundary - 2016);
            let mut prev_header = genesis.header;
            prev_header.time = t;
            let (prev, by_hash) = link_period(&first, &entry(prev_header, boundary - 1));
            let get = |h: &BlockHash| by_hash.get(h).cloned();
            let at = |chain: Chain, offset: u32| {
                let mut header = genesis.header;
                header.time = t - offset;
                header.bits = next_bits(chain, &prev, header.time, get).unwrap();
                check_difficulty(&header, &prev, chain, get)
            };
            assert!(
                at(Chain::Testnet5, MAX_TIMEWARP_BIP54).is_ok(),
                "{boundary}"
            );
            assert!(
                matches!(
                    at(Chain::Testnet5, MAX_TIMEWARP_BIP54 + 1),
                    Err(ValidationError::TimewarpAttack)
                ),
                "{boundary}"
            );
            for chain in [Chain::Main, Chain::Testnet3, Chain::Signet] {
                let res = check_difficulty_with(
                    &{
                        let mut h = genesis.header;
                        h.time = t - MAX_TIMEWARP_BIP54 - 1;
                        h.bits = next_bits(chain, &prev, h.time, get).unwrap();
                        h
                    },
                    &prev,
                    chain,
                    enforces_bip94(chain),
                    false,
                    get,
                );
                assert!(res.is_ok(), "{chain:?} {boundary}: {res:?}");
            }
        }
        // One block past the boundary: no bound.
        let mut prev_header = genesis.header;
        prev_header.time = t;
        let prev = entry(prev_header, 2016);
        let mut header = genesis.header;
        header.time = t - 10 * MAX_TIMEWARP_BIP54;
        header.bits = prev_header.bits;
        assert!(check_difficulty(&header, &prev, Chain::Testnet5, |_| None).is_ok());
    }

    /// BIP 54 rule 2 on testnet5: the last block of a period (2015, 4031)
    /// may not be timestamped before the period's first block (genesis for
    /// the first period), found through its own parent links
    /// (`time-negative-interval`). The same time is allowed, and the
    /// block before the last is not bound.
    #[test]
    fn bip54_last_block_of_a_period_not_before_its_first_on_testnet5() {
        let t = 1_800_000_000u32;
        let genesis = Chain::Testnet5.genesis_block();
        for last in [2015u32, 4031] {
            let mut first_header = genesis.header;
            first_header.time = t;
            let first = entry(first_header, last - 2015);
            let mut prev_header = genesis.header;
            prev_header.time = t + 5_000;
            let (prev, by_hash) = link_period(&first, &entry(prev_header, last - 1));
            let get = |h: &BlockHash| by_hash.get(h).cloned();
            let at = |chain: Chain, time: u32| {
                let mut header = genesis.header;
                header.time = time;
                check_difficulty(&header, &prev, chain, get)
            };
            assert!(at(Chain::Testnet5, t).is_ok(), "{last}");
            assert!(
                matches!(
                    at(Chain::Testnet5, t - 1),
                    Err(ValidationError::NegativeInterval)
                ),
                "{last}"
            );
            for chain in [Chain::Main, Chain::Testnet3, Chain::Testnet4, Chain::Signet] {
                let mut header = genesis.header;
                header.time = t - 1;
                header.bits = prev.header.bits;
                let res =
                    check_difficulty_with(&header, &prev, chain, enforces_bip94(chain), false, get);
                assert!(
                    !matches!(res, Err(ValidationError::NegativeInterval)),
                    "{chain:?} {last}: {res:?}"
                );
            }
            // A missing ancestor fails closed.
            assert!(matches!(
                check_difficulty(
                    &{
                        let mut h = genesis.header;
                        h.time = t;
                        h
                    },
                    &prev,
                    Chain::Testnet5,
                    |_| None
                ),
                Err(ValidationError::BadDifficulty)
            ));
        }
        // The block before the last of the period is not bound.
        let mut first_header = genesis.header;
        first_header.time = t;
        let first = entry(first_header, 0);
        let mut prev_header = genesis.header;
        prev_header.time = t + 5_000;
        let (prev, by_hash) = link_period(&first, &entry(prev_header, 2013));
        let mut header = genesis.header;
        header.time = t - 1;
        assert!(
            check_difficulty(&header, &prev, Chain::Testnet5, |h| by_hash.get(h).cloned()).is_ok()
        );
    }

    /// Rule 2 judges a block against the first block of its own branch, not
    /// whichever block another branch has at that height.
    #[test]
    fn bip54_negative_interval_follows_the_branch() {
        let t = 1_800_000_000u32;
        let genesis = Chain::Testnet5.genesis_block();
        let mut first_a = genesis.header;
        first_a.time = t;
        let mut first_b = genesis.header;
        first_b.time = t + 1_000;
        first_b.nonce = 7;
        let mut prev_header = genesis.header;
        prev_header.time = t + 5_000;
        let mut by_hash = std::collections::HashMap::new();
        let mut tips = Vec::new();
        for first in [first_a, first_b] {
            let (prev, map) = link_period(&entry(first, 2016), &entry(prev_header, 4030));
            by_hash.extend(map);
            tips.push(prev);
        }
        let get = |h: &BlockHash| by_hash.get(h).cloned();
        let mut header = genesis.header;
        header.time = t + 500;
        assert!(check_difficulty(&header, &tips[0], Chain::Testnet5, get).is_ok());
        assert!(matches!(
            check_difficulty(&header, &tips[1], Chain::Testnet5, get),
            Err(ValidationError::NegativeInterval)
        ));
    }

    /// Regtest under `-test=bip54` counts periods in its own 144 blocks.
    /// BIP 94's 600 s bound is the tighter one and wins when both are on,
    /// as in Core; rule 2 applies under BIP 54 whatever BIP 94 says.
    #[test]
    fn regtest_bip54_uses_regtest_periods_and_yields_the_timewarp_bound_to_bip94() {
        let genesis = Chain::Regtest.genesis_block();
        let t = 1_800_000_000u32;
        let mut prev_header = genesis.header;
        prev_header.time = t;
        let prev = entry(prev_header, 143);
        let at = |offset: u32, bip94: bool, bip54: bool| {
            let mut header = genesis.header;
            header.time = t - offset;
            check_difficulty_with(&header, &prev, Chain::Regtest, bip94, bip54, |_| None)
        };
        let timewarp =
            |r: Result<(), ValidationError>| matches!(r, Err(ValidationError::TimewarpAttack));
        assert!(at(601, false, true).is_ok());
        assert!(at(MAX_TIMEWARP_BIP54, false, true).is_ok());
        assert!(timewarp(at(MAX_TIMEWARP_BIP54 + 1, false, true)));
        assert!(timewarp(at(601, true, true)));
        assert!(timewarp(at(601, true, false)));
        assert!(at(MAX_TIMEWARP_BIP54 + 1, false, false).is_ok());

        // Height 143 ends regtest's first period, whose first block is
        // genesis.
        let mut first_header = genesis.header;
        first_header.time = t;
        let (prev, by_hash) = link_period(&entry(first_header, 0), &entry(prev_header, 142));
        let get = |h: &BlockHash| by_hash.get(h).cloned();
        let mut header = genesis.header;
        header.time = t - 1;
        for (bip94, bip54, negative) in [
            (false, true, true),
            (true, true, true),
            (true, false, false),
        ] {
            let res = check_difficulty_with(&header, &prev, Chain::Regtest, bip94, bip54, get);
            assert_eq!(
                matches!(res, Err(ValidationError::NegativeInterval)),
                negative,
                "bip94 {bip94} bip54 {bip54}: {res:?}"
            );
        }
    }

    #[test]
    fn testnet4_uses_testnet_min_difficulty_rule() {
        // Mid-period, >20 minutes since parent → min-difficulty allowed,
        // same as testnet3.
        let genesis = Chain::Testnet4.genesis_block();
        let mut prev_header = genesis.header;
        prev_header.time = 1_700_000_000;
        prev_header.bits = CompactTarget::from_consensus(0x1a00ffff); // non-powlimit
        let prev = entry(prev_header, 100); // child height 101, not a boundary

        let mut new_header = genesis.header;
        new_header.time = prev_header.time + TESTNET_ALLOW_MIN_DIFF_AFTER + 1;
        new_header.bits = CompactTarget::from_consensus(TESTNET_POWLIMIT_BITS);
        assert!(check_difficulty(&new_header, &prev, Chain::Testnet4, |_| None).is_ok());
    }

    #[test]
    fn testnet4_bip94_retarget_seeds_from_first_block_not_prev() {
        // BIP 94: at a retarget boundary the new target is computed from the
        // FIRST block of the period, not the previous block. This matters
        // when the period ends on a min-difficulty (powlimit) block: Core
        // (enforce_BIP94) seeds from the first block's real difficulty, so
        // seeding from `prev` (powlimit) — the testnet3 behaviour — would
        // diverge from Core. Here the first block carries the real
        // difficulty and `prev` is a powlimit min-diff block.
        let period_bits = 0x1c00ffffu32; // harder than powlimit
        let t0 = 1_700_000_000u32;

        let genesis = Chain::Testnet4.genesis_block();
        let mut first_header = genesis.header;
        first_header.time = t0;
        first_header.bits = CompactTarget::from_consensus(period_bits);
        let first_entry = entry(first_header, 2016); // start of the 2nd period

        let mut prev_header = genesis.header;
        prev_header.time = t0 + TARGET_TIMESPAN; // exactly on-target timespan
        prev_header.bits = CompactTarget::from_consensus(TESTNET_POWLIMIT_BITS);
        let prev = entry(prev_header, 4031); // child height 4032 = boundary

        let (prev, by_hash) = link_period(&first_entry, &prev);
        let get_by_hash = |h: &BlockHash| by_hash.get(h).cloned();

        // Core/BIP94 expected target: seeded from the first block's bits.
        let expected_bip94 = retarget(
            CompactTarget::from_consensus(period_bits),
            TARGET_TIMESPAN,
            MAINNET_POWLIMIT_BITS,
        );
        // The two seeds must actually differ, or the test proves nothing.
        assert_ne!(expected_bip94, TESTNET_POWLIMIT_BITS);

        let mut new_header = genesis.header;
        new_header.time = prev_header.time;

        // A block carrying the BIP94 (first-block-seeded) bits is accepted.
        new_header.bits = CompactTarget::from_consensus(expected_bip94);
        assert!(
            check_difficulty(&new_header, &prev, Chain::Testnet4, get_by_hash).is_ok(),
            "BIP94 first-block-seeded difficulty must be accepted on testnet4"
        );

        // A block carrying the old testnet3 (prev-seeded = powlimit) bits is
        // rejected — that's the consensus divergence this fix closes.
        new_header.bits = CompactTarget::from_consensus(TESTNET_POWLIMIT_BITS);
        assert!(
            matches!(
                check_difficulty(&new_header, &prev, Chain::Testnet4, get_by_hash),
                Err(ValidationError::BadDifficulty)
            ),
            "prev-seeded (testnet3) difficulty must be rejected on testnet4"
        );
    }

    /// The BIP 94 retarget clamps its timespan to [T/4, 4T] like every other
    /// retarget (Core's `CalculateNextWorkRequired` clamps before it seeds
    /// from the first block under `enforce_BIP94`). The test above runs on an
    /// exactly on-target period, and the clamp tests below run on mainnet, so
    /// neither reaches the BIP 94 path's own clamp. A testnet4 period that
    /// took ten times too long eases difficulty by exactly 4x; one that took
    /// a tenth of the time tightens it by exactly 4x.
    #[test]
    fn testnet4_bip94_retarget_clamps_the_timespan_to_four_times_either_way() {
        let period_bits = 0x1c00ffffu32;
        let seed = CompactTarget::from_consensus(period_bits);
        let t0 = 1_700_000_000u32;
        let genesis = Chain::Testnet4.genesis_block();

        for (elapsed, clamped) in [
            (TARGET_TIMESPAN * 10, TARGET_TIMESPAN * 4),
            (TARGET_TIMESPAN / 10, TARGET_TIMESPAN / 4),
        ] {
            let mut first_header = genesis.header;
            first_header.time = t0;
            first_header.bits = seed;
            let first_entry = entry(first_header, 2016);

            let mut prev_header = genesis.header;
            prev_header.time = t0 + elapsed;
            prev_header.bits = seed;
            let prev = entry(prev_header, 4031);
            let (prev, by_hash) = link_period(&first_entry, &prev);
            let get_by_hash = |h: &BlockHash| by_hash.get(h).cloned();

            let expected = retarget(seed, clamped, MAINNET_POWLIMIT_BITS);
            // The clamp must move the target, and stay inside powLimit, or
            // the test proves nothing.
            assert_ne!(expected, period_bits, "{elapsed}s: premise");
            assert_ne!(expected, MAINNET_POWLIMIT_BITS, "{elapsed}s: premise");

            let mut new_header = genesis.header;
            new_header.time = prev_header.time;
            new_header.bits = CompactTarget::from_consensus(expected);
            assert!(
                check_difficulty(&new_header, &prev, Chain::Testnet4, get_by_hash).is_ok(),
                "{elapsed}s: the timespan clamped to {clamped}s gives the period's bits"
            );

            // A bound only a few seconds off the target timespan leaves the
            // difficulty where it was, which testnet4 must not accept.
            for wrong in [
                period_bits,
                retarget(seed, TARGET_TIMESPAN + 4, MAINNET_POWLIMIT_BITS),
            ] {
                new_header.bits = CompactTarget::from_consensus(wrong);
                assert!(
                    matches!(
                        check_difficulty(&new_header, &prev, Chain::Testnet4, get_by_hash),
                        Err(ValidationError::BadDifficulty)
                    ),
                    "{elapsed}s: bits {wrong:#x} ignore the clamp"
                );
            }
        }
    }

    /// Block templates take their `nBits` from `next_bits`, and a received
    /// block is judged by `check_difficulty`. Where the two disagree, a miner
    /// hashing the template finds a block the node itself rejects. The case
    /// that matters is a retarget boundary, where the answer is not the
    /// parent's bits; the mid-period testnet case shows the timestamp is an
    /// input.
    #[test]
    fn next_bits_agrees_with_check_difficulty_at_period_boundary() {
        let t0 = 1_700_000_000u32;
        let period_bits = 0x1c00ffffu32;

        for network in [Chain::Main, Chain::Testnet4] {
            let genesis = network.genesis_block();
            let mut first_header = genesis.header;
            first_header.time = t0;
            first_header.bits = CompactTarget::from_consensus(period_bits);
            let first_entry = entry(first_header, 2016);

            // The period ran twice as fast as intended, so the target halves.
            let mut prev_header = genesis.header;
            prev_header.time = t0 + TARGET_TIMESPAN / 2;
            prev_header.bits = CompactTarget::from_consensus(period_bits);
            let prev = entry(prev_header, 4031);
            let (prev, by_hash) = link_period(&first_entry, &prev);
            let get_by_hash = |h: &BlockHash| by_hash.get(h).cloned();

            let header_time = prev_header.time + 600;
            let bits =
                next_bits(network, &prev, header_time, get_by_hash).expect("the seed is present");
            assert_ne!(
                bits, prev_header.bits,
                "{network:?}: premise — a boundary block does not inherit its parent's bits"
            );

            let mut header = genesis.header;
            header.time = header_time;
            header.bits = bits;
            assert!(
                check_difficulty(&header, &prev, network, get_by_hash).is_ok(),
                "{network:?}: the bits next_bits computes must pass check_difficulty"
            );
            header.bits = prev_header.bits;
            assert!(
                matches!(
                    check_difficulty(&header, &prev, network, get_by_hash),
                    Err(ValidationError::BadDifficulty)
                ),
                "{network:?}: the parent's bits are wrong at the boundary"
            );
        }

        // Mid-period on testnet4 the header's own timestamp decides: within 20
        // minutes of the parent the period difficulty holds, past it the
        // minimum difficulty applies.
        let genesis = Chain::Testnet4.genesis_block();
        let mut prev_header = genesis.header;
        prev_header.time = t0;
        prev_header.bits = CompactTarget::from_consensus(period_bits);
        let prev = entry(prev_header, 100);
        let soon = prev_header.time + TESTNET_ALLOW_MIN_DIFF_AFTER;
        let late = soon + 1;
        let at_soon = next_bits(Chain::Testnet4, &prev, soon, |_| None).unwrap();
        let at_late = next_bits(Chain::Testnet4, &prev, late, |_| None).unwrap();
        assert_eq!(at_soon.to_consensus(), period_bits);
        assert_eq!(at_late.to_consensus(), TESTNET_POWLIMIT_BITS);
        for (time, bits) in [(soon, at_soon), (late, at_late)] {
            let mut header = genesis.header;
            header.time = time;
            header.bits = bits;
            assert!(check_difficulty(&header, &prev, Chain::Testnet4, |_| None).is_ok());
        }
    }

    #[test]
    fn test_regtest_genesis_pow() {
        let genesis = Chain::Regtest.genesis_block();
        assert!(check_proof_of_work(&genesis.header).is_ok());
    }

    #[test]
    fn test_regtest_difficulty_check() {
        let genesis = Chain::Regtest.genesis_block();
        let entry = BlockIndexEntry {
            header: genesis.header,
            height: 0,
            status: BlockStatus::Valid,
            num_tx: 1,
            file_number: 0,
            data_pos: 0,
            chainwork: [0u8; 32],
        };
        assert!(check_difficulty(&genesis.header, &entry, Chain::Regtest, |_| None).is_ok());
    }

    #[test]
    fn test_bad_difficulty_regtest() {
        let mut genesis = Chain::Regtest.genesis_block();
        genesis.header.bits = CompactTarget::from_consensus(0x1d00ffff);
        let entry = BlockIndexEntry {
            header: genesis.header,
            height: 0,
            status: BlockStatus::Valid,
            num_tx: 1,
            file_number: 0,
            data_pos: 0,
            chainwork: [0u8; 32],
        };
        assert!(check_difficulty(&genesis.header, &entry, Chain::Regtest, |_| None).is_err());
    }

    #[test]
    fn test_mainnet_no_retarget_mid_period() {
        // Mid-period: bits must match parent's bits
        let genesis = Chain::Main.genesis_block();
        let prev = BlockIndexEntry {
            header: genesis.header,
            height: 100, // not a retarget boundary
            status: BlockStatus::Valid,
            num_tx: 1,
            file_number: 0,
            data_pos: 0,
            chainwork: [0u8; 32],
        };
        // Expected bits = parent bits (since not at retarget boundary)
        assert!(check_difficulty(&genesis.header, &prev, Chain::Main, |_| None).is_ok());
    }

    #[test]
    fn test_retarget_clamp_too_fast() {
        // At retarget boundary (height 4032), with a tiny timespan (1 second),
        // the new bits should be clamped to TARGET_TIMESPAN / 4.
        let genesis = Chain::Main.genesis_block();
        let base_time = genesis.header.time;

        // prev at height 4031
        let mut prev_header = genesis.header;
        prev_header.time = base_time + 1; // Only 1 second after the first_entry
        let prev = BlockIndexEntry {
            header: prev_header,
            height: 4031,
            status: BlockStatus::Valid,
            num_tx: 1,
            file_number: 0,
            data_pos: 0,
            chainwork: [0u8; 32],
        };

        // first_entry at height 2016 (the start of this retarget period)
        let mut first_header = genesis.header;
        first_header.time = base_time;
        let first_entry = BlockIndexEntry {
            header: first_header,
            height: 2016,
            status: BlockStatus::Valid,
            num_tx: 1,
            file_number: 0,
            data_pos: 0,
            chainwork: [0u8; 32],
        };

        // Compute expected bits: the timespan of 1 second will be clamped to TARGET_TIMESPAN/4
        let expected_bits = retarget(
            prev_header.bits,
            TARGET_TIMESPAN / 4, // clamped minimum
            MAINNET_POWLIMIT_BITS,
        );

        let mut new_header = genesis.header;
        new_header.bits = CompactTarget::from_consensus(expected_bits);

        let (prev, by_hash) = link_period(&first_entry, &prev);
        assert!(
            check_difficulty(&new_header, &prev, Chain::Main, |h| by_hash.get(h).cloned()).is_ok()
        );
    }

    #[test]
    fn test_retarget_clamp_too_slow() {
        // At retarget boundary (height 4032), with a very large timespan,
        // the new bits should be clamped to TARGET_TIMESPAN * 4.
        let genesis = Chain::Main.genesis_block();
        let base_time = genesis.header.time;

        // prev at height 4031 with timestamp far in the future
        let mut prev_header = genesis.header;
        prev_header.time = base_time + TARGET_TIMESPAN * 10; // Way too slow
        let prev = BlockIndexEntry {
            header: prev_header,
            height: 4031,
            status: BlockStatus::Valid,
            num_tx: 1,
            file_number: 0,
            data_pos: 0,
            chainwork: [0u8; 32],
        };

        // first_entry at height 2016
        let mut first_header = genesis.header;
        first_header.time = base_time;
        let first_entry = BlockIndexEntry {
            header: first_header,
            height: 2016,
            status: BlockStatus::Valid,
            num_tx: 1,
            file_number: 0,
            data_pos: 0,
            chainwork: [0u8; 32],
        };

        // Compute expected bits: timespan clamped to TARGET_TIMESPAN * 4
        let expected_bits = retarget(
            prev_header.bits,
            TARGET_TIMESPAN * 4, // clamped maximum
            MAINNET_POWLIMIT_BITS,
        );

        let mut new_header = genesis.header;
        new_header.bits = CompactTarget::from_consensus(expected_bits);

        let (prev, by_hash) = link_period(&first_entry, &prev);
        assert!(
            check_difficulty(&new_header, &prev, Chain::Main, |h| by_hash.get(h).cloned()).is_ok()
        );
    }

    /// Signet `nBits` follows the retarget schedule, as in Core (#838): the
    /// real retarget at signet height 290304 passes, and a header carrying its
    /// parent's bits there, or any other value, is `bad-diffbits`.
    #[test]
    fn signet_bits_follow_the_retarget_schedule() {
        let genesis = Chain::Signet.genesis_block();
        // Signet heights 288288 (first of the period) and 290303 (its last).
        let mut first_header = genesis.header;
        first_header.time = 1_769_157_340;
        first_header.bits = CompactTarget::from_consensus(0x1d15_7c9b);
        let mut prev_header = genesis.header;
        prev_header.time = 1_770_338_984;
        prev_header.bits = CompactTarget::from_consensus(0x1d15_7c9b);
        let (prev, by_hash) =
            link_period(&entry(first_header, 288_288), &entry(prev_header, 290_303));
        let by_hash = |h: &BlockHash| by_hash.get(h).cloned();

        let mut header = genesis.header;
        header.time = 1_770_339_573;
        header.bits = CompactTarget::from_consensus(0x1d14_fd7a); // block 290304's bits
        assert!(check_difficulty(&header, &prev, Chain::Signet, by_hash).is_ok());

        for wrong in [0x1d15_7c9b, 0x1a0f_ffff, SIGNET_POWLIMIT_BITS] {
            header.bits = CompactTarget::from_consensus(wrong);
            assert!(
                matches!(
                    check_difficulty(&header, &prev, Chain::Signet, by_hash),
                    Err(ValidationError::BadDifficulty)
                ),
                "bits {wrong:#x} at a signet retarget"
            );
        }

        // Inside a period the bits must equal the parent's.
        let mid = entry(prev_header, 290_000);
        header.bits = prev_header.bits;
        assert!(check_difficulty(&header, &mid, Chain::Signet, |_| None).is_ok());
        header.bits = CompactTarget::from_consensus(0x1a0f_ffff);
        assert!(matches!(
            check_difficulty(&header, &mid, Chain::Signet, |_| None),
            Err(ValidationError::BadDifficulty)
        ));
    }

    /// Build a parent-pointer-chained run of `count` block-index entries whose
    /// timestamps are produced by `time_at(height)`, returning the entries plus
    /// a by-hash resolver (mirroring `Store::get_block_index`). Each entry's
    /// `prev_blockhash` links to the previous entry's real `block_hash()`, so a
    /// `check_timestamp` walk reaches the intended ancestors.
    fn build_chain(
        count: u32,
        time_at: impl Fn(u32) -> u32,
    ) -> (
        Vec<BlockIndexEntry>,
        std::collections::HashMap<BlockHash, BlockIndexEntry>,
    ) {
        let genesis = Chain::Regtest.genesis_block();
        let mut entries: Vec<BlockIndexEntry> = Vec::with_capacity(count as usize);
        for i in 0..count {
            let mut hdr = genesis.header;
            hdr.time = time_at(i);
            if i > 0 {
                hdr.prev_blockhash = entries[(i - 1) as usize].header.block_hash();
            }
            entries.push(BlockIndexEntry {
                header: hdr,
                height: i,
                status: BlockStatus::Valid,
                num_tx: 1,
                file_number: 0,
                data_pos: 0,
                chainwork: [0u8; 32],
            });
        }
        let map = entries
            .iter()
            .map(|e| (e.header.block_hash(), e.clone()))
            .collect();
        (entries, map)
    }

    #[test]
    fn test_timestamp_above_median_passes() {
        // Build 11 ancestors with increasing timestamps, header time above median -> pass.
        let base_time = 1_000_000u32;
        let (entries, map) = build_chain(11, |i| base_time + i * 100);
        let prev = entries.last().unwrap().clone();

        // Median of [base, base+100, ..., base+1000] sorted = base+500
        let mut header = prev.header;
        header.time = base_time + 501; // Above median

        assert!(check_timestamp(&header, &prev, |h| map.get(h).cloned()).is_ok());
    }

    #[test]
    fn test_timestamp_at_median_fails() {
        // Header time equal to median of previous 11 blocks -> TimeTooOld.
        let base_time = 1_000_000u32;
        let (entries, map) = build_chain(11, |i| base_time + i * 100);
        let prev = entries.last().unwrap().clone();

        // Median of [base, base+100, ..., base+1000] sorted = base+500
        let mut header = prev.header;
        header.time = base_time + 500; // Equal to median

        assert!(matches!(
            check_timestamp(&header, &prev, |h| map.get(h).cloned()),
            Err(ValidationError::TimeTooOld)
        ));
    }

    #[test]
    fn test_timestamp_walks_candidate_branch_not_active_chain() {
        // Regression for the testnet4 reorg wedge (node stuck at height 139,285):
        // a block on a competing branch must have its median-time-past computed
        // from *its own* ancestors via the parent-pointer walk, not from whatever
        // the active-chain height index holds at those heights.
        //
        // Two branches share heights 0..=2, then diverge for the entire 11-block
        // MTP window: the canonical branch carries low timestamps, the active
        // fork carries high ones. A candidate extending the canonical branch is
        // judged only against canonical ancestors, so it is accepted even though
        // its timestamp sits far below the active fork's MTP — letting the reorg
        // proceed. Resolved by active-chain height index, the same candidate
        // would have been rejected `time-too-old` and wedged the node.
        let base = 1_000_000u32;

        // Canonical branch, heights 0..=13, steadily increasing low timestamps.
        let (canonical, mut map) = build_chain(14, |h| base + h * 100);

        // Competing fork: shares heights 0..=2, then heights 3..=13 with high
        // timestamps, linked by their own parent pointers (vector index == height).
        let mut fork: Vec<BlockIndexEntry> = canonical[..3].to_vec();
        for h in 3..=13u32 {
            let mut e = canonical[h as usize].clone();
            e.header.time = base + 50_000 + h * 100;
            e.header.prev_blockhash = fork[(h - 1) as usize].header.block_hash();
            fork.push(e);
        }
        for e in &fork {
            map.insert(e.header.block_hash(), e.clone());
        }

        let canon_tip = canonical[13].clone();
        let fork_tip = fork[13].clone();

        // Candidate on the canonical branch: above the canonical MTP (base+800),
        // below the fork MTP (base+50_800).
        let mut candidate = canon_tip.header;
        candidate.prev_blockhash = canon_tip.header.block_hash();
        candidate.time = base + 900;

        // Walking the candidate's own (canonical) ancestors accepts it...
        assert!(
            check_timestamp(&candidate, &canon_tip, |h| map.get(h).cloned()).is_ok(),
            "candidate must pass against its own canonical ancestors"
        );

        // ...whereas judging it against the active fork's ancestors rejects it —
        // exactly the by-height behaviour that wedged the testnet4 node.
        assert!(
            matches!(
                check_timestamp(&candidate, &fork_tip, |h| map.get(h).cloned()),
                Err(ValidationError::TimeTooOld)
            ),
            "the active fork's MTP is higher — the old by-height walk wedged here"
        );
    }

    #[test]
    fn test_check_pow_invalid_hash() {
        // Use mainnet difficulty bits (very hard), any random header will fail.
        let mut header = Chain::Regtest.genesis_block().header;
        header.bits = CompactTarget::from_consensus(MAINNET_POWLIMIT_BITS);
        // The regtest genesis header hash won't meet mainnet difficulty
        assert!(matches!(
            check_proof_of_work(&header),
            Err(ValidationError::BadProofOfWork)
        ));
    }
}
