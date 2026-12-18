use bitcoin::BlockHash;
use bitcoin::consensus::serialize;
use serde_json::{Value, json};

use crate::chain::Chain;
use crate::chain::state::ChainState;
use crate::mempool::pool::Mempool;
use crate::mining::fee_profile::{BlockFeeProfile, sat_per_vb_core, truncated_median};
use crate::rpc::amounts::{annotate_units, default_unit, format_amount};
use crate::rpc::util::univalue_double;
use crate::storage::blockindex::{BlockIndexEntry, target_to_difficulty};
use crate::storage::{RecentHeightWindow, Store};

/// True when the active chain holds exactly `hash` at `height`.
///
/// A block can be valid, fully stored, and still not be on the active chain —
/// a stale block from a losing branch. Core distinguishes the two everywhere it
/// reports `confirmations`, and tooling reasoning about forks depends on it.
pub(crate) fn is_on_active_chain(
    chain_state: &ChainState,
    hash: &bitcoin::BlockHash,
    height: u32,
) -> bool {
    is_on_active_chain_at(chain_state, hash, height, chain_state.tip_height())
}

/// [`is_on_active_chain`] against a caller-supplied tip height.
///
/// Split out so a caller that also needs the depth reads the tip **once**.
/// `is_on_active_chain` followed by `tip_height() - height` is two independent
/// reads: a reorg between them leaves the membership test satisfied while the
/// tip has already dropped below `height`, and the subtraction underflows —
/// a panic under `overflow-checks`, and roughly 4.29e9 confirmations without it.
pub(crate) fn is_on_active_chain_at(
    chain_state: &ChainState,
    hash: &bitcoin::BlockHash,
    height: u32,
    tip_height: u32,
) -> bool {
    height <= tip_height && chain_state.get_block_hash_by_height(height) == Some(*hash)
}

/// Core's `confirmations`: depth for a block on the active chain, `-1` for a
/// valid block that is not on it.
///
/// Deriving this from height alone reports a stale block as buried — a block
/// on a losing branch 60,000 deep claimed 60,000 confirmations, which is worse
/// than useless to anything deciding whether a block is final.
fn block_confirmations(chain_state: &ChainState, hash: &bitcoin::BlockHash, height: u32) -> i64 {
    // One tip read, shared by the membership test and the depth. See
    // `is_on_active_chain_at` for what two reads cost here.
    let tip_height = chain_state.tip_height();
    if is_on_active_chain_at(chain_state, hash, height, tip_height) {
        i64::from(tip_height.saturating_sub(height) + 1)
    } else {
        -1
    }
}

/// Core's `mediantime`: the median timestamp of this block and its ten
/// ancestors.
///
/// Walked through parent pointers rather than the height index, so a block off
/// the active chain gets its OWN ancestry instead of the active chain's — and
/// so the answer does not depend on an index that describes a different branch.
pub(crate) fn block_median_time(chain_state: &ChainState, entry: &BlockIndexEntry) -> u32 {
    let mut times = Vec::with_capacity(11);
    times.push(entry.header.time);
    let mut height = entry.height;
    let mut cursor = entry.header.prev_blockhash;
    while times.len() < 11 && height > 0 {
        let Some(parent) = chain_state.get_block_index(&cursor) else {
            break;
        };
        times.push(parent.header.time);
        height = parent.height;
        cursor = parent.header.prev_blockhash;
    }
    times.sort_unstable();
    times[times.len() / 2]
}

/// `nextblockhash`, which Core reports only for blocks on the active chain.
///
/// Resolving it by height for an off-chain block hands back the *active*
/// chain's successor, which makes a stale block and the canonical block at the
/// same height indistinguishable through this RPC.
fn next_block_hash(
    chain_state: &ChainState,
    hash: &bitcoin::BlockHash,
    height: u32,
) -> Option<String> {
    if !is_on_active_chain(chain_state, hash, height) {
        return None;
    }
    chain_state
        .get_block_hash_by_height(height + 1)
        .map(|h| h.to_string())
}

/// `nBits` as Core's RPCs print it: eight lowercase hex digits.
pub(crate) fn bits_hex(bits: bitcoin::CompactTarget) -> String {
    format!("{:08x}", bits.to_consensus())
}

/// The target `nBits` encodes, as the 64-digit big-endian hex Core's
/// `GetTarget(...).GetHex()` prints beside `bits` (v29+).
pub(crate) fn target_hex(bits: bitcoin::CompactTarget) -> String {
    hex::encode(bitcoin::Target::from_compact(bits).to_be_bytes())
}

/// Whether the node prunes block data, and on whose schedule.
///
/// Core keeps the two apart: `-prune=<MiB>` is a budget the node enforces by
/// itself, while `-prune=1` maps to `PRUNE_TARGET_MANUAL` and deletes nothing
/// until `pruneblockchain` names a height. `getblockchaininfo` reports both as
/// `pruned`, but only the first carries a `prune_target_size`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PruneMode {
    /// `-prune=0`: every block is kept.
    Off,
    /// `-prune=1`: `pruneblockchain` is the only thing that deletes.
    Manual,
    /// `-prune=<MiB>`: the node prunes to a budget on its own.
    Automatic(u64),
}

impl PruneMode {
    /// Core's `fPruneMode`: true for either pruning mode.
    pub fn is_on(self) -> bool {
        !matches!(self, PruneMode::Off)
    }

    /// The automatic budget in MiB, `None` in the other two modes.
    pub fn target_mb(self) -> Option<u64> {
        match self {
            PruneMode::Automatic(mb) => Some(mb),
            _ => None,
        }
    }
}

/// Build the `getblockchaininfo` response from real chain state.
/// The OP_RETURN pruning report: `getblockchaininfo.opreturn_prune`, and with
/// `detailed` the whole of `getopreturnpruneinfo` (plan §2.13). `detailed`
/// stats the block files, so it belongs off the async workers.
pub fn opreturn_prune_json(chain_state: &ChainState, detailed: bool) -> Value {
    let config = chain_state.opreturn_prune_config();
    let meta = chain_state.opreturn_strip_meta();
    // `getblockchaininfo` runs on the RPC executor: it reports the totals as
    // last added up and never reads the whole CF itself.
    let summary = if detailed {
        chain_state.opreturn_strip_summary().unwrap_or_default()
    } else {
        chain_state.opreturn_strip_summary_last()
    };
    let mut out = json!({
        "enabled": config.is_some(),
        "depth": config.map(|c| c.depth).or(meta.map(|m| m.depth)),
        "min_size": config.map(|c| c.size_threshold).or(meta.map(|m| m.size_threshold)),
        "examined_below_height": meta.map_or(0, |m| m.next_height),
        "blocks": summary.blocks,
        "transactions": summary.transactions,
        "outputs": summary.outputs,
        "bytes_zeroed": summary.bytes_zeroed,
        "bytes_freed_estimate": summary.bytes_freed_estimate,
        // A lock read each: cheap enough for `getblockchaininfo` too, which
        // is what sat-tui polls.
        "worker": chain_state.opreturn_strip_worker_status().label(),
    });
    // `-restoreopreturns` (plan §11.6): the download's counts, once a pass
    // has started; zeros before.
    if chain_state.opreturn_restore_requested() {
        let p = chain_state.opreturn_restore_progress().unwrap_or_default();
        let pending = chain_state.opreturn_restore_pending();
        let remaining = if pending { p.remaining_blocks } else { 0 };
        out["restore"] = json!({
            "total_blocks": p.total_blocks,
            "remaining_blocks": remaining,
            "restored_blocks": p.restored_blocks,
            "bytes_downloaded": p.bytes_downloaded,
            "remaining_bytes": if pending { p.remaining_bytes } else { 0 },
            "in_flight": p.in_flight,
            "peers": p.peers,
            // Of the current pass. A pass that starts over (blocks every peer
            // refused) counts from its own start.
            "progress_ratio": match (pending, p.total_blocks) {
                (false, _) => 1.0,
                (true, 0) => 0.0,
                (true, total) => total.saturating_sub(remaining) as f64 / total as f64,
            },
            "estimated_remaining_seconds": if pending { p.estimated_remaining_seconds } else { Some(0) },
        });
    }
    if detailed {
        out["peers"] = json!(chain_state.opreturn_prune_peers().as_str());
        // The height the worker's scan is heading for: every block below it
        // is past the strip depth.
        out["examine_target_height"] = json!(config.map(|c| {
            chain_state
                .tip_height()
                .saturating_sub(c.depth.saturating_add(2))
        }));
        out["filesystem_block_size"] = json!(chain_state.opreturn_strip_fs_block());
        out["probe"] = match (config, chain_state.opreturn_strip_fs_block()) {
            (_, Some(_)) => json!("ok"),
            (None, None) => json!("not run"),
            (Some(_), None) => match chain_state.probe_opreturn_strip() {
                Ok(_) => json!("ok"),
                Err(e) => json!(e.to_string()),
            },
        };
        match chain_state.blocks_dir_usage() {
            Ok((apparent, allocated)) => {
                out["blocks_dir_apparent_bytes"] = json!(apparent);
                out["blocks_dir_allocated_bytes"] = json!(allocated);
            }
            Err(e) => out["blocks_dir_error"] = json!(e.to_string()),
        }
    }
    out
}

pub fn get_blockchain_info(chain_state: &ChainState, prune: PruneMode) -> Value {
    let chain = chain_state.chain.chain_name();

    // One read: `tip_snapshot`'s own docs require it of any caller needing both
    // fields, because two reads can straddle a connect and report a height
    // alongside the hash of a different block.
    let (tip_hash, tip_height) = chain_state.tip_snapshot();

    let (bits, difficulty, time, mediantime, chainwork) =
        if let Some(entry) = chain_state.get_block_index(&tip_hash) {
            let cw_hex = hex::encode(entry.chainwork);
            (
                entry.header.bits,
                target_to_difficulty(entry.header.bits),
                entry.header.time as u64,
                block_median_time(chain_state, &entry) as u64,
                cw_hex,
            )
        } else {
            (
                bitcoin::CompactTarget::from_consensus(0),
                0.0,
                0u64,
                0u64,
                "0".to_string(),
            )
        };

    // Core's latched `IsInitialBlockDownload`: tip age and minimum chain
    // work, and once out it stays out (#1071).
    let is_ibd = chain_state.is_initial_block_download();

    let mut out = json!({
        "chain": chain,
        "blocks": tip_height,
        "headers": chain_state.headers_tip_height().max(tip_height),
        "bestblockhash": tip_hash.to_string(),
        "bits": bits_hex(bits),
        "target": target_hex(bits),
        // Doubles in Core's `%.16g` form (`UniValue::setFloat`).
        "difficulty": univalue_double(difficulty),
        "time": time,
        "mediantime": mediantime,
        "verificationprogress": univalue_double(chain_state.verification_progress(&tip_hash)),
        "initialblockdownload": is_ibd,
        "chainwork": format!("{:0>64}", chainwork),
        // Core's is `blk*.dat` + `rev*.dat`; satd keeps undo data in
        // RocksDB, so there is no `rev*` term (CORE_DIFFERENCES.md). A
        // literal 0 told an operator sizing a disk that the chain occupied
        // nothing.
        "size_on_disk": chain_state.size_on_disk(),
        // Whether the node is actually pruning, not a constant `false`. satd
        // implements `-prune` in full, so the old value told the operator of
        // a pruned node that it held the whole chain -- and a client reading
        // it would ask for a block that had been deleted.
        "pruned": prune.is_on(),
        // Always an array, `[]` when empty, as in Core v28; the string form
        // only under `-deprecatedrpc=warnings` (#956).
        "warnings": crate::rpc::deprecated::warnings_value(chain_state.warnings().as_strings()),
    });
    if let Some(challenge) = chain_state.signet_challenge() {
        out["signet_challenge"] = json!(hex::encode(challenge));
    }
    // Core emits these only on a pruned node, so they follow the flag rather
    // than always appearing.
    //
    // `pruneheight` is emitted whenever prune mode is on, `0` until
    // something has actually been deleted — `GetPruneHeight` is `nullopt`
    // then and the RPC writes 0 (`rpc/blockchain.cpp`). `0` is accurate on
    // such a node: everything from genesis *is* here.
    if prune.is_on() {
        out["pruneheight"] = json!(chain_state.prune_height().unwrap_or(0));
        // Core: `automatic_pruning` is false exactly when the target is
        // `PRUNE_TARGET_MANUAL`, and `prune_target_size` is emitted only
        // alongside a true one.
        out["automatic_pruning"] = json!(prune.target_mb().is_some());
    }
    // satd extension (plan §2.13): OP_RETURN pruning, only on a node that
    // strips or still holds stripped blocks. `pruned` keeps its Core meaning.
    if chain_state.opreturn_prune_active() {
        out["opreturn_prune"] = opreturn_prune_json(chain_state, false);
    }
    if let Some(mib) = prune.target_mb() {
        // MiB, as Core's `-prune` is: `blockmanager_args.cpp` computes
        // `uint64_t(nPruneArg) * 1024 * 1024` and `getblockchaininfo` reports
        // that number verbatim. satd reported `mb * 1_000_000`, so `-prune=550`
        // came back as 550,000,000 against Core's 576,716,800 — a 4.9%
        // divergence on a byte budget an operator sizes a disk against.
        out["prune_target_size"] = json!(mib.saturating_mul(1024 * 1024));
    }
    out
}

/// A [`BlockView`](crate::validation::versionbits::BlockView) over the block
/// index, so the BIP 9 machinery can walk parents for any block the caller
/// names — including one on a stale fork, where the height index is no help.
struct ChainBlockView<'a>(&'a ChainState);

impl crate::validation::versionbits::BlockView for ChainBlockView<'_> {
    fn header(&self, hash: &BlockHash) -> Option<crate::validation::versionbits::HeaderInfo> {
        let entry = self.0.get_block_index(hash)?;
        Some(crate::validation::versionbits::HeaderInfo {
            prev: entry.header.prev_blockhash,
            height: entry.height,
            version: entry.header.version.to_consensus(),
            time: entry.header.time,
        })
    }
}

/// Core's `GetScriptFlagNames(GetBlockScriptFlags(block))`, for the
/// `script_flags` array: the flags the block `hash` is checked under (see
/// [`crate::validation::script::block_script_flags`]). The buried ones come
/// on *at* their height (`DeploymentActiveAt`, `height >= activation`), one
/// lower than the `active` field of a deployment entry, which is
/// `DeploymentActiveAfter`. The names come out sorted because Core reads
/// them from a `std::map<std::string, …>`.
fn block_script_flag_names(chain: Chain, height: u32, hash: &BlockHash) -> Vec<&'static str> {
    let flags = crate::validation::script::block_script_flags(chain, height, hash);
    let mut names: Vec<&'static str> = [
        (consensus::VERIFY_P2SH, "P2SH"),
        (consensus::VERIFY_TAPROOT, "TAPROOT"),
        (consensus::VERIFY_WITNESS, "WITNESS"),
        (consensus::VERIFY_DERSIG, "DERSIG"),
        (consensus::VERIFY_CHECKLOCKTIMEVERIFY, "CHECKLOCKTIMEVERIFY"),
        (consensus::VERIFY_CHECKSEQUENCEVERIFY, "CHECKSEQUENCEVERIFY"),
        (consensus::VERIFY_NULLDUMMY, "NULLDUMMY"),
    ]
    .into_iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|(_, name)| name)
    .collect();
    names.sort_unstable();
    names
}

/// One BIP 9 deployment as `getdeploymentinfo` reports it — Core's
/// `SoftForkDescPushBack` for a `DeploymentPos`.
fn bip9_entry(
    dep: &crate::validation::versionbits::Bip9Deployment,
    info: &crate::validation::versionbits::Bip9Info,
    height: u32,
) -> Value {
    let mut bip9 = serde_json::Map::new();
    // Core emits `bit` only when there are signalling statistics to read it
    // against, so an always-active or never-active deployment omits it.
    if info.stats.is_some() {
        bip9.insert("bit".to_string(), json!(dep.bit));
    }
    bip9.insert("start_time".to_string(), json!(dep.start_time));
    bip9.insert("timeout".to_string(), json!(dep.timeout));
    bip9.insert(
        "min_activation_height".to_string(),
        json!(dep.min_activation_height),
    );
    bip9.insert("status".to_string(), json!(info.current_state.as_str()));
    bip9.insert("since".to_string(), json!(info.since));
    bip9.insert("status_next".to_string(), json!(info.next_state.as_str()));
    if let Some(stats) = &info.stats {
        let mut st = serde_json::Map::new();
        st.insert("period".to_string(), json!(stats.period));
        st.insert("elapsed".to_string(), json!(stats.elapsed));
        st.insert("count".to_string(), json!(stats.count));
        // Core drops both once locked in, where they say nothing.
        if stats.threshold > 0 || stats.possible {
            st.insert("threshold".to_string(), json!(stats.threshold));
            st.insert("possible".to_string(), json!(stats.possible));
        }
        bip9.insert("statistics".to_string(), Value::Object(st));
        if let Some(sig) = &info.signalling {
            bip9.insert("signalling".to_string(), json!(sig));
        }
    }

    let mut rv = serde_json::Map::new();
    rv.insert("type".to_string(), json!("bip9"));
    let mut is_active = false;
    if let Some(active_since) = info.active_since {
        rv.insert("height".to_string(), json!(active_since));
        is_active = active_since <= height + 1;
    }
    rv.insert("active".to_string(), json!(is_active));
    rv.insert("bip9".to_string(), Value::Object(bip9));
    Value::Object(rv)
}

/// `getdeploymentinfo` — report the activation status of every deployment
/// Bitcoin Core reports, at the chain tip or at a caller-named block.
///
/// Core models two kinds. **Buried** deployments are height-gated and report
/// `{type: "buried", active, height}`; satd's are `bip34`, `bip66`, `bip65`,
/// `csv` and `segwit`. **BIP 9** deployments report `{type: "bip9", active,
/// height?, bip9: {…}}`; Core v31.1 has exactly two, `testdummy` and
/// `taproot` (`DeploymentInfo`, `src/rpc/blockchain.cpp`).
///
/// The deployment *names* are Core's reporting spellings from
/// `DeploymentName()` in `src/deploymentinfo.cpp`. Note the asymmetry Core
/// itself carries — `-testactivationheight` takes `cltv`/`dersig` on the way
/// in (`GetBuriedDeployment()`) but `getdeploymentinfo` reports `bip65`/`bip66`
/// on the way out. Core's test framework keys on the reporting spelling.
///
/// `active` follows Core's `DeploymentActiveAfter`: a buried deployment is
/// active for the block *after* the one queried, i.e.
/// `height + 1 >= activation_height`.
///
/// **`taproot` is reported, not computed.** satd activates taproot at a fixed
/// height and never counts signalling, so its status here is derived from
/// that height rather than from a version-bits walk. On every network satd
/// supports the outcome is already settled (regtest, signet and testnet4
/// activate it from genesis; mainnet and testnet3 at their historical
/// heights), so the values agree with Core's for any block at or above the
/// activation height. Running the real state machine over a 2016-block period
/// back to mainnet height 709,632 would read hundreds of thousands of index
/// entries to answer one RPC.
pub fn get_deployment_info(
    chain_state: &ChainState,
    blockhash: Option<&str>,
) -> Result<Value, (i32, String)> {
    use crate::validation::versionbits as vb;

    // One read: a tip hash and a tip height taken separately can straddle a
    // connect and describe two different blocks.
    let (hash, height) = match blockhash {
        None => chain_state.tip_snapshot(),
        Some(s) => {
            let parsed: BlockHash = crate::rpc::util::parse_hash_v(s, "blockhash")?;
            let entry = chain_state
                .get_block_index(&parsed)
                .ok_or_else(|| (-5, "Block not found".to_string()))?;
            (parsed, entry.height)
        }
    };
    let next_height = height + 1;
    let chain = chain_state.chain;
    let heights = crate::validation::script::activation_heights(chain);

    // Helper: one buried deployment object.
    let buried = |height: u32| -> Value {
        json!({
            "type": "buried",
            "active": next_height >= height.max(1),
            "height": height,
        })
    };

    let mut map = serde_json::Map::new();
    map.insert("bip34".to_string(), buried(heights.bip34));
    map.insert("bip66".to_string(), buried(heights.dersig));
    map.insert("bip65".to_string(), buried(heights.cltv));
    map.insert("csv".to_string(), buried(heights.csv));
    map.insert("segwit".to_string(), buried(heights.segwit));

    let view = ChainBlockView(chain_state);
    let testdummy = vb::testdummy_deployment_configured(chain);
    map.insert(
        "testdummy".to_string(),
        bip9_entry(&testdummy, &vb::info(&view, &hash, &testdummy), height),
    );

    // Taproot: satd's height model, rendered in Core's BIP 9 shape. See the
    // doc comment above for why this does not run the state machine.
    let taproot_dep = vb::taproot_deployment(chain);
    let taproot_active = next_height >= heights.taproot.max(1) || heights.taproot == 0;
    let taproot_state = if taproot_active {
        vb::ThresholdState::Active
    } else {
        vb::ThresholdState::Defined
    };
    let taproot_info = vb::Bip9Info {
        current_state: taproot_state,
        next_state: taproot_state,
        // Core's `since` is the height the *current* state began. For a
        // deployment still `defined` that is 0, not the height it will
        // activate at — `StateSinceHeight` cannot know about a future
        // transition.
        since: if taproot_active { heights.taproot } else { 0 },
        stats: None,
        signalling: None,
        active_since: taproot_active.then_some(heights.taproot),
    };
    map.insert(
        "taproot".to_string(),
        bip9_entry(&taproot_dep, &taproot_info, height),
    );

    // `consensuscleanup` (BIP 54): Core #35793 / #35861 list it as an
    // always-active BIP 9 deployment on regtest and testnet5 and skip it
    // where it never activates. satd enforces BIP 54 on testnet5 and on
    // regtest under `-test=bip54` only, and lists it exactly there.
    if let Some(cc) = vb::consensuscleanup_deployment(chain) {
        map.insert(
            "consensuscleanup".to_string(),
            bip9_entry(&cc, &vb::info(&view, &hash, &cc), height),
        );
    }

    Ok(json!({
        "hash": hash.to_string(),
        "height": height,
        "script_flags": block_script_flag_names(chain, height, &hash),
        "deployments": map,
    }))
}

/// `getchainstates` — Core 27+ RPC describing the active chainstate(s).
///
/// A node with no loaded AssumeUTXO snapshot runs a single, fully
/// validated chainstate, so `chainstates` is a one-element array and no
/// entry carries `snapshot_blockhash`. Once `loadtxoutset` lands a
/// snapshot, this grows a second entry for the background chainstate and
/// the snapshot entry gains `snapshot_blockhash` + `validated: false`
/// until the background catch-up completes the handoff.
pub fn get_chain_states(chain_state: &ChainState) -> Value {
    // One read: `tip_snapshot`'s own docs require it of any caller needing both
    // fields, because two reads can straddle a connect and report a height
    // alongside the hash of a different block.
    let (tip_hash, tip_height) = chain_state.tip_snapshot();

    let difficulty = chain_state
        .get_block_index(&tip_hash)
        .map(|entry| target_to_difficulty(entry.header.bits))
        .unwrap_or(0.0);

    // Core's `GuessVerificationProgress`, per chainstate tip, as Core's own
    // `getchainstates` computes it.
    let verificationprogress = chain_state.verification_progress(&tip_hash);

    // Core's `coins_db_cache_bytes` is the UTXO database's cache size; satd's
    // equivalent is the RocksDB block cache, which the store reports. Both
    // fields used to be a flat `0` while `getsysteminfo` reported real cache
    // figures off the same `ChainState`.
    //
    // `coins_tip_cache_bytes` is the *configured* budget, as Core's is —
    // its field is the cache size, not current usage. satd's coin cache is
    // bounded by entry count, and that count is derived from a byte budget,
    // so the budget is the honest figure to report. Absent for a backend
    // with no coin cache at all rather than reported as zero.
    let coins_db_cache_bytes = chain_state.store_ref().block_cache_capacity_bytes();
    let coins_tip_cache_bytes = chain_state.store_ref().coins_tip_cache_bytes();

    let mut chainstates: Vec<Value> = Vec::new();
    // Core pushes `coins_tip_cache_bytes` on every chainstate entry
    // alongside `coins_db_cache_bytes`; a backend with no coin cache omits
    // it rather than reporting zero.
    let with_tip_cache = |mut v: Value| -> Value {
        if let Some(b) = coins_tip_cache_bytes {
            v["coins_tip_cache_bytes"] = json!(b);
        }
        v
    };

    match chain_state.background() {
        // AssumeUTXO snapshot loaded: this chainstate serves the tip but
        // is not yet fully validated; a background chainstate validates
        // genesis→snapshot in parallel.
        Some(bg) => {
            // `assumeutxo_rejected` (satd extension) is set when background
            // validation has proven this snapshot invalid — distinct from
            // the merely-not-yet-validated state.
            chainstates.push(with_tip_cache(json!({
                "blocks": tip_height,
                "bestblockhash": tip_hash.to_string(),
                "difficulty": univalue_double(difficulty),
                "verificationprogress": univalue_double(verificationprogress),
                "coins_db_cache_bytes": coins_db_cache_bytes,
                "snapshot_blockhash": bg.snapshot_hash().to_string(),
                "validated": false,
                "assumeutxo_rejected": bg.is_rejected(),
            })));

            let bg_height = bg.tip_height();
            let bg_difficulty = chain_state
                .get_block_index(&bg.tip_hash())
                .map(|e| target_to_difficulty(e.header.bits))
                .unwrap_or(0.0);
            let bg_progress = chain_state.verification_progress(&bg.tip_hash());
            chainstates.push(with_tip_cache(json!({
                "blocks": bg_height,
                "bestblockhash": bg.tip_hash().to_string(),
                "difficulty": univalue_double(bg_difficulty),
                "verificationprogress": univalue_double(bg_progress),
                "coins_db_cache_bytes": coins_db_cache_bytes,
                "validated": true,
            })));
        }
        // No snapshot: a single, fully validated chainstate.
        None => {
            chainstates.push(with_tip_cache(json!({
                "blocks": tip_height,
                "bestblockhash": tip_hash.to_string(),
                "difficulty": univalue_double(difficulty),
                "verificationprogress": univalue_double(verificationprogress),
                "coins_db_cache_bytes": coins_db_cache_bytes,
                "validated": true,
            })));
        }
    }

    // Core prints each chainstate tip's `bits` and `target` (v29+).
    for cs in &mut chainstates {
        let entry = cs["bestblockhash"]
            .as_str()
            .and_then(|h| h.parse::<bitcoin::BlockHash>().ok())
            .and_then(|h| chain_state.get_block_index(&h));
        if let Some(entry) = entry {
            cs["bits"] = json!(bits_hex(entry.header.bits));
            cs["target"] = json!(target_hex(entry.header.bits));
        }
    }

    json!({
        "headers": chain_state.headers_tip_height().max(tip_height),
        "chainstates": chainstates,
    })
}

/// `getbestblockhash` — return the tip block hash.
pub fn get_best_block_hash(chain_state: &ChainState) -> Value {
    Value::String(chain_state.tip_hash().to_string())
}

/// `getblockcount` — return the height of the tip.
pub fn get_block_count(chain_state: &ChainState) -> Value {
    json!(chain_state.tip_height())
}

/// `getstoragefootprint` — per-column-family chainstate disk accounting.
///
/// Three numbers per family: on-disk SST bytes, an estimate of the live
/// key count, and the bytes RocksDB still owes to compaction. Their
/// quotient (`sst_bytes / estimated_keys`) is the effective
/// post-compression cost of one row, which is the number that decides
/// whether a family's key encoding is worth changing. Before this
/// existed the only way to get it was an offline `ldb` dump against a
/// stopped node.
///
/// Cheap: RocksDB properties and LSM metadata, no scans. The key count
/// is exact for memtable-resident data and approximate once compaction
/// has merged overwrites and tombstones, so a family whose rows are
/// frequently overwritten (`metadata`) will read high.
///
/// Families the running binary did not create — feature-gated indexes,
/// the backfill temp CF on a node that never backfilled — are absent
/// from the list rather than reported as zero.
pub fn get_storage_footprint(chain_state: &ChainState) -> Value {
    let keys: std::collections::BTreeMap<&str, u64> =
        chain_state.estimated_keys_by_cf().into_iter().collect();
    let pending: std::collections::BTreeMap<&str, u64> = chain_state
        .pending_compaction_bytes_by_cf()
        .into_iter()
        .collect();

    // `sst_bytes_by_cf` is the authority on which families exist: it is
    // the one built from live CF handles. The other two are joined onto
    // it so a property that failed on one family cannot drop the family.
    let mut total_sst: u64 = 0;
    let mut total_keys: u64 = 0;
    let mut total_pending: u64 = 0;
    let column_families: Vec<Value> = chain_state
        .sst_bytes_by_cf()
        .into_iter()
        .map(|(name, bytes)| {
            let estimated_keys = keys.get(name).copied().unwrap_or(0);
            let pending_compaction_bytes = pending.get(name).copied().unwrap_or(0);
            total_sst += bytes;
            total_keys += estimated_keys;
            total_pending += pending_compaction_bytes;
            let bytes_per_key = if estimated_keys > 0 {
                json!((bytes as f64 / estimated_keys as f64 * 100.0).round() / 100.0)
            } else {
                Value::Null
            };
            json!({
                "name": name,
                "sst_bytes": bytes,
                "estimated_keys": estimated_keys,
                "bytes_per_key": bytes_per_key,
                "pending_compaction_bytes": pending_compaction_bytes,
            })
        })
        .collect();

    json!({
        "column_families": column_families,
        "total_sst_bytes": total_sst,
        "total_estimated_keys": total_keys,
        "total_pending_compaction_bytes": total_pending,
    })
}

/// `getblockhash` — return the block hash at a given height.
pub fn get_block_hash(chain_state: &ChainState, height: u32) -> Result<Value, String> {
    if height > chain_state.tip_height() {
        return Err("Block height out of range".to_string());
    }
    match chain_state.get_block_hash_by_height(height) {
        Some(hash) => Ok(Value::String(hash.to_string())),
        None => Err("Block height out of range".to_string()),
    }
}

/// `getblock` — return block data at given verbosity.
/// verbosity 0: raw hex
/// verbosity 1 (default): JSON with header + txids
/// verbosity 2+: JSON with header + full per-tx detail (same shape as
///               `getrawtransaction verbose=true`, embedded under `tx`)
pub fn get_block(
    chain_state: &ChainState,
    hash_str: &str,
    verbosity: u32,
) -> Result<Value, String> {
    let hash: bitcoin::BlockHash = hash_str
        .parse()
        .map_err(|_| "Invalid block hash".to_string())?;

    let entry = chain_state
        .get_block_index(&hash)
        .ok_or("Block not found")?;

    // Map a missing block body to Core's status-dependent error message.
    let block_unavailable_msg = || -> String {
        use crate::storage::blockindex::BlockStatus;
        match entry.status {
            BlockStatus::Pruned => "Block not available (pruned data)".to_string(),
            BlockStatus::HeaderOnly => "Block not available (not fully downloaded)".to_string(),
            _ => "Block data not available".to_string(),
        }
    };

    let stored = chain_state
        .get_stored_block(&hash)
        .ok_or_else(block_unavailable_msg)?;

    if verbosity == 0 {
        // The raw block is exactly what stripping removed: its filled form
        // would hash right and carry the wrong txids, so it is never served.
        // The message is Core's for a block whose data is gone.
        if stored.is_stripped() {
            return Err("Block not available (pruned data)".to_string());
        }
        let raw = serialize(&stored.block);
        return Ok(Value::String(hex::encode(raw)));
    }

    // verbosity >= 1: JSON response. A stripped block answers from its
    // filled form, whose sizes and weight equal the original's, and from
    // the txids its strip record holds.
    let block = &stored.block;

    let confirmations = block_confirmations(chain_state, &hash, entry.height);

    // Bitcoin Core's verbosity contract (`blockToJSON`):
    //   1 → tx is an array of txid strings
    //   2 → full tx objects, each with its `fee` from the block's undo data
    //   3+ → as 2, and each input with its `prevout`, also from undo data
    // The tx objects carry no `blockhash` or `confirmations`: Core passes
    // `TxToUniv` a null block hash here (#978).
    let block_hash_str = hash.to_string();
    let tx_field: Value = if verbosity >= 2 {
        let undo = chain_state
            .read_undo(&hash)
            .map_err(|_| crate::rpc::rawtx::UNDO_UNREADABLE.to_string())?;
        let per_tx = match &undo {
            Some(u) => Some(crate::rpc::rawtx::undo_by_tx(block, u)?),
            None => None,
        };
        let txs: Vec<Value> = (0..block.txdata.len())
            .map(|i| {
                crate::rpc::rawtx::stored_tx_verbose(
                    &stored,
                    i,
                    None,
                    per_tx.as_ref().and_then(|p| p[i]),
                    verbosity >= 3,
                    chain_state.network(),
                )
            })
            .collect();
        Value::Array(txs)
    } else {
        let txids: Vec<String> = stored.txids().iter().map(|t| t.to_string()).collect();
        json!(txids)
    };

    let difficulty = target_to_difficulty(entry.header.bits);
    let chainwork_hex = hex::encode(entry.chainwork);
    let block_size = serialize(block).len();

    let prev_hash = if entry.height > 0 {
        Some(entry.header.prev_blockhash.to_string())
    } else {
        None
    };

    let next_hash = next_block_hash(chain_state, &hash, entry.height);

    let mut result = json!({
        "hash": block_hash_str,
        "confirmations": confirmations,
        "height": entry.height,
        "version": entry.header.version.to_consensus(),
        "versionHex": format!("{:08x}", entry.header.version.to_consensus()),
        "merkleroot": entry.header.merkle_root.to_string(),
        "tx": tx_field,
        "time": entry.header.time,
        "mediantime": block_median_time(chain_state, &entry),
        "nonce": entry.header.nonce,
        "bits": bits_hex(entry.header.bits),
        "target": target_hex(entry.header.bits),
        "difficulty": univalue_double(difficulty),
        "chainwork": format!("{:0>64}", chainwork_hex),
        "nTx": entry.num_tx,
        // The block without witness data: header, tx count, and each
        // transaction's base serialization.
        "strippedsize": 80
            + bitcoin::VarInt(block.txdata.len() as u64).size()
            + block.txdata.iter().map(|t| t.base_size()).sum::<usize>(),
        "size": block_size,
        "weight": block.weight().to_wu(),
    });
    // Core v31's `coinbase_tx` (`coinbaseTxToJSON`).
    if let Some(coinbase) = block.txdata.first()
        && let Some(vin0) = coinbase.input.first()
    {
        let mut cb = json!({
            "version": coinbase.version.0,
            "locktime": coinbase.lock_time.to_consensus_u32(),
            "sequence": vin0.sequence.0,
            "coinbase": hex::encode(vin0.script_sig.as_bytes()),
        });
        if let Some(reserved) = vin0.witness.iter().next() {
            cb["witness"] = json!(hex::encode(reserved));
        }
        result["coinbase_tx"] = cb;
    }

    if let Some(ph) = prev_hash {
        result["previousblockhash"] = Value::String(ph);
    }
    if let Some(nh) = next_hash {
        result["nextblockhash"] = Value::String(nh);
    }
    if let Some(record) = stored.record() {
        result["opreturn_stripped"] = opreturn_stripped_summary(record);
    }

    Ok(result)
}

/// What stripping removed from a block, for `getblock`: the transactions and
/// outputs it touched, and the payload bytes it zeroed. Each output keeps its
/// `OP_RETURN` opcode, so a script of `n` bytes lost `n - 1`.
fn opreturn_stripped_summary(record: &crate::storage::opreturn_strip::StripRecord) -> Value {
    let outputs = record.txs.iter().flat_map(|t| &t.outputs);
    json!({
        "transactions": record.txs.len(),
        "outputs": outputs.clone().count(),
        "bytes": outputs.map(|o| o.script_len.saturating_sub(1)).sum::<u64>(),
    })
}

/// `getblockheader` — return block header data.
/// verbose=false: hex-encoded 80-byte header
/// verbose=true (default): JSON
pub fn get_block_header(
    chain_state: &ChainState,
    hash_str: &str,
    verbose: bool,
) -> Result<Value, String> {
    let hash: bitcoin::BlockHash = hash_str
        .parse()
        .map_err(|_| "Invalid block hash".to_string())?;

    let entry = chain_state
        .get_block_index(&hash)
        .ok_or("Block not found")?;

    if !verbose {
        let raw = serialize(&entry.header);
        return Ok(Value::String(hex::encode(raw)));
    }

    let difficulty = target_to_difficulty(entry.header.bits);
    let chainwork_hex = hex::encode(entry.chainwork);

    let confirmations = block_confirmations(chain_state, &hash, entry.height);

    let prev_hash = if entry.height > 0 {
        Some(entry.header.prev_blockhash.to_string())
    } else {
        None
    };

    let next_hash = next_block_hash(chain_state, &hash, entry.height);

    let mut result = json!({
        "hash": hash.to_string(),
        "confirmations": confirmations,
        "height": entry.height,
        "version": entry.header.version.to_consensus(),
        "versionHex": format!("{:08x}", entry.header.version.to_consensus()),
        "merkleroot": entry.header.merkle_root.to_string(),
        "time": entry.header.time,
        "mediantime": block_median_time(chain_state, &entry),
        "nonce": entry.header.nonce,
        "bits": bits_hex(entry.header.bits),
        "target": target_hex(entry.header.bits),
        "difficulty": univalue_double(difficulty),
        "chainwork": format!("{:0>64}", chainwork_hex),
        "nTx": entry.num_tx,
    });

    if let Some(ph) = prev_hash {
        result["previousblockhash"] = Value::String(ph);
    }
    if let Some(nh) = next_hash {
        result["nextblockhash"] = Value::String(nh);
    }

    Ok(result)
}

/// `gettxout` against the chain's UTXO set alone (`include_mempool=false`).
pub fn get_tx_out(
    chain_state: &ChainState,
    txid_str: &str,
    vout: u32,
) -> Result<Value, (i32, String)> {
    get_tx_out_view(chain_state, None, txid_str, vout)
}

/// `gettxout` — query a single UTXO.
///
/// With `mempool` (Core's `include_mempool`, default true) the answer is
/// Core's `CCoinsViewMemPool` view (src/rpc/blockchain.cpp): an output a
/// pool transaction spends is `null`, and an output a pool transaction
/// creates is reported with `confirmations: 0`. Only the acting class counts,
/// as on every standard surface.
pub fn get_tx_out_view(
    chain_state: &ChainState,
    mempool: Option<&Mempool>,
    txid_str: &str,
    vout: u32,
) -> Result<Value, (i32, String)> {
    let txid: bitcoin::Txid = txid_str
        .parse()
        .map_err(|_| (-5, "Invalid txid".to_string()))?;

    let outpoint = bitcoin::OutPoint { txid, vout };

    let unit = default_unit();

    // What the reply rests on, read in one chain snapshot (see below).
    enum Found {
        Spent,
        Pool(Option<bitcoin::TxOut>),
        Chain(Option<crate::storage::coinview::Coin>),
    }

    // `bestblock` is not decoration: it names the chain state the unspent
    // verdict belongs to, and clients use `gettxout` as *the* UTXO-existence
    // probe. Reading the coin, the tip hash and the tip height independently
    // lets the reply name a block in which the coin was in fact spent -- an
    // answer no single chain state supports, which is worse than a stale one.
    //
    // Sampling the tip on both sides of the coin read is not enough on its
    // own. A connect commits its batch -- publishing the block's coins -- a
    // moment before it moves the tip, and in that window both samples return
    // the parent: the coin read is a block ahead of the height it would be
    // reported under, and the pairing check cannot see it. `coherent_read`
    // watches the mutation counter instead, which is bumped for the whole of
    // that window, so it covers both the wide case (a connect that lands
    // between the samples) and the narrow one.
    //
    // The mempool reads go inside the same snapshot, as Core reads the pool
    // and the coins under one lock (`CCoinsViewMemPool`). The pool trails the
    // chain by the time `remove_for_block` takes to run, so a pool
    // transaction counts only while every coin it rests on is still a coin
    // at this tip; otherwise the block at the tip has confirmed or conflicted
    // it, and the chain answers.
    //
    // All of it outside a reorg's settling window (`settled_read`): a spend
    // the reorg disconnected is back in the mempool only once the window
    // closes, and until then the coin it spent would read as unspent (#1455).
    let read = || {
        chain_state.coherent_read(|| {
            let (tip_hash, tip_height) = chain_state.tip_snapshot();
            if let Some(mempool) = mempool {
                use crate::mempool::pool::ActingOutpointView;
                // Core: `if (!mempool.isSpent(out)) coin = view.GetCoin(out);`,
                // and a pool transaction with this txid answers for every one
                // of its outputs. One pool read answers both.
                match mempool.acting_view_of(&outpoint) {
                    ActingOutpointView::Spent => return (tip_hash, tip_height, Found::Spent),
                    ActingOutpointView::Created { output, rests_on }
                        if rests_on.iter().all(|op| chain_state.has_coin(op)) =>
                    {
                        return (tip_hash, tip_height, Found::Pool(output));
                    }
                    ActingOutpointView::Created { .. } | ActingOutpointView::NotInPool => {}
                }
            }
            (
                tip_hash,
                tip_height,
                Found::Chain(chain_state.get_coin(&outpoint)),
            )
        })
    };
    let Some((tip_hash, tip_height, found)) = chain_state.settled_read(read).flatten() else {
        // -32603 (internal error), NOT -5: -5 is what a permanently absent
        // key returns, and a client that special-cases it would misread a
        // retryable half-second window as "no such output". Same code
        // `gettxoutsetinfo` uses for its cannot-read-consistently case.
        return Err((
            -32603,
            "chain is advancing faster than gettxout can answer consistently; retry".to_string(),
        ));
    };

    let coin = match found {
        Found::Spent | Found::Pool(None) => return Ok(Value::Null),
        Found::Pool(Some(output)) => {
            let mut response = json!({
                "bestblock": tip_hash.to_string(),
                "confirmations": 0,
                "value": format_amount(output.value.to_sat(), unit),
                "scriptPubKey": crate::rpc::rawtx::script_pubkey_json(&output.script_pubkey, chain_state.network()),
                "coinbase": false,
            });
            annotate_units(&mut response, unit);
            return Ok(response);
        }
        Found::Chain(coin) => coin,
    };

    // Bitcoin Core returns JSON `null` for a missing or spent outpoint — not an
    // error. Clients (including `bitcoincore-rpc`) use this as the
    // UTXO-existence probe; returning an error breaks the
    // `Option<GetTxOutResult>` round-trip.
    let Some(coin) = coin else {
        return Ok(Value::Null);
    };

    let value = format_amount(coin.amount, unit);
    // `saturating_sub`: `coin.height` above the tip is not reachable for a coin
    // read under the same snapshot, but the subtraction must not be the thing
    // that discovers otherwise.
    let confirmations = if tip_height >= coin.height {
        tip_height.saturating_sub(coin.height) + 1
    } else {
        0
    };

    let mut response = json!({
        "bestblock": tip_hash.to_string(),
        "confirmations": confirmations,
        "value": value,
        "scriptPubKey": crate::rpc::rawtx::script_pubkey_json(&coin.script_pubkey, chain_state.network()),
        "coinbase": coin.coinbase,
    });
    annotate_units(&mut response, unit);
    Ok(response)
}

/// `gettxoutsetinfo`'s optional arguments, as the caller supplied them
/// (`None` = omitted or `null`).
#[derive(Debug, Default, Clone)]
pub struct TxOutSetInfoArgs {
    pub hash_type: Option<String>,
    /// A height (JSON number) or a block hash (JSON string); Core declares it
    /// with `skip_type_check`, so the shape is checked here.
    pub hash_or_height: Option<Value>,
    pub use_index: Option<bool>,
}

/// Core's `RPC_INVALID_PARAMETER` for a `hash_or_height` without
/// coinstatsindex (`src/rpc/blockchain.cpp`, `gettxoutsetinfo`). satd keeps
/// no per-height UTXO stats, so any block but the tip gets it.
const SPECIFIC_HEIGHT_NEEDS_INDEX: &str = "Querying specific block heights requires coinstatsindex";

/// Core's `ParseHashOrHeight` (`src/rpc/blockchain.cpp`): a number is a
/// height on the active chain, anything else is read as a block hash.
pub(crate) fn parse_hash_or_height(
    chain_state: &ChainState,
    param: &Value,
) -> Result<BlockHash, (i32, String)> {
    if let Value::Number(n) = param {
        // `getInt<int>`: a fraction or a value outside `int` is refused.
        let height = n
            .as_i64()
            .and_then(|h| i32::try_from(h).ok())
            .ok_or((-1, "JSON integer out of range".to_string()))?;
        if height < 0 {
            return Err((-8, format!("Target block height {height} is negative")));
        }
        let tip = chain_state.tip_height();
        if height as u32 > tip {
            return Err((
                -8,
                format!("Target block height {height} after current tip {tip}"),
            ));
        }
        return chain_state
            .get_block_hash_by_height(height as u32)
            .ok_or((-5, "Block not found".to_string()));
    }
    let Value::String(s) = param else {
        // `ParseHashV` calls `get_str()`, whose type error Core answers as
        // `RPC_MISC_ERROR`.
        return Err((
            -1,
            format!(
                "JSON value of type {} is not of expected type string",
                crate::rpc::params::json_type_name(param)
            ),
        ));
    };
    let hash: BlockHash = crate::rpc::util::parse_hash_v(s, "hash_or_height")?;
    if chain_state.get_block_index(&hash).is_none() {
        return Err((-5, "Block not found".to_string()));
    }
    Ok(hash)
}

/// `gettxoutsetinfo` — return UTXO set statistics for the tip.
///
/// satd keeps no UTXO-set hash and no per-height stats, so the arguments that
/// ask for them are refused by name rather than accepted and answered with
/// the tip (#896): a `hash_or_height` naming any block but the tip, and an
/// explicit `hash_type` of `muhash` or `hash_serialized_3`. An omitted
/// `hash_type`, or `"none"`, keeps the reply plain callers have always had.
/// Errors that Core itself raises are Core's, in Core's order.
pub fn get_tx_out_set_info_with(
    chain_state: &ChainState,
    args: &TxOutSetInfoArgs,
) -> Result<Value, (i32, String)> {
    // Core's `ParseHashType` comes first.
    let hash_type = args.hash_type.as_deref();
    if let Some(t) = hash_type
        && !matches!(t, "hash_serialized_3" | "muhash" | "none")
    {
        return Err((-8, format!("'{t}' is not a valid hash_type")));
    }
    let target = match &args.hash_or_height {
        None => None,
        Some(param) => {
            let hash = parse_hash_or_height(chain_state, param)?;
            if hash != chain_state.tip_hash() {
                return Err((-8, SPECIFIC_HEIGHT_NEEDS_INDEX.to_string()));
            }
            // Core's two checks for a specific block, which hold for the tip
            // named explicitly as well.
            if hash_type == Some("hash_serialized_3") {
                return Err((
                    -8,
                    "hash_serialized_3 hash type cannot be queried for a specific block"
                        .to_string(),
                ));
            }
            if args.use_index == Some(false) {
                return Err((
                    -8,
                    "Cannot set use_index to false when querying for a specific block".to_string(),
                ));
            }
            Some(hash)
        }
    };
    if let Some(t @ ("muhash" | "hash_serialized_3")) = hash_type {
        return Err((
            -8,
            format!(
                "satd does not compute a UTXO set hash; hash_type '{t}' is not supported (use 'none')"
            ),
        ));
    }
    let response = get_tx_out_set_info(chain_state)?;
    // A block that connected after the check above makes the named block no
    // longer the tip, and the stats just read are for the new one.
    if let Some(hash) = target
        && response["bestblock"].as_str() != Some(hash.to_string().as_str())
    {
        return Err((-8, SPECIFIC_HEIGHT_NEEDS_INDEX.to_string()));
    }
    Ok(response)
}

/// `gettxoutsetinfo` with no arguments: UTXO set statistics for the tip.
pub fn get_tx_out_set_info(chain_state: &ChainState) -> Result<Value, (i32, String)> {
    // One consistent view: tip, coin count, total amount and the height
    // histogram are read under the chain's accept lock (after a cache
    // flush) so a block connecting mid-call cannot pair a stale tip with
    // fresh totals (#556).
    let info = chain_state
        .utxo_set_info()
        .map_err(|e| (-32603, format!("Unable to read UTXO set: {e}")))?;
    let unit = default_unit();
    let total = format_amount(info.total_amount_sat, unit);

    // Eight age buckets: <1h (6 blocks), <1d (144), <1w (1008), <1mo (4320),
    // <6mo (25920), <1y (51840), <3y (155520), 3y+. The four youngest come
    // from the exact per-height window when the store has one; see
    // `height_hist_to_age_buckets`.
    let (age_buckets, exact) =
        height_hist_to_age_buckets(&info.height_hist, info.height, info.recent.as_ref());

    let mut response = json!({
        "height": info.height,
        "bestblock": info.best_block.to_string(),
        "txouts": info.txouts,
        "bogosize": info.txouts * 50,
        "total_amount": total,
        "hash_serialized_3": "",
        "utxo_age_distribution": {
            "labels": ["<1h", "<1d", "<1w", "<1mo", "<6mo", "<1y", "<3y", "3y+"],
            "counts": age_buckets,
            "exact": exact,
        },
    });
    annotate_units(&mut response, unit);
    Ok(response)
}

/// Upper age edge, in blocks, of every age bucket but the open-ended last.
const AGE_BUCKET_EDGES: [u32; 7] = [6, 144, 1008, 4320, 25920, 51840, 155520];

/// The age bucket a coin `age` blocks old falls in.
fn age_bucket(age: u32) -> usize {
    AGE_BUCKET_EDGES
        .iter()
        .position(|&edge| age < edge)
        .unwrap_or(AGE_BUCKET_EDGES.len())
}

/// How many heights in `lo..=hi` fall in age bucket `bucket` at `tip`.
fn heights_in_age_bucket(lo: u32, hi: u32, tip: u32, bucket: usize) -> u64 {
    // Bucket `b` holds ages `[min_age, max_age)`, i.e. heights
    // `(tip - max_age, tip - min_age]`. Signed so neither end underflows.
    let min_age = if bucket == 0 {
        0
    } else {
        i64::from(AGE_BUCKET_EDGES[bucket - 1])
    };
    let top = i64::from(tip) - min_age;
    let bottom = match AGE_BUCKET_EDGES.get(bucket) {
        Some(&max_age) => i64::from(tip) - i64::from(max_age) + 1,
        None => i64::MIN,
    };
    let from = bottom.max(i64::from(lo));
    let to = top.min(i64::from(hi));
    if from > to { 0 } else { (to - from + 1) as u64 }
}

/// Add `count` coins spread evenly over heights `lo..=hi` to `buckets`.
/// Integer shares, with the remainder going to the youngest heights, so the
/// buckets gain exactly `count`.
fn spread_over_heights(buckets: &mut [u64; 8], count: u64, lo: u32, hi: u32, tip: u32) {
    let span = u64::from(hi - lo) + 1;
    let share = count / span;
    let extra = count % span;
    // `extra < span`, so the youngest `extra` heights start at or above `lo`.
    let extra_lo = (u64::from(hi) + 1 - extra) as u32;
    for (bucket, total) in buckets.iter_mut().enumerate() {
        *total += share * heights_in_age_bucket(lo, hi, tip, bucket);
        if extra > 0 {
            *total += heights_in_age_bucket(extra_lo, hi, tip, bucket);
        }
    }
}

/// Convert the UTXO creation-height counts into the eight
/// `utxo_age_distribution` buckets at `tip_height`. Returns the buckets and
/// whether the four youngest are exact.
///
/// `hist` counts coins per 1000-block chunk. `recent`, when the store has a
/// live window, counts them per height for the most recent heights. Every
/// height from the window's `base` up to the tip takes its exact count. Each
/// chunk's remaining coins (its count less the exact heights inside it) are
/// spread evenly over the chunk's other heights up to the tip, so the older
/// buckets are estimates to within one chunk at their edges. Without a
/// window every chunk is spread that way, and the youngest buckets are
/// estimates too.
///
/// The counts sum to the histogram's total, which is `txouts`, as long as
/// the window and the histogram agree. `exact` is true only when the window
/// covers the whole `<1mo` range: after a reorg deeper than the window's
/// margin the oldest recent heights fall back to the estimate until the
/// chain regrows past its old tip.
fn height_hist_to_age_buckets(
    hist: &[u64],
    tip_height: u32,
    recent: Option<&RecentHeightWindow>,
) -> ([u64; 8], bool) {
    let mut buckets = [0u64; 8];
    // Heights `exact_from..=tip_height` take exact counts from the window.
    let exact_from = recent.map(|w| w.base).filter(|&base| base <= tip_height);
    if let (Some(window), Some(from)) = (recent, exact_from) {
        for height in from..=tip_height {
            buckets[age_bucket(tip_height - height)] += window.count_at(height).unwrap_or(0);
        }
    }

    for (chunk, &count) in hist.iter().enumerate() {
        if count == 0 {
            continue;
        }
        let Ok(lo) = u32::try_from(chunk as u64 * 1000) else {
            break;
        };
        if lo > tip_height {
            // Coins above the tip: residue a consistent chainstate never
            // has. Count them as the youngest so the total still adds up.
            buckets[0] += count;
            continue;
        }
        let hi = lo.saturating_add(999).min(tip_height);
        let (Some(window), Some(from)) = (recent, exact_from) else {
            spread_over_heights(&mut buckets, count, lo, hi, tip_height);
            continue;
        };
        let exact_in_chunk: u64 = (from.max(lo)..=hi)
            .map(|height| window.count_at(height).unwrap_or(0))
            .sum();
        let remainder = count.checked_sub(exact_in_chunk).unwrap_or_else(|| {
            tracing::debug!(
                chunk,
                count,
                exact_in_chunk,
                "utxo age buckets: the recent window counts more coins than the \
                 height histogram for this chunk"
            );
            0
        });
        if remainder == 0 {
            continue;
        }
        if from > lo {
            // Heights `lo..from` are the chunk's heights the window lacks.
            spread_over_heights(&mut buckets, remainder, lo, (from - 1).min(hi), tip_height);
        } else {
            // The window covers the whole chunk, yet the histogram counts
            // more: drift. Keep the total by spreading it over the chunk.
            tracing::debug!(
                chunk,
                remainder,
                "utxo age buckets: the height histogram counts coins the recent \
                 window does not"
            );
            spread_over_heights(&mut buckets, remainder, lo, hi, tip_height);
        }
    }

    let exact = recent.is_some_and(|w| w.covers_recent_range(tip_height));
    (buckets, exact)
}

/// `getdifficulty` — return current proof-of-work difficulty.
pub fn get_difficulty(chain_state: &ChainState) -> Value {
    let tip_hash = chain_state.tip_hash();
    if let Some(entry) = chain_state.get_block_index(&tip_hash) {
        univalue_double(target_to_difficulty(entry.header.bits))
    } else {
        univalue_double(0.0)
    }
}

/// Core's `getblockstats` error for undo data it cannot read
/// (`GetUndoChecked`, `src/rpc/blockchain.cpp`), `RPC_MISC_ERROR`.
pub const UNDO_READ_FAILED: &str = "Can't read undo data from disk";

/// The JSON-RPC error code for a `getblockstats` error message: Core's
/// `RPC_MISC_ERROR` (-1) for unreadable undo data, else
/// `RPC_INVALID_ADDRESS_OR_KEY` (-5).
pub fn get_block_stats_error_code(message: &str) -> i32 {
    if message == UNDO_READ_FAILED { -1 } else { -5 }
}

/// `getblockstats` — return per-block statistics.
pub fn get_block_stats(chain_state: &ChainState, hash_or_height: &str) -> Result<Value, String> {
    // Parse as height or hash
    let hash = if let Ok(height) = hash_or_height.parse::<u32>() {
        chain_state
            .get_block_hash_by_height(height)
            .ok_or("Block height out of range")?
    } else {
        hash_or_height
            .parse()
            .map_err(|_| "Invalid block hash or height".to_string())?
    };

    let entry = chain_state
        .get_block_index(&hash)
        .ok_or("Block not found")?;
    // A stripped block's filled form has the original's sizes, weights and
    // output values, and its fees come from undo data, so every statistic
    // is the same as before the strip.
    let block = chain_state
        .get_stored_block(&hash)
        .ok_or("Block data not available")?
        .block;

    let num_txs = block.txdata.len();

    // Prevouts come from the block's **undo** data, not the live UTXO set.
    // Connecting a block removes exactly the coins its inputs spend, so a
    // `get_coin` lookup for a block that is already connected misses every
    // time — which made every fee field here structurally zero for any block
    // the node had connected, i.e. all of them. The filter and silent-payment
    // index runners read prevouts from undo data for precisely this reason.
    //
    // An undo row that disagrees with the block, or that is there but does
    // not decode, is corruption rather than a missing prevout, and no fee
    // figure from the block can be trusted, so the call is refused by name
    // rather than answered with misattributed numbers. (`get_undo` answers
    // `None` for an unreadable row, which would send it to the live set
    // below and report every fee as zero.) With no undo row (a block that
    // never connected) the live set is the only source, and it is correct
    // for exactly that case: the coins are still there.
    //
    // The same coins give the size of every spent output, which
    // `utxo_size_inc` and `utxo_size_inc_actual` subtract. Without an undo
    // row only the prevouts still in the live set are subtracted.
    let undo = chain_state
        .read_undo(&hash)
        .map_err(|_| UNDO_READ_FAILED.to_string())?;
    let (profile, spent_size) = match undo {
        Some(undo) => {
            let profile = BlockFeeProfile::from_undo(&block, &undo).map_err(|e| {
                format!("undo data for block {hash} is inconsistent with the block ({e}); fee statistics unavailable")
            })?;
            let spent: i64 = undo
                .spent_coins
                .iter()
                .map(|c| utxo_size(&c.script_pubkey))
                .sum();
            (profile, spent)
        }
        None => {
            let profile = BlockFeeProfile::from_lookup(&block, |prevout| {
                chain_state.get_coin(prevout).map(|coin| coin.amount)
            });
            let spent: i64 = block
                .txdata
                .iter()
                .filter(|tx| !tx.is_coinbase())
                .flat_map(|tx| tx.input.iter())
                .filter_map(|txin| chain_state.get_coin(&txin.previous_output))
                .map(|coin| utxo_size(&coin.script_pubkey))
                .sum();
            (profile, spent)
        }
    };

    // Every size, weight and feerate statistic is over the non-coinbase
    // transactions, as in Core (`getblockstats`, v32.1
    // `src/rpc/blockchain.cpp:2133-2161`): the loop `continue`s past the
    // coinbase before it adds anything to `total_size`, `total_weight`,
    // `mintxsize` or `maxtxsize`. satd used the whole serialized block,
    // header and coinbase included, so a coinbase-only block reported a
    // non-zero size and weight.
    let mut total_out: u64 = 0;
    let mut segwit_txs = 0u64;
    let mut utxo_increase: i64 = 0;
    let mut sw_total_size: usize = 0;
    let mut sw_total_weight: u64 = 0;
    let mut total_size: u64 = 0;
    let mut total_weight: u64 = 0;
    let mut min_tx_size = u64::MAX;
    let mut max_tx_size = 0u64;
    // Core's `mediantxsize` is the truncated median of the non-coinbase
    // transactions' total sizes (`CalculateTruncatedMedian(txsize_array)`).
    let mut tx_sizes: Vec<u64> = Vec::with_capacity(num_txs.saturating_sub(1));
    // Core's `utxo_size_inc` counts every output; the `_actual` pair leaves
    // out the outputs that never enter the UTXO set: unspendable ones, and
    // the whole coinbase of the genesis block and of the two BIP30 repeats
    // (v32.1 `src/rpc/blockchain.cpp:2115-2129`).
    let mut utxo_size_inc: i64 = 0;
    let mut utxo_size_inc_actual: i64 = 0;
    let mut utxos_actual: i64 = 0;
    let mut inputs: i64 = 0;
    let coinbase_not_in_set = entry.height == 0
        || crate::chain::connect::bip30_exempt(chain_state.chain, entry.height, &hash);

    for tx in &block.txdata {
        utxo_increase += tx.output.len() as i64;
        for out in &tx.output {
            let size = utxo_size(&out.script_pubkey);
            utxo_size_inc += size;
            if (coinbase_not_in_set && tx.is_coinbase())
                || crate::chain::connect::is_unspendable(&out.script_pubkey)
            {
                continue;
            }
            utxos_actual += 1;
            utxo_size_inc_actual += size;
        }

        if tx.is_coinbase() {
            continue;
        }

        // Core leaves the coinbase out of `total_out` ("excluding coinbase
        // and thus reward", v32.1 `:2133-2138`).
        total_out += tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
        utxo_increase -= tx.input.len() as i64;
        inputs += tx.input.len() as i64;
        let tx_size = serialize(tx).len();
        let tx_weight = tx.weight().to_wu();
        tx_sizes.push(tx_size as u64);
        total_size += tx_size as u64;
        total_weight += tx_weight;
        min_tx_size = min_tx_size.min(tx_size as u64);
        max_tx_size = max_tx_size.max(tx_size as u64);

        if tx.input.iter().any(|i| !i.witness.is_empty()) {
            segwit_txs += 1;
            // Core reports the size and weight the segwit transactions
            // contribute, not just how many there are. These were hardcoded to
            // zero, which read as "this block has no segwit data" beside a
            // non-zero `swtxs`.
            sw_total_size += tx_size;
            sw_total_weight += tx_weight;
        }
    }

    // Feerates are Core's unit, sat/vB, each `fee * 4 / weight` truncated
    // (v32.1 `src/rpc/blockchain.cpp:2186`). satd reported sat/kvB under
    // Core's field names, a thousand times Core's number.
    let mut total_fee: u64 = 0;
    let mut min_fee = u64::MAX;
    let mut max_fee = 0u64;
    let mut min_fee_rate = u64::MAX;
    let mut max_fee_rate = 0u64;
    let mut fees: Vec<u64> = Vec::with_capacity(profile.txs.len());
    for t in &profile.txs {
        total_fee += t.fee;
        fees.push(t.fee);
        min_fee = min_fee.min(t.fee);
        max_fee = max_fee.max(t.fee);
        let rate = sat_per_vb_core(t.fee, t.weight);
        min_fee_rate = min_fee_rate.min(rate);
        max_fee_rate = max_fee_rate.max(rate);
    }

    if min_fee == u64::MAX {
        min_fee = 0;
    }
    if min_fee_rate == u64::MAX {
        min_fee_rate = 0;
    }
    if min_tx_size == u64::MAX {
        min_tx_size = 0;
    }

    let non_coinbase = num_txs.saturating_sub(1) as u64;
    let avg_fee = if non_coinbase > 0 {
        total_fee / non_coinbase
    } else {
        0
    };
    // Core: `totalfee * 4 / total_weight`, over the non-coinbase weight
    // (v32.1 `src/rpc/blockchain.cpp:2205`).
    let avg_fee_rate = sat_per_vb_core(total_fee, total_weight);
    // Core: `total_size / (vtx.size() - 1)` (v32.1 `:2206`).
    let avg_tx_size = if non_coinbase > 0 {
        total_size / non_coinbase
    } else {
        0
    };

    // A real median, not the mean wearing its name. With fees now actually
    // computed the two differ sharply on any block with a fee outlier, which is
    // most of them. Core averages the two middle elements of an even count.
    let median_fee = truncated_median(&mut fees);
    let median_tx_size = truncated_median(&mut tx_sizes);
    let feerate_percentiles = profile.feerate_percentiles();

    let subsidy = crate::chain::connect::block_subsidy(chain_state.chain, entry.height);

    Ok(json!({
        "avgfee": avg_fee,
        "avgfeerate": avg_fee_rate,
        "avgtxsize": avg_tx_size,
        "blockhash": hash.to_string(),
        "feerate_percentiles": feerate_percentiles,
        "height": entry.height,
        "ins": block.txdata.iter().skip(1).map(|tx| tx.input.len()).sum::<usize>(),
        "maxfee": max_fee,
        "maxfeerate": max_fee_rate,
        "maxtxsize": max_tx_size,
        "medianfee": median_fee,
        "mediantime": block_median_time(chain_state, &entry),
        "mediantxsize": median_tx_size,
        "minfee": min_fee,
        "minfeerate": min_fee_rate,
        "mintxsize": min_tx_size,
        "outs": block.txdata.iter().map(|tx| tx.output.len()).sum::<usize>(),
        "subsidy": subsidy,
        "swtotal_size": sw_total_size,
        "swtotal_weight": sw_total_weight,
        "swtxs": segwit_txs,
        "time": entry.header.time,
        "total_out": total_out,
        "total_size": total_size,
        "total_weight": total_weight,
        "totalfee": total_fee,
        "txs": num_txs,
        "utxo_increase": utxo_increase,
        "utxo_size_inc": utxo_size_inc - spent_size,
        "utxo_increase_actual": utxos_actual - inputs,
        "utxo_size_inc_actual": utxo_size_inc_actual - spent_size,
    }))
}

/// Core's `PER_UTXO_OVERHEAD` (v32.1 `src/rpc/blockchain.cpp:1990`):
/// `sizeof(COutPoint) + sizeof(uint32_t)`, the outpoint plus the packed
/// height and coinbase flag.
const PER_UTXO_OVERHEAD: i64 = 36 + 4;

/// What one output adds to `utxo_size_inc`: Core's
/// `GetSerializeSize(out) + PER_UTXO_OVERHEAD`, the serialized `CTxOut`
/// (8-byte value, compact-size length, script) plus the overhead.
fn utxo_size(script_pubkey: &bitcoin::Script) -> i64 {
    let len = script_pubkey.len();
    (8 + bitcoin::consensus::encode::VarInt(len as u64).size() + len) as i64 + PER_UTXO_OVERHEAD
}

/// `getchaintips` — return info for every chain tip known to the block index.
///
/// A "tip" is any block whose hash does not appear as the `prev_blockhash` of
/// any other indexed block, plus the active tip (which Core reports
/// unconditionally, even when a header-only descendant technically takes it
/// out of the leaf set). Sorted by height descending, then by hash, matching
/// Core's `CompareBlocksByHeight` with a deterministic tie-break in place of
/// its pointer order.
///
/// The leaf set is maintained incrementally by `ChainState`; this used to
/// derive it by walking the entire block index on every call, which on a
/// mainnet node is a million-row scan to answer a question whose answer has a
/// handful of rows in it.
pub fn get_chain_tips(chain_state: &ChainState) -> Value {
    use crate::storage::blockindex::BlockStatus;

    let (active_tip_hash, _active_tip_height) = chain_state.tip_snapshot();

    let mut tips: Vec<(
        bitcoin::BlockHash,
        crate::storage::blockindex::BlockIndexEntry,
    )> = chain_state
        .chain_tip_hashes()
        .into_iter()
        .filter_map(|h| chain_state.get_block_index(&h).map(|e| (h, e)))
        .collect();

    // Height descending, then hash — Core sorts by height and breaks ties on
    // the block-index pointer, which is arbitrary but stable within a process.
    // Hash is equally Core-compatible (Core promises no order beyond height)
    // and stable across calls and restarts, so two `getchaintips` calls on an
    // unchanged chain cannot disagree.
    tips.sort_by(|(h_a, e_a), (h_b, e_b)| e_b.height.cmp(&e_a.height).then(h_a.cmp(h_b)));

    let result: Vec<Value> = tips
        .iter()
        .map(|(hash, entry)| {
            if *hash == active_tip_hash {
                return json!({
                    "height": entry.height,
                    "hash": hash.to_string(),
                    "branchlen": 0,
                    "status": "active",
                });
            }

            // Walk back from this tip until we hit a block on the active
            // chain. That gives the fork point and therefore the branch
            // length, and on the way it collects the two facts the status
            // depends on. The walk is bounded by the branch length, not by
            // the size of the index.
            let mut cursor = *hash;
            let mut branch_len: u32 = 0;
            let mut any_invalid = false;
            let mut all_have_data = true;
            let on_active = loop {
                let Some(e) = chain_state.get_block_index(&cursor) else {
                    // The branch runs off the end of what the index holds, so
                    // it cannot be connected: Core's `HaveNumChainTxs()` is
                    // false for exactly this.
                    all_have_data = false;
                    break false;
                };
                if chain_state.active_chain_hash_at_height(e.height) == Some(cursor) {
                    // `cursor` is on the active chain — the fork point. Its
                    // own status belongs to the active chain, not the branch.
                    break true;
                }
                if e.status == BlockStatus::Invalid {
                    any_invalid = true;
                }
                if e.status == BlockStatus::HeaderOnly {
                    all_have_data = false;
                }
                branch_len += 1;
                cursor = e.header.prev_blockhash;
            };

            // Core (`rpc/blockchain.cpp`) keys the status on how far
            // validation got, not on whether the branch reaches the active
            // chain:
            //
            // - `BLOCK_FAILED_VALID` anywhere → `invalid`
            // - `!HaveNumChainTxs()` (data missing on the block or an
            //   ancestor) → `headers-only`
            // - `IsValid(BLOCK_VALID_SCRIPTS)` → `valid-fork`
            // - `IsValid(BLOCK_VALID_TREE)` → `valid-headers`
            //
            // satd reported `valid-fork` for a branch whose blocks were only
            // *stored*, never validated, whenever the fork point was on the
            // active chain. Stored-but-unvalidated is Core's `valid-headers`:
            // the difference is exactly whether the node has run the scripts.
            let status = if any_invalid {
                "invalid"
            } else if !all_have_data || !on_active {
                "headers-only"
            } else {
                match entry.status {
                    // Validated, then pruned: still a validated fork.
                    BlockStatus::Valid | BlockStatus::Pruned => "valid-fork",
                    BlockStatus::DataStored => "valid-headers",
                    BlockStatus::HeaderOnly => "headers-only",
                    BlockStatus::Invalid => "invalid",
                }
            };

            json!({
                "height": entry.height,
                "hash": hash.to_string(),
                "branchlen": branch_len,
                "status": status,
            })
        })
        .collect();

    json!(result)
}

/// `getchaintxstats` — return tx rate statistics over a window.
///
/// `final_blockhash` is Bitcoin Core's optional second argument: the block
/// that *ends* the window (default = chain tip). `txcount` is the cumulative
/// chain-wide transaction total through that block. When a cumulative count is
/// not yet recorded (e.g. a pre-snapshot block on an AssumeUTXO node whose
/// background validation hasn't reached it) the dependent fields are omitted
/// exactly as Core does: `txcount` (final block uncounted), `window_tx_count`
/// (either endpoint uncounted), and `txrate` (no `window_tx_count`).
/// Core's `getchaintxstats` refusal of an explicit window that is negative
/// or reaches the final block's height (`RPC_INVALID_PARAMETER`).
pub const INVALID_BLOCK_COUNT: &str =
    "Invalid block count: should be between 0 and the block's height - 1";

/// Core's default `getchaintxstats` window, one month of blocks:
/// `30 * 24 * 60 * 60 / nPowTargetSpacing` (src/rpc/blockchain.cpp,
/// getchaintxstats). Every network satd serves has a 600 s target spacing,
/// so this is 4320.
pub const DEFAULT_CHAIN_TX_STATS_WINDOW: u32 = 30 * 24 * 60 * 60 / 600;

pub fn get_chain_tx_stats(
    chain_state: &ChainState,
    nblocks: Option<i32>,
    final_blockhash: Option<bitcoin::BlockHash>,
) -> Result<Value, String> {
    // Resolve the window's final block (default = tip).
    let (final_hash, final_entry) = match final_blockhash {
        Some(hash) => {
            let entry = chain_state
                .get_block_index(&hash)
                .ok_or("Block not found")?;
            // Active-chain membership, Core's `chain.Contains(pindex)`.
            // `active_chain_contains` answers yes from the height index and
            // only walks the chain before answering no, so a caller naming an
            // old block does not cost one index read per block of depth, and a
            // stale index row cannot reject a block that is in the chain.
            if !chain_state.active_chain_contains(&hash, entry.height) {
                return Err("Block is not in main chain".to_string());
            }
            (hash, entry)
        }
        None => {
            let hash = chain_state.tip_hash();
            let entry = chain_state.get_block_index(&hash).ok_or("Tip not found")?;
            (hash, entry)
        }
    };
    let final_height = final_entry.height;

    // Core refuses an explicit count below 0, or above 0 and at least the
    // final block's height, rather than clamping it. An explicit 0 is
    // accepted. The default is one month of blocks, clamped to the final
    // block's height - 1 (`std::max(0, std::min(blockcount, nHeight - 1))`).
    let window = match nblocks {
        Some(n) if n < 0 || (n > 0 && n as u32 >= final_height) => {
            return Err(INVALID_BLOCK_COUNT.to_string());
        }
        Some(n) => n as u32,
        None => DEFAULT_CHAIN_TX_STATS_WINDOW.min(final_height.saturating_sub(1)),
    };
    let final_cum = chain_state.cumulative_tx_count(&final_hash);

    let mut obj = serde_json::Map::new();
    obj.insert("time".to_string(), json!(final_entry.header.time));
    if let Some(txcount) = final_cum {
        obj.insert("txcount".to_string(), json!(txcount));
    }
    obj.insert(
        "window_final_block_hash".to_string(),
        json!(final_hash.to_string()),
    );
    obj.insert("window_final_block_height".to_string(), json!(final_height));
    obj.insert("window_block_count".to_string(), json!(window));
    // Core emits the window fields only when `blockcount > 0`.
    if window == 0 {
        return Ok(Value::Object(obj));
    }
    let start_height = final_height - window;

    // Collect everything the window needs by walking back from the final block
    // (verified active above, or the tip) via `prev_blockhash`: the start block
    // hash and the per-height timestamps for both median-time-past windows. All
    // ancestors of an active block are themselves active, so this is immune to
    // height-index pollution — unlike `get_block_hash_by_height` /
    // `get_median_time_past`, which read that index. We descend to the lowest
    // height either MTP window touches.
    // Only the eleven heights under each endpoint are kept: the default window
    // walks a month of blocks.
    let mtp_lowest = start_height.saturating_sub(10);
    let in_mtp_window =
        |hh: u32| hh + 10 >= final_height || (hh <= start_height && hh + 10 >= start_height);
    let mut ts_by_height: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    ts_by_height.insert(final_height, final_entry.header.time);
    let mut start_hash: Option<bitcoin::BlockHash> = None;
    let mut cur = final_entry.header.prev_blockhash;
    let mut h = final_height;
    while h > mtp_lowest {
        h -= 1;
        let entry = chain_state
            .get_block_index(&cur)
            .ok_or("Block index entry missing while walking the active chain")?;
        if in_mtp_window(h) {
            ts_by_height.insert(h, entry.header.time);
        }
        if h == start_height {
            start_hash = Some(cur);
        }
        cur = entry.header.prev_blockhash;
    }
    let start_hash = start_hash.ok_or("Start block not found")?;

    // Core measures the window interval between the two endpoint blocks'
    // median-time-past values (BIP113 MTP, including the block itself), not raw
    // header timestamps. MTP of a block at height H is the median of timestamps
    // over heights [H-10, H] (clamped at genesis), matching the semantics of
    // `get_median_time_past(H + 1)`. MTP is monotonic non-decreasing, so the
    // final block's value is never below the start's.
    let mtp_of = |height: u32| -> u32 {
        let mut times: Vec<u32> = (height.saturating_sub(10)..=height)
            .filter_map(|hh| ts_by_height.get(&hh).copied())
            .collect();
        times.sort_unstable();
        times[times.len() / 2]
    };
    let time_diff = mtp_of(final_height).saturating_sub(mtp_of(start_height));

    // Cumulative tx counts at the window endpoints. Either may be absent on an
    // AssumeUTXO node whose background validation hasn't reached that block.
    // Core gates each field on availability (src/rpc/blockchain.cpp,
    // getchaintxstats):
    //   * `txcount`         — omitted unless the final block's cumulative is known.
    //   * `window_tx_count` — the difference of the two cumulatives; omitted
    //                         unless BOTH endpoints are known.
    //   * `txrate`          — omitted unless `window_tx_count` is present and the
    //                         interval (MTP difference, computed above) is positive.
    // `window_interval` is always emitted here (window > 0).
    let start_cum = chain_state.cumulative_tx_count(&start_hash);
    obj.insert("window_interval".to_string(), json!(time_diff));
    if let (Some(fc), Some(sc)) = (final_cum, start_cum) {
        let window_tx_count = fc.saturating_sub(sc);
        obj.insert("window_tx_count".to_string(), json!(window_tx_count));
        if time_diff > 0 {
            obj.insert(
                "txrate".to_string(),
                json!(window_tx_count as f64 / time_diff as f64),
            );
        }
    }
    Ok(Value::Object(obj))
}

/// `getmempoolancestors` — return in-mempool ancestors of a transaction.
pub fn get_mempool_ancestors(
    mempool: &Mempool,
    txid_str: &str,
    verbose: bool,
) -> Result<Value, String> {
    let txid: bitcoin::Txid = txid_str.parse().map_err(|_| "Invalid txid".to_string())?;

    let ancestors = mempool
        .get_ancestors(&txid)
        .ok_or("Transaction not in mempool")?;

    if verbose {
        let mut result = serde_json::Map::new();
        let mut chunks = crate::mempool::pool::ChunkCache::default();
        for anc_txid in &ancestors {
            if let Some(entry_json) = mempool.get_entry_verbose_cached(anc_txid, &mut chunks) {
                result.insert(anc_txid.to_string(), entry_json);
            }
        }
        Ok(Value::Object(result))
    } else {
        let txids: Vec<String> = ancestors.iter().map(|t| t.to_string()).collect();
        Ok(json!(txids))
    }
}

/// `getmempooldescendants` — return in-mempool descendants of a transaction.
pub fn get_mempool_descendants(
    mempool: &Mempool,
    txid_str: &str,
    verbose: bool,
) -> Result<Value, String> {
    let txid: bitcoin::Txid = txid_str.parse().map_err(|_| "Invalid txid".to_string())?;

    let descendants = mempool
        .get_descendants(&txid)
        .ok_or("Transaction not in mempool")?;

    if verbose {
        let mut result = serde_json::Map::new();
        let mut chunks = crate::mempool::pool::ChunkCache::default();
        for desc_txid in &descendants {
            if let Some(entry_json) = mempool.get_entry_verbose_cached(desc_txid, &mut chunks) {
                result.insert(desc_txid.to_string(), entry_json);
            }
        }
        Ok(Value::Object(result))
    } else {
        let txids: Vec<String> = descendants.iter().map(|t| t.to_string()).collect();
        Ok(json!(txids))
    }
}

/// `getmempoolcluster <txid>` — Core's (`clusterToJSON`,
/// src/rpc/mempool.cpp): the cluster's sigop-adjusted weight, its
/// transaction count, and its chunks in linearization order, each with its
/// modified fee (signed), weight and txids.
pub fn get_mempool_cluster(mempool: &Mempool, txid_str: &str) -> Result<Value, (i32, String)> {
    let txid: bitcoin::Txid = crate::rpc::util::parse_hash_v(txid_str, "txid")?;
    let chunks = mempool
        .mempool_cluster(&txid)
        .ok_or_else(|| (-5, "Transaction not in mempool".to_string()))?;
    let unit = crate::rpc::amounts::default_unit();
    let weight: i64 = chunks.iter().map(|(_, ff)| ff.size).sum();
    let count: usize = chunks.iter().map(|(txs, _)| txs.len()).sum();
    let chunks: Vec<Value> = chunks
        .into_iter()
        .map(|(txs, ff)| {
            json!({
                "chunkfee": crate::rpc::amounts::format_signed_amount(ff.fee, unit),
                "chunkweight": ff.size,
                "txs": txs.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut out = json!({ "clusterweight": weight, "txcount": count, "chunks": chunks });
    crate::rpc::amounts::annotate_units(&mut out, unit);
    Ok(out)
}

/// `getmempoolfeeratediagram` — Core's hidden RPC: the cumulative
/// sigop-adjusted `weight` and modified `fee` after each chunk of the
/// mempool in mining order, from `{weight: 0, fee: 0}`.
pub fn get_mempool_feerate_diagram(mempool: &Mempool) -> Value {
    let unit = crate::rpc::amounts::default_unit();
    let points: Vec<Value> = mempool
        .feerate_diagram()
        .into_iter()
        .map(|ff| json!({ "weight": ff.size, "fee": crate::rpc::amounts::format_signed_amount(ff.fee, unit) }))
        .collect();
    let mut out = Value::Array(points);
    crate::rpc::amounts::annotate_units(&mut out, unit);
    out
}

/// `getmempoolentry` — return detailed info about a single mempool transaction.
pub fn get_mempool_entry(mempool: &Mempool, txid_str: &str) -> Result<Value, String> {
    let txid: bitcoin::Txid = txid_str.parse().map_err(|_| "Invalid txid".to_string())?;

    mempool
        .get_entry_verbose(&txid)
        .ok_or_else(|| "Transaction not in mempool".to_string())
}

/// `getmempoolentry` bulk variant — return a `{ "<txid>": entry_or_null }`
/// map for each requested txid. Missing entries surface as JSON `null`
/// instead of erroring so callers can batch-query and check per-tx.
/// Invalid txid strings produce a `null` entry keyed by the raw input.
pub fn get_mempool_entries_bulk(mempool: &Mempool, txid_strs: &[String]) -> Value {
    let mut out = serde_json::Map::with_capacity(txid_strs.len());
    let mut chunks = crate::mempool::pool::ChunkCache::default();
    for s in txid_strs {
        let entry = match s.parse::<bitcoin::Txid>() {
            Ok(txid) => mempool
                .get_entry_verbose_cached(&txid, &mut chunks)
                .unwrap_or(Value::Null),
            Err(_) => Value::Null,
        };
        out.insert(s.clone(), entry);
    }
    Value::Object(out)
}

/// `preciousblock` — treat a block as preferable to every equal-work tip.
///
/// Core returns `null` on success and reports a bad hash as `-5 Block not
/// found`; a block with less work than the active tip is a no-op success, not
/// an error. See [`crate::chain::state::ChainState::precious_block`].
pub fn precious_block(
    chain_state: &crate::chain::state::ChainState,
    hash_str: &str,
) -> Result<Value, (i32, String)> {
    let hash: bitcoin::BlockHash = hash_str
        .parse()
        .map_err(|_| (-8, "blockhash must be hexadecimal string".to_string()))?;
    chain_state
        .precious_block(hash)
        .map_err(map_invalidate_err)?;
    Ok(Value::Null)
}

/// Map a chain-level invalidate/reconsider error to an `(rpc_code, message)`
/// pair, mirroring Bitcoin Core's error surface.
fn map_invalidate_err(e: crate::chain::state::ChainError) -> (i32, String) {
    use crate::chain::state::ChainError;
    match e {
        // RPC_INVALID_ADDRESS_OR_KEY
        ChainError::BlockNotFound => (-5, "Block not found".to_string()),
        // RPC_INVALID_PARAMETER
        ChainError::InvalidArgument(m) => (-8, m),
        // RPC_DATABASE_ERROR / misc
        other => (-1, other.to_string()),
    }
}

/// Core's `MIN_BLOCKS_TO_KEEP` (`validation.h`): the tail no prune touches,
/// so a peer that just fell behind can still be served the recent chain.
pub const MIN_BLOCKS_TO_KEEP: u32 = 288;

/// Core's `TIMESTAMP_WINDOW` (`chain.h`): the two-hour buffer
/// `pruneblockchain` subtracts from a timestamp argument, so blocks that
/// carried an old timestamp are still included.
const TIMESTAMP_WINDOW: i64 = 2 * 60 * 60;

/// Core's `PruneAfterHeight` (`kernel/chainparams.cpp`): the chain must be at
/// least this tall before `pruneblockchain` will do anything.
fn prune_after_height(chain: Chain) -> u32 {
    match chain {
        Chain::Main => 100_000,
        // Testnet5: Core #35861's `nPruneAfterHeight`.
        Chain::Testnet3 | Chain::Testnet4 | Chain::Testnet5 | Chain::Signet | Chain::Regtest => {
            1_000
        }
    }
}

/// Core's `CChain::FindEarliestAtLeast`: the lowest active-chain block whose
/// `nTimeMax` is at least `time`.
///
/// `nTimeMax` is a running maximum over the chain, so the block it finds is
/// exactly the lowest one whose *own* header time reaches `time`. satd does
/// not store that running maximum, so this binary-searches the header times
/// — near enough to monotone to land within a block or two — and then walks
/// back to catch an inversion. A block's time must beat the median of the
/// previous eleven, so an inversion spans a handful of blocks at most; the
/// walk covers two retarget periods, which is far past that.
fn find_earliest_at_least(chain_state: &ChainState, time: i64) -> Option<u32> {
    let tip_height = chain_state.tip_height();
    let time_at = |h: u32| -> Option<i64> {
        let hash = chain_state.get_block_hash_by_height(h)?;
        Some(chain_state.get_block_index(&hash)?.header.time as i64)
    };
    // Binary search for the first height whose header time reaches `time`.
    let (mut lo, mut hi) = (0u32, tip_height);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match time_at(mid) {
            Some(t) if t < time => lo = mid + 1,
            Some(_) => hi = mid,
            // A hole in the height index: treat it as "not yet there" so the
            // search keeps climbing rather than settling on a gap.
            None => lo = mid + 1,
        }
    }
    time_at(lo).filter(|t| *t >= time)?;
    // Walk back over the inversion window, keeping the lowest block that
    // still reaches `time`.
    let floor = lo.saturating_sub(2 * 2016);
    let mut best = lo;
    for h in (floor..lo).rev() {
        if time_at(h).is_some_and(|t| t >= time) {
            best = h;
        }
    }
    Some(best)
}

/// `pruneblockchain` — delete block data up to a height, or up to the first
/// block at least two hours older than a timestamp.
///
/// Returns Core's value: the height of the last block pruned, `-1` when the
/// active chain still starts at genesis. The height is clamped to
/// `tip - MIN_BLOCKS_TO_KEEP` rather than refused, which is what Core does —
/// an operator asking to prune into the tail gets the deepest prune that is
/// allowed, not an error.
pub fn prune_blockchain(
    chain_state: &ChainState,
    prune: PruneMode,
    height_param: &serde_json::Number,
) -> Result<i64, (i32, String)> {
    if !prune.is_on() {
        return Err((
            -1,
            "Cannot prune blocks because node is not in prune mode.".to_string(),
        ));
    }
    // Core's `getInt<int>` comes after the prune-mode check.
    let height_param: i64 = crate::rpc::params::core_int::<i32>(height_param)
        .map_err(|e| (e.code(), e.message().to_string()))?
        .into();
    if height_param < 0 {
        return Err((-8, "Negative block height.".to_string()));
    }

    // Core: a value over a billion is too large to be a height and too small
    // to be a block time after Sep 2001, so it is read as a timestamp.
    let mut height = if height_param > 1_000_000_000 {
        find_earliest_at_least(chain_state, height_param - TIMESTAMP_WINDOW).ok_or((
            -8,
            "Could not find block with at least the specified timestamp.".to_string(),
        ))?
    } else {
        height_param as u32
    };

    let chain_height = chain_state.tip_height();
    if chain_height < prune_after_height(chain_state.chain) {
        return Err((-1, "Blockchain is too short for pruning.".to_string()));
    } else if height > chain_height {
        return Err((
            -8,
            "Blockchain is shorter than the attempted prune height.".to_string(),
        ));
    } else if height > chain_height - MIN_BLOCKS_TO_KEEP {
        tracing::debug!(
            "Attempt to prune blocks close to the tip.  Retaining the minimum number of blocks."
        );
        height = chain_height - MIN_BLOCKS_TO_KEEP;
    }

    // Core prunes files holding only blocks *below* the named height
    // (`nManualPruneHeight` bounds `PruneOneBlockFile` at `height`), and
    // `prune_up_to` takes the same "at or below" bound.
    chain_state.prune_up_to(height);

    // `prune_height()` is the first height still stored; Core reports the
    // last one pruned, and `-1` when nothing on the active chain is gone.
    Ok(chain_state.prune_height().unwrap_or(0) as i64 - 1)
}

/// `invalidateblock` — mark a block invalid and re-activate the best valid
/// chain. Returns `null` on success (Core parity).
pub fn invalidate_block(chain_state: &ChainState, hash_str: &str) -> Result<Value, (i32, String)> {
    let hash: bitcoin::BlockHash = hash_str
        .parse()
        .map_err(|_| (-8, "blockhash must be hexadecimal string".to_string()))?;
    chain_state
        .invalidate_block(hash)
        .map_err(map_invalidate_err)?;
    Ok(Value::Null)
}

/// `reconsiderblock` — clear a block's invalid mark (and its descendants') and
/// re-activate the best valid chain. Returns `null` on success (Core parity).
pub fn reconsider_block(chain_state: &ChainState, hash_str: &str) -> Result<Value, (i32, String)> {
    let hash: bitcoin::BlockHash = hash_str
        .parse()
        .map_err(|_| (-8, "blockhash must be hexadecimal string".to_string()))?;
    chain_state
        .reconsider_block(hash)
        .map_err(map_invalidate_err)?;
    Ok(Value::Null)
}

/// `verifychain` — verify chain database integrity.
pub fn verify_chain(chain_state: &ChainState, check_level: u32, nblocks: u32) -> Value {
    // `json!(false)` from this RPC means "database corrupt", which is about the
    // loudest false positive satd can emit, so the walk has to be one that can
    // only fail for real. The old one could fail on a healthy node three ways:
    //
    //  * It resolved each height through `get_block_hash_by_height`, which is
    //    **not** an active-chain oracle: a header-first or out-of-order
    //    `store_block` can leave a row naming a side-chain or header-only
    //    block, whose body is legitimately absent.
    //  * It read `tip_height()` once and then resolved every height
    //    independently, so a reorg mid-walk mixed two chains.
    //  * It treated a pruned body as corruption. Pruning is the operator
    //    deleting those bodies on purpose.
    //
    // Walking parent pointers from a pinned tip fixes the first two — it is the
    // same shape `get_chain_tx_stats` and `active_chain_range` already use —
    // and `is_pruned` fixes the third.
    let (tip_hash, tip_height) = chain_state.tip_snapshot();
    let check_blocks = if nblocks == 0 {
        tip_height
    } else {
        nblocks.min(tip_height)
    };

    let mut hash = tip_hash;
    for _ in 0..=check_blocks {
        let Some(entry) = chain_state.get_block_index(&hash) else {
            return json!(false);
        };
        // Level 1+: the body must be readable, unless the operator pruned it.
        // A stripped body is readable: the read verifies its filled form's
        // hash and its txids against the merkle root.
        if check_level >= 1
            && !chain_state.is_pruned(&hash)
            && chain_state.get_stored_block(&hash).is_none()
        {
            return json!(false);
        }
        if entry.height == 0 {
            break;
        }
        hash = entry.header.prev_blockhash;
    }

    json!(true)
}

/// `savemempool` — write `mempool.dat` now.
///
/// This used to return Core's exact success value while writing nothing, even
/// though `mempool::persist::dump_mempool` is real and runs on every clean
/// shutdown. The caller's whole reason for the call is to make the mempool
/// durable *before* something risky, and the response said it had.
///
/// Core's shape: `{"filename": "<path>"}` on success, `-1` with the OS error
/// on failure.
pub fn save_mempool(
    mempool: &crate::mempool::pool::Mempool,
    net_datadir: &std::path::Path,
) -> Result<Value, (i32, String)> {
    match crate::mempool::persist::dump_mempool(mempool, net_datadir) {
        Ok(_) => Ok(json!({
            "filename": net_datadir.join("mempool.dat").to_string_lossy(),
        })),
        // Core's message verbatim (`src/rpc/mempool.cpp`); `mempool_persist.py`
        // compares it exactly, and the OS error satd appended is in the log.
        Err(e) => {
            tracing::warn!(error = %e, "savemempool: could not write mempool.dat");
            Err((-1, "Unable to dump mempool to disk".to_string()))
        }
    }
}

/// `dumptxoutset <path>` — emit a Bitcoin Core-compatible UTXO snapshot
/// at the current tip. The file format is byte-compatible with
/// `bitcoin-cli dumptxoutset` and can be loaded into either Core or
/// satd via `loadtxoutset`.
///
/// Returns a JSON object matching Core's shape:
///   `{coins_written, base_hash, base_height, path, txoutset_hash, nchaintx}`.
///
/// `txoutset_hash` is Core's `hash_serialized_3` UTXO-set hash, NOT the
/// SHA-256 of the file. It is the double SHA-256 (`HashWriter::GetHash`)
/// over each coin's `TxOutSer` contribution in Core iteration order,
/// shown byte-reversed (uint256 display form). Operators compare it
/// against the height's `hash_serialized` in Core's
/// `m_assumeutxo_data` / `chain::assumeutxo`; `sha256sum` of the file
/// is unrelated and will not match.
pub fn dump_txout_set(chain_state: &ChainState, path: &str) -> Result<Value, (i32, String)> {
    use crate::chain::state::DumpError;
    use std::path::PathBuf;

    let path_buf = PathBuf::from(path);
    match chain_state.dump_utxo_snapshot(&path_buf) {
        Ok(summary) => Ok(json!({
            "coins_written": summary.coins_written,
            "base_hash": summary.base_hash.to_string(),
            "base_height": summary.base_height,
            "path": summary.path.to_string_lossy(),
            "txoutset_hash": hex::encode(summary.hash_serialized_3),
            // Core's `nChainTx` at the base block: the cumulative
            // transaction count of the chain up to and including it. This
            // was missing, and `loadtxoutset` on the other side needs it —
            // it is one of the three numbers an AssumeUTXO anchor is made
            // of (`chain::assumeutxo`), so a snapshot dumped without it
            // cannot be turned into one.
            "nchaintx": chain_state
                .cumulative_tx_count(&summary.base_hash)
                .unwrap_or(0),
        })),
        Err(DumpError::RefuseOverwrite(p)) => Err((
            -8,
            format!(
                "refusing to overwrite existing file: {}",
                p.to_string_lossy()
            ),
        )),
        Err(DumpError::Io(e)) => Err((-1, format!("io error writing snapshot: {e}"))),
        Err(DumpError::Store(e)) => Err((-1, format!("storage error during snapshot: {e}"))),
        Err(DumpError::CountMismatch { expected, actual }) => Err((
            -1,
            format!(
                "snapshot wrote {actual} coins but UTXO count was {expected} \
                 (concurrent modification or storage corruption)"
            ),
        )),
    }
}

/// `loadtxoutset` — load a Bitcoin Core-format UTXO snapshot to bootstrap
/// from the snapshot's height, validating the chain behind it in the
/// background (AssumeUTXO).
///
/// `datadir` is the network datadir (the parent of `chainstate/`), used
/// to site the background chainstate at `chainstate_background/`.
/// `prune_target` is the configured `-prune` value; loadtxoutset refuses
/// when pruning is enabled (a follow-up milestone).
///
/// The snapshot's base block hash must match a hardcoded AssumeUTXO anchor
/// for this network, and the recomputed UTXO-set hash must match that
/// anchor — otherwise the load is rejected (and rolled back).
pub fn load_txout_set(
    chain_state: &ChainState,
    datadir: &std::path::Path,
    prune_target: u64,
    dbcache_mb: u64,
    path: &str,
) -> Result<Value, (i32, String)> {
    use crate::chain::assumeutxo;
    use crate::storage::compressed_coin::SnapshotMetadata;

    if prune_target > 0 {
        return Err((
            -1,
            "loadtxoutset is not supported with pruning enabled (-prune > 0)".to_string(),
        ));
    }

    // Peek the header to discover the base block, then look up the anchor.
    let mut header_reader = std::fs::File::open(path)
        .map_err(|e| (-1, format!("cannot open snapshot file {path}: {e}")))?;
    let meta = SnapshotMetadata::deserialize(&mut header_reader)
        .map_err(|e| (-22, format!("invalid snapshot header: {e}")))?;
    drop(header_reader);

    let anchor =
        assumeutxo::lookup_by_blockhash(chain_state.chain, &meta.base_blockhash).ok_or((
            -22,
            format!(
                "unknown snapshot: base block {} is not a recognized AssumeUTXO anchor for this \
                 network",
                meta.base_blockhash
            ),
        ))?;

    let bg_dir = datadir.join("chainstate_background");
    let mut reader = std::fs::File::open(path)
        .map_err(|e| (-1, format!("cannot open snapshot file {path}: {e}")))?;

    // max_open_files for the background coins DB: -1 (RocksDB default);
    // dbcache is operator-configured (passed in).
    match chain_state.load_utxo_snapshot(&mut reader, anchor, bg_dir, dbcache_mb, -1) {
        Ok(summary) => Ok(json!({
            "coins_loaded": summary.coins_loaded,
            "base_height": summary.base_height,
            "base_hash": summary.base_hash.to_string(),
            "tip_height": summary.tip_height,
        })),
        // Core's loadtxoutset wraps an ActivateSnapshot refusal this way,
        // under RPC_INTERNAL_ERROR (#1343).
        Err(crate::chain::state::ChainError::SnapshotBaseRejected(msg)) => Err((
            -32603,
            format!("Unable to load UTXO snapshot: {msg}. ({path})"),
        )),
        Err(e) => Err((-32, e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Network;
    use bitcoin::hashes::Hash as _;

    // ---- utxo_age_distribution ----

    /// `(height, count)` coins as the store would hold them: the coarse
    /// 1000-block histogram and, if `window` is set, a live recent window
    /// fed the same coins.
    fn age_inputs(coins: &[(u32, u64)]) -> (Vec<u64>, RecentHeightWindow) {
        let mut hist = Vec::new();
        let mut window = RecentHeightWindow::empty([0; 32]);
        for &(height, count) in coins {
            let chunk = (height / 1000) as usize;
            if hist.len() <= chunk {
                hist.resize(chunk + 1, 0);
            }
            hist[chunk] += count;
            for _ in 0..count {
                window.add_one(height);
            }
        }
        (hist, window)
    }

    fn total(coins: &[(u32, u64)]) -> u64 {
        coins.iter().map(|(_, c)| c).sum()
    }

    #[test]
    fn age_buckets_are_exact_with_a_window() {
        let tip = 10_000;
        // Exactly on both sides of every young edge, with a distinct count
        // each so a coin landing in the neighbouring bucket shows.
        let recent = [
            (tip, 1),          // age 0      -> <1h
            (tip - 5, 2),      // age 5      -> <1h
            (tip - 6, 4),      // age 6      -> <1d
            (tip - 143, 8),    // age 143    -> <1d
            (tip - 144, 16),   // age 144    -> <1w
            (tip - 1007, 32),  // age 1007  -> <1w
            (tip - 1008, 64),  // age 1008  -> <1mo
            (tip - 4319, 128), // age 4319 -> <1mo
        ];
        // Older coins in the same chunks as the young ones and below the
        // window: they must not leak into the young buckets.
        let older = [
            (tip - 4320, 256),
            (tip - 4600, 512),
            (1_500, 1_024),
            (3, 2_048),
        ];
        let coins: Vec<(u32, u64)> = recent.iter().chain(older.iter()).copied().collect();
        let (hist, window) = age_inputs(&coins);

        let (buckets, exact) = height_hist_to_age_buckets(&hist, tip, Some(&window));
        assert!(exact);
        assert_eq!(buckets[0], 1 + 2);
        assert_eq!(buckets[1], 4 + 8);
        assert_eq!(buckets[2], 16 + 32);
        assert_eq!(buckets[3], 64 + 128);
        // Ages 4320 and 4600 are exact too (the window's margin holds
        // them), and every older coin is at most 10k blocks old.
        assert_eq!(buckets[4], 256 + 512 + 1_024 + 2_048);
        assert_eq!(
            buckets.iter().sum::<u64>(),
            total(&coins),
            "every coin once"
        );
    }

    #[test]
    fn age_buckets_without_a_window_spread_each_chunk_evenly() {
        // One chunk, heights 10000..=10999, one coin per height.
        let tip = 10_999;
        let hist: Vec<u64> = (0..=10).map(|c| if c == 10 { 1_000 } else { 0 }).collect();
        let (buckets, exact) = height_hist_to_age_buckets(&hist, tip, None);
        assert!(!exact);
        // The midpoint rule put all 1000 in <1h and left <1d empty. Spread
        // evenly, each bucket gets the heights it spans.
        assert_eq!(buckets[0], 6);
        assert_eq!(buckets[1], 138);
        assert_eq!(buckets[2], 856);
        assert_eq!(buckets.iter().sum::<u64>(), 1_000);
    }

    #[test]
    fn age_buckets_give_a_chunk_remainder_to_its_youngest_heights() {
        // 1003 coins over the 1000 heights 0..=999 at tip 999: one each,
        // and the three left over go to heights 997..=999 (ages 0..=2).
        let (buckets, exact) = height_hist_to_age_buckets(&[1_003], 999, None);
        assert!(!exact);
        assert_eq!(buckets[0], 6 + 3);
        assert_eq!(buckets.iter().sum::<u64>(), 1_003);
    }

    #[test]
    fn age_buckets_ignore_window_counts_above_the_tip() {
        // The chain was at 20_010 and three blocks were disconnected. The
        // window does not slide back; a count left above the tip (drift, or
        // a height a disconnect has not zeroed) must not be served.
        let tip = 20_007;
        let (hist, mut window) = age_inputs(&[(tip, 1), (tip - 10, 1), (5, 7)]);
        window.add_one(tip + 3);
        let (buckets, exact) = height_hist_to_age_buckets(&hist, tip, Some(&window));
        assert!(exact, "a 3-block reorg is inside the margin");
        assert_eq!(buckets[0], 1);
        assert_eq!(buckets[1], 1);
        assert_eq!(buckets.iter().sum::<u64>(), 9);
    }

    #[test]
    fn age_buckets_after_a_reorg_deeper_than_the_margin_are_estimates() {
        let old_tip = 30_000;
        let tip = old_tip - 1_000;
        let (hist, mut window) = age_inputs(&[(tip, 1), (tip - 4_000, 1), (100, 5)]);
        window.add_one(old_tip);
        window.apply(&std::collections::HashMap::from([(old_tip, -1)]));
        assert_eq!(window.top(), old_tip);
        assert!(window.base > tip - (crate::storage::RECENT_WINDOW - 1));
        assert!(window.base < tip, "the window still reaches the tip");
        let (buckets, exact) = height_hist_to_age_buckets(&hist, tip, Some(&window));
        assert!(!exact, "the oldest recent heights are below the window");
        assert_eq!(buckets[0], 1);
        assert_eq!(buckets.iter().sum::<u64>(), 7);
    }

    #[test]
    fn age_buckets_keep_the_total_when_the_histogram_reaches_past_the_tip() {
        // A whole chunk above the tip is residue a consistent chainstate
        // never has; it is counted as youngest rather than dropped, so the
        // buckets still sum to the histogram.
        let hist = [4u64, 0, 3];
        for recent in [None, Some(RecentHeightWindow::empty([0; 32]))] {
            let (buckets, _) = height_hist_to_age_buckets(&hist, 1_500, recent.as_ref());
            assert_eq!(buckets.iter().sum::<u64>(), 7);
            assert!(buckets[0] >= 3);
        }
    }

    #[test]
    fn age_buckets_at_genesis_are_empty() {
        let window = RecentHeightWindow::empty([0; 32]);
        assert_eq!(height_hist_to_age_buckets(&[], 0, None), ([0; 8], false));
        assert_eq!(
            height_hist_to_age_buckets(&[], 0, Some(&window)),
            ([0; 8], true)
        );
    }

    #[test]
    fn spreading_matches_a_per_height_loop() {
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = |bound: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % bound
        };
        for _ in 0..500 {
            let tip = next(400_000) as u32;
            let lo = next(u64::from(tip) + 1) as u32;
            let hi = lo + next(u64::from(tip - lo).min(999) + 1) as u32;
            let count = next(5_000);
            let mut fast = [0u64; 8];
            spread_over_heights(&mut fast, count, lo, hi, tip);
            let span = u64::from(hi - lo) + 1;
            let mut slow = [0u64; 8];
            for height in lo..=hi {
                let youngest_extra = u64::from(hi - height) < count % span;
                slow[age_bucket(tip - height)] += count / span + u64::from(youngest_extra);
            }
            assert_eq!(fast, slow, "tip {tip} heights {lo}..={hi} count {count}");
        }
    }

    /// A partial `invalidateblock` keeps Core's error *code* and changes only
    /// the message. Operators and client libraries branch on the code, so a
    /// clearer explanation must not arrive as a different error.
    #[test]
    fn a_partial_invalidateblock_keeps_the_generic_error_code() {
        use crate::chain::state::ChainError;
        let (code, msg) = map_invalidate_err(ChainError::ReactivationFailed(
            "bad-txns-inputs-missingorspent".to_string(),
        ));
        assert_eq!(code, -1);
        assert!(msg.contains("bad-txns-inputs-missingorspent"), "{msg}");
        assert!(msg.contains("block index updated"), "{msg}");

        // The two codes Core distinguishes are untouched.
        assert_eq!(map_invalidate_err(ChainError::BlockNotFound).0, -5);
        assert_eq!(
            map_invalidate_err(ChainError::InvalidArgument("x".into())).0,
            -8
        );
    }

    use crate::chain::state::{AssumeValid, ChainState};
    use crate::storage::db::InMemoryStore;
    use crate::storage::flatfile::FlatFileManager;
    use crate::validation::script::NoopVerifier;

    fn make_cs() -> (ChainState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "satd-rpc-bc-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let store = Box::new(InMemoryStore::new());
        let flat_files = FlatFileManager::new(&dir.join("blocks")).unwrap();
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
        (cs, dir)
    }

    /// The reporter's scenario: a block on the active chain and a stale
    /// sibling at the SAME height. Before this fix both reported positive
    /// `confirmations` and the SAME `nextblockhash`, which made them
    /// indistinguishable through satd's own RPC and forced a fork
    /// investigation to cross-check against Bitcoin Core to tell them apart.
    #[test]
    fn a_stale_sibling_is_distinguishable_from_the_canonical_block() {
        use crate::storage::StoreBatch;
        use crate::storage::blockindex::{BlockIndexEntry, BlockStatus};

        let (cs, dir) = make_cs();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let genesis_hash = genesis.block_hash();

        let mk = |prev, nonce: u32, height: u32| {
            let header = bitcoin::block::Header {
                version: bitcoin::block::Version::ONE,
                prev_blockhash: prev,
                merkle_root: genesis.header.merkle_root,
                time: 1_600_000_000 + nonce,
                bits: genesis.header.bits,
                nonce,
            };
            (
                header.block_hash(),
                BlockIndexEntry {
                    header,
                    height,
                    status: BlockStatus::Valid,
                    num_tx: 1,
                    file_number: 0,
                    data_pos: 0,
                    chainwork: [0u8; 32],
                },
            )
        };

        // A stale sibling of the active-chain tip: same height, fully valid,
        // simply not the block the active chain holds there.
        let (stale_hash, stale_entry) = mk(genesis.header.prev_blockhash, 7, 0);
        // A child on the active chain, so `nextblockhash` has something to find.
        let (child_hash, child_entry) = mk(genesis_hash, 8, 1);
        assert_ne!(stale_hash, genesis_hash);

        let batch = StoreBatch {
            block_index_puts: vec![(stale_hash, stale_entry), (child_hash, child_entry)],
            // The active chain holds genesis at 0 and the child at 1. The
            // stale sibling appears nowhere in it.
            height_hash_puts: vec![(1, child_hash)],
            ..Default::default()
        };
        cs.store_for_test().write_batch(batch).unwrap();

        assert_eq!(
            block_confirmations(&cs, &genesis_hash, 0),
            1,
            "the active-chain block is one deep"
        );
        assert_eq!(
            block_confirmations(&cs, &stale_hash, 0),
            -1,
            "Core reports -1 for a valid block that is not on the active chain"
        );
        assert_eq!(
            next_block_hash(&cs, &genesis_hash, 0),
            Some(child_hash.to_string()),
            "an active-chain block reports its successor"
        );
        assert_eq!(
            next_block_hash(&cs, &stale_hash, 0),
            None,
            "a stale block has no successor ON THE ACTIVE CHAIN; handing back \
             the canonical chain's next block is what made the two \
             indistinguishable"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A block buried far below the tip on a losing branch must not claim the
    /// depth its height would imply.
    #[test]
    fn a_deeply_buried_stale_block_does_not_claim_confirmations() {
        let (cs, dir) = make_cs();
        let unknown_at_height_0 = bitcoin::BlockHash::from_raw_hash(
            bitcoin::hashes::sha256d::Hash::from_byte_array([0x5A; 32]),
        );
        // Height 0 is at/below the tip, so a height-only calculation would
        // return a positive depth for a hash the active chain does not hold.
        assert_eq!(block_confirmations(&cs, &unknown_at_height_0, 0), -1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `mediantime` is the median of the block and its ten ancestors, not the
    /// block's own timestamp.
    #[test]
    fn median_time_is_a_median_not_the_block_timestamp() {
        use crate::storage::StoreBatch;
        use crate::storage::blockindex::{BlockIndexEntry, BlockStatus};

        let (cs, dir) = make_cs();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let mut prev = genesis.block_hash();
        let mut puts = Vec::new();
        let mut last = None;
        // Deliberately non-monotonic timestamps so the median differs from
        // both the newest block's time and a naive midpoint.
        let times = [500u32, 100, 900, 200, 800, 300, 700, 400, 600, 1000, 50];
        for (i, t) in times.iter().enumerate() {
            let header = bitcoin::block::Header {
                version: bitcoin::block::Version::ONE,
                prev_blockhash: prev,
                merkle_root: genesis.header.merkle_root,
                time: *t,
                bits: genesis.header.bits,
                nonce: i as u32,
            };
            let h = header.block_hash();
            puts.push((
                h,
                BlockIndexEntry {
                    header,
                    height: (i + 1) as u32,
                    status: BlockStatus::Valid,
                    num_tx: 1,
                    file_number: 0,
                    data_pos: 0,
                    chainwork: [0u8; 32],
                },
            ));
            prev = h;
            last = Some((h, header));
        }
        let (last_hash, last_header) = last.unwrap();
        let batch = StoreBatch {
            block_index_puts: puts.clone(),
            ..Default::default()
        };
        cs.store_for_test().write_batch(batch).unwrap();

        let entry = cs.get_block_index(&last_hash).unwrap();
        let mtp = block_median_time(&cs, &entry);
        assert_ne!(
            mtp, last_header.time,
            "reporting the block's own timestamp is the bug being fixed"
        );
        // The eleven newest timestamps are the whole `times` array; its median
        // is 500.
        assert_eq!(mtp, 500);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_getblockchaininfo_genesis() {
        let (cs, dir) = make_cs();
        let info = get_blockchain_info(&cs, PruneMode::Off);

        assert_eq!(info["chain"], "regtest");
        assert_eq!(info["blocks"], 0);

        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        assert_eq!(info["bestblockhash"], genesis.block_hash().to_string());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Core reports both prune modes as `pruned`, and tells them apart with
    /// `automatic_pruning`. A manual pruner has no budget, so it carries no
    /// `prune_target_size` — an operator reading one there would size a disk
    /// against a number the node never enforces.
    #[test]
    fn the_two_prune_modes_report_cores_two_shapes() {
        let (cs, dir) = make_cs();

        let off = get_blockchain_info(&cs, PruneMode::Off);
        assert_eq!(off["pruned"], false);
        assert!(off.get("pruneheight").is_none(), "{off}");
        assert!(off.get("automatic_pruning").is_none(), "{off}");

        let manual = get_blockchain_info(&cs, PruneMode::Manual);
        assert_eq!(manual["pruned"], true);
        assert_eq!(manual["pruneheight"], 0);
        assert_eq!(manual["automatic_pruning"], false);
        assert!(
            manual.get("prune_target_size").is_none(),
            "a manual pruner prunes to no budget: {manual}"
        );

        let auto = get_blockchain_info(&cs, PruneMode::Automatic(550));
        assert_eq!(auto["pruned"], true);
        assert_eq!(auto["automatic_pruning"], true);
        // MiB, as Core's `-prune` is.
        assert_eq!(auto["prune_target_size"], 550u64 * 1024 * 1024);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `pruneblockchain`'s refusals, in Core's order and Core's words. The
    /// order matters: a too-short chain is answered as such even when the
    /// height asked for is also past the tip.
    #[test]
    fn pruneblockchain_refuses_what_core_refuses() {
        let (cs, dir) = make_cs();

        let e = prune_blockchain(&cs, PruneMode::Off, &100.into()).unwrap_err();
        assert_eq!(e.0, -1);
        assert_eq!(
            e.1,
            "Cannot prune blocks because node is not in prune mode."
        );

        let e = prune_blockchain(&cs, PruneMode::Manual, &(-1).into()).unwrap_err();
        assert_eq!(e.0, -8);
        assert_eq!(e.1, "Negative block height.");

        // Regtest's `PruneAfterHeight` is 1000 and this chain is genesis
        // only, so every height is answered "too short" rather than
        // "shorter than the attempted prune height".
        for h in [0, 100, 10_000] {
            let e = prune_blockchain(&cs, PruneMode::Manual, &h.into()).unwrap_err();
            assert_eq!(e.0, -1, "height {h}");
            assert_eq!(e.1, "Blockchain is too short for pruning.", "height {h}");
        }

        // A timestamp argument on a chain with no block that old: Core's
        // separate message, not a silent prune of nothing.
        let e = prune_blockchain(&cs, PruneMode::Manual, &2_000_000_000.into()).unwrap_err();
        assert_eq!(e.0, -8);
        assert_eq!(
            e.1,
            "Could not find block with at least the specified timestamp."
        );

        // Core reads the height with `getInt<int>` after the prune-mode
        // check: past `int`, or a fraction, is "JSON integer out of range"
        // on a pruning node, and the prune-mode refusal on any other.
        for text in ["2147483648", "1.5"] {
            let n: serde_json::Number = serde_json::from_str(text).unwrap();
            let e = prune_blockchain(&cs, PruneMode::Manual, &n).unwrap_err();
            assert_eq!(e, (-1, "JSON integer out of range".to_string()), "{text}");
            let e = prune_blockchain(&cs, PruneMode::Off, &n).unwrap_err();
            assert_eq!(
                e.1, "Cannot prune blocks because node is not in prune mode.",
                "{text}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_getchainstates_single_validated_chainstate() {
        let (cs, dir) = make_cs();
        let out = get_chain_states(&cs);

        let states = out["chainstates"].as_array().expect("chainstates array");
        // No snapshot loaded → exactly one, fully validated, chainstate.
        assert_eq!(states.len(), 1);
        let only = &states[0];
        assert_eq!(only["blocks"], 0);
        assert_eq!(only["validated"], true);
        assert!(
            only.get("snapshot_blockhash").is_none(),
            "non-snapshot chainstate must not carry snapshot_blockhash",
        );

        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        assert_eq!(only["bestblockhash"], genesis.block_hash().to_string());
        assert_eq!(out["headers"], 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_getbestblockhash() {
        let (cs, dir) = make_cs();
        let result = get_best_block_hash(&cs);

        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        assert_eq!(result, Value::String(genesis.block_hash().to_string()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_getblockcount() {
        let (cs, dir) = make_cs();
        let result = get_block_count(&cs);
        assert_eq!(result, json!(0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_getblockhash() {
        let (cs, dir) = make_cs();
        let result = get_block_hash(&cs, 0).unwrap();

        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        assert_eq!(result, Value::String(genesis.block_hash().to_string()));

        // Height 1 should fail (out of range)
        let err = get_block_hash(&cs, 1);
        assert!(err.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_getblock_hex() {
        let (cs, dir) = make_cs();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let hash_str = genesis.block_hash().to_string();

        let result = get_block(&cs, &hash_str, 0).unwrap();
        // Verbosity 0 returns a hex string
        let hex_str = result.as_str().unwrap();
        // Verify it's valid hex and can be decoded back to the genesis block
        let raw = hex::decode(hex_str).unwrap();
        let decoded: bitcoin::Block = bitcoin::consensus::deserialize(&raw).unwrap();
        assert_eq!(decoded.block_hash(), genesis.block_hash());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_getblock_json() {
        let (cs, dir) = make_cs();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let hash_str = genesis.block_hash().to_string();

        let result = get_block(&cs, &hash_str, 1).unwrap();
        // Verbosity 1 returns JSON with height, hash, tx array
        assert_eq!(result["height"], 0);
        assert_eq!(result["hash"], hash_str);
        assert!(result["tx"].is_array());
        // Genesis block has exactly one transaction (the coinbase)
        assert_eq!(result["tx"].as_array().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_getblockheader() {
        let (cs, dir) = make_cs();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let hash_str = genesis.block_hash().to_string();

        let result = get_block_header(&cs, &hash_str, true).unwrap();
        assert_eq!(result["height"], 0);
        assert_eq!(result["hash"], hash_str);
        assert!(result["bits"].is_string());
        assert!(result["nonce"].is_number());
        assert!(result["merkleroot"].is_string());
        assert!(result["version"].is_number());
        assert!(result["confirmations"].as_u64().unwrap() >= 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// --- scantxoutset ---------------------------------------------------------

/// One scan at a time, process-wide. Core's `CoinsViewScanReserver` over
/// `g_scan_in_progress`; the scan holds a point-in-time view of the coins
/// database and is minute-scale on mainnet, so a second concurrent scan is
/// refused rather than queued.
static SCAN_IN_PROGRESS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Percentage complete, published for `action="status"`.
static SCAN_PROGRESS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// Set by `action="abort"`, read by the scan loop.
static SCAN_ABORT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// RAII guard: releases the reservation however the scan ends.
struct ScanReservation;

impl ScanReservation {
    /// `Some` if no scan was running, and the caller now owns the slot.
    fn acquire() -> Option<Self> {
        use std::sync::atomic::Ordering;
        if SCAN_IN_PROGRESS.swap(true, Ordering::AcqRel) {
            None
        } else {
            // Owned by the reservation, as in Core's `CoinsViewScanReserver`.
            // Resetting later -- after the descriptors parse, say -- leaves a
            // window where `status` reports the *previous* scan's percentage.
            SCAN_PROGRESS.store(0, Ordering::Release);
            Some(ScanReservation)
        }
    }
}

impl Drop for ScanReservation {
    fn drop(&mut self) {
        SCAN_PROGRESS.store(0, std::sync::atomic::Ordering::Release);
        SCAN_IN_PROGRESS.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// `scantxoutset "status"` — `null` when idle, `{"progress": n}` while a
/// scan runs.
pub fn scan_tx_out_set_status() -> Value {
    if SCAN_IN_PROGRESS.load(std::sync::atomic::Ordering::Acquire) {
        json!({ "progress": SCAN_PROGRESS.load(std::sync::atomic::Ordering::Relaxed) })
    } else {
        Value::Null
    }
}

/// `scantxoutset "abort"` — `true` if a scan was running and has been asked
/// to stop, `false` if there was nothing to abort.
pub fn scan_tx_out_set_abort() -> Value {
    if SCAN_IN_PROGRESS.load(std::sync::atomic::Ordering::Acquire) {
        SCAN_ABORT.store(true, std::sync::atomic::Ordering::Release);
        json!(true)
    } else {
        json!(false)
    }
}

/// `scantxoutset "start" [<descriptor>, ...]` — walk the UTXO set for
/// outputs paying any of the given descriptors.
///
/// Blocking and minute-scale on a large chain; the caller runs it on a
/// blocking thread so `status` and `abort` stay answerable meanwhile.
/// `interrupted` is polled alongside the abort flag; Core does the same
/// through `rpc_interruption_point`, so that stopping the node does not have
/// to wait out a scan that may have minutes left to run.
pub fn scan_tx_out_set_start(
    chain_state: &ChainState,
    scanobjects: &Value,
    interrupted: &dyn Fn() -> bool,
) -> Result<Value, (i32, String)> {
    use std::sync::atomic::Ordering;

    let Some(_reservation) = ScanReservation::acquire() else {
        return Err((
            -8,
            "Scan already in progress, use action \"abort\" or \"status\"".to_string(),
        ));
    };

    let Some(objects) = scanobjects.as_array() else {
        return Err((
            -8,
            "Scan object needs to be either a string or an object".to_string(),
        ));
    };

    // Resolve every descriptor before touching the database, so a typo in
    // the third scan object fails immediately rather than after a full pass.
    // `needles` maps script -> the descriptor Core would report for it.
    let mut needles: std::collections::HashMap<bitcoin::ScriptBuf, String> =
        std::collections::HashMap::new();
    for obj in objects {
        for script in crate::rpc::descriptor::scan_object_to_scripts(obj, chain_state.network())? {
            let inferred = crate::rpc::descriptor::infer_descriptor(&script, chain_state.network());
            needles.insert(script, inferred);
        }
    }

    SCAN_ABORT.store(false, Ordering::Release);

    // Flush so the point-in-time view the iteration takes includes coins
    // still sitting in the in-memory cache.
    chain_state
        .flush_coin_cache()
        .map_err(|e| (-32603, format!("Unable to flush coins: {e}")))?;

    let mut count: u64 = 0;
    let mut found: Vec<(bitcoin::OutPoint, crate::storage::coinview::Coin)> = Vec::new();
    let mut aborted = false;

    let base = chain_state
        .for_each_coin_snapshot(&mut |outpoint, coin| {
            count += 1;
            if count.is_multiple_of(8192) && (SCAN_ABORT.load(Ordering::Acquire) || interrupted()) {
                aborted = true;
                // The store has no cancel channel; unwinding via an error is
                // how the iteration stops early. `aborted` distinguishes this
                // from a real failure.
                return Err(crate::storage::StoreError::Database(
                    "scan aborted".to_string(),
                ));
            }
            if count.is_multiple_of(256) {
                // Core's progress estimate: how far the leading two bytes of
                // the txid have advanced through the keyspace. satd iterates
                // in the same (txid, vout) order, so the same estimate holds.
                let txid: &[u8; 32] = outpoint.txid.as_ref();
                let high = 0x100u32 * txid[0] as u32 + txid[1] as u32;
                SCAN_PROGRESS.store(
                    (high as f64 * 100.0 / 65536.0 + 0.5) as u8,
                    Ordering::Relaxed,
                );
            }
            if needles.contains_key(&coin.script_pubkey) {
                found.push((*outpoint, coin.clone()));
            }
            Ok(())
        })
        .map(|b| (b.base_hash, b.base_height))
        .or_else(|e| {
            if aborted {
                // The walk was cut short before it could report the base its
                // coins came from. Read the tip now rather than before the
                // scan: a tip from before the snapshot can sit *below* coins
                // the snapshot contained, and then an entry's own `height`
                // exceeds the response's top-level `height`.
                Ok(chain_state.tip_snapshot())
            } else {
                Err((-32603, format!("Unable to read UTXO set: {e}")))
            }
        })?;
    let (base_hash, base_height) = base;

    if !aborted {
        SCAN_PROGRESS.store(100, Ordering::Release);
    }

    // The coins come from one point-in-time view; the block hashes below come
    // from the live height index. They only describe one chain if the base the
    // coins belong to is still on it. One lookup settles that: if the active
    // chain still has `base_hash` at `base_height`, every lesser height on it
    // is an ancestor of the base, which is what Core's `GetAncestor` walk
    // guarantees for free.
    if chain_state.get_block_hash_by_height(base_height) != Some(base_hash) {
        return Err((
            -32603,
            "chain reorganized during the scan; the result would mix blocks \
             from two chains. Retry the scan"
                .to_string(),
        ));
    }

    let unit = default_unit();
    let mut total_sat: u64 = 0;
    let mut unspents = Vec::with_capacity(found.len());
    for (outpoint, coin) in &found {
        total_sat = total_sat.saturating_add(coin.amount);
        // Core takes this from `tip->GetAncestor(coin.nHeight)`, so it is an
        // ancestor of the `bestblock` it reports by construction. satd has no
        // skiplist to walk cheaply, so it reads the active-chain height index
        // -- which the base-consistency check above has just confirmed still
        // contains the snapshot base, making every height at or below it an
        // ancestor of it too.
        //
        // A missing row is not a race we can paper over: emitting `""` where
        // every Core-shaped client expects 64 hex characters is worse than
        // failing, and Core cannot produce it.
        let blockhash = match chain_state.get_block_hash_by_height(coin.height) {
            Some(h) => h.to_string(),
            None => {
                return Err((
                    -32603,
                    format!(
                        "chain state moved during the scan: no block at height {} \
                         on the active chain; retry the scan",
                        coin.height
                    ),
                ));
            }
        };
        let mut entry = json!({
            "txid": outpoint.txid.to_string(),
            "vout": outpoint.vout,
            "scriptPubKey": hex::encode(coin.script_pubkey.as_bytes()),
            "desc": needles.get(&coin.script_pubkey).cloned().unwrap_or_default(),
            "amount": format_amount(coin.amount, unit),
            "coinbase": coin.coinbase,
            "height": coin.height,
            "blockhash": blockhash,
            "confirmations": base_height.saturating_sub(coin.height) + 1,
        });
        annotate_units(&mut entry, unit);
        unspents.push(entry);
    }

    let mut response = json!({
        "success": !aborted,
        "txouts": count,
        "height": base_height,
        "bestblock": base_hash.to_string(),
        "unspents": unspents,
        "total_amount": format_amount(total_sat, unit),
    });
    annotate_units(&mut response, unit);
    Ok(response)
}

#[cfg(test)]
mod scan_reservation_tests {
    use super::*;

    /// The reservation is what makes `status` and `abort` meaningful: it is
    /// the only record that a scan is running. A leak wedges every later
    /// scan on this process with "Scan already in progress".
    #[test]
    fn reservation_admits_one_scan_and_is_released_on_drop() {
        assert_eq!(scan_tx_out_set_status(), Value::Null);
        assert_eq!(scan_tx_out_set_abort(), json!(false));

        let first = ScanReservation::acquire();
        assert!(first.is_some());
        assert!(
            ScanReservation::acquire().is_none(),
            "a second scan must be refused, not queued"
        );

        // Now that a scan is notionally running, both are answerable.
        assert_eq!(scan_tx_out_set_status(), json!({"progress": 0}));
        assert_eq!(scan_tx_out_set_abort(), json!(true));

        drop(first);
        assert_eq!(scan_tx_out_set_status(), Value::Null);
        assert_eq!(scan_tx_out_set_abort(), json!(false));
        assert!(
            ScanReservation::acquire().is_some(),
            "the slot must be reusable after the scan ends"
        );
    }
}
