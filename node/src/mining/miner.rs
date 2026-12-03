use bitcoin::block::{Header, Version};
use bitcoin::blockdata::opcodes;
use bitcoin::blockdata::script::Builder;
use bitcoin::hashes::Hash;
use bitcoin::{
    Address, Amount, Block, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};

use crate::chain::state::ChainState;
use crate::mempool::pool::Mempool;
use crate::mining::template::create_template;

#[derive(Debug, thiserror::Error)]
pub enum MineError {
    #[error("invalid address: {0}")]
    BadAddress(String),
    #[error("mining failed: {0}")]
    Failed(String),
    #[error("block rejected: {0}")]
    Rejected(String),
    #[error("gave up: exhausted the nonce budget without solving a block")]
    TriesExhausted,
    /// The block failed the validity check it gets before any work goes into
    /// it — Core's `TestBlockValidity` in `CreateNewBlock`, with Core's
    /// wording.
    #[error("TestBlockValidity failed: {0}")]
    TemplateInvalid(String),
}

/// Core's `DEFAULT_MAX_TRIES` (`src/rpc/mining.h`): how many nonces a mining
/// RPC grinds before giving up.
pub const DEFAULT_MAX_TRIES: u64 = 1_000_000;

/// Grind `header`'s nonce until it meets its target, spending from `budget`.
///
/// Returns `false` when the budget ran out first, leaving the header unsolved
/// -- Core's `GenerateBlock` returning false, which stops `generateBlocks` and
/// hands the caller the blocks it did mine.
///
/// The budget is what `generatetoaddress`'s third argument sets, and it is
/// also the only thing bounding this loop: before it there was none, so a
/// mining RPC on a chain whose target the node could not meet would spin a
/// worker forever with no way to interrupt it.
fn solve(header: &mut Header, budget: &mut u64) -> bool {
    // Core checks the current nonce before spending anything, so a header
    // that already solves costs nothing and `budget` counts *increments*
    // (`GenerateBlock`, `src/rpc/mining.cpp`).
    while *budget > 0 {
        if header.validate_pow(header.target()).is_ok() {
            return true;
        }
        *budget -= 1;
        // `+= 1` here would panic in a debug build on the wrap this very
        // branch exists to handle.
        header.nonce = header.nonce.wrapping_add(1);
        if header.nonce == 0 {
            header.time += 1;
        }
    }
    false
}

/// The coinbase output script an address pays to, on this node's network.
fn address_to_script(chain_state: &ChainState, address: &str) -> Result<ScriptBuf, MineError> {
    let addr: Address<bitcoin::address::NetworkUnchecked> = address
        .parse()
        .map_err(|e| MineError::BadAddress(format!("{}", e)))?;

    let addr = addr
        .require_network(chain_state.network())
        .map_err(|e| MineError::BadAddress(format!("{}", e)))?;

    Ok(addr.script_pubkey())
}

/// Mine a single block on regtest, paying the coinbase to the given address.
pub fn mine_block(
    chain_state: &ChainState,
    mempool: &Mempool,
    address: &str,
) -> Result<Block, MineError> {
    mine_block_to_script(
        chain_state,
        mempool,
        address_to_script(chain_state, address)?,
    )
}

/// [`build_block_to_script_within`] on a fresh default budget, for the callers
/// that have no `maxtries` of their own to spend.
pub fn build_block_to_script(
    chain_state: &ChainState,
    mempool: &Mempool,
    coinbase_script: ScriptBuf,
    txs: Option<Vec<Transaction>>,
) -> Result<Block, MineError> {
    let mut budget = DEFAULT_MAX_TRIES;
    build_block_to_script_within(chain_state, mempool, coinbase_script, txs, &mut budget)?
        .ok_or(MineError::TriesExhausted)
}

/// Build and solve a block paying to the given output script. Does NOT submit.
///
/// Spends from the caller's own nonce budget; see [`DEFAULT_MAX_TRIES`] for
/// the wrapper every caller that has no budget of its own uses. `Ok(None)`
/// means the budget ran out with the block unsolved.
pub fn build_block_to_script_within(
    chain_state: &ChainState,
    mempool: &Mempool,
    coinbase_script: ScriptBuf,
    txs: Option<Vec<Transaction>>,
    budget: &mut u64,
) -> Result<Option<Block>, MineError> {
    let template = create_template(chain_state, mempool);

    // When the caller supplies the transaction list, the template's fee
    // total no longer describes the block being built: those fees belong to
    // mempool transactions that are not going in. Claiming them over-claims
    // the coinbase, and `connect_block` rejects the result `bad-cb-amount`
    // — so `generateblock` would fail on any node whose mempool holds a
    // fee-paying transaction.
    //
    // Core sidesteps this by building `generateblock`'s template with
    // `use_mempool = false` (`src/rpc/mining.cpp`), so its coinbase carries
    // the subsidy alone before the caller's transactions are appended; the
    // fees those transactions pay are simply not claimed. Match that.
    // Only a block of the node's own choosing speaks to the node's health: a
    // caller's explicit list failing is the caller's problem.
    let from_mempool = txs.is_none();
    let (other_txs, coinbase_value) = match txs {
        Some(explicit) => (
            explicit,
            crate::chain::connect::block_subsidy(chain_state.chain, template.height),
        ),
        None => (
            template.transactions.iter().map(|t| t.tx.clone()).collect(),
            template.coinbase_value,
        ),
    };

    let mut block = unsolved_block(
        chain_state,
        &template,
        &coinbase_script,
        coinbase_value,
        other_txs,
    );
    check_before_solving(chain_state, &block, template.height, from_mempool)?;

    if !solve(&mut block.header, budget) {
        return Ok(None);
    }

    Ok(Some(block))
}

/// Mine a single block on regtest, paying the coinbase to an arbitrary output script.
/// Serialises "build a block on the current tip, then submit it".
///
/// Core does this implicitly: every mining RPC holds `cs_main` across
/// template construction and `ProcessNewBlock`. satd's build and submit are
/// separate calls, so two concurrent `generateblock` callers could read the
/// same tip, construct byte-identical empty blocks, and have the second
/// rejected as `duplicate`. `rpc_generate.py` drives exactly that, with six
/// threads mining fifty blocks each.
///
/// Regtest-only paths, so the contention is irrelevant; correctness is not.
pub static MINING_SUBMIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn mine_block_to_script(
    chain_state: &ChainState,
    mempool: &Mempool,
    coinbase_script: ScriptBuf,
) -> Result<Block, MineError> {
    let mut budget = DEFAULT_MAX_TRIES;
    mine_block_to_script_within(chain_state, mempool, coinbase_script, &mut budget)?
        .ok_or(MineError::TriesExhausted)
}

/// [`mine_block_to_script`] spending from the caller's nonce budget.
/// `Ok(None)` means the budget ran out before a block was solved.
fn mine_block_to_script_within(
    chain_state: &ChainState,
    mempool: &Mempool,
    coinbase_script: ScriptBuf,
    budget: &mut u64,
) -> Result<Option<Block>, MineError> {
    let _guard = MINING_SUBMIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(block) =
        build_block_to_script_within(chain_state, mempool, coinbase_script, None, budget)?
    else {
        return Ok(None);
    };

    let acceptance = chain_state
        .accept_block(&block)
        .map_err(|e| MineError::Rejected(e.to_string()))?;

    confirm_if_connected(chain_state, mempool, &block, &acceptance);

    Ok(Some(block))
}

/// Mine a single block WITHOUT submitting it (Core's `generateblock
/// submit=false`). Returns the built block for the caller to serialize.
pub fn mine_block_only(
    chain_state: &ChainState,
    mempool: &Mempool,
    output: &str,
) -> Result<Block, MineError> {
    let template = create_template(chain_state, mempool);

    let coinbase_script = resolve_output_descriptor(output, chain_state.network())?;

    let other_txs: Vec<Transaction> = template.transactions.iter().map(|t| t.tx.clone()).collect();
    let mut block = unsolved_block(
        chain_state,
        &template,
        &coinbase_script,
        template.coinbase_value,
        other_txs,
    );
    check_before_solving(chain_state, &block, template.height, true)?;

    let mut budget = DEFAULT_MAX_TRIES;
    if !solve(&mut block.header, &mut budget) {
        return Err(MineError::TriesExhausted);
    }

    Ok(block)
}

/// Purge the mempool for a freshly mined block — but only if it connected.
///
/// A sibling that arrived first leaves this block stored-but-not-connected. On
/// that outcome the block confirms nothing: purging for it would drop live
/// transactions as confirmed and report a confirming height they never
/// reached. The height comes from the block's own index entry rather than
/// `tip_height()`, which a later connect can already have moved on.
///
/// Regtest-only today (both callers gate on it), but the rule is the one the
/// P2P and `submitblock` paths follow.
fn confirm_if_connected(
    chain_state: &ChainState,
    mempool: &Mempool,
    block: &Block,
    acceptance: &crate::chain::state::BlockAcceptance,
) {
    if let Some(height) = chain_state.connected_height(acceptance) {
        mempool.remove_for_block(block, height);
    }
}

/// Build and solve a block with the given coinbase script and explicit
/// transactions (not from the mempool). The block is solved but NOT
/// submitted to the chain. Callers choose whether to submit.
///
/// `mempool` is needed only for `create_template`'s signature; when
/// `explicit_txs` is used, the template's mempool txs are discarded.
pub fn build_solved_block(
    chain_state: &ChainState,
    mempool: &Mempool,
    coinbase_script: ScriptBuf,
    explicit_txs: Vec<Transaction>,
) -> Result<Block, MineError> {
    let template = create_template(chain_state, mempool);

    // generateblock uses ONLY the explicit transaction list (no mempool).
    // Coinbase value = subsidy + fees of the explicit transactions.
    let coinbase_value = {
        let subsidy = crate::chain::connect::block_subsidy(chain_state.chain, template.height);
        if explicit_txs.is_empty() {
            subsidy
        } else {
            // Sum up fees: look up each input's value from the UTXO set,
            // then subtract the output total. For regtest mining this is the
            // straightforward path.
            let mut total_fees = 0u64;
            for tx in &explicit_txs {
                let mut input_sum = 0u64;
                for input in &tx.input {
                    if let Some(coin) = chain_state.get_coin(&input.previous_output) {
                        input_sum += coin.amount;
                    } else if let Some(entry) = mempool.get(&input.previous_output.txid)
                        && let Some(out) = entry.tx.output.get(input.previous_output.vout as usize)
                    {
                        input_sum += out.value.to_sat();
                    }
                }
                let output_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
                total_fees += input_sum.saturating_sub(output_sum);
            }
            subsidy + total_fees
        }
    };

    let mut block = unsolved_block(
        chain_state,
        &template,
        &coinbase_script,
        coinbase_value,
        explicit_txs,
    );
    check_before_solving(chain_state, &block, template.height, false)?;

    let mut budget = DEFAULT_MAX_TRIES;
    if !solve(&mut block.header, &mut budget) {
        return Err(MineError::TriesExhausted);
    }

    Ok(block)
}

/// Mine multiple blocks, returning their hashes.
pub fn mine_blocks(
    chain_state: &ChainState,
    mempool: &Mempool,
    address: &str,
    count: u32,
    max_tries: u64,
) -> Result<Vec<String>, MineError> {
    mine_blocks_until(chain_state, mempool, address, count, max_tries, &|| false)
}

/// [`mine_blocks`], stopping once `stop` says so; see
/// [`mine_blocks_to_script_until`].
pub fn mine_blocks_until(
    chain_state: &ChainState,
    mempool: &Mempool,
    address: &str,
    count: u32,
    max_tries: u64,
    stop: &dyn Fn() -> bool,
) -> Result<Vec<String>, MineError> {
    let script = address_to_script(chain_state, address)?;
    mine_blocks_to_script_until(chain_state, mempool, script, count, max_tries, stop)
}

/// Mine multiple blocks paying to an arbitrary output script, returning their hashes.
///
/// `max_tries` is one budget for the whole call, not per block, and running
/// out stops it: the caller gets the blocks that were mined and no error.
/// That is Core's `generateBlocks` (`src/rpc/mining.cpp`), which passes
/// `nMaxTries` by reference into each `GenerateBlock` and breaks the moment
/// one returns false -- which is why `generatetoaddress 10 <addr> 1` answers
/// with an empty array rather than mining ten blocks anyway.
pub fn mine_blocks_to_script(
    chain_state: &ChainState,
    mempool: &Mempool,
    script: ScriptBuf,
    count: u32,
    max_tries: u64,
) -> Result<Vec<String>, MineError> {
    mine_blocks_to_script_until(chain_state, mempool, script, count, max_tries, &|| false)
}

/// [`mine_blocks_to_script`], stopping before the next block once `stop`
/// says so; the caller gets the blocks already mined. Core's
/// `generateBlocks` checks `chainman.m_interrupt` the same way, so a
/// `generatetoaddress` running when the node shuts down does not go on
/// connecting blocks past the chainstate flush.
pub fn mine_blocks_to_script_until(
    chain_state: &ChainState,
    mempool: &Mempool,
    script: ScriptBuf,
    count: u32,
    max_tries: u64,
    stop: &dyn Fn() -> bool,
) -> Result<Vec<String>, MineError> {
    let mut budget = max_tries;
    let mut hashes = Vec::new();
    for _ in 0..count {
        if stop() {
            break;
        }
        let Some(block) =
            mine_block_to_script_within(chain_state, mempool, script.clone(), &mut budget)?
        else {
            break;
        };
        hashes.push(block.block_hash().to_string());
    }
    Ok(hashes)
}

/// Resolve an output descriptor or address to a `ScriptBuf`.
///
/// Handles:
/// - `raw(hex)` — raw script hex (Core's `generateblock` descriptor)
/// - `addr(address)` — wrapped address
/// - bare address — parsed directly
fn resolve_output_descriptor(
    desc: &str,
    network: bitcoin::Network,
) -> Result<ScriptBuf, MineError> {
    if let Some(inner) = desc.strip_prefix("raw(").and_then(|s| s.strip_suffix(')')) {
        let bytes =
            hex::decode(inner).map_err(|e| MineError::BadAddress(format!("bad raw() hex: {e}")))?;
        return Ok(ScriptBuf::from_bytes(bytes));
    }
    let addr_str = desc
        .strip_prefix("addr(")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(desc);
    let addr: Address<bitcoin::address::NetworkUnchecked> = addr_str
        .parse()
        .map_err(|e| MineError::BadAddress(format!("{e}")))?;
    let addr = addr
        .require_network(network)
        .map_err(|e| MineError::BadAddress(format!("{e}")))?;
    Ok(addr.script_pubkey())
}

/// Build a coinbase transaction for the given height and value.
/// Whether a mined block carries a BIP 141 witness commitment. Core's
/// `GenerateCoinbaseCommitment` adds one to every block once segwit is
/// active, witness transactions or not; a signet solution (BIP 325) lives in
/// that output, so an empty block without it can never satisfy a challenge.
/// The block a template describes, coinbase paying `value` to `script`, with
/// the witness commitment when one is due. Unsolved: the nonce is zero.
pub(crate) fn unsolved_block(
    chain_state: &ChainState,
    template: &crate::mining::template::BlockTemplate,
    script: &ScriptBuf,
    value: u64,
    txs: Vec<Transaction>,
) -> Block {
    let mut coinbase_tx = build_coinbase(template.height, value, script);
    if needs_witness_commitment(chain_state, template.height, &txs) {
        let witness_root = compute_witness_root(&coinbase_tx, &txs);
        let witness_nonce = [0u8; 32];
        let mut commitment_preimage = [0u8; 64];
        commitment_preimage[..32].copy_from_slice(&witness_root);
        commitment_preimage[32..].copy_from_slice(&witness_nonce);
        let commitment = bitcoin::hashes::sha256d::Hash::hash(&commitment_preimage);
        let mut commitment_script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        commitment_script.extend_from_slice(&commitment.to_byte_array());
        coinbase_tx.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(commitment_script),
        });
        coinbase_tx.input[0].witness = Witness::from_slice(&[witness_nonce]);
    }
    bip54_coinbase(&mut coinbase_tx, chain_state.chain, template.height);

    let mut txdata = vec![coinbase_tx];
    txdata.extend(txs);
    let merkle_root = compute_merkle_root(&txdata);
    let header = Header {
        version: Version::from_consensus(template.version),
        prev_blockhash: template.prev_hash,
        merkle_root,
        time: template.cur_time,
        bits: template.bits,
        nonce: 0,
    };
    Block { header, txdata }
}

/// The structural check every generated block gets before it is solved (see
/// [`crate::mining::validity`]). `from_mempool` records the outcome against
/// the node's template health: a block of the caller's own transactions is
/// the caller's to get right.
fn check_before_solving(
    chain_state: &ChainState,
    block: &Block,
    height: u32,
    from_mempool: bool,
) -> Result<(), MineError> {
    use crate::mining::validity::{Check, CheckOrigin};
    let outcome =
        crate::mining::validity::check_block(chain_state, block, height, Check::Structural);
    if from_mempool {
        chain_state
            .template_validity()
            .record(Check::Structural, &outcome, CheckOrigin::Generate);
    }
    match outcome.verdict {
        crate::chain::state::TemplateVerdict::Invalid(reason) => {
            Err(MineError::TemplateInvalid(reason))
        }
        _ => Ok(()),
    }
}

fn needs_witness_commitment(chain_state: &ChainState, height: u32, txs: &[Transaction]) -> bool {
    crate::validation::block::segwit_active_at(chain_state.chain, height)
        || txs
            .iter()
            .any(|tx| tx.input.iter().any(|i| !i.witness.is_empty()))
}

/// BIP 54 on a coinbase built for a block at `height` on `chain`, where
/// the chain enforces it (rules 4 and 5): lock time and sequence from
/// [`coinbase_lock`](crate::mining::template::coinbase_lock), and, should
/// the coinbase be exactly 64 bytes without its witness (no witness
/// commitment, a one-byte output script), one more `OP_0` at the end of its
/// scriptSig so it is not `bad-txns-size`. Core's miner has no such guard:
/// its coinbases always carry a commitment once segwit is active. Elsewhere
/// the coinbase is left as it is.
fn bip54_coinbase(coinbase: &mut Transaction, chain: crate::chain::Chain, height: u32) {
    if !crate::validation::pow::bip54_active_at(chain, height) {
        return;
    }
    let (lock_time, sequence) = crate::mining::template::coinbase_lock(chain, height);
    coinbase.lock_time = bitcoin::absolute::LockTime::from_consensus(lock_time);
    coinbase.input[0].sequence = Sequence(sequence);
    if coinbase.base_size() == crate::chain::connect::BIP54_INVALID_TX_NONWITNESS_SIZE {
        let mut script_sig = coinbase.input[0].script_sig.to_bytes();
        script_sig.push(opcodes::OP_FALSE.to_u8());
        coinbase.input[0].script_sig = ScriptBuf::from_bytes(script_sig);
    }
}

fn build_coinbase(height: u32, value: u64, output_script: &ScriptBuf) -> Transaction {
    // BIP 34: height in coinbase scriptSig
    let height_script = Builder::new()
        .push_int(height as i64)
        .push_opcode(opcodes::OP_FALSE) // extra nonce space
        .into_script();

    let coinbase_input = TxIn {
        previous_output: OutPoint::null(),
        script_sig: height_script,
        sequence: Sequence::MAX,
        witness: Witness::new(),
    };

    let coinbase_output = TxOut {
        value: Amount::from_sat(value),
        script_pubkey: output_script.clone(),
    };

    Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::blockdata::locktime::absolute::LockTime::ZERO,
        input: vec![coinbase_input],
        output: vec![coinbase_output],
    }
}

/// Compute the merkle root from a list of transactions.
fn compute_merkle_root(txdata: &[Transaction]) -> bitcoin::TxMerkleNode {
    use bitcoin::hashes::Hash;
    let hashes: Vec<bitcoin::Txid> = txdata.iter().map(|tx| tx.compute_txid()).collect();

    if hashes.is_empty() {
        return bitcoin::TxMerkleNode::from_raw_hash(
            bitcoin::hashes::sha256d::Hash::from_byte_array([0u8; 32]),
        );
    }

    let mut current: Vec<[u8; 32]> = hashes
        .iter()
        .map(|h| h.to_raw_hash().to_byte_array())
        .collect();

    while current.len() > 1 {
        if !current.len().is_multiple_of(2) {
            let last = *current.last().unwrap();
            current.push(last);
        }
        let mut next = Vec::new();
        for i in (0..current.len()).step_by(2) {
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&current[i]);
            combined[32..].copy_from_slice(&current[i + 1]);
            let hash = bitcoin::hashes::sha256d::Hash::hash(&combined);
            next.push(hash.to_byte_array());
        }
        current = next;
    }

    bitcoin::TxMerkleNode::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
        current[0],
    ))
}

/// Compute witness root from transaction list.
/// Coinbase wtxid is defined as all zeros.
fn compute_witness_root(_coinbase: &Transaction, others: &[Transaction]) -> [u8; 32] {
    let mut hashes: Vec<[u8; 32]> = Vec::new();

    // Coinbase wtxid = 0x00...00
    hashes.push([0u8; 32]);

    // Other transactions use their wtxid, as Core's `GetWitnessHash` gives it
    // (`generateblock` can be handed one with no inputs).
    for tx in others {
        hashes.push(
            crate::validation::decode::wtxid(tx)
                .to_raw_hash()
                .to_byte_array(),
        );
    }

    // Compute merkle root from these hashes
    if hashes.is_empty() {
        return [0u8; 32];
    }

    let mut current = hashes;
    while current.len() > 1 {
        if !current.len().is_multiple_of(2) {
            let last = *current.last().unwrap();
            current.push(last);
        }
        let mut next = Vec::new();
        for i in (0..current.len()).step_by(2) {
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&current[i]);
            combined[32..].copy_from_slice(&current[i + 1]);
            let hash = bitcoin::hashes::sha256d::Hash::hash(&combined);
            next.push(hash.to_byte_array());
        }
        current = next;
    }

    current[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Network;

    use crate::chain::Chain;
    use crate::chain::state::BlockAcceptance;
    use crate::mempool::pool::QuarantineScope;

    /// A header the node can already meet must cost nothing, and one it
    /// cannot must cost the budget and then stop.
    ///
    /// The second half is what `maxtries` buys beyond Core parity: this loop
    /// had no bound at all, so a mining RPC against a target the node could
    /// not reach pinned a worker with no way to interrupt it.
    #[test]
    fn the_nonce_budget_bounds_the_grind_and_is_spent_only_on_it() {
        let mut header = Header {
            version: Version::from_consensus(0x2000_0000),
            prev_blockhash: bitcoin::BlockHash::all_zeros(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time: 1_600_000_000,
            bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff), // regtest
            nonce: 0,
        };
        let mut budget = DEFAULT_MAX_TRIES;
        assert!(solve(&mut header, &mut budget), "regtest work is reachable");

        // Core checks the current nonce before it spends anything
        // (`GenerateBlock`), so a solved header takes nothing from the budget.
        let mut untouched = 5;
        assert!(solve(&mut header, &mut untouched));
        assert_eq!(untouched, 5, "an already-solved header must cost nothing");

        // Mainnet difficulty-1 work, which regtest cannot reach: the grind
        // gives up rather than running forever.
        let mut hard = header;
        hard.bits = bitcoin::CompactTarget::from_consensus(0x1d00_ffff);
        hard.nonce = 0;
        let mut budget = 50;
        assert!(!solve(&mut hard, &mut budget), "the budget must run out");
        assert_eq!(budget, 0);
        assert_eq!(hard.nonce, 50, "one nonce per unit of budget");
    }

    /// A block that was stored but never connected confirms nothing, so the
    /// mempool must not be purged for it. Perturbation: drop the
    /// `connected_height` guard in `confirm_if_connected` and the `Stored`
    /// half fails — the transaction leaves the pool as if it had confirmed.
    #[test]
    fn a_block_that_only_stored_does_not_purge_the_mempool() {
        let dir = std::env::temp_dir().join(format!("satd-miner-stored-{}", std::process::id()));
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
        let mp = Mempool::new(1_000_000, 0);
        let addr = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";

        // Mine a real block so there is a genuine connected acceptance to
        // compare against, then put its coinbase in the pool as the stand-in
        // for a transaction the block would confirm.
        let block = mine_block(&cs, &mp, addr).unwrap();
        let tx = block.txdata[0].clone();

        let txid = mp.insert_tx_scoped_for_test(tx.clone(), QuarantineScope::acting());
        confirm_if_connected(
            &cs,
            &mp,
            &block,
            &BlockAcceptance::Stored(block.block_hash()),
        );
        assert!(
            mp.get(&txid).is_some(),
            "a stored-but-not-connected block confirms nothing; the pool must be untouched"
        );

        // The same block on the connected outcome does purge it — otherwise
        // the assertion above would hold for the wrong reason.
        confirm_if_connected(
            &cs,
            &mp,
            &block,
            &BlockAcceptance::Connected(block.block_hash()),
        );
        assert!(
            mp.get(&txid).is_none(),
            "a connected block must still purge what it confirmed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
    use crate::chain::state::AssumeValid;
    use crate::storage::db::InMemoryStore;
    use crate::storage::flatfile::FlatFileManager;
    use crate::validation::script::NoopVerifier;

    #[test]
    fn test_mine_single_block() {
        let dir = std::env::temp_dir().join(format!("satd-miner-test-{}", std::process::id()));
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
        let mp = Mempool::new(1_000_000, 0);

        // Use a regtest P2SH address (doesn't matter what for coinbase)
        // bcrt1q... format for regtest bech32
        let addr = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";

        let block = mine_block(&cs, &mp, addr).unwrap();
        assert_eq!(cs.tip_height(), 1);
        assert_eq!(cs.tip_hash(), block.block_hash());

        // Core commits to the witness root even in an empty block, and a
        // signet solution needs that output: without it an OP_TRUE
        // challenge rejects the block.
        assert_eq!(
            block.txdata[0].output.len(),
            2,
            "coinbase carries the commitment"
        );
        assert!(block.check_witness_commitment());
        crate::validation::signet::check_signet_block_solution(
            &block,
            &[0x51],
            bitcoin::constants::genesis_block(Network::Signet).block_hash(),
        )
        .expect("an empty block satisfies an OP_TRUE signet challenge");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mine_multiple_blocks() {
        let dir =
            std::env::temp_dir().join(format!("satd-miner-multi-test-{}", std::process::id()));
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
        let mp = Mempool::new(1_000_000, 0);

        let addr = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";
        let hashes = mine_blocks(&cs, &mp, addr, 10, DEFAULT_MAX_TRIES).unwrap();
        assert_eq!(hashes.len(), 10);
        assert_eq!(cs.tip_height(), 10);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mine_bad_address() {
        let dir = std::env::temp_dir().join(format!(
            "satd-miner-bad-addr-test-{}-{}",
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
        let mp = Mempool::new(1_000_000, 0);

        let result = mine_block(&cs, &mp, "not-a-valid-address");
        assert!(matches!(result, Err(MineError::BadAddress(_))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mine_wrong_network() {
        let dir = std::env::temp_dir().join(format!(
            "satd-miner-wrong-net-test-{}-{}",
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
        let mp = Mempool::new(1_000_000, 0);

        // Use a mainnet address on a regtest chain
        let mainnet_addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let result = mine_block(&cs, &mp, mainnet_addr);
        assert!(matches!(result, Err(MineError::BadAddress(_))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mined_block_valid_pow() {
        use crate::validation::pow::check_proof_of_work;

        let dir = std::env::temp_dir().join(format!(
            "satd-miner-pow-test-{}-{}",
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
        let mp = Mempool::new(1_000_000, 0);

        let addr = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202";
        let block = mine_block(&cs, &mp, addr).unwrap();

        // Verify the mined block passes proof-of-work validation
        assert!(check_proof_of_work(&block.header).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
