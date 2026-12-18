//! An Esplora state over a real regtest chainstate, and regtest blocks to
//! move it with, for tests that need the chain to change under a request.

use std::sync::Arc;

use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash as _;
use bitcoin::pow::CompactTarget;
use bitcoin::{
    Amount, Block, BlockHash, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness, transaction,
};
use node::chain::Chain;
use node::chain::state::{AssumeValid, ChainState};
use node::mempool::fee::FeeEstimator;
use node::mempool::pool::Mempool;
use node::storage::db::InMemoryStore;
use node::storage::flatfile::FlatFileManager;
use node::validation::script::NoopVerifier;
use node_index::{
    AddressIndex, HistoryEntry, IndexError, MempoolHistoryEntry, Scripthash, SpendIndex,
    SpendingRef, StatusUpdate, SubscribeError, Utxo,
};
use tokio::sync::{Semaphore, broadcast};

use crate::config::EsploraConfig;
use crate::state::EsploraState;

/// An index with no history for any script.
pub struct EmptyIndex;

impl AddressIndex for EmptyIndex {
    fn confirmed_history(&self, _sh: &Scripthash) -> Result<Vec<HistoryEntry>, IndexError> {
        Ok(Vec::new())
    }
    fn mempool_history(&self, _sh: &Scripthash) -> Vec<MempoolHistoryEntry> {
        Vec::new()
    }
    fn balance(&self, _sh: &Scripthash) -> Result<(u64, i64), IndexError> {
        Ok((0, 0))
    }
    fn utxos(&self, _sh: &Scripthash) -> Result<Vec<Utxo>, IndexError> {
        Ok(Vec::new())
    }
    fn subscribe(
        &self,
        _sh: Scripthash,
    ) -> Result<broadcast::Receiver<StatusUpdate>, SubscribeError> {
        Ok(broadcast::channel(4).1)
    }
}

/// A spend index with no spends.
pub struct NoSpends;

impl SpendIndex for NoSpends {
    fn spend_of(&self, _outpoint: &OutPoint) -> Result<Option<SpendingRef>, IndexError> {
        Ok(None)
    }
    fn spends_of_tx(&self, _txid: &Txid) -> Result<Vec<(u32, SpendingRef)>, IndexError> {
        Ok(Vec::new())
    }
}

struct NoBroadcast;

impl node::net::manager::TxBroadcaster for NoBroadcast {
    fn submit_and_announce(
        &self,
        _tx: Transaction,
        _source: node::mempool::pool::TxSource,
        _allow_quarantined: bool,
    ) -> Result<Txid, node::mempool::pool::MempoolError> {
        unreachable!("no test broadcasts")
    }

    fn announce(&self, _txid: Txid) {
        unreachable!("no test broadcasts")
    }
}

/// An Esplora state over a regtest chainstate holding only genesis.
pub fn regtest_state() -> (EsploraState, tempfile::TempDir) {
    let dir = tempfile::TempDir::new().unwrap();
    let chain = Arc::new(
        ChainState::new(
            Box::new(InMemoryStore::new()),
            FlatFileManager::new(&dir.path().join("blocks")).unwrap(),
            Chain::Regtest,
            Box::new(NoopVerifier),
            AssumeValid::Disabled,
            16,
            1,
            Default::default(),
            Default::default(),
            Default::default(),
        )
        .unwrap(),
    );
    let state = EsploraState {
        chain,
        mempool: Arc::new(Mempool::new(1_000_000, 0)),
        tx_broadcaster: Arc::new(NoBroadcast),
        address_index: Arc::new(EmptyIndex),
        spend_index: Arc::new(NoSpends),
        fee_estimator: Arc::new(FeeEstimator::new()),
        network: Network::Regtest,
        config: Arc::new(EsploraConfig::default()),
        sse_semaphore: Arc::new(Semaphore::new(16)),
        work_permits: None,
    };
    (state, dir)
}

/// A coinbase-only regtest block on `parent` at `height`. `salt` goes into
/// the coinbase, so two blocks at one height on one parent differ.
pub fn regtest_block(parent: BlockHash, height: u32, salt: u32) -> Block {
    let payout = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_op_return([]),
    };
    build_block(parent, height, salt, payout, Vec::new())
}

/// The script [`spendable_block`]'s coinbase pays: P2WSH of `OP_TRUE`,
/// standard, and spent by [`anyone_can_spend_witness`].
pub fn anyone_can_spend() -> ScriptBuf {
    ScriptBuf::new_p2wsh(&ScriptBuf::from_bytes(vec![0x51]).wscript_hash())
}

/// The witness that spends [`anyone_can_spend`].
pub fn anyone_can_spend_witness() -> Witness {
    Witness::from_slice(&[vec![0x51u8]])
}

/// A regtest block whose coinbase pays the height's subsidy to
/// [`anyone_can_spend`], then `txs`.
pub fn spendable_block(parent: BlockHash, height: u32, salt: u32, txs: Vec<Transaction>) -> Block {
    let payout = TxOut {
        value: Amount::from_sat(node::chain::connect::block_subsidy(Chain::Regtest, height)),
        script_pubkey: anyone_can_spend(),
    };
    build_block(parent, height, salt, payout, txs)
}

fn build_block(
    parent: BlockHash,
    height: u32,
    salt: u32,
    payout: TxOut,
    txs: Vec<Transaction>,
) -> Block {
    let time = 1_708_000_000 + 600 * height + salt;
    let coinbase = Transaction {
        version: transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: bitcoin::script::Builder::new()
                .push_int(height as i64)
                .push_int(salt as i64)
                .push_opcode(bitcoin::opcodes::OP_FALSE)
                .into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![payout],
    };
    let mut txdata = vec![coinbase];
    txdata.extend(txs);
    let mut block = Block {
        header: Header {
            version: Version::from_consensus(4),
            prev_blockhash: parent,
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txdata,
    };
    if block
        .txdata
        .iter()
        .skip(1)
        .any(|tx| tx.input.iter().any(|i| !i.witness.is_empty()))
    {
        // BIP 141: the coinbase commits to the witnesses, with an all-zero
        // reserved value as its own witness.
        let reserved = [0u8; 32];
        block.txdata[0].input[0].witness = Witness::from_slice(&[reserved]);
        let root = block.witness_root().expect("txdata is not empty");
        let commitment = Block::compute_witness_commitment(&root, &reserved);
        let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        script.extend_from_slice(commitment.as_ref());
        block.txdata[0].output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(script),
        });
    }
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    let target = block.header.target();
    while !target.is_met_by(block.block_hash()) {
        block.header.nonce += 1;
    }
    block
}

/// Connect a block on the current tip and return its hash.
pub fn extend_tip(chain: &ChainState, salt: u32) -> BlockHash {
    let (tip, height) = chain.tip_snapshot();
    let block = regtest_block(tip, height + 1, salt);
    chain.accept_block(&block).expect("connect test block");
    assert_eq!(
        chain.tip_snapshot().0,
        block.block_hash(),
        "the block became the tip"
    );
    block.block_hash()
}

/// A spend of a mature coinbase paying [`anyone_can_spend`], in the mempool
/// of `state`, whose chain is grown to 101 blocks for it. The spend pays
/// [`anyone_can_spend`] too, so one script funds and spends. Returns the
/// coin and the spend.
pub fn spend_in_mempool(state: &EsploraState) -> (OutPoint, Transaction) {
    let chain = &state.chain;
    chain.set_mempool(state.mempool.clone());
    let first = spendable_block(chain.tip_hash(), 1, 0, Vec::new());
    chain.accept_block(&first).unwrap();
    for salt in 0..100 {
        extend_tip(chain, salt);
    }
    let coin = OutPoint {
        txid: first.txdata[0].compute_txid(),
        vout: 0,
    };
    let spend = Transaction {
        version: transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: anyone_can_spend_witness(),
        }],
        output: vec![TxOut {
            value: first.txdata[0].output[0].value - Amount::from_sat(10_000),
            script_pubkey: anyone_can_spend(),
        }],
    };
    state
        .mempool
        .accept_transaction(
            spend.clone(),
            chain,
            &NoopVerifier,
            node::mempool::pool::TxSource::Rpc,
            false,
        )
        .expect("into the mempool");
    (coin, spend)
}

/// Connect a block holding `txs` on the tip. With the mempool wired, as
/// [`spend_in_mempool`] wires it, the connect takes them out of it.
pub fn confirm(chain: &ChainState, txs: Vec<Transaction>) -> Block {
    let (tip, height) = chain.tip_snapshot();
    let block = spendable_block(tip, height + 1, 7, txs);
    chain.accept_block(&block).expect("connect test block");
    block
}
