//! A regtest chain with spendable coins, its mempool wired, and a reorg that
//! can be held inside its settling window: for tests of readers that must
//! not answer between a reorg's disconnect and its mempool re-add (#1455,
//! #1459).

use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};

use bitcoin::{
    Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};

use crate::chain::state::ChainState;
use crate::chain::state::tests::{build_test_block, make_chain_state};
use crate::mempool::pool::{Mempool, TxSource};
use crate::validation::script::NoopVerifier;

/// P2WSH of `OP_TRUE`: standard, and spent by [`anyone_can_spend_witness`].
pub(crate) fn anyone_can_spend() -> ScriptBuf {
    ScriptBuf::new_p2wsh(&ScriptBuf::from_bytes(vec![0x51]).wscript_hash())
}

fn anyone_can_spend_witness() -> Witness {
    Witness::from_slice(&[vec![0x51u8]])
}

/// A transaction spending `prev` into one [`anyone_can_spend`] output of
/// `value`.
pub(crate) fn spend(prev: OutPoint, value: Amount) -> Transaction {
    spend_to(prev, value, anyone_can_spend())
}

/// A transaction spending `prev` (an [`anyone_can_spend`] output) into one
/// output of `value` paying `script`.
pub(crate) fn spend_to(prev: OutPoint, value: Amount, script: ScriptBuf) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prev,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: anyone_can_spend_witness(),
        }],
        output: vec![TxOut {
            value,
            script_pubkey: script,
        }],
    }
}

/// A block on `parent` whose coinbase pays [`anyone_can_spend`], then `txs`,
/// with the witness commitment they need.
fn block_with(parent: BlockHash, height: u32, txs: Vec<Transaction>) -> Block {
    let mut block = build_test_block(parent, height, 1_708_000_000 + 600 * height);
    block.txdata[0].output[0].script_pubkey = anyone_can_spend();
    block.txdata.extend(txs);
    if block.txdata.len() > 1 {
        // BIP 141: an all-zero reserved value as the coinbase's witness.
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

/// Connect a block holding `txs` on the tip. The connect takes them out of
/// the mempool.
pub(crate) fn confirm(cs: &ChainState, txs: Vec<Transaction>) -> Block {
    let (tip, height) = cs.tip_snapshot();
    let block = block_with(tip, height + 1, txs);
    cs.accept_block(&block).expect("connect test block");
    assert_eq!(
        cs.tip_hash(),
        block.block_hash(),
        "the block became the tip"
    );
    block
}

/// A chain of 101 blocks whose first coinbase, paying
/// [`anyone_can_spend`], is mature, and a mempool wired to it. Returns the
/// chain, its mempool, the datadir and that coinbase's output.
pub(crate) fn mature_chain() -> (
    ChainState,
    Arc<Mempool>,
    std::path::PathBuf,
    TxOut,
    OutPoint,
) {
    let (cs, dir) = make_chain_state();
    let mempool = Arc::new(Mempool::new(1_000_000, 0));
    cs.set_mempool(mempool.clone());
    let first = confirm(&cs, Vec::new());
    for _ in 0..100 {
        confirm(&cs, Vec::new());
    }
    let coin = OutPoint {
        txid: first.txdata[0].compute_txid(),
        vout: 0,
    };
    (cs, mempool, dir, first.txdata[0].output[0].clone(), coin)
}

/// Admit `tx` to `mempool`.
pub(crate) fn admit(cs: &ChainState, mempool: &Mempool, tx: Transaction) {
    mempool
        .accept_transaction(tx, cs, &NoopVerifier, TxSource::Rpc, false)
        .expect("into the mempool");
}

/// A reorg held inside its mempool re-add, on its own thread: the
/// disconnected block's transactions are out of the chain and not yet back
/// in the mempool.
pub(crate) struct HeldReorg {
    release: Option<Sender<()>>,
    reorg: Option<std::thread::JoinHandle<()>>,
    cs: Arc<ChainState>,
}

impl HeldReorg {
    /// Invalidate the tip of `cs` and hold the reorg in its re-add.
    pub(crate) fn invalidate_tip(cs: Arc<ChainState>) -> Self {
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = parking_lot::Mutex::new(release_rx);
        cs.set_reorg_readd_hook(Some(Arc::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().recv();
        })));
        let tip = cs.tip_hash();
        let reorging = cs.clone();
        let reorg = std::thread::spawn(move || {
            reorging.invalidate_block(tip).expect("invalidated");
        });
        wait(&entered, "the reorg reaches its re-add");
        Self {
            release: Some(release),
            reorg: Some(reorg),
            cs,
        }
    }

    /// Let the reorg finish once a `settled_read` caller is waiting on it,
    /// or after a few seconds if none comes (a reader that does not wait).
    pub(crate) fn release_once_awaited(self) {
        self.release_after_awaited(std::time::Duration::ZERO);
    }

    /// [`Self::release_once_awaited`], holding the reorg in its window for
    /// `hold` more once a caller is waiting on it.
    pub(crate) fn release_after_awaited(mut self, hold: std::time::Duration) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while self.cs.settled_read_waiters() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        std::thread::sleep(hold);
        self.finish();
    }

    fn finish(&mut self) {
        drop(self.release.take());
        if let Some(reorg) = self.reorg.take() {
            reorg.join().expect("the reorg finished");
        }
        self.cs.set_reorg_readd_hook(None);
    }
}

impl Drop for HeldReorg {
    fn drop(&mut self) {
        // A failed assertion must not leave the reorg thread held.
        drop(self.release.take());
        if let Some(reorg) = self.reorg.take() {
            let _ = reorg.join();
        }
    }
}

fn wait(rx: &Receiver<()>, what: &str) {
    rx.recv_timeout(std::time::Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("timed out waiting: {what}"));
}
