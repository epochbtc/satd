//! Regtest blocks to move a test chainstate with, for tests that need a
//! chain of some height or need it to change under a request.

use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash as _;
use bitcoin::pow::CompactTarget;
use bitcoin::{
    Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    transaction,
};
use node::chain::state::ChainState;

/// The script every test coinbase pays: P2WSH of `OP_TRUE`, standard, and
/// spent by [`anyone_can_spend_witness`].
pub fn anyone_can_spend() -> ScriptBuf {
    ScriptBuf::new_p2wsh(&ScriptBuf::from_bytes(vec![0x51]).wscript_hash())
}

/// The witness that spends [`anyone_can_spend`].
pub fn anyone_can_spend_witness() -> Witness {
    Witness::from_slice(&[vec![0x51u8]])
}

/// A regtest block on `parent` at `height`: a coinbase, then `txs`. `salt`
/// goes into the coinbase, so two blocks at one height on one parent differ.
pub fn regtest_block(parent: BlockHash, height: u32, salt: u32, txs: Vec<Transaction>) -> Block {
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
        output: vec![TxOut {
            value: Amount::from_sat(5_000_000_000),
            script_pubkey: anyone_can_spend(),
        }],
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

/// Connect a block holding `txs` on the current tip and return it.
pub fn extend_tip_with(chain: &ChainState, salt: u32, txs: Vec<Transaction>) -> Block {
    let (tip, height) = chain.tip_snapshot();
    let block = regtest_block(tip, height + 1, salt, txs);
    chain.accept_block(&block).expect("connect test block");
    assert_eq!(
        chain.tip_snapshot().0,
        block.block_hash(),
        "the block became the tip"
    );
    block
}

/// Connect a coinbase-only block on the current tip and return its hash.
pub fn extend_tip(chain: &ChainState, salt: u32) -> BlockHash {
    extend_tip_with(chain, salt, Vec::new()).block_hash()
}

/// The test binary's allocator: the system one, counting the bytes this
/// thread holds, so a test can bound what one call allocates.
#[global_allocator]
static COUNTING: CountingAlloc = CountingAlloc;

pub struct CountingAlloc;

thread_local! {
    static HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PEAK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn held_grew(by: usize) {
    let _ = HELD.try_with(|h| {
        let now = h.get().saturating_add(by);
        h.set(now);
        let _ = PEAK.try_with(|p| p.set(p.get().max(now)));
    });
}

fn held_shrank(by: usize) {
    let _ = HELD.try_with(|h| h.set(h.get().saturating_sub(by)));
}

// SAFETY: every call goes straight to `System`; the counters are
// const-initialised thread-locals, which never allocate.
unsafe impl std::alloc::GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        held_grew(layout.size());
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        held_shrank(layout.size());
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
        held_grew(layout.size());
        unsafe { std::alloc::System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, new_size: usize) -> *mut u8 {
        held_shrank(layout.size());
        held_grew(new_size);
        unsafe { std::alloc::System.realloc(ptr, layout, new_size) }
    }
}

/// The most bytes this thread held at once while `f` ran, above what it
/// held when `f` started.
pub fn peak_allocated_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let start = HELD.with(|h| h.get());
    PEAK.with(|p| p.set(start));
    let out = f();
    let peak = PEAK.with(|p| p.get());
    (out, peak - start)
}
