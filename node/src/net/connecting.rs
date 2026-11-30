//! The block announced before it was connected, and the peers whose
//! `getdata` waits for the connect to end (#1462).
//!
//! A block that extends the tip is announced to high-bandwidth peers before
//! it is connected (`PeerManager::fast_announce`). A `getdata` for it that
//! arrives before the connect ends finds a block that is not on the active
//! chain. Core's `ProcessGetBlockData` (v32.1 `net_processing.cpp:2580-2609`)
//! runs `ActivateBestChain` there, then applies its relay check. The P2P
//! loop must not wait for a connect, so here the entry stays first in the
//! peer's `getdata` backlog and is looked at again once the connect has
//! ended, under the same check: a block that failed to connect is refused
//! then as it always was.
//!
//! Nothing is copied. The backlog a waiting peer has is the one request it
//! could send before its messages stopped being read, and all that is kept
//! here is its id, at most [`MAX_WAITING`] of them.

use std::collections::HashSet;

use bitcoin::BlockHash;

use crate::net::peer::PeerId;

/// The most peers that wait at once. More than `-maxconnections` can be; a
/// peer past it is answered as if the block were not being connected.
pub const MAX_WAITING: usize = 4096;

/// What [`Connecting::defer`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defer {
    /// The peer is resumed when the connect ends.
    Waiting,
    /// The connect ended meanwhile: look at the block again.
    Ended,
    /// Too many peers wait already.
    Full,
}

#[derive(Debug, Default)]
struct State {
    block: Option<BlockHash>,
    /// Peers waiting for `block`.
    waiting: HashSet<PeerId>,
    /// Peers whose wait is over, for the P2P loop to take.
    ready: HashSet<PeerId>,
}

/// See the module docs. The lock is held for a few instructions at a time
/// and nothing is called under it: a block connect takes it while holding
/// the chain's accept lock.
#[derive(Debug, Default)]
pub struct Connecting {
    state: parking_lot::Mutex<State>,
    /// Run by [`Self::defer`] first, as if it happened on another thread.
    #[cfg(test)]
    pub before_defer: parking_lot::Mutex<Option<fn(&Connecting)>>,
}

impl Connecting {
    /// `block` is about to be announced, and connected after that.
    pub fn begin(&self, block: BlockHash) {
        let mut s = self.state.lock();
        let left = std::mem::take(&mut s.waiting);
        s.ready.extend(left);
        s.block = Some(block);
    }

    /// `block`'s connect has ended, one way or the other. Returns whether
    /// anyone waits to be resumed.
    pub fn end(&self, block: &BlockHash) -> bool {
        let mut s = self.state.lock();
        if s.block == Some(*block) {
            s.block = None;
            let waiting = std::mem::take(&mut s.waiting);
            s.ready.extend(waiting);
        }
        !s.ready.is_empty()
    }

    /// Whether `block` was announced and its connect has not ended.
    pub fn is(&self, block: &BlockHash) -> bool {
        self.state.lock().block == Some(*block)
    }

    /// Peer `id` waits for `block`'s connect to end.
    pub fn defer(&self, id: PeerId, block: &BlockHash) -> Defer {
        #[cfg(test)]
        {
            let run = self.before_defer.lock().take();
            if let Some(run) = run {
                run(self);
            }
        }
        let mut s = self.state.lock();
        if s.block != Some(*block) {
            return Defer::Ended;
        }
        if s.waiting.len() >= MAX_WAITING && !s.waiting.contains(&id) {
            return Defer::Full;
        }
        s.waiting.insert(id);
        Defer::Waiting
    }

    /// The peers whose wait is over.
    pub fn take_ready(&self) -> HashSet<PeerId> {
        std::mem::take(&mut self.state.lock().ready)
    }

    /// The peer is gone.
    pub fn forget(&self, id: PeerId) {
        let mut s = self.state.lock();
        s.waiting.remove(&id);
        s.ready.remove(&id);
    }

    /// Every peer is gone.
    pub fn forget_all(&self) {
        let mut s = self.state.lock();
        s.waiting.clear();
        s.ready.clear();
    }

    #[cfg(test)]
    pub fn end_current(&self) {
        let block = self.state.lock().block;
        if let Some(block) = block {
            self.end(&block);
        }
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.state.lock().waiting.len()
    }
}

#[cfg(test)]
#[path = "connecting_tests.rs"]
mod tests;
