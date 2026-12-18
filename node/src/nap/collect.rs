//! The aggregator's intake: attestations collected from publishers, checked
//! in the design's cheapest-first order before they reach the
//! [`Aggregate`].
//!
//! 1. Size and form: already done, since an [`Attestation`] only decodes
//!    well formed.
//! 2. Already held: an attestation the set holds costs nothing more.
//! 3. The anchor, freshness, the coin and its age ([`check_chain`]). A
//!    failure here is chain state, not misbehaviour: the publisher's tip
//!    may differ. The attestation is passed over; a later pull brings it
//!    again.
//! 4. The signature, unless the verified-id cache already holds its result.
//!    Verifications are budgeted per pull ([`PULL_VERIFICATIONS`]) and
//!    across all pulls per hour ([`HOURLY_VERIFICATIONS`]). Work over
//!    either budget is deferred, not dropped, and runs when the hourly
//!    budget allows ([`Collector::drain_deferred`]). A signature that fails
//!    is misbehaviour by the peer that served it.
//! 5. The timelocks, which decide the status it is stored with.
//!
//! On a node that also publishes ([`Collector::with_own_store`]) the
//! publisher's own store is one more place attestations come from, taken
//! through the same steps under the source [`OWN_SOURCE`]: at startup, at
//! each new tip ([`Collector::sync_own`]) and whenever the store changes
//! ([`Collector::sync_own_key`]). The publisher has already verified each
//! signature, with the same check, so its result is used and no budget is
//! spent; one it has not verified yet takes the hourly budget, and waits
//! for the next tip rather than in the deferred queue. An attestation taken
//! from the store leaves the set when its `(outpoint, key)` leaves the
//! store, unless a peer served it first.
//!
//! The deferred queue is bounded ([`MAX_DEFERRED_BYTES`]): the collector
//! asks for a page only while [`Collector::has_room`], so nothing that was
//! received is ever dropped for lack of budget.

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bitcoin::hashes::sha256;
use lru::LruCache;
use parking_lot::Mutex;

use super::aggregate::{Aggregate, Inserted, OWN_SOURCE, judge};
use super::p2p::MAX_NAPATT_SIZE;
use super::publisher::{ChainSource, Publisher};
use super::validity::{Timelocks, check_chain, verify_signature};
use super::{Attestation, Rejection};

/// Signature verifications one pull may spend.
pub const PULL_VERIFICATIONS: u32 = 5_000;
/// Signature verifications all pulls together may spend per
/// [`BUDGET_WINDOW`]. A verification costs about 0.1 ms on one core, 0.3 ms
/// for a 2-of-3 multisig (measured, N9), so this is at most five or six
/// minutes of one core an hour, and a fresh aggregator can collect a full
/// default set (`-napaggregatormax`, 1,000,000) in about an hour, which is
/// also what the serving budget lets a publisher send.
pub const HOURLY_VERIFICATIONS: u32 = 1_000_000;
/// The window [`HOURLY_VERIFICATIONS`] is counted over.
pub const BUDGET_WINDOW: Duration = Duration::from_secs(60 * 60);
/// Signature results remembered by attestation id.
pub const VERIFIED_CACHE_SIZE: usize = 100_000;
/// The most serialized bytes of attestations waiting for budget.
pub const MAX_DEFERRED_BYTES: usize = 16 * MAX_NAPATT_SIZE;

/// The budgets and bounds a [`Collector`] works within. The defaults are
/// the reference values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub pull_verifications: u32,
    pub hourly_verifications: u32,
    pub max_deferred_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            pull_verifications: PULL_VERIFICATIONS,
            hourly_verifications: HOURLY_VERIFICATIONS,
            max_deferred_bytes: MAX_DEFERRED_BYTES,
        }
    }
}

/// One pull's verification budget, from [`Collector::pull_budget`].
#[derive(Debug)]
pub struct PullBudget(u32);

impl PullBudget {
    pub fn remaining(&self) -> u32 {
        self.0
    }

    /// A budget with nothing left.
    pub fn empty() -> Self {
        PullBudget(0)
    }
}

/// What one page did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Intake {
    /// New to the set.
    pub added: usize,
    /// Already held, or older than every generation kept.
    pub known: usize,
    /// Passed over on chain state (step 3).
    pub chain_state: usize,
    /// Waiting for budget.
    pub deferred: usize,
    /// Refused: a key new to an outpoint that already has
    /// [`super::aggregate::MAX_KEYS_PER_OUTPOINT`].
    pub key_limit: usize,
    /// Refused: a new `(outpoint, key)` for a set already at its most
    /// attestations.
    pub full: usize,
    /// The signature that failed, if one did. The rest of the page was not
    /// looked at: the peer that served it is misbehaving.
    pub misbehaved: Option<Rejection>,
}

/// An attestation waiting for budget, and the peer that served it.
struct Deferred {
    att: Attestation,
    source: String,
    size: usize,
}

/// Verifications spent in a window that starts with the first one.
struct Window {
    start: Instant,
    used: u32,
}

struct Budget {
    window: Option<Window>,
}

impl Budget {
    fn take(&mut self, per_window: u32, now: Instant) -> bool {
        match &mut self.window {
            Some(w) if now.saturating_duration_since(w.start) < BUDGET_WINDOW => {
                if w.used >= per_window {
                    return false;
                }
                w.used += 1;
            }
            _ if per_window == 0 => return false,
            _ => {
                self.window = Some(Window {
                    start: now,
                    used: 1,
                })
            }
        }
        true
    }
}

pub struct Collector {
    aggregate: Aggregate,
    limits: Limits,
    /// Signature results by attestation id. An id commits to the outpoint,
    /// whose scriptPubKey never changes, so a result holds for good.
    verified: Mutex<LruCache<sha256::Hash, Result<Timelocks, Rejection>>>,
    budget: Mutex<Budget>,
    deferred: Mutex<(VecDeque<Deferred>, usize)>,
    /// This node's own publisher, when it runs both roles.
    own_store: Option<Arc<Publisher>>,
    /// Held while the own store is read and the set brought in line with
    /// what was read, so that of two such passes the one that read the
    /// store later is also the one applied later. Taken before the store's
    /// and the set's own locks, and never while holding either.
    own_sync: Mutex<()>,
}

/// What bringing the set in line with the own publisher's store did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OwnSync {
    /// Attestations in the store that were new to the set.
    pub added: usize,
    /// Attestations dropped from the set because their `(outpoint, key)`
    /// left the store.
    pub removed: usize,
}

/// What a signature check came to.
enum Checked {
    Verified(Result<Timelocks, Rejection>),
    OverBudget,
}

impl Collector {
    pub fn new(aggregate: Aggregate) -> Self {
        Self::with_limits(aggregate, Limits::default())
    }

    pub fn with_limits(aggregate: Aggregate, limits: Limits) -> Self {
        Collector {
            aggregate,
            limits,
            verified: Mutex::new(LruCache::new(
                NonZeroUsize::new(VERIFIED_CACHE_SIZE).expect("nonzero"),
            )),
            budget: Mutex::new(Budget { window: None }),
            deferred: Mutex::new((VecDeque::new(), 0)),
            own_store: None,
            own_sync: Mutex::new(()),
        }
    }

    /// Count the attestations in `publisher`'s store too: this node both
    /// publishes and aggregates. [`Self::sync_own`] brings them in.
    pub fn with_own_store(mut self, publisher: Arc<Publisher>) -> Self {
        self.own_store = Some(publisher);
        self
    }

    /// Bring the set in line with the own publisher's store: take every
    /// stored attestation the set does not hold, and drop those taken from
    /// the store whose `(outpoint, key)` is no longer in it. Does nothing on
    /// a node that does not publish. Run at startup and at each new tip, so
    /// an attestation that could not be taken before (its anchor not on the
    /// chain yet, the tip moving) is tried again.
    pub fn sync_own(&self, chain: &impl ChainSource) -> OwnSync {
        let Some(publisher) = &self.own_store else {
            return OwnSync::default();
        };
        let _one_at_a_time = self.own_sync.lock();
        let stored = publisher.stored();
        let keys: std::collections::HashSet<(bitcoin::OutPoint, String)> = stored
            .iter()
            .map(|(a, _)| (a.outpoint(), a.key().to_owned()))
            .collect();
        let removed = self
            .aggregate
            .drop_from_source(OWN_SOURCE, None, |k| keys.contains(k));
        let now = Instant::now();
        let added = stored
            .into_iter()
            .filter(|(att, known)| self.take_own(chain, att.clone(), known.clone(), now))
            .count();
        OwnSync { added, removed }
    }

    /// [`Self::sync_own`] for one `(outpoint, key)`, after the publisher
    /// stored, replaced or removed its attestation.
    pub fn sync_own_key(
        &self,
        chain: &impl ChainSource,
        outpoint: bitcoin::OutPoint,
        key: &str,
    ) -> OwnSync {
        let Some(publisher) = &self.own_store else {
            return OwnSync::default();
        };
        let _one_at_a_time = self.own_sync.lock();
        match publisher.stored_for(outpoint, key) {
            Some((att, known)) => OwnSync {
                added: usize::from(self.take_own(chain, att, known, Instant::now())),
                removed: 0,
            },
            None => OwnSync {
                added: 0,
                removed: self.aggregate.drop_from_source(
                    OWN_SOURCE,
                    Some(&(outpoint, key.to_owned())),
                    |_| false,
                ),
            },
        }
    }

    /// Take one attestation from the own store, with the signature result
    /// the publisher reached if it has one. Returns whether it was added.
    fn take_own(
        &self,
        chain: &impl ChainSource,
        att: Attestation,
        known: Option<Result<Timelocks, Rejection>>,
        now: Instant,
    ) -> bool {
        let id = att.id();
        if self.aggregate.contains(&id) {
            return false;
        }
        if let Some(known) = known {
            let mut verified = self.verified.lock();
            if !verified.contains(&id) {
                verified.put(id, known);
            }
        }
        matches!(
            self.take(chain, OWN_SOURCE, att, None, now, false),
            Taken::Added
        )
    }

    pub fn aggregate(&self) -> &Aggregate {
        &self.aggregate
    }

    /// A new pull's verification budget.
    pub fn pull_budget(&self) -> PullBudget {
        PullBudget(self.limits.pull_verifications)
    }

    /// Whether the deferred queue has room for a whole page, so that one
    /// more may be asked for.
    pub fn has_room(&self) -> bool {
        self.deferred.lock().1 + MAX_NAPATT_SIZE <= self.limits.max_deferred_bytes
    }

    /// Attestations waiting for budget.
    pub fn deferred_len(&self) -> usize {
        self.deferred.lock().0.len()
    }

    /// Take one page served by `source`, spending `pull`'s budget.
    pub fn intake(
        &self,
        chain: &impl ChainSource,
        source: &str,
        page: Vec<Attestation>,
        pull: &mut PullBudget,
        now: Instant,
    ) -> Intake {
        let mut out = Intake::default();
        for att in page {
            match self.take(chain, source, att, Some(pull), now, true) {
                Taken::Added => out.added += 1,
                Taken::Known => out.known += 1,
                Taken::ChainState => out.chain_state += 1,
                Taken::Deferred => out.deferred += 1,
                Taken::KeyLimit => out.key_limit += 1,
                Taken::Full => out.full += 1,
                Taken::Misbehaved(r) => {
                    out.misbehaved = Some(r);
                    break;
                }
            }
        }
        out
    }

    /// Verify deferred attestations, oldest first, while the hourly budget
    /// allows. Returns the peers whose deferred attestations failed their
    /// signature, with the failure, for the caller to discourage.
    pub fn drain_deferred(
        &self,
        chain: &impl ChainSource,
        now: Instant,
    ) -> Vec<(String, Rejection)> {
        let mut bad = Vec::new();
        loop {
            let next = {
                let mut q = self.deferred.lock();
                let next = q.0.pop_front();
                if let Some(d) = &next {
                    q.1 -= d.size;
                }
                next
            };
            let Some(d) = next else { break };
            match self.take(chain, &d.source, d.att.clone(), None, now, true) {
                Taken::Misbehaved(r) => bad.push((d.source, r)),
                Taken::Deferred => {
                    // `take` queued it again at the back; put it back in
                    // front and stop until the budget refills.
                    let mut q = self.deferred.lock();
                    if let Some(again) = q.0.pop_back() {
                        q.0.push_front(again);
                    }
                    break;
                }
                _ => {}
            }
        }
        bad
    }

    /// Steps 2 to 5 for one attestation. Work that has to wait joins the
    /// deferred queue if `queue`; otherwise the caller offers it again.
    fn take(
        &self,
        chain: &impl ChainSource,
        source: &str,
        att: Attestation,
        pull: Option<&mut PullBudget>,
        now: Instant,
        queue: bool,
    ) -> Taken {
        let defer = |att: Attestation| match queue {
            true => self.defer(att, source),
            false => Taken::Deferred,
        };
        let id = att.id();
        if self.aggregate.contains(&id) {
            return Taken::Known;
        }
        let coin = match chain.read(&|v| check_chain(&att, v)) {
            Some(Ok(coin)) => coin,
            Some(Err(_)) => return Taken::ChainState,
            // The chain would not hold still: try again with the budget.
            None => return defer(att),
        };
        let locks = match self.check_signature(&att, &id, &coin.script_pubkey, pull, now) {
            Checked::OverBudget => return defer(att),
            Checked::Verified(Ok(locks)) => locks,
            Checked::Verified(Err(r)) if r.is_chain_state() => return Taken::ChainState,
            Checked::Verified(Err(r)) => return Taken::Misbehaved(r),
        };
        let Some(status) = chain.read(&|v| judge(&att, &locks, v)) else {
            return defer(att);
        };
        match self.aggregate.insert(att, locks, source.to_owned(), status) {
            Inserted::Added => Taken::Added,
            Inserted::Duplicate | Inserted::TooOld => Taken::Known,
            Inserted::KeyLimit => Taken::KeyLimit,
            Inserted::Full => Taken::Full,
        }
    }

    fn check_signature(
        &self,
        att: &Attestation,
        id: &sha256::Hash,
        script: &bitcoin::ScriptBuf,
        pull: Option<&mut PullBudget>,
        now: Instant,
    ) -> Checked {
        if let Some(cached) = self.verified.lock().get(id) {
            return Checked::Verified(cached.clone());
        }
        if pull.as_ref().is_some_and(|p| p.0 == 0) {
            return Checked::OverBudget;
        }
        if !self
            .budget
            .lock()
            .take(self.limits.hourly_verifications, now)
        {
            return Checked::OverBudget;
        }
        if let Some(p) = pull {
            p.0 -= 1;
        }
        let result = verify_signature(att, script);
        self.verified.lock().put(*id, result.clone());
        Checked::Verified(result)
    }

    fn defer(&self, att: Attestation, source: &str) -> Taken {
        let size = att.to_bytes().len();
        let mut q = self.deferred.lock();
        q.1 += size;
        q.0.push_back(Deferred {
            att,
            source: source.to_owned(),
            size,
        });
        Taken::Deferred
    }
}

enum Taken {
    Added,
    Known,
    ChainState,
    Deferred,
    KeyLimit,
    Full,
    Misbehaved(Rejection),
}
