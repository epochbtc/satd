//! Mempool event stream — broadcast to subscribemempool clients and
//! tapped into a bounded ring for MCP snapshot consumption.
//!
//! Emitted on every state transition the mempool performs:
//! tx enters, is confirmed in a block, is evicted (mempool full /
//! expired), or is replaced by a higher-fee RBF candidate. Consumers
//! are best-effort — a slow subscriber that can't keep up with the
//! broadcast will see `RecvError::Lagged` and miss events, but the
//! mempool's consensus path never blocks on broadcast send.

use std::sync::Arc;

use bitcoin::{BlockHash, Transaction, Txid};
use serde::Serialize;

/// Reason a mempool tx was evicted by policy (distinct from confirmed
/// / replaced removals, which have their own event variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvictReason {
    /// Evicted by `evict_lowest_fee_entries` to free space for a new tx.
    FullPool,
    /// Evicted by `remove_expired` because it aged past `expiry_secs`.
    Expiry,
    /// A block connected that spends inputs this tx also spends — the
    /// chain, not policy, retired the tx. Distinct from `FullPool` so
    /// operators aren't misled into thinking the mempool is under
    /// pressure.
    BlockConflict,
    /// Evicted from the **quarantine class** because that class's own byte
    /// budget (`quarantinemempool`) overflowed — fee-rate eviction within the
    /// held set. Distinct from `FullPool` (the acting class) so per-class
    /// pressure is legible. Inert until a policy is loaded (PR 4c).
    Policy,
    /// Evicted by `remove_for_reorg` because a chain reorganization made the
    /// transaction invalid — locktime no longer satisfied (MTP moved
    /// backwards), coinbase input became immature, BIP 68 sequence lock
    /// unsatisfied, or an input no longer exists in the UTXO set. Mirrors
    /// Bitcoin Core's `removeForReorg`.
    Reorg,
}

impl EvictReason {
    /// Stable snake_case wire string (matches the serde representation).
    pub fn as_str(&self) -> &'static str {
        match self {
            EvictReason::FullPool => "full_pool",
            EvictReason::Expiry => "expiry",
            EvictReason::BlockConflict => "block_conflict",
            EvictReason::Policy => "policy",
            EvictReason::Reorg => "reorg",
        }
    }
}

/// Event emitted on a mempool state transition. Serialized to the WS
/// subscription payload verbatim (the `kind` tag discriminates).
///
/// The `mempool_sequence` and `raw_tx` fields are in-process only: they are
/// `#[serde(skip)]`, the gRPC mapping does not carry them, and no streaming
/// wire format changes because of them. They exist for the Bitcoin
/// Core-compatible ZMQ publisher (`-zmqpub*`), whose `sequence` topic reports
/// Core's mempool sequence number and whose `rawtx` topic needs the
/// transaction even when it has already left the mempool by the time the
/// event is published.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MempoolEvent {
    /// Transaction accepted into the mempool.
    Enter {
        txid: Txid,
        fee: u64,
        vsize: u64,
        fee_rate_sat_per_kvb: u64,
        time: u64,
        /// The mempool sequence number this addition took: the counter
        /// `getrawmempool(false, true)` reports, read *before* the addition
        /// incremented it, as Core's `sequence` ZMQ topic carries it.
        #[serde(skip)]
        mempool_sequence: u64,
        /// The transaction, captured at admission. `Some` only while
        /// [`Mempool::set_emit_raw_tx`](crate::mempool::pool::Mempool::set_emit_raw_tx)
        /// is on, which a `-zmqpubrawtx` publisher turns on.
        #[serde(skip)]
        raw_tx: Option<Arc<Transaction>>,
        /// The value of the output each input spends, in input order,
        /// captured at admission, where the spent outputs are in hand. The
        /// address index takes them from here: looking the outputs up again
        /// once the event is read can miss a parent that confirmed or was
        /// reorged out in between (#1459). In-process only, like `raw_tx`.
        /// `None` from an emitter without them; the index then looks them up.
        #[serde(skip)]
        prev_amounts: Option<Arc<[u64]>>,
    },
    /// Transaction confirmed in a block and removed from the mempool.
    LeaveConfirmed {
        txid: Txid,
        block_hash: BlockHash,
        height: u32,
        /// The mempool sequence number the removal took (see `Enter`).
        #[serde(skip)]
        mempool_sequence: u64,
    },
    /// Transaction removed by policy (not confirmation, not replacement).
    LeaveEvicted {
        txid: Txid,
        reason: EvictReason,
        /// The mempool sequence number the removal took (see `Enter`).
        #[serde(skip)]
        mempool_sequence: u64,
    },
    /// Transaction replaced by a conflicting RBF candidate. `replacing_txid`
    /// is the txid of the incoming tx that caused the eviction.
    LeaveReplaced {
        txid: Txid,
        replacing_txid: Txid,
        /// The mempool sequence number the removal took (see `Enter`).
        #[serde(skip)]
        mempool_sequence: u64,
    },
}

impl MempoolEvent {
    pub fn txid(&self) -> &Txid {
        match self {
            Self::Enter { txid, .. }
            | Self::LeaveConfirmed { txid, .. }
            | Self::LeaveEvicted { txid, .. }
            | Self::LeaveReplaced { txid, .. } => txid,
        }
    }

    /// The mempool sequence number the transition took (see
    /// [`MempoolEvent::Enter`]).
    pub fn mempool_sequence(&self) -> u64 {
        match self {
            Self::Enter {
                mempool_sequence, ..
            }
            | Self::LeaveConfirmed {
                mempool_sequence, ..
            }
            | Self::LeaveEvicted {
                mempool_sequence, ..
            }
            | Self::LeaveReplaced {
                mempool_sequence, ..
            } => *mempool_sequence,
        }
    }

    /// This event without the captured transaction and spent output values,
    /// for buffers that keep events around after they are published: a ring
    /// of `Enter`s must not pin a few hundred transactions in memory for a
    /// reader that only wants their txids.
    pub fn without_raw_tx(&self) -> Self {
        let mut ev = self.clone();
        if let Self::Enter {
            raw_tx,
            prev_amounts,
            ..
        } = &mut ev
        {
            *raw_tx = None;
            *prev_amounts = None;
        }
        ev
    }
}

/// Quarantine-class lifecycle event, carried on a **separate** broadcast channel
/// from [`MempoolEvent`] (design §10): the default mempool stream reflects the
/// *acting* class only — a quarantined admission emits no `Enter` — so quarantine
/// transitions are surfaced here for explicit, opt-in subscribers. PR 4c places
/// held entries; PR 4d emits this on placement; PR 6 adds `Promoted`/`Demoted`
/// on reload and PR 7 builds the operator-facing subscription surface.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuarantineEvent {
    /// A transaction was admitted into the quarantine class. `rule` is the
    /// matching `quarantine` rule (or the marker for an infectious-ancestor
    /// inheritance); `relay`/`template` are the withheld scopes.
    Quarantined {
        txid: Txid,
        rule: String,
        relay: bool,
        template: bool,
        time: u64,
    },
    /// A ruleset reload (§8) left a transaction in the quarantine class with a
    /// *different* held scope than before: either a previously-acting tx moved
    /// *into* quarantine, or an already-held tx's scope changed (e.g. relay
    /// recovered but template still withheld) without fully clearing. Distinct
    /// from [`Self::Quarantined`] (admission-time placement) so dashboards can
    /// tell a fresh hold from a policy change that re-scoped already-admitted
    /// traffic. `rule`/`relay`/`template` carry the new held scope, as for
    /// `Quarantined`; subscribers should treat this as "the current held scope
    /// is now X" rather than strictly a downgrade. A move that *fully* clears the
    /// scope is reported as [`Self::Promoted`] instead.
    Demoted {
        txid: Txid,
        rule: String,
        relay: bool,
        template: bool,
        time: u64,
    },
    /// A ruleset reload (§8) moved a transaction *out of* the quarantine class
    /// (scope fully cleared — it is acting again, I9). Subscribers re-surface it
    /// on the acting stream; the relay paths re-announce it via the bounded
    /// promotion queue (PR 6b).
    Promoted { txid: Txid, time: u64 },
}

impl QuarantineEvent {
    pub fn txid(&self) -> &Txid {
        match self {
            Self::Quarantined { txid, .. }
            | Self::Demoted { txid, .. }
            | Self::Promoted { txid, .. } => txid,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    fn tx(byte: u8) -> Txid {
        let mut b = [0u8; 32];
        b[0] = byte;
        Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(b))
    }

    fn bh(byte: u8) -> BlockHash {
        let mut b = [0u8; 32];
        b[0] = byte;
        BlockHash::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(b))
    }

    #[test]
    fn enter_serializes_with_snake_case_kind() {
        let ev = MempoolEvent::Enter {
            txid: tx(1),
            fee: 100,
            vsize: 250,
            fee_rate_sat_per_kvb: 400,
            time: 1_700_000_000,
            mempool_sequence: 1,
            raw_tx: None,
            prev_amounts: None,
        };
        let j = serde_json::to_value(&ev).unwrap();
        assert_eq!(j["kind"], "enter");
        assert_eq!(j["fee"], 100);
        assert_eq!(j["vsize"], 250);
    }

    /// The fields the Core-compatible ZMQ publisher reads are in-process only:
    /// no JSON carrier (WS, SSE, the `nodeevent` ZMQ topic) may start sending
    /// them, or a subscriber pinned to the documented shape would see new keys.
    #[test]
    fn mempool_event_internal_fields_not_serialized() {
        let raw = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let events = [
            MempoolEvent::Enter {
                txid: tx(1),
                fee: 100,
                vsize: 250,
                fee_rate_sat_per_kvb: 400,
                time: 1_700_000_000,
                mempool_sequence: 7,
                raw_tx: Some(Arc::new(raw)),
                prev_amounts: None,
            },
            MempoolEvent::LeaveConfirmed {
                txid: tx(2),
                block_hash: bh(9),
                height: 42,
                mempool_sequence: 8,
            },
            MempoolEvent::LeaveEvicted {
                txid: tx(3),
                reason: EvictReason::Expiry,
                mempool_sequence: 9,
            },
            MempoolEvent::LeaveReplaced {
                txid: tx(4),
                replacing_txid: tx(5),
                mempool_sequence: 10,
            },
        ];
        let expected_keys: [&[&str]; 4] = [
            &[
                "kind",
                "txid",
                "fee",
                "vsize",
                "fee_rate_sat_per_kvb",
                "time",
            ],
            &["kind", "txid", "block_hash", "height"],
            &["kind", "txid", "reason"],
            &["kind", "txid", "replacing_txid"],
        ];
        for (ev, keys) in events.iter().zip(expected_keys) {
            let j = serde_json::to_value(ev).unwrap();
            let mut got: Vec<&str> = j.as_object().unwrap().keys().map(String::as_str).collect();
            let mut want = keys.to_vec();
            got.sort_unstable();
            want.sort_unstable();
            assert_eq!(got, want, "{ev:?}");
        }
        assert_eq!(
            events
                .iter()
                .map(MempoolEvent::mempool_sequence)
                .collect::<Vec<_>>(),
            [7, 8, 9, 10]
        );
        let MempoolEvent::Enter { raw_tx, .. } = events[0].without_raw_tx() else {
            unreachable!()
        };
        assert!(raw_tx.is_none(), "without_raw_tx drops the transaction");
    }

    #[test]
    fn leave_confirmed_serializes() {
        let ev = MempoolEvent::LeaveConfirmed {
            txid: tx(2),
            block_hash: bh(9),
            height: 42,
            mempool_sequence: 1,
        };
        let j = serde_json::to_value(&ev).unwrap();
        assert_eq!(j["kind"], "leave_confirmed");
        assert_eq!(j["height"], 42);
    }

    #[test]
    fn leave_evicted_reason_snake_case() {
        for (reason, expected) in [
            (EvictReason::FullPool, "full_pool"),
            (EvictReason::Expiry, "expiry"),
            (EvictReason::BlockConflict, "block_conflict"),
            (EvictReason::Policy, "policy"),
            (EvictReason::Reorg, "reorg"),
        ] {
            // Exhaustiveness: adding a variant without adding it above — and
            // to `docs/api/streaming.md` and the Operator Manual, which
            // publish this list — is a compile error rather than a silently
            // undocumented wire string.
            match reason {
                EvictReason::FullPool
                | EvictReason::Expiry
                | EvictReason::BlockConflict
                | EvictReason::Policy
                | EvictReason::Reorg => {}
            }
            let ev = MempoolEvent::LeaveEvicted {
                txid: tx(3),
                reason,
                mempool_sequence: 1,
            };
            let j = serde_json::to_value(&ev).unwrap();
            assert_eq!(j["kind"], "leave_evicted");
            assert_eq!(j["reason"], expected);
        }
    }

    #[test]
    fn leave_replaced_carries_replacing_txid() {
        let ev = MempoolEvent::LeaveReplaced {
            txid: tx(4),
            replacing_txid: tx(5),
            mempool_sequence: 1,
        };
        let j = serde_json::to_value(&ev).unwrap();
        assert_eq!(j["kind"], "leave_replaced");
        assert!(j["replacing_txid"].is_string());
    }

    #[test]
    fn quarantined_serializes_with_rule_and_scope() {
        let ev = QuarantineEvent::Quarantined {
            txid: tx(6),
            rule: "ordinals".to_string(),
            relay: true,
            template: true,
            time: 1_700_000_000,
        };
        let j = serde_json::to_value(&ev).unwrap();
        assert_eq!(j["kind"], "quarantined");
        assert_eq!(j["rule"], "ordinals");
        assert_eq!(j["relay"], true);
        assert_eq!(j["template"], true);
    }

    #[test]
    fn demoted_and_promoted_serialize() {
        let d = QuarantineEvent::Demoted {
            txid: tx(7),
            rule: "no-inscriptions".to_string(),
            relay: true,
            template: true,
            time: 1_700_000_000,
        };
        let j = serde_json::to_value(&d).unwrap();
        assert_eq!(j["kind"], "demoted");
        assert_eq!(j["rule"], "no-inscriptions");
        assert_eq!(j["relay"], true);

        let p = QuarantineEvent::Promoted {
            txid: tx(8),
            time: 1_700_000_001,
        };
        let j = serde_json::to_value(&p).unwrap();
        assert_eq!(j["kind"], "promoted");
        assert!(j["txid"].is_string());
    }
}
