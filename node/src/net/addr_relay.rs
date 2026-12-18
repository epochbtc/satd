//! Core's address relay (`net_processing.cpp`: `RelayAddress`,
//! `PushAddress`, `MaybeSendAddr`): an address a peer announces on its own,
//! fresh and routable, is passed on to one or two other peers, chosen so
//! that the same address goes to the same peers all day.
//!
//! Each peer keeps the addresses it is known to have (Core's
//! `m_addr_known`, a rolling bloom filter of 5000), so an address is not
//! sent back to a peer that announced it or was already sent it, and a queue
//! of addresses to send (`m_addrs_to_send`), flushed on a Poisson timer
//! averaging 30 seconds (`AVG_ADDRESS_BROADCAST_INTERVAL`).

use bitcoin::p2p::address::{AddrV2, AddrV2Message};

use crate::net::limits::MAX_ADDR_TO_SEND;
use crate::net::rolling_bloom::RollingBloom;

/// Core's `AVG_ADDRESS_BROADCAST_INTERVAL`, in microseconds.
pub const AVG_ADDRESS_BROADCAST_INTERVAL_MICROS: u64 = 30 * 1_000_000;

/// Core's `ROTATE_ADDR_RELAY_DEST_INTERVAL`: how long an address goes to
/// the same peers.
pub const ROTATE_ADDR_RELAY_DEST_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// An unsolicited message of at most this many addresses has them relayed
/// (Core's `vAddr.size() <= 10` in `ProcessAddrs`).
pub const MAX_ADDRS_RELAYED_PER_MESSAGE: usize = 10;

/// An address is relayed only if its time is within this of now.
pub const ADDR_RELAY_FRESH_SECS: u64 = 10 * 60;

/// Size and false-positive rate of `m_addr_known`.
const ADDR_KNOWN_ENTRIES: u32 = 5000;
const ADDR_KNOWN_FP_RATE: f64 = 0.001;

/// The key an address is known by: its network address and port, as Core's
/// `CService::GetKey`.
pub fn addr_key(addr: &AddrV2, port: u16) -> Vec<u8> {
    let mut key = bitcoin::consensus::encode::serialize(addr);
    key.extend_from_slice(&port.to_be_bytes());
    key
}

/// Whether `addr` can go in a legacy `addr` message (Core's
/// `IsAddrV1Compatible`).
pub fn v1_compatible(addr: &AddrV2) -> bool {
    matches!(addr, AddrV2::Ipv4(_) | AddrV2::Ipv6(_))
}

/// One peer's address relay state.
#[derive(Debug, Default)]
pub struct AddrRelay {
    /// Core's `m_addr_known`; made when address relay is first set up with
    /// the peer (`SetupAddressRelay`), as Core makes it.
    known: Option<Box<RollingBloom>>,
    /// Core's `m_addrs_to_send`.
    to_send: Vec<AddrV2Message>,
    /// Core's `m_next_addr_send`, node time in microseconds; 0 before the
    /// first flush has been scheduled.
    next_send: u64,
    /// Core's `m_getaddr_sent`: a `getaddr` went to the peer and its answer
    /// has not come, so what it sends is not relayed.
    pub getaddr_sent: bool,
}

impl AddrRelay {
    /// Make the known-address filter, once.
    pub fn set_up(&mut self) {
        if self.known.is_none() {
            self.known = Some(Box::new(RollingBloom::new(
                ADDR_KNOWN_ENTRIES,
                ADDR_KNOWN_FP_RATE,
            )));
        }
    }

    /// Core's `AddAddressKnown`.
    pub fn add_known(&mut self, key: &[u8]) {
        if let Some(known) = self.known.as_mut() {
            known.insert(key);
        }
    }

    /// Whether the peer is known to have the address.
    pub fn is_known(&self, key: &[u8]) -> bool {
        self.known.as_ref().is_some_and(|k| k.contains(key))
    }

    /// Core's `PushAddress`: queue `addr` unless the peer has it; a full
    /// queue has a random entry replaced.
    pub fn push(&mut self, addr: AddrV2Message) {
        if self.known.is_none() || self.is_known(&addr_key(&addr.addr, addr.port)) {
            return;
        }
        if self.to_send.len() >= MAX_ADDR_TO_SEND {
            let i = rand::random::<usize>() % self.to_send.len();
            self.to_send[i] = addr;
        } else {
            self.to_send.push(addr);
        }
    }

    /// Core's `MaybeSendAddr` timer: whether a flush is due at `now`
    /// (microseconds). The first call schedules the first flush.
    pub fn due(&mut self, now: u64) -> bool {
        if self.next_send == 0 {
            self.next_send =
                now + crate::net::tx_relay::exp_delay(AVG_ADDRESS_BROADCAST_INTERVAL_MICROS);
            return false;
        }
        if now <= self.next_send {
            return false;
        }
        self.next_send =
            now + crate::net::tx_relay::exp_delay(AVG_ADDRESS_BROADCAST_INTERVAL_MICROS);
        true
    }

    /// Make the next [`due`](Self::due) true, for tests.
    #[cfg(test)]
    pub fn make_due(&mut self) {
        self.next_send = 1;
    }

    /// Take the queue for sending: what the peer is not known to have, each
    /// now marked known.
    pub fn take(&mut self) -> Vec<AddrV2Message> {
        let queued = std::mem::take(&mut self.to_send);
        let mut out = Vec::with_capacity(queued.len());
        for addr in queued {
            let key = addr_key(&addr.addr, addr.port);
            if self.is_known(&key) {
                continue;
            }
            self.add_known(&key);
            out.push(addr);
        }
        out
    }

    /// Addresses waiting to be sent.
    pub fn queued(&self) -> usize {
        self.to_send.len()
    }
}

/// Core's `RelayAddress` choice: the peers, of `candidates`, an address is
/// relayed to. Two for an address on a reachable network; one or two,
/// decided by the hash, otherwise. The choice is a keyed hash of the address
/// and of the day (offset by the address, so not every address rotates at
/// once), so within a day the same address goes to the same peers, and
/// their known filters stop it repeating.
pub fn relay_targets(
    secret: (u64, u64),
    key: &[u8],
    reachable: bool,
    now_secs: u64,
    candidates: impl IntoIterator<Item = u64>,
) -> Vec<u64> {
    use bitcoin::hashes::siphash24::Hash as Sip;
    // Core's `CServiceHash(0, 0)`: unkeyed.
    let hash_addr = Sip::hash_to_u64_with_keys(0, 0, key);
    let time_addr = now_secs.wrapping_add(hash_addr) / ROTATE_ADDR_RELAY_DEST_INTERVAL_SECS;
    let mut seed = Vec::with_capacity(24);
    seed.extend_from_slice(&hash_addr.to_le_bytes());
    seed.extend_from_slice(&time_addr.to_le_bytes());
    let n = if reachable || Sip::hash_to_u64_with_keys(secret.0, secret.1, &seed) & 1 == 1 {
        2
    } else {
        1
    };
    let mut best: Vec<(u64, u64)> = Vec::with_capacity(2);
    for id in candidates {
        let mut data = seed.clone();
        data.extend_from_slice(&id.to_le_bytes());
        let h = Sip::hash_to_u64_with_keys(secret.0, secret.1, &data);
        best.push((h, id));
        best.sort_unstable_by(|a, b| b.cmp(a));
        best.truncate(n);
    }
    best.into_iter().map(|(_, id)| id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn a(last: u8) -> AddrV2Message {
        AddrV2Message {
            time: 1,
            services: bitcoin::p2p::ServiceFlags::NETWORK,
            addr: AddrV2::Ipv4(Ipv4Addr::new(1, 2, 3, last)),
            port: 8333,
        }
    }

    /// The same address goes to the same peers within the day, two of them
    /// when reachable, never more. Perturbation: hash the time unrounded and
    /// the choice changes from second to second.
    #[test]
    fn the_choice_is_stable_within_the_day() {
        let secret = (7, 9);
        let key = addr_key(&a(1).addr, 8333);
        let peers = 1..=20u64;
        let first = relay_targets(secret, &key, true, 1_000_000, peers.clone());
        assert_eq!(first.len(), 2);
        // Find a window of the same rotation period.
        let again = relay_targets(secret, &key, true, 1_000_001, peers.clone());
        assert_eq!(first, again);
        let one_or_two = relay_targets(secret, &key, false, 1_000_000, peers);
        assert!((1..=2).contains(&one_or_two.len()));
        assert!(relay_targets(secret, &key, true, 0, std::iter::empty()).is_empty());
    }

    /// Nothing is queued for a peer that has the address, and a flush marks
    /// what it sends known, so nothing goes twice.
    #[test]
    fn a_known_address_is_not_queued_or_sent_again() {
        let mut r = AddrRelay::default();
        r.push(a(1));
        assert_eq!(r.queued(), 0, "nothing before set-up");
        r.set_up();
        r.add_known(&addr_key(&a(1).addr, 8333));
        r.push(a(1));
        r.push(a(2));
        assert_eq!(r.queued(), 1);
        assert_eq!(r.take(), vec![a(2)]);
        r.push(a(2));
        assert_eq!(r.queued(), 0, "sent once, known since");
    }

    /// The queue holds at most `MAX_ADDR_TO_SEND`.
    #[test]
    fn the_queue_is_bounded() {
        let mut r = AddrRelay::default();
        r.set_up();
        for i in 0..1200u32 {
            r.push(AddrV2Message {
                addr: AddrV2::Ipv4(Ipv4Addr::from(0x0100_0000 + i)),
                ..a(0)
            });
        }
        assert_eq!(r.queued(), MAX_ADDR_TO_SEND);
    }
}
