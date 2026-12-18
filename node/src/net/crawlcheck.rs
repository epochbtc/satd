//! `checkcrawlnode`: "is my node counted?", answered with a live dial and,
//! only for the caller's own address, the crawl book's record.
//!
//! A keyed crawl export names each clearnet node by an HMAC of its address
//! ([`crate::net::crawlsnapshot::node_id`]), so that the export is no list
//! of addresses. A check must never undo that by turning an arbitrary
//! address into its ID: the record, the ID with it, is given only when the
//! address checked is the requester's own (its IP is the IP the caller
//! states as the visitor's source address). Any other check is a live dial
//! alone, which says no more than anyone could learn by dialling the node.
//!
//! What a check never does: write the crawl book (no admission of a
//! `getaddr` answer, no result, no open-session marker), read it for any
//! check but an own-address one (the dial takes no hint from it), count
//! toward the crawl's sessions or traffic, or log the address or the
//! requester. The dial itself is a crawl session's, under the crawl's dial
//! rules and its session bound.
//!
//! The node cannot verify the requester: it takes the caller's word. A
//! holder of `crawl:check` can therefore get the node ID of any clearnet
//! address by naming its IP, so the capability belongs only on a site
//! gateway's server-side token, kept like the export key, and the gateway
//! must take the visitor's address from its own socket or a trusted
//! proxy's header.
//!
//! The limits here are node-wide, on top of each bearer token's own rate
//! limit: at most [`MAX_IN_FLIGHT`] checks dialling at once, and one check
//! of an IP (an onion's host) per [`PER_TARGET_SECS`], whatever the port, so
//! that no caller sweeps a host's ports.

use crate::net::peer::PeerAddr;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// The longest a check waits for the `getaddr` answer and the probes,
/// against the crawl's 90 s: a caller waits on the answer, a node answers
/// `getaddr` on a new connection at once or not at all, and the answer is
/// dropped anyway. A node that does not answer in time is judged as one
/// that did not answer, as the crawl would judge it.
pub const DISCOVERY_WAIT: Duration = Duration::from_secs(15);

/// Checks dialling at once, node-wide.
pub const MAX_IN_FLIGHT: usize = 4;

/// One check of an IP (canonical, an IPv4-mapped address as IPv4) or of an
/// onion's host per this many seconds, node-wide, whatever the port.
pub const PER_TARGET_SECS: u64 = 600;

/// The most addresses the per-address limit remembers; past it, a check is
/// refused as busy until the oldest ages out. A bound on memory, far above
/// what [`MAX_IN_FLIGHT`] dials can reach in [`PER_TARGET_SECS`] at the
/// crawl's connect timeout, short of failing dials.
pub const MAX_REMEMBERED: usize = 16_384;

/// Why a check may not dial now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// [`MAX_IN_FLIGHT`] checks are dialling (or the address memory is
    /// full).
    Busy,
    /// The IP (or onion host) was checked less than [`PER_TARGET_SECS`] ago: the next
    /// check may dial in this many seconds.
    TooSoon { retry_after_secs: u64 },
}

/// Why a check was refused, as the RPC answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckError {
    /// The address or the requester does not parse (`-8`).
    InvalidParameter(String),
    /// The crawl is off, held or stopped, the crawl does not dial the
    /// address, the check is busy, or the crawl proxy failed (`-1`).
    Refused(String),
    /// The address was checked too recently (`-1`, with
    /// `retry_after_secs` in the error's data).
    TooSoon { retry_after_secs: u64 },
}

/// The node-wide limits.
#[derive(Debug, Default)]
pub struct Limits {
    in_flight: usize,
    /// When each IP or onion host was last dialled by a check.
    last: HashMap<LimitKey, Instant>,
}

/// What the per-target limit is keyed on: the IP, or the onion's host,
/// never the port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum LimitKey {
    Ip(IpAddr),
    Onion(String),
}

impl LimitKey {
    fn of(target: &PeerAddr) -> Self {
        match target {
            PeerAddr::Socket(sa) => LimitKey::Ip(sa.ip().to_canonical()),
            PeerAddr::Onion { host, .. } => LimitKey::Onion(host.to_ascii_lowercase()),
        }
    }
}

impl Limits {
    /// Take a slot for a check of `target` at `now`, or say why not. A
    /// refused check takes nothing: neither a slot nor the address's turn.
    pub fn try_start(&mut self, target: &PeerAddr, now: Instant) -> Result<(), Refusal> {
        let window = Duration::from_secs(PER_TARGET_SECS);
        let key = LimitKey::of(target);
        if let Some(at) = self.last.get(&key) {
            let since = now.saturating_duration_since(*at);
            if since < window {
                // Rounded up: a retry at the time given is never refused.
                let left = window - since;
                let secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
                return Err(Refusal::TooSoon {
                    retry_after_secs: secs.max(1),
                });
            }
        }
        if self.in_flight >= MAX_IN_FLIGHT {
            return Err(Refusal::Busy);
        }
        self.last
            .retain(|_, at| now.saturating_duration_since(*at) < window);
        if self.last.len() >= MAX_REMEMBERED {
            return Err(Refusal::Busy);
        }
        self.in_flight += 1;
        self.last.insert(key, now);
        Ok(())
    }

    /// A check's dial is over.
    pub fn finish(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// Give `target` its turn back: its check learned nothing of it (the
    /// crawl proxy failed the dial).
    pub fn forget(&mut self, target: &PeerAddr) {
        self.last.remove(&LimitKey::of(target));
    }

    /// Checks dialling now.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }
}

/// The address a check names: `ip:port`, `[ipv6]:port`, a bare IP (the
/// network's port), or a v3 onion, `host.onion` or `host.onion:port`. An
/// IPv4-mapped IPv6 address is taken as IPv4, an onion in lower case. No
/// name is looked up.
pub fn parse_target(s: &str, default_port: u16) -> Result<PeerAddr, String> {
    let s = s.trim();
    let lower = s.to_ascii_lowercase();
    if lower.ends_with(".onion") || lower.contains(".onion:") {
        let (host, port) = match lower.rsplit_once(':') {
            Some((host, port)) if host.ends_with(".onion") => (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| "invalid port in the onion address".to_string())?,
            ),
            _ => (lower.clone(), default_port),
        };
        if crate::net::peer::onion_host_to_torv3_pubkey(&host).is_none() {
            return Err("not a v3 onion address".into());
        }
        return Ok(PeerAddr::Onion { host, port });
    }
    if crate::net::dns::is_name_target(s) {
        return Err("an IP address or an onion is needed, not a name".into());
    }
    match PeerAddr::parse_with_default_port(s, default_port) {
        Ok(PeerAddr::Socket(sa)) => Ok(PeerAddr::Socket(SocketAddr::new(
            sa.ip().to_canonical(),
            sa.port(),
        ))),
        Ok(onion) => Ok(onion),
        Err(_) => Err("not an IP address, ip:port or onion".into()),
    }
}

/// Whether a check of `target` is of the requester's own address: a
/// clearnet address whose IP is `requester`'s, both taken canonically (an
/// IPv4-mapped IPv6 address is its IPv4 address). Never an onion, and never
/// without a requester.
pub fn is_own(target: &PeerAddr, requester: Option<IpAddr>) -> bool {
    match (target, requester) {
        (PeerAddr::Socket(sa), Some(r)) => sa.ip().to_canonical() == r.to_canonical(),
        _ => false,
    }
}

#[cfg(test)]
#[path = "crawlcheck_tests.rs"]
mod tests;
