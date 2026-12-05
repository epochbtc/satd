//! A persistent address manager (`peers.dat`).
//!
//! satd previously held learned peer addresses in a plain in-memory
//! `Vec` that was lost on restart. This module adds a bounded, persisted
//! address book modeled on Bitcoin Core's addrman: addresses are split
//! into a *new* table (gossiped/seeded, unverified) and a *tried* table
//! (we have connected successfully), and both are bucketed by network
//! *group* (the `/16` for IPv4, or the ASN under `-asmap`) so that no
//! single network group can dominate the book and eclipse the node: a group
//! holds at most [`MAX_NEW_PER_GROUP`] new entries, and its tried entries
//! live in at most [`TRIED_BUCKETS_PER_GROUP`] of the tried table's buckets.
//! Selection is biased ~50/50 between tried and new.
//!
//! The tried table is Core's (`vvTried`, `src/addrman_impl.h`): every tried
//! entry sits at the `bucket/position` slot Core's formulas give it
//! (`GetTriedBucket`, `GetBucketPosition`), at most one per slot, so one
//! group never holds more than 8 x 64 = 512 of its 16,384 slots. A promotion
//! into a taken slot waits, as Core's test-before-evict does (`Good_`,
//! `ResolveCollisions_`): the incumbent stays unless it has not connected
//! for four hours and then fails a dial, or goes untested for 40 minutes,
//! and the incumbent it replaces goes back to the new table (`MakeTried`).
//! The key that places entries is kept in `peers.dat`, as Core keeps
//! `nKey`, so they stay put across restarts.
//!
//! The book holds Tor v3 onion addresses as well as IPv4 and IPv6 ones, as
//! Core's holds every BIP 155 network: an entry is keyed by a [`PeerAddr`].
//! An onion's network group is Core's for Tor (`NetGroupManager::GetGroup`,
//! v31.1 `src/netgroup.cpp:52`): the network and the first four bits of its
//! key, so the onion addresses fall into sixteen groups. `-asmap` groups IP
//! addresses only.
//!
//! The new table is also held per *source*: the network group of the peer
//! that told us about an entry holds at most [`MAX_NEW_PER_SOURCE_GROUP`]
//! new entries, a sixteenth of the book, as one source group reaches 64 of
//! Core's 1,024 new buckets. Without it one peer announcing addresses
//! across many groups could fill the book. Onion addresses are free to
//! make, so one source's onion entries are held to [`MAX_NEW_PER_GROUP`] of
//! the new table as well; see [`AddrMan::add_from_replacing`].
//!
//! The on-disk format is satd-native and versioned (magic `SADR`); it is
//! NOT byte-compatible with Core's `peers.dat`, and is treated as
//! untrusted on load (capped, malformed records skipped). Version 2 adds
//! each entry's advertised service bits and the address of the peer that
//! told us about it; a version 1 file still loads, with Core's defaults for
//! the two fields. Version 3 adds onion addresses, an entry's or its
//! source's, stored as the 32-byte key; a version 1 or 2 file still loads.
//! The slot key follows the records as a trailer (`SKEY`
//! and 16 bytes), which a reader that predates it never reaches: such a
//! file still loads in an older satd. A file without it loads under a fresh
//! key, and a tried entry whose slot another already took goes back to new.
//!
//! The book holds what Core's would: an address that is not valid (Core's
//! `IsValid`: `0.0.0.0`, `255.255.255.255`, `::` and the like) is refused on
//! every path in, and so is one that is not publicly routable, which Core's
//! `AddrManImpl::AddSingle` refuses (v31.1 `src/addrman.cpp:554`). satd
//! relaxes the second rule on regtest, where lab networks (Warnet, docker
//! compose, a test harness on loopback) run on exactly the private ranges it
//! would refuse; see [`AddrMan::set_admit_private`].
//!
//! Core's addrman stores every entry at a fixed `bucket/position` slot, and
//! `getrawaddrman` reports those slots. A tried entry's slot is where satd
//! keeps it. The new table is a flat map with a per-group cap, so
//! [`AddrMan::positions`] *derives* a slot for each new entry with Core's
//! own bucket formulas; those slots are not where anything is stored.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use crate::net::peer::PeerAddr;

/// Hard cap on total stored addresses (new + tried). Keeps `peers.dat`
/// and memory bounded; well above what a single node needs to bootstrap.
pub const MAX_ENTRIES: usize = 16_384;
/// Per-network-group cap in the *new* table (eclipse resistance: stop one
/// `/16`/ASN from flooding the book with addresses).
pub const MAX_NEW_PER_GROUP: usize = 64;

/// The service bits an entry carries when nothing better is known:
/// `NODE_NETWORK | NODE_WITNESS`, which is what Core's `addpeeraddress`
/// records and what a version 1 `peers.dat` entry is loaded with.
pub const DEFAULT_SERVICES: u64 = 1 | 8;

/// Current `peers.dat` format version (see the module docs).
const FORMAT_VERSION: u32 = 3;

// Core's table geometry (`src/addrman_impl.h`, `src/addrman.h`): the tried
// table's slots, and the `bucket/position` slots `getrawaddrman` reports.
const TRIED_BUCKET_COUNT: u64 = 256;
const NEW_BUCKET_COUNT: u64 = 1024;
const BUCKET_SIZE: u64 = 64;
/// Core's `ADDRMAN_TRIED_BUCKETS_PER_GROUP`: the tried buckets one network
/// group's entries can land in.
pub const TRIED_BUCKETS_PER_GROUP: u64 = 8;
const NEW_BUCKETS_PER_SOURCE_GROUP: u64 = 64;
/// Per-source-group cap in the *new* table: the share of it one source's
/// network group may hold, IP and onion entries together. Core places a
/// new entry in a bucket drawn from its own group and its source's
/// (`AddrInfo::GetNewBucket`, v32.1 `src/addrman.cpp:36`), so one source
/// group reaches [`NEW_BUCKETS_PER_SOURCE_GROUP`] of the
/// [`NEW_BUCKET_COUNT`] new buckets, a sixteenth of the table however many
/// groups its addresses span. satd's new table is not bucketed, so the
/// share is that sixteenth of the book: 1,024 entries.
pub const MAX_NEW_PER_SOURCE_GROUP: usize =
    MAX_ENTRIES / (NEW_BUCKET_COUNT / NEW_BUCKETS_PER_SOURCE_GROUP) as usize;

/// Core's `ADDRMAN_SET_TRIED_COLLISION_SIZE`: promotions waiting on a taken
/// tried slot.
const TRIED_COLLISION_SIZE: usize = 10;
/// Core's `ADDRMAN_REPLACEMENT`: an incumbent that connected this recently
/// keeps its slot, and one that failed a dial this recently loses it.
const ADDRMAN_REPLACEMENT_SECS: u64 = 4 * 60 * 60;
/// Core's `ADDRMAN_TEST_WINDOW`: how long a promotion waits for its
/// incumbent to be tested before it replaces it anyway.
const ADDRMAN_TEST_WINDOW_SECS: u64 = 40 * 60;
/// Core gives an incumbent this long after a dial to connect before a
/// failure counts against it (`ResolveCollisions_`).
const ADDRMAN_TEST_GRACE_SECS: u64 = 60;

/// The `peers.dat` trailer that carries the slot key.
const KEY_TRAILER: &[u8; 4] = b"SKEY";

// `positions` places every new entry in a table of its own, which must have
// room for all of them; the tried table holds exactly `MAX_ENTRIES` slots.
const _: () = assert!(MAX_ENTRIES as u64 <= TRIED_BUCKET_COUNT * BUCKET_SIZE);
const _: () = assert!(MAX_ENTRIES as u64 <= NEW_BUCKET_COUNT * BUCKET_SIZE);

/// An address without a port, as an entry's source is one (Core's
/// `CNetAddr`, where an entry is a `CService`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NetAddr {
    Ip(IpAddr),
    /// A Tor v3 onion, by its ed25519 key.
    Onion([u8; 32]),
}

impl NetAddr {
    /// The address of `addr` without its port; `None` for an onion host
    /// that is not a well-formed v3 address.
    pub fn of(addr: &PeerAddr) -> Option<NetAddr> {
        match addr {
            PeerAddr::Socket(sa) => Some(NetAddr::Ip(sa.ip())),
            PeerAddr::Onion { host, .. } => onion_key(host).map(NetAddr::Onion),
        }
    }

    /// The network, as Core's `GetNetworkName` spells it.
    pub fn network_name(&self) -> &'static str {
        match self {
            NetAddr::Ip(ip) => network_name(*ip),
            NetAddr::Onion(_) => "onion",
        }
    }

    /// The address as Core's `ToStringAddr` prints it.
    pub fn addr_string(&self) -> String {
        match self {
            NetAddr::Ip(ip) => addr_string(*ip),
            NetAddr::Onion(key) => crate::net::peer::torv3_to_onion_host(key),
        }
    }
}

impl From<IpAddr> for NetAddr {
    fn from(ip: IpAddr) -> Self {
        NetAddr::Ip(ip)
    }
}

/// The key of a v3 onion host, in any case; `None` if it is not one.
fn onion_key(host: &str) -> Option<[u8; 32]> {
    crate::net::peer::onion_host_to_torv3_pubkey(&host.to_ascii_lowercase())
}

/// `addr` as the book keys it: an onion host in lower case, as gossip
/// spells it (`torv3_to_onion_host`), whatever case it was given in.
fn canonical(addr: &PeerAddr) -> std::borrow::Cow<'_, PeerAddr> {
    match addr {
        PeerAddr::Onion { host, port } if host.bytes().any(|b| b.is_ascii_uppercase()) => {
            std::borrow::Cow::Owned(PeerAddr::Onion {
                host: host.to_ascii_lowercase(),
                port: *port,
            })
        }
        _ => std::borrow::Cow::Borrowed(addr),
    }
}

/// The network of `addr`, as Core's `GetNetworkName` spells it.
pub fn peer_network_name(addr: &PeerAddr) -> &'static str {
    match addr {
        PeerAddr::Socket(sa) => network_name(sa.ip()),
        PeerAddr::Onion { .. } => "onion",
    }
}

/// `addr` without its port, as Core's `ToStringAddr` prints it.
pub fn peer_addr_string(addr: &PeerAddr) -> String {
    match addr {
        PeerAddr::Socket(sa) => addr_string(sa.ip()),
        PeerAddr::Onion { host, .. } => host.clone(),
    }
}

/// The network group of an onion: Core's for Tor, the network and the
/// first four bits of the key (`GetGroup` sets the low four). Three bytes
/// long, which no IP group is (two, four, or five under `-asmap`).
fn onion_group(key: &[u8; 32]) -> Vec<u8> {
    vec![0xF0, b'o', key[0] | 0x0F]
}

#[derive(Clone, Debug)]
pub struct AddrEntry {
    pub addr: PeerAddr,
    /// We have completed a handshake with this address at least once.
    pub tried: bool,
    /// Unix seconds of last successful connect (0 if never).
    pub last_success: u64,
    /// Consecutive failed attempts since the last success.
    pub attempts: u32,
    /// Unix seconds of the last dial, failed or not (Core's `m_last_try`;
    /// 0 if none since startup). Not persisted, as Core does not persist it.
    pub last_try: u64,
    /// Unix seconds this address was last seen (gossiped or connected).
    pub last_seen: u64,
    /// Service bits the address was announced with (Core's `nServices`).
    pub services: u64,
    /// The peer that told us about this address (Core's `source`). An
    /// address we learned by connecting to it, or that was added by hand,
    /// is its own source, as in Core's `addpeeraddress`.
    pub source: NetAddr,
    /// Cached network-group key (`group_fn(ip)`), computed once when the
    /// entry is inserted. Cached so the per-group cap check does not have
    /// to re-run `group_fn` for every entry on every `add` — that recompute
    /// is O(n) per gossiped address, and under `-asmap` each call is a trie
    /// walk, which an address flood could amplify into a CPU sink. Not
    /// persisted: it depends on the active `group_fn` (`-asmap`), so it is
    /// recomputed on load.
    group: Vec<u8>,
    /// The source's network group, cached as `group` is: the share of the
    /// new table per source counts by it.
    source_group: Vec<u8>,
}

/// Core's `time_penalty` for a gossiped address (`ProcessAddrs` adds with
/// two hours): an address heard of from someone else is dated that much
/// older than announced.
pub const GOSSIP_TIME_PENALTY_SECS: u64 = 2 * 60 * 60;
/// An address announced as seen within this long is online (Core's
/// `currently_online` in `AddrManImpl::AddSingle`)...
const ADDR_ONLINE_SECS: u64 = 24 * 60 * 60;
/// ...and a known entry's time is moved forward only when the announced
/// time is this much newer: an hour for an online address...
const ADDR_UPDATE_ONLINE_SECS: u64 = 60 * 60;
/// ...and a day otherwise.
const ADDR_UPDATE_OFFLINE_SECS: u64 = 24 * 60 * 60;

/// Whether two addresses name the same host, an IPv4-mapped IPv6 address
/// the same as its IPv4 form (Core compares `CNetAddr`s, which hold a
/// mapped address as IPv4).
fn same_host(a: &NetAddr, b: &NetAddr) -> bool {
    match (a, b) {
        (NetAddr::Ip(x), NetAddr::Ip(y)) => x.to_canonical() == y.to_canonical(),
        _ => a == b,
    }
}

/// Core's `ADDRMAN_HORIZON`: an address not seen for this long is terrible.
const ADDRMAN_HORIZON_SECS: u64 = 30 * 24 * 60 * 60;
/// Core's `ADDRMAN_RETRIES`: failed attempts, with no success ever, that
/// make an address terrible.
const ADDRMAN_RETRIES: u32 = 3;
/// Core's `ADDRMAN_MAX_FAILURES` within `ADDRMAN_MIN_FAIL` (7 days).
const ADDRMAN_MAX_FAILURES: u32 = 10;
const ADDRMAN_MIN_FAIL_SECS: u64 = 7 * 24 * 60 * 60;

impl AddrEntry {
    /// Core's `AddrInfo::IsTerrible`: never within a minute of the last
    /// dial; otherwise seen in the future, not seen for 30 days, tried three
    /// times and never reached, or ten failures with no success in a week.
    /// satd records `last_try` when a dial ends rather than when it starts,
    /// so the minute runs from the result.
    pub fn is_terrible(&self, now: u64) -> bool {
        is_terrible(
            self.last_seen,
            self.last_success,
            self.last_try,
            self.attempts,
            now,
        )
    }

    /// Core's `AddrInfo::GetChance` (v31.1 `src/addrman.cpp:94`): the
    /// relative odds of the entry being taken when it is drawn for a dial.
    /// ×0.01 if it was dialled in the last ten minutes, and ×0.66 for each
    /// failed attempt, up to eight (at most 1/28th).
    pub fn chance(&self, now: u64) -> f64 {
        let mut chance = 1.0;
        if self.last_try != 0 && now.saturating_sub(self.last_try) < RECENT_TRY_SECS {
            chance *= 0.01;
        }
        chance * 0.66f64.powi(self.attempts.min(MAX_CHANCE_ATTEMPTS) as i32)
    }
}

/// The window in which [`AddrEntry::chance`] treats a dial as recent: Core's
/// ten minutes.
const RECENT_TRY_SECS: u64 = 10 * 60;

/// Failed attempts past which [`AddrEntry::chance`] lowers the odds no
/// further (Core: "at most 1/28th to avoid the search taking forever or
/// overly penalizing outages").
const MAX_CHANCE_ATTEMPTS: u32 = 8;

/// [`AddrEntry::is_terrible`] over the fields it reads.
fn is_terrible(last_seen: u64, last_success: u64, last_try: u64, attempts: u32, now: u64) -> bool {
    if last_try != 0 && now.saturating_sub(last_try) <= ADDRMAN_TEST_GRACE_SECS {
        return false;
    }
    last_seen > now + 10 * 60
        || now.saturating_sub(last_seen) > ADDRMAN_HORIZON_SECS
        || (last_success == 0 && attempts >= ADDRMAN_RETRIES)
        || (now.saturating_sub(last_success) > ADDRMAN_MIN_FAIL_SECS
            && attempts >= ADDRMAN_MAX_FAILURES)
}

/// Network group key used for bucketing. IPv4 → the `/16`; IPv6 → the
/// `/32`. A custom grouping (e.g. `-asmap` ASN) can be installed via
/// [`AddrMan::set_group_fn`].
fn default_group(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets()[..2].to_vec(),
        IpAddr::V6(v6) => {
            // IPv4-mapped → group by the embedded v4 /16.
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.octets()[..2].to_vec()
            } else {
                v6.octets()[..4].to_vec()
            }
        }
    }
}

type GroupFn = Box<dyn Fn(IpAddr) -> Vec<u8> + Send + Sync>;

pub struct AddrMan {
    entries: HashMap<PeerAddr, AddrEntry>,
    /// The tried table (Core's `vvTried`): the entry at each taken slot,
    /// keyed `bucket * BUCKET_SIZE + position`. Holds every tried entry,
    /// each at [`AddrMan::tried_slot`], and nothing else.
    tried_slots: HashMap<u64, PeerAddr>,
    /// New entries whose promotion is waiting on a taken tried slot (Core's
    /// `m_tried_collisions`), at most [`TRIED_COLLISION_SIZE`].
    tried_collisions: std::collections::BTreeSet<PeerAddr>,
    /// Pluggable network-group function (replaced by `-asmap`).
    group_fn: GroupFn,
    /// SipHash key for the `bucket/position` slots (Core's `nKey`). Random
    /// for a new book, and kept in `peers.dat` with it.
    slot_key: (u64, u64),
    /// Whether the book takes addresses that are valid but not publicly
    /// routable: private ranges, loopback, link-local. See the module docs.
    admit_private: bool,
    /// Core's `-test=addrman` (`AddrManImpl` built `deterministic`): the
    /// book's randomness, seeded, in place of the thread RNG; the pools it
    /// draws from are taken in address order. `None` for a normal book.
    det_rng: Option<parking_lot::Mutex<rand::rngs::StdRng>>,
}

/// The slot key of a deterministic book ([`AddrMan::set_deterministic`]),
/// as Core's is `uint256{1}`.
const DETERMINISTIC_SLOT_KEY: (u64, u64) = (1, 0);

/// Where [`AddrMan::positions`] places an entry: its table and its derived
/// `bucket/position` slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrSlot {
    pub tried: bool,
    pub bucket: u64,
    pub position: u64,
}

/// Per-table counts for one network, as `getaddrmaninfo` reports them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TableCounts {
    pub new: usize,
    pub tried: usize,
}

impl TableCounts {
    pub fn total(&self) -> usize {
        self.new + self.tried
    }
}

/// Network of an IP address, spelled as Core's `GetNetworkName` spells it.
/// An IPv4-mapped IPv6 address is IPv4.
pub fn network_name(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "ipv4",
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => "ipv4",
        IpAddr::V6(_) => "ipv6",
    }
}

/// An address as Core's `ToStringAddr` prints it: the bare IP, with an
/// IPv4-mapped IPv6 address shown as the IPv4 it carries.
pub fn addr_string(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        IpAddr::V4(v4) => v4.to_string(),
    }
}

/// Core's `CService::GetKey`-equivalent input for the slot hashes: the IP in
/// its 16-byte form, or an onion's network id and key, followed by the
/// big-endian port.
fn addr_key(addr: &PeerAddr) -> Vec<u8> {
    let mut k = match addr {
        PeerAddr::Socket(sa) => match sa.ip() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        },
        // BIP 155's network id for Tor v3, then the key.
        PeerAddr::Onion { host, .. } => {
            let mut k = vec![4];
            k.extend_from_slice(&onion_key(host).unwrap_or_default());
            k
        }
    };
    k.extend_from_slice(&addr.port().to_be_bytes());
    k
}

impl Default for AddrMan {
    fn default() -> Self {
        Self::new()
    }
}

impl AddrMan {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            tried_slots: HashMap::new(),
            tried_collisions: Default::default(),
            group_fn: Box::new(default_group),
            slot_key: (rand::random(), rand::random()),
            admit_private: true,
            det_rng: None,
        }
    }

    /// Core's `-test=addrman`: make the book deterministic, as Core builds
    /// `AddrManImpl` with `deterministic` set. The slot key is fixed
    /// (Core's `nKey` is `uint256{1}`) and every random choice the book
    /// makes comes from a seeded generator (Core's `insecure_rand`), over
    /// its entries in address order. Call on an empty book, before
    /// [`load`](Self::load): a key read from `peers.dat` still replaces the
    /// fixed one, as Core's `Unserialize` replaces `nKey`.
    pub fn set_deterministic(&mut self) {
        use rand::SeedableRng as _;
        debug_assert!(
            self.entries.is_empty(),
            "set_deterministic on a filled book"
        );
        self.slot_key = DETERMINISTIC_SLOT_KEY;
        self.det_rng = Some(parking_lot::Mutex::new(rand::rngs::StdRng::seed_from_u64(
            0,
        )));
    }

    /// Run `f` with the book's random source: the seeded one of a
    /// deterministic book, the thread RNG otherwise.
    /// The entry to evict among those `pred` accepts. Normally the first
    /// one met; under `-test=addrman` the lowest address, so the choice
    /// does not follow the map's per-process iteration order.
    fn pick_victim(&self, pred: impl Fn(&AddrEntry) -> bool) -> Option<PeerAddr> {
        let mut matching = self.entries.values().filter(|e| pred(e));
        let victim = if self.det_rng.is_some() {
            matching.min_by(|a, b| a.addr.cmp(&b.addr))
        } else {
            matching.next()
        };
        victim.map(|e| e.addr.clone())
    }

    fn with_rng<T>(&self, f: impl FnOnce(&mut dyn rand::RngCore) -> T) -> T {
        match &self.det_rng {
            Some(rng) => f(&mut *rng.lock()),
            None => f(&mut rand::thread_rng()),
        }
    }

    /// Whether the book takes valid addresses that are not publicly
    /// routable. On by default; the peer manager turns it off everywhere but
    /// regtest, which leaves Core's rule. An invalid address is refused
    /// either way. Set before anything is added: entries already held are
    /// not revisited.
    pub fn set_admit_private(&mut self, admit: bool) {
        self.admit_private = admit;
    }

    /// Whether `addr` may enter the book: an IP address that is valid, and
    /// routable unless [`set_admit_private`](Self::set_admit_private) is on,
    /// or a well-formed v3 onion. Port 0 is refused for an onion, as the
    /// gossip path always refused it.
    pub fn admits(&self, addr: &PeerAddr) -> bool {
        match addr {
            PeerAddr::Socket(sa) => {
                let ip = sa.ip();
                crate::net::is_valid(ip) && (self.admit_private || crate::net::is_routable(ip))
            }
            PeerAddr::Onion { host, port } => *port != 0 && onion_key(host).is_some(),
        }
    }

    /// Install a custom network-group function (e.g. ASN-based via
    /// `-asmap`). Must be called before addresses are added for bucketing
    /// to use it consistently.
    pub fn set_group_fn(&mut self, f: GroupFn) {
        self.group_fn = f;
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn group_of(&self, addr: &PeerAddr) -> Vec<u8> {
        match addr {
            PeerAddr::Socket(sa) => (self.group_fn)(sa.ip()),
            PeerAddr::Onion { host, .. } => {
                onion_key(host).map(|k| onion_group(&k)).unwrap_or_default()
            }
        }
    }

    fn net_group(&self, net: &NetAddr) -> Vec<u8> {
        match net {
            NetAddr::Ip(ip) => (self.group_fn)(*ip),
            NetAddr::Onion(key) => onion_group(key),
        }
    }

    /// The network group of `ip` under the active group function (the /16
    /// or /32, or the ASN under `-asmap`): Core's `NetGroupManager::GetGroup`,
    /// which the outbound dial rule uses as well as the bucketing. An
    /// IPv4-mapped IPv6 address is grouped as the IPv4 address it carries.
    pub fn group_key(&self, ip: IpAddr) -> Vec<u8> {
        (self.group_fn)(ip.to_canonical())
    }

    fn new_count_in_group(&self, group: &[u8]) -> usize {
        // Uses the cached `e.group` rather than re-running `group_fn`, so
        // this stays a cheap byte-slice comparison even under `-asmap`.
        self.entries
            .values()
            .filter(|e| !e.tried && e.group == group)
            .count()
    }

    fn new_count_from_source_group(&self, source_group: &[u8]) -> usize {
        self.entries
            .values()
            .filter(|e| !e.tried && e.source_group == source_group)
            .count()
    }

    /// Add (or refresh) a gossiped/seeded address. Honors the total and
    /// per-group caps. Returns true if a new entry was inserted. The entry
    /// gets the default service bits and is its own source; use
    /// [`add_from`](Self::add_from) when the announcement carried both.
    pub fn add(&mut self, addr: impl Into<PeerAddr>, now: u64) -> bool {
        let addr = addr.into();
        let Some(source) = NetAddr::of(&addr) else {
            return false;
        };
        self.add_from(addr, now, DEFAULT_SERVICES, source)
    }

    /// [`add`](Self::add) with the announced service bits and the address
    /// of the peer that announced it. A refresh of a known address updates
    /// its last-seen time and adds the announced services; the source stays
    /// the first.
    pub fn add_from(
        &mut self,
        addr: impl Into<PeerAddr>,
        now: u64,
        services: u64,
        source: impl Into<NetAddr>,
    ) -> bool {
        self.add_from_replacing(addr, now, services, source).0
    }

    /// [`add_from_replacing`](Self::add_from_replacing) for an address last
    /// seen at `seen` rather than `now`, as Core dates a DNS seed's answers
    /// days back. Whether an entry is terrible, and so replaceable, is still
    /// judged at `now`: judged at `seen`, every entry seen since would read
    /// as seen in the future, and terrible.
    ///
    /// `penalty` is Core's `time_penalty` (`AddrManImpl::AddSingle`): the
    /// time is taken back by it unless the address is its own source, a
    /// peer's self-announcement. Gossip takes two hours
    /// ([`GOSSIP_TIME_PENALTY_SECS`]); a seed's answer none.
    pub fn add_seen_replacing(
        &mut self,
        addr: impl Into<PeerAddr>,
        seen: u64,
        penalty: u64,
        now: u64,
        services: u64,
        source: impl Into<NetAddr>,
    ) -> (bool, Option<PeerAddr>) {
        self.add_dated(addr.into(), seen, penalty, now, services, source.into())
    }

    /// [`add_from`](Self::add_from), and when the book or the address's
    /// network group is full, make room for the new address by dropping one
    /// entry (of that group and new, when the group is full; new before
    /// tried otherwise) that is terrible
    /// ([`AddrEntry::is_terrible`]), as Core's address manager replaces
    /// terrible entries. Returns whether `addr` was inserted, and the
    /// address dropped for it.
    ///
    /// Without this a full book refused every address it did not already
    /// hold, for good: nothing ever left it.
    ///
    /// Every address also counts against its source's share: one source's
    /// network group holds at most [`MAX_NEW_PER_SOURCE_GROUP`] entries in
    /// the new table, and a full share makes room the same way. The
    /// per-group cap alone let one peer announcing addresses across many
    /// groups fill the book; Core's new buckets hold a source group to a
    /// sixteenth of the table (`AddrInfo::GetNewBucket`).
    ///
    /// An onion address counts against a smaller share as well: one
    /// source's network group holds at most [`MAX_NEW_PER_GROUP`] onion
    /// entries in the new table. Anyone can make onion addresses in every
    /// onion group, so the per-group cap alone would let one peer's
    /// `addrv2` answers fill the onion part of the book. The share is the
    /// one satd's separate onion list kept (an eighth of its 512 places per
    /// source).
    pub fn add_from_replacing(
        &mut self,
        addr: impl Into<PeerAddr>,
        now: u64,
        services: u64,
        source: impl Into<NetAddr>,
    ) -> (bool, Option<PeerAddr>) {
        self.add_dated(addr.into(), now, 0, now, services, source.into())
    }

    fn add_dated(
        &mut self,
        addr: PeerAddr,
        seen: u64,
        penalty: u64,
        now: u64,
        services: u64,
        source: NetAddr,
    ) -> (bool, Option<PeerAddr>) {
        let addr = canonical(&addr).into_owned();
        if !self.admits(&addr) {
            return (false, None);
        }
        // Core's `AddSingle`: no penalty for a source's self-announcement.
        let penalty = if NetAddr::of(&addr).is_some_and(|a| same_host(&a, &source)) {
            0
        } else {
            penalty
        };
        if let Some(e) = self.entries.get_mut(&addr) {
            // Core's `AddSingle` "periodically update nTime": the time moves
            // forward, never back, and only once the announced time is past
            // the update interval: an hour for an address seen in the last
            // day, a day otherwise. A peer gossiping an address over and
            // over does not keep it fresh.
            let online = now.saturating_sub(seen) < ADDR_ONLINE_SECS;
            let interval = if online {
                ADDR_UPDATE_ONLINE_SECS
            } else {
                ADDR_UPDATE_OFFLINE_SECS
            };
            if e.last_seen < seen.saturating_sub(interval + penalty) {
                e.last_seen = seen.saturating_sub(penalty);
            }
            // Core's `AddSingle`: gossiped services are only ever added, never
            // replace what is known. Without it an address first heard of
            // without a service never gained it.
            e.services |= services;
            return (false, None);
        }
        let group = self.group_of(&addr);
        let source_group = self.net_group(&source);
        let mut evicted = None;
        // One pass for the three new-table counts the address is held to.
        let (mut in_group, mut from_source, mut onions_from_source) = (0, 0, 0);
        for e in self.entries.values().filter(|e| !e.tried) {
            in_group += usize::from(e.group == group);
            if e.source_group == source_group {
                from_source += 1;
                onions_from_source += usize::from(e.addr.is_onion());
            }
        }
        let onion_share_full = addr.is_onion() && onions_from_source >= MAX_NEW_PER_GROUP;
        let source_share_full = from_source >= MAX_NEW_PER_SOURCE_GROUP;
        let group_full = in_group >= MAX_NEW_PER_GROUP;
        if onion_share_full || source_share_full || group_full {
            // A share or the group is full: make room in it, or refuse. The
            // entry dropped must be in every one that is full, or one of
            // them would pass its cap.
            let Some(victim) = self.pick_victim(|e| {
                !e.tried
                    && (!onion_share_full || e.addr.is_onion())
                    && (!(onion_share_full || source_share_full) || e.source_group == source_group)
                    && (!group_full || e.group == group)
                    && e.is_terrible(now)
            }) else {
                return (false, None);
            };
            self.remove_entry(&victim);
            evicted = Some(victim);
        } else if self.entries.len() >= MAX_ENTRIES {
            // A terrible new entry first, then a terrible tried one: Core
            // keeps the two tables apart, so a full tried table never shuts
            // new addresses out there; one shared cap must not either.
            let terrible =
                |tried: bool| self.pick_victim(|e| e.tried == tried && e.is_terrible(now));
            let Some(victim) = terrible(false).or_else(|| terrible(true)) else {
                return (false, None);
            };
            self.remove_entry(&victim);
            evicted = Some(victim);
        }
        self.entries.insert(
            addr.clone(),
            AddrEntry {
                addr,
                tried: false,
                last_success: 0,
                attempts: 0,
                last_try: 0,
                last_seen: seen.saturating_sub(penalty),
                services,
                source,
                group,
                source_group,
            },
        );
        (true, evicted)
    }

    /// Record a successful connect to `addr` and promote it to the *tried*
    /// table, Core's `Good` with test-before-evict. Returns whether it moved
    /// to tried now.
    ///
    /// Only the addresses we successfully *dialed* (outbound) should be
    /// passed here — an inbound peer's socket address is its ephemeral
    /// source port, which is not re-dialable and would only pollute the
    /// table. The total cap is enforced even on this path: a brand-new
    /// address is not inserted once the table is full, so inbound churn (or
    /// any future caller) cannot grow the table without bound. An address
    /// already present is always refreshed.
    ///
    /// When its tried slot holds another entry, the address stays new and
    /// waits in the collision set (if it has room) until
    /// [`resolve_collisions`](Self::resolve_collisions) has tested the
    /// incumbent. satd used to promote every address it reached, with no
    /// bound per network group, so one group could fill the tried table.
    pub fn mark_good(&mut self, addr: impl Into<PeerAddr>, now: u64) -> bool {
        let addr = canonical(&addr.into()).into_owned();
        // A manual peer the operator named can be anything the book would
        // refuse from gossip; connecting to it does not make it an entry.
        // Core's `Good` only promotes an entry `Add` already took.
        if !self.admits(&addr) {
            return false;
        }
        let group = self.group_of(&addr);
        if !self.entries.contains_key(&addr) {
            if self.entries.len() >= MAX_ENTRIES {
                return false;
            }
            // One the book does not hold yet goes in as new and is promoted
            // from there, so it must find room in one table or the other: a
            // taken tried slot would leave it in a new table its group has
            // already filled. It is its own source, so its source group is
            // its group, and that share must have room too.
            let slot = self.tried_slot_in(&addr, &group);
            if self
                .tried_slots
                .contains_key(&(slot.bucket * BUCKET_SIZE + slot.position))
                && (self.new_count_in_group(&group) >= MAX_NEW_PER_GROUP
                    || self.new_count_from_source_group(&group) >= MAX_NEW_PER_SOURCE_GROUP)
            {
                return false;
            }
        }
        let Some(source) = NetAddr::of(&addr) else {
            return false;
        };
        let source_group = self.net_group(&source);
        let entry = self
            .entries
            .entry(addr.clone())
            .or_insert_with(|| AddrEntry {
                addr: addr.clone(),
                tried: false,
                last_success: 0,
                attempts: 0,
                last_try: 0,
                last_seen: now,
                services: DEFAULT_SERVICES,
                source,
                group,
                source_group,
            });
        entry.last_success = now;
        entry.last_try = now;
        entry.last_seen = now;
        entry.attempts = 0;
        if entry.tried {
            return false;
        }
        let slot = self.tried_slot(&addr);
        if self
            .tried_slots
            .get(&slot)
            .is_some_and(|other| *other != addr)
        {
            tracing::debug!(%addr, "Tried-table collision; promotion waits on the incumbent");
            if self.tried_collisions.len() < TRIED_COLLISION_SIZE {
                self.tried_collisions.insert(addr);
            }
            return false;
        }
        self.make_tried(addr, now);
        true
    }

    /// Core's `MakeTried`: put new entry `addr` in its tried slot, moving
    /// the entry there, if any, back to the new table. Returns an address
    /// that left the book for it: the demoted entry goes back to new as
    /// Core's does, which in satd means its group's new-table cap, and its
    /// source group's share, must have room. A terrible new entry of the
    /// group (and source group, when that share is over too) gives up its
    /// place; if there is none, the demoted entry is dropped, where Core's
    /// `ClearNew` drops whatever held the slot it moves to.
    fn make_tried(&mut self, addr: PeerAddr, now: u64) -> Option<PeerAddr> {
        let slot = self.tried_slot(&addr);
        let mut dropped = None;
        if let Some(old) = self.tried_slots.remove(&slot)
            && let Some(o) = self.entries.get_mut(&old)
        {
            o.tried = false;
            let group = o.group.clone();
            let source_group = o.source_group.clone();
            tracing::debug!(%old, %addr, "Moved a tried entry back to new to make space");
            let group_over = self.new_count_in_group(&group) > MAX_NEW_PER_GROUP;
            let source_over =
                self.new_count_from_source_group(&source_group) > MAX_NEW_PER_SOURCE_GROUP;
            if group_over || source_over {
                let victim = self
                    .pick_victim(|e| {
                        !e.tried
                            && (!group_over || e.group == group)
                            && (!source_over || e.source_group == source_group)
                            && e.addr != old
                            && e.is_terrible(now)
                    })
                    .unwrap_or(old);
                self.remove_entry(&victim);
                dropped = Some(victim);
            }
        }
        if let Some(e) = self.entries.get_mut(&addr) {
            e.tried = true;
            self.tried_slots.insert(slot, addr.clone());
        }
        self.tried_collisions.remove(&addr);
        dropped
    }

    /// Core's `ResolveCollisions_`: settle the promotions waiting on a taken
    /// tried slot. A newcomer whose incumbent connected in the last four
    /// hours stays new. One whose incumbent was dialled in the last four
    /// hours, more than a minute ago, without connecting since, takes the
    /// slot, and so does one whose incumbent has gone untested for 40
    /// minutes after the newcomer connected. Returns the addresses that left
    /// the book (see [`make_tried`](Self::make_tried)).
    pub fn resolve_collisions(&mut self, now: u64) -> Vec<PeerAddr> {
        let mut dropped = Vec::new();
        for new in std::mem::take(&mut self.tried_collisions) {
            let Some(info_new) = self.entries.get(&new) else {
                continue;
            };
            if info_new.tried {
                continue;
            }
            let slot = self.tried_slot(&new);
            let promote = match self
                .tried_slots
                .get(&slot)
                .and_then(|old| self.entries.get(old))
            {
                // No longer a collision.
                None => true,
                Some(old) if now.saturating_sub(old.last_success) < ADDRMAN_REPLACEMENT_SECS => {
                    // The incumbent is alive: the newcomer stays new.
                    continue;
                }
                Some(old) if now.saturating_sub(old.last_try) < ADDRMAN_REPLACEMENT_SECS => {
                    // Dialled and failed: give it a minute to connect.
                    if now.saturating_sub(old.last_try) <= ADDRMAN_TEST_GRACE_SECS {
                        self.tried_collisions.insert(new);
                        continue;
                    }
                    true
                }
                Some(_) => {
                    // Untested: wait out the window, then replace anyway.
                    if now.saturating_sub(info_new.last_success) <= ADDRMAN_TEST_WINDOW_SECS {
                        self.tried_collisions.insert(new);
                        continue;
                    }
                    true
                }
            };
            if promote {
                if let Some(e) = self.entries.get_mut(&new) {
                    e.last_success = now;
                    e.last_try = now;
                    e.attempts = 0;
                }
                dropped.extend(self.make_tried(new, now));
            }
        }
        dropped
    }

    /// Core's `SelectTriedCollision`: the incumbent of a random waiting
    /// promotion, for the node to test by connecting to it.
    pub fn select_tried_collision(&self) -> Option<PeerAddr> {
        use rand::seq::IteratorRandom as _;
        // A `BTreeSet`, so already in address order.
        let new = self.with_rng(|rng| self.tried_collisions.iter().choose(rng))?;
        self.tried_slots.get(&self.tried_slot(new)).cloned()
    }

    /// The incumbents of every waiting promotion.
    pub fn tried_collision_incumbents(&self) -> Vec<PeerAddr> {
        self.tried_collisions
            .iter()
            .filter_map(|new| self.tried_slots.get(&self.tried_slot(new)).cloned())
            .collect()
    }

    /// The tried bucket `addr` sits in, if it is tried.
    pub fn tried_bucket(&self, addr: &PeerAddr) -> Option<u64> {
        let addr = canonical(addr);
        self.is_tried(&addr)
            .then(|| self.tried_slot(&addr) / BUCKET_SIZE)
    }

    /// Remove `addr` from the book, and from the tried table and the
    /// collision set with it.
    fn remove_entry(&mut self, addr: &PeerAddr) {
        if let Some(e) = self.entries.remove(addr)
            && e.tried
        {
            // Under the group it was placed with, as every slot is.
            let slot = self.tried_slot_in(addr, &e.group);
            let slot = slot.bucket * BUCKET_SIZE + slot.position;
            if self.tried_slots.get(&slot) == Some(addr) {
                self.tried_slots.remove(&slot);
            }
        }
        self.tried_collisions.remove(addr);
    }

    /// Core's `SetServices`: replace the services of `addr`, if the book
    /// holds it, with those it stated in its `version`. Only for addresses
    /// we dialled, whose `version` speaks for the address; gossip only adds
    /// ([`Self::add_from_replacing`]).
    pub fn set_services(&mut self, addr: &PeerAddr, services: u64) {
        if let Some(e) = self.entries.get_mut(canonical(addr).as_ref()) {
            e.services = services;
        }
    }

    /// Whether `addr` is in the tried table.
    pub fn is_tried(&self, addr: &PeerAddr) -> bool {
        self.entries
            .get(canonical(addr).as_ref())
            .is_some_and(|e| e.tried)
    }

    /// Whether the book holds `addr`, in either table.
    pub fn contains(&self, addr: &PeerAddr) -> bool {
        self.entries.contains_key(canonical(addr).as_ref())
    }

    /// The entry for `addr`, if the book holds it.
    pub fn get(&self, addr: &PeerAddr) -> Option<&AddrEntry> {
        self.entries.get(canonical(addr).as_ref())
    }

    /// Record a failed connection attempt at `now`.
    pub fn mark_attempt(&mut self, addr: &PeerAddr, now: u64) {
        if let Some(e) = self.entries.get_mut(canonical(addr).as_ref()) {
            e.attempts = e.attempts.saturating_add(1);
            e.last_try = now;
        }
    }

    /// Pick an address to dial, biased ~50/50 between tried and new.
    /// Core's `AddrMan::GetAddr` for a `getaddr` reply: a random sample of
    /// at most `max_pct`% of the book, and at most `max_addresses`, with
    /// terrible entries skipped. As in Core the count is taken over the
    /// whole book before the terrible ones are left out.
    pub fn get_addr(&self, max_addresses: usize, max_pct: usize, now: u64) -> Vec<AddrEntry> {
        use rand::seq::SliceRandom as _;
        let mut all: Vec<&AddrEntry> = self.iter().collect();
        if self.det_rng.is_some() {
            all.sort_by(|a, b| a.addr.cmp(&b.addr));
        }
        let mut wanted = all.len();
        if max_pct != 0 {
            wanted = max_pct * wanted / 100;
        }
        if max_addresses != 0 {
            wanted = wanted.min(max_addresses);
        }
        self.with_rng(|rng| all.shuffle(rng));
        all.into_iter()
            .filter(|e| !e.is_terrible(now))
            .take(wanted)
            .cloned()
            .collect()
    }

    pub fn select(&self) -> Option<PeerAddr> {
        use rand::Rng as _;
        let (mut tried, mut new): (Vec<&AddrEntry>, Vec<&AddrEntry>) =
            self.entries.values().partition(|e| e.tried);
        if self.det_rng.is_some() {
            tried.sort_by(|a, b| a.addr.cmp(&b.addr));
            new.sort_by(|a, b| a.addr.cmp(&b.addr));
        }
        let prefer_tried =
            !tried.is_empty() && (new.is_empty() || self.with_rng(|rng| rng.r#gen::<bool>()));
        let pool = if prefer_tried { &tried } else { &new };
        if pool.is_empty() {
            return None;
        }
        let idx = (self.with_rng(|rng| rng.next_u64()) as usize) % pool.len();
        Some(pool[idx].addr.clone())
    }

    /// Every entry, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = &AddrEntry> {
        self.entries.values()
    }

    /// Core's `addpeeraddress`: add `addr` to the new table and, when
    /// `tried`, promote it to the tried table. The error strings are Core's.
    ///
    /// Adding an address that is already present fails with
    /// `failed-adding-to-new` whichever table was asked for, because Core's
    /// `Add` refuses a duplicate before `Good` is ever reached. One whose
    /// tried slot is taken fails with `failed-adding-to-tried` and stays new. The caps
    /// that bound gossip bound this path too, and so does [`admits`]: Core's
    /// `AddSingle` refuses an address that is not routable the same way.
    ///
    /// [`admits`]: Self::admits
    pub fn add_manual(
        &mut self,
        addr: impl Into<PeerAddr>,
        tried: bool,
        now: u64,
    ) -> Result<(), &'static str> {
        let addr = canonical(&addr.into()).into_owned();
        if !self.add(addr.clone(), now) {
            return Err("failed-adding-to-new");
        }
        // A taken tried slot leaves it in new, as Core's `Good` does.
        if tried && !self.mark_good(addr, now) {
            return Err("failed-adding-to-tried");
        }
        Ok(())
    }

    /// New/tried counts per network, keyed by Core's network name (`ipv4`,
    /// `ipv6`, `onion`). Networks with no entries are absent.
    pub fn counts_by_network(&self) -> std::collections::BTreeMap<&'static str, TableCounts> {
        let mut out: std::collections::BTreeMap<&'static str, TableCounts> = Default::default();
        for e in self.entries.values() {
            let c = out.entry(peer_network_name(&e.addr)).or_default();
            if e.tried {
                c.tried += 1;
            } else {
                c.new += 1;
            }
        }
        out
    }

    fn slot_hash(&self, parts: &[&[u8]]) -> u64 {
        let mut data = Vec::new();
        for p in parts {
            data.extend_from_slice(p);
        }
        bitcoin::hashes::siphash24::Hash::hash_to_u64_with_keys(
            self.slot_key.0,
            self.slot_key.1,
            &data,
        )
    }

    /// The tried slot of `addr`, as `bucket * BUCKET_SIZE + position`. The
    /// group is the one cached in its entry, or computed for one not held.
    pub(crate) fn tried_slot(&self, addr: &PeerAddr) -> u64 {
        let group = match self.entries.get(addr) {
            Some(e) => self.tried_slot_in(addr, &e.group),
            None => self.tried_slot_in(addr, &self.group_of(addr)),
        };
        group.bucket * BUCKET_SIZE + group.position
    }

    fn tried_slot_in(&self, addr: &PeerAddr, group: &[u8]) -> AddrSlot {
        let key = addr_key(addr);
        let h1 = self.slot_hash(&[&key]) % TRIED_BUCKETS_PER_GROUP;
        let bucket = self.slot_hash(&[group, &h1.to_le_bytes()]) % TRIED_BUCKET_COUNT;
        let position = self.slot_hash(&[b"K", &bucket.to_le_bytes(), &key]) % BUCKET_SIZE;
        AddrSlot {
            tried: true,
            bucket,
            position,
        }
    }

    /// The slot Core's formulas give `e` (`AddrInfo::GetTriedBucket`,
    /// `GetNewBucket` and `GetBucketPosition` in `src/addrman.cpp`), with
    /// SipHash under the book's key in place of Core's `HashWriter`.
    fn derived_slot(&self, e: &AddrEntry) -> AddrSlot {
        if e.tried {
            return self.tried_slot_in(&e.addr, &e.group);
        }
        let key = addr_key(&e.addr);
        let group = &e.group;
        let bucket = {
            let src_group = &e.source_group;
            let h1 = self.slot_hash(&[group, src_group]) % NEW_BUCKETS_PER_SOURCE_GROUP;
            self.slot_hash(&[src_group, &h1.to_le_bytes()]) % NEW_BUCKET_COUNT
        };
        let position = self.slot_hash(&[b"N", &bucket.to_le_bytes(), &key]) % BUCKET_SIZE;
        AddrSlot {
            tried: false,
            bucket,
            position,
        }
    }

    /// Every entry with its `bucket/position` slot, unique within its
    /// table: a tried entry's is where it is kept, a new entry's is derived
    /// (see the module docs).
    ///
    /// Core never has two entries in one slot (a collision evicts or is
    /// refused), and `getrawaddrman` keys its JSON objects by slot, so a
    /// collision among the derived slots must not be reported twice under
    /// one key. New entries are placed in address order, which keeps the
    /// result deterministic for a given key. A taken slot moves to the next
    /// free position in the same bucket, wrapping within it, and only a full
    /// bucket spills into the next one with room, since the flat map can
    /// hold more of one source group than Core's buckets would.
    pub fn positions(&self) -> Vec<(AddrSlot, &AddrEntry)> {
        let mut entries: Vec<&AddrEntry> = self.entries.values().collect();
        entries.sort_by(|a, b| a.addr.cmp(&b.addr));
        let mut new = TakenSlots::new(NEW_BUCKET_COUNT);
        let mut out = Vec::with_capacity(entries.len());
        for e in entries {
            let mut slot = self.derived_slot(e);
            if !e.tried {
                (slot.bucket, slot.position) = new.take(slot.bucket, slot.position);
            }
            out.push((slot, e));
        }
        out
    }

    // ---- persistence (peers.dat) ----------------------------------------

    /// Load addresses from `path` (no-op if the file is absent). The file
    /// is untrusted: a bad header is an error, but the record count is
    /// capped and malformed records stop the read without failing.
    pub fn load(&mut self, path: &Path) -> Result<(), String> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("reading {}: {e}", path.display())),
        };
        let mut cur = io::Cursor::new(&bytes);
        let mut magic = [0u8; 4];
        if cur.read_exact(&mut magic).is_err() || &magic != b"SADR" {
            return Err(format!("{}: bad peers.dat magic", path.display()));
        }
        let version = read_u32(&mut cur).map_err(|_| "peers.dat: truncated header")?;
        if !(1..=FORMAT_VERSION).contains(&version) {
            return Err(format!("peers.dat: unsupported version {version}"));
        }
        let count = read_u32(&mut cur).unwrap_or(0).min(MAX_ENTRIES as u32);
        let mut read = Vec::new();
        let mut complete = true;
        for _ in 0..count {
            match read_entry(&mut cur, version) {
                Some(e) => read.push(e),
                None => {
                    // truncated/garbage tail — keep what we have
                    complete = false;
                    break;
                }
            }
        }
        // The slot key, which places the tried entries: a fresh one for a
        // file without it, or for a book that already holds entries.
        if complete && self.entries.is_empty() {
            let mut tag = [0u8; 4];
            if cur.read_exact(&mut tag).is_ok()
                && &tag == KEY_TRAILER
                && let (Ok(k0), Ok(k1)) = (read_u64(&mut cur), read_u64(&mut cur))
            {
                self.slot_key = (k0, k1);
            }
        }
        // New entries first, so a tried entry that loses its slot finds its
        // group's new-table count as it will stand.
        read.sort_by_key(|e| e.tried);
        // New entries per source group, to hold each to its share: a file
        // written before the share was kept can hold more of one source.
        let mut from_source: HashMap<Vec<u8>, usize> = HashMap::new();
        for e in self.entries.values().filter(|e| !e.tried) {
            *from_source.entry(e.source_group.clone()).or_default() += 1;
        }
        for mut e in read {
            // A file written before the book refused them can hold
            // addresses it would not take now, `0.0.0.0` learned from a
            // peer's gossip among them. Drop them here, or they would be
            // seeded straight back onto the dial list.
            if !self.admits(&e.addr) || self.entries.contains_key(&e.addr) {
                continue;
            }
            // Recompute the cached group under the active group_fn (the
            // on-disk format does not store it, since `-asmap` can change
            // the grouping between runs).
            e.group = self.group_of(&e.addr);
            e.source_group = self.net_group(&e.source);
            if e.tried {
                // Core's `Unserialize` places each tried entry at its slot
                // and drops one whose slot is taken. A file from before the
                // tried table, or under another key or grouping, can hold
                // more than a slot each: the rest go back to new while their
                // group has room there, and are dropped past it.
                let slot = self.tried_slot_in(&e.addr, &e.group);
                let slot = slot.bucket * BUCKET_SIZE + slot.position;
                match self.tried_slots.entry(slot) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(e.addr.clone());
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {
                        let in_group = self
                            .entries
                            .values()
                            .filter(|o| !o.tried && o.group == e.group)
                            .count();
                        if in_group >= MAX_NEW_PER_GROUP
                            || from_source.get(&e.source_group).copied().unwrap_or(0)
                                >= MAX_NEW_PER_SOURCE_GROUP
                        {
                            continue;
                        }
                        e.tried = false;
                    }
                }
            }
            if !e.tried {
                let n = from_source.entry(e.source_group.clone()).or_default();
                if *n >= MAX_NEW_PER_SOURCE_GROUP {
                    continue;
                }
                *n += 1;
            }
            self.entries.insert(e.addr.clone(), e);
        }
        Ok(())
    }

    /// Atomically write the address book to `path` (temp file + fsync +
    /// rename), mirroring the mempool.dat durability path.
    pub fn dump(&self, path: &Path) -> Result<(), String> {
        let tmp = path.with_extension("dat.tmp");
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"SADR");
        buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        let count_at = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());
        let mut count = 0u32;
        for e in self.entries.values() {
            count += u32::from(write_entry(&mut buf, e));
        }
        buf[count_at..count_at + 4].copy_from_slice(&count.to_le_bytes());
        buf.extend_from_slice(KEY_TRAILER);
        buf.extend_from_slice(&self.slot_key.0.to_le_bytes());
        buf.extend_from_slice(&self.slot_key.1.to_le_bytes());
        {
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| format!("creating {}: {e}", tmp.display()))?;
            f.write_all(&buf)
                .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
            f.sync_all()
                .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        }
        std::fs::rename(&tmp, path)
            .map_err(|e| format!("renaming {} -> {}: {e}", tmp.display(), path.display()))?;
        Ok(())
    }
}

/// The slots of one table for [`AddrMan::positions`]: `take(i)` claims the
/// first free slot at or after `i`, wrapping, which is where a linear probe
/// would land. `next[i] == i` marks a free slot; a taken one points further
/// on, and every slot in `[i, next[i])` is taken. Each `take` points the
/// slots it walked at the one it claimed, so later claims skip a run they
/// have already crossed instead of stepping through it slot by slot, which
/// goes quadratic once many entries share a group's few buckets.
/// The slots [`AddrMan::positions`] has handed out in one table, as one bit
/// per position in a mask per bucket.
struct TakenSlots {
    buckets: Vec<u64>,
}

const _: () = assert!(BUCKET_SIZE == u64::BITS as u64);

impl TakenSlots {
    fn new(buckets: u64) -> Self {
        TakenSlots {
            buckets: vec![0; buckets as usize],
        }
    }

    /// The first free position at or after `position` in `bucket`, wrapping
    /// within the bucket; if the bucket is full, the same search in the next
    /// bucket that is not. Only called while a slot is free (see the
    /// `MAX_ENTRIES` assertions).
    fn take(&mut self, bucket: u64, position: u64) -> (u64, u64) {
        let mut bucket = bucket as usize;
        while self.buckets[bucket] == u64::MAX {
            bucket = (bucket + 1) % self.buckets.len();
        }
        let free = !self.buckets[bucket];
        let offset = u64::from(free.rotate_right(position as u32).trailing_zeros());
        let position = (position + offset) % BUCKET_SIZE;
        self.buckets[bucket] |= 1 << position;
        (bucket as u64, position)
    }
}

fn read_u32(cur: &mut io::Cursor<&Vec<u8>>) -> io::Result<u32> {
    let mut b = [0u8; 4];
    cur.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64(cur: &mut io::Cursor<&Vec<u8>>) -> io::Result<u64> {
    let mut b = [0u8; 8];
    cur.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

/// The tag of an onion address in a version 3 record: an IPv4 address is
/// 0 and an IPv6 one 1, as in every version.
const ONION_TAG: u8 = 2;

/// An address as a record holds it: a tag, then 4 or 16 bytes of IP, or
/// (from version 3) the 32-byte key of an onion.
fn read_net(cur: &mut io::Cursor<&Vec<u8>>, version: u32) -> Option<NetAddr> {
    let mut tag = [0u8; 1];
    cur.read_exact(&mut tag).ok()?;
    match tag[0] {
        0 => {
            let mut o = [0u8; 4];
            cur.read_exact(&mut o).ok()?;
            Some(NetAddr::Ip(IpAddr::from(o)))
        }
        1 => {
            let mut o = [0u8; 16];
            cur.read_exact(&mut o).ok()?;
            Some(NetAddr::Ip(IpAddr::from(o)))
        }
        ONION_TAG if version >= 3 => {
            let mut k = [0u8; 32];
            cur.read_exact(&mut k).ok()?;
            Some(NetAddr::Onion(k))
        }
        _ => None,
    }
}

fn write_net(buf: &mut Vec<u8>, net: &NetAddr) {
    match net {
        NetAddr::Ip(IpAddr::V4(v4)) => {
            buf.push(0);
            buf.extend_from_slice(&v4.octets());
        }
        NetAddr::Ip(IpAddr::V6(v6)) => {
            buf.push(1);
            buf.extend_from_slice(&v6.octets());
        }
        NetAddr::Onion(key) => {
            buf.push(ONION_TAG);
            buf.extend_from_slice(key);
        }
    }
}

fn read_entry(cur: &mut io::Cursor<&Vec<u8>>, version: u32) -> Option<AddrEntry> {
    let net = read_net(cur, version)?;
    let port = {
        let mut b = [0u8; 2];
        cur.read_exact(&mut b).ok()?;
        u16::from_le_bytes(b)
    };
    let mut tried = [0u8; 1];
    cur.read_exact(&mut tried).ok()?;
    let last_success = read_u64(cur).ok()?;
    let attempts = read_u32(cur).ok()?;
    let last_seen = read_u64(cur).ok()?;
    let addr = match &net {
        NetAddr::Ip(ip) => PeerAddr::Socket(SocketAddr::new(*ip, port)),
        NetAddr::Onion(key) => PeerAddr::Onion {
            host: crate::net::peer::torv3_to_onion_host(key),
            port,
        },
    };
    // Version 1 carried neither field: load Core's defaults (the entry is
    // its own source, with NODE_NETWORK | NODE_WITNESS).
    let (services, source) = if version >= 2 {
        (read_u64(cur).ok()?, read_net(cur, version)?)
    } else {
        (DEFAULT_SERVICES, net)
    };
    Some(AddrEntry {
        addr,
        tried: tried[0] != 0,
        last_success,
        attempts,
        last_try: 0,
        last_seen,
        services,
        source,
        // Filled in by `load` under the active group_fn; the groups are not
        // part of the on-disk format.
        group: Vec::new(),
        source_group: Vec::new(),
    })
}

/// Write `e` as a record, and say whether it was. The book admits only an
/// onion whose key it can read, so every entry is.
fn write_entry(buf: &mut Vec<u8>, e: &AddrEntry) -> bool {
    let Some(net) = NetAddr::of(&e.addr) else {
        return false;
    };
    write_net(buf, &net);
    buf.extend_from_slice(&e.addr.port().to_le_bytes());
    buf.push(if e.tried { 1 } else { 0 });
    buf.extend_from_slice(&e.last_success.to_le_bytes());
    buf.extend_from_slice(&e.attempts.to_le_bytes());
    buf.extend_from_slice(&e.last_seen.to_le_bytes());
    buf.extend_from_slice(&e.services.to_le_bytes());
    write_net(buf, &e.source);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// `-test=addrman`: two deterministic books given the same addresses
    /// place them in the same slots and make the same random choices, in
    /// whatever order the addresses arrived. Two normal books do not share
    /// a slot key.
    /// Under `-test=addrman` the terrible entry evicted for room is the
    /// same in every run, whatever order the book was filled in.
    #[test]
    fn a_deterministic_book_evicts_the_same_entry_every_time() {
        let then = 1_000;
        let now = then + 40 * 24 * 60 * 60;
        let evict = |rev: bool| {
            let mut a = AddrMan::new();
            a.set_deterministic();
            let mut ids: Vec<usize> = (0..MAX_NEW_PER_GROUP).collect();
            if rev {
                ids.reverse();
            }
            for i in ids {
                assert!(a.add(sa(&format!("44.1.{}.{}:8333", i / 250, i % 250 + 1)), then));
            }
            let fresh = sa("44.1.9.9:8333");
            let (added, evicted) =
                a.add_seen_replacing(fresh, now, 0, now, DEFAULT_SERVICES, fresh.ip());
            assert!(added);
            evicted.expect("a terrible entry makes room")
        };
        let lowest: PeerAddr = sa("44.1.0.1:8333").into();
        assert_eq!(evict(false), lowest);
        assert_eq!(evict(true), lowest);
    }

    #[test]
    fn a_deterministic_book_places_and_chooses_alike_every_time() {
        let fill = |rev: bool| {
            let mut a = AddrMan::new();
            a.set_deterministic();
            let mut ids: Vec<u8> = (1..=40).collect();
            if rev {
                ids.reverse();
            }
            for i in ids {
                let addr = sa(&format!("{i}.{i}.0.1:8333"));
                assert!(a.add(addr, 1_000));
                // The same third of the addresses tried in both books.
                if i % 3 == 0 {
                    a.mark_good(addr, 1_000);
                }
            }
            a
        };
        let (a, b) = (fill(false), fill(true));
        assert_eq!(a.slot_key, DETERMINISTIC_SLOT_KEY);
        let slots = |m: &AddrMan| {
            let mut v: Vec<(AddrSlot, PeerAddr)> = m
                .positions()
                .into_iter()
                .map(|(s, e)| (s, e.addr.clone()))
                .collect();
            v.sort_by(|x, y| x.1.cmp(&y.1));
            v
        };
        assert_eq!(slots(&a), slots(&b));
        let picks = |m: &AddrMan| (0..20).map(|_| m.select().unwrap()).collect::<Vec<_>>();
        assert_eq!(picks(&a), picks(&b));
        let sample = |m: &AddrMan| {
            m.get_addr(10, 0, 1_000)
                .into_iter()
                .map(|e| e.addr)
                .collect::<Vec<_>>()
        };
        assert_eq!(sample(&a), sample(&b));
        assert_ne!(AddrMan::new().slot_key, AddrMan::new().slot_key);
    }

    #[test]
    fn add_dedups_and_marks_good_promotes() {
        let mut a = AddrMan::new();
        assert!(a.add(sa("1.2.3.4:8333"), 100));
        assert!(!a.add(sa("1.2.3.4:8333"), 200)); // dup refresh
        assert_eq!(a.len(), 1);
        a.mark_good(sa("1.2.3.4:8333"), 300);
        let e = &a.entries[&sa("1.2.3.4:8333").into()];
        assert!(e.tried && e.last_success == 300 && e.attempts == 0);
    }

    #[test]
    fn per_group_cap_enforced() {
        let mut a = AddrMan::new();
        // All in 10.0.x.x → same /16 group.
        for i in 0..(MAX_NEW_PER_GROUP + 10) {
            a.add(sa(&format!("10.0.{}.{}:8333", i / 256, i % 256)), 1);
        }
        assert_eq!(a.len(), MAX_NEW_PER_GROUP);
        // A different group is still accepted.
        assert!(a.add(sa("11.0.0.1:8333"), 1));
    }

    /// A seed's answer is dated days back, but the entries it would replace
    /// are judged at the present: a group full of addresses seen just now
    /// has nothing terrible in it, and the seed is refused, as Core refuses
    /// it. Judged at the seed's date, every one of them read as seen in the
    /// future, and terrible, so seeding evicted fresh entries.
    #[test]
    fn a_seed_dated_days_back_replaces_nothing_fresh() {
        let mut a = AddrMan::new();
        let now = 10_000_000;
        for i in 0..MAX_NEW_PER_GROUP {
            assert!(a.add(sa(&format!("44.1.{}.{}:8333", i / 250, i % 250 + 1)), now));
        }
        let seed = sa("44.1.9.9:8333");
        let five_days = 5 * 24 * 60 * 60;
        assert_eq!(
            a.add_seen_replacing(seed, now - five_days, 0, now, DEFAULT_SERVICES, seed.ip()),
            (false, None)
        );
        assert_eq!(a.len(), MAX_NEW_PER_GROUP);
        assert!(!a.contains(&seed.into()));

        // With room, it goes in under its own date, and a later sighting of
        // a known address never moves its date back.
        let other = sa("45.1.1.1:8333");
        assert!(
            a.add_seen_replacing(other, now - five_days, 0, now, DEFAULT_SERVICES, other.ip())
                .0
        );
        assert_eq!(a.entries[&other.into()].last_seen, now - five_days);
        let known = sa("44.1.0.1:8333");
        a.add_seen_replacing(known, now - five_days, 0, now, DEFAULT_SERVICES, known.ip());
        assert_eq!(a.entries[&known.into()].last_seen, now);
    }

    #[test]
    fn select_prefers_available_pool() {
        let mut a = AddrMan::new();
        assert_eq!(a.select(), None);
        a.add(sa("1.2.3.4:8333"), 1);
        assert_eq!(a.select(), Some(PeerAddr::from(sa("1.2.3.4:8333"))));
        a.mark_good(sa("5.6.7.8:8333"), 2);
        // With both pools non-empty, select returns one of them.
        for _ in 0..20 {
            let s = a.select().unwrap();
            assert!(s == sa("1.2.3.4:8333").into() || s == sa("5.6.7.8:8333").into());
        }
    }

    #[test]
    fn peers_dat_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        let mut a = AddrMan::new();
        a.add(sa("1.2.3.4:8333"), 111);
        a.add(sa("[2001:470::1]:8333"), 222);
        a.mark_good(sa("1.2.3.4:8333"), 333);
        a.dump(&path).unwrap();

        let mut b = AddrMan::new();
        b.load(&path).unwrap();
        assert_eq!(b.len(), 2);
        assert!(b.entries[&sa("1.2.3.4:8333").into()].tried);
        assert_eq!(b.entries[&sa("1.2.3.4:8333").into()].last_success, 333);
        assert!(!b.entries[&sa("[2001:470::1]:8333").into()].tried);
    }

    #[test]
    fn load_missing_is_ok_and_bad_magic_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = AddrMan::new();
        assert!(a.load(&dir.path().join("absent.dat")).is_ok());
        let bad = dir.path().join("bad.dat");
        std::fs::write(&bad, b"XXXXnonsense").unwrap();
        assert!(a.load(&bad).is_err());
    }

    #[test]
    fn mark_good_does_not_insert_past_the_total_cap() {
        // mark_good must honor MAX_ENTRIES for brand-new addresses, so a
        // flood of (e.g. inbound) successful handshakes can't grow the
        // table without bound. An already-present address is still promoted.
        let mut a = AddrMan::new();
        // Fill the table to the cap from distinct groups, a /16 each (so
        // the per-group caps don't interfere); an address whose tried slot
        // is taken stays new.
        for i in 0..MAX_ENTRIES {
            let octet_a = 20 + i / 256;
            let octet_b = i % 256;
            a.mark_good(sa(&format!("{octet_a}.{octet_b}.1.1:8333")), 1);
        }
        assert_eq!(a.len(), MAX_ENTRIES);
        // A brand-new address at capacity is rejected (not inserted).
        a.mark_good(sa("203.0.113.7:8333"), 2);
        assert_eq!(a.len(), MAX_ENTRIES);
        assert!(!a.entries.contains_key(&sa("203.0.113.7:8333").into()));
        // But an address already present is still refreshed/promoted.
        a.mark_good(sa("20.0.1.1:8333"), 99);
        assert_eq!(a.entries[&sa("20.0.1.1:8333").into()].last_success, 99);
    }

    #[test]
    fn add_caches_the_group_key() {
        // The per-group cap reads a cached group rather than re-running
        // group_fn per entry; confirm the cache is populated with the
        // active grouping (default: v4 /16, v6 /32).
        let mut a = AddrMan::new();
        a.add(sa("203.0.113.9:8333"), 1);
        assert_eq!(
            a.entries[&sa("203.0.113.9:8333").into()].group,
            vec![203, 0]
        );
        a.add(sa("[2001:470::1]:8333"), 1);
        assert_eq!(
            a.entries[&sa("[2001:470::1]:8333").into()].group,
            vec![0x20, 0x01, 0x04, 0x70]
        );
        // The cached group is what the per-group cap counts against.
        assert_eq!(a.new_count_in_group(&[203, 0]), 1);
    }

    #[test]
    fn load_recomputes_group_key() {
        // peers.dat does not store the group; it must be recomputed on load
        // (the grouping can change between runs, e.g. when -asmap is added).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        let mut a = AddrMan::new();
        a.add(sa("1.2.3.4:8333"), 1);
        a.dump(&path).unwrap();

        let mut b = AddrMan::new();
        b.load(&path).unwrap();
        assert_eq!(b.entries[&sa("1.2.3.4:8333").into()].group, vec![1, 2]);
    }

    #[test]
    fn services_and_source_survive_a_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        let mut a = AddrMan::new();
        let source: IpAddr = "198.51.100.7".parse().unwrap();
        assert!(a.add_from(sa("1.2.3.4:8333"), 5, 1 | 8 | 1024, source));
        a.add_from(
            sa("[2001:470::5]:18444"),
            6,
            1,
            "2001:470::9".parse::<IpAddr>().unwrap(),
        );
        a.dump(&path).unwrap();

        let mut b = AddrMan::new();
        b.load(&path).unwrap();
        let e = &b.entries[&sa("1.2.3.4:8333").into()];
        assert_eq!(e.services, 1 | 8 | 1024);
        assert_eq!(e.source, source.into());
        let e6 = &b.entries[&sa("[2001:470::5]:18444").into()];
        assert_eq!(e6.services, 1);
        assert_eq!(e6.source, ("2001:470::9".parse::<IpAddr>().unwrap()).into());
    }

    #[test]
    fn gossip_adds_services_and_a_version_replaces_them() {
        let mut a = AddrMan::new();
        let addr = sa("1.2.3.4:8333");
        let source: IpAddr = "198.51.100.7".parse().unwrap();
        a.add_from(addr, 5, 1 | 8, source);
        // Gossip only adds: a later announcement with a new bit gains it,
        // and one without a known bit does not take it away.
        a.add_from(addr, 6, 1 << 30, source);
        assert_eq!(a.entries[&addr.into()].services, 1 | 8 | 1 << 30);
        a.add_from(addr, 7, 1, source);
        assert_eq!(a.entries[&addr.into()].services, 1 | 8 | 1 << 30);
        // The address's own `version` is authoritative.
        a.set_services(&addr.into(), 8);
        assert_eq!(a.entries[&addr.into()].services, 8);
        // An address the book does not hold is not added.
        a.set_services(&sa("5.6.7.8:8333").into(), 1);
        assert!(!a.contains(&sa("5.6.7.8:8333").into()));
    }

    /// A `peers.dat` written by the version 1 writer (no services, no
    /// source): the bytes below are exactly what that writer produced for
    /// one tried IPv4 entry and one new IPv6 entry. It must still load, with
    /// Core's defaults for the two missing fields.
    #[test]
    fn a_version_1_peers_dat_still_loads() {
        let mut v1: Vec<u8> = Vec::new();
        v1.extend_from_slice(b"SADR");
        v1.extend_from_slice(&1u32.to_le_bytes()); // version 1
        v1.extend_from_slice(&2u32.to_le_bytes()); // count
        // 1.2.3.4:8333, tried, last_success 333, attempts 0, last_seen 333
        v1.push(0);
        v1.extend_from_slice(&[1, 2, 3, 4]);
        v1.extend_from_slice(&8333u16.to_le_bytes());
        v1.push(1);
        v1.extend_from_slice(&333u64.to_le_bytes());
        v1.extend_from_slice(&0u32.to_le_bytes());
        v1.extend_from_slice(&333u64.to_le_bytes());
        // [2001:470::1]:8333, new, never connected, 2 attempts, last_seen 222
        v1.push(1);
        v1.extend_from_slice(
            &"2001:470::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        v1.extend_from_slice(&8333u16.to_le_bytes());
        v1.push(0);
        v1.extend_from_slice(&0u64.to_le_bytes());
        v1.extend_from_slice(&2u32.to_le_bytes());
        v1.extend_from_slice(&222u64.to_le_bytes());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        std::fs::write(&path, &v1).unwrap();
        let mut a = AddrMan::new();
        a.load(&path).unwrap();
        assert_eq!(a.len(), 2);
        let e = &a.entries[&sa("1.2.3.4:8333").into()];
        assert!(e.tried);
        assert_eq!((e.last_success, e.last_seen), (333, 333));
        assert_eq!(e.services, DEFAULT_SERVICES);
        assert_eq!(e.source, ("1.2.3.4".parse::<IpAddr>().unwrap()).into());
        let e6 = &a.entries[&sa("[2001:470::1]:8333").into()];
        assert!(!e6.tried);
        assert_eq!((e6.attempts, e6.last_seen), (2, 222));
        assert_eq!(e6.services, DEFAULT_SERVICES);

        // Re-dumped, it is a current file that keeps what it had.
        a.dump(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[4..8], &FORMAT_VERSION.to_le_bytes());
        let mut b = AddrMan::new();
        b.load(&path).unwrap();
        assert_eq!(b.len(), 2);
    }

    #[test]
    fn an_unknown_peers_dat_version_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        let mut bytes = b"SADR".to_vec();
        bytes.extend_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        std::fs::write(&path, &bytes).unwrap();
        assert!(AddrMan::new().load(&path).is_err());
    }

    /// Warnet's address-manager check reads `getrawaddrman` and wants more
    /// than one distinct bucket in a table. Fifty addresses over three /16s
    /// must spread across buckets in both tables, the way Core's do.
    #[test]
    fn derived_slots_spread_across_buckets() {
        let mut a = AddrMan::new();
        for i in 0..50u8 {
            let net = [10u8, 172, 192][(i % 3) as usize];
            let src: IpAddr = format!("{}.{}.0.1", 100 + (i % 7), i).parse().unwrap();
            a.add_from(
                sa(&format!("{net}.{}.{}.1:8333", i % 3, i)),
                1,
                DEFAULT_SERVICES,
                src,
            );
        }
        // Promote a third of them (all inside the three /16s).
        let tried: Vec<PeerAddr> = a.iter().map(|e| e.addr.clone()).step_by(3).collect();
        for addr in &tried {
            a.mark_good(addr.clone(), 2);
        }
        let slots = a.positions();
        assert_eq!(slots.len(), 50);
        for table in [false, true] {
            let buckets: std::collections::HashSet<u64> = slots
                .iter()
                .filter(|(s, _)| s.tried == table)
                .map(|(s, _)| s.bucket)
                .collect();
            assert!(
                buckets.len() > 1,
                "tried={table}: one bucket for every entry"
            );
        }
        // Slots are unique per table and inside Core's geometry.
        let mut seen = std::collections::HashSet::new();
        for (s, _) in &slots {
            assert!(
                seen.insert((s.tried, s.bucket, s.position)),
                "duplicate slot {s:?}"
            );
            assert!(s.position < BUCKET_SIZE);
            assert!(
                s.bucket
                    < if s.tried {
                        TRIED_BUCKET_COUNT
                    } else {
                        NEW_BUCKET_COUNT
                    }
            );
        }
    }

    /// Warnet's tanks all sit in one /16. Core spreads one group's tried
    /// entries across up to eight buckets (`TRIED_BUCKETS_PER_GROUP`); a
    /// derivation that hashed the group alone would put them all in one.
    #[test]
    fn one_group_still_spans_several_tried_buckets() {
        let mut a = AddrMan::new();
        for i in 0..32u8 {
            a.mark_good(sa(&format!("10.244.{i}.5:18444")), 1);
        }
        let buckets: std::collections::HashSet<u64> = a
            .positions()
            .iter()
            .filter(|(s, _)| s.tried)
            .map(|(s, _)| s.bucket)
            .collect();
        assert!(buckets.len() > 1, "{buckets:?}");
        assert!(
            buckets.len() <= TRIED_BUCKETS_PER_GROUP as usize,
            "{buckets:?}"
        );
    }

    /// One /16's tried entries share at most eight buckets of 64 slots, so
    /// of 300 some collide; each tried one has its own slot, or
    /// `getrawaddrman` would report two entries under one key and drop one.
    #[test]
    fn colliding_slots_are_moved_not_shared() {
        let mut a = AddrMan::new();
        for i in 0..300u16 {
            a.mark_good(sa(&format!("10.244.{}.{}:18444", i / 256, i % 256)), 1);
        }
        let slots = a.positions();
        let unique: std::collections::HashSet<(bool, u64, u64)> = slots
            .iter()
            .map(|(s, _)| (s.tried, s.bucket, s.position))
            .collect();
        assert_eq!(unique.len(), slots.len());
    }

    /// The placement `positions` makes, one slot at a time: the derived
    /// bucket's positions from the derived one, wrapping within the bucket,
    /// then the next bucket's from the same position, and so on.
    fn probed_positions(a: &AddrMan) -> Vec<(AddrSlot, PeerAddr)> {
        let mut entries: Vec<&AddrEntry> = a.entries.values().collect();
        entries.sort_by(|a, b| a.addr.cmp(&b.addr));
        let mut taken = std::collections::HashSet::new();
        entries
            .into_iter()
            .map(|e| {
                let mut slot = a.derived_slot(e);
                let (start_bucket, start_position) = (slot.bucket, slot.position);
                let buckets = if e.tried {
                    TRIED_BUCKET_COUNT
                } else {
                    NEW_BUCKET_COUNT
                };
                let probe = (0..buckets).flat_map(|b| {
                    (0..BUCKET_SIZE).map(move |p| {
                        (
                            (start_bucket + b) % buckets,
                            (start_position + p) % BUCKET_SIZE,
                        )
                    })
                });
                for (bucket, position) in probe {
                    if taken.insert((e.tried, bucket, position)) {
                        (slot.bucket, slot.position) = (bucket, position);
                        break;
                    }
                }
                (slot, e.addr.clone())
            })
            .collect()
    }

    /// Tried entries in one /16 share its eight buckets (512 slots), and the
    /// rest of 3000 stay new or are refused; new entries from one source
    /// group share its 64 buckets. Placement matches a slot-by-slot probe.
    #[test]
    fn positions_match_a_slot_by_slot_probe_under_heavy_collision() {
        let mut a = AddrMan::new();
        for i in 0..3000u32 {
            a.mark_good(sa(&format!("10.244.{}.{}:18444", i / 256, i % 256)), 1);
        }
        let src: IpAddr = "100.1.0.1".parse().unwrap();
        for i in 0..500u32 {
            a.add_from(
                sa(&format!("{}.{}.7.1:8333", 20 + i % 50, i / 50)),
                1,
                DEFAULT_SERVICES,
                src,
            );
        }
        let placed: Vec<(AddrSlot, PeerAddr)> = a
            .positions()
            .into_iter()
            .map(|(s, e)| (s, e.addr.clone()))
            .collect();
        assert_eq!(placed.len(), a.len());
        assert_eq!(placed, probed_positions(&a));
    }

    /// A claim takes the first free position at or after the start in its
    /// own bucket, wrapping to the bucket's first position and not into the
    /// next bucket. Only a full bucket sends it on, and the last bucket
    /// wraps to the first.
    #[test]
    fn taken_slots_stay_in_their_bucket_until_it_is_full() {
        let mut t = TakenSlots::new(3);
        assert_eq!(t.take(1, 62), (1, 62));
        assert_eq!(t.take(1, 62), (1, 63));
        assert_eq!(t.take(1, 63), (1, 0));
        assert_eq!(t.take(1, 0), (1, 1));
        for _ in 4..BUCKET_SIZE {
            t.take(1, 5);
        }
        assert_eq!(t.take(1, 40), (2, 40));
        for _ in 1..BUCKET_SIZE {
            t.take(2, 0);
        }
        assert_eq!(t.take(2, 7), (0, 7));
    }

    /// The `getrawaddrman` flake: 32 tried entries in one /16 sometimes came
    /// out in nine buckets, when two shared a derived slot at a bucket's last
    /// position and the second moved to the next bucket's first. With room
    /// in every bucket, each entry must keep its derived bucket, whatever
    /// the key.
    #[test]
    fn a_collision_keeps_the_entry_in_its_derived_bucket() {
        for k in 0..500u64 {
            let mut a = AddrMan::new();
            a.slot_key = (k, k.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            for i in 0..32u8 {
                a.mark_good(sa(&format!("10.244.{i}.5:18444")), 1);
            }
            for (slot, e) in a.positions() {
                assert_eq!(slot.bucket, a.derived_slot(e).bucket, "key {k}: {}", e.addr);
            }
        }
    }

    /// #924: one /16 that connects without end gets no more of the tried
    /// table than its eight buckets, 512 slots, and no more than its 64
    /// places in the new table: the rest is refused. satd promoted every
    /// address it reached, so one group could fill all 16,384.
    #[test]
    fn one_group_cannot_hold_more_than_its_share_of_tried() {
        let mut a = AddrMan::new();
        for i in 0..MAX_ENTRIES {
            a.mark_good(sa(&format!("10.244.{}.{}:18444", i / 256, i % 256)), 1);
        }
        let tried: Vec<&AddrEntry> = a.iter().filter(|e| e.tried).collect();
        assert!(
            tried.len() <= (TRIED_BUCKETS_PER_GROUP * BUCKET_SIZE) as usize,
            "{}",
            tried.len()
        );
        assert!(
            tried.len() > 100,
            "the group still gets its share: {}",
            tried.len()
        );
        let buckets: std::collections::HashSet<u64> = tried
            .iter()
            .filter_map(|e| a.tried_bucket(&e.addr))
            .collect();
        assert!(
            buckets.len() <= TRIED_BUCKETS_PER_GROUP as usize,
            "{buckets:?}"
        );
        assert!(a.new_count_in_group(&[10, 244]) <= MAX_NEW_PER_GROUP);
        assert_eq!(a.len(), tried.len() + a.new_count_in_group(&[10, 244]));
        assert!(a.tried_collisions.len() <= TRIED_COLLISION_SIZE);
        assert_slots_consistent(&a);
    }

    /// The tried table and the entries agree: every tried entry sits at its
    /// own slot, and every slot holds a tried entry.
    fn assert_slots_consistent(a: &AddrMan) {
        let tried = a.iter().filter(|e| e.tried).count();
        assert_eq!(a.tried_slots.len(), tried);
        for (slot, addr) in &a.tried_slots {
            assert!(a.entries[addr].tried, "{addr}");
            assert_eq!(a.tried_slot(addr), *slot, "{addr}");
        }
    }

    /// Diverse tried entries survive a flood from one group: a promotion
    /// into a taken slot waits on the incumbent instead of replacing it
    /// (test-before-evict).
    #[test]
    fn a_flood_from_one_group_evicts_no_diverse_tried_entry() {
        let mut a = AddrMan::new();
        let diverse: Vec<SocketAddr> = (0..2000u32)
            .map(|i| sa(&format!("{}.{}.1.1:8333", 20 + i / 250, i % 250)))
            .filter(|addr| a.mark_good(*addr, 1))
            .collect();
        assert!(diverse.len() > 1500, "{}", diverse.len());
        for i in 0..20_000u32 {
            a.mark_good(
                sa(&format!("44.7.{}.{}:8333", (i / 250) % 250, i % 250 + 1)),
                2,
            );
        }
        for addr in &diverse {
            assert!(a.is_tried(&(*addr).into()), "{addr} lost its tried slot");
        }
        assert_slots_consistent(&a);
    }

    /// Two addresses with one tried slot, under some key: the second waits
    /// in the collision set.
    fn colliding_pair() -> (AddrMan, SocketAddr, SocketAddr) {
        let mut a = AddrMan::new();
        let old = sa("44.7.0.1:8333");
        assert!(a.mark_good(old, 1_000));
        let slot = a.tried_slot(&old.into());
        let new = (2..60_000u32)
            .map(|i| sa(&format!("44.7.{}.{}:8333", i / 250, i % 250 + 1)))
            .find(|c| a.tried_slot(&(*c).into()) == slot)
            .expect("a colliding address");
        a.add(new, 1_000);
        (a, old, new)
    }

    /// Core's `ResolveCollisions_`: an incumbent that connected in the last
    /// four hours keeps its slot; one that failed a dial since, a minute
    /// after the dial, gives it up and goes back to new.
    #[test]
    fn a_collision_replaces_the_incumbent_only_after_it_fails() {
        let (mut a, old, new) = colliding_pair();
        let t = 1_000;
        assert!(!a.mark_good(new, t), "the slot is taken");
        assert!(!a.is_tried(&new.into()) && a.is_tried(&old.into()));
        assert_eq!(a.select_tried_collision(), Some(PeerAddr::from(old)));

        // Alive within four hours: the newcomer stays new.
        assert!(a.resolve_collisions(t + 60).is_empty());
        assert!(a.is_tried(&old.into()) && !a.is_tried(&new.into()));
        assert!(a.tried_collisions.is_empty(), "the collision is settled");

        // Five hours on, with the incumbent's dial failing.
        let t2 = t + 5 * 3600;
        a.mark_good(new, t2);
        a.mark_attempt(&old.into(), t2);
        a.resolve_collisions(t2 + 30);
        assert!(a.is_tried(&old.into()), "a minute's grace after the dial");
        a.resolve_collisions(t2 + 61);
        assert!(a.is_tried(&new.into()), "the newcomer takes the slot");
        assert!(
            a.contains(&old.into()) && !a.is_tried(&old.into()),
            "the incumbent goes back to new"
        );
        assert_slots_consistent(&a);
    }

    /// Core's one-minute grace: an entry is not terrible within a minute of
    /// its last dial, whatever its failures.
    #[test]
    fn an_entry_is_not_terrible_within_a_minute_of_a_dial() {
        let mut a = AddrMan::new();
        let addr = sa("44.7.0.1:8333");
        a.add(addr, 1_000);
        for _ in 0..3 {
            a.mark_attempt(&addr.into(), 1_000);
        }
        assert!(!a.entries[&addr.into()].is_terrible(1_060));
        assert!(a.entries[&addr.into()].is_terrible(1_061));
    }

    /// A removed tried entry frees the slot it was placed in, under the
    /// group cached with it, even when the group function has changed since.
    #[test]
    fn removing_a_tried_entry_frees_its_slot_under_its_own_group() {
        let mut a = AddrMan::new();
        let addr = sa("44.7.0.1:8333");
        assert!(a.mark_good(addr, 1));
        a.set_group_fn(Box::new(|_| vec![9, 9, 9]));
        a.remove_entry(&addr.into());
        assert!(a.tried_slots.is_empty());
    }

    /// An incumbent nobody tests is replaced once the newcomer has waited
    /// 40 minutes since it connected.
    #[test]
    fn an_untested_incumbent_is_replaced_after_the_test_window() {
        let (mut a, old, new) = colliding_pair();
        let t = 1_000 + 5 * 3600;
        a.mark_good(new, t);
        a.resolve_collisions(t + 39 * 60);
        assert!(a.is_tried(&old.into()));
        a.resolve_collisions(t + 41 * 60);
        assert!(a.is_tried(&new.into()) && !a.is_tried(&old.into()));
        assert_slots_consistent(&a);
    }

    /// `addpeeraddress … true` into a taken slot answers Core's error and
    /// leaves the address in new.
    #[test]
    fn add_manual_into_a_taken_tried_slot_fails_at_tried() {
        let mut a = AddrMan::new();
        let old = sa("44.7.0.1:8333");
        a.mark_good(old, 1);
        let slot = a.tried_slot(&old.into());
        let new = (2..60_000u32)
            .map(|i| sa(&format!("44.7.{}.{}:8333", i / 250, i % 250 + 1)))
            .find(|c| a.tried_slot(&(*c).into()) == slot)
            .unwrap();
        assert_eq!(a.add_manual(new, true, 1), Err("failed-adding-to-tried"));
        assert!(a.contains(&new.into()) && !a.is_tried(&new.into()));
    }

    /// The slot key is kept in `peers.dat`, so every tried entry comes back
    /// in its slot; the trailer comes after the records, where a reader
    /// that predates it stops.
    #[test]
    fn tried_slots_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        let mut a = AddrMan::new();
        for i in 0..300u32 {
            a.mark_good(sa(&format!("{}.{}.3.4:8333", 20 + i % 30, i / 30)), 5);
        }
        a.dump(&path).unwrap();
        let mut b = AddrMan::new();
        b.load(&path).unwrap();
        assert_eq!(b.slot_key, a.slot_key);
        let mut before: Vec<(u64, PeerAddr)> =
            a.tried_slots.iter().map(|(k, v)| (*k, v.clone())).collect();
        let mut after: Vec<(u64, PeerAddr)> =
            b.tried_slots.iter().map(|(k, v)| (*k, v.clone())).collect();
        before.sort();
        after.sort();
        assert_eq!(before, after);
        assert_slots_consistent(&b);
    }

    /// A book written before the tried table (no key, and one /16 with
    /// thousands of tried entries) loads with that group held to its slots;
    /// the rest go back to new up to the group's cap, and are dropped past
    /// it, while other groups' entries load untouched.
    #[test]
    fn an_old_book_full_of_one_group_loads_within_its_share() {
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"SADR");
        buf.extend_from_slice(&2u32.to_le_bytes());
        let mut all = Vec::new();
        for i in 0..3000u32 {
            all.push((
                sa(&format!("10.244.{}.{}:18444", i / 250, i % 250 + 1)),
                true,
            ));
        }
        for i in 0..100u32 {
            all.push((sa(&format!("{}.9.9.9:8333", 20 + i)), true));
        }
        buf.extend_from_slice(&(all.len() as u32).to_le_bytes());
        for (addr, tried) in &all {
            let e = AddrEntry {
                addr: (*addr).into(),
                tried: *tried,
                last_success: 7,
                attempts: 0,
                last_try: 0,
                last_seen: 7,
                services: DEFAULT_SERVICES,
                source: addr.ip().into(),
                group: Vec::new(),
                source_group: Vec::new(),
            };
            write_entry(&mut buf, &e);
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        std::fs::write(&path, &buf).unwrap();
        let mut a = AddrMan::new();
        a.load(&path).unwrap();
        let group_tried = a.iter().filter(|e| e.tried && e.group == [10, 244]).count();
        assert!(group_tried <= 512, "{group_tried}");
        assert_eq!(a.new_count_in_group(&[10, 244]), MAX_NEW_PER_GROUP);
        // A single-address group that lost its slot has room in new.
        for i in 0..100u32 {
            assert!(
                a.contains(&(sa(&format!("{}.9.9.9:8333", 20 + i))).into()),
                "{i}"
            );
        }
        assert_eq!(a.len(), group_tried + MAX_NEW_PER_GROUP + 100);
        assert_slots_consistent(&a);
    }

    #[test]
    fn derived_slots_are_stable_within_a_process() {
        let mut a = AddrMan::new();
        for i in 0..20u8 {
            a.add(sa(&format!("{}.1.1.1:8333", 20 + i)), 1);
        }
        let first: Vec<(AddrSlot, PeerAddr)> = a
            .positions()
            .into_iter()
            .map(|(s, e)| (s, e.addr.clone()))
            .collect();
        let again: Vec<(AddrSlot, PeerAddr)> = a
            .positions()
            .into_iter()
            .map(|(s, e)| (s, e.addr.clone()))
            .collect();
        assert_eq!(first, again);
    }

    #[test]
    fn add_manual_reports_core_errors() {
        let mut a = AddrMan::new();
        assert_eq!(a.add_manual(sa("1.0.0.0:8333"), false, 1), Ok(()));
        // Already present: fails at the new table whichever table was asked.
        assert_eq!(
            a.add_manual(sa("1.0.0.0:8333"), false, 1),
            Err("failed-adding-to-new")
        );
        assert_eq!(
            a.add_manual(sa("1.0.0.0:8333"), true, 1),
            Err("failed-adding-to-new")
        );
        assert!(!a.entries[&sa("1.0.0.0:8333").into()].tried);
        assert_eq!(a.add_manual(sa("1.2.3.4:8333"), true, 1), Ok(()));
        let e = &a.entries[&sa("1.2.3.4:8333").into()];
        assert!(e.tried);
        assert_eq!(Some(e.source.clone()), NetAddr::of(&e.addr));
        assert_eq!(e.services, DEFAULT_SERVICES);
        let counts = a.counts_by_network();
        assert_eq!(counts["ipv4"], TableCounts { new: 1, tried: 1 });
        assert!(!counts.contains_key("ipv6"));
    }

    /// The book refuses an address that names no host on every path in:
    /// gossip (`add_from`), `addpeeraddress` (`add_manual`, with Core's
    /// error), a successful connect (`mark_good`) and `peers.dat` (`load`).
    /// A satd before this rule could have written `0.0.0.0` to its file;
    /// loading must drop it rather than seed it back onto the dial list.
    #[test]
    fn an_invalid_address_never_enters_the_book() {
        let invalid = [
            "0.0.0.0:18444",
            "255.255.255.255:18444",
            "[::]:18444",
            "[2001:db8::1]:8333",
        ];
        let mut a = AddrMan::new();
        for bad in invalid {
            assert!(!a.admits(&sa(bad).into()), "{bad}");
            assert!(
                !a.add_from(sa(bad), 1, DEFAULT_SERVICES, sa("1.2.3.4:8333").ip()),
                "{bad}"
            );
            assert_eq!(
                a.add_manual(sa(bad), true, 1),
                Err("failed-adding-to-new"),
                "{bad}"
            );
            a.mark_good(sa(bad), 1);
        }
        assert!(a.is_empty(), "nothing invalid was taken");

        // A file holding them, as a satd before the rule could write it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"SADR");
        buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        let kept = sa("1.2.3.4:8333");
        let all: Vec<SocketAddr> = invalid.iter().map(|s| sa(s)).chain([kept]).collect();
        buf.extend_from_slice(&(all.len() as u32).to_le_bytes());
        for addr in &all {
            let e = AddrEntry {
                addr: (*addr).into(),
                tried: true,
                last_success: 1,
                attempts: 0,
                last_try: 0,
                last_seen: 1,
                services: DEFAULT_SERVICES,
                source: addr.ip().into(),
                group: Vec::new(),
                source_group: Vec::new(),
            };
            write_entry(&mut buf, &e);
        }
        std::fs::write(&path, &buf).unwrap();
        let mut b = AddrMan::new();
        b.load(&path).unwrap();
        assert_eq!(b.len(), 1, "only the valid entry loads");
        assert!(b.entries.contains_key(&kept.into()));
        assert_eq!(
            b.iter().map(|e| e.addr.clone()).collect::<Vec<_>>(),
            vec![PeerAddr::from(kept)]
        );
    }

    /// Off regtest the book takes Core's rule: routable addresses only, on
    /// every path in. Private, loopback and link-local addresses are valid
    /// but refused; with `set_admit_private` (regtest) they are taken.
    #[test]
    fn a_private_address_is_refused_unless_admitted() {
        let private = [
            "10.0.0.1:8333",
            "127.0.0.1:18444",
            "192.168.1.5:8333",
            "[fe80::1]:8333",
            "[::1]:8333",
        ];
        let mut strict = AddrMan::new();
        strict.set_admit_private(false);
        for p in private {
            assert!(!strict.admits(&sa(p).into()), "{p}");
            assert!(!strict.add(sa(p), 1), "{p}");
            assert_eq!(
                strict.add_manual(sa(p), false, 1),
                Err("failed-adding-to-new"),
                "{p}"
            );
            strict.mark_good(sa(p), 1);
        }
        assert!(strict.is_empty());
        assert!(
            strict.add(sa("1.2.3.4:8333"), 1),
            "a routable address is taken"
        );

        // The same file loads differently under the two rules.
        let mut lax = AddrMan::new();
        for p in private {
            assert!(
                lax.add(sa(p), 1),
                "{p} is taken when private addresses are admitted"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        lax.dump(&path).unwrap();
        let mut reloaded = AddrMan::new();
        reloaded.set_admit_private(false);
        reloaded.load(&path).unwrap();
        assert!(
            reloaded.is_empty(),
            "a strict book drops private entries on load"
        );
    }

    #[test]
    fn network_names_follow_core() {
        assert_eq!(network_name("1.2.3.4".parse().unwrap()), "ipv4");
        assert_eq!(network_name("::ffff:1.2.3.4".parse().unwrap()), "ipv4");
        assert_eq!(network_name("2001:db8::1".parse().unwrap()), "ipv6");
        assert_eq!(addr_string("::ffff:1.2.3.4".parse().unwrap()), "1.2.3.4");
        assert_eq!(addr_string("2001:db8::1".parse().unwrap()), "2001:db8::1");
    }

    /// A well-formed v3 onion whose key starts with `first` (which sets its
    /// network group) and is otherwise filled with `fill`.
    fn onion(first: u8, fill: u8, port: u16) -> PeerAddr {
        let mut key = [fill; 32];
        key[0] = first;
        PeerAddr::Onion {
            host: crate::net::peer::torv3_to_onion_host(&key),
            port,
        }
    }

    fn key_of(addr: &PeerAddr) -> [u8; 32] {
        match NetAddr::of(addr) {
            Some(NetAddr::Onion(k)) => k,
            other => panic!("not an onion: {other:?}"),
        }
    }

    /// #1157: an onion entry, and an onion source, survive `peers.dat` in
    /// version 3, tried or new, and the book reports them as Core does.
    #[test]
    fn onion_entries_round_trip_in_version_3() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        let mut a = AddrMan::new();
        let learned = onion(0x10, 1, 9333);
        let tried = onion(0x20, 2, 8333);
        let announcer = NetAddr::of(&onion(0x30, 3, 1)).unwrap();
        assert!(a.add_from(learned.clone(), 50, 1 | 8 | 64, announcer.clone()));
        assert!(a.add_from(sa("1.2.3.4:8333"), 50, DEFAULT_SERVICES, announcer.clone()));
        assert!(a.mark_good(tried.clone(), 60));
        a.dump(&path).unwrap();
        assert_eq!(&std::fs::read(&path).unwrap()[4..8], &3u32.to_le_bytes());

        let mut b = AddrMan::new();
        b.load(&path).unwrap();
        assert_eq!(b.len(), 3);
        let e = b.get(&learned).expect("the learned onion loads");
        assert!(!e.tried);
        assert_eq!((e.services, e.last_seen), (1 | 8 | 64, 50));
        assert_eq!(e.source, announcer);
        assert_eq!(
            b.get(&sa("1.2.3.4:8333").into()).unwrap().source,
            announcer,
            "an onion source of an IP entry"
        );
        assert!(b.is_tried(&tried), "a tried onion stays tried");
        assert_eq!(b.tried_slot(&tried), a.tried_slot(&tried), "at its slot");
        assert_eq!(
            b.counts_by_network()["onion"],
            TableCounts { new: 1, tried: 1 }
        );
        assert_eq!(peer_network_name(&learned), "onion");
        let PeerAddr::Onion { host, .. } = &learned else {
            unreachable!()
        };
        assert_eq!(peer_addr_string(&learned), *host);
        assert_eq!(announcer.network_name(), "onion");
        assert!(announcer.addr_string().ends_with(".onion"));
    }

    /// The format bump keeps a version 2 file loading: its records have the
    /// layout of a version 3 IP record. An onion tag is version 3's only: in
    /// a version 2 file it is garbage, and the read stops there.
    #[test]
    fn a_version_2_peers_dat_still_loads() {
        let entry = |addr: &str, source: &str| AddrEntry {
            addr: sa(addr).into(),
            tried: false,
            last_success: 0,
            attempts: 1,
            last_try: 0,
            last_seen: 77,
            services: 1 | 1024,
            source: NetAddr::Ip(source.parse().unwrap()),
            group: Vec::new(),
            source_group: Vec::new(),
        };
        let file = |records: &[AddrEntry], onion_too: bool| {
            let mut buf: Vec<u8> = Vec::new();
            buf.extend_from_slice(b"SADR");
            buf.extend_from_slice(&2u32.to_le_bytes());
            buf.extend_from_slice(&(records.len() as u32 + u32::from(onion_too)).to_le_bytes());
            for e in records {
                assert!(write_entry(&mut buf, e));
            }
            if onion_too {
                let mut e = records[0].clone();
                e.addr = onion(0x40, 4, 9333);
                assert!(write_entry(&mut buf, &e));
            }
            buf
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        let records = [
            entry("1.2.3.4:8333", "198.51.100.1"),
            entry("[2001:470::1]:8333", "2001:470::9"),
        ];
        std::fs::write(&path, file(&records, false)).unwrap();
        let mut a = AddrMan::new();
        a.load(&path).unwrap();
        assert_eq!(a.len(), 2);
        let e = a.get(&sa("[2001:470::1]:8333").into()).unwrap();
        assert_eq!((e.attempts, e.last_seen, e.services), (1, 77, 1 | 1024));
        assert_eq!(e.source, NetAddr::Ip("2001:470::9".parse().unwrap()));

        std::fs::write(&path, file(&records, true)).unwrap();
        let mut b = AddrMan::new();
        b.load(&path).unwrap();
        assert_eq!(
            b.len(),
            2,
            "the onion record is not read from a version 2 file"
        );
    }

    /// An onion's network group is Core's for Tor: the network and the top
    /// four bits of its key, so sixteen groups in all, none an IP group. Two
    /// onions whose keys differ past those bits share a group and its cap.
    #[test]
    fn onions_are_grouped_by_the_top_four_bits_of_their_key() {
        let a = AddrMan::new();
        let group = |addr: &PeerAddr| a.group_of(addr);
        assert_eq!(group(&onion(0x12, 1, 1)), group(&onion(0x1f, 2, 2)));
        assert_ne!(group(&onion(0x12, 1, 1)), group(&onion(0x22, 1, 1)));
        assert_eq!(group(&onion(0x12, 1, 1)), vec![0xF0, b'o', 0x1F]);
        let groups: std::collections::HashSet<Vec<u8>> =
            (0..=255u8).map(|b| group(&onion(b, 9, 1))).collect();
        assert_eq!(groups.len(), 16);
        // Not an IPv4 /16 such as 3.31.0.0's ([3, 31]), nor any IP group.
        assert!(groups.iter().all(|g| g.len() == 3));

        // Sixteen keys in one group: its new-table cap holds.
        let mut b = AddrMan::new();
        for i in 0..(MAX_NEW_PER_GROUP + 10) {
            let source = NetAddr::Ip(IpAddr::from([20 + (i % 100) as u8, 1, 1, 1]));
            b.add_from(
                onion(0x50 | (i % 16) as u8, i as u8, 9333),
                1,
                DEFAULT_SERVICES,
                source,
            );
        }
        assert_eq!(b.len(), MAX_NEW_PER_GROUP, "one onion group, one cap");
    }

    /// Anyone can make onions in all sixteen groups, so one source holds at
    /// most [`MAX_NEW_PER_GROUP`] onion entries in the new table (#1120 kept
    /// that share for the separate onion list). A full share makes room by
    /// dropping a terrible onion of that source; another source's onions,
    /// and the source's own clearnet addresses, are not held back by it.
    #[test]
    fn one_source_cannot_fill_the_onion_part_of_the_book() {
        let mut a = AddrMan::new();
        let source = NetAddr::Ip("198.51.100.7".parse().unwrap());
        let now = 10_000_000;
        for i in 0..200usize {
            a.add_from(
                onion((i % 256) as u8, (i / 256) as u8 + 1, 9333),
                now,
                DEFAULT_SERVICES,
                source.clone(),
            );
        }
        assert_eq!(a.len(), MAX_NEW_PER_GROUP, "one source's share of onions");
        // The same /16 is the same source group.
        let neighbour = NetAddr::Ip("198.51.9.9".parse().unwrap());
        assert!(!a.add_from(onion(0x01, 0xEE, 9333), now, DEFAULT_SERVICES, neighbour));
        let other = NetAddr::Ip("203.0.113.1".parse().unwrap());
        assert!(
            a.add_from(onion(0x01, 0xEE, 9333), now, DEFAULT_SERVICES, other),
            "another source's onion"
        );
        assert!(
            a.add_from(sa("44.1.1.1:8333"), now, DEFAULT_SERVICES, source.clone()),
            "its clearnet addresses"
        );

        // Past Core's grace, an onion of that source that failed three dials
        // and never connected is terrible, and gives up its place.
        let dead = a
            .iter()
            .find(|e| e.addr.is_onion() && e.source == source)
            .map(|e| e.addr.clone())
            .unwrap();
        for _ in 0..3 {
            a.mark_attempt(&dead, now - 120);
        }
        let fresh = onion(0x02, 0xEF, 9333);
        assert_eq!(
            a.add_from_replacing(fresh.clone(), now, DEFAULT_SERVICES, source.clone()),
            (true, Some(dead.clone()))
        );
        assert!(a.contains(&fresh) && !a.contains(&dead));
    }

    /// A full onion share and a full onion group at once: the entry dropped
    /// for a newcomer must be of both. One of the source's terrible onions
    /// from another group would leave the newcomer's group past its cap.
    #[test]
    fn a_full_share_and_a_full_group_drop_an_entry_of_both() {
        let now = 10_000_000;
        let target = 0x70;
        let source = NetAddr::Ip("198.51.100.7".parse().unwrap());
        let newcomer = onion(target, 0xFE, 9333);
        // The source's share: 63 terrible onions in other groups and one in
        // the newcomer's, terrible or not. The newcomer's group: that one
        // and 63 from other sources.
        let book = |shared_is_terrible: bool| {
            let mut a = AddrMan::new();
            for i in 0..MAX_NEW_PER_GROUP - 1 {
                let other = NetAddr::Ip(IpAddr::from([30 + i as u8, 1, 1, 1]));
                assert!(a.add_from(
                    onion(target | (i % 16) as u8, i as u8, 9333),
                    now,
                    DEFAULT_SERVICES,
                    other
                ));
                let elsewhere = onion(((i % 6) as u8) << 4, 0x80 | i as u8, 9333);
                assert!(a.add_from(elsewhere.clone(), now, DEFAULT_SERVICES, source.clone()));
                for _ in 0..3 {
                    a.mark_attempt(&elsewhere, now - 120);
                }
            }
            let shared = onion(target | 1, 0xFD, 9333);
            assert!(a.add_from(shared.clone(), now, DEFAULT_SERVICES, source.clone()));
            if shared_is_terrible {
                for _ in 0..3 {
                    a.mark_attempt(&shared, now - 120);
                }
            }
            assert_eq!(
                a.new_count_in_group(&a.group_of(&newcomer)),
                MAX_NEW_PER_GROUP,
                "fixture: group full"
            );
            (a, shared)
        };

        let (mut a, _) = book(false);
        assert_eq!(
            a.add_from_replacing(newcomer.clone(), now, DEFAULT_SERVICES, source.clone()),
            (false, None)
        );
        assert_eq!(
            a.new_count_in_group(&a.group_of(&newcomer)),
            MAX_NEW_PER_GROUP,
            "the group stays at its cap"
        );

        let (mut a, shared) = book(true);
        assert_eq!(
            a.add_from_replacing(newcomer.clone(), now, DEFAULT_SERVICES, source.clone()),
            (true, Some(shared))
        );
        assert_eq!(
            a.new_count_in_group(&a.group_of(&newcomer)),
            MAX_NEW_PER_GROUP
        );
    }

    /// An IP address in a group of its own, for the source-share tests:
    /// each `i` below 7,000 is a /16 of its own.
    fn spread(i: usize) -> SocketAddr {
        sa(&format!("{}.{}.1.1:8333", 20 + i / 200, i % 200))
    }

    /// One source announcing addresses across many groups, none past its
    /// group cap, held to [`MAX_NEW_PER_SOURCE_GROUP`] of the new table, as
    /// Core's `GetNewBucket` holds a source group to 64 of 1,024 buckets
    /// (#1264). Its /16 is the same source group; another source still gets
    /// in, and a full share makes room by dropping a terrible entry of the
    /// source.
    #[test]
    fn one_source_cannot_fill_the_new_table_with_ip_addresses() {
        assert_eq!(
            MAX_NEW_PER_SOURCE_GROUP, 1024,
            "a sixteenth of the book, as 64 of Core's 1,024"
        );
        let mut a = AddrMan::new();
        let now = 10_000_000;
        let source = NetAddr::Ip("198.51.100.7".parse().unwrap());
        for i in 0..3000 {
            a.add_from(spread(i), now, DEFAULT_SERVICES, source.clone());
        }
        assert_eq!(
            a.len(),
            MAX_NEW_PER_SOURCE_GROUP,
            "one source's share of the new table"
        );
        let neighbour = NetAddr::Ip("198.51.9.9".parse().unwrap());
        assert!(
            !a.add_from(spread(5000), now, DEFAULT_SERVICES, neighbour),
            "the same /16 is the same share"
        );
        let other = NetAddr::Ip("203.0.113.1".parse().unwrap());
        for i in 3000..3100 {
            assert!(
                a.add_from(spread(i), now, DEFAULT_SERVICES, other.clone()),
                "another source's address"
            );
        }
        assert_eq!(a.len(), MAX_NEW_PER_SOURCE_GROUP + 100);

        let dead = a
            .iter()
            .find(|e| e.source == source)
            .map(|e| e.addr.clone())
            .unwrap();
        for _ in 0..3 {
            a.mark_attempt(&dead, now - 120);
        }
        let fresh: PeerAddr = spread(6000).into();
        assert_eq!(
            a.add_from_replacing(fresh.clone(), now, DEFAULT_SERVICES, source.clone()),
            (true, Some(dead.clone()))
        );
        assert!(a.contains(&fresh) && !a.contains(&dead));
        assert!(
            !a.add_from(spread(6001), now, DEFAULT_SERVICES, source),
            "no terrible entry left: refused"
        );
    }

    /// A full share for an IP source and a full group at once: the entry
    /// dropped must be of both, as for onions.
    #[test]
    fn a_full_source_share_and_a_full_group_drop_an_entry_of_both() {
        let now = 10_000_000;
        let source = NetAddr::Ip("198.51.100.7".parse().unwrap());
        let newcomer = sa("44.9.200.1:8333");
        let mut a = AddrMan::new();
        // The newcomer's /16: 63 from other sources, then one of the
        // source's, which is terrible.
        for i in 0..MAX_NEW_PER_GROUP - 1 {
            let other = NetAddr::Ip(IpAddr::from([30 + i as u8, 1, 1, 1]));
            assert!(a.add_from(
                sa(&format!("44.9.{i}.1:8333")),
                now,
                DEFAULT_SERVICES,
                other
            ));
        }
        let shared: PeerAddr = sa("44.9.100.1:8333").into();
        assert!(a.add_from(shared.clone(), now, DEFAULT_SERVICES, source.clone()));
        // The rest of the share, terrible, in other groups.
        for i in 0..MAX_NEW_PER_SOURCE_GROUP - 1 {
            let addr: PeerAddr = spread(i).into();
            assert!(a.add_from(addr.clone(), now, DEFAULT_SERVICES, source.clone()));
            for _ in 0..3 {
                a.mark_attempt(&addr, now - 120);
            }
        }
        assert!(
            !a.add_from_replacing(newcomer, now, DEFAULT_SERVICES, source.clone())
                .0,
            "shared is not terrible"
        );
        for _ in 0..3 {
            a.mark_attempt(&shared, now - 120);
        }
        assert_eq!(
            a.add_from_replacing(newcomer, now, DEFAULT_SERVICES, source),
            (true, Some(shared))
        );
        assert_eq!(
            a.new_count_in_group(&a.group_of(&newcomer.into())),
            MAX_NEW_PER_GROUP
        );
    }

    /// The share survives a `peers.dat` round trip (the source is in every
    /// record since version 2), and a file written before the share was
    /// kept, holding more of one source, loads with only its share.
    #[test]
    fn the_source_share_survives_and_is_kept_on_load() {
        let now = 10_000_000;
        let source = NetAddr::Ip("198.51.100.7".parse().unwrap());
        let other = NetAddr::Ip("203.0.113.1".parse().unwrap());
        let mut a = AddrMan::new();
        for i in 0..2000 {
            a.add_from(spread(i), now, DEFAULT_SERVICES, source.clone());
        }
        assert!(a.add_from(spread(3000), now, DEFAULT_SERVICES, other.clone()));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.dat");
        a.dump(&path).unwrap();
        let mut b = AddrMan::new();
        b.load(&path).unwrap();
        assert_eq!(b.len(), MAX_NEW_PER_SOURCE_GROUP + 1);
        assert_eq!(
            b.iter().filter(|e| e.source == source).count(),
            MAX_NEW_PER_SOURCE_GROUP
        );
        assert!(
            !b.add_from(spread(2500), now, DEFAULT_SERVICES, source.clone()),
            "still full after the load"
        );

        // An older book, past the share: entries put in by hand.
        for i in 0..2000 {
            let addr: PeerAddr = spread(4000 + i).into();
            let group = b.group_of(&addr);
            let source_group = b.net_group(&source);
            b.entries.insert(
                addr.clone(),
                AddrEntry {
                    addr,
                    tried: false,
                    last_success: 0,
                    attempts: 0,
                    last_try: 0,
                    last_seen: now,
                    services: DEFAULT_SERVICES,
                    source: source.clone(),
                    group,
                    source_group,
                },
            );
        }
        b.dump(&path).unwrap();
        let mut c = AddrMan::new();
        c.load(&path).unwrap();
        assert_eq!(
            c.iter().filter(|e| e.source == source).count(),
            MAX_NEW_PER_SOURCE_GROUP
        );
        assert_eq!(
            c.iter().filter(|e| e.source == other).count(),
            1,
            "another source's entry kept"
        );
    }

    /// An onion is the address it names in any case, and only a well-formed
    /// v3 onion on a port other than 0 enters the book.
    #[test]
    fn onions_are_keyed_in_lower_case_and_must_be_well_formed() {
        let mut a = AddrMan::new();
        let addr = onion(0x61, 7, 9333);
        let PeerAddr::Onion { host, port } = &addr else {
            unreachable!()
        };
        let upper = PeerAddr::Onion {
            host: host.to_uppercase(),
            port: *port,
        };
        assert!(a.add(upper.clone(), 1));
        assert!(!a.add(addr.clone(), 2), "the same entry");
        assert!(a.contains(&addr) && a.contains(&upper));
        assert_eq!(a.iter().next().unwrap().addr, addr, "kept in lower case");
        assert!(a.mark_good(upper, 3));
        assert!(a.is_tried(&addr));
        assert_eq!(key_of(&addr), key_of(&a.iter().next().unwrap().addr));

        let bad_checksum = PeerAddr::Onion {
            host: format!("{}.onion", "a".repeat(56)),
            port: 9333,
        };
        let v2_length = PeerAddr::Onion {
            host: "expyuzz4wqqyqhjn.onion".into(),
            port: 9333,
        };
        let port_zero = onion(0x62, 8, 0);
        for bad in [bad_checksum, v2_length, port_zero] {
            assert!(!a.admits(&bad), "{bad}");
            assert!(!a.add(bad.clone(), 1), "{bad}");
            assert!(!a.mark_good(bad.clone(), 1), "{bad}");
            assert_eq!(a.add_manual(bad, false, 1), Err("failed-adding-to-new"));
        }
        assert_eq!(a.len(), 1);
    }
}
