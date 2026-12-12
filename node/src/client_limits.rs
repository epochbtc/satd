//! Per-client limits for the Electrum and Esplora servers: a token-bucket
//! rate limit and a held-slot count, both keyed on a client key
//! ([`crate::proxy_protocol::client_key`]), and the broadcast limit the two
//! servers share.
//!
//! Every map here is keyed by addresses a client controls (or, behind a
//! PROXY listener, by Tor circuit ids), so each is a std `HashMap` (randomly
//! keyed SipHash) with a bound on its size.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::proxy_protocol::ClientAddr;

/// The most keys a [`KeyedRate`] tracks. A key whose bucket has refilled is
/// the same as no entry, so entries are dropped once full; past this many
/// keys that are all still draining, a new key is refused until some refill.
pub const MAX_TRACKED_KEYS: usize = 100_000;
/// How often, at most, a [`KeyedRate`] at [`MAX_TRACKED_KEYS`] sweeps its map
/// for refilled buckets. The sweep walks every key under the lock every
/// admission takes, so running it for each new key at the cap would let a
/// client rotating keys serialize every other client behind it.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// A token bucket: `burst` tokens, refilled at `per_sec` a second.
#[derive(Debug, Clone, Copy)]
pub struct RateSpec {
    pub per_sec: f64,
    pub burst: f64,
}

impl RateSpec {
    /// `per_sec` a second with room for `burst_secs` seconds' worth at once,
    /// or `None` for `0` (no limit).
    pub fn per_second(per_sec: u32, burst_secs: u32) -> Option<Self> {
        (per_sec > 0).then(|| Self {
            per_sec: f64::from(per_sec),
            burst: f64::from(per_sec) * f64::from(burst_secs.max(1)),
        })
    }

    /// `per_min` a minute with room for the whole minute's worth at once, or
    /// `None` for `0` (no limit).
    pub fn per_minute(per_min: u32) -> Option<Self> {
        (per_min > 0).then(|| Self {
            per_sec: f64::from(per_min) / 60.0,
            burst: f64::from(per_min),
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(spec: &RateSpec, now: Instant) -> Self {
        Self {
            tokens: spec.burst,
            at: now,
        }
    }

    fn refill(&mut self, spec: &RateSpec, now: Instant) {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + dt * spec.per_sec).min(spec.burst);
        self.at = now;
    }

    /// Take `n` tokens, or say how long until there are `n`. A request for
    /// more than the bucket holds asks for a full bucket.
    fn take(&mut self, spec: &RateSpec, n: f64, now: Instant) -> Result<(), Duration> {
        self.refill(spec, now);
        let n = n.min(spec.burst);
        if self.tokens >= n {
            self.tokens -= n;
            Ok(())
        } else {
            let wait = (n - self.tokens) / spec.per_sec;
            Err(Duration::from_secs_f64(wait.clamp(0.0, 86_400.0)))
        }
    }

    fn is_full(&self, spec: &RateSpec, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens + dt * spec.per_sec >= spec.burst
    }
}

/// One token bucket shared by every client.
#[derive(Debug)]
pub struct SharedRate {
    spec: RateSpec,
    bucket: Mutex<Bucket>,
}

impl SharedRate {
    pub fn new(spec: RateSpec) -> Self {
        Self {
            spec,
            bucket: Mutex::new(Bucket::full(&spec, Instant::now())),
        }
    }

    pub fn try_take_at(&self, n: f64, now: Instant) -> Result<(), Duration> {
        self.bucket.lock().take(&self.spec, n, now)
    }
}

/// A token bucket per client key.
#[derive(Debug)]
pub struct KeyedRate {
    spec: RateSpec,
    max_keys: usize,
    inner: Mutex<KeyedBuckets>,
}

#[derive(Debug, Default)]
struct KeyedBuckets {
    buckets: HashMap<IpAddr, Bucket>,
    /// When the map was last swept at the cap.
    last_sweep: Option<Instant>,
    /// Sweeps run, for tests.
    sweeps: u64,
}

impl KeyedRate {
    pub fn new(spec: RateSpec) -> Self {
        Self::with_max_keys(spec, MAX_TRACKED_KEYS)
    }

    pub fn with_max_keys(spec: RateSpec, max_keys: usize) -> Self {
        Self {
            spec,
            max_keys: max_keys.max(1),
            inner: Mutex::new(KeyedBuckets::default()),
        }
    }

    pub fn spec(&self) -> RateSpec {
        self.spec
    }

    /// Take `n` tokens from `key`'s bucket now.
    pub fn try_take(&self, key: IpAddr, n: f64) -> Result<(), Duration> {
        self.try_take_at(key, n, Instant::now())
    }

    /// Take `n` tokens from `key`'s bucket at `now`, or say how long until
    /// it has them.
    ///
    /// A key already tracked is served from its bucket whatever the map's
    /// size. A new key at the cap triggers a sweep for refilled buckets at
    /// most once per [`SWEEP_INTERVAL`]; between sweeps, or when a sweep
    /// frees nothing, it is refused with a short retry.
    pub fn try_take_at(&self, key: IpAddr, n: f64, now: Instant) -> Result<(), Duration> {
        let spec = self.spec;
        let mut inner = self.inner.lock();
        if !inner.buckets.contains_key(&key) && inner.buckets.len() >= self.max_keys {
            let due = inner
                .last_sweep
                .is_none_or(|t| now.saturating_duration_since(t) >= SWEEP_INTERVAL);
            if due {
                inner.last_sweep = Some(now);
                inner.sweeps += 1;
                inner.buckets.retain(|_, b| !b.is_full(&spec, now));
            }
            if inner.buckets.len() >= self.max_keys {
                return Err(SWEEP_INTERVAL);
            }
        }
        inner
            .buckets
            .entry(key)
            .or_insert_with(|| Bucket::full(&spec, now))
            .take(&spec, n, now)
    }

    fn give_back(&self, key: IpAddr, n: f64) {
        if let Some(b) = self.inner.lock().buckets.get_mut(&key) {
            b.tokens = (b.tokens + n.min(self.spec.burst)).min(self.spec.burst);
        }
    }

    /// Keys tracked, for tests.
    pub fn tracked(&self) -> usize {
        self.inner.lock().buckets.len()
    }

    /// Sweeps run at the cap, for tests.
    pub fn sweeps(&self) -> u64 {
        self.inner.lock().sweeps
    }
}

/// A count of slots held per client key, each key held to `max`.
#[derive(Debug)]
pub struct KeyedCount {
    max: usize,
    held: Mutex<HashMap<IpAddr, usize>>,
}

impl KeyedCount {
    /// `max` slots per key; `None` for `0` (no limit).
    pub fn new(max: usize) -> Option<Arc<Self>> {
        (max > 0).then(|| {
            Arc::new(Self {
                max,
                held: Mutex::new(HashMap::new()),
            })
        })
    }

    pub fn max(&self) -> usize {
        self.max
    }

    /// A slot for `key`, or `None` when it holds `max` already. The slot is
    /// given back when the guard drops. An entry lives only while its key
    /// holds a slot, so the map is no larger than the slots held.
    pub fn try_take(self: &Arc<Self>, key: IpAddr) -> Option<KeyedSlot> {
        let mut held = self.held.lock();
        // `max` is at least 1, so an entry at the cap is never 0.
        let n = held.entry(key).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(KeyedSlot {
            owner: Arc::clone(self),
            key,
        })
    }

    /// Slots `key` holds, for tests.
    pub fn held_by(&self, key: IpAddr) -> usize {
        self.held.lock().get(&key).copied().unwrap_or(0)
    }
}

/// One slot of a [`KeyedCount`], given back on drop.
#[derive(Debug)]
pub struct KeyedSlot {
    owner: Arc<KeyedCount>,
    key: IpAddr,
}

impl Drop for KeyedSlot {
    fn drop(&mut self) {
        let mut held = self.owner.held.lock();
        if let Some(n) = held.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// Default `-broadcastratelimit`: transactions one client key may broadcast
/// a minute through Electrum and Esplora together.
pub const DEFAULT_BROADCAST_PER_CLIENT_PER_MIN: u32 = 30;
/// Default `-broadcastratelimittotal`: transactions all clients together may
/// broadcast a minute through Electrum and Esplora.
pub const DEFAULT_BROADCAST_TOTAL_PER_MIN: u32 = 300;

/// The broadcast limit Electrum (`blockchain.transaction.broadcast`,
/// `broadcast_package`) and Esplora (`POST /tx`) share: per client key and
/// in total, counted in transactions. A local client (loopback, not through
/// a PROXY listener) is not limited, so the node's own wallet and tools
/// broadcast as before.
///
/// An attempt is charged when it arrives, before the transaction is decoded
/// or checked, so a refused or malformed broadcast counts as much as one
/// that is relayed: a client cannot probe the mempool for free.
#[derive(Debug)]
pub struct BroadcastLimiter {
    per_client: Option<KeyedRate>,
    total: Option<SharedRate>,
}

/// Why a broadcast was refused, and when to retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastRefused {
    pub retry_after: Duration,
    /// True when the shared total, not the client's own budget, refused it.
    pub total: bool,
}

impl BroadcastLimiter {
    /// `per_client_per_min` and `total_per_min` transactions a minute; `0`
    /// turns either off. `None` when both are off.
    pub fn new(per_client_per_min: u32, total_per_min: u32) -> Option<Arc<Self>> {
        let per_client = RateSpec::per_minute(per_client_per_min).map(KeyedRate::new);
        let total = RateSpec::per_minute(total_per_min).map(SharedRate::new);
        (per_client.is_some() || total.is_some()).then(|| Arc::new(Self { per_client, total }))
    }

    /// Admit `n` transactions from `client` now.
    pub fn check(&self, client: &ClientAddr, n: usize) -> Result<(), BroadcastRefused> {
        self.check_at(client, n, Instant::now())
    }

    /// Admit `n` transactions from `client` at `now`. The client's own
    /// budget is charged first; a refusal by the total gives it back.
    pub fn check_at(
        &self,
        client: &ClientAddr,
        n: usize,
        now: Instant,
    ) -> Result<(), BroadcastRefused> {
        if client.is_local() {
            return Ok(());
        }
        let n = n.max(1) as f64;
        let key = client.key();
        if let Some(rate) = &self.per_client {
            rate.try_take_at(key, n, now)
                .map_err(|retry_after| BroadcastRefused {
                    retry_after,
                    total: false,
                })?;
        }
        if let Some(total) = &self.total
            && let Err(retry_after) = total.try_take_at(n, now)
        {
            if let Some(rate) = &self.per_client {
                rate.give_back(key, n);
            }
            return Err(BroadcastRefused {
                retry_after,
                total: true,
            });
        }
        Ok(())
    }
}

/// Whole seconds to put in a `Retry-After` header or an error message: at
/// least 1, rounded up.
pub fn retry_secs(d: Duration) -> u64 {
    d.as_secs() + u64::from(d.subsec_nanos() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_bucket_refills_at_its_rate() {
        let r = KeyedRate::new(RateSpec::per_second(2, 5).unwrap());
        let t0 = Instant::now();
        for _ in 0..10 {
            r.try_take_at(ip("192.0.2.1"), 1.0, t0).unwrap();
        }
        let wait = r.try_take_at(ip("192.0.2.1"), 1.0, t0).unwrap_err();
        assert_eq!(retry_secs(wait), 1);
        // Another key has its own bucket.
        r.try_take_at(ip("192.0.2.2"), 1.0, t0).unwrap();
        // Half a second refills one token.
        r.try_take_at(ip("192.0.2.1"), 1.0, t0 + Duration::from_millis(500))
            .unwrap();
        assert!(
            r.try_take_at(ip("192.0.2.1"), 1.0, t0 + Duration::from_millis(500))
                .is_err()
        );
    }

    #[test]
    fn full_buckets_are_dropped_to_make_room() {
        let r = KeyedRate::with_max_keys(RateSpec::per_second(1, 1).unwrap(), 2);
        let t0 = Instant::now();
        r.try_take_at(ip("192.0.2.1"), 1.0, t0).unwrap();
        r.try_take_at(ip("192.0.2.2"), 1.0, t0).unwrap();
        // Both are draining: a third key waits.
        assert!(r.try_take_at(ip("192.0.2.3"), 1.0, t0).is_err());
        // Once they have refilled they are forgotten.
        let t1 = t0 + Duration::from_secs(2);
        r.try_take_at(ip("192.0.2.3"), 1.0, t1).unwrap();
        assert_eq!(r.tracked(), 1);
    }

    /// At the cap, a stream of new keys sweeps the map once per
    /// `SWEEP_INTERVAL`, not once per key; known keys are still served, and a
    /// new key is admitted again after the next due sweep frees room.
    #[test]
    fn new_keys_at_the_cap_sweep_at_most_once_per_interval() {
        let r = KeyedRate::with_max_keys(RateSpec::per_second(1, 1).unwrap(), 2);
        let t0 = Instant::now();
        r.try_take_at(ip("192.0.2.1"), 1.0, t0).unwrap();
        r.try_take_at(ip("192.0.2.2"), 1.0, t0).unwrap();
        for i in 3..200u8 {
            let wait = r
                .try_take_at(ip(&format!("192.0.2.{i}")), 1.0, t0)
                .unwrap_err();
            assert_eq!(wait, SWEEP_INTERVAL);
        }
        assert_eq!(r.sweeps(), 1, "one sweep for 197 new keys");
        // A known key is unaffected (its bucket is empty, so it waits for
        // its own refill, not the sweep).
        let t_half = t0 + Duration::from_millis(500);
        assert!(r.try_take_at(ip("192.0.2.1"), 0.5, t_half).is_ok());
        assert!(r.try_take_at(ip("192.0.2.9"), 1.0, t_half).is_err());
        assert_eq!(r.sweeps(), 1, "still within the interval");
        // After the interval the next new key sweeps again and gets in.
        let t2 = t0 + Duration::from_secs(2);
        r.try_take_at(ip("192.0.2.9"), 1.0, t2).unwrap();
        assert_eq!(r.sweeps(), 2);
    }

    #[test]
    fn a_keyed_count_holds_each_key_to_its_max() {
        let c = KeyedCount::new(2).unwrap();
        let a = c.try_take(ip("192.0.2.1")).unwrap();
        let _b = c.try_take(ip("192.0.2.1")).unwrap();
        assert!(c.try_take(ip("192.0.2.1")).is_none());
        let _other = c.try_take(ip("192.0.2.2")).unwrap();
        drop(a);
        assert_eq!(c.held_by(ip("192.0.2.1")), 1);
        let _c = c.try_take(ip("192.0.2.1")).unwrap();
        assert!(KeyedCount::new(0).is_none());
    }

    #[test]
    fn broadcasts_are_limited_per_client_and_in_total() {
        let lim = BroadcastLimiter::new(3, 5).unwrap();
        let t0 = Instant::now();
        let a = ClientAddr::direct(ip("192.0.2.1"));
        let b = ClientAddr::direct(ip("192.0.2.2"));
        let c = ClientAddr::direct(ip("192.0.2.3"));
        lim.check_at(&a, 2, t0).unwrap();
        lim.check_at(&a, 1, t0).unwrap();
        let r = lim.check_at(&a, 1, t0).unwrap_err();
        assert!(!r.total);
        assert_eq!(retry_secs(r.retry_after), 20, "one tx a 20 s at 3/min");
        lim.check_at(&b, 2, t0).unwrap();
        // The total (5) is spent; c's refusal gives c's own budget back.
        let r = lim.check_at(&c, 1, t0).unwrap_err();
        assert!(r.total);
        // A package counts each transaction.
        let d = ClientAddr::direct(ip("192.0.2.4"));
        assert!(lim.check_at(&d, 4, t0 + Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn local_clients_are_not_limited_but_proxied_loopback_is() {
        let lim = BroadcastLimiter::new(1, 1).unwrap();
        let t0 = Instant::now();
        let local = ClientAddr::direct(ip("127.0.0.1"));
        for _ in 0..10 {
            lim.check_at(&local, 1, t0).unwrap();
        }
        let proxied = ClientAddr::proxied(
            &crate::proxy_protocol::ProxyHeader { source: None },
            ip("127.0.0.1"),
        );
        lim.check_at(&proxied, 1, t0).unwrap();
        assert!(lim.check_at(&proxied, 1, t0).is_err());
        assert!(BroadcastLimiter::new(0, 0).is_none());
    }
}
