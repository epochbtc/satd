//! The node's clock, and the test-only mock that can move it.
//!
//! Bitcoin Core routes behaviour-affecting time through `GetTime()` /
//! `NodeClock` so `setmocktime` can move it, which is what makes its
//! functional tests deterministic — the framework mines a chain at a chosen
//! timestamp, ages a mempool entry past its expiry, or steps a peer past a
//! timeout, without sleeping.
//!
//! satd read `SystemTime::now()` directly at every such site, so there was
//! nothing to move. This module is the single place a mock can be installed.
//!
//! ## What routes through here, and what does not
//!
//! Only time that changes *node behaviour*: block-template timestamps, the
//! `time-too-new` future-block check, mempool entry time and expiry, and the
//! tip-age test (`ChainState::tip_time_is_stale`, which gates the per-block
//! coin-cache flush and is half of `ChainState::is_initial_block_download`). That
//! last one is not optional: it compares against a block header's timestamp,
//! and headers are stamped from this clock, so leaving it on the system clock
//! would put the two sides of the comparison on different clocks.
//!
//! The keepalive ping is the exception on the peer side: Core schedules it,
//! times its round trip and judges its timeout on this clock (`MaybeSendPing`),
//! and so does satd ([`now_micros`]).
//!
//! Other peer timeouts, reconnect backoff, ban expiry, fee-estimator decay, and the
//! orphanage all read `Instant::now()` and are deliberately **not** mockable:
//! a monotonic clock that can jump backwards underflows or waits forever.
//! Core's tests that need those mock its scheduler instead, which satd does
//! not implement. Log lines, metrics, and on-disk audit timestamps also keep
//! reading the real clock — mocking those would make a mocked run's logs lie
//! about when it happened, and Core does not mock them either.
//!
//! ## Why an offset rather than a stored instant
//!
//! The mock is stored as an absolute second, not a delta, matching Core: while
//! a mock is installed the clock does **not** advance on its own. Tests rely on
//! that — they step time explicitly and expect nothing to move in between.

use std::sync::atomic::{AtomicU64, Ordering};

/// Installed mock time in seconds since the epoch, or 0 for "no mock".
///
/// Zero doubles as the sentinel because Core spells "stop mocking" as
/// `setmocktime(0)`; a real node is never legitimately at the epoch.
static MOCK_TIME: AtomicU64 = AtomicU64::new(0);

/// The real system clock, in seconds since the Unix epoch.
///
/// Saturates to 0 if the host clock is before the epoch, which only ever makes
/// the future-block check stricter, never laxer.
fn system_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The node's current time in seconds since the epoch: the mock if one is
/// installed, otherwise the system clock.
///
/// Every behaviour-affecting time read should come from here.
pub fn now_secs() -> u64 {
    match MOCK_TIME.load(Ordering::Relaxed) {
        0 => system_now_secs(),
        mocked => mocked,
    }
}

/// `secs` since the epoch as Core's `FormatISO8601DateTime` prints it,
/// `2026-11-19T08:15:00Z`.
pub fn format_iso8601(secs: u64) -> String {
    // Days to a civil date: Howard Hinnant's `civil_from_days`.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The node's current time in microseconds since the epoch: the mock (whole
/// seconds) if one is installed, otherwise the system clock. Core times its
/// ping round trips and schedules its keepalive on this clock.
pub fn now_micros() -> u64 {
    match MOCK_TIME.load(Ordering::Relaxed) {
        0 => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0),
        mocked => mocked.saturating_mul(1_000_000),
    }
}

/// Whether `setmocktime` may move the clock on `network`.
///
/// Core gates on `Params().IsMockableChain()`, and only regtest sets
/// `m_is_mockable_chain = true` (`src/kernel/chainparams.cpp`); main, testnet3,
/// testnet4, testnet5 and signet all set it false. This is the whole of the safety
/// argument for shipping a clock-moving RPC, so it is a named function with a
/// test rather than an inline comparison: on any other network a caller with
/// RPC access could move block-timestamp acceptance, mempool expiry, and the
/// IBD tip-age test.
pub fn clock_is_mockable(chain: crate::chain::Chain) -> bool {
    use crate::chain::Chain;
    match chain {
        Chain::Regtest => true,
        Chain::Main | Chain::Testnet3 | Chain::Testnet4 | Chain::Testnet5 | Chain::Signet => false,
    }
}

/// Install (`Some`) or clear (`None`) the mock clock.
///
/// Only `setmocktime` calls this, and only on a mockable chain — see
/// `rpc::server`'s registration for the gate.
pub fn set_mock_time(secs: Option<u64>) {
    MOCK_TIME.store(secs.unwrap_or(0), Ordering::Relaxed);
}

/// The installed mock, if any. Test-only: satd exposes no `getmocktime`, so
/// nothing outside this module's own tests reads it.
#[cfg(test)]
pub fn mock_time() -> Option<u64> {
    match MOCK_TIME.load(Ordering::Relaxed) {
        0 => None,
        mocked => Some(mocked),
    }
}

/// Held by a unit test that installs the mock clock, and by the ones that
/// measure elapsed node time, so the two never overlap on parallel threads.
#[cfg(test)]
pub static CLOCK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::Chain;

    /// Core's `FormatISO8601DateTime`, including a leap day and the epoch.
    #[test]
    fn iso8601_matches_cores_format() {
        assert_eq!(format_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_iso8601(1_296_688_602), "2011-02-02T23:16:42Z");
        assert_eq!(format_iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_iso8601(1_798_761_599), "2026-12-31T23:59:59Z");
    }

    /// These tests share one process-global clock, so they run as one test to
    /// keep them from racing each other.
    ///
    /// They also share it with every other test in this binary, which run on
    /// other threads. The window where a mock is installed must therefore stay
    /// as short as possible and the mock must be a time in the *past*: the
    /// future-block check only rejects timestamps that are too new, so a past
    /// mock is strictly stricter than the real clock and cannot make a
    /// concurrent test pass something it should have failed. Do not mock
    /// forward here. And only *just* in the past: a transaction a concurrent
    /// test admits under the mock takes the mock as its entry time, and one
    /// years old is expired by the next acceptance once the mock is cleared.
    #[test]
    fn mock_replaces_the_system_clock_and_can_be_cleared() {
        let _clock = CLOCK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(mock_time().is_none(), "no mock installed by default");
        let real = now_secs();
        assert!(real > 1_600_000_000, "system clock looks wrong: {real}");

        let mock = real - 60;
        set_mock_time(Some(mock));
        assert_eq!(now_secs(), mock);
        assert_eq!(mock_time(), Some(mock));

        // A mock does not advance on its own; tests depend on that.
        assert_eq!(now_secs(), now_secs());

        set_mock_time(None);
        assert!(mock_time().is_none());
        assert!(now_secs() >= real, "clock returned to real time");
    }

    /// The gate is the only thing standing between a test-only RPC and a
    /// mainnet node whose block-timestamp acceptance, mempool expiry and IBD
    /// judgement a caller can move. Regtest and nothing else, matching Core's
    /// `m_is_mockable_chain`.
    #[test]
    fn only_regtest_has_a_mockable_clock() {
        assert!(clock_is_mockable(Chain::Regtest));
        for n in [Chain::Main, Chain::Testnet3, Chain::Testnet4, Chain::Signet] {
            assert!(!clock_is_mockable(n), "{n:?} must not accept setmocktime");
        }
    }
}
