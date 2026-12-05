//! A per-site budget for warnings that a flood can emit at line rate.
//!
//! An accept loop that refuses a connection at capacity logs one line per
//! refusal. Under a connection flood that is thousands of formatted lines a
//! second, each carrying a peer address, and the loop backs off only on
//! accept *errors*, never on refusals — so the flood's cheapest effect is
//! filling the operator's disk with the report of itself. Every listener
//! that sheds at accept routes its warning through a [`WarnBudget`]: the
//! first `burst` events in each window are logged, the rest are counted,
//! and the first line of the next window carries the count it swallowed.
//!
//! A budget belongs to one listener. A `static` in the accept function is
//! only that when the function serves a single listener: one that serves
//! several binds (the JSON-RPC accept loops) must own an instance per bind,
//! or a flood on one silences the others' reports.
//!
//! ```ignore
//! let at_capacity = WarnBudget::new(5, Duration::from_secs(60));
//! // ... in the accept loop:
//! if let Some(suppressed) = at_capacity.tick() {
//!     tracing::warn!(peer = %peer, suppressed, "at-capacity rejection");
//! }
//! ```

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A fixed-window log budget. Cheap enough to sit on an accept path: one
/// uncontended mutex per event.
pub struct WarnBudget {
    burst: u32,
    window: Duration,
    state: Mutex<State>,
}

struct State {
    window_start: Option<Instant>,
    logged: u32,
    suppressed: u64,
}

impl WarnBudget {
    /// Log the first `burst` events of every `window`; count the rest.
    pub const fn new(burst: u32, window: Duration) -> Self {
        Self {
            burst,
            window,
            state: Mutex::new(State {
                window_start: None,
                logged: 0,
                suppressed: 0,
            }),
        }
    }

    /// Record one event. `Some(suppressed)` means the caller should log it,
    /// and `suppressed` is how many events the previous window swallowed
    /// (zero within a window); `None` means stay quiet.
    pub fn tick(&self) -> Option<u64> {
        self.tick_at(Instant::now())
    }

    fn tick_at(&self, now: Instant) -> Option<u64> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = match s.window_start {
            None => true,
            Some(start) => now.duration_since(start) >= self.window,
        };
        if fresh {
            let carried = s.suppressed;
            s.window_start = Some(now);
            s.logged = 1;
            s.suppressed = 0;
            return Some(carried);
        }
        if s.logged < self.burst {
            s.logged += 1;
            return Some(0);
        }
        s.suppressed += 1;
        None
    }
}

/// How long an accept loop waits after `accept` fails before it calls it
/// again. The usual failure is the process out of file descriptors
/// (`EMFILE`, `ENFILE`): it persists until a socket closes, and retrying at
/// once spins a runtime worker and, logged each time, fills the disk. The
/// P2P, HTTP and metrics listeners wait this long; the JSON-RPC, Electrum and
/// Stratum loops back off the same way on their own.
pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Run an accept loop: hand every accepted socket to `on_accept`, and after
/// a failed accept log through `errors` and wait [`ACCEPT_ERROR_BACKOFF`]
/// before the next. Returns only if `accept` does.
pub async fn serve_accepts<S, A, F>(
    surface: &'static str,
    errors: &WarnBudget,
    mut accept: impl FnMut() -> F,
    mut on_accept: impl FnMut(S, A),
) where
    F: std::future::Future<Output = std::io::Result<(S, A)>>,
{
    loop {
        match accept().await {
            Ok((socket, addr)) => on_accept(socket, addr),
            Err(e) => {
                if let Some(suppressed) = errors.tick() {
                    tracing::warn!(surface, error = %e, suppressed, "accept error");
                }
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_the_burst_then_counts_until_the_window_turns() {
        let b = WarnBudget::new(2, Duration::from_secs(1));
        let t0 = Instant::now();
        assert_eq!(b.tick_at(t0), Some(0));
        assert_eq!(b.tick_at(t0 + Duration::from_millis(1)), Some(0));
        for i in 0..3 {
            assert_eq!(b.tick_at(t0 + Duration::from_millis(2 + i)), None);
        }
        // The next window's first line reports what the last one swallowed.
        assert_eq!(b.tick_at(t0 + Duration::from_secs(1)), Some(3));
        assert_eq!(b.tick_at(t0 + Duration::from_millis(1001)), Some(0));
        assert_eq!(b.tick_at(t0 + Duration::from_millis(1002)), None);
    }

    #[test]
    fn a_quiet_window_carries_nothing() {
        let b = WarnBudget::new(1, Duration::from_secs(1));
        let t0 = Instant::now();
        assert_eq!(b.tick_at(t0), Some(0));
        assert_eq!(b.tick_at(t0 + Duration::from_secs(5)), Some(0));
    }

    #[test]
    fn a_zero_burst_still_reports_once_per_window() {
        // burst 0 degenerates to one line per window (the window opener),
        // which is the floor: an operator always learns the surface is
        // shedding, and how much.
        let b = WarnBudget::new(0, Duration::from_secs(1));
        let t0 = Instant::now();
        assert_eq!(b.tick_at(t0), Some(0));
        assert_eq!(b.tick_at(t0 + Duration::from_millis(1)), None);
        assert_eq!(b.tick_at(t0 + Duration::from_secs(1)), Some(1));
    }

    /// A failing accept is retried after [`ACCEPT_ERROR_BACKOFF`], not at
    /// once: 100 failures in a row take at least five seconds (#1430).
    #[tokio::test(start_paused = true)]
    async fn a_failing_accept_is_retried_after_a_pause() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};
        let calls = Arc::new(AtomicU32::new(0));
        let budget = WarnBudget::new(5, Duration::from_secs(60));
        let counted = calls.clone();
        let accept = move || {
            let n = counted.fetch_add(1, Ordering::SeqCst);
            async move {
                if n >= 100 {
                    // Out of failures: wait for good.
                    std::future::pending::<()>().await;
                }
                tokio::task::yield_now().await;
                Err::<((), ()), _>(std::io::Error::from_raw_os_error(24)) // EMFILE
            }
        };
        let started = tokio::time::Instant::now();
        let looped = serve_accepts("test", &budget, accept, |(), ()| {});
        // The loop never returns; give it a second of (paused) time.
        let _ = tokio::time::timeout(Duration::from_secs(1), looped).await;
        let n = calls.load(Ordering::SeqCst);
        assert!(started.elapsed() >= Duration::from_secs(1));
        assert!(
            n <= 1 + (Duration::from_secs(1).as_millis() / ACCEPT_ERROR_BACKOFF.as_millis()) as u32,
            "accept called {n} times in a second"
        );
        assert!(n >= 2, "the loop stopped retrying");
    }
}
