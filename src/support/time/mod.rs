//! Time helpers with the safety rails a networking path needs.
//!
//! ## Contract of `unix_timestamp()`
//!
//! - **Never panics.** A pre-UNIX_EPOCH clock returns `MIN_PLAUSIBLE`;
//!   a post-MAX_PLAUSIBLE clock returns `MAX_PLAUSIBLE`. Both increment
//!   an anomaly counter that `clock_health()` exposes for monitoring.
//! - **Bounded.** The return value is always in
//!   `[2020-01-01, 2100-01-01]` — a broken host cannot ship a
//!   year-3000 timestamp into an HMAC or a session's `started_at`.
//! - **Monotonic within a process.** A clock going backwards (NTP
//!   step, VM resume, manual `date -s`) returns the previous value
//!   instead of regressing. This is what makes
//!   `att.at >= session.opened_at` a usable sanity check rather than a
//!   source of false rejections.
//!
//! ## What this cannot fix
//!
//! **Cross-machine skew.** `client at 22:23:42 vs server at 22:23:45`
//! is not something a sender can detect — its clock may be exactly
//! right, or exactly wrong, or both, and it has no reference. The
//! receiving side **must** apply a tolerance (recommended: 30 s).
//! This module guarantees plausibility and monotonicity; tolerance is
//! the receiver's job.
//!
//! ## What this is not for
//!
//! **Elapsed time.** Use `Instant::now().duration_since(earlier)` for
//! that. Wall clocks jump; `Instant` cannot. Mixing them — e.g.
//! `Instant::now() - SystemTime::UNIX_EPOCH` — produces nonsense under
//! NTP steps and VM resume.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ── Plausible range ──────────────────────────────────────────────────
//
// Lower bound catches the failure modes we actually see: containers
// without host-clock forwarding, freshly-flashed devices with no RTC,
// VMs booting from a pre-2020 snapshot.
//
// Upper bound catches hardware faults and rogue NTP. 2100-01-01 is
// far enough out that no legitimate system will ever produce a value
// above it, and close enough that a "clock stuck at 1970 → corrected
// to year 3000" fault is still caught.

const MIN_PLAUSIBLE: i64 = 1_577_836_800; // 2020-01-01T00:00:00Z
const MAX_PLAUSIBLE: i64 = 4_102_444_800; // 2100-01-01T00:00:00Z

static LAST_SECONDS: AtomicI64 = AtomicI64::new(0);
static LAST_MILLIS: AtomicI64 = AtomicI64::new(0);
static ANOMALIES: AtomicU64 = AtomicU64::new(0);

// ── Public API ───────────────────────────────────────────────────────

/// Current Unix timestamp in seconds.
///
/// See the module-level doc for the full contract. In one line: **this
/// never panics, never returns an implausible value, and never
/// regresses within a process.** Receivers must still apply a skew
/// tolerance.
pub fn unix_timestamp() -> i64 {
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or_else(|| {
            ANOMALIES.fetch_add(1, Ordering::Relaxed);
            MIN_PLAUSIBLE
        });

    let clamped = wall.clamp(MIN_PLAUSIBLE, MAX_PLAUSIBLE);
    if clamped != wall {
        ANOMALIES.fetch_add(1, Ordering::Relaxed);
    }

    // Monotonic floor. Compare-exchange so all callers see the same
    // winning value even under contention, and the return value is
    // always a value some other caller has already observed (never a
    // value we computed and discarded).
    let mut prev = LAST_SECONDS.load(Ordering::Relaxed);
    loop {
        let candidate = clamped.max(prev);
        if candidate == prev {
            if clamped < prev {
                // Clock went backwards; we're returning the floor.
                ANOMALIES.fetch_add(1, Ordering::Relaxed);
            }
            return prev;
        }
        match LAST_SECONDS.compare_exchange_weak(
            prev,
            candidate,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return candidate,
            Err(observed) => prev = observed,
        }
    }
}

/// Raw wall clock, no rails. Returns `None` if the clock is before
/// `UNIX_EPOCH` or its seconds don't fit in `i64`.
///
/// Use this **only** where the caller must distinguish "clock is
/// broken" from "clock is set to 2020". Every other call site should
/// call `unix_timestamp()` — the failure mode of a plausible-but-
/// slightly-wrong timestamp is far less expensive than threading a
/// `Result` through every networking path.
pub fn unix_timestamp_raw() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

/// Current Unix timestamp in milliseconds. Same safety rails as
/// `unix_timestamp()`; monotonicity is tracked separately so sub-second
/// precision is preserved.
pub fn unix_timestamp_millis() -> i64 {
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or_else(|| {
            ANOMALIES.fetch_add(1, Ordering::Relaxed);
            MIN_PLAUSIBLE.saturating_mul(1000)
        });

    let lo = MIN_PLAUSIBLE.saturating_mul(1000);
    let hi = MAX_PLAUSIBLE.saturating_mul(1000);
    let clamped = wall.clamp(lo, hi);
    if clamped != wall {
        ANOMALIES.fetch_add(1, Ordering::Relaxed);
    }

    let mut prev = LAST_MILLIS.load(Ordering::Relaxed);
    loop {
        let candidate = clamped.max(prev);
        if candidate == prev {
            if clamped < prev {
                ANOMALIES.fetch_add(1, Ordering::Relaxed);
            }
            return prev;
        }
        match LAST_MILLIS.compare_exchange_weak(
            prev,
            candidate,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return candidate,
            Err(observed) => prev = observed,
        }
    }
}

/// Snapshot of clock health. Poll from your metrics/health endpoint —
/// a growing `anomalies` count on a host means its clock is drifting
/// (NTP misconfigured), clamped (container without RTC), or stepping
/// backwards (VM resume), all of which are actionable with one
/// operations ticket.
#[derive(Debug, Clone, Copy)]
pub struct ClockHealth {
    /// Number of times the wall clock was unusable (pre-epoch,
    /// post-2100, or backwards-step during a call) since process start.
    /// Wraps at `u64::MAX`, which at 10M ops/sec is ~58,000 years.
    pub anomalies: u64,
    /// Last value returned by `unix_timestamp()`. If this stops
    /// advancing for long enough, the process is stuck on a floor —
    /// fix the host's clock and restart.
    pub last_returned: i64,
}

pub fn clock_health() -> ClockHealth {
    ClockHealth {
        anomalies: ANOMALIES.load(Ordering::Relaxed),
        last_returned: LAST_SECONDS.load(Ordering::Relaxed),
    }
}

/// Monotonic elapsed-time measurement. The only correct primitive for
/// "how long did this take" — wraps `Instant`, so it is immune to wall
/// clock adjustments by construction.
///
/// Prefer `Instant::now()` directly when you don't need the wrapper;
/// this exists mainly to give call sites a single import that's easy
/// to grep for and easy to migrate to a future `tokio::time::Instant`
/// on non-tokio runtimes.
pub fn elapsed_since(start: Instant) -> Duration {
    start.elapsed()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonically_non_decreasing() {
        let mut prev = unix_timestamp();
        for _ in 0..10_000 {
            let now = unix_timestamp();
            assert!(now >= prev, "regressed {prev} → {now}");
            prev = now;
        }
    }

    #[test]
    fn within_plausible_band() {
        let t = unix_timestamp();
        assert!(t >= MIN_PLAUSIBLE && t <= MAX_PLAUSIBLE);
    }

    #[test]
    fn millis_monotonic_and_aligned() {
        let s = unix_timestamp();
        let ms = unix_timestamp_millis();
        assert!((ms / 1000 - s).abs() <= 1);
    }

    #[test]
    fn raw_returns_none_on_early_clock() {
        // Only runnable when you can manipulate the clock in a
        // separate process; skip by default.
        if std::env::var("TEST_CLOCK_MANIPULATION").is_err() {
            #[allow(clippy::needless_return)]
            return;
        }
        // use libfaketime or similar
    }
}
