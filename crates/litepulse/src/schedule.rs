//! Compare peers using delays from verified responses and cap each attempt.

use std::time::{Duration, Instant};

use litepulse_proof_core::time::attempt_share;

#[derive(Clone, Copy, Default)]
pub(super) struct Delays {
    fastest: Option<Duration>,
}

impl Delays {
    pub(super) fn record(&mut self, elapsed: Duration) {
        self.fastest = Some(self.fastest.map_or(elapsed, |fastest| fastest.min(elapsed)));
    }

    pub(super) fn preference(self) -> (bool, Duration) {
        self.fastest
            .map_or((true, Duration::ZERO), |fastest| (false, fastest))
    }
}

/// Keep a share of the caller's remaining time for each untried peer. Each
/// new attempt recomputes the partition, so it can use any unused time.
pub(super) fn attempt_deadline(now: Instant, deadline: Instant, untried: u32) -> Instant {
    start_attempt(now, deadline, untried).unwrap_or(deadline)
}

/// Sampled monotonic budget gate before a peer attempt starts.
pub(super) fn start_attempt(now: Instant, deadline: Instant, untried: u32) -> Option<Instant> {
    let remaining = deadline.saturating_duration_since(now);
    let share = attempt_share(remaining.as_nanos(), untried)?;
    // SI units: nano denotes a billionth of a second.
    const NANOS_PER_SECOND: u128 = 1_000_000_000;
    let seconds = u64::try_from(share / NANOS_PER_SECOND).ok()?;
    let nanos = u32::try_from(share % NANOS_PER_SECOND).ok()?;
    let share = Duration::new(seconds, nanos);
    Some(
        now.checked_add(share)
            .map_or(deadline, |until| until.min(deadline)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranks_by_fastest_verified_sample() {
        let near = Duration::from_millis(40);
        let far = Duration::from_millis(100);
        let mut delays = Delays::default();
        assert!(Delays::default().preference() > (false, far));
        delays.record(far);
        delays.record(near);
        delays.record(far);
        assert_eq!(delays.preference(), (false, near));
    }

    #[test]
    fn fairly_reserves_remaining_time_for_fallbacks() {
        let now = Instant::now();
        let remaining = Duration::from_secs(9);
        let end = now + remaining;
        assert_eq!(attempt_deadline(now, end, 3), now + remaining / 3);
        assert_eq!(attempt_deadline(now, end, 1), end);
        assert_eq!(attempt_deadline(end, now, 3), now);
        assert_eq!(start_attempt(end, end, 1), None);
        assert_eq!(start_attempt(end, now, 1), None);
        let until = now + Duration::from_nanos(4);
        assert_eq!(
            start_attempt(now, until, 3),
            Some(now + Duration::from_nanos(1))
        );
    }
}
