//! Compare peers using delays from verified responses and cap each attempt.

use std::time::{Duration, Instant};

#[derive(Clone, Copy, Default)]
pub(super) struct Delays {
    observed: Option<(Duration, Duration)>,
}

impl Delays {
    pub(super) fn record(&mut self, elapsed: Duration) {
        self.observed = Some(match self.observed {
            Some((fastest, slowest)) => (fastest.min(elapsed), slowest.max(elapsed)),
            None => (elapsed, elapsed),
        });
    }

    pub(super) fn preference(self) -> (bool, Duration) {
        match self.observed {
            Some((fastest, _)) => (false, fastest),
            None => (true, Duration::ZERO),
        }
    }

    pub(super) fn response_deadline(
        self,
        now: Instant,
        deadline: Instant,
        bootstrap_timeout: Duration,
    ) -> Instant {
        // M16 used the wire range timeout to classify a silent peer with one
        // request. M18 observed a second round trip for larger answers. Allow
        // one additional observed interval after the slowest successful answer.
        let budget = match self.observed {
            Some((_, slowest)) => slowest.saturating_add(slowest),
            None => bootstrap_timeout,
        };
        now.checked_add(budget)
            .map_or(deadline, |until| until.min(deadline))
    }
}

/// Keep a share of the caller's remaining time for each untried peer. Each
/// new attempt recomputes the partition, so it can use any unused time.
pub(super) fn attempt_deadline(now: Instant, deadline: Instant, untried: u32) -> Instant {
    let remaining = deadline.saturating_duration_since(now);
    let share = remaining.checked_div(untried).unwrap_or(Duration::ZERO);
    now.checked_add(share)
        .map_or(deadline, |until| until.min(deadline))
}

#[cfg(test)]
mod tests {
    use super::*;
    use litepulse_wire::session::{NODE_TIMEOUT, RANGE_TIMEOUT};

    #[test]
    fn ranks_by_fastest_sample_and_budgets_for_another_trip() {
        let now = Instant::now();
        let end = now + RANGE_TIMEOUT;
        let near = Duration::from_millis(40);
        let far = Duration::from_millis(100);
        let mut delays = Delays::default();
        assert_eq!(delays.response_deadline(now, end, RANGE_TIMEOUT), end);
        let extended = now + RANGE_TIMEOUT + NODE_TIMEOUT;
        assert_eq!(
            delays.response_deadline(now, extended, NODE_TIMEOUT),
            now + NODE_TIMEOUT
        );
        delays.record(far);
        delays.record(near);
        assert_eq!(delays.preference(), (false, near));
        assert_eq!(
            delays.response_deadline(now, end, RANGE_TIMEOUT),
            now + far + far
        );
        assert_eq!(
            delays.response_deadline(now, now + near, RANGE_TIMEOUT),
            now + near
        );
    }

    #[test]
    fn fairly_reserves_remaining_time_for_fallbacks() {
        let now = Instant::now();
        let remaining = Duration::from_secs(9);
        let end = now + remaining;
        assert_eq!(attempt_deadline(now, end, 3), now + remaining / 3);
        assert_eq!(attempt_deadline(now, end, 1), end);
        assert_eq!(attempt_deadline(end, now, 3), now);
    }
}
