//! Deterministic deliveries for tests at the request I/O boundaries.

use std::{
    cell::Cell,
    env,
    time::{Duration, Instant},
};

pub(crate) fn cases(fault_classes: usize, mut test: impl FnMut(u64)) {
    match env::var("LITEPULSE_FAULT_SEED") {
        Ok(seed) => {
            run(
                seed.parse().expect("LITEPULSE_FAULT_SEED must be a u64"),
                &mut test,
            );
            return;
        }
        Err(env::VarError::NotPresent) => {}
        Err(error) => panic!("invalid LITEPULSE_FAULT_SEED: {error}"),
    }
    let count = match env::var("LITEPULSE_FAULT_SEEDS") {
        Ok(count) => count
            .parse::<std::num::NonZeroU64>()
            .expect("LITEPULSE_FAULT_SEEDS must be a positive u64")
            .get(),
        // One seed per class ensures every fault runs on an ordinary test run.
        Err(env::VarError::NotPresent) => fault_classes as u64,
        Err(error) => panic!("invalid LITEPULSE_FAULT_SEEDS: {error}"),
    };
    for seed in 0..count {
        run(seed, &mut test);
    }
}

/// Run one seed. A failing seed is named so that `LITEPULSE_FAULT_SEED`
/// replays exactly that schedule; passing seeds print nothing.
fn run(seed: u64, test: &mut impl FnMut(u64)) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test(seed)));
    if let Err(panic) = outcome {
        eprintln!("failing schedule: LITEPULSE_FAULT_SEED={seed}");
        std::panic::resume_unwind(panic);
    }
}

pub(crate) struct Clock {
    start: Instant,
    elapsed: Cell<Duration>,
}

impl Clock {
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            elapsed: Cell::new(Duration::ZERO),
        }
    }

    pub(crate) fn now(&self) -> Instant {
        self.start + self.elapsed.get()
    }

    pub(crate) fn arrive(&self, at: Instant) {
        assert!(at >= self.now(), "deliveries must be ordered");
        self.elapsed.set(at - self.start);
    }

    pub(crate) fn before(&self, until: Instant, seed: u64) -> Instant {
        let remaining = until - self.now();
        let nanos = remaining.as_nanos();
        if nanos == 0 {
            return until;
        }
        // SplitMix64's output mixer. Keep the result inside the available
        // window. The fixtures use the service budgets, which fit in u64 ns.
        let seed = (seed ^ (seed >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        let seed = (seed ^ (seed >> 27)).wrapping_mul(0x94d049bb133111eb);
        let seed = seed ^ (seed >> 31);
        self.now() + Duration::from_nanos(u64::try_from(u128::from(seed) % nanos).unwrap())
    }
}
