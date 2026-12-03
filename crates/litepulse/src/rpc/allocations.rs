use crate::serve::Response;

#[derive(Default)]
pub(super) struct Counts {
    #[cfg(feature = "alloc-profile")]
    allocations: u64,
    #[cfg(feature = "alloc-profile")]
    bytes: u64,
}

impl Counts {
    #[cfg(feature = "alloc-profile")]
    pub(super) fn measure<T>(&mut self, work: impl FnOnce() -> T) -> T {
        let mut output = None;
        let stats = allocation_counter::measure(|| output = Some(work()));
        self.allocations += stats.count_total;
        self.bytes += stats.bytes_total;
        output.expect("allocation counter invoked the operation")
    }

    #[cfg(not(feature = "alloc-profile"))]
    #[inline]
    pub(super) fn measure<T>(&mut self, work: impl FnOnce() -> T) -> T {
        work()
    }

    #[cfg(feature = "alloc-profile")]
    fn format(allocations: u64, bytes: u64) -> String {
        format!("{allocations}/{bytes}")
    }
}

#[cfg(feature = "alloc-profile")]
pub(super) fn append(response: &mut Response, json: Counts, dispatch: Counts, telemetry: Counts) {
    // The nested dispatch measurements are included in the JSON scope.
    response.headers.extend([
        (
            "x-litepulse-alloc-rpc",
            Counts::format(
                json.allocations + telemetry.allocations,
                json.bytes + telemetry.bytes,
            ),
        ),
        (
            "x-litepulse-alloc-json",
            Counts::format(
                json.allocations - dispatch.allocations,
                json.bytes - dispatch.bytes,
            ),
        ),
        (
            "x-litepulse-alloc-dispatch",
            Counts::format(dispatch.allocations, dispatch.bytes),
        ),
        (
            "x-litepulse-alloc-telemetry",
            Counts::format(telemetry.allocations, telemetry.bytes),
        ),
    ]);
}

#[cfg(not(feature = "alloc-profile"))]
#[inline]
pub(super) fn append(_: &mut Response, _: Counts, _: Counts, _: Counts) {}
