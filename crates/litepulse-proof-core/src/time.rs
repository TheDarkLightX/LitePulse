//! Clock arithmetic at the head-freshness and peer-attempt boundaries.

#[cfg(not(verus_keep_ghost))]
use verus_builtin_macros::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

verus! {

// Go readiness (pulselite/internal/status/status.go), and promise S2.
pub const MAX_HEAD_AGE: i64 = 90;
// SI units: milli denotes one thousandth of a second.
pub const MILLIS_PER_SECOND: u128 = 1000;


pub open spec fn later(a: int, b: int) -> int {
    if a >= b { a } else { b }
}

pub open spec fn earlier(a: int, b: int) -> int {
    if a <= b { a } else { b }
}

pub open spec fn unix_second(ms: int) -> int {
    earlier(earlier(ms, u128::MAX as int) / MILLIS_PER_SECOND as int, u64::MAX as int)
}

pub fn acceptance_floor(wall_ms: u128, timestamp: u64) -> (floor: u128)
    ensures floor as int == later(wall_ms as int, timestamp as int * MILLIS_PER_SECOND as int),
{
    let stamped = timestamp as u128 * MILLIS_PER_SECOND;
    if wall_ms >= stamped { wall_ms } else { stamped }
}

pub fn effective_unix_seconds(wall_ms: u128, acceptance: Option<(u128, u128)>) -> (second: u64)
    ensures
        second as int == match acceptance {
            Some((accepted_ms, elapsed_ms)) => unix_second(
                later(wall_ms as int, accepted_ms as int + elapsed_ms as int),
            ),
            None => unix_second(wall_ms as int),
        },
        match acceptance {
            Some((accepted_ms, elapsed_ms)) =>
                second as int >= unix_second(accepted_ms as int + elapsed_ms as int),
            None => true,
        },
{
    let floor = match acceptance {
        Some((accepted, elapsed)) if accepted <= u128::MAX - elapsed => accepted + elapsed,
        Some(_) => u128::MAX,
        None => 0,
    };
    let effective = if wall_ms >= floor { wall_ms } else { floor };
    let seconds = effective / MILLIS_PER_SECOND;
    if seconds > u64::MAX as u128 { u64::MAX } else { seconds as u64 }
}

// The floor advances with monotonic elapsed time independently of later wall
// clock samples. A corrected forward step may still remove its wall-clock lead.
proof fn elapsed_floor_is_monotone(accepted_ms: u128, before: u128, after: u128)
    requires before <= after,
    ensures
        unix_second(accepted_ms as int + before as int)
            <= unix_second(accepted_ms as int + after as int),
{
}

/// Once the head has been held past the freshness interval, the elapsed
/// floor alone makes it stale. The timestamp must leave room for that
/// interval in the saturated Unix-seconds representation.
proof fn elapsed_floor_expires_freshness(timestamp: u64, accepted_ms: u128, elapsed_ms: u128)
    requires
        (timestamp as int + MAX_HEAD_AGE as int) < u64::MAX as int,
        accepted_ms as int >= timestamp as int * MILLIS_PER_SECOND as int,
        elapsed_ms as int >= (MAX_HEAD_AGE as int + 1) * MILLIS_PER_SECOND as int,
    ensures
        unix_second(accepted_ms as int + elapsed_ms as int) > timestamp as int + MAX_HEAD_AGE as int,
{
}

pub fn head_age(now: u64, timestamp: u64) -> (age: i64)
    ensures
        age as int == later(i64::MIN as int, earlier(i64::MAX as int, now as int - timestamp as int)),
{
    let difference = now as i128 - timestamp as i128;
    if difference < i64::MIN as i128 {
        i64::MIN
    } else if difference > i64::MAX as i128 {
        i64::MAX
    } else {
        difference as i64
    }
}

pub fn head_age_is_fresh(age: i64) -> (fresh: bool)
    ensures fresh == (age as int <= MAX_HEAD_AGE as int),
{
    age <= MAX_HEAD_AGE
}

/// Remaining time is the nonnegative difference between the deadline and
/// the latest clock sample, in nanoseconds. Zero leaves no attempt budget.
pub fn attempt_share(remaining: u128, untried: u32) -> (share: Option<u128>)
    ensures
        share.is_none() <==> remaining == 0,
        share matches Some(ns) ==> {
            0 < remaining as int && ns <= remaining
                && if untried == 0 { ns == 0 } else { ns as int == remaining as int / untried as int }
        },
{
    if remaining == 0 {
        None
    } else if untried == 0 {
        Some(0)
    } else {
        Some(remaining / untried as u128)
    }
}

} // verus!
