use std::{collections::BTreeMap, num::NonZeroUsize, time::Instant};

use litepulse_wire::messages::Hash;

pub type PeerId = Hash;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Life {
    Unknown,
    Remembered,
    Dialling,
    Serving,
    Silent,
    Refused,
    CoolingDown,
}

#[cfg_attr(test, derive(Clone))]
pub(crate) enum Resting {
    Silent,
    Refused,
    CoolingDown,
}

#[cfg_attr(test, derive(Clone))]
pub(crate) enum State<Serving> {
    Unknown,
    Remembered,
    Dialling,
    Serving(Serving),
    Resting { cause: Resting, until: Instant },
}

impl<T> State<T> {
    fn ready(&self, now: Instant) -> bool {
        match self {
            Self::Unknown | Self::Remembered => true,
            Self::Resting { until, .. } => now >= *until,
            Self::Serving(_) | Self::Dialling => false,
        }
    }

    fn life(&self) -> Life {
        match self {
            Self::Unknown => Life::Unknown,
            Self::Remembered => Life::Remembered,
            Self::Dialling => Life::Dialling,
            Self::Serving(_) => Life::Serving,
            Self::Resting { cause, .. } => match cause {
                Resting::Silent => Life::Silent,
                Resting::Refused => Life::Refused,
                Resting::CoolingDown => Life::CoolingDown,
            },
        }
    }
}

#[cfg_attr(test, derive(Clone))]
pub(crate) struct Ledger<T> {
    states: BTreeMap<PeerId, State<T>>,
    cap: NonZeroUsize,
}

impl<T> Ledger<T> {
    pub(crate) fn new(cap: NonZeroUsize) -> Self {
        Self {
            states: BTreeMap::new(),
            cap,
        }
    }

    pub(crate) fn learn(&mut self, id: PeerId, remembered: bool) {
        self.states.entry(id).or_insert(if remembered {
            State::Remembered
        } else {
            State::Unknown
        });
    }

    pub(crate) fn life(&self, id: PeerId) -> Option<Life> {
        self.states.get(&id).map(State::life)
    }

    pub(crate) fn ready(&self, id: PeerId, now: Instant) -> bool {
        self.states.get(&id).is_some_and(|state| state.ready(now))
    }

    pub(crate) fn forget_ready(&mut self, id: PeerId, now: Instant) -> bool {
        if self.ready(id, now) {
            self.states.remove(&id);
            return true;
        }
        false
    }

    pub(crate) fn inflight(&self) -> usize {
        self.states
            .values()
            .filter(|s| matches!(s, State::Dialling))
            .count()
    }

    pub(crate) fn begin(&mut self, id: PeerId, now: Instant) -> bool {
        if self.inflight() >= self.cap.get() {
            return false;
        }
        match self.states.get_mut(&id) {
            Some(state) if state.ready(now) => {
                *state = State::Dialling;
                true
            }
            _ => false,
        }
    }

    pub(crate) fn finish(&mut self, id: PeerId, result: Result<T, (Resting, Instant)>) -> bool {
        match self.states.get_mut(&id) {
            Some(state @ State::Dialling) => {
                *state = match result {
                    Ok(verified) => State::Serving(verified),
                    Err((cause, until)) => State::Resting { cause, until },
                };
                true
            }
            _ => false,
        }
    }

    pub(crate) fn retire(&mut self, id: PeerId, cause: Resting, until: Instant) -> Option<T> {
        let state = self.states.get_mut(&id)?;
        if !matches!(state, State::Serving(_)) {
            return None;
        }
        let State::Serving(old) = std::mem::replace(state, State::Resting { cause, until }) else {
            return None;
        };
        Some(old)
    }

    pub(crate) fn serving(&self) -> impl Iterator<Item = (PeerId, &T)> {
        self.states.iter().filter_map(|(id, state)| match state {
            State::Serving(value) => Some((*id, value)),
            _ => None,
        })
    }

    pub(crate) fn serving_mut(&mut self, id: PeerId) -> Option<&mut T> {
        match self.states.get_mut(&id)? {
            State::Serving(value) => Some(value),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, time::Duration};

    use super::*;
    use crate::probe::{VerifiedAccount, fixture_proof};

    const IDS: [PeerId; 2] = [[1; 32], [2; 32]];
    // Six events suffice to learn both peers, try competing dials, present a
    // result, cross a refusal boundary and attempt again.
    const STEPS: u8 = 6;
    const TICK: Duration = Duration::from_secs(1);
    const COOLDOWN: u8 = 1;
    const REFUSAL: u8 = 2;

    #[test]
    fn peer_transitions_match_finite_cases() {
        // Each fixture row is one state and one event of a finite model of
        // this ledger, enumerated exhaustively and checked against the model's
        // invariants: both peers in every life (or absent), every operation,
        // and both sides of the resting deadline; columns are the two lives,
        // the acting peer, the operation, whether the deadline has passed,
        // and the model's decision and next lives. The model uses one
        // in-flight dial and two peer IDs, the smallest pool that can contend
        // for a dial.
        let cap = NonZeroUsize::MIN;
        let cases = include_str!("../tests/fixtures/peer_transitions.csv");
        let start = Instant::now();
        // The ledger compares Instants. Any positive interval represents
        // the before class and equality represents the at-or-after class.
        let resting_until = start + TICK;
        let life = [
            None,
            Some(Life::Unknown),
            Some(Life::Remembered),
            Some(Life::Dialling),
            Some(Life::Serving),
            Some(Life::Silent),
            Some(Life::Refused),
            Some(Life::CoolingDown),
        ];
        for row in cases.lines().skip(1) {
            let fields = row
                .split(',')
                .map(|field| field.parse::<usize>().unwrap())
                .collect::<Vec<_>>();
            let [a, b, peer, operation, due, accept, next_a, next_b] = fields[..] else {
                panic!("invalid transition row {row}");
            };
            let mut ledger = Ledger::new(cap);
            for (id, ordinal) in IDS.into_iter().zip([a, b]) {
                let state = match life[ordinal] {
                    None => continue,
                    Some(Life::Unknown) => State::Unknown,
                    Some(Life::Remembered) => State::Remembered,
                    Some(Life::Dialling) => State::Dialling,
                    Some(Life::Serving) => State::Serving(()),
                    Some(Life::Silent) => State::Resting {
                        cause: Resting::Silent,
                        until: resting_until,
                    },
                    Some(Life::Refused) => State::Resting {
                        cause: Resting::Refused,
                        until: resting_until,
                    },
                    Some(Life::CoolingDown) => State::Resting {
                        cause: Resting::CoolingDown,
                        until: resting_until,
                    },
                };
                ledger.states.insert(id, state);
            }
            let id = IDS[peer];
            let now = if due == 0 { start } else { resting_until };
            let resting = [Resting::Silent, Resting::Refused, Resting::CoolingDown];
            let accepted = match operation {
                0 | 1 => {
                    ledger.learn(id, operation == 1);
                    true
                }
                2 => ledger.begin(id, now),
                3 => ledger.finish(id, Ok(())),
                4..=6 => ledger.finish(id, Err((resting[operation - 4].clone(), resting_until))),
                7..=9 => ledger
                    .retire(id, resting[operation - 7].clone(), resting_until)
                    .is_some(),
                10 => ledger.forget_ready(id, now),
                _ => panic!("invalid operation in {row}"),
            };
            assert_eq!(
                (accepted, IDS.map(|id| ledger.life(id))),
                (accept != 0, [life[next_a], life[next_b]]),
                "{row}"
            );
        }
    }

    #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
    enum Reference {
        Missing,
        Unknown,
        Remembered,
        Dialling,
        Serving,
        Silent(u8),
        Refused(u8),
        CoolingDown(u8),
    }

    #[derive(Clone, Copy, Debug)]
    enum Event {
        Learn,
        Remember,
        Dial,
        Prove,
        Silence,
        Refuse,
        Retire,
    }

    const EVENTS: [Event; 7] = [
        Event::Learn,
        Event::Remember,
        Event::Dial,
        Event::Prove,
        Event::Silence,
        Event::Refuse,
        Event::Retire,
    ];

    fn ready(state: Reference, now: u8) -> bool {
        match state {
            Reference::Unknown | Reference::Remembered => true,
            Reference::Silent(end) | Reference::Refused(end) | Reference::CoolingDown(end) => {
                now >= end
            }
            _ => false,
        }
    }

    fn reference(state: &mut [Reference; 2], peer: usize, event: Event, now: u8) -> bool {
        use Reference as R;
        let current = state[peer];
        state[peer] = match event {
            Event::Learn if current == R::Missing => R::Unknown,
            Event::Remember if current == R::Missing => R::Remembered,
            Event::Dial if !state.contains(&R::Dialling) && ready(current, now) => R::Dialling,
            Event::Prove if current == R::Dialling => R::Serving,
            Event::Silence if current == R::Dialling => R::Silent(now + COOLDOWN),
            Event::Refuse if current == R::Dialling => R::Refused(now + REFUSAL),
            Event::Retire if current == R::Serving => R::CoolingDown(now + COOLDOWN),
            _ => return matches!(event, Event::Learn | Event::Remember),
        };
        true
    }

    fn at(origin: Instant, ticks: u8) -> Instant {
        origin + TICK * u32::from(ticks)
    }

    fn check(
        ledger: &Ledger<&VerifiedAccount>,
        state: [Reference; 2],
        now: u8,
        origin: Instant,
        proof: &VerifiedAccount,
    ) {
        assert_eq!(
            ledger.inflight(),
            state.iter().filter(|&&s| s == Reference::Dialling).count()
        );
        for (id, expected) in IDS.into_iter().zip(state) {
            let actual = match ledger.states.get(&id) {
                None => Reference::Missing,
                Some(State::Unknown) => Reference::Unknown,
                Some(State::Remembered) => Reference::Remembered,
                Some(State::Dialling) => Reference::Dialling,
                Some(State::Serving(evidence)) => {
                    assert!(std::ptr::eq(*evidence, proof));
                    Reference::Serving
                }
                Some(State::Resting { cause, until }) => {
                    let elapsed = u8::try_from(until.duration_since(origin).as_secs()).unwrap();
                    match cause {
                        Resting::Silent => Reference::Silent(elapsed),
                        Resting::Refused => Reference::Refused(elapsed),
                        Resting::CoolingDown => Reference::CoolingDown(elapsed),
                    }
                }
            };
            assert_eq!(actual, expected);
            assert_eq!(ledger.ready(id, at(origin, now)), ready(expected, now));
        }
    }

    type Memo = BTreeMap<(u8, u8, [Reference; 2]), u64>;

    fn every_suffix(
        ledger: Ledger<&VerifiedAccount>,
        state: [Reference; 2],
        now: u8,
        left: u8,
        origin: Instant,
        proof: &VerifiedAccount,
        memo: &mut Memo,
    ) -> u64 {
        // The projection checked here includes every implementation field
        // that affects a suffix: exact deadlines, state and the single proof
        // identity. Cap, universe, origin and proof remain fixed.
        check(&ledger, state, now, origin, proof);
        if let Some(count) = memo.get(&(left, now, state)) {
            return *count;
        }
        if left == 0 {
            return 1;
        }
        let mut count = 1 + every_suffix(
            ledger.clone(),
            state,
            now + 1,
            left - 1,
            origin,
            proof,
            memo,
        );
        for (peer, id) in IDS.into_iter().enumerate() {
            for event in EVENTS {
                let mut actual = ledger.clone();
                let mut expected = state;
                let accepted = match event {
                    Event::Learn => {
                        actual.learn(id, false);
                        true
                    }
                    Event::Remember => {
                        actual.learn(id, true);
                        true
                    }
                    Event::Dial => actual.begin(id, at(origin, now)),
                    Event::Prove => actual.finish(id, Ok(proof)),
                    Event::Silence => {
                        actual.finish(id, Err((Resting::Silent, at(origin, now + COOLDOWN))))
                    }
                    Event::Refuse => {
                        actual.finish(id, Err((Resting::Refused, at(origin, now + REFUSAL))))
                    }
                    Event::Retire => actual
                        .retire(id, Resting::CoolingDown, at(origin, now + COOLDOWN))
                        .is_some(),
                };
                assert_eq!(
                    accepted,
                    reference(&mut expected, peer, event, now),
                    "{event:?} peer {peer}"
                );
                count += every_suffix(actual, expected, now, left - 1, origin, proof, memo);
            }
        }
        memo.insert((left, now, state), count);
        count
    }

    #[test]
    fn every_two_peer_trace_through_six_events_agrees() {
        let alphabet = u64::try_from(IDS.len() * EVENTS.len() + 1).unwrap();
        let expected: u64 = (0..=u32::from(STEPS))
            .map(|depth| alphabet.pow(depth))
            .sum();
        let got = every_suffix(
            Ledger::new(NonZeroUsize::MIN),
            [Reference::Missing; 2],
            0,
            STEPS,
            Instant::now(),
            &fixture_proof(),
            &mut BTreeMap::new(),
        );
        assert_eq!(got, expected);
    }
}
