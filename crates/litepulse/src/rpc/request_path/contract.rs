//! Exhaustive check of the bounded request contract. The RPC fixture exercises
//! composition through native pins, the cache, and the serving queue.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    Below,
    At,
    Above,
}

const CUTS: [Cut; 3] = [Cut::Below, Cut::At, Cut::Above];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pin {
    Gap,
    Unauthenticated,
    Linked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evidence {
    Matching,
    ProvedAbsence,
    Missing,
    WrongBinding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Body {
    Unneeded,
    Checked,
    Missing,
    WrongBinding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Value,
    ProvedAbsence,
    Unlinked,
    AuthorityMissing,
    Deadline,
    BodyRefused,
    VerificationFailed,
    MissingEvidence,
    CacheLimit,
    StaleHead,
    NoServingPeers,
}

#[derive(Debug)]
struct Case {
    latest: bool,
    pin: Pin,
    body: Body,
    evidence: Evidence,
    finish: Cut,
    age: Cut,
    serving: bool,
    cap: Cut,
}

impl Case {
    fn check(&self) -> Outcome {
        match self.pin {
            Pin::Gap => return Outcome::Unlinked,
            Pin::Unauthenticated => return Outcome::AuthorityMissing,
            Pin::Linked => {}
        }
        if self.finish == Cut::Above {
            return Outcome::Deadline;
        }
        if matches!(self.body, Body::Missing | Body::WrongBinding) {
            return Outcome::BodyRefused;
        }
        let result = match self.evidence {
            Evidence::WrongBinding => return Outcome::VerificationFailed,
            Evidence::Missing => return Outcome::MissingEvidence,
            Evidence::ProvedAbsence if self.body != Body::Unneeded => {
                return Outcome::MissingEvidence;
            }
            Evidence::ProvedAbsence => Outcome::ProvedAbsence,
            Evidence::Matching => Outcome::Value,
        };
        if self.body == Body::Checked && self.cap == Cut::Above {
            return Outcome::CacheLimit;
        }
        if self.latest {
            if self.age == Cut::Above {
                return Outcome::StaleHead;
            }
            if !self.serving {
                return Outcome::NoServingPeers;
            }
        }
        result
    }

    fn specification(&self) -> Outcome {
        let permit_absence = self.body == Body::Unneeded;
        [
            (Outcome::Unlinked, self.pin != Pin::Gap),
            (Outcome::AuthorityMissing, self.pin == Pin::Linked),
            (Outcome::Deadline, self.finish != Cut::Above),
            (
                Outcome::BodyRefused,
                matches!(self.body, Body::Unneeded | Body::Checked),
            ),
            (
                Outcome::VerificationFailed,
                self.evidence != Evidence::WrongBinding,
            ),
            (
                Outcome::MissingEvidence,
                self.evidence == Evidence::Matching
                    || self.evidence == Evidence::ProvedAbsence && permit_absence,
            ),
            (
                Outcome::CacheLimit,
                permit_absence || self.cap != Cut::Above,
            ),
            (Outcome::StaleHead, !self.latest || self.age != Cut::Above),
            (Outcome::NoServingPeers, !self.latest || self.serving),
        ]
        .into_iter()
        .find_map(|(refusal, allowed)| (!allowed).then_some(refusal))
        .unwrap_or(if self.evidence == Evidence::Matching {
            Outcome::Value
        } else {
            Outcome::ProvedAbsence
        })
    }
}

#[test]
fn bounded_request_contract_agrees_on_every_boundary_combination() {
    // Account, storage and code have the same evidence and retention contract
    // in this slice. Full receipt reads add a checked-body prerequisite.
    let paths: [&[Body]; 4] = [
        &[Body::Unneeded],
        &[Body::Unneeded],
        &[Body::Unneeded],
        &[Body::Checked, Body::Missing, Body::WrongBinding],
    ];
    let pins = [Pin::Gap, Pin::Unauthenticated, Pin::Linked];
    let evidence = [
        Evidence::Matching,
        Evidence::ProvedAbsence,
        Evidence::Missing,
        Evidence::WrongBinding,
    ];
    let mut checked = 0;
    for bodies in paths {
        for &body in bodies {
            for latest in [false, true] {
                for pin in pins {
                    for evidence in evidence {
                        for finish in CUTS {
                            for age in CUTS {
                                for cap in CUTS {
                                    for serving in [false, true] {
                                        let case = Case {
                                            latest,
                                            pin,
                                            body,
                                            evidence,
                                            finish,
                                            age,
                                            serving,
                                            cap,
                                        };
                                        assert_eq!(case.check(), case.specification(), "{case:?}");
                                        checked += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        checked,
        paths.iter().map(|path| path.len()).sum::<usize>()
            * pins.len()
            * evidence.len()
            * CUTS.len().pow(3)
            * [false, true].len().pow(2)
    );
    let exact = Case {
        latest: true,
        pin: Pin::Linked,
        body: Body::Unneeded,
        evidence: Evidence::ProvedAbsence,
        finish: Cut::At,
        age: Cut::At,
        serving: true,
        cap: Cut::At,
    };
    assert_eq!(exact.check(), Outcome::ProvedAbsence);
}
