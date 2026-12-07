// Frozen before changing startup. This file defines the finite cases, the
// allowed outcomes, and the baseline's behavior from the prior startup paths.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{DataState, Install, Problem, Runtime};

const BOOLEAN: [bool; 2] = [false, true];
// Distinct role ports for the model. They are never bound.
const RPC: u16 = 8545;
const ENGINE: u16 = 8551;
const BEACON: u16 = 5052;
const P2P: u16 = 9000;

fn v4(ip: Ipv4Addr, port: u16) -> SocketAddr {
    (ip, port).into()
}

fn loopback(port: u16) -> SocketAddr {
    v4(Ipv4Addr::LOCALHOST, port)
}

fn mask(problems: impl IntoIterator<Item = Option<Problem>>) -> u32 {
    problems.into_iter().flatten().fold(0, |bits, problem| bits | problem.bit())
}

#[derive(Default)]
struct Audit {
    safe: usize,
    unsafe_cases: usize,
    old_unsafe_accepted: usize,
    old_safe_refused: usize,
    new_unsafe_accepted: usize,
    new_safe_refused: usize,
    witnesses: std::collections::BTreeSet<u32>,
}

impl Audit {
    fn observe(&mut self, oracle: u32, old: u32, new: u32) {
        self.safe += usize::from(oracle == 0);
        self.unsafe_cases += usize::from(oracle != 0);
        self.old_unsafe_accepted += usize::from(oracle != 0 && old == 0);
        self.old_safe_refused += usize::from(oracle == 0 && old != 0);
        self.new_unsafe_accepted += usize::from(oracle != 0 && new == 0);
        self.new_safe_refused += usize::from(oracle == 0 && new != 0);
        assert_eq!(new, oracle, "the checker names the wrong defects");
        if oracle != 0 && old == 0 {
            self.witnesses.insert(new);
        }
    }

    fn report(self, domain: &str) {
        assert_eq!(self.new_unsafe_accepted, 0);
        assert_eq!(self.new_safe_refused, 0);
        let universe = self.witnesses.iter().fold(0, |bits, witness| bits | witness);
        let mandatory = self.witnesses.iter().copied()
            .filter(|witness| witness.is_power_of_two()).fold(0, |bits, witness| bits | witness);
        let mut subset = universe;
        let mut smallest = universe.count_ones();
        loop {
            if self.witnesses.iter().all(|witness| witness & subset != 0) {
                smallest = smallest.min(subset.count_ones());
            }
            if subset == 0 {
                break;
            }
            subset = (subset - 1) & universe;
        }
        assert_eq!(smallest, mandatory.count_ones(), "the singleton witnesses prove optimality");
        println!(
            "{domain}: {} combinations, {} safe, {} unsafe. Before: {} unsafe accepted, {} safe refused. After: {} unsafe accepted, {} safe refused. Minimum: {smallest} additional refusal predicates, mandatory mask {mandatory:#x}.",
            self.safe + self.unsafe_cases, self.safe, self.unsafe_cases, self.old_unsafe_accepted,
            self.old_safe_refused, self.new_unsafe_accepted, self.new_safe_refused,
        );
    }
}

#[test]
fn exhaustive_runtime_startup() {
    use Problem::*;
    let public_bindings = [
        loopback(RPC),
        (Ipv6Addr::LOCALHOST, RPC).into(),
        v4(Ipv4Addr::UNSPECIFIED, RPC),
        v4(Ipv4Addr::new(192, 0, 2, 1), RPC),
    ];
    let mut audit = Audit::default();
    for public in public_bindings {
        let engine_bindings = [
            None,
            Some(loopback(ENGINE)),
            Some(v4(Ipv4Addr::UNSPECIFIED, ENGINE)),
            Some(public),
        ];
        for (mode, engine) in engine_bindings.into_iter().enumerate() {
            for switches in 0..(1 << 9) {
                let [public_jwt, public_opt_in, engine_jwt, engine_limit, engine_opt_in,
                     discovery, roster, trace, trace_limit] =
                    std::array::from_fn(|bit| BOOLEAN[(switches >> bit) & 1]);
                // No endpoint, a different service, the public listener, or the Engine.
                for beacon in [None, Some(false), Some(true), Some(mode != 0)] {
                    for data in [DataState::Free, DataState::Busy, DataState::WrongNetwork, DataState::Invalid] {
                        let local_public = public.ip().is_loopback();
                        let engine_present = mode != 0;
                        let configured_pair = engine_present && engine_jwt;
                        let engine_unused = !engine_present && !engine_jwt && !engine_limit;
                        let isolated_engine = mode == 1 || (mode == 3 && local_public);
                        let old = mask([
                            (!local_public && !public_jwt && !public_opt_in).then_some(PublicAuth),
                            (!(configured_pair || engine_unused)).then_some(EnginePair),
                            (configured_pair && mode == 3).then_some(ListenerOverlap),
                            (!discovery && !roster).then_some(PeerRoster),
                            (trace_limit && !trace).then_some(TraceFile),
                        ]);
                        let oracle = old | mask([
                            (engine_unused && engine_opt_in).then_some(EnginePair),
                            (configured_pair && !isolated_engine && !engine_opt_in).then_some(EngineExposure),
                            (beacon == Some(true)).then_some(BeaconSelf),
                            match (beacon, data) {
                                (Some(_), DataState::Busy) => Some(DataBusy),
                                (Some(_), DataState::WrongNetwork) => Some(DataNetwork),
                                (Some(_), DataState::Invalid) => Some(DataInvalid),
                                _ => None,
                            },
                        ]);
                        let runtime = Runtime {
                            public, public_jwt, public_opt_in, engine, engine_jwt, engine_limit,
                            engine_opt_in, discovery, roster, trace, trace_limit,
                            beacon_conflict: beacon == Some(true),
                        };
                        let new = mask(runtime.problems())
                            | mask([beacon.and_then(|_| data.problem())]);
                        audit.observe(oracle, old, new);
                    }
                }
            }
        }
    }
    audit.report("runtime");
}

#[test]
fn exhaustive_install_planning() {
    use Problem::*;
    let mut audit = Audit::default();
    let addresses: [std::net::IpAddr; 3] = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into(), Ipv4Addr::UNSPECIFIED.into()];
    for address in addresses {
        for rpc in [0, RPC, ENGINE, BEACON, P2P] {
            for engine in [0, ENGINE, BEACON, P2P] {
                for beacon in [0, BEACON, ENGINE, P2P] {
                    for p2p in [0, P2P, ENGINE, u16::MAX] {
                        for saved_record in BOOLEAN {
                            for changing_network in BOOLEAN {
                                let local = address.is_loopback();
                                let bad_p2p = p2p == 0 || p2p == u16::MAX;
                                let old = mask([
                                    (!local).then_some(InstallLoopback),
                                    (!saved_record && engine == 0).then_some(InstallEnginePort),
                                    (!saved_record && beacon == 0).then_some(InstallBeaconPort),
                                    (!saved_record && bad_p2p).then_some(InstallP2pPort),
                                ]);
                                let rpc_alias = address.is_ipv4() && [engine, beacon, p2p].contains(&rpc) && rpc != 0;
                                let engine_alias = engine == beacon && engine != 0 || engine == p2p && engine != 0;
                                let beacon_alias = beacon == p2p && beacon != 0;
                                let oracle = mask([
                                    (!local).then_some(InstallLoopback),
                                    (rpc == 0).then_some(InstallRpcPort),
                                    (engine == 0).then_some(InstallEnginePort),
                                    (beacon == 0).then_some(InstallBeaconPort),
                                    bad_p2p.then_some(InstallP2pPort),
                                    (rpc_alias || engine_alias || beacon_alias).then_some(InstallOverlap),
                                    changing_network.then_some(InstallNetwork),
                                ]);
                                let plan = Install {
                                    rpc: (address, rpc).into(), engine, beacon, p2p, changing_network,
                                };
                                audit.observe(oracle, old, mask(plan.problems()));
                            }
                        }
                    }
                }
            }
        }
    }
    audit.report("install planning");
}
