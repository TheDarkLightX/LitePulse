//! Discover and retain PulseChain peers that have supplied authenticated state.
#![forbid(unsafe_code)]

pub mod discovery;
mod lifecycle;
mod persistence;
mod pool;
mod probe;

pub use lifecycle::{Life, PeerId};
pub use persistence::{EnodeError, Remembered, RememberedFile, enode, parse_enode};
pub use pool::{
    Attempt, AttemptOutcome, DialPolicy, Limits, Order, PeerPool, PoolError, ServingPeer,
    SessionRequests, Widen,
};
pub use probe::{Probe, ProbeError, VerifiedAccount};
