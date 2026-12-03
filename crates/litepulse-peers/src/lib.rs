//! Discover and retain PulseChain peers that have supplied authenticated state.
#![forbid(unsafe_code)]

mod dial_guard;
pub mod discovery;
mod lifecycle;
mod persistence;
mod pool;
mod probe;

pub use dial_guard::DialGuard;
pub use lifecycle::{Life, PeerId};
pub use persistence::{
    EnodeError, REMEMBERED_RECORD_BYTES, Remembered, RememberedFile, enode, parse_enode,
    remembered_backing_ceiling,
};
pub use pool::{
    AdmittedSession, Attempt, AttemptOutcome, ConfiguredPeer, DialPolicy, Limits, Order, PeerPool,
    PoolError, ServingPeer, SessionRequests, Widen, pool_backing_ceiling,
};
pub use probe::{Probe, ProbeError, VerifiedAccount};

// Pinned Rust 1.97.1 alloc/src/collections/btree/node.rs:43–68,104–111.
// An internal node has up to 11 key/value slots and 12 child pointers.
// Charge that whole size to every node, including a possible empty root.
fn btree_backing<K, V>(items: usize) -> Option<usize> {
    const INTERNAL_EDGES: usize = 12;
    let node_upper = INTERNAL_EDGES * size_of::<(K, V, usize)>()
        + size_of::<(usize, u16, u16, K, V)>()
        - size_of::<K>()
        - size_of::<V>();
    node_upper.checked_mul(items.checked_add(1)?)
}
