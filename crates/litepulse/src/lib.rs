#![forbid(unsafe_code)]

pub mod serve;

mod rpc;

pub use rpc::reply;

mod head {
    //! Consensus head and historical header window.
}
mod peers {
    //! Fixed and remembered peer sessions.
}
mod read {
    //! Single-key state proofs and read waves.
}
mod store {
    //! Verified values indexed by root.
}
mod discover {
    //! Verified read sets for repeated calls.
}
mod exec {
    //! PulseChain EVM execution and gas estimation.
}
mod per_head {
    //! Prepared responses for methods that need no state proof.
}
mod schedule {
    //! Peer selection and retry timing.
}
