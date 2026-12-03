#![forbid(unsafe_code)]

pub mod follow;
pub mod head;
pub mod peers;
pub mod serve;

mod rpc;
mod schedule;

pub use rpc::reply;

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
