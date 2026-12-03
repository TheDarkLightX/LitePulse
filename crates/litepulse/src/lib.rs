#![forbid(unsafe_code)]

pub mod follow;
pub mod head;
pub mod peers;
pub mod read;
pub mod serve;

mod rpc;
mod schedule;

pub use rpc::{reply, reply_with_head};

mod discover {
    //! Verified read sets for repeated calls.
}
mod exec {
    //! PulseChain EVM execution and gas estimation.
}
mod per_head {
    //! Prepared responses for methods that need no state proof.
}
