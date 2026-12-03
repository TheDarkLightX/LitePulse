#![forbid(unsafe_code)]

pub mod call;
pub mod discover;
pub mod exec;
pub mod follow;
pub mod head;
pub mod peers;
pub mod read;
pub mod serve;

mod rpc;
mod schedule;

pub use rpc::{reply, reply_with_head};

mod per_head {
    //! Prepared responses for methods that need no state proof.
}
