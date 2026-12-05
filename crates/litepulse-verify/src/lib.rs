//! Pure verification primitives for PulseChain state.
#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unreachable,
    clippy::unwrap_used
)]

extern crate alloc;

pub mod consensus;
pub mod header;
pub mod hex_prefix;
pub mod network;
pub mod ordered;
pub mod rlp;
pub mod state;
pub mod trie;
