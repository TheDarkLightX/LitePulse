#![no_std]
#![forbid(unsafe_code)]
// Verus checks these bodies as written: each explicit `match` is where a proof step or
// loop invariant attaches, and Verus's executable subset does not accept every `?` and
// `Option` combinator form. Rewriting them for these lints would change the checked code.
#![allow(
    clippy::question_mark,
    clippy::manual_map,
    clippy::manual_unwrap_or,
    clippy::manual_unwrap_or_default
)]

//! Pure executable decisions checked by Verus and compiled by ordinary Cargo.

extern crate alloc;

pub mod authority;
pub mod cache;
pub mod capacity;
pub mod path;
pub mod rlp;
pub mod time;
pub mod trie;
