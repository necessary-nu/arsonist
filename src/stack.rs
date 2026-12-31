//! The `arsonist stack` command. The stacks it manages are
//! `arsonist-stack`'s; here is what picks the backend that runs them.

#[cfg(unix)]
pub mod cli;

pub use arsonist_stack::*;
