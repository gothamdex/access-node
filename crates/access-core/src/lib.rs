//! Access node core.
//!
//! Receives batch data over connections opened by validators, checks the
//! committee signatures and data roots, replays the validator-node engine to
//! rebuild state, serves Merkle proofs, and runs the built-in verifier.
//! The engine and types come from the `validator-node` repository, pinned by
//! tag, so there is a single engine implementation.

pub mod boundary;
#[cfg(feature = "fake")]
pub mod fake;
#[cfg(feature = "replica")]
pub mod replica;

/// Name reported by the access node and its tools.
pub const NAME: &str = "gothamdex-access-node";
