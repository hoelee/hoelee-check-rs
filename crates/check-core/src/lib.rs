//! Contract types, port data models and pure analysers for `hoelee-check`.
//!
//! The wire contract mirrors the Node oracle's objects field for field (`checkedAt`,
//! `fromCache`, kebab-case states) so the golden diff needs no mapping glue.
//! Ported analysers live in [`checks`]; they are pure and take the [`ports`] traits for I/O.

#![forbid(unsafe_code)]

pub mod checks;
pub mod model;
pub mod ports;

pub use model::{CheckId, CheckOutput, CheckResult, Evidence, Finding, Level, State, cache_bucket};
