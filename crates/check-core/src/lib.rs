//! Contract types, port data models and pure analysers for `hoelee-check`.
//!
//! The wire contract mirrors the Node oracle's objects field for field (`checkedAt`,
//! `fromCache`, kebab-case states) so the golden diff needs no mapping glue.

#![forbid(unsafe_code)]

pub mod model;
pub mod ports;

pub use model::{CheckId, CheckOutput, CheckResult, Evidence, Finding, Level, State, cache_bucket};
