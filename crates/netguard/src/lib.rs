//! The only way out of the process.
//!
//! W1 leaves this crate a documented skeleton: the SSRF-pinned connector (validate every A/AAAA,
//! dial the pinned address, re-validate every redirect hop, capture the certificate chain on the
//! same socket) arrives in W2 together with its 11 refusal tests from `SPEC.md`.

#![forbid(unsafe_code)]
