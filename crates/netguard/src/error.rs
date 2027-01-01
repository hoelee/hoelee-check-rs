//! The one error type the connector returns (Node: `NetGuardError`).

use std::fmt;

/// Why a [`crate::Lookup`] could not answer — what `dns.lookup` rejects with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupError {
    /// `ENOTFOUND` — the name does not exist.
    NotFound,
    /// `EAI_AGAIN` (or a caller-supplied code) — the resolver failed temporarily.
    Transient(Option<String>),
    /// Anything else; the string is the code the oracle would have seen.
    Other(String),
}

impl LookupError {
    /// The code string that travels with the error (`ENOTFOUND`, `EAI_AGAIN`, …).
    pub fn code(&self) -> &str {
        match self {
            LookupError::NotFound => "ENOTFOUND",
            LookupError::Transient(Some(code)) => code,
            LookupError::Transient(None) => "EAI_AGAIN",
            LookupError::Other(code) => code,
        }
    }
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for LookupError {}

pub use check_core::ports::NetGuardError;
