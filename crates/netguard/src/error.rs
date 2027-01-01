//! The one error type the connector returns (Node: `NetGuardError`).

use std::fmt;

use check_core::ports::{HttpError, HttpResponse};

use crate::http::Hop;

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

/// What a redirect refusal carries along: the hops walked and the response that stopped the walk
/// (the oracle's `.hops` / `.final`). Boxed so `NetGuardError` stays small on every `Result`.
#[derive(Debug, Clone)]
pub(crate) struct Partial {
    pub hops: Vec<Hop>,
    pub final_response: Option<HttpResponse>,
}

/// Node `NetGuardError`: a stable `code`, a human message, and — for redirect refusals — the
/// hops collected so far plus the response that stopped the walk.
#[derive(Debug, Clone)]
pub struct NetGuardError {
    pub code: HttpError,
    pub message: String,
    pub(crate) partial: Option<Box<Partial>>,
}

impl NetGuardError {
    /// A plain error: no hops, no partial response.
    pub fn new(code: HttpError, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            partial: None,
        }
    }

    /// Attach the hops walked so far and the response that ended the walk (`guardHop` refusal).
    pub(crate) fn with_partial(
        mut self,
        hops: Vec<Hop>,
        final_response: Option<HttpResponse>,
    ) -> Self {
        self.partial = Some(Box::new(Partial {
            hops,
            final_response,
        }));
        self
    }

    /// The hops walked before the failure — empty when the failure happened on the first hop.
    pub fn hops(&self) -> &[Hop] {
        match &self.partial {
            Some(partial) => &partial.hops,
            None => &[],
        }
    }

    /// The response that stopped the walk, when the failure happened after one arrived.
    pub fn final_response(&self) -> Option<&HttpResponse> {
        self.partial
            .as_ref()
            .and_then(|partial| partial.final_response.as_ref())
    }

    /// The code string (`bad_input`, `ENOTFOUND`, …).
    pub fn code_str(&self) -> &str {
        self.code.code()
    }
}

impl fmt::Display for NetGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.code(), self.message)
    }
}

impl std::error::Error for NetGuardError {}
