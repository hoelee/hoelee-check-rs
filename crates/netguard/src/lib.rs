//! `netguard` — the only way out of the process.
//!
//! A faithful Rust port of the oracle's `src/lib/net-guard.mjs`:
//!
//! * [`parse_target`] / [`guard_hop`] — the SSRF host/port matrix, fail closed.
//! * [`resolve_public`] — resolves once, refuses the host when **any** answer is private, pins
//!   `answers[0]` (IPv4 first). The pinned address is a [`PinnedAddress`] — a type that can only
//!   be produced by resolution, never built from a string.
//! * [`request_once`] / [`fetch_following`] — HTTP(S) at the pinned address; redirects are
//!   re-validated hop by hop.
//! * [`NetGuard`] / [`SystemResolver`] — the same machinery behind the `check_core::ports`
//!   traits the checks talk to (`Connector`, `DnsResolver`).
//! * [`inspect_tls`] — one pinned TLS handshake, the certificate chain read off that socket, and
//!   the verification verdict computed offline by the same WebPKI verifier the request path uses.
//!
//! Errors are [`NetGuardError`] with a stable `code` ([`check_core::ports::HttpError`]) matching
//! the Node `NetGuardError.code` strings.
#![forbid(unsafe_code)]

mod connect;
mod connector;
mod dns;
mod error;
mod guard;
mod http;
mod resolve;
mod tls;

pub use connector::NetGuard;
pub use dns::SystemResolver;
pub use error::{LookupError, NetGuardError};
pub use guard::{
    ALLOWED_PORTS, HostName, ParsedTarget, Target, guard_hop, is_blocked_address, is_blocked_text,
    parse_target,
};
pub use http::{
    DEFAULT_ACCEPT, DEFAULT_MAX_BYTES, DEFAULT_TIMEOUT_MS, DEFAULT_USER_AGENT, FetchResult,
    FollowOptions, Hop, MAX_HEADER_SIZE, MAX_REDIRECTS, RequestOptions, fetch_following,
    request_once,
};
pub use resolve::{
    Answer, DNS_TIMEOUT_MS, Lookup, PinnedAddress, Resolved, SystemLookup, resolve_public,
};
pub use tls::{
    CipherInfo, DEFAULT_TLS_TIMEOUT_MS, InspectOptions, TlsInfo, fingerprint256, inspect_tls,
    name_attributes, read_certificates, serial_hex,
};

#[cfg(test)]
mod tests;
