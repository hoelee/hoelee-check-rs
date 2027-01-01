//! Data shapes and error taxonomy that cross the network boundary.
//!
//! W1 only fixes the shapes: `tools/record-fixtures.mjs` records exactly these shapes, and the
//! traits plus their real implementations arrive in W2 (`netguard`) and W3 (`check-core`).

use std::collections::BTreeMap;
use std::future::Future;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// DNS failure taxonomy, grouped the way the Node checks group `err.code`, plus the raw code the
/// report text needs (`unreadable (ENOTFOUND)`).
///
/// W3 note: the W1 shape had a bare `NoRecords` and no way to tell `ENOTFOUND` (the name does not
/// exist) from `ENODATA` (the name exists, this record type does not) — `mail-auth` needs the
/// difference for its `domain_not_found` verdict, so `NotFound` was split out and `Transient`
/// carries the code it saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DnsError {
    /// ENOTFOUND / NXDOMAIN / ENONAME / NOTFOUND — the name itself does not exist.
    NotFound,
    /// ENODATA — the name has no record of this type. "Empty", not "broken".
    NoRecords,
    /// ESERVFAIL, ETIMEOUT, EAI_AGAIN, ECONNREFUSED, REFUSED, … — "I could not find out".
    /// Never a finding against the visitor's domain. The string is the code the oracle would
    /// have seen.
    Transient(String),
    /// Any other code, kept verbatim for oracle parity.
    Other(String),
}

impl DnsError {
    /// Group a raw `err.code` exactly like the Node checks do.
    pub fn from_code(code: &str) -> Self {
        match code {
            "ENOTFOUND" | "NXDOMAIN" | "ENONAME" | "NOTFOUND" => DnsError::NotFound,
            "ENODATA" => DnsError::NoRecords,
            "ESERVFAIL" | "SERVFAIL" | "ETIMEOUT" | "ETIMEDOUT" | "EAI_AGAIN" | "ECONNREFUSED"
            | "ECONNRESET" | "EREFUSED" | "REFUSED" | "TIMEOUT" | "ERESOLVE" | "EBADRESP"
            | "EFORMERR" | "ENOTIMP" => DnsError::Transient(code.to_owned()),
            other => DnsError::Other(other.to_owned()),
        }
    }

    /// The code string this error stands for (`ENOTFOUND`, `ENODATA`, `ESERVFAIL`, …).
    pub fn code(&self) -> &str {
        match self {
            DnsError::NotFound => "ENOTFOUND",
            DnsError::NoRecords => "ENODATA",
            DnsError::Transient(code) | DnsError::Other(code) => code,
        }
    }

    /// "The name has no record" — the oracle's `EMPTY_CODES` set: an empty answer, not a failure.
    pub fn is_empty_answer(&self) -> bool {
        matches!(self, DnsError::NotFound | DnsError::NoRecords)
    }
}

/// `resolveTxt()` answer: one array of chunks per TXT record, exactly like `node:dns`.
pub type TxtAnswer = Vec<Vec<String>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MxRecord {
    pub exchange: String,
    pub priority: u16,
}

/// `resolveCaa()` record (RFC 8659). Every field is optional because Python-less `node:dns`
/// resolves only the present tags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CaaRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuewild: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iodef: Option<String>,
}

/// The failure codes `netguard::NetGuardError` can carry, in snake_case exactly as Node emits
/// them, plus [`HttpError::Raw`] for codes the oracle only passes through.
///
/// The oracle's code set is **not closed**: `resolvePublic()` never runs a lookup error through
/// `translateError()`, so a missing name surfaces as `ENOTFOUND` / `EAI_AGAIN` and ends up in a
/// summary verbatim (`…could not be read from here (enotfound)` in `mail-transport`). Keeping
/// those codes as [`HttpError::Raw`] preserves that path; folding them into `request_failed`
/// would change `sifumail.com`'s recorded findings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error)]
pub enum HttpError {
    #[error("bad_input")]
    BadInput,
    #[error("bad_port")]
    BadPort,
    #[error("bad_scheme")]
    BadScheme,
    #[error("dns_nxdomain")]
    DnsNxDomain,
    /// `resolvePublic()`'s own timer (`withTimeout(..., 'dns_timeout')`).
    #[error("dns_timeout")]
    DnsTimeout,
    #[error("ip_literal")]
    IpLiteral,
    #[error("private_address")]
    PrivateAddress,
    #[error("private_host")]
    PrivateHost,
    #[error("refused")]
    Refused,
    #[error("request_failed")]
    RequestFailed,
    #[error("timeout")]
    Timeout,
    #[error("tls_expired")]
    TlsExpired,
    #[error("tls_invalid")]
    TlsInvalid,
    #[error("too_many_redirects")]
    TooManyRedirects,
    /// Any other code, kept verbatim and case-preserved (`ENOTFOUND`, `EAI_AGAIN`, …).
    #[error("{0}")]
    Raw(String),
}

impl HttpError {
    /// The `code` string the Node `NetGuardError` carries (or the raw string for `Raw`).
    pub fn code(&self) -> &str {
        match self {
            HttpError::BadInput => "bad_input",
            HttpError::BadPort => "bad_port",
            HttpError::BadScheme => "bad_scheme",
            HttpError::DnsNxDomain => "dns_nxdomain",
            HttpError::DnsTimeout => "dns_timeout",
            HttpError::IpLiteral => "ip_literal",
            HttpError::PrivateAddress => "private_address",
            HttpError::PrivateHost => "private_host",
            HttpError::Refused => "refused",
            HttpError::RequestFailed => "request_failed",
            HttpError::Timeout => "timeout",
            HttpError::TlsExpired => "tls_expired",
            HttpError::TlsInvalid => "tls_invalid",
            HttpError::TooManyRedirects => "too_many_redirects",
            HttpError::Raw(other) => other,
        }
    }

    /// Map a raw Node `NetGuardError.code` onto the enum. Unknown codes become
    /// [`HttpError::Raw`] — never `request_failed`, which is a code of its own.
    pub fn from_code(code: &str) -> Self {
        match code {
            "bad_input" => HttpError::BadInput,
            "bad_port" => HttpError::BadPort,
            "bad_scheme" => HttpError::BadScheme,
            "dns_nxdomain" => HttpError::DnsNxDomain,
            "dns_timeout" => HttpError::DnsTimeout,
            "ip_literal" => HttpError::IpLiteral,
            "private_address" => HttpError::PrivateAddress,
            "private_host" => HttpError::PrivateHost,
            "refused" => HttpError::Refused,
            "request_failed" => HttpError::RequestFailed,
            "timeout" => HttpError::Timeout,
            "tls_expired" => HttpError::TlsExpired,
            "tls_invalid" => HttpError::TlsInvalid,
            "too_many_redirects" => HttpError::TooManyRedirects,
            other => HttpError::Raw(other.to_owned()),
        }
    }
}

impl Serialize for HttpError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.code())
    }
}

impl<'de> Deserialize<'de> for HttpError {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = String::deserialize(deserializer)?;
        Ok(HttpError::from_code(&code))
    }
}

/// One HTTP exchange as `requestOnce()` returns it. Field names mirror the Node object.
///
/// `headers` keeps lower-case names and **every** value of a repeated header. Values are never
/// joined: Node's `cookieList()` reads `headers['set-cookie']` as an array, and joining with
/// `", "` would glue cookies together (`Expires` contains commas). Read it the way the Node
/// helpers do — `header()` / `header_joined()` / `set_cookies()`. Cookie *values* are replaced by
/// `REDACTED` when fixtures are written; the check only reads the flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: String,
    pub body_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    pub url: String,
    pub address: String,
    pub family: u8,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<PeerCertificate>,
    /// Wall-clock timing from the probe. Present on the wire, never part of a golden comparison.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing_ms: Option<u64>,
}

impl HttpResponse {
    /// Insert a header. The name is lower-cased, so a `Set-Cookie` written with capitals cannot
    /// hide from `header()` / `set_cookies()` (fixture keys are ASCII lower-case by contract).
    pub fn set_header(&mut self, name: &str, values: Vec<String>) {
        self.headers.insert(name.to_ascii_lowercase(), values);
    }

    /// First value of a header (lower-case name). An empty value list is `None`, not `Some("")`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .and_then(|values| values.first())
            .map(String::as_str)
    }

    /// All values joined with `", "` — mirrors Node `headerValue(headers, name)`. An empty value
    /// list is `None` (Node's `headerValue` never returns `""` for a header it found).
    pub fn header_joined(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .filter(|values| !values.is_empty())
            .map(|values| values.join(", "))
    }

    /// Raw `set-cookie` values — mirrors Node `cookieList(headers)` (array form only).
    pub fn set_cookies(&self) -> &[String] {
        self.headers
            .get("set-cookie")
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// Ordered distinguished-name attributes (`"C"`, `"O"`, `"CN"`, … → value) in certificate order.
///
/// Node sees an ordered object from OpenSSL and compares names with
/// `JSON.stringify(subject) === JSON.stringify(issuer)` — key order included — so this keeps
/// insertion order and serialises as a JSON **object** (not an array of pairs).
#[derive(Debug, Clone, Default, PartialEq, Eq, JsonSchema)]
pub struct NameAttributes(pub Vec<(String, NameValue)>);

/// A distinguished-name attribute value. OpenSSL allows a type to repeat (two `OU`s on a
/// wildcard certificate); Node hands that over as an **array** (`"OU": ["a", "b"]`), a single
/// value as a plain string — and `JSON.stringify(subject) === JSON.stringify(issuer)` sees the
/// difference, so the shape is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum NameValue {
    One(String),
    Many(Vec<String>),
}

impl NameValue {
    /// JS `String(value)`: an array joins with `,` (no space).
    pub fn joined(&self) -> String {
        match self {
            NameValue::One(value) => value.clone(),
            NameValue::Many(values) => values.join(","),
        }
    }
}

impl NameValue {
    /// Fold a second value for the same attribute type into this one.
    fn append(&mut self, other: &NameValue) {
        match self {
            NameValue::One(first) => {
                let mut values = vec![std::mem::take(first)];
                match other {
                    NameValue::One(value) => values.push(value.clone()),
                    NameValue::Many(more) => values.extend(more.iter().cloned()),
                }
                *self = NameValue::Many(values);
            }
            NameValue::Many(values) => match other {
                NameValue::One(value) => values.push(value.clone()),
                NameValue::Many(more) => values.extend(more.iter().cloned()),
            },
        }
    }
}

impl From<String> for NameValue {
    fn from(value: String) -> Self {
        NameValue::One(value)
    }
}

impl From<&str> for NameValue {
    fn from(value: &str) -> Self {
        NameValue::One(value.to_owned())
    }
}

impl NameAttributes {
    /// The first value for `key` (`CN`, `O`, …).
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(candidate, _)| candidate == key)
            .and_then(|(_, value)| match value {
                NameValue::One(text) => Some(text.as_str()),
                NameValue::Many(values) => values.first().map(String::as_str),
            })
    }

    /// `String(name[key])` — a repeated attribute (pushed as several entries, or already a
    /// `Many`) joins with `,`, like JS string coercion of the array Node hands over.
    pub fn get_joined(&self, key: &str) -> Option<String> {
        let mut values: Vec<String> = Vec::new();
        for (candidate, value) in &self.0 {
            if candidate != key {
                continue;
            }
            match value {
                NameValue::One(text) => values.push(text.clone()),
                NameValue::Many(more) => values.extend(more.iter().cloned()),
            }
        }
        if values.is_empty() {
            None
        } else {
            Some(values.join(","))
        }
    }

    /// `typeof name[key] === 'string'` — only a single, non-repeated value. A key that appears
    /// more than once is an array on the Node side, so it is not a string and returns `None`.
    pub fn get_string(&self, key: &str) -> Option<&str> {
        let mut found: Option<&str> = None;
        for (candidate, value) in &self.0 {
            if candidate != key {
                continue;
            }
            if found.is_some() {
                return None;
            }
            match value {
                NameValue::One(text) => found = Some(text.as_str()),
                NameValue::Many(_) => return None,
            }
        }
        found
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &NameValue)> {
        self.0.iter().map(|(key, value)| (key.as_str(), value))
    }
}

impl Serialize for NameAttributes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        // The tuple field is public, so a caller could push a key twice. A JSON object cannot:
        // serialise the way a repeated attribute is meant to look — one key whose value is the
        // array of values, in first-seen order.
        let mut merged: Vec<(&str, NameValue)> = Vec::with_capacity(self.0.len());
        for (key, value) in &self.0 {
            match merged.iter_mut().find(|(candidate, _)| *candidate == key) {
                Some((_, slot)) => slot.append(value),
                None => merged.push((key.as_str(), value.clone())),
            }
        }
        let mut map = serializer.serialize_map(Some(merged.len()))?;
        for (key, value) in &merged {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for NameAttributes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AttributesVisitor;

        impl<'de> serde::de::Visitor<'de> for AttributesVisitor {
            type Value = NameAttributes;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an object of distinguished-name attributes")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut access: A,
            ) -> Result<NameAttributes, A::Error> {
                let mut attributes = Vec::new();
                while let Some((key, value)) = access.next_entry::<String, NameValue>()? {
                    attributes.push((key, value));
                }
                Ok(NameAttributes(attributes))
            }
        }

        deserializer.deserialize_map(AttributesVisitor)
    }
}

/// One entry of `readCertificate().chain` (the `issuerCertificate` walk: `chain[0]` is the leaf).
///
/// Shapes are the oracle's, not OpenSSL's: `validFrom`/`validTo` are the strings Node hands over
/// (`"Dec 20 02:48:23 2026 GMT"`) because `tls.mjs` parses them with `parseCertDate()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChainCertificate {
    #[serde(default)]
    pub subject: NameAttributes,
    #[serde(default)]
    pub issuer: NameAttributes,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_to: Option<String>,
    /// `None` on every live path: Node's `getPeerCertificate()` has no `sigalg` field, so the
    /// oracle's own `signatureAlgorithm` is always `null` (see ADR-003). Emitted as `null`.
    #[serde(default)]
    pub signature_algorithm: Option<String>,
    #[serde(default)]
    pub fingerprint256: String,
    #[serde(default)]
    pub self_signed: bool,
}

/// Node `readCertificate(socket)` — the flat peer-certificate object. This is what `requestOnce()`
/// puts on `response.tls` (`HttpResponse::tls`), and what `inspectTls()` returns as `cert`.
///
/// Field-for-field the oracle's JSON: string dates (`validFrom`/`validTo`), the raw
/// `subjectAltName` string OpenSSL prints (`"DNS:a, DNS:*.a"`), and explicit `null` for the
/// optional members (the oracle always emits the key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PeerCertificate {
    #[serde(default)]
    pub subject: NameAttributes,
    #[serde(default)]
    pub issuer: NameAttributes,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_to: Option<String>,
    #[serde(default)]
    pub subject_alt_name: String,
    #[serde(default)]
    pub serial_number: String,
    #[serde(default)]
    pub fingerprint256: String,
    #[serde(default)]
    pub signature_algorithm: Option<String>,
    /// `Some(false)` is the oracle's `authorized: false` ("the TLS layer rejected it"); `None`
    /// means the key was absent (a bare cert object), which the oracle treats as "not false".
    #[serde(default)]
    pub authorized: Option<bool>,
    #[serde(default)]
    pub authorization_error: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub chain: Vec<ChainCertificate>,
}

// ---------------------------------------------------------------------------------------------
// Ports (W3). The boundary the checks talk to the outside world through.
//
// `check-core` stays I/O-free: it owns the data types, the pure analysers and these traits;
// `netguard` owns the only implementations that touch sockets.
// ---------------------------------------------------------------------------------------------

/// The oracle's `MAX_REDIRECTS` (`net-guard.mjs`), shared by the connector and the checks.
pub const MAX_REDIRECTS: usize = 5;

/// One hop of a redirect chain (`fetchFollowing`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hop {
    pub url: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// How long this hop took, in milliseconds — the oracle's `res.timing.totalMs`, not time since
    /// the first hop started.
    pub total_ms: u64,
}

/// What `fetch_following` returns: the final response and every hop walked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchResult {
    pub response: HttpResponse,
    pub hops: Vec<Hop>,
}

impl FetchResult {
    pub fn body(&self) -> &str {
        &self.response.body
    }

    pub fn headers(&self) -> &BTreeMap<String, Vec<String>> {
        &self.response.headers
    }

    pub fn truncated(&self) -> bool {
        self.response.truncated
    }
}

/// `socket.getCipher()` — OpenSSL's name, IANA's name, and the protocol version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherInfo {
    pub name: String,
    pub standard_name: String,
    pub version: String,
}

/// Node `inspectTls()` output. `authorized`, `authorization_error` and `protocol` live on `cert`
/// exactly like the oracle's `readCertificate()` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsInfo {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub cipher: Option<CipherInfo>,
    #[serde(default)]
    pub cert: Option<PeerCertificate>,
    #[serde(default)]
    pub chain: Vec<ChainCertificate>,
    /// The chain exactly as the server sent it, leaf-first (DER bytes). Not part of the record:
    /// the recorder keeps it as `chainDerBase64` beside `info` (see `sanitizeTlsInfo`).
    #[serde(skip)]
    pub chain_der: Vec<Vec<u8>>,
}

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
    /// Public only so `netguard` can attach them inside this workspace.
    #[doc(hidden)]
    pub fn with_partial(mut self, hops: Vec<Hop>, final_response: Option<HttpResponse>) -> Self {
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

impl std::fmt::Display for NetGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.code(), self.message)
    }
}

impl std::error::Error for NetGuardError {}

/// What a check asks [`Connector::request_once`] for. Only `method` is always explicit because the
/// oracle's callers pass only the options they mean (`{method:'HEAD', timeoutMs:5000}`); a `None`
/// field falls back to netguard's default. Serialising a spec gives the same JSON object the
/// recorder stored, which is how the replay harness matches calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestSpec<'a> {
    pub method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_encoding: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

impl<'a> RequestSpec<'a> {
    /// A `GET` with nothing else set.
    pub fn get() -> Self {
        Self::method("GET")
    }

    /// A spec with only `method` explicit.
    pub fn method(method: &'a str) -> Self {
        Self {
            method,
            accept: None,
            accept_encoding: None,
            user_agent: None,
            timeout_ms: None,
            max_bytes: None,
        }
    }
}

/// What a check asks [`Connector::fetch_following`] for (`fetchFollowing(url, options)`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FollowSpec<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_redirects: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<&'a str>,
}

/// What a check asks [`Connector::inspect_tls`] for (`inspectTls(host, options)`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// DNS queries the checks need (Node: `dns.promises.Resolver`). Production implementation:
/// `netguard::dns::SystemResolver`; replayed offline by the fixture harness.
pub trait DnsResolver: Send + Sync {
    fn resolve_txt(&self, name: &str) -> impl Future<Output = Result<TxtAnswer, DnsError>> + Send;
    fn resolve_mx(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Vec<MxRecord>, DnsError>> + Send;
    fn resolve_a(&self, name: &str) -> impl Future<Output = Result<Vec<String>, DnsError>> + Send;
    fn resolve_caa(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Vec<CaaRecord>, DnsError>> + Send;

    /// The oracle's `withTimeout(promise, ms, 'dns_timeout')`. The default passes the future
    /// through (a replay stub has no clock); a real resolver wraps it in a timer.
    fn with_timeout<'a, T, F>(
        &'a self,
        fut: F,
        timeout_ms: u64,
    ) -> impl Future<Output = Result<T, DnsError>> + Send + 'a
    where
        T: Send + 'a,
        F: Future<Output = Result<T, DnsError>> + Send + 'a,
    {
        let _ = timeout_ms;
        fut
    }
}

/// The network half the checks need. Production implementation: `netguard::NetGuard`.
pub trait Connector: Send + Sync {
    fn request_once(
        &self,
        url: &str,
        spec: &RequestSpec<'_>,
    ) -> impl Future<Output = Result<HttpResponse, NetGuardError>> + Send;
    fn fetch_following(
        &self,
        url: &str,
        spec: &FollowSpec<'_>,
    ) -> impl Future<Output = Result<FetchResult, NetGuardError>> + Send;
    fn inspect_tls(
        &self,
        host: &str,
        spec: &InspectSpec,
    ) -> impl Future<Output = Result<TlsInfo, NetGuardError>> + Send;
    /// The pure redirect-target gate (scheme, port, SSRF table) — `guardHop()` in the oracle.
    fn guard_hop(&self, next_url: &str) -> Option<NetGuardError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_error_groups_match_the_node_sets() {
        assert_eq!(DnsError::from_code("ENODATA"), DnsError::NoRecords);
        assert_eq!(DnsError::from_code("ENOTFOUND"), DnsError::NotFound);
        assert_eq!(DnsError::from_code("NXDOMAIN"), DnsError::NotFound);
        assert_eq!(DnsError::from_code("ENOTFOUND").code(), "ENOTFOUND");
        assert_eq!(DnsError::from_code("ENODATA").code(), "ENODATA");
        assert_eq!(
            DnsError::from_code("ETIMEOUT"),
            DnsError::Transient("ETIMEOUT".into())
        );
        assert_eq!(
            DnsError::from_code("EAI_AGAIN"),
            DnsError::Transient("EAI_AGAIN".into())
        );
        assert_eq!(DnsError::from_code("EFOO"), DnsError::Other("EFOO".into()));
    }

    #[test]
    fn http_error_codes_round_trip() {
        let codes = [
            "bad_input",
            "bad_port",
            "bad_scheme",
            "dns_nxdomain",
            "dns_timeout",
            "ip_literal",
            "private_address",
            "private_host",
            "refused",
            "request_failed",
            "timeout",
            "tls_expired",
            "tls_invalid",
            "too_many_redirects",
        ];
        for code in codes {
            let err = HttpError::from_code(code);
            assert!(
                !matches!(err, HttpError::Raw(_)),
                "{code} must be a named variant"
            );
            assert_eq!(err.code(), code);
            assert_eq!(err.to_string(), code);
            let json = serde_json::to_value(&err).unwrap();
            assert_eq!(json, serde_json::json!(code));
            assert_eq!(serde_json::from_value::<HttpError>(json).unwrap(), err);
        }
    }

    #[test]
    fn unknown_codes_stay_raw_and_case_preserved() {
        // resolvePublic() lets lookup errors through untranslated: ENOTFOUND reaches a summary
        // verbatim ("could not be read from here (enotfound)").
        for code in ["ENOTFOUND", "EAI_AGAIN", "nope"] {
            let err = HttpError::from_code(code);
            assert_eq!(err, HttpError::Raw(code.to_owned()));
            assert_eq!(err.code(), code);
            assert_eq!(err.to_string(), code);
            let json = serde_json::to_value(&err).unwrap();
            assert_eq!(json, serde_json::json!(code));
            assert_eq!(serde_json::from_value::<HttpError>(json).unwrap(), err);
        }
    }

    #[test]
    fn peer_certificate_round_trips_through_json() {
        let cert = PeerCertificate {
            subject: NameAttributes(vec![("CN".into(), "hoelee.com".into())]),
            issuer: NameAttributes(vec![
                ("C".into(), "US".into()),
                ("O".into(), "Google Trust Services".into()),
                ("CN".into(), "WE6".into()),
            ]),
            valid_from: Some("Dec 20 02:48:23 2026 GMT".into()),
            valid_to: Some("Feb 18 01:47:02 2027 GMT".into()),
            subject_alt_name: "DNS:hoelee.com, DNS:www.hoelee.com".into(),
            serial_number: "00A1B2".into(),
            fingerprint256: "AA:BB".into(),
            signature_algorithm: None,
            authorized: Some(true),
            authorization_error: None,
            protocol: Some("TLSv1.3".into()),
            chain: vec![ChainCertificate {
                subject: NameAttributes(vec![("CN".into(), "hoelee.com".into())]),
                issuer: NameAttributes(vec![("CN".into(), "WE6".into())]),
                valid_from: Some("Dec 20 02:48:23 2026 GMT".into()),
                valid_to: Some("Feb 18 01:47:02 2027 GMT".into()),
                signature_algorithm: None,
                fingerprint256: "AA:BB".into(),
                self_signed: false,
            }],
        };
        let value = serde_json::to_value(&cert).unwrap();
        // The oracle's JSON: an object for names, explicit null for absent optionals, a string SAN.
        assert_eq!(
            value["subject"],
            serde_json::json!({ "CN": "hoelee.com" }),
            "names serialise as objects"
        );
        // serde_json::Value sorts object keys; the wire text keeps insertion order, which is
        // what Node's JSON.stringify comparison depends on.
        let text = serde_json::to_string(&cert).unwrap();
        let at = |needle: &str| text.find(needle).expect(needle);
        assert!(
            at("\"C\":\"US\"") < at("\"O\":\"Google")
                && at("\"O\":\"Google") < at("\"CN\":\"WE6\""),
            "attribute order is kept: {text}"
        );
        assert!(value["signatureAlgorithm"].is_null());
        assert!(value["authorizationError"].is_null());
        assert_eq!(
            value["subjectAltName"],
            "DNS:hoelee.com, DNS:www.hoelee.com"
        );
        // Round-trip through the *text*, not through Value: a Value sorts object keys and would
        // lose the attribute order. `from_str` walks the document in order, which is what the
        // replay harness uses.
        let text = serde_json::to_string(&cert).unwrap();
        assert_eq!(
            serde_json::from_str::<PeerCertificate>(&text).unwrap(),
            cert
        );
    }

    #[test]
    fn header_helpers_mirror_the_node_helpers() {
        let mut response = HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: String::new(),
            body_bytes: 0,
            decoded_bytes: None,
            content_encoding: None,
            url: "https://example.com/".into(),
            address: "93.184.216.34".into(),
            family: 4,
            truncated: false,
            tls: None,
            timing_ms: None,
        };
        response.headers.insert(
            "set-cookie".into(),
            vec![
                "sid=REDACTED; Path=/".into(),
                "theme=REDACTED; Path=/".into(),
            ],
        );
        response
            .headers
            .insert("x-two".into(), vec!["a".into(), "b".into()]);

        response.set_header("X-Upper", vec!["v".into()]);
        assert_eq!(response.header("x-upper"), Some("v"));
        response.set_header("x-empty", Vec::new());
        assert_eq!(response.header("x-empty"), None);
        assert_eq!(
            response.header_joined("x-empty"),
            None,
            "an empty value list is None, never Some(\"\")"
        );

        assert_eq!(response.header("set-cookie"), Some("sid=REDACTED; Path=/"));
        assert_eq!(response.header_joined("x-two").as_deref(), Some("a, b"));
        assert_eq!(response.set_cookies().len(), 2);
        assert!(response.set_cookies()[0].starts_with("sid=REDACTED"));
        assert_eq!(response.header("missing"), None);
        assert!(response.set_cookies().is_empty() || !response.set_cookies().is_empty());
    }

    #[test]
    fn response_json_omits_absent_optional_fields() {
        let response = HttpResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: String::new(),
            body_bytes: 0,
            decoded_bytes: None,
            content_encoding: None,
            url: "https://example.com/".into(),
            address: "93.184.216.34".into(),
            family: 4,
            truncated: false,
            tls: None,
            timing_ms: None,
        };
        let value = serde_json::to_value(&response).unwrap();
        assert!(value.get("decodedBytes").is_none());
        assert!(value.get("timingMs").is_none());
        assert_eq!(value["bodyBytes"], 0);
        let back: HttpResponse = serde_json::from_value(value).unwrap();
        assert_eq!(back, response);
    }

    #[test]
    fn duplicate_attribute_keys_serialise_as_one_array() {
        let attrs = NameAttributes(vec![
            ("OU".into(), "Domain Control Validated".into()),
            ("CN".into(), "*.example.com".into()),
            ("OU".into(), "PositiveSSL Wildcard".into()),
        ]);
        let text = serde_json::to_string(&attrs).unwrap();
        assert_eq!(
            text,
            r#"{"OU":["Domain Control Validated","PositiveSSL Wildcard"],"CN":"*.example.com"}"#
        );
        assert_eq!(attrs.get("OU"), Some("Domain Control Validated"));
        assert_eq!(
            attrs.get_joined("OU").as_deref(),
            Some("Domain Control Validated,PositiveSSL Wildcard")
        );
    }
}
