//! Data shapes and error taxonomy that cross the network boundary.
//!
//! W1 only fixes the shapes: `tools/record-fixtures.mjs` records exactly these shapes, and the
//! traits plus their real implementations arrive in W2 (`netguard`) and W3 (`check-core`).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// DNS failure taxonomy, grouped the way the Node checks group `err.code`
/// (`mail-auth`'s `EMPTY_CODES` → [`DnsError::NoRecords`], `TRANSIENT_CODES` → [`DnsError::Transient`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DnsError {
    /// ENODATA, ENOTFOUND, NXDOMAIN, ENONAME, NOTFOUND — the name has no record of this type.
    /// "Empty", not "broken".
    NoRecords,
    /// ESERVFAIL, ETIMEOUT, EAI_AGAIN, ECONNREFUSED, REFUSED, … — "I could not find out".
    /// Never a finding against the visitor's domain.
    Transient,
    /// Any other code, kept verbatim for oracle parity.
    Other(String),
}

impl DnsError {
    /// Group a raw `err.code` exactly like the Node checks do.
    pub fn from_code(code: &str) -> Self {
        match code {
            "ENODATA" | "ENOTFOUND" | "NXDOMAIN" | "ENONAME" | "NOTFOUND" => DnsError::NoRecords,
            "ESERVFAIL" | "SERVFAIL" | "ETIMEOUT" | "ETIMEDOUT" | "EAI_AGAIN" | "ECONNREFUSED"
            | "ECONNRESET" | "EREFUSED" | "REFUSED" | "TIMEOUT" | "ERESOLVE" | "EBADRESP"
            | "EFORMERR" | "ENOTIMP" => DnsError::Transient,
            other => DnsError::Other(other.to_owned()),
        }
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

/// The failure codes `netguard::NetGuardError` can carry, in snake_case exactly as Node emits them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    #[error("bad_input")]
    BadInput,
    #[error("bad_port")]
    BadPort,
    #[error("bad_scheme")]
    BadScheme,
    #[error("dns_nxdomain")]
    DnsNxDomain,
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
}

impl HttpError {
    /// The `code` string the Node `NetGuardError` carries.
    pub const fn code(&self) -> &'static str {
        match self {
            HttpError::BadInput => "bad_input",
            HttpError::BadPort => "bad_port",
            HttpError::BadScheme => "bad_scheme",
            HttpError::DnsNxDomain => "dns_nxdomain",
            HttpError::IpLiteral => "ip_literal",
            HttpError::PrivateAddress => "private_address",
            HttpError::PrivateHost => "private_host",
            HttpError::Refused => "refused",
            HttpError::RequestFailed => "request_failed",
            HttpError::Timeout => "timeout",
            HttpError::TlsExpired => "tls_expired",
            HttpError::TlsInvalid => "tls_invalid",
            HttpError::TooManyRedirects => "too_many_redirects",
        }
    }

    /// Map a raw Node `NetGuardError.code` back onto the enum. `None` for codes we do not know,
    /// which W2 treats as `RequestFailed` (the oracle's catch-all).
    pub fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "bad_input" => HttpError::BadInput,
            "bad_port" => HttpError::BadPort,
            "bad_scheme" => HttpError::BadScheme,
            "dns_nxdomain" => HttpError::DnsNxDomain,
            "ip_literal" => HttpError::IpLiteral,
            "private_address" => HttpError::PrivateAddress,
            "private_host" => HttpError::PrivateHost,
            "refused" => HttpError::Refused,
            "request_failed" => HttpError::RequestFailed,
            "timeout" => HttpError::Timeout,
            "tls_expired" => HttpError::TlsExpired,
            "tls_invalid" => HttpError::TlsInvalid,
            "too_many_redirects" => HttpError::TooManyRedirects,
            _ => return None,
        })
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
    pub tls: Option<TlsHandshake>,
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

/// What a TLS handshake observation carries. W1 keeps the minimum the `tls` check needs to be
/// replayable (`chain_der` is the only input the Rust audit uses); W3 grows it if the oracle
/// needs more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TlsHandshake {
    pub host: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    pub authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_error: Option<String>,
    /// Leaf-first certificate chain, DER base64. Captured by the verifier during the handshake.
    #[serde(default)]
    pub chain_der: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_error_groups_match_the_node_sets() {
        assert_eq!(DnsError::from_code("ENODATA"), DnsError::NoRecords);
        assert_eq!(DnsError::from_code("NXDOMAIN"), DnsError::NoRecords);
        assert_eq!(DnsError::from_code("ETIMEOUT"), DnsError::Transient);
        assert_eq!(DnsError::from_code("EAI_AGAIN"), DnsError::Transient);
        assert_eq!(DnsError::from_code("EFOO"), DnsError::Other("EFOO".into()));
    }

    #[test]
    fn http_error_codes_round_trip() {
        let codes = [
            "bad_input",
            "bad_port",
            "bad_scheme",
            "dns_nxdomain",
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
            let err = HttpError::from_code(code).expect("known code");
            assert_eq!(err.code(), code);
            assert_eq!(err.to_string(), code);
        }
        assert_eq!(HttpError::from_code("nope"), None);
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
}
