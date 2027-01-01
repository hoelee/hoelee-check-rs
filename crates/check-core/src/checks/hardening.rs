//! hardening — four small questions about *how* a page is served, answered from one response.
//!
//! 1. compression — did the server compress the page, and roughly how much did that save?
//! 2. CAA         — does the domain publish a CAA record, and does it authorise the CA that issued
//!    the certificate on this very connection?
//! 3. cookies     — are the cookies set on this response marked HttpOnly / Secure / SameSite?
//! 4. banners     — does the server advertise its own software version?
//!
//! REQUEST BUDGET: at most TWO outbound HTTP requests, enforced in code by [`RequestBudget`].
//!   slot 1 — GET https://<host>/ with `Accept-Encoding: br, gzip`, body capped at 256 KB. The
//!            certificate is read off that same socket, so comparing CAA against the issuing CA
//!            costs no extra connection.
//!   slot 2 — spent only when the first answer is a redirect: one guarded follow so the headers
//!            audited are the ones a visitor actually receives.
//! CAA itself is a DNS query and costs nothing.
//!
//! SEVERITY RULING (do not drift):
//!   missing cookie flag on a session-looking cookie → warn
//!   missing cookie flag on anything else           → info
//!   CAA record does not authorise the issuing CA   → warn (never fail)
//!   no CAA record / no compression / version banner → info, never fail
//!   bot wall, 403, 429, timeout, SERVFAIL, NXDOMAIN → not-evaluated, no finding against the site
//! There is no fail level in this check by design.
//!
//! Port of the oracle's `src/checks/hardening.mjs`. `check_hardening()` does the network and DNS;
//! `analyse_hardening()` is pure over the gathered facts.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::model::{CheckOutput, Evidence, Finding, Level, State};
use crate::ports::{
    CaaRecord, Connector, DnsResolver, HttpError, NameAttributes, NetGuardError, RequestSpec,
};

pub const CHECK_ID: &str = "hardening";
pub const REQUEST_BUDGET: usize = 2;
pub const PAGE_MAX_BYTES: usize = 256 * 1024;
pub const PAGE_TIMEOUT_MS: u64 = 8_000;
pub const COMPRESSION_ACCEPT: &str = "br, gzip";
pub const PAGE_ACCEPT: &str = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5";
/// The oracle's `GUARD_HONOURS_COMPRESSION`: net-guard accepts `acceptEncoding` and answers with
/// the decoded body beside the wire size, so the compression question can be answered.
pub const GUARD_HONOURS_COMPRESSION: bool = true;

const CAA_MAX_NAMES: usize = 4;

const BLOCK_STATUSES: [u16; 4] = [401, 403, 429, 503];
const CHALLENGE_MARKERS: [&str; 8] = [
    "cf-browser-verification",
    "just a moment",
    "attention required",
    "challenge-platform",
    "checking your browser",
    "_cf_chl_opt",
    "enable javascript and cookies to continue",
    "captcha",
];

/// Two-part public suffixes that matter for the sites this tool is aimed at. Only used to decide
/// where the CAA walk stops.
const TWO_PART_SUFFIXES: [&str; 22] = [
    "com.my", "net.my", "org.my", "gov.my", "edu.my", "mil.my", "co.uk", "org.uk", "me.uk",
    "co.id", "com.sg", "com.bn", "com.ph", "com.vn", "com.hk", "com.tw", "com.au", "net.au",
    "co.nz", "co.th", "co.jp", "com.cn",
];

/// Curated CA aliases: CAA `issue` domain → other names that appear in that CA's issuer fields.
const CA_ALIASES: [(&str, &[&str]); 10] = [
    ("letsencrypt.org", &["letsencrypt", "isrg"]),
    (
        "sectigo.com",
        &["sectigo", "comodo", "usertrust", "zerossl"],
    ),
    ("zerossl.com", &["zerossl", "sectigo"]),
    (
        "digicert.com",
        &["digicert", "thawte", "geotrust", "rapidssl"],
    ),
    ("globalsign.com", &["globalsign", "alphassl"]),
    ("pki.goog", &["googletrustservices", "google"]),
    ("amazon.com", &["amazon", "awstrust"]),
    ("amazontrust.com", &["amazon", "awstrust"]),
    ("godaddy.com", &["godaddy", "starcert"]),
    ("ssl.com", &["sslcom"]),
];

type Headers = BTreeMap<String, Vec<String>>;

/// `headerValue(headers, name)`: exact key first, then a case-insensitive scan; array values join
/// with `", "`. (Our headers map is lower-case by contract, so the two agree.)
fn header_value(headers: &Headers, name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let values = headers
        .get(name)
        .or_else(|| headers.get(lower.as_str()))
        .or_else(|| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, values)| values)
        })?;
    Some(values.join(", "))
}

fn numeric_header(headers: &Headers, name: &str) -> Option<f64> {
    let raw = header_value(headers, name)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        // JS `Number('')` is 0, which is finite and >= 0.
        return Some(0.0);
    }
    match trimmed.parse::<f64>() {
        Ok(parsed) if parsed.is_finite() && parsed >= 0.0 => Some(parsed),
        _ => None,
    }
}

fn cookie_list(headers: &Headers) -> Vec<String> {
    match headers
        .get("set-cookie")
        .or_else(|| headers.get("Set-Cookie"))
    {
        Some(values) => values.clone(),
        None => Vec::new(),
    }
}

fn js_round_to_fixed(value: f64, digits: i32) -> f64 {
    let factor = 10f64.powi(digits);
    let scaled = value * factor;
    let rounded = if scaled >= 0.0 {
        (scaled + 0.5).floor()
    } else {
        (scaled - 0.5).ceil()
    };
    rounded / factor
}

/// `formatBytes(value)` — bytes, then `toFixed(1)` KB, then MB; negative / non-finite is
/// `"unknown size"`.
pub fn format_bytes(value: f64) -> String {
    if !value.is_finite() || value < 0.0 {
        return "unknown size".to_owned();
    }
    if value < 1024.0 {
        return format!("{} bytes", value.round() as i64);
    }
    if value < 1024.0 * 1024.0 {
        return format!("{:.1} KB", js_round_to_fixed(value / 1024.0, 1));
    }
    format!("{:.1} MB", js_round_to_fixed(value / (1024.0 * 1024.0), 1))
}

// ---------------------------------------------------------------------------------------------
// request budget — the cap lives in code, not in a comment
// ---------------------------------------------------------------------------------------------

/// `createRequestBudget()` — `spend()` fails with code `budget_exhausted` past the limit.
pub struct RequestBudget {
    pub limit: usize,
    pub used: usize,
}

impl RequestBudget {
    pub fn new(limit: usize) -> Self {
        RequestBudget { limit, used: 0 }
    }

    pub fn spend(&mut self, label: &str) -> Result<usize, NetGuardError> {
        if self.used >= self.limit {
            return Err(NetGuardError::new(
                HttpError::Raw("budget_exhausted".to_owned()),
                format!(
                    "The {label} would be request {} of a {}-request budget.",
                    self.used + 1,
                    self.limit
                ),
            ));
        }
        self.used += 1;
        Ok(self.used)
    }
}

// ---------------------------------------------------------------------------------------------
// question 1 — compression
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompressionFacts {
    #[serde(default)]
    pub content_encoding: Option<String>,
    #[serde(default)]
    pub content_length: Option<f64>,
    #[serde(default)]
    pub received_bytes: Option<f64>,
    #[serde(default)]
    pub decoded_bytes: Option<f64>,
    #[serde(default)]
    pub requested_encoding: Option<String>,
    #[serde(default)]
    pub honoured: Option<bool>,
    #[serde(default)]
    pub vary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Compression {
    pub encoding: Option<String>,
    pub honoured: bool,
    pub requested: Option<String>,
    pub vary: Option<String>,
    pub transferred_bytes: Option<i64>,
    pub plain_bytes: Option<i64>,
    pub measured: bool,
    pub saved_bytes: Option<i64>,
    pub saving_percent: Option<i64>,
}

fn normalise_encoding(value: Option<&str>) -> Option<String> {
    let value = value?;
    let first = value
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if first.is_empty() || first == "identity" {
        return None;
    }
    Some(first)
}

/// Pure: decide what can honestly be said about compression.
pub fn analyse_compression(facts: &CompressionFacts) -> Compression {
    let encoding = normalise_encoding(facts.content_encoding.as_deref());
    let transferred = match facts.content_length {
        Some(length) if length.is_finite() && length > 0.0 => Some(length as i64),
        _ => match facts.received_bytes {
            Some(received) if received.is_finite() && received > 0.0 => Some(received as i64),
            _ => None,
        },
    };
    let plain = match facts.decoded_bytes {
        Some(decoded) if decoded.is_finite() && decoded > 0.0 => Some(decoded as i64),
        _ => None,
    };
    let measured = encoding.is_some() && transferred.is_some() && plain.is_some();

    let mut out = Compression {
        encoding,
        honoured: facts.honoured == Some(true),
        requested: facts.requested_encoding.clone(),
        vary: facts.vary.clone(),
        transferred_bytes: transferred,
        plain_bytes: plain,
        measured,
        saved_bytes: None,
        saving_percent: None,
    };
    if measured && let (Some(transferred), Some(plain)) = (transferred, plain) {
        out.saved_bytes = Some(plain - transferred);
        out.saving_percent =
            Some(((1.0 - transferred as f64 / plain as f64) * 100.0).round() as i64);
    }
    out
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Part {
    pub findings: Vec<Finding>,
    pub evidence: Vec<Evidence>,
    pub clause: String,
}

fn compression_findings(compression: &Compression) -> Part {
    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();
    let clause: String;

    if let Some(encoding) = compression.encoding.as_deref() {
        let saved = compression.saved_bytes.unwrap_or(0);
        if compression.measured && saved > 0 {
            let transferred = format_bytes(compression.transferred_bytes.unwrap_or(0) as f64);
            let plain = format_bytes(compression.plain_bytes.unwrap_or(0) as f64);
            let percent = compression.saving_percent.unwrap_or(0);
            findings.push(Finding::new(
                Level::Ok,
                "hardening_compression_on",
                format!(
                    "The page arrives {encoding}-compressed: {transferred} on the wire instead of {plain}, about {percent}% smaller."
                ),
            ));
            evidence.push(Evidence::new(
                "compression",
                format!(
                    "{encoding} — {transferred} on the wire instead of {plain} (about {percent}% smaller)"
                ),
            ));
            clause = "the page arrives compressed".to_owned();
        } else if compression.measured {
            let transferred = format_bytes(compression.transferred_bytes.unwrap_or(0) as f64);
            let plain = format_bytes(compression.plain_bytes.unwrap_or(0) as f64);
            findings.push(Finding::new(
                Level::Info,
                "hardening_compression_no_gain",
                format!(
                    "The page is {encoding}-compressed, but at {plain} it came out at {transferred} — on a page this small the compression saved nothing. Not a fault."
                ),
            ));
            evidence.push(Evidence::new(
                "compression",
                format!("{encoding} — no saving at this size ({transferred} vs {plain})"),
            ));
            clause = "compression is on but saved nothing on a page this small".to_owned();
        } else {
            let size = match compression.transferred_bytes {
                None => String::new(),
                Some(bytes) => format!(" ({} on the wire)", format_bytes(bytes as f64)),
            };
            findings.push(Finding::new(
                Level::Ok,
                "hardening_compression_on_unmeasured",
                format!(
                    "The server sent the page {encoding}-compressed{size}, so it travels smaller than the plain HTML would; the exact saving was not measured."
                ),
            ));
            evidence.push(Evidence::new(
                "compression",
                format!("{encoding} — saving not measured"),
            ));
            clause = "the page arrives compressed".to_owned();
        }
    } else if compression.honoured {
        findings.push(
            Finding::new(
                Level::Info,
                "hardening_compression_off",
                "The page was served uncompressed even though the request asked for it, so every visitor downloads the full HTML. Not a fault — a missed saving.",
            )
            .with_fix("Turn on gzip or brotli for text/html at the server or CDN."),
        );
        evidence.push(Evidence::new("compression", "none in this response"));
        clause = "the page arrives uncompressed".to_owned();
    } else if compression
        .vary
        .as_deref()
        .is_some_and(|vary| contains_ignore_case(vary, "accept-encoding"))
    {
        findings.push(Finding::new(
            Level::Info,
            "hardening_compression_available",
            "The server says its response varies by Accept-Encoding, so it can compress, but this probe asked for an uncompressed copy — the saving was not measured.",
        ));
        evidence.push(Evidence::new(
            "compression",
            "offered (Vary: Accept-Encoding) — not measured",
        ));
        clause = "compression is offered but was not measured".to_owned();
    } else {
        findings.push(Finding::new(
            Level::Info,
            "hardening_compression_not_measured",
            "Compression was not measured on this request, so no saving is claimed either way. Not a fault.",
        ));
        evidence.push(Evidence::new("compression", "not measured"));
        clause = "compression was not measured".to_owned();
    }
    Part {
        findings,
        evidence,
        clause,
    }
}

fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    let hay = haystack.to_ascii_lowercase();
    hay.contains(&needle.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------------------------
// question 2 — CAA
// ---------------------------------------------------------------------------------------------

/// One CAA source: an already-parsed record from the resolver, or a raw `0 issue "x"` string.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum CaaInput {
    Record(CaaRecord),
    Text(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NormalisedCaa {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuewild: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iodef: Option<String>,
}

impl NormalisedCaa {
    fn get(&self, key: &str) -> Option<&str> {
        match key {
            "issue" => self.issue.as_deref(),
            "issuewild" => self.issuewild.as_deref(),
            "iodef" => self.iodef.as_deref(),
            _ => None,
        }
    }

    fn is_empty(&self) -> bool {
        self.issue.is_none() && self.issuewild.is_none() && self.iodef.is_none()
    }
}

/// Parse a raw `0 issue "letsencrypt.org"` string; `None` when it is not a CAA tag line.
fn parse_caa_text(record: &str) -> Option<NormalisedCaa> {
    let bytes = record.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    let digits_start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index == digits_start {
        return None;
    }
    if index >= bytes.len() || !bytes[index].is_ascii_whitespace() {
        return None;
    }
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    let tag_start = index;
    while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
        index += 1;
    }
    let tag = record[tag_start..index].to_ascii_lowercase();
    if !matches!(tag.as_str(), "issue" | "issuewild" | "iodef") {
        return None;
    }
    if index >= bytes.len() || !bytes[index].is_ascii_whitespace() {
        return None;
    }
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    if bytes.get(index) == Some(&b'"') {
        index += 1;
    }
    let value_start = index;
    while index < bytes.len() && bytes[index] != b'"' {
        index += 1;
    }
    let value = record[value_start..index].trim().to_owned();
    if bytes.get(index) == Some(&b'"') {
        index += 1;
    }
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    if index != bytes.len() {
        return None;
    }
    let mut out = NormalisedCaa::default();
    match tag.as_str() {
        "issue" => out.issue = Some(value),
        "issuewild" => out.issuewild = Some(value),
        _ => out.iodef = Some(value),
    }
    Some(out)
}

/// Accept node's `{critical, issue, issuewild, iodef}` objects and raw `0 issue "x"` strings.
pub fn normalise_caa(records: &[CaaInput]) -> Vec<NormalisedCaa> {
    let mut out: Vec<NormalisedCaa> = Vec::new();
    for record in records {
        match record {
            CaaInput::Text(text) => {
                if let Some(parsed) = parse_caa_text(text) {
                    out.push(parsed);
                }
            }
            CaaInput::Record(record) => {
                let clean = NormalisedCaa {
                    issue: record.issue.as_ref().map(|value| value.trim().to_owned()),
                    issuewild: record
                        .issuewild
                        .as_ref()
                        .map(|value| value.trim().to_owned()),
                    iodef: record.iodef.as_ref().map(|value| value.trim().to_owned()),
                };
                if !clean.is_empty() {
                    out.push(clean);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaaIssueValue {
    pub key: String,
    pub tag: String,
    pub domain: Option<String>,
}

pub fn caa_issue_values(records: &[NormalisedCaa]) -> Vec<CaaIssueValue> {
    let mut out: Vec<CaaIssueValue> = Vec::new();
    for record in records {
        for key in ["issue", "issuewild"] {
            let Some(raw) = record.get(key) else {
                continue;
            };
            let raw = raw.trim();
            // `issue ";"` is the RFC 8659 way of saying "no CA at all".
            let tag = if raw == ";" {
                ";".to_owned()
            } else {
                raw.split(';').next().unwrap_or("").trim().to_owned()
            };
            if tag.is_empty() {
                continue;
            }
            out.push(CaaIssueValue {
                key: key.to_owned(),
                domain: if tag == ";" {
                    None
                } else {
                    Some(tag.to_lowercase())
                },
                tag,
            });
        }
    }
    out
}

fn tokens(text: &str) -> String {
    text.to_ascii_lowercase()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect()
}

/// A string-valued DN attribute (`typeof issuer[key] === 'string'`); an array never counts.
fn issuer_string(issuer: Option<&NameAttributes>, key: &str) -> Option<String> {
    let issuer = issuer?;
    issuer.get_string(key).map(str::to_owned)
}

/// A CAA mismatch is only claimed when the certificate names a company. "R11", "G2" and "E6" are
/// profile identifiers.
fn issuer_names_itself(issuer: Option<&NameAttributes>) -> bool {
    if issuer.is_none() {
        return false;
    }
    let values: String = ["O", "OU", "CN"]
        .iter()
        .map(|key| issuer_string(issuer, key).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ");
    // /[A-Za-z]{5,}/
    let mut run = 0usize;
    for ch in values.chars() {
        if ch.is_ascii_alphabetic() {
            run += 1;
            if run >= 5 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn issuer_tokens(issuer: Option<&NameAttributes>) -> Vec<String> {
    if issuer.is_none() {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for key in ["O", "OU", "CN"] {
        if let Some(value) = issuer_string(issuer, key) {
            let token = tokens(&value);
            if token.len() >= 3 {
                out.push(token);
            }
        }
    }
    out
}

pub fn describe_issuer(issuer: Option<&NameAttributes>) -> Option<String> {
    let issuer = issuer?;
    let organisation = issuer_string(Some(issuer), "O");
    let common = issuer_string(Some(issuer), "CN");
    match (organisation, common) {
        (Some(org), Some(cn)) => Some(format!("{org} ({cn})")),
        (Some(org), None) => Some(org),
        (None, Some(cn)) => Some(cn),
        (None, None) => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaaPolicy {
    /// `match` | `mismatch` | `deny-all` | `no-caa` | `no-issuer`
    pub status: &'static str,
    pub allowed: Vec<String>,
    pub matched: Option<String>,
    pub issuer: Option<String>,
}

fn domain_matches(domain: &str, issuer_token_list: &[String]) -> bool {
    let labels: Vec<&str> = domain.split('.').filter(|label| label.len() >= 4).collect();
    let aliases: &[&str] = CA_ALIASES
        .iter()
        .find(|(candidate, _)| *candidate == domain)
        .map(|(_, aliases)| *aliases)
        .unwrap_or(&[]);
    let mut candidates: Vec<String> = labels.iter().map(|label| (*label).to_owned()).collect();
    candidates.extend(aliases.iter().map(|alias| (*alias).to_owned()));
    let squeezed = tokens(domain);
    for candidate in &candidates {
        for token in issuer_token_list {
            if token.contains(candidate.as_str()) || candidate.contains(token.as_str()) {
                return true;
            }
        }
    }
    squeezed.len() >= 4
        && issuer_token_list
            .iter()
            .any(|token| token.contains(&squeezed))
}

/// Does the published CAA policy authorise the CA named in the certificate's issuer field?
pub fn caa_authorises_issuer(records: &[CaaInput], issuer: Option<&NameAttributes>) -> CaaPolicy {
    let normalised = normalise_caa(records);
    let issuer_label = describe_issuer(issuer);
    let values = caa_issue_values(&normalised);
    let allowed: Vec<String> = values
        .iter()
        .filter_map(|value| value.domain.clone())
        .collect();

    if values.is_empty() {
        return CaaPolicy {
            status: "no-caa",
            allowed: Vec::new(),
            matched: None,
            issuer: issuer_label,
        };
    }
    if allowed.is_empty() {
        // Every issue tag is ";" — the record forbids all CAs.
        return CaaPolicy {
            status: "deny-all",
            allowed: Vec::new(),
            matched: None,
            issuer: issuer_label,
        };
    }
    let issuer_token_list = issuer_tokens(issuer);
    if issuer_token_list.is_empty() {
        return CaaPolicy {
            status: "no-issuer",
            allowed,
            matched: None,
            issuer: None,
        };
    }
    let matched = allowed
        .iter()
        .find(|domain| domain_matches(domain, &issuer_token_list))
        .cloned();
    if let Some(matched) = matched {
        return CaaPolicy {
            status: "match",
            allowed,
            matched: Some(matched),
            issuer: issuer_label,
        };
    }
    CaaPolicy {
        status: "mismatch",
        allowed,
        matched: None,
        issuer: issuer_label,
    }
}

#[derive(Debug, Clone, Default)]
pub struct CaaGathered {
    pub name: Option<String>,
    pub records: Vec<CaaInput>,
    pub queried: Vec<String>,
    pub error: Option<String>,
}

fn caa_findings(caa: Option<&CaaGathered>, certificate: Option<&NameAttributes>) -> Part {
    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();
    let empty = CaaGathered::default();
    let caa = caa.unwrap_or(&empty);
    let name = caa.name.clone();
    let records = normalise_caa(&caa.records);

    if let Some(error) = caa.error.as_deref() {
        findings.push(Finding::new(
            Level::Info,
            "hardening_caa_unavailable",
            "The CAA lookup could not be completed here, so the domain's CAA record was not read. Nothing is claimed about it.",
        ));
        evidence.push(Evidence::new("CAA", format!("not read ({error})")));
        return Part {
            findings,
            evidence,
            clause: "the CAA record could not be read".to_owned(),
        };
    }

    if records.is_empty() {
        findings.push(
            Finding::new(
                Level::Info,
                "hardening_caa_absent",
                "No CAA record is published for this domain, which means any certificate authority may issue for it — not a fault, just no lock on the door.",
            )
            .with_fix("Optional: add a CAA record naming the CA that issues your certificate."),
        );
        evidence.push(Evidence::new("CAA", "none published"));
        return Part {
            findings,
            evidence,
            clause: "no CAA record is published (not a fault)".to_owned(),
        };
    }

    let normalised_inputs: Vec<CaaInput> = records
        .iter()
        .map(|record| {
            CaaInput::Record(CaaRecord {
                critical: None,
                issue: record.issue.clone(),
                issuewild: record.issuewild.clone(),
                iodef: record.iodef.clone(),
            })
        })
        .collect();
    let policy = caa_authorises_issuer(&normalised_inputs, certificate);
    let record_text = records
        .iter()
        .flat_map(|record| {
            ["issue", "issuewild", "iodef"]
                .iter()
                .filter_map(|key| {
                    record
                        .get(key)
                        .filter(|value| !value.is_empty())
                        .map(|value| format!("{key} \"{value}\""))
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
        .join(", ");
    evidence.push(Evidence::new(
        "CAA",
        format!("{}: {record_text}", name.as_deref().unwrap_or("domain")),
    ));
    if let Some(issuer) = policy.issuer.as_deref() {
        evidence.push(Evidence::new("certificate issuer", issuer));
    }

    let clause = match policy.status {
        "deny-all" => {
            findings.push(
                Finding::new(
                    Level::Info,
                    "hardening_caa_deny_all",
                    "The CAA record currently authorises no certificate authority at all (`issue \";\"`), so the certificate being served was issued before that record was added. Nothing is broken today; a renewal needs an issue tag.",
                )
                .with_fix("Replace `issue \";\"` with the CA that should be allowed to renew the certificate."),
            );
            "the CAA record authorises no CA (renewal needs an issue tag)".to_owned()
        }
        "no-issuer" => {
            findings.push(Finding::new(
                Level::Info,
                "hardening_caa_not_compared",
                format!(
                    "The CAA record allows {}, but the certificate's issuer could not be read on this connection, so the two were not compared.",
                    policy.allowed.join(", ")
                ),
            ));
            format!(
                "the CAA record allows {} (not compared)",
                policy.allowed.join(", ")
            )
        }
        "match" => {
            findings.push(Finding::new(
                Level::Ok,
                "hardening_caa_authorises_issuer",
                format!(
                    "The CAA record allows {}, the same authority that issued the certificate being served.",
                    policy.matched.as_deref().unwrap_or("")
                ),
            ));
            "the CAA record names the CA that issued the certificate".to_owned()
        }
        _ if !issuer_names_itself(certificate) => {
            findings.push(Finding::new(
                Level::Info,
                "hardening_caa_not_compared",
                format!(
                    "The CAA record allows {}, but the certificate names its issuer only as {}, which is a profile rather than a company, so the two were not compared.",
                    policy.allowed.join(", "),
                    policy.issuer.as_deref().unwrap_or("a short designator")
                ),
            ));
            format!(
                "the CAA record allows {} (issuer not identifiable)",
                policy.allowed.join(", ")
            )
        }
        _ => {
            let issuer = policy
                .issuer
                .as_deref()
                .unwrap_or("a CA the record does not name");
            findings.push(
                Finding::new(
                    Level::Warn,
                    "hardening_caa_issuer_mismatch",
                    format!(
                        "The certificate on this site was issued by {issuer}, but the CAA record only allows {}. The current certificate keeps working; a renewal would be refused unless the record is updated.",
                        policy.allowed.join(", ")
                    ),
                )
                .with_fix(format!(
                    "Add {} to the CAA record, or change the certificate to one the record allows.",
                    policy.issuer.as_deref().unwrap_or("the issuing CA")
                )),
            );
            "the CAA record does not name the issuing CA".to_owned()
        }
    };

    Part {
        findings,
        evidence,
        clause,
    }
}

/// The names a CA would check, nearest first: the host, then each parent down to the apex.
pub fn caa_names(host: &str) -> Vec<String> {
    let lowered = host.to_ascii_lowercase();
    let lowered = lowered.strip_suffix('.').unwrap_or(&lowered);
    let labels: Vec<&str> = lowered
        .split('.')
        .filter(|label| !label.is_empty())
        .collect();
    if labels.len() < 2 {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    let last_two = labels[labels.len() - 2..].join(".");
    for index in 0..labels.len() {
        if out.len() >= CAA_MAX_NAMES {
            break;
        }
        out.push(labels[index..].join("."));
        let remaining = labels.len() - index;
        if remaining == 2 {
            break;
        }
        if remaining == 3 && TWO_PART_SUFFIXES.contains(&last_two.as_str()) {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// question 3 — cookies
// ---------------------------------------------------------------------------------------------

/// A JS number that remembers whether it was whole, so `3600` serialises as `3600`, not `3600.0`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum JsNumber {
    Int(i64),
    Float(f64),
}

impl JsNumber {
    fn from_f64(value: f64) -> Option<JsNumber> {
        if !value.is_finite() {
            return None;
        }
        if value.fract() == 0.0 && value.abs() < 9.0e15 {
            Some(JsNumber::Int(value as i64))
        } else {
            Some(JsNumber::Float(value))
        }
    }

    fn is_finite(&self) -> bool {
        match self {
            JsNumber::Int(_) => true,
            JsNumber::Float(value) => value.is_finite(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetCookie {
    pub name: String,
    pub value: String,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<String>,
    pub max_age: Option<JsNumber>,
    pub expires: Option<String>,
    pub domain: Option<String>,
}

pub fn parse_set_cookie(raw: &str) -> SetCookie {
    let mut parts = raw.split(';');
    let name_value = parts.next().unwrap_or("");
    let (name, value) = match name_value.find('=') {
        Some(equals) => (
            name_value[..equals].trim().to_owned(),
            name_value[equals + 1..].trim().to_owned(),
        ),
        None => (name_value.trim().to_owned(), String::new()),
    };
    let mut cookie = SetCookie {
        name,
        value,
        http_only: false,
        secure: false,
        same_site: None,
        max_age: None,
        expires: None,
        domain: None,
    };
    for attribute in parts {
        let (raw_key, val) = match attribute.find('=') {
            Some(equals) => (&attribute[..equals], attribute[equals + 1..].trim()),
            None => (attribute, ""),
        };
        let key = raw_key.trim().to_ascii_lowercase();
        match key.as_str() {
            "httponly" => cookie.http_only = true,
            "secure" => cookie.secure = true,
            "samesite" => {
                cookie.same_site = if val.is_empty() {
                    None
                } else {
                    Some(val.to_owned())
                };
            }
            "max-age" => {
                // JS `Number(val)`: NaN becomes null on the wire (no max-age to speak of).
                cookie.max_age = val.trim().parse::<f64>().ok().and_then(JsNumber::from_f64);
            }
            "expires" => cookie.expires = Some(val.to_owned()),
            "domain" => cookie.domain = Some(val.to_owned()),
            _ => {}
        }
    }
    cookie
}

const SESSION_NAME: [&str; 16] = [
    "sess",
    "sid",
    "auth",
    "login",
    "logged",
    "token",
    "csrf",
    "xsrf",
    "remember",
    "jwt",
    "phpsessid",
    "jsessionid",
    "asp.net",
    "connect.sid",
    "laravel",
    "wordpress_logged",
];
const TRACKING_NAME: [&str; 18] = [
    "_ga",
    "_g1",
    "_gid",
    "_gat",
    "_gcl",
    "_fbp",
    "_hjid",
    "_hj",
    "_clck",
    "_clsk",
    "_uetsid",
    "_uetvid",
    "__utm",
    "_pin_unauth",
    "_ttp",
    "_tt_enable_cookie",
    "ide",
    "nid",
];

fn is_tracking_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    TRACKING_NAME.iter().any(|prefix| lower.starts_with(prefix))
}

fn is_session_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SESSION_NAME.iter().any(|part| lower.contains(part))
}

/// A cookie that carries a login/session, or one with no expiry at all.
pub fn is_session_cookie(cookie: &SetCookie) -> bool {
    if cookie.name.is_empty() {
        return false;
    }
    if is_tracking_name(&cookie.name) {
        return false;
    }
    if is_session_name(&cookie.name) {
        return true;
    }
    let persistent = cookie.max_age.as_ref().is_some_and(JsNumber::is_finite)
        || cookie
            .expires
            .as_deref()
            .is_some_and(|expires| !expires.is_empty());
    !persistent
}

pub fn analyse_cookies(raw_cookies: &[String]) -> Part {
    let cookies: Vec<SetCookie> = raw_cookies
        .iter()
        .map(|raw| parse_set_cookie(raw))
        .filter(|cookie| !cookie.name.is_empty())
        .collect();
    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();

    if cookies.is_empty() {
        findings.push(Finding::new(
            Level::Info,
            "hardening_cookies_none",
            "This response set no cookies, so there was nothing to check here.",
        ));
        evidence.push(Evidence::new("cookies", "none set on this response"));
        return Part {
            findings,
            evidence,
            clause: "no cookies were set".to_owned(),
        };
    }

    let session: Vec<&SetCookie> = cookies
        .iter()
        .filter(|cookie| is_session_cookie(cookie))
        .collect();
    let weak: Vec<&SetCookie> = session
        .iter()
        .copied()
        .filter(|cookie| !cookie.http_only || !cookie.secure)
        .collect();

    for cookie in &weak {
        let mut missing: Vec<&str> = Vec::new();
        if !cookie.http_only {
            missing.push("HttpOnly");
        }
        if !cookie.secure {
            missing.push("Secure");
        }
        let mut why: Vec<&str> = Vec::new();
        if !cookie.http_only {
            why.push("any script running on the page can read it");
        }
        if !cookie.secure {
            why.push("it can travel over plain http");
        }
        findings.push(
            Finding::new(
                Level::Warn,
                "hardening_cookie_missing_flag",
                format!(
                    "The session cookie {} is set without {}, so {}.",
                    cookie.name,
                    missing.join(" and "),
                    why.join(" and ")
                ),
            )
            .with_fix(format!(
                "Add {} to the Set-Cookie header for {}.",
                missing.join("; "),
                cookie.name
            )),
        );
    }

    let weak_cosmetic: Vec<&SetCookie> = cookies
        .iter()
        .filter(|cookie| !is_session_cookie(cookie) && (!cookie.http_only || !cookie.secure))
        .collect();
    for cookie in weak_cosmetic {
        let mut missing: Vec<&str> = Vec::new();
        if !cookie.http_only {
            missing.push("HttpOnly");
        }
        if !cookie.secure {
            missing.push("Secure");
        }
        findings.push(
            Finding::new(
                Level::Info,
                "hardening_cookie_optional_flag",
                format!(
                    "The {} cookie is set without {} — normal for a cookie a script has to read, so nothing needs fixing.",
                    cookie.name,
                    missing.join(" and ")
                ),
            )
            .with_fix(format!(
                "Optional: add {} to {} if nothing on the page reads it.",
                missing.join("; "),
                cookie.name
            )),
        );
    }

    let no_same_site: Vec<&SetCookie> = session
        .iter()
        .copied()
        .filter(|cookie| cookie.same_site.is_none())
        .collect();
    if !no_same_site.is_empty() {
        findings.push(
            Finding::new(
                Level::Info,
                "hardening_cookie_no_samesite",
                format!(
                    "The session cookie {} has no SameSite setting, so the browser falls back to its own default (Lax in current Chrome, Firefox and Safari).",
                    no_same_site
                        .iter()
                        .map(|cookie| cookie.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .with_fix("Optional: state SameSite=Lax (or Strict) explicitly so every browser agrees."),
        );
    }

    if !session.is_empty() && weak.is_empty() {
        findings.push(Finding::new(
            Level::Ok,
            "hardening_cookies_flagged",
            format!(
                "Every session cookie on this response ({}) carries HttpOnly and Secure.",
                session
                    .iter()
                    .map(|cookie| cookie.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }

    evidence.push(Evidence::new(
        "cookies",
        cookies
            .iter()
            .map(|cookie| {
                let mut flags: Vec<String> = Vec::new();
                if cookie.http_only {
                    flags.push("HttpOnly".to_owned());
                }
                if cookie.secure {
                    flags.push("Secure".to_owned());
                }
                if let Some(same_site) = cookie.same_site.as_deref() {
                    flags.push(format!("SameSite={same_site}"));
                }
                format!(
                    "{} ({})",
                    cookie.name,
                    if flags.is_empty() {
                        "no flags".to_owned()
                    } else {
                        flags.join(", ")
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(", "),
    ));

    let clause = if !weak.is_empty() {
        format!(
            "the session cookie {} is missing a flag",
            weak.iter()
                .map(|cookie| cookie.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else if !session.is_empty() {
        "its session cookies carry HttpOnly and Secure".to_owned()
    } else {
        "its cookies are not session cookies".to_owned()
    };
    Part {
        findings,
        evidence,
        clause,
    }
}

// ---------------------------------------------------------------------------------------------
// question 4 — version banners
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Banner {
    pub header: String,
    pub value: String,
}

/// `\b([a-z][a-z0-9._+-]*)\/(\d+(?:\.\d+)+[a-z0-9._-]*)` — the first match in `server`.
fn server_version_match(server: &str) -> Option<String> {
    let bytes = server.as_bytes();
    let len = bytes.len();
    let mut index = 0usize;
    while index < len {
        let start_ok = bytes[index].is_ascii_alphabetic()
            && (index == 0
                || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_'));
        if !start_ok {
            index += 1;
            continue;
        }
        let name_start = index;
        let mut cursor = index + 1;
        while cursor < len
            && (bytes[cursor].is_ascii_alphanumeric()
                || matches!(bytes[cursor], b'.' | b'_' | b'+' | b'-'))
        {
            cursor += 1;
        }
        let name_end = cursor;
        if cursor < len && bytes[cursor] == b'/' {
            let mut digits_cursor = cursor + 1;
            let digits_start = digits_cursor;
            while digits_cursor < len && bytes[digits_cursor].is_ascii_digit() {
                digits_cursor += 1;
            }
            if digits_cursor > digits_start {
                // `(?:\.\d+)+` — at least one more dotted group.
                let mut group_cursor = digits_cursor;
                let mut groups = 0usize;
                while group_cursor < len
                    && bytes[group_cursor] == b'.'
                    && group_cursor + 1 < len
                    && bytes[group_cursor + 1].is_ascii_digit()
                {
                    group_cursor += 1;
                    while group_cursor < len && bytes[group_cursor].is_ascii_digit() {
                        group_cursor += 1;
                    }
                    groups += 1;
                }
                if groups > 0 {
                    while group_cursor < len
                        && (bytes[group_cursor].is_ascii_alphanumeric()
                            || matches!(bytes[group_cursor], b'.' | b'_' | b'-'))
                    {
                        group_cursor += 1;
                    }
                    return Some(server[name_start..group_cursor].to_owned());
                }
            }
        }
        index = name_end.max(index + 1);
    }
    None
}

/// Returns `[{header, value}]` for every header that names a product version.
pub fn detect_version_banner(headers: &Headers) -> Vec<Banner> {
    let mut out: Vec<Banner> = Vec::new();
    if let Some(server) = header_value(headers, "server").filter(|value| !value.is_empty())
        && let Some(found) = server_version_match(&server)
    {
        out.push(Banner {
            header: "Server".to_owned(),
            value: found,
        });
    }
    if let Some(powered_by) = header_value(headers, "x-powered-by")
        && !powered_by.trim().is_empty()
    {
        out.push(Banner {
            header: "X-Powered-By".to_owned(),
            value: powered_by.trim().to_owned(),
        });
    }
    for (header, label) in [
        ("x-aspnet-version", "X-AspNet-Version"),
        ("x-aspnetmvc-version", "X-AspNetMvc-Version"),
    ] {
        if let Some(value) = header_value(headers, header)
            && !value.trim().is_empty()
        {
            out.push(Banner {
                header: label.to_owned(),
                value: value.trim().to_owned(),
            });
        }
    }
    out
}

fn banner_findings(headers: &Headers) -> Part {
    let banners = detect_version_banner(headers);
    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();
    if banners.is_empty() {
        findings.push(Finding::new(
            Level::Ok,
            "hardening_no_version_banner",
            "The server does not advertise its software version in the response headers.",
        ));
        evidence.push(Evidence::new("version banner", "none"));
        return Part {
            findings,
            evidence,
            clause: "it does not advertise its software version".to_owned(),
        };
    }
    let joined = banners
        .iter()
        .map(|banner| format!("{}: {}", banner.header, banner.value))
        .collect::<Vec<_>>()
        .join(", ");
    findings.push(
        Finding::new(
            Level::Info,
            "hardening_version_banner",
            format!(
                "The server names its software and version in a header ({joined}), which lets an automated scanner match the exact version against a list of known bugs. Not a fault on its own."
            ),
        )
        .with_fix("Turn off server tokens (nginx: server_tokens off; Apache: ServerTokens Prod; PHP: expose_php off)."),
    );
    evidence.push(Evidence::new("version banner", joined));
    Part {
        findings,
        evidence,
        clause: "it advertises its software version".to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------
// the envelope
// ---------------------------------------------------------------------------------------------

fn failure_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "timeout" => {
            "The site did not answer in time, so nothing was judged about how it serves pages."
        }
        "dns_timeout" => {
            "The domain lookup took too long, so nothing was judged about how it serves pages."
        }
        "dns_nxdomain" => "That domain did not resolve, so there was no page to look at.",
        "refused" => "The server refused the connection, so there was nothing to look at.",
        "tls_expired" => {
            "The certificate has expired, so the page was not read and nothing was judged."
        }
        "tls_invalid" => {
            "The certificate could not be verified, so the page was not read and nothing was judged."
        }
        "too_many_redirects" => {
            "The site redirects in a loop and never reaches a page, so nothing was judged."
        }
        "private_address" => "That address points into a private network and was not contacted.",
        "private_host" => "That is a private address and was not contacted.",
        "ip_literal" => "Enter a domain name, not an IP address.",
        "bad_port" => "Only ports 80 and 443 can be checked.",
        "bad_scheme" => "Only http and https addresses can be checked.",
        "bad_input" => "That does not look like a domain name.",
        "budget_exhausted" => {
            "This check stopped at its request budget, so part of it was skipped."
        }
        _ => return None,
    })
}

pub fn describe_failure(code: Option<&str>) -> String {
    match code.and_then(failure_text) {
        Some(text) => text.to_owned(),
        None => {
            "The page could not be loaded, so nothing was judged about how it is served.".to_owned()
        }
    }
}

fn blocked_reason(status: u16, headers: &Headers, body: &str) -> Option<String> {
    let text = body.to_ascii_lowercase();
    let marker = CHALLENGE_MARKERS
        .iter()
        .find(|needle| text.contains(*needle));
    let edge = header_value(headers, "cf-ray")
        .or_else(|| header_value(headers, "x-sucuri-id"))
        .or_else(|| header_value(headers, "x-akamai-request-id"));
    if marker.is_some() {
        return Some(format!(
            "bot challenge{}",
            if edge.is_some() { " (CDN)" } else { "" }
        ));
    }
    if BLOCK_STATUSES.contains(&status) {
        return Some(format!("status {status}"));
    }
    None
}

fn not_evaluated(
    summary: String,
    mut evidence: Vec<Evidence>,
    error_code: Option<&str>,
) -> CheckOutput {
    if let Some(code) = error_code {
        evidence.push(Evidence::new("reason", code));
    }
    CheckOutput {
        state: State::NotEvaluated,
        summary,
        evidence,
        findings: Vec::new(),
    }
}

#[derive(Debug, Clone)]
pub struct FactsResponse {
    pub status: u16,
    pub headers: Headers,
    pub body_bytes: Option<f64>,
    pub decoded_bytes: Option<f64>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct FactsBlocked {
    pub blocked: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FactsError {
    pub code: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RedirectNote {
    pub code: String,
    pub message: String,
}

/// Everything `analyseHardening()` looks at.
#[derive(Debug, Clone, Default)]
pub struct HardeningFacts {
    pub host: Option<String>,
    pub url: Option<String>,
    pub response: Option<FactsResponse>,
    pub compression: Option<CompressionFacts>,
    pub caa: Option<CaaGathered>,
    pub certificate: Option<NameAttributes>,
    pub blocked: Option<FactsBlocked>,
    pub error: Option<FactsError>,
    pub redirects: usize,
    pub redirect_note: Option<RedirectNote>,
}

/// Pure analysis over the gathered facts.
pub fn analyse_hardening(facts: &HardeningFacts) -> CheckOutput {
    let host = facts.host.as_deref();
    let mut evidence: Vec<Evidence> = Vec::new();

    if let Some(host) = host {
        evidence.push(Evidence::new(
            "address",
            facts.url.as_deref().unwrap_or(host),
        ));
    }

    if let Some(error) = facts.error.as_ref() {
        let code = error.code.as_deref();
        return not_evaluated(describe_failure(code), evidence, code);
    }

    let Some(response) = facts.response.as_ref() else {
        return not_evaluated(
            "No page came back from that address, so there was nothing to look at.".to_owned(),
            evidence,
            None,
        );
    };

    let headers = &response.headers;
    let status = response.status;

    if let Some(blocked) = facts.blocked.as_ref()
        && blocked.blocked
    {
        evidence.push(Evidence::new(
            "response",
            format!(
                "{status} — {}",
                blocked.reason.as_deref().unwrap_or("blocked")
            ),
        ));
        return not_evaluated(
            "The site's firewall or CDN blocked our automated probe — that is normal protection, not a fault, so nothing was judged.".to_owned(),
            evidence,
            None,
        );
    }

    let url_or_host = facts.url.as_deref().or(host).unwrap_or("");
    let received = match response.body_bytes {
        Some(bytes) => format!(" ({} received)", format_bytes(bytes)),
        None => String::new(),
    };
    evidence.push(Evidence::new(
        "page",
        format!("{status} {url_or_host}{received}"),
    ));
    if response.truncated {
        evidence.push(Evidence {
            label: "body".to_owned(),
            value: "read up to the 256 KB cap".to_owned(),
            note: Some("the size comparison uses the bytes actually received".to_owned()),
        });
    }
    if facts.redirects > 0 {
        evidence.push(Evidence::new(
            "redirects",
            format!("{} followed", facts.redirects),
        ));
    }

    let compression_facts;
    let compression = match facts.compression.as_ref() {
        Some(facts) => analyse_compression(facts),
        None => {
            compression_facts = CompressionFacts {
                content_encoding: header_value(headers, "content-encoding"),
                honoured: Some(false),
                ..CompressionFacts::default()
            };
            analyse_compression(&compression_facts)
        }
    };

    let mut findings: Vec<Finding> = Vec::new();
    let mut clauses: Vec<String> = Vec::new();
    let parts = [
        compression_findings(&compression),
        caa_findings(facts.caa.as_ref(), facts.certificate.as_ref()),
        analyse_cookies(&cookie_list(headers)),
        banner_findings(headers),
    ];
    for part in parts {
        findings.extend(part.findings);
        evidence.extend(part.evidence);
        clauses.push(part.clause);
    }

    if let Some(note) = facts.redirect_note.as_ref() {
        findings.push(Finding::new(
            Level::Info,
            note.code.clone(),
            note.message.clone(),
        ));
    }

    let state = State::worst_of(&findings);
    let summary = if state == State::Ok {
        format!("Checked how this page is served: {}.", clauses.join("; "))
    } else {
        let level = match state {
            State::Warn => Level::Warn,
            _ => Level::Fail,
        };
        findings
            .iter()
            .find(|finding| finding.level == level)
            .map(|finding| finding.message.clone())
            .unwrap_or_else(|| "Something here is worth tidying up.".to_owned())
    };

    CheckOutput {
        state,
        summary,
        evidence,
        findings,
    }
}

// ---------------------------------------------------------------------------------------------
// the network half
// ---------------------------------------------------------------------------------------------

async fn read_caa<D: DnsResolver + ?Sized>(host: &str, dns: &D) -> CaaGathered {
    let mut queried: Vec<String> = Vec::new();
    for name in caa_names(host) {
        queried.push(name.clone());
        match dns.resolve_caa(&name).await {
            Ok(answer) => {
                let records: Vec<CaaInput> = answer.into_iter().map(CaaInput::Record).collect();
                let records = records
                    .into_iter()
                    .filter(|input| !normalise_caa(std::slice::from_ref(input)).is_empty())
                    .collect::<Vec<_>>();
                // RFC 8659: the nearest ancestor with a record is the policy that applies.
                if !records.is_empty() {
                    return CaaGathered {
                        name: Some(name),
                        records,
                        queried,
                        error: None,
                    };
                }
            }
            Err(error) => {
                let code = error.code().to_owned();
                if matches!(code.as_str(), "ENODATA" | "ENOTFOUND" | "ENOTIMP") {
                    continue;
                }
                return CaaGathered {
                    name: None,
                    records: Vec::new(),
                    queried,
                    error: Some(code),
                };
            }
        }
    }
    CaaGathered {
        name: None,
        records: Vec::new(),
        queried,
        error: None,
    }
}

fn compression_facts_from(response: &FactsResponse, honoured: bool) -> CompressionFacts {
    let headers = &response.headers;
    let content_encoding = header_value(headers, "content-encoding");
    let compressed = normalise_encoding(content_encoding.as_deref()).is_some();
    let received_bytes = response.body_bytes;
    let decoded = response.decoded_bytes;
    CompressionFacts {
        content_encoding,
        content_length: numeric_header(headers, "content-length"),
        received_bytes,
        // Only an identity response gives a trustworthy plain length when the transport did not
        // report a decoded size.
        decoded_bytes: decoded.or(if compressed { None } else { received_bytes }),
        requested_encoding: Some(COMPRESSION_ACCEPT.to_owned()),
        honoured: Some(honoured),
        vary: header_value(headers, "vary"),
    }
}

/// `new URL(location, base).toString()` — `None` when either would throw.
fn resolve_redirect(location: &str, base: &str) -> Option<String> {
    Url::parse(base)
        .ok()?
        .join(location)
        .ok()
        .map(|url| url.to_string())
}

fn header_first<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .or_else(|| headers.get(&name.to_ascii_lowercase()))
        .and_then(|values| values.first())
        .map(String::as_str)
}

/// Gather, then analyse. One GET (two when the first answer redirects), one DNS walk, no other
/// socket. `host` is already a bare host: the caller did `parseTarget()` once, so the URL is
/// `https://<host>/` (the port-80 branch belongs to the router).
pub async fn check_hardening<D: DnsResolver + ?Sized, C: Connector + ?Sized>(
    host: &str,
    dns: &D,
    connector: &C,
) -> CheckOutput {
    let mut budget = RequestBudget::new(REQUEST_BUDGET);
    let url = format!("https://{host}/");

    let mut facts = HardeningFacts {
        host: Some(host.to_owned()),
        url: Some(url.clone()),
        ..HardeningFacts::default()
    };

    let spec = RequestSpec {
        method: "GET",
        accept: Some(PAGE_ACCEPT),
        accept_encoding: Some(COMPRESSION_ACCEPT),
        user_agent: None,
        timeout_ms: Some(PAGE_TIMEOUT_MS),
        max_bytes: Some(PAGE_MAX_BYTES),
    };

    let page = async {
        budget.spend("page fetch")?;
        connector.request_once(&url, &spec).await
    };
    let fetched = page.await;

    match fetched {
        Ok(mut response) => {
            let mut body = response.body.clone();
            let mut reason = blocked_reason(response.status, &response.headers, &body);

            if reason.is_none()
                && (300..400).contains(&response.status)
                && let Some(location) =
                    header_first(&response.headers, "location").map(str::to_owned)
            {
                // One guarded follow so the headers audited are the ones a visitor actually gets.
                let next = resolve_redirect(&location, &response.url).unwrap_or(url.clone());
                let hop = connector.guard_hop(&next);
                if let Some(hop_error) = hop {
                    facts.redirect_note = Some(RedirectNote {
                        code: "hardening_redirect_not_followed".to_owned(),
                        message: format!(
                            "The address redirects to somewhere this tool will not open ({}), so the page behind it was not read.",
                            hop_error.message
                        ),
                    });
                } else {
                    facts.url = Some(next.clone());
                    let follow = async {
                        budget.spend("redirect follow")?;
                        connector.request_once(&next, &spec).await
                    };
                    match follow.await {
                        Ok(second) => {
                            response = second;
                            facts.redirects = 1;
                            body = response.body.clone();
                            reason = blocked_reason(response.status, &response.headers, &body);
                            if (300..400).contains(&response.status) {
                                facts.redirect_note = Some(RedirectNote {
                                    code: "hardening_redirect_chain".to_owned(),
                                    message: "The address redirects more than once, so these answers describe the first redirect rather than the final page.".to_owned(),
                                });
                            }
                        }
                        Err(err) => {
                            facts.error = Some(FactsError {
                                code: Some(err.code_str().to_owned()),
                            });
                        }
                    }
                }
            }

            if facts.error.is_none() {
                let response_facts = FactsResponse {
                    status: response.status,
                    headers: response.headers.clone(),
                    body_bytes: Some(response.body_bytes as f64),
                    decoded_bytes: response.decoded_bytes.map(|bytes| bytes as f64),
                    truncated: response.truncated,
                };
                facts.compression = Some(compression_facts_from(
                    &response_facts,
                    GUARD_HONOURS_COMPRESSION,
                ));
                facts.certificate = response.tls.as_ref().map(|tls| tls.issuer.clone());
                if let Some(reason) = reason {
                    facts.blocked = Some(FactsBlocked {
                        blocked: true,
                        reason: Some(reason),
                    });
                }
                facts.response = Some(response_facts);
            }
        }
        Err(err) => {
            facts.error = Some(FactsError {
                code: Some(err.code_str().to_owned()),
            });
        }
    }

    facts.caa = Some(read_caa(host, dns).await);

    analyse_hardening(&facts)
}
