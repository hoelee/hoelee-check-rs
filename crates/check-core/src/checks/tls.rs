//! tls check — certificate health for the address a visitor actually ends up on.
//!
//! Two layers, deliberately separated (same split as `tls.mjs`):
//!   `discover_final_host()` — the network calls, through the [`Connector`] port
//!   `summarise_tls()`       — a pure function over what those calls returned, so every branch is
//!                             testable offline and cannot touch the network.
//!
//! Why the redirect walk exists: a browser that opens example.com and is redirected to
//! www.example.com validates the certificate of www.example.com. Judging only the typed host
//! reported a healthy certificate on a domain whose real site was serving an expired one. The
//! typed host's certificate is still read and shown — it is the first thing a visitor meets — but
//! the verdict follows the chain to its end.
//!
//! The rule that shapes the signature section: RFC 5280 exempts the trust anchor, so a self-signed
//! root is never judged. A SHA-1 root on an old enterprise CA is not the fault of the site being
//! checked; a SHA-1 leaf or intermediate is a real defect. So the signature loop skips trust
//! anchors and judges everything else.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::model::{CheckOutput, Evidence, Finding, Level, State};
use crate::ports::{
    ChainCertificate, Connector, InspectSpec, NetGuardError, PeerCertificate, RequestSpec, TlsInfo,
};

const DAY_MS: i64 = 86_400_000;
const URGENT_DAYS: i64 = 14;
const WARN_DAYS: i64 = 30;

/// Redirect discovery is a side question ("where does the browser end up"), so it gets a smaller
/// budget than the certificate read. A site that redirects slowly must not turn a 6 s check into a
/// 30 s one; when the budget runs out the report falls back to the typed host and says so.
const REDIRECT_BUDGET_MS: u64 = 5000;
const HOP_TIMEOUT_MS: u64 = 3000;
const HOP_MAX_BYTES: usize = 32 * 1024;
/// A server that refuses HEAD still answers the question with a GET; only these two mean
/// "refused", and the GET is capped so a redirecting page cannot download a body just to hand back
/// a Location.
const HEAD_REFUSED: [u16; 2] = [405, 501];
const TLS_FAILURE_CODES: [&str; 2] = ["tls_expired", "tls_invalid"];

/// Short clauses for the one-sentence summary. The finding messages are longer because they carry
/// the fix; the summary has to fit in a line above the badge and still name the failing address.
fn problem_clause(code: &str) -> Option<&'static str> {
    Some(match code {
        "tls_expired" => "has expired",
        "tls_expiring_soon" => "expires in a few days",
        "tls_expiring" => "expires within the month",
        "tls_expiry_unknown" => "has an expiry date that could not be read",
        "tls_name_mismatch" => "is issued for a different name",
        "tls_no_san" => "does not name that address",
        "tls_untrusted_chain" => "cannot be verified",
        "tls_self_signed_leaf" => "is self-signed",
        "tls_weak_signature_leaf" => "uses an outdated signature",
        "tls_weak_signature_intermediate" => "uses an outdated signature",
        "tls_chain_short" => "is missing its intermediate certificate",
        "tls_chain_order" => "is sent in the wrong order",
        _ => return None,
    })
}

/// Worst level in a findings list (the oracle's `worstLevel(findings)` with the default fallback).
pub fn worst_level(findings: &[Finding]) -> State {
    State::worst_of(findings)
}

fn plural(count: i64) -> &'static str {
    if count == 1 { "" } else { "s" }
}

// --- calendar arithmetic -----------------------------------------------------------------------

const MONTH_NAMES: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// Days since 1970-01-01 for a (year, month, day) triple — Howard Hinnant's `days_from_civil`.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`]: days since the epoch → (year, month, day).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (year + i64::from(month <= 2), month, day)
}

/// `new Date(ms).toISOString()` — `"2027-02-18T01:47:02.000Z"`.
pub fn iso_from_ms(ms: i64) -> String {
    let days = ms.div_euclid(DAY_MS);
    let rest = ms.rem_euclid(DAY_MS);
    let (year, month, day) = civil_from_days(days);
    let millis = rest % 1000;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rest / 3_600_000,
        (rest % 3_600_000) / 60_000,
        (rest % 60_000) / 1000
    )
}

/// Parse an X.509 date. Node hands us OpenSSL's format, `'Mar  1 12:00:00 2027 GMT'`, which has a
/// double space before single-digit days — normalise whitespace first, then read it as UTC. ISO
/// strings are accepted too (fixtures and future callers).
pub fn parse_cert_date(value: &str) -> Option<i64> {
    let text = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() {
        return None;
    }

    let parts: Vec<&str> = text.split(' ').collect();
    if parts.len() == 5 && parts[4].eq_ignore_ascii_case("GMT") && parts[0].len() == 3 {
        let month = MONTH_NAMES
            .iter()
            .position(|name| name.eq_ignore_ascii_case(parts[0]))? as i64;
        let day: i64 = parts[1].parse().ok()?;
        let time: Vec<&str> = parts[2].split(':').collect();
        if time.len() == 3 {
            let hours: i64 = time[0].parse().ok()?;
            let minutes: i64 = time[1].parse().ok()?;
            let seconds: i64 = time[2].parse().ok()?;
            let year: i64 = parts[3].parse().ok()?;
            if parts[3].len() == 4 {
                return Some(
                    (days_from_civil(year, month + 1, day) * 86_400
                        + hours * 3_600
                        + minutes * 60
                        + seconds)
                        * 1000,
                );
            }
        }
    }

    parse_iso_datetime(&text)
}

/// The ISO-8601 subset `Date.parse` needs here: `YYYY-MM-DD[(T| )HH:MM[:SS[.sss]]](Z|±HH:MM)`.
fn parse_iso_datetime(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: i64 = text.get(5..7)?.parse().ok()?;
    let day: i64 = text.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut secs_of_day: i64 = 0;
    let mut millis: i64 = 0;
    let mut offset_secs: i64 = 0;
    let rest = &text[10..];
    if !rest.is_empty() {
        let sep = rest.as_bytes()[0];
        if sep != b'T' && sep != b't' && sep != b' ' {
            return None;
        }
        let body = &rest[1..];
        let (time_part, zone_part) = match body.find(['Z', 'z', '+', '-']) {
            Some(index) => (&body[..index], Some(&body[index..])),
            None => (body, None),
        };
        let time: Vec<&str> = time_part.split(':').collect();
        if time.len() < 2 {
            return None;
        }
        let hours: i64 = time[0].parse().ok()?;
        let minutes: i64 = time[1].parse().ok()?;
        let (seconds, fraction) = match time.get(2) {
            Some(part) => match part.split_once('.') {
                Some((whole, frac)) => (whole.parse::<i64>().ok()?, frac),
                None => (part.parse::<i64>().ok()?, ""),
            },
            None => (0, ""),
        };
        if hours > 24 || minutes > 59 || seconds > 60 {
            return None;
        }
        millis = fraction_millis(fraction)?;
        secs_of_day = hours * 3_600 + minutes * 60 + seconds;
        if let Some(zone) = zone_part {
            if zone.eq_ignore_ascii_case("Z") {
                offset_secs = 0;
            } else {
                let sign = if zone.starts_with('-') { -1 } else { 1 };
                let body = &zone[1..];
                let (hh, mm) = match body.split_once(':') {
                    Some((hh, mm)) => (hh.parse::<i64>().ok()?, mm.parse::<i64>().ok()?),
                    None if body.len() == 4 => (
                        body[..2].parse::<i64>().ok()?,
                        body[2..].parse::<i64>().ok()?,
                    ),
                    None => (body.parse::<i64>().ok()?, 0),
                };
                offset_secs = sign * (hh * 3_600 + mm * 60);
            }
        }
    }
    let days = days_from_civil(year, month, day);
    Some((days * 86_400 + secs_of_day - offset_secs) * 1000 + millis)
}

/// Milliseconds from the digits after a decimal point. `None` for anything non-numeric — V8 turns
/// a malformed fraction into NaN → Date.parse → NaN → null.
fn fraction_millis(digits: &str) -> Option<i64> {
    if digits.is_empty() {
        return Some(0);
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut value = 0i64;
    for (index, byte) in digits.bytes().take(3).enumerate() {
        let _ = index;
        value = value * 10 + i64::from(byte - b'0');
    }
    for _ in digits.len().min(3)..3 {
        value *= 10;
    }
    Some(value)
}

// --- pure helpers over the certificate ---------------------------------------------------------

/// `'DNS:example.com, DNS:*.example.com, IP:203.0.113.9'` → `[{type, value}, …]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanEntry {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}

pub fn parse_san_list(subject_alt_name: &str) -> Vec<SanEntry> {
    if subject_alt_name.trim().is_empty() {
        return Vec::new();
    }
    subject_alt_name
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| match entry.find(':') {
            None => SanEntry {
                kind: "DNS".to_owned(),
                value: entry.to_owned(),
            },
            Some(colon) => SanEntry {
                kind: entry[..colon].trim().to_owned(),
                value: entry[colon + 1..].trim().to_owned(),
            },
        })
        .filter(|entry| !entry.value.is_empty())
        .collect()
}

/// Exact match, or a single-label wildcard. `*.example.com` covers `www.example.com`, not
/// `example.com` and not `a.b.example.com`.
pub fn matches_name(host: &str, pattern: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let h = h.strip_suffix('.').unwrap_or(&h);
    let p = pattern.to_ascii_lowercase();
    let p = p.strip_suffix('.').unwrap_or(&p);
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if p == h {
        return true;
    }
    let Some(suffix) = p.strip_prefix('*') else {
        return false;
    };
    if !suffix.starts_with('.') || !h.ends_with(suffix) {
        return false;
    }
    let label = &h[..h.len() - suffix.len()];
    !label.is_empty() && !label.contains('.')
}

/// DNS names on the certificate, ignoring IP and email entries.
pub fn san_names(subject_alt_name: &str) -> Vec<String> {
    parse_san_list(subject_alt_name)
        .into_iter()
        .filter(|entry| entry.kind.eq_ignore_ascii_case("DNS"))
        .map(|entry| entry.value)
        .collect()
}

/// sha1WithRSAEncryption, ecdsa-with-SHA1, md5WithRSA, rsa_pkcs1_sha1 …
pub fn is_weak_signature(algorithm: &str) -> bool {
    let lowered = algorithm.to_ascii_lowercase();
    lowered.contains("md5") || lowered.contains("sha1") || lowered.contains("sha-1")
}

/// A trust anchor signs itself. RFC 5280 §6.1 exempts it from the signature-algorithm rules.
fn chain_is_trust_anchor(entry: &ChainCertificate) -> bool {
    if entry.self_signed {
        return true;
    }
    if entry.subject.is_empty() || entry.issuer.is_empty() {
        return false;
    }
    entry.subject == entry.issuer
}

fn peer_is_trust_anchor(cert: &PeerCertificate) -> bool {
    cert.subject == cert.issuer
}

fn format_name(name: &crate::ports::NameAttributes) -> String {
    if name.is_empty() {
        return "unknown".to_owned();
    }
    let parts: Vec<String> = [name.get_joined("CN"), name.get_joined("O")]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        "unknown".to_owned()
    } else {
        parts.join(", ")
    }
}

fn describe_authorization_error(code: Option<&str>, host: Option<&str>) -> String {
    let text = code.unwrap_or("");
    let upper = text.to_ascii_uppercase();
    if upper.contains("ALTNAME") || upper.contains("HOSTNAME") {
        return format!(
            "The certificate is not issued for {}, so the chain does not verify.",
            host.filter(|h| !h.is_empty()).unwrap_or("this address")
        );
    }
    if upper.contains("CERT_HAS_EXPIRED") {
        return "The certificate has expired, so the chain does not verify.".to_owned();
    }
    if upper.contains("NOT_YET_VALID") {
        return "The certificate's start date is in the future — check the server clock."
            .to_owned();
    }
    if upper.contains("SELF_SIGNED")
        || upper.contains("UNABLE_TO_VERIFY")
        || upper.contains("UNABLE_TO_GET_ISSUER")
        || upper.contains("DEPTH_ZERO")
    {
        return "Browsers cannot verify the certificate chain: the intermediate certificate that proves the site certificate is not being sent.".to_owned();
    }
    if text.is_empty() {
        return "The certificate chain did not verify.".to_owned();
    }
    format!("The certificate chain did not verify ({text}).")
}

fn build_summary(
    state: State,
    findings: &[Finding],
    host: Option<&str>,
    days_to_expiry: Option<i64>,
) -> String {
    let who = host.filter(|h| !h.is_empty()).unwrap_or("this site");
    if state == State::Ok {
        return match days_to_expiry {
            None => format!("The certificate for {who} is valid."),
            Some(days) => format!(
                "The certificate for {who} is valid, covers the name, and expires in {days} days."
            ),
        };
    }
    if let Some(worst) = findings
        .iter()
        .find(|f| state_matches_level(state, f.level))
    {
        return worst.message.clone();
    }
    if state == State::Warn {
        "The certificate works but needs attention soon.".to_owned()
    } else {
        "The certificate has a problem.".to_owned()
    }
}

fn state_matches_level(state: State, level: Level) -> bool {
    matches!(
        (state, level),
        (State::Ok, Level::Ok) | (State::Warn, Level::Warn) | (State::Fail, Level::Fail)
    )
}

/// Pure analysis over `inspectTls()` output. Returns the same fields the oracle returns:
/// `{ state, summary, findings, evidence, daysToExpiry, san, chainLength }`.
///
/// The oracle also accepts a bare certificate object; a typed [`TlsInfo`] always carries the
/// inspect shape, so a missing `cert` maps to the oracle's "no certificate came back" answer.
pub fn summarise_tls(info: &TlsInfo, host: Option<&str>, now_ms: i64) -> TlsAnalysis {
    let Some(cert) = info.cert.as_ref() else {
        return TlsAnalysis {
            state: State::NotEvaluated,
            summary: "No certificate came back from that server, so there is nothing to judge."
                .to_owned(),
            findings: Vec::new(),
            evidence: Vec::new(),
            days_to_expiry: None,
            san: Vec::new(),
            chain_length: 0,
        };
    };

    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();

    let chain: &[ChainCertificate] = if info.chain.is_empty() {
        &cert.chain
    } else {
        &info.chain
    };
    let leaf: Option<&ChainCertificate> = chain.first();
    let queried_host: Option<String> = host
        .filter(|h| !h.is_empty())
        .map(str::to_owned)
        .or_else(|| (!info.host.is_empty()).then(|| info.host.clone()));

    let leaf_valid_to = leaf
        .and_then(|entry| entry.valid_to.as_deref())
        .filter(|value| !value.is_empty())
        .or(cert.valid_to.as_deref());
    let valid_to_ms = leaf_valid_to.and_then(parse_cert_date);
    let days_to_expiry = valid_to_ms.map(|ms| (ms - now_ms).div_euclid(DAY_MS));

    // --- expiry ---------------------------------------------------------------------------------
    if days_to_expiry.is_none() {
        findings.push(Finding::new(
            Level::Info,
            "tls_expiry_unknown",
            "The certificate expiry date could not be read, so the time left on it is unknown.",
        ));
    } else if let Some(days_signed) = days_to_expiry {
        if days_signed < 0 {
            let days = days_signed.abs();
            findings.push(
                Finding::new(
                    Level::Fail,
                    "tls_expired",
                    format!(
                        "The certificate expired {days} day{} ago — every browser shows a full-page warning before the site loads.",
                        plural(days)
                    ),
                )
                .with_fix("Renew the certificate now. If the host offers free automatic renewal, switch it on."),
            );
        } else if days_signed < URGENT_DAYS {
            findings.push(
                Finding::new(
                    Level::Warn,
                    "tls_expiring_soon",
                    format!(
                        "The certificate expires in {days_signed} day{} — renew it now, before browsers start blocking the site.",
                        plural(days_signed)
                    ),
                )
                .with_fix("Renew, or turn on automatic renewal (Let’s Encrypt or the host’s free SSL)."),
            );
        } else if days_signed < WARN_DAYS {
            findings.push(
                Finding::new(
                    Level::Warn,
                    "tls_expiring",
                    format!(
                        "The certificate expires in {days_signed} days. Nothing is broken yet, but renewal is due within the month."
                    ),
                )
                .with_fix("Check that auto-renewal is switched on."),
            );
        } else {
            findings.push(Finding::new(
                Level::Ok,
                "tls_valid",
                format!("The certificate is valid and expires in {days_signed} days."),
            ));
        }
    }

    // --- name coverage --------------------------------------------------------------------------
    let mut names: Vec<String> = Vec::new();
    if let Some(queried) = queried_host.as_deref() {
        names = san_names(&cert.subject_alt_name);
        let matched = names.iter().find(|name| matches_name(queried, name));
        if matched.is_some() {
            findings.push(Finding::new(
                Level::Ok,
                "tls_name_match",
                format!("The certificate covers {queried}."),
            ));
        } else if names.is_empty() {
            findings.push(
                Finding::new(
                    Level::Fail,
                    "tls_no_san",
                    format!(
                        "The certificate does not name {queried} anywhere, so browsers refuse it with a name-mismatch warning."
                    ),
                )
                .with_fix("Reissue the certificate with a Subject Alternative Name for every hostname the site answers on."),
            );
        } else {
            let shown = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            let others = if names.len() > 3 { " and others" } else { "" };
            findings.push(
                Finding::new(
                    Level::Fail,
                    "tls_name_mismatch",
                    format!(
                        "The certificate is issued for {shown}{others}, not {queried} — visitors see a security warning."
                    ),
                )
                .with_fix("Reissue the certificate to include this hostname. A wildcard covers one label only."),
            );
        }
    }

    // --- signature algorithms (leaf and intermediates only) -------------------------------------
    // A self-signed root is a trust anchor: never judged, never mentioned as a finding.
    for (index, (is_anchor, algorithm)) in judged_entries(chain, cert).into_iter().enumerate() {
        if is_anchor {
            continue;
        }
        let Some(algorithm) = algorithm else { continue };
        if !is_weak_signature(algorithm) {
            continue;
        }
        let where_is = if index == 0 { "leaf" } else { "intermediate" };
        findings.push(
            Finding::new(
                Level::Fail,
                if index == 0 {
                    "tls_weak_signature_leaf"
                } else {
                    "tls_weak_signature_intermediate"
                },
                format!(
                    "The {where_is} certificate is signed with {algorithm}, which is no longer considered secure — some browsers and payment pages reject it."
                ),
            )
            .with_fix("Reissue the certificate with SHA-256."),
        );
    }

    // --- chain shape ----------------------------------------------------------------------------
    let chain_length = chain.len();
    if chain_length > 0
        && let Some(leaf_entry) = leaf
    {
        let leaf_first = leaf_entry.fingerprint256 == cert.fingerprint256;

        evidence.push(Evidence::new(
            "chain",
            format!(
                "{chain_length} certificate{}{}",
                plural(chain_length as i64),
                if leaf_first {
                    ", site certificate first"
                } else {
                    ", out of order"
                }
            ),
        ));

        if chain_is_trust_anchor(leaf_entry) {
            findings.push(
                Finding::new(
                    Level::Fail,
                    "tls_self_signed_leaf",
                    "The site is using a self-signed certificate, so no browser can confirm it belongs to the business — visitors get a warning page.",
                )
                .with_fix("Install a certificate from a public certificate authority. Free ones exist."),
            );
        } else if chain_length < 2 {
            findings.push(
                Finding::new(
                    Level::Warn,
                    "tls_chain_short",
                    "The server sends only its own certificate and not the intermediate that proves it, so some phones and older browsers fail to load the site.",
                )
                .with_fix("Serve the full chain (site certificate + intermediate) from the web server."),
            );
        }

        if !leaf_first {
            findings.push(
                Finding::new(
                    Level::Warn,
                    "tls_chain_order",
                    "The certificate chain is sent in the wrong order — the site certificate should come first.",
                )
                .with_fix("Reorder the chain file so the leaf is first."),
            );
        }
    }

    // --- did the TLS layer verify it? -----------------------------------------------------------
    if cert.authorized == Some(false) {
        findings.push(
            Finding::new(
                Level::Fail,
                "tls_untrusted_chain",
                describe_authorization_error(cert.authorization_error.as_deref(), queried_host.as_deref()),
            )
            .with_fix("Serve the complete chain from a public certificate authority and make sure the hostname is on the certificate."),
        );
    }

    // --- evidence -------------------------------------------------------------------------------
    // `leaf.subject || cert.subject` — a chain entry without a subject falls back to the cert's.
    let leaf_subject = leaf
        .map(|entry| &entry.subject)
        .filter(|name| !name.is_empty())
        .unwrap_or(&cert.subject);
    let leaf_issuer = leaf
        .map(|entry| &entry.issuer)
        .filter(|name| !name.is_empty())
        .unwrap_or(&cert.issuer);
    evidence.push(Evidence::new("issued to", format_name(leaf_subject)));
    evidence.push(Evidence::new("issued by", format_name(leaf_issuer)));
    if let Some(ms) = valid_to_ms {
        evidence.push(Evidence::new("valid until", iso_from_ms(ms)));
    }
    if let Some(days) = days_to_expiry {
        evidence.push(Evidence::new("days left", days.to_string()));
    }
    if !names.is_empty() {
        evidence.push(Evidence::new("names on certificate", names.join(", ")));
    }
    // `leaf.signatureAlgorithm` — only the leaf entry (or the cert when there is no chain).
    let leaf_algorithm = match leaf {
        Some(entry) => entry.signature_algorithm.as_deref(),
        None => cert.signature_algorithm.as_deref(),
    };
    if let Some(algorithm) = leaf_algorithm.filter(|value| !value.is_empty()) {
        evidence.push(Evidence::new("signature", algorithm));
    }
    if let Some(protocol) = cert.protocol.as_deref().filter(|value| !value.is_empty()) {
        evidence.push(Evidence::new("protocol", protocol));
    }
    if let Some(cipher) = info
        .cipher
        .as_ref()
        .filter(|cipher| !cipher.name.is_empty())
    {
        evidence.push(Evidence::new("cipher", cipher.name.clone()));
    }
    if !info.address.is_empty() {
        evidence.push(Evidence::new("address", info.address.clone()));
    }

    let state = worst_level(&findings);
    TlsAnalysis {
        state,
        summary: build_summary(state, &findings, queried_host.as_deref(), days_to_expiry),
        findings,
        evidence,
        days_to_expiry,
        san: names,
        chain_length,
    }
}

/// The entries the signature loop judges — `chain` when present, otherwise the bare certificate —
/// each with its trust-anchor verdict and its signature algorithm.
fn judged_entries<'a>(
    chain: &'a [ChainCertificate],
    cert: &'a PeerCertificate,
) -> Vec<(bool, Option<&'a str>)> {
    if chain.is_empty() {
        vec![(
            peer_is_trust_anchor(cert),
            cert.signature_algorithm.as_deref(),
        )]
    } else {
        chain
            .iter()
            .map(|entry| {
                (
                    chain_is_trust_anchor(entry),
                    entry.signature_algorithm.as_deref(),
                )
            })
            .collect()
    }
}

/// What `summarise_tls()` returns — the oracle's object, field for field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsAnalysis {
    pub state: State,
    pub summary: String,
    pub findings: Vec<Finding>,
    pub evidence: Vec<Evidence>,
    pub days_to_expiry: Option<i64>,
    pub san: Vec<String>,
    pub chain_length: usize,
}

/// A handshake that never completed is not a finding against the site — nothing was judged.
pub fn describe_handshake_error(err: &NetGuardError) -> String {
    match err.code_str() {
        "timeout" => "The TLS handshake did not finish in time — the server may be down or filtering port 443. Nothing was judged about its certificate.".to_owned(),
        "refused" => "The server refused the connection on port 443, so the certificate could not be read.".to_owned(),
        "dns_nxdomain" => "That domain did not resolve, so there is no certificate to read.".to_owned(),
        "private_address" | "private_host" => {
            "That address points into a private network and was not contacted.".to_owned()
        }
        "ip_literal" | "bad_input" | "bad_port" | "bad_scheme" => {
            if err.message.is_empty() {
                "That address could not be checked.".to_owned()
            } else {
                err.message.clone()
            }
        }
        _ => {
            if err.message.is_empty() {
                "The certificate could not be read.".to_owned()
            } else {
                format!("The certificate could not be read: {}", err.message)
            }
        }
    }
}

// --- redirect discovery ------------------------------------------------------------------------

fn host_of_url(value: &str) -> Option<String> {
    Url::parse(value)
        .ok()
        .and_then(|url| url.host_str().map(|host| host.to_ascii_lowercase()))
        .filter(|host| !host.is_empty())
}

fn scheme_of_url(value: &str) -> Option<String> {
    Url::parse(value)
        .ok()
        .map(|url| url.scheme().to_ascii_lowercase())
}

/// Same address, ignoring a trailing slash and the fragment — used only to spot a loop.
fn normalise_url(value: &str) -> String {
    match Url::parse(value) {
        Ok(mut url) => {
            url.set_fragment(None);
            let text = url.to_string();
            text.strip_suffix('/').map_or(text.clone(), str::to_owned)
        }
        Err(_) => value.to_owned(),
    }
}

/// One hop of the redirect walk. `status` is `0` when the request itself failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectHop {
    pub url: String,
    pub status: u16,
    pub location: Option<String>,
    pub host: Option<String>,
    pub failed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopKind {
    Blocked,
    HopError,
    Loop,
    TooMany,
    Timeout,
    BadLocation,
}

/// Why the redirect walk stopped before a clean landing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectStop {
    pub kind: StopKind,
    pub url: String,
    pub host: Option<String>,
    pub code: Option<String>,
    pub message: Option<String>,
}

/// Where the redirect walk ended: `stop` is `None` on a clean landing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub hops: Vec<RedirectHop>,
    pub final_url: String,
    pub final_host: Option<String>,
    pub final_tls: Option<PeerCertificate>,
    pub stop: Option<RedirectStop>,
}

impl Discovery {
    fn simple(
        hops: Vec<RedirectHop>,
        current: &str,
        kind: StopKind,
        stop_url: String,
        code: Option<String>,
        message: &str,
    ) -> Discovery {
        Discovery {
            hops,
            final_url: current.to_owned(),
            final_host: host_of_url(current),
            final_tls: None,
            stop: Some(RedirectStop {
                kind,
                url: stop_url,
                host: host_of_url(current),
                code,
                message: Some(message.to_owned()),
            }),
        }
    }
}

async fn fetch_hop<C: Connector + ?Sized>(
    url: &str,
    connector: &C,
    timeout_ms: u64,
) -> Result<crate::ports::HttpResponse, NetGuardError> {
    let head = RequestSpec {
        method: "HEAD",
        accept: None,
        accept_encoding: None,
        user_agent: None,
        timeout_ms: Some(timeout_ms),
        max_bytes: Some(HOP_MAX_BYTES),
    };
    let response = connector.request_once(url, &head).await?;
    if HEAD_REFUSED.contains(&response.status) {
        let mut get = head;
        get.method = "GET";
        return connector.request_once(url, &get).await;
    }
    Ok(response)
}

/// Follow the chain a browser would follow and report where it ends. Never throws for a site-level
/// problem: "we could not follow the redirect" is not evidence that a certificate is broken, and
/// turning it into a finding is the exact dishonesty this module is meant to avoid.
pub async fn discover_final_host<C: Connector + ?Sized>(
    raw_host: &str,
    connector: &C,
) -> Discovery {
    let deadline = Instant::now() + Duration::from_millis(REDIRECT_BUDGET_MS);
    let mut hops: Vec<RedirectHop> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut current = if has_scheme(raw_host) {
        raw_host.to_owned()
    } else {
        format!("https://{raw_host}")
    };

    for _ in 0..=crate::ports::MAX_REDIRECTS {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as i64;
        if remaining < 300 {
            return Discovery::simple(
                hops,
                &current,
                StopKind::Timeout,
                current.clone(),
                None,
                "The redirect chain did not finish inside the time budget.",
            );
        }

        let key = normalise_url(&current);
        if seen.contains(&key) {
            return Discovery::simple(
                hops,
                &current,
                StopKind::Loop,
                current.clone(),
                None,
                "The redirect chain loops.",
            );
        }
        seen.push(key);

        let timeout_ms = (remaining as u64).min(HOP_TIMEOUT_MS);
        let response = match fetch_hop(&current, connector, timeout_ms).await {
            Ok(response) => response,
            Err(err) => {
                let host = host_of_url(&current);
                hops.push(RedirectHop {
                    url: current.clone(),
                    status: 0,
                    location: None,
                    host: host.clone(),
                    failed: true,
                });
                let code = if err.code_str().is_empty() {
                    "request_failed".to_owned()
                } else {
                    err.code_str().to_owned()
                };
                let message = if err.message.is_empty() {
                    "The request failed.".to_owned()
                } else {
                    err.message.clone()
                };
                let stop_host = host_of_url(&current);
                return Discovery {
                    hops,
                    final_url: current.clone(),
                    final_host: host,
                    final_tls: None,
                    stop: Some(RedirectStop {
                        kind: StopKind::HopError,
                        url: current,
                        host: stop_host,
                        code: Some(code),
                        message: Some(message),
                    }),
                };
            }
        };

        let url = if response.url.is_empty() {
            current.clone()
        } else {
            response.url.clone()
        };
        let host = host_of_url(&url);
        let location = response.header("location").map(str::to_owned);
        hops.push(RedirectHop {
            url: url.clone(),
            status: response.status,
            location: location.clone(),
            host: host.clone(),
            failed: false,
        });

        if (300..400).contains(&response.status)
            && let Some(location) = location.as_deref()
        {
            let next = match Url::parse(&url).and_then(|base| base.join(location)) {
                Ok(next) => next.to_string(),
                Err(_) => {
                    return Discovery {
                        hops,
                        final_url: url.clone(),
                        final_host: host.clone(),
                        final_tls: None,
                        stop: Some(RedirectStop {
                            kind: StopKind::BadLocation,
                            url: location.to_owned(),
                            host,
                            code: None,
                            message: Some("The redirect target could not be read.".to_owned()),
                        }),
                    };
                }
            };
            // Every hop restarts at the guard: a public host that redirects to 10.0.0.1 must not
            // make this service dial the LAN.
            if let Some(blocked) = connector.guard_hop(&next) {
                return Discovery {
                    hops,
                    final_url: next.clone(),
                    final_host: host_of_url(&next),
                    final_tls: None,
                    stop: Some(RedirectStop {
                        kind: StopKind::Blocked,
                        url: next.clone(),
                        host: host_of_url(&next),
                        code: Some(blocked.code_str().to_owned()),
                        message: Some(blocked.message),
                    }),
                };
            }
            if seen.contains(&normalise_url(&next)) {
                return Discovery {
                    hops,
                    final_url: next.clone(),
                    final_host: host_of_url(&next),
                    final_tls: None,
                    stop: Some(RedirectStop {
                        kind: StopKind::Loop,
                        url: next.clone(),
                        host: host_of_url(&next),
                        code: None,
                        message: Some("The redirect chain loops.".to_owned()),
                    }),
                };
            }
            current = next;
            continue;
        }

        // The certificate read off this response's own socket is the one a browser validates here,
        // so no second handshake is opened when it is available.
        return Discovery {
            hops,
            final_url: url,
            final_host: host,
            final_tls: response.tls,
            stop: None,
        };
    }

    Discovery::simple(
        hops,
        &current,
        StopKind::TooMany,
        current.clone(),
        None,
        &format!("More than {} redirects.", crate::ports::MAX_REDIRECTS),
    )
}

fn has_scheme(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some(colon) = value.find("://") else {
        return false;
    };
    if colon == 0 {
        return false;
    }
    let scheme = &bytes[..colon];
    scheme[0].is_ascii_alphabetic()
        && scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
}

// --- redirect-aware assembly -------------------------------------------------------------------

fn problem_clause_for(analysis: &TlsAnalysis) -> &'static str {
    let worst = analysis
        .findings
        .iter()
        .find(|finding| state_matches_level(analysis.state, finding.level))
        .or_else(|| {
            analysis
                .findings
                .iter()
                .find(|finding| matches!(finding.level, Level::Fail | Level::Warn))
        });
    worst
        .and_then(|finding| problem_clause(&finding.code))
        .unwrap_or("has a certificate problem")
}

/// One sentence that names the address that actually failed. When both ends are healthy the final
/// host's own summary already says the right thing, so it is reused rather than rewritten.
fn redirect_summary(
    typed: &TlsAnalysis,
    final_analysis: &TlsAnalysis,
    typed_host: &str,
    final_host: &str,
) -> String {
    if final_analysis.state == State::Fail {
        return format!(
            "The certificate at {final_host} {}, so the page a visitor lands on shows a browser warning.",
            problem_clause_for(final_analysis)
        );
    }
    if typed.state == State::Fail {
        return format!(
            "The certificate at {typed_host} {}, so a visitor sees a browser warning before the redirect to {final_host} even starts.",
            problem_clause_for(typed)
        );
    }
    if final_analysis.state == State::Warn {
        return format!(
            "The certificate at {final_host} {}, so the page a visitor lands on still loads but needs fixing soon.",
            problem_clause_for(final_analysis)
        );
    }
    if typed.state == State::Warn {
        return format!(
            "The certificate at {typed_host} {}, and it is the first thing a visitor meets before the redirect to {final_host}.",
            problem_clause_for(typed)
        );
    }
    final_analysis.summary.clone()
}

fn certificate_line(analysis: &TlsAnalysis) -> String {
    let issued = analysis
        .evidence
        .iter()
        .find(|row| row.label == "issued to");
    let until = analysis
        .evidence
        .iter()
        .find(|row| row.label == "valid until");
    let mut parts = Vec::new();
    if let Some(row) = issued {
        parts.push(format!("issued to {}", row.value));
    }
    if let Some(row) = until {
        let until_text: String = row.value.chars().take(10).collect();
        parts.push(format!("valid until {until_text}"));
    }
    if parts.is_empty() {
        "read, but nothing usable in it".to_owned()
    } else {
        parts.join(", ")
    }
}

fn redirect_line(hops: &[RedirectHop]) -> String {
    if hops.is_empty() {
        return "none".to_owned();
    }
    let mut trail: Vec<&str> = Vec::new();
    for hop in hops {
        let name = hop.host.as_deref().unwrap_or(&hop.url);
        if trail.last() != Some(&name) {
            trail.push(name);
        }
    }
    let count = hops.len();
    format!(
        "{} ({count} request{})",
        trail.join(" -> "),
        if count == 1 { "" } else { "s" }
    )
}

fn describe_hop_failure(code: Option<&str>) -> &'static str {
    match code {
        Some("tls_expired") => "its certificate has expired",
        Some("tls_invalid") => "its certificate cannot be verified",
        Some("timeout") => "it did not answer in time",
        Some("refused") => "the server refused the connection",
        Some("dns_nxdomain") => "that name did not resolve",
        _ => "the connection failed",
    }
}

/// guardHop's messages are written for the form ("Enter a domain name, not an IP address"), which
/// reads wrongly when the address came from a redirect. Say why this service will not follow it.
fn describe_blocked_target(code: Option<&str>) -> &'static str {
    match code {
        Some("ip_literal") => "it points at a bare IP address rather than a domain name",
        Some("private_host") => "it is a private address",
        Some("bad_port") => "it uses a port this tool will not open",
        Some("bad_scheme") => "it is not an http or https address",
        _ => "this tool will not open it",
    }
}

/// The check entry point: read the typed host's certificate, find where a browser would end up,
/// then judge the certificate at that address too. A failed handshake on the typed host still
/// yields `not-evaluated` with the reason — never `fail`.
pub async fn check_tls<C: Connector + ?Sized>(
    host: &str,
    connector: &C,
    now_ms: i64,
) -> CheckOutput {
    let typed_info = match connector.inspect_tls(host, &InspectSpec::default()).await {
        Ok(info) => info,
        Err(err) => {
            return CheckOutput {
                state: State::NotEvaluated,
                summary: describe_handshake_error(&err),
                evidence: vec![Evidence::new("address", host)],
                findings: Vec::new(),
            };
        }
    };

    let typed_host = if typed_info.host.is_empty() {
        host.to_ascii_lowercase()
    } else {
        typed_info.host.to_ascii_lowercase()
    };
    let typed = summarise_tls(&typed_info, Some(&typed_host), now_ms);

    let discovery = discover_final_host(&typed_host, connector).await;
    let final_host = discovery
        .final_host
        .clone()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| typed_host.clone());
    let crossed = final_host != typed_host;

    let mut final_info: Option<TlsInfo> = None;
    let mut stop = discovery.stop.clone();

    if crossed && stop.is_none() {
        if let Some(final_tls) = discovery.final_tls.clone() {
            final_info = Some(TlsInfo {
                host: final_host.clone(),
                port: 443,
                address: String::new(),
                alpn: None,
                cipher: None,
                chain: final_tls.chain.clone(),
                cert: Some(final_tls),
                chain_der: Vec::new(),
            });
        } else if scheme_of_url(&discovery.final_url).as_deref() == Some("https") {
            // No certificate rode back on the redirect's own socket. This is the one extra
            // handshake the check is allowed, and it is only spent when the final address is https.
            match connector
                .inspect_tls(&final_host, &InspectSpec::default())
                .await
            {
                Ok(info) => final_info = Some(info),
                Err(err) => {
                    stop = Some(RedirectStop {
                        kind: StopKind::HopError,
                        url: discovery.final_url.clone(),
                        host: Some(final_host.clone()),
                        code: Some(if err.code_str().is_empty() {
                            "request_failed".to_owned()
                        } else {
                            err.code_str().to_owned()
                        }),
                        message: Some(if err.message.is_empty() {
                            "The request failed.".to_owned()
                        } else {
                            err.message.clone()
                        }),
                    });
                }
            }
        }
    } else if crossed
        && let Some(current_stop) = stop.as_ref()
        && current_stop.kind == StopKind::HopError
        && current_stop.host.as_deref() != Some(typed_host.as_str())
        && current_stop
            .code
            .as_deref()
            .is_some_and(|code| TLS_FAILURE_CODES.contains(&code))
    {
        // The chain died on a certificate error at a redirect target. Read that certificate anyway
        // (rejectUnauthorized is off in inspectTls) so the report can say why it is broken instead
        // of only that something went wrong.
        let stop_host = current_stop.host.clone().unwrap_or_default();
        final_info = connector
            .inspect_tls(&stop_host, &InspectSpec::default())
            .await
            .ok();
    }

    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();

    // --- both ends read: judge the final certificate, still show the typed one ------------------
    if crossed && let Some(info) = final_info.as_ref() {
        let final_analysis = summarise_tls(info, Some(&final_host), now_ms);

        findings.extend(final_analysis.findings.iter().cloned());
        // The typed certificate is the first thing a visitor meets, so its problems still count.
        // Its 'all good' rows would only repeat the final host's, so they are summarised in one
        // line. Identical messages (two hosts on the same misconfigured server) are collapsed.
        let mut seen_keys: Vec<String> = findings
            .iter()
            .map(|finding| format!("{}|{}", finding.code, finding.message))
            .collect();
        for finding in &typed.findings {
            if finding.level == Level::Ok {
                continue;
            }
            let key = format!("{}|{}", finding.code, finding.message);
            if seen_keys.contains(&key) {
                continue;
            }
            seen_keys.push(key);
            findings.push(finding.clone());
        }
        if typed.state == State::Ok {
            findings.push(Finding::new(
                Level::Ok,
                "tls_redirect_typed_ok",
                format!(
                    "The address you typed ({typed_host}) redirects to {final_host}, and its own certificate is also valid."
                ),
            ));
        }

        let checked_at = if discovery.final_url.is_empty() {
            final_host.clone()
        } else {
            discovery.final_url.clone()
        };
        evidence.push(Evidence::new("checked at", checked_at));
        evidence.push(Evidence {
            label: "typed address".to_owned(),
            value: typed_host.clone(),
            note: Some("where the check started, before any redirect".to_owned()),
        });
        evidence.extend(final_analysis.evidence.iter().cloned());
        evidence.push(Evidence {
            label: "certificate at typed address".to_owned(),
            value: certificate_line(&typed),
            note: Some(format!(
                "{typed_host}, read before the redirect was followed"
            )),
        });
        evidence.push(Evidence::new("redirects", redirect_line(&discovery.hops)));

        let state = worst_level(&findings);
        return CheckOutput {
            state,
            summary: redirect_summary(&typed, &final_analysis, &typed_host, &final_host),
            evidence,
            findings,
        };
    }

    // --- the redirect could not be followed, or landed somewhere without a certificate ---------
    findings.extend(typed.findings.iter().cloned());
    evidence.push(Evidence::new(
        "checked at",
        if crossed || discovery.final_url.is_empty() {
            typed_host.clone()
        } else {
            discovery.final_url.clone()
        },
    ));
    evidence.extend(typed.evidence.iter().cloned());
    let saw_redirect = discovery
        .hops
        .iter()
        .any(|hop| hop.location.as_deref().is_some_and(|l| !l.is_empty()));
    evidence.push(Evidence::new(
        "redirects",
        if saw_redirect {
            redirect_line(&discovery.hops)
        } else {
            "none".to_owned()
        },
    ));

    let mut summary = typed.summary.clone();

    if let Some(current_stop) = stop.as_ref() {
        match current_stop.kind {
            StopKind::Blocked => {
                findings.push(Finding::new(
                    Level::Info,
                    "tls_redirect_unchecked",
                    format!(
                        "The site redirects to {}, but {}, so the certificate there was not checked. The verdict above is for {typed_host} only.",
                        current_stop.url,
                        describe_blocked_target(current_stop.code.as_deref())
                    ),
                ));
            }
            StopKind::HopError => {
                let stop_host = current_stop.host.clone().unwrap_or_default();
                let at_typed_host = stop_host == typed_host;
                let stop_is_tls_failure = current_stop
                    .code
                    .as_deref()
                    .is_some_and(|code| TLS_FAILURE_CODES.contains(&code));
                if !at_typed_host && stop_is_tls_failure {
                    // The browser stops at that hop with a warning, so this is a real fault — not
                    // "skipped".
                    findings.push(
                        Finding::new(
                            Level::Fail,
                            "tls_redirect_hop_failed",
                            format!(
                                "The redirect to {stop_host} stops at a certificate warning because {}, so a visitor never reaches the page.",
                                describe_hop_failure(current_stop.code.as_deref())
                            ),
                        )
                        .with_fix("Fix the certificate at that address, or stop redirecting to it."),
                    );
                    summary = format!(
                        "The redirect to {stop_host} stops at a certificate warning, so a visitor never reaches the page."
                    );
                } else if !at_typed_host || typed.state != State::Fail {
                    let where_to = if stop_host.is_empty() {
                        current_stop.url.clone()
                    } else {
                        stop_host
                    };
                    findings.push(Finding::new(
                        Level::Info,
                        "tls_redirect_unchecked",
                        format!(
                            "The redirect to {where_to} could not be followed ({}), so the certificate there was not checked. The verdict above is for {typed_host} only.",
                            describe_hop_failure(current_stop.code.as_deref())
                        ),
                    ));
                }
            }
            StopKind::Loop | StopKind::TooMany => {
                findings.push(Finding::new(
                    Level::Info,
                    "tls_redirect_unresolved",
                    format!(
                        "The site redirects in a loop and never reaches a page, so only the certificate at {typed_host} was judged."
                    ),
                ));
            }
            StopKind::Timeout => {
                findings.push(Finding::new(
                    Level::Info,
                    "tls_redirect_unchecked",
                    format!(
                        "The redirect chain did not finish in time, so the certificate at the address a visitor lands on was not checked. The verdict above is for {typed_host} only."
                    ),
                ));
            }
            StopKind::BadLocation => {
                findings.push(Finding::new(
                    Level::Info,
                    "tls_redirect_unchecked",
                    format!(
                        "The redirect target could not be read, so the certificate at the address a visitor lands on was not checked. The verdict above is for {typed_host} only."
                    ),
                ));
            }
        }
    } else if crossed {
        // It reached the end, but the end is plain http: there is no certificate there to judge.
        // The http check owns the downgrade verdict; this one only records that nothing was measured.
        findings.push(Finding::new(
            Level::Info,
            "tls_final_not_https",
            format!(
                "The site redirects visitors to {}, which is plain http, so there is no certificate at the address they end on.",
                discovery.final_url
            ),
        ));
        summary = if typed.state == State::Ok {
            format!(
                "The certificate at {typed_host} is valid, but the site sends visitors on to {} over plain http, where there is no certificate.",
                discovery.final_url
            )
        } else {
            format!(
                "The certificate at {typed_host} {}, and the site then sends visitors to {} over plain http.",
                problem_clause_for(&typed),
                discovery.final_url
            )
        };
    }

    let state = worst_level(&findings);
    CheckOutput {
        state,
        summary,
        evidence,
        findings,
    }
}
