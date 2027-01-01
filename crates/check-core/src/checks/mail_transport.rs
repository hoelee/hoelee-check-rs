//! mail-transport — the three records that sit NEXT TO SPF, DKIM and DMARC, and that almost no
//! Malaysian SME has published: MTA-STS (a TXT record that promises a policy file, plus the policy
//! file itself over HTTPS), TLS-RPT (the reporting address for failed TLS delivery) and BIMI
//! (a logo for the inbox, which only counts when DMARC is actually enforcing).
//!
//! A `_mta-sts` TXT record on its own protects nothing: it only points at
//! `https://mta-sts.<domain>/.well-known/mta-sts.txt`, and the mode lives in that file. So this
//! module never says "MTA-STS is protecting you" off the TXT alone — it says what it read, and
//! names the file when it read the file. When the file cannot be fetched (timeout, WAF, refused
//! connection) the answer is `not-evaluated` with the reason code, never a finding.
//!
//! Budget: four DNS TXT queries and at most ONE outbound HTTPS request (the policy file, 32 KB,
//! 3 s). Nothing else leaves this process.
//!
//! Port of the oracle's `src/checks/mail-transport.mjs`.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::checks::mail_auth::{DmarcParsed, parse_dmarc, registrable_apex};
use crate::model::{CheckOutput, Evidence, Finding, Level, State};
use crate::ports::{Connector, DnsResolver, RequestSpec};

pub const MTA_STS_NAME: &str = "_mta-sts";
pub const TLS_RPT_NAME: &str = "_smtp._tls";
pub const BIMI_NAME: &str = "default._bimi";
pub const DMARC_NAME: &str = "_dmarc";

pub const POLICY_HOST_PREFIX: &str = "mta-sts";
pub const POLICY_PATH: &str = "/.well-known/mta-sts.txt";
pub const POLICY_TIMEOUT_MS: u64 = 3_000;
pub const POLICY_MAX_BYTES: usize = 32 * 1024;
/// One request, and only when a valid `_mta-sts` TXT record exists to justify it.
pub const REQUEST_BUDGET: usize = 1;

const POLICY_ACCEPT: &str = "text/plain, text/*;q=0.9";

/// A name that exists with no record of this type answers with one of these: "empty", not "broken".
const EMPTY_CODES: [&str; 5] = ["ENODATA", "ENOTFOUND", "NXDOMAIN", "ENONAME", "NOTFOUND"];
/// "I could not find out" — never a finding against the visitor's domain.
const TRANSIENT_CODES: [&str; 15] = [
    "ESERVFAIL",
    "SERVFAIL",
    "ETIMEOUT",
    "ETIMEDOUT",
    "EAI_AGAIN",
    "ECONNREFUSED",
    "ECONNRESET",
    "EREFUSED",
    "REFUSED",
    "TIMEOUT",
    "ERESOLVE",
    "EBADRESP",
    "EFORMERR",
    "ENOTIMP",
    "UNKNOWN",
];

const POLICY_REASONS: [(&str, &str); 9] = [
    ("timeout", "did not answer within 3 seconds"),
    ("refused", "refused the connection"),
    ("request_failed", "could not be reached"),
    ("dns_nxdomain", "does not resolve"),
    (
        "tls_invalid",
        "has a certificate that could not be verified",
    ),
    ("tls_expired", "has an expired certificate"),
    ("bad_port", "would need a port this tool does not open"),
    ("private_host", "resolves to a private address"),
    ("too_many_redirects", "redirected too many times"),
];

fn policy_reason_for(code: &str) -> Option<&'static str> {
    POLICY_REASONS
        .iter()
        .find(|(candidate, _)| *candidate == code)
        .map(|(_, reason)| *reason)
}

// ---------------------------------------------------------------------------
// record parsing (pure)
// ---------------------------------------------------------------------------

/// `String(record ?? '').trim()` of a list of records, empties dropped.
fn clean_records(records: &[String]) -> Vec<String> {
    records
        .iter()
        .map(|record| record.trim().to_owned())
        .filter(|record| !record.is_empty())
        .collect()
}

/// Does `record` match `/^<tag>(\s*;|\s|$)/i`?
fn has_version_tag(record: &str, tag: &str) -> bool {
    if record.len() < tag.len()
        || !record.as_bytes()[..tag.len()].eq_ignore_ascii_case(tag.as_bytes())
    {
        return false;
    }
    match record[tag.len()..].chars().next() {
        None => true,
        Some(';') => true,
        Some(ch) => ch.is_whitespace(),
    }
}

/// Split `k=v; k=v` into a lowercase-keyed tag bag. Shared by all three record types.
pub fn parse_tags(record: &str) -> BTreeMap<String, String> {
    let mut tags: BTreeMap<String, String> = BTreeMap::new();
    for part in record.split(';') {
        let Some(equals) = part.find('=') else {
            continue;
        };
        if equals == 0 {
            continue;
        }
        let key = part[..equals].trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        tags.insert(key, part[equals + 1..].trim().to_owned());
    }
    tags
}

/// Parse the `_mta-sts` TXT record. It carries a version and an id — nothing about enforcement.
/// `valid` means "this is an MTA-STS record at all", which is the only thing the TXT can prove.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MtaStsTxt {
    pub present: bool,
    pub valid: bool,
    pub id: Option<String>,
    pub record: Option<String>,
    pub count: usize,
    pub stray: usize,
}

pub fn parse_mta_sts_txt(records: &[String]) -> MtaStsTxt {
    let list = clean_records(records);
    let candidates: Vec<&String> = list
        .iter()
        .filter(|record| has_version_tag(record, "v=stsv1"))
        .collect();
    let record = candidates
        .first()
        .map(|record| (*record).clone())
        .or_else(|| list.first().cloned());
    let tags = record.as_deref().map(parse_tags).unwrap_or_default();
    let id = tags.get("id").filter(|id| !id.is_empty()).cloned();

    MtaStsTxt {
        present: !list.is_empty(),
        valid: !candidates.is_empty(),
        id,
        record: candidates.first().map(|record| (*record).clone()),
        count: candidates.len(),
        stray: list.len() - candidates.len(),
    }
}

/// Parse the policy FILE (`https://mta-sts.<domain>/.well-known/mta-sts.txt`).
///
/// `is_policy` is the only claim a fetch can make on its own: the body starts with
/// `version: STSv1`. `valid` adds the three things RFC 8461 requires for the policy to be usable —
/// a known mode, a numeric max_age, and at least one mx host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MtaStsPolicy {
    pub is_policy: bool,
    pub valid: bool,
    pub version: Option<String>,
    pub mode: Option<String>,
    pub mode_known: bool,
    pub max_age: Option<u64>,
    pub mx: Vec<String>,
    pub unknown: BTreeMap<String, String>,
    pub lines: usize,
}

pub fn parse_mta_sts_policy(text: &str) -> MtaStsPolicy {
    let mut out = MtaStsPolicy::default();
    if text.trim().is_empty() {
        return out;
    }

    for raw_line in text.split('\n') {
        // `/r?\n/` — split on \n, trimming the \r off the end.
        let raw_line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(colon) = line.find(':') else {
            continue;
        };
        if colon == 0 {
            continue;
        }
        let key = line[..colon].trim().to_ascii_lowercase();
        let value = line[colon + 1..].trim();
        if key.is_empty() {
            continue;
        }
        out.lines += 1;

        match key.as_str() {
            "version" => out.version = Some(value.to_owned()),
            "mode" => out.mode = Some(value.to_ascii_lowercase()),
            "max_age" => {
                out.max_age = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                    value.parse::<u64>().ok()
                } else {
                    None
                };
            }
            "mx" => {
                let host = value.to_ascii_lowercase();
                let host = host.strip_suffix('.').unwrap_or(&host).to_owned();
                if !host.is_empty() && !out.mx.contains(&host) {
                    out.mx.push(host);
                }
            }
            _ => {
                out.unknown.insert(key, value.to_owned());
            }
        }
    }

    out.is_policy = out
        .version
        .as_deref()
        .map(|version| version.eq_ignore_ascii_case("stsv1"))
        .unwrap_or(false);
    out.mode_known = matches!(
        out.mode.as_deref(),
        Some("enforce") | Some("testing") | Some("none")
    );
    out.valid = out.is_policy && out.mode_known && out.max_age.is_some() && !out.mx.is_empty();
    out
}

/// Parse `_smtp._tls` (TLS-RPT, RFC 8460). `rua` is the reporting address, and it is required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsRptTxt {
    pub present: bool,
    pub valid: bool,
    pub record: Option<String>,
    pub rua: Vec<String>,
    pub count: usize,
    pub stray: usize,
}

pub fn parse_tls_rpt_txt(records: &[String]) -> TlsRptTxt {
    let list = clean_records(records);
    let candidates: Vec<&String> = list
        .iter()
        .filter(|record| has_version_tag(record, "v=tlsrptv1"))
        .collect();
    let record = candidates.first().map(|record| (*record).clone());
    let tags = record.as_deref().map(parse_tags).unwrap_or_default();
    let rua: Vec<String> = tags
        .get("rua")
        .map(|raw| {
            raw.split(',')
                .map(|part| part.trim().to_owned())
                .filter(|part| !part.is_empty())
                .collect()
        })
        .unwrap_or_default();

    TlsRptTxt {
        present: !list.is_empty(),
        valid: !candidates.is_empty() && !rua.is_empty(),
        record,
        rua,
        count: candidates.len(),
        stray: list.len() - candidates.len(),
    }
}

/// Parse `default._bimi` (BIMI). `l` is the logo, `a` the optional VMC certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BimiTxt {
    pub present: bool,
    pub valid: bool,
    pub record: Option<String>,
    pub location: Option<String>,
    pub authority: Option<String>,
    pub count: usize,
    pub stray: usize,
}

pub fn parse_bimi_txt(records: &[String]) -> BimiTxt {
    let list = clean_records(records);
    let candidates: Vec<&String> = list
        .iter()
        .filter(|record| has_version_tag(record, "v=bimi1"))
        .collect();
    let record = candidates.first().map(|record| (*record).clone());
    let tags = record.as_deref().map(parse_tags).unwrap_or_default();
    let location = tags.get("l").filter(|l| !l.is_empty()).cloned();
    let authority = tags.get("a").filter(|a| !a.is_empty()).cloned();

    BimiTxt {
        present: !list.is_empty(),
        valid: !candidates.is_empty() && location.is_some(),
        record,
        location,
        authority,
        count: candidates.len(),
        stray: list.len() - candidates.len(),
    }
}

// ---------------------------------------------------------------------------
// gather
// ---------------------------------------------------------------------------

pub fn policy_url(domain: &str) -> String {
    format!("https://{POLICY_HOST_PREFIX}.{domain}{POLICY_PATH}")
}

#[derive(Debug, Clone)]
struct TxtAnswer {
    ok: bool,
    records: Vec<String>,
    code: Option<String>,
}

async fn query_txt<D: DnsResolver + ?Sized>(dns: &D, host: &str) -> TxtAnswer {
    match dns.resolve_txt(host).await {
        Ok(raw) => TxtAnswer {
            ok: true,
            records: raw.iter().map(|chunks| chunks.concat()).collect(),
            code: None,
        },
        Err(error) => {
            let code = error.code().to_owned();
            if error.is_empty_answer() || EMPTY_CODES.contains(&code.as_str()) {
                return TxtAnswer {
                    ok: true,
                    records: Vec::new(),
                    code: Some(code),
                };
            }
            TxtAnswer {
                ok: false,
                records: Vec::new(),
                code: Some(code),
            }
        }
    }
}

fn is_transient(code: &str) -> bool {
    TRANSIENT_CODES.contains(&code)
}

/// `{checked, code, …parse}` — the TXT side of one record family.
#[derive(Debug, Clone)]
pub struct MtaStsAnswer {
    pub checked: bool,
    pub code: Option<String>,
    pub txt: MtaStsTxt,
}

#[derive(Debug, Clone)]
pub struct TlsRptAnswer {
    pub checked: bool,
    pub code: Option<String>,
    pub txt: TlsRptTxt,
}

#[derive(Debug, Clone)]
pub struct BimiAnswer {
    pub checked: bool,
    pub code: Option<String>,
    pub txt: BimiTxt,
}

#[derive(Debug, Clone)]
pub struct DmarcAnswer {
    pub checked: bool,
    pub code: Option<String>,
    pub record: Option<String>,
    pub parsed: Option<DmarcParsed>,
}

/// What `readPolicy()` produced.
#[derive(Debug, Clone, Default)]
pub struct PolicyRead {
    /// `ok`, `missing`, `not-read`, `skipped`
    pub kind: String,
    pub attempted: bool,
    pub ok: bool,
    pub code: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    pub truncated: bool,
    pub parsed: Option<MtaStsPolicy>,
    pub location: Option<String>,
}

impl PolicyRead {
    fn skipped() -> Self {
        PolicyRead {
            kind: "skipped".to_owned(),
            ..PolicyRead::default()
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransportFatal {
    pub code: String,
    pub transient: bool,
}

#[derive(Debug, Clone)]
pub struct GatheredMailTransport {
    pub domain: String,
    pub mta_sts: MtaStsAnswer,
    pub tls_rpt: TlsRptAnswer,
    pub bimi: BimiAnswer,
    pub dmarc: DmarcAnswer,
    pub policy: PolicyRead,
    pub fatal: Option<TransportFatal>,
}

/// Read the policy file. Exactly one request, 32 KB and 3 s, `Accept: text/plain`.
async fn read_policy<C: Connector + ?Sized>(domain: &str, request: &C) -> PolicyRead {
    let url = policy_url(domain);
    let spec = RequestSpec {
        method: "GET",
        accept: Some(POLICY_ACCEPT),
        accept_encoding: None,
        user_agent: None,
        timeout_ms: Some(POLICY_TIMEOUT_MS),
        max_bytes: Some(POLICY_MAX_BYTES),
    };
    let response = match request.request_once(&url, &spec).await {
        Ok(response) => response,
        Err(err) => {
            let code = err.code_str().to_ascii_lowercase();
            let missing = ["dns_nxdomain", "tls_invalid", "tls_expired"].contains(&code.as_str());
            return PolicyRead {
                attempted: true,
                ok: false,
                kind: if missing { "missing" } else { "not-read" }.to_owned(),
                code: Some(code),
                url: Some(url),
                ..PolicyRead::default()
            };
        }
    };

    let status = response.status;
    let body = response.body.clone();
    let truncated = response.truncated;
    let base = || PolicyRead {
        attempted: true,
        ok: false,
        url: Some(url.clone()),
        status: Some(status),
        truncated,
        ..PolicyRead::default()
    };

    if (200..300).contains(&status) {
        let parsed = parse_mta_sts_policy(&body);
        if parsed.is_policy {
            return PolicyRead {
                kind: "ok".to_owned(),
                ok: true,
                code: None,
                parsed: Some(parsed),
                ..base()
            };
        }
        return PolicyRead {
            kind: "missing".to_owned(),
            code: Some("not_a_policy".to_owned()),
            parsed: Some(parsed),
            ..base()
        };
    }
    if (300..400).contains(&status) {
        let location = response
            .headers
            .get("location")
            .and_then(|values| values.first())
            .cloned();
        return PolicyRead {
            kind: "missing".to_owned(),
            code: Some("redirect".to_owned()),
            location,
            ..base()
        };
    }
    if status == 404 || status == 410 {
        return PolicyRead {
            kind: "missing".to_owned(),
            code: Some(format!("http_{status}")),
            ..base()
        };
    }
    if status == 401 || status == 403 || status == 407 || status == 429 || status >= 500 {
        return PolicyRead {
            kind: "not-read".to_owned(),
            code: Some(format!("http_{status}")),
            ..base()
        };
    }
    PolicyRead {
        kind: "missing".to_owned(),
        code: Some(format!("http_{status}")),
        ..base()
    }
}

async fn gather<D: DnsResolver + ?Sized, C: Connector + ?Sized>(
    domain: &str,
    dns: &D,
    request: &C,
) -> GatheredMailTransport {
    // The oracle fires these together with `Promise.all`; the recorded queue is keyed per
    // `(op, name)`, so sequential awaits read the same answers in the same order.
    let mta_answer = query_txt(dns, &format!("{MTA_STS_NAME}.{domain}")).await;
    let tls_answer = query_txt(dns, &format!("{TLS_RPT_NAME}.{domain}")).await;
    let bimi_answer = query_txt(dns, &format!("{BIMI_NAME}.{domain}")).await;
    let dmarc_answer = query_txt(dns, &format!("{DMARC_NAME}.{domain}")).await;

    let mta_sts = MtaStsAnswer {
        checked: mta_answer.ok,
        code: mta_answer.code.clone(),
        txt: parse_mta_sts_txt(&mta_answer.records),
    };
    let tls_rpt = TlsRptAnswer {
        checked: tls_answer.ok,
        code: tls_answer.code.clone(),
        txt: parse_tls_rpt_txt(&tls_answer.records),
    };
    let bimi = BimiAnswer {
        checked: bimi_answer.ok,
        code: bimi_answer.code.clone(),
        txt: parse_bimi_txt(&bimi_answer.records),
    };

    let dmarc_record = dmarc_answer
        .records
        .iter()
        .find(|record| has_version_tag(record.trim(), "v=dmarc1"))
        .cloned();
    let dmarc = DmarcAnswer {
        checked: dmarc_answer.ok,
        code: dmarc_answer.code.clone(),
        record: dmarc_record.clone(),
        parsed: dmarc_record.as_deref().map(parse_dmarc),
    };

    let mut gathered = GatheredMailTransport {
        domain: domain.to_owned(),
        mta_sts,
        tls_rpt,
        bimi,
        dmarc,
        policy: PolicyRead::skipped(),
        fatal: None,
    };

    // Nothing was readable at all: a resolver refusal is a statement about our resolver, not the
    // site.
    if !mta_answer.ok && !tls_answer.ok && !bimi_answer.ok {
        let code = mta_answer
            .code
            .clone()
            .or(tls_answer.code.clone())
            .or(bimi_answer.code.clone())
            .unwrap_or_else(|| "UNKNOWN".to_owned());
        gathered.fatal = Some(TransportFatal {
            transient: is_transient(&code),
            code,
        });
        return gathered;
    }

    // The one outbound request, and only when a valid record exists to justify it.
    if gathered.mta_sts.checked && gathered.mta_sts.txt.valid {
        gathered.policy = read_policy(domain, request).await;
    }

    gathered
}

// ---------------------------------------------------------------------------
// summary (pure)
// ---------------------------------------------------------------------------

fn list_clause(names: &[String]) -> String {
    match names.len() {
        0 => String::new(),
        1 => names[0].clone(),
        2 => format!("{} and {}", names[0], names[1]),
        _ => {
            let head = names[..names.len() - 1].join(", ");
            format!("{head} and {}", names[names.len() - 1])
        }
    }
}

/// `policyReason(policy)` — a predicate after the policy URL in a sentence.
fn policy_reason(policy: &PolicyRead) -> String {
    if let Some(code) = policy.code.as_deref()
        && let Some(reason) = policy_reason_for(code)
    {
        return reason.to_owned();
    }
    match policy.code.as_deref() {
        Some("not_a_policy") => "answered without a version: STSv1 line".to_owned(),
        Some("redirect") => format!(
            "redirected (HTTP {}) instead of serving the policy",
            policy.status.unwrap_or(0)
        ),
        Some("http_404") | Some("http_410") => {
            format!("is not there (HTTP {})", policy.status.unwrap_or(0))
        }
        _ => match policy.status {
            Some(status) => format!("answered HTTP {status}"),
            None => "could not be read".to_owned(),
        },
    }
}

/// ONE plain-English sentence. No score, no delivery promise, and no claim that a TXT record
/// protects anything on its own.
pub fn build_summary(
    domain: &str,
    mta_sts: &MtaStsAnswer,
    policy: &PolicyRead,
    tls_rpt: &TlsRptAnswer,
    bimi: &BimiAnswer,
    dmarc_enforced: bool,
    fatal_code: Option<&str>,
) -> String {
    if let Some(code) = fatal_code {
        return format!(
            "We could not read the mail transport records for {domain} just now ({code}), so this is not a verdict — try again in a minute."
        );
    }

    let mut others: Vec<String> = Vec::new();
    if tls_rpt.txt.present && tls_rpt.txt.valid {
        others.push("TLS-RPT".to_owned());
    }
    if bimi.txt.present && bimi.txt.valid {
        others.push("BIMI".to_owned());
    }

    if !mta_sts.checked {
        return format!(
            "We could not read the _mta-sts record for {domain} just now ({}), so MTA-STS is unknown rather than missing.",
            mta_sts.code.as_deref().unwrap_or("DNS error")
        );
    }

    if mta_sts.txt.present && mta_sts.txt.valid {
        if policy.kind == "not-read" {
            return format!(
                "Your _mta-sts record is published, but the policy file at {} could not be read from here ({}), so its mode is unchecked and this is not a verdict.",
                policy_url(domain),
                policy.code.as_deref().unwrap_or("")
            );
        }
        if policy.kind == "missing" {
            return format!(
                "Your _mta-sts record promises a policy, but {} {}, so mail servers ignore MTA-STS on this domain.",
                policy_url(domain),
                policy_reason(policy)
            );
        }
        if policy.ok
            && let Some(parsed) = policy.parsed.as_ref()
        {
            match parsed.mode.as_deref() {
                Some("enforce") => {
                    return format!(
                        "The MTA-STS policy file says mode=enforce, so mail servers that support MTA-STS will not quietly fall back to plain text when delivering to {domain}."
                    );
                }
                Some("testing") => {
                    return "The MTA-STS policy is published and in testing mode: senders report failures but still deliver, so this is progress rather than protection yet.".to_owned();
                }
                _ => {
                    return "The MTA-STS policy file is published but says mode=none, so it neither reports nor enforces anything.".to_owned();
                }
            }
        }
    }

    if mta_sts.txt.present && !mta_sts.txt.valid {
        return "A _mta-sts record is published but it does not start with v=STSv1, so mail servers ignore it.".to_owned();
    }

    if !others.is_empty() {
        let bimi_clause = if bimi.txt.present && bimi.txt.valid && !dmarc_enforced {
            ", and BIMI will not show until DMARC is set to quarantine or reject"
        } else {
            ""
        };
        return format!(
            "This domain publishes {} but no MTA-STS record, so a mail server can still be talked into delivering plain text{bimi_clause}.",
            list_clause(&others)
        );
    }

    "No MTA-STS, TLS-RPT or BIMI record is published, which is normal for a small business — MTA-STS is the one worth adding first, because it stops a silent downgrade to plain text.".to_owned()
}

// ---------------------------------------------------------------------------
// analysis (pure)
// ---------------------------------------------------------------------------

fn ev_note(label: &str, value: &str, note: Option<&str>) -> Evidence {
    Evidence {
        label: label.to_owned(),
        value: value.to_owned(),
        note: note.map(str::to_owned),
    }
}

/// Turn gathered answers into the card. Pure and synchronous: every fact it prints was already
/// returned by DNS or by the single policy fetch, and it says which one.
pub fn analyse_mail_transport(gathered: &GatheredMailTransport) -> CheckOutput {
    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();
    let add = |findings: &mut Vec<Finding>,
               level: Level,
               code: &str,
               message: String,
               fix: Option<&str>| {
        let mut finding = Finding::new(level, code, message);
        if let Some(fix) = fix {
            finding = finding.with_fix(fix);
        }
        findings.push(finding);
    };

    let domain = if gathered.domain.is_empty() {
        "this domain".to_owned()
    } else {
        gathered.domain.clone()
    };
    let mta_sts = &gathered.mta_sts;
    let tls_rpt = &gathered.tls_rpt;
    let bimi = &gathered.bimi;
    let dmarc = &gathered.dmarc;
    let policy = &gathered.policy;

    // ---- nothing readable at all -------------------------------------------------------------
    if let Some(fatal) = gathered.fatal.as_ref() {
        add(
            &mut findings,
            Level::Info,
            "dns_unavailable",
            format!(
                "The DNS for {domain} did not answer just now ({}), so none of MTA-STS, TLS-RPT or BIMI could be read. This is not a finding against the domain.",
                fatal.code
            ),
            Some("Try again in a minute."),
        );
        return CheckOutput {
            state: State::NotEvaluated,
            summary: build_summary(
                &domain,
                mta_sts,
                policy,
                tls_rpt,
                bimi,
                false,
                Some(&fatal.code),
            ),
            evidence: vec![Evidence::new("DNS", format!("unreadable ({})", fatal.code))],
            findings,
        };
    }

    // ---- MTA-STS -----------------------------------------------------------------------------
    let mut policy_state = "absent";
    if !mta_sts.checked {
        add(
            &mut findings,
            Level::Info,
            "mta_sts_not_checked",
            format!(
                "The _mta-sts record could not be read just now ({}), so MTA-STS is unknown rather than missing.",
                mta_sts.code.as_deref().unwrap_or("")
            ),
            None,
        );
        evidence.push(Evidence::new(
            "MTA-STS record",
            format!("not checked ({})", mta_sts.code.as_deref().unwrap_or("")),
        ));
        policy_state = "unknown";
    } else if !mta_sts.txt.present {
        add(
            &mut findings,
            Level::Info,
            "mta_sts_absent",
            "No MTA-STS record is published: a mail server can still be told to downgrade the connection to plain text, and publishing a policy stops that.".to_owned(),
            Some(&format!(
                "Publish a TXT record at _mta-sts.{domain} (v=STSv1; id=<a token you change when the policy changes>) and serve the policy at {}.",
                policy_url(&domain)
            )),
        );
        evidence.push(Evidence::new("MTA-STS record", "none"));
    } else if !mta_sts.txt.valid {
        let record = mta_sts
            .txt
            .record
            .as_deref()
            .unwrap_or("the record is empty");
        add(
            &mut findings,
            Level::Warn,
            "mta_sts_txt_malformed",
            format!(
                "A _mta-sts TXT record is published but it does not start with v=STSv1, so receivers ignore it: {record}."
            ),
            Some(
                "Rewrite the record as v=STSv1; id=<token>, then publish the policy file it points at.",
            ),
        );
        evidence.push(ev_note(
            "MTA-STS record",
            "malformed",
            mta_sts.txt.record.as_deref(),
        ));
    } else {
        if mta_sts.txt.count > 1 {
            add(
                &mut findings,
                Level::Warn,
                "mta_sts_txt_multiple",
                format!(
                    "{} _mta-sts records are published. RFC 8461 allows one, so receivers may ignore all of them.",
                    mta_sts.txt.count
                ),
                Some("Keep one v=STSv1 record and delete the others."),
            );
        }
        let note = match mta_sts.txt.id.as_deref() {
            Some(id) => format!("id={id}; this record only points at the policy file"),
            None => "this record only points at the policy file".to_owned(),
        };
        evidence.push(ev_note(
            "MTA-STS record",
            mta_sts.txt.record.as_deref().unwrap_or(""),
            Some(&note),
        ));
        policy_state = "published";
    }

    if mta_sts.checked && mta_sts.txt.valid {
        let url = policy_url(&domain);
        if policy.kind == "not-read" {
            let code = policy.code.as_deref().unwrap_or("");
            add(
                &mut findings,
                Level::Info,
                "mta_sts_policy_not_read",
                format!(
                    "The policy file at {url} could not be read from here ({code}), so its mode is unknown rather than absent."
                ),
                None,
            );
            evidence.push(ev_note(
                "MTA-STS policy",
                &format!("not read ({code})"),
                Some(&format!("the policy file {}", policy_reason(policy))),
            ));
            policy_state = "not-evaluated";
        } else if policy.truncated {
            let limit_kb = (POLICY_MAX_BYTES as f64 / 1024.0).round() as i64;
            add(
                &mut findings,
                Level::Info,
                "mta_sts_policy_truncated",
                format!(
                    "The policy file at {url} is larger than {limit_kb} KB and was only partly read, so its mode was not judged. Real policy files are a few hundred bytes."
                ),
                None,
            );
            evidence.push(ev_note(
                "MTA-STS policy",
                "only partly read",
                Some(&format!("the file is larger than {limit_kb} KB")),
            ));
            policy_state = "not-evaluated";
        } else if policy.kind == "missing" {
            let not_a_policy = policy.code.as_deref() == Some("not_a_policy");
            add(
                &mut findings,
                Level::Warn,
                if not_a_policy {
                    "mta_sts_policy_not_a_policy"
                } else {
                    "mta_sts_policy_missing"
                },
                if not_a_policy {
                    format!(
                        "The _mta-sts record promises a policy, but {url} answered without a version: STSv1 line, so senders treat the domain as having no policy."
                    )
                } else {
                    format!(
                        "The _mta-sts record promises a policy, but the file at {url} {}, so senders treat the domain as having no policy.",
                        policy_reason(policy)
                    )
                },
                Some(&format!(
                    "Serve the policy file at {url} with version: STSv1, mode: enforce, max_age: 86400 and one mx: line per mail host."
                )),
            );
            evidence.push(ev_note(
                "MTA-STS policy",
                &format!("missing ({})", policy.code.as_deref().unwrap_or("")),
                Some(&policy_reason(policy)),
            ));
            policy_state = "broken";
        } else if policy.ok
            && let Some(parsed) = policy.parsed.as_ref()
        {
            let max_age = match parsed.max_age {
                Some(age) => age.to_string(),
                None => "missing".to_owned(),
            };
            evidence.push(ev_note(
                "MTA-STS policy",
                &format!(
                    "mode={}, max_age={max_age}",
                    parsed.mode.as_deref().unwrap_or("unknown")
                ),
                Some(&if parsed.mx.is_empty() {
                    "no mx: line".to_owned()
                } else {
                    format!("mx: {}", parsed.mx.join(", "))
                }),
            ));

            // An incomplete policy is not honoured, so the mode it names is never reported as
            // being in force.
            let mut shape: Vec<String> = Vec::new();
            if !parsed.mode_known {
                shape.push(format!(
                    "a mode: line (found {})",
                    parsed.mode.as_deref().unwrap_or("none")
                ));
            }
            if parsed.max_age.is_none() {
                shape.push("a numeric max_age".to_owned());
            }
            if parsed.mx.is_empty() {
                shape.push("an mx: line".to_owned());
            }

            if !shape.is_empty() {
                policy_state = "broken";
                let even_though = match parsed.mode.as_deref() {
                    Some(mode) => format!(" even though it says mode={mode}"),
                    None => String::new(),
                };
                add(
                    &mut findings,
                    Level::Warn,
                    "mta_sts_policy_malformed",
                    format!(
                        "The policy file at {url} is missing {}, which RFC 8461 requires, so senders ignore the policy{even_though}.",
                        list_clause(&shape)
                    ),
                    Some(
                        "Serve version: STSv1, mode: enforce, max_age: 86400 and one mx: line per mail host that receives mail for this domain.",
                    ),
                );
            } else {
                match parsed.mode.as_deref() {
                    Some("enforce") => {
                        add(
                            &mut findings,
                            Level::Ok,
                            "mta_sts_mode_enforce",
                            format!(
                                "The policy file at {url} says mode=enforce, so senders that support MTA-STS will not fall back to an unencrypted connection to your mail hosts."
                            ),
                            None,
                        );
                        policy_state = "enforced";
                    }
                    Some("testing") => {
                        add(
                            &mut findings,
                            Level::Warn,
                            "mta_sts_mode_testing",
                            format!(
                                "The policy file at {url} says mode=testing: senders report delivery failures but still deliver, so the policy is published but not enforced yet."
                            ),
                            Some(
                                "Read the reports for a couple of weeks, then change mode: testing to mode: enforce.",
                            ),
                        );
                        policy_state = "testing";
                    }
                    _ => {
                        add(
                            &mut findings,
                            Level::Info,
                            "mta_sts_mode_none",
                            format!(
                                "The policy file at {url} says mode=none, which tells senders not to enforce anything — the record is published, but nothing is protected."
                            ),
                            None,
                        );
                        policy_state = "none";
                    }
                }
            }
        }
    }

    // ---- TLS-RPT -----------------------------------------------------------------------------
    if !tls_rpt.checked {
        add(
            &mut findings,
            Level::Info,
            "tls_rpt_not_checked",
            format!(
                "The _smtp._tls record could not be read just now ({}), so TLS reporting is unknown rather than missing.",
                tls_rpt.code.as_deref().unwrap_or("")
            ),
            None,
        );
        evidence.push(Evidence::new(
            "TLS-RPT record",
            format!("not checked ({})", tls_rpt.code.as_deref().unwrap_or("")),
        ));
    } else if !tls_rpt.txt.present {
        add(
            &mut findings,
            Level::Info,
            "tls_rpt_absent",
            "No TLS-RPT record is published, so nobody tells you when TLS delivery to your domain fails — the failures are silent.".to_owned(),
            Some(&format!(
                "Publish a TXT record at {TLS_RPT_NAME}.{domain}: v=TLSRPTv1; rua=mailto:tls-reports@{domain}"
            )),
        );
        evidence.push(Evidence::new("TLS-RPT record", "none"));
    } else if !tls_rpt.txt.valid {
        let record = tls_rpt
            .txt
            .record
            .as_deref()
            .unwrap_or("the record is empty");
        add(
            &mut findings,
            Level::Warn,
            "tls_rpt_no_rua",
            format!(
                "A _smtp._tls record is published but it has no usable rua= address, so the reports have nowhere to go: {record}."
            ),
            Some(&format!(
                "Rewrite it as v=TLSRPTv1; rua=mailto:tls-reports@{domain}"
            )),
        );
        evidence.push(ev_note(
            "TLS-RPT record",
            "no reporting address",
            tls_rpt.txt.record.as_deref(),
        ));
    } else {
        add(
            &mut findings,
            Level::Ok,
            "tls_rpt_published",
            format!(
                "TLS failure reports are sent to {}, read from the _smtp._tls record.",
                tls_rpt.txt.rua.join(", ")
            ),
            None,
        );
        evidence.push(Evidence::new("TLS-RPT record", tls_rpt.txt.rua.join(", ")));
    }

    // ---- BIMI --------------------------------------------------------------------------------
    let dmarc_enforced = dmarc.parsed.as_ref().is_some_and(|parsed| {
        parsed.valid
            && matches!(parsed.p.as_deref(), Some("quarantine") | Some("reject"))
            && parsed.pct >= 100
    });

    if !bimi.checked {
        add(
            &mut findings,
            Level::Info,
            "bimi_not_checked",
            format!(
                "The default._bimi record could not be read just now ({}), so BIMI is unknown rather than missing.",
                bimi.code.as_deref().unwrap_or("")
            ),
            None,
        );
        evidence.push(Evidence::new(
            "BIMI record",
            format!("not checked ({})", bimi.code.as_deref().unwrap_or("")),
        ));
    } else if !bimi.txt.present {
        add(
            &mut findings,
            Level::Info,
            "bimi_absent",
            "No BIMI record is published, so mail from your domain shows no logo in the inbox — optional, and only worth doing after DMARC is enforced.".to_owned(),
            Some(&format!(
                "After DMARC is at p=quarantine or p=reject, publish default._bimi.{domain}: v=BIMI1; l=https://<your logo>.svg"
            )),
        );
        evidence.push(Evidence::new("BIMI record", "none"));
    } else if !bimi.txt.valid {
        let record = bimi.txt.record.as_deref().unwrap_or("the record is empty");
        add(
            &mut findings,
            Level::Warn,
            "bimi_no_logo",
            format!(
                "A default._bimi record is published but it has no l= logo address, so there is nothing for a mailbox to display: {record}."
            ),
            Some("Add l=https://… pointing at an SVG Tiny PS logo."),
        );
        evidence.push(ev_note(
            "BIMI record",
            "no logo address",
            bimi.txt.record.as_deref(),
        ));
    } else if !dmarc.checked || dmarc.parsed.is_none() {
        add(
            &mut findings,
            Level::Info,
            "bimi_dmarc_unknown",
            "A BIMI record with a logo is published, but the _dmarc record could not be read, so whether BIMI would be honoured is unknown — most receivers require DMARC enforcement first.".to_owned(),
            None,
        );
        evidence.push(ev_note(
            "BIMI record",
            bimi.txt.location.as_deref().unwrap_or(""),
            Some("DMARC policy unreadable"),
        ));
    } else if !dmarc_enforced {
        let parsed = dmarc.parsed.as_ref().expect("checked above");
        let p = parsed.p.as_deref().unwrap_or("missing");
        let pct_clause = if parsed.pct < 100 {
            format!(" with pct={}", parsed.pct)
        } else {
            String::new()
        };
        add(
            &mut findings,
            Level::Info,
            "bimi_ignored_dmarc_weak",
            format!(
                "A BIMI record with a logo is published, but DMARC is p={p}{pct_clause}, and most receivers ignore BIMI unless the DMARC policy is quarantine or reject at full strength."
            ),
            Some(
                "Enforce DMARC first (p=quarantine, then p=reject); BIMI starts working after that.",
            ),
        );
        evidence.push(ev_note(
            "BIMI record",
            bimi.txt.location.as_deref().unwrap_or(""),
            Some(&format!("ignored while DMARC is p={p}")),
        ));
    } else {
        let parsed = dmarc.parsed.as_ref().expect("checked above");
        let location = bimi.txt.location.as_deref().unwrap_or("");
        add(
            &mut findings,
            Level::Ok,
            "bimi_published",
            format!(
                "A BIMI logo is published at {location}, and DMARC is p={}, which is the combination most receivers require.",
                parsed.p.as_deref().unwrap_or("missing")
            ),
            None,
        );
        evidence.push(Evidence::new("BIMI record", location));
        if bimi.txt.authority.is_none() {
            add(
                &mut findings,
                Level::Info,
                "bimi_no_vmc",
                "The BIMI record has no a= certificate (a VMC), so Gmail and Yahoo will still not display the logo.".to_owned(),
                Some("A Verified Mark Certificate from DigiCert or Entrust is what makes the logo appear in those mailboxes."),
            );
        }
    }

    if dmarc.checked {
        let value = match dmarc.parsed.as_ref() {
            Some(parsed) => {
                if parsed.valid {
                    format!("p={}", parsed.p.as_deref().unwrap_or("none"))
                } else {
                    "invalid".to_owned()
                }
            }
            None => "none".to_owned(),
        };
        evidence.push(ev_note(
            "DMARC policy",
            &value,
            Some("read only to judge whether BIMI counts"),
        ));
    }

    // ---- absence of all three is normal ------------------------------------------------------
    let all_absent = mta_sts.checked
        && tls_rpt.checked
        && bimi.checked
        && !mta_sts.txt.present
        && !tls_rpt.txt.present
        && !bimi.txt.present;
    if all_absent {
        let kept: Vec<Finding> = findings
            .iter()
            .filter(|finding| {
                !["mta_sts_absent", "tls_rpt_absent", "bimi_absent"]
                    .contains(&finding.code.as_str())
            })
            .cloned()
            .collect();
        findings = Vec::new();
        findings.push(
            Finding::new(
                Level::Info,
                "mail_transport_none",
                "None of MTA-STS, TLS-RPT or BIMI is published. That is the normal state of a small business, and all three are optional hardening rather than a fault.",
            )
            .with_fix(format!(
                "Start with MTA-STS: a TXT record at _mta-sts.{domain} plus a policy file at {}.",
                policy_url(&domain)
            )),
        );
        findings.extend(kept);
    }

    // ---- state -------------------------------------------------------------------------------
    let blocked = policy_state == "not-evaluated" || policy_state == "unknown";
    let state = if blocked {
        State::NotEvaluated
    } else {
        State::worst_of(&findings)
    };

    CheckOutput {
        state,
        summary: build_summary(
            &domain,
            mta_sts,
            policy,
            tls_rpt,
            bimi,
            dmarc_enforced,
            None,
        ),
        evidence,
        findings,
    }
}

// ---------------------------------------------------------------------------
// host role: a subdomain with no mail transport records is a website
// ---------------------------------------------------------------------------

/// tools.example.com has no MTA-STS because it sends no mail — the mail comes from example.com.
/// Reporting that as "no MTA-STS" is a false accusation against an ordinary setup, so a subdomain
/// that publishes none of the three is reported as website-only with a pointer to the apex.
pub fn apply_host_role(
    result: CheckOutput,
    host: &str,
    gathered: &GatheredMailTransport,
) -> CheckOutput {
    let apex = registrable_apex(host);
    if apex == host {
        return result;
    }
    if gathered.fatal.is_some() {
        return result;
    }
    let publishes_nothing = !gathered.mta_sts.txt.present
        && !gathered.tls_rpt.txt.present
        && !gathered.bimi.txt.present;
    if !publishes_nothing {
        return result;
    }
    CheckOutput {
        state: State::Ok,
        summary: format!(
            "This host does not send or receive email of its own, so MTA-STS, TLS-RPT and BIMI for {apex} are what matter — check {apex}."
        ),
        findings: vec![Finding::new(
            Level::Info,
            "subdomain_no_mail",
            format!(
                "{host} publishes no MTA-STS, TLS-RPT or BIMI record, which is normal for a subdomain that only hosts a website or an app."
            ),
        )
        .with_fix(format!(
            "Check {apex}: that is the domain your mail is actually sent from."
        ))],
        ..result
    }
}

// ---------------------------------------------------------------------------
// check
// ---------------------------------------------------------------------------

/// Report the mail-transport records for a domain. `host` is already a bare domain (the caller
/// takes the host from a URL the way `parseTarget()` does).
pub async fn check_mail_transport<D: DnsResolver + ?Sized, C: Connector + ?Sized>(
    host: &str,
    dns: &D,
    connector: &C,
) -> CheckOutput {
    let gathered = gather(host, dns, connector).await;
    apply_host_role(analyse_mail_transport(&gathered), host, &gathered)
}
