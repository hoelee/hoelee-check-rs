//! `mail-auth` — a faithful port of `src/checks/mail-auth.mjs`.
//!
//! `check_mail_auth(host, dns)` takes a **validated** host name: the edge (`request` handler, W5)
//! runs `netguard::parse_target` first and only passes `parse_target(raw).host` on, exactly like
//! `server.mjs`'s `renderReport()` → `runChecks(host)`. The Node module's own
//! `try { parseTarget(input) }` around its entry point is unreachable on that path and is not
//! ported (W3 design card, §3 "入口契约").
//!
//! Everything that *decides* is a pure function (and has fixtures in `fixtures/pure/mail-auth`);
//! only `gather()` touches the [`DnsResolver`] port.
//!
//! Concurrency note: the oracle fires the apex TXT/MX queries (and the 13 DKIM selector queries)
//! with `Promise.all`. Here they run one after another — the answers are identical, only wall
//! time differs, and `check-core` stays free of a runtime dependency.

use std::collections::{BTreeMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::model::{CheckOutput, Evidence, Finding, Level, State};
use crate::ports::{DnsResolver, MxRecord, TxtAnswer};

pub const DKIM_SELECTORS: [&str; 13] = [
    "default",
    "google",
    "selector1",
    "selector2",
    "s1",
    "s2",
    "k1",
    "k2",
    "mail",
    "dkim",
    "mandrill",
    "amazonses",
    "smtp",
];

/// RFC 7208 §4.6.4: include, a, mx, ptr, exists and redirect each cost one lookup; the
/// evaluation must stop (permerror) once the total passes 10.
pub const SPF_LOOKUP_LIMIT: u32 = 10;
pub const SPF_LOOKUP_WARN_AT: u32 = 8;
pub const SPF_MAX_DEPTH: u32 = 10;

pub const DMARC_SUBDOMAIN: &str = "_dmarc";

/// The one sentence this module is allowed to say about an unfound DKIM key. Never
/// "DKIM is not configured" — 13 selectors are not all selectors.
pub const DKIM_NO_KEY_MESSAGE: &str =
    "No key found among the 13 common selectors; a custom selector cannot be found from DNS alone.";

const MAX_LISTED_INCLUDES: usize = 3;

fn is_qualifier(character: char) -> bool {
    matches!(character, '+' | '-' | '~' | '?')
}

fn is_mechanism(name: &str) -> bool {
    matches!(
        name,
        "all" | "include" | "a" | "mx" | "ptr" | "exists" | "ip4" | "ip6"
    )
}

fn is_lookup_mechanism(name: &str) -> bool {
    matches!(name, "include" | "a" | "mx" | "ptr" | "exists")
}

// ---------------------------------------------------------------------------
// TXT helpers
// ---------------------------------------------------------------------------

/// One record of a `resolveTxt()` answer, as the oracle's tolerant `joinTxtChunks()` sees it:
/// an array of chunks, a bare string, or `null`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum TxtRecordInput {
    Chunks(Vec<String>),
    Text(String),
    Null,
}

impl TxtRecordInput {
    fn joined(&self) -> String {
        match self {
            TxtRecordInput::Chunks(chunks) => chunks.concat(),
            TxtRecordInput::Text(text) => text.clone(),
            TxtRecordInput::Null => String::new(),
        }
    }
}

/// Join the chunks of each record with NO separator: a record longer than 255 bytes is split on
/// the wire, and parsing the chunks separately silently truncates `include:exam` + `ple.com` into
/// a mechanism nobody published.
pub fn join_txt_chunks(records: &[TxtRecordInput]) -> Vec<String> {
    records.iter().map(TxtRecordInput::joined).collect()
}

fn join_answer(answer: &TxtAnswer) -> Vec<String> {
    answer.iter().map(|chunks| chunks.concat()).collect()
}

/// Every TXT record that claims to be SPF, in the order the resolver returned them.
pub fn find_spf_records(txts: &[String]) -> Vec<String> {
    txts.iter()
        .filter(|record| is_spf_record_text(record))
        .cloned()
        .collect()
}

fn is_spf_record_text(record: &str) -> bool {
    let trimmed = record.trim();
    // /^v=spf1(\s|$)/i
    trimmed.len() >= 6
        && trimmed[..6].eq_ignore_ascii_case("v=spf1")
        && match trimmed[6..].chars().next() {
            None => true,
            Some(c) => c.is_whitespace(),
        }
}

/// `is_dmarc_record`: `/^v=dmarc1(\s*;|\s|$)/i` on the trimmed record.
fn is_dmarc_record(record: &str) -> bool {
    let trimmed = record.trim();
    if trimmed.len() < 8 || !trimmed[..8].eq_ignore_ascii_case("v=dmarc1") {
        return false;
    }
    match trimmed[8..].chars().next() {
        None => true,
        Some(';') => true,
        Some(c) => c.is_whitespace(),
    }
}

// ---------------------------------------------------------------------------
// SPF
// ---------------------------------------------------------------------------

fn normalise_target(raw: &str) -> Option<String> {
    let mut text = raw.trim().to_lowercase();
    if let Some(stripped) = text.strip_suffix('.') {
        text = stripped.to_owned();
    }
    if text.is_empty() {
        return None;
    }
    // a macro such as %{i} cannot be resolved from here
    if text.contains('%') {
        return None;
    }
    if !text
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return None;
    }
    Some(text)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpfMechanism {
    pub qualifier: char,
    pub name: String,
    pub value: String,
    pub cidr: Option<String>,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpfAll {
    pub qualifier: char,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpfRecord {
    pub record: String,
    pub valid: bool,
    pub mechanisms: Vec<SpfMechanism>,
    pub modifiers: BTreeMap<String, String>,
    pub lookups: u32,
    pub all: Option<SpfAll>,
    pub redirect: Option<String>,
    pub unknown: Vec<String>,
    pub exp: Option<String>,
}

/// `^([a-z][a-z0-9_.-]*)=(.*)$` with the `i` flag: returns `(lowercased name, value)`.
fn split_modifier(token: &str) -> Option<(String, String)> {
    let equals = token.find('=')?;
    if equals == 0 {
        return None;
    }
    let name = &token[..equals];
    let mut chars = name.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
        return None;
    }
    Some((name.to_ascii_lowercase(), token[equals + 1..].to_owned()))
}

/// `\/\d{1,3}$` — returns `(index of the slash, digits)`.
fn cidr_of(tail: &str) -> Option<(usize, &str)> {
    let slash = tail.rfind('/')?;
    let digits = &tail[slash + 1..];
    if digits.is_empty() || digits.len() > 3 || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((slash, digits))
}

/// Parse one SPF record. Pure: no DNS. `lookups` counts the terms in THIS record only;
/// `count_spf_lookups()` adds the records reachable through include and redirect.
pub fn parse_spf(record: &str) -> SpfRecord {
    let text = record.trim().to_owned();
    let mut out = SpfRecord {
        record: text.clone(),
        valid: false,
        mechanisms: Vec::new(),
        modifiers: BTreeMap::new(),
        lookups: 0,
        all: None,
        redirect: None,
        unknown: Vec::new(),
        exp: None,
    };
    if text.is_empty() {
        return out;
    }

    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.is_empty() || !tokens[0].eq_ignore_ascii_case("v=spf1") {
        return out;
    }
    out.valid = true;

    for token in &tokens[1..] {
        let lowered = token.to_lowercase();

        if lowered.starts_with("redirect=") {
            let raw = &token["redirect=".len()..];
            out.modifiers.insert("redirect".to_owned(), raw.to_owned());
            out.redirect = normalise_target(raw);
            out.lookups += 1; // redirect counts toward the 10
            continue;
        }
        if lowered.starts_with("exp=") {
            let raw = &token["exp=".len()..];
            out.modifiers.insert("exp".to_owned(), raw.to_owned());
            out.exp = Some(raw.to_owned());
            continue;
        }
        if let Some((name, value)) = split_modifier(token) {
            out.modifiers.insert(name, value);
            continue;
        }

        let first = token.chars().next().expect("token is not empty");
        let (qualifier, body) = if is_qualifier(first) {
            (first, &token[first.len_utf8()..])
        } else {
            ('+', *token)
        };
        if body.is_empty() {
            out.unknown.push(token.to_string());
            continue;
        }

        let cut = match (body.find(':'), body.find('/')) {
            (Some(colon), _) => colon,
            (None, Some(slash)) => slash,
            (None, None) => body.len(),
        };
        let name = body[..cut].to_lowercase();
        let tail = &body[cut..];
        let (cidr, tail_no_cidr) = match cidr_of(tail) {
            Some((index, digits)) => (Some(digits.to_owned()), &tail[..index]),
            None => (None, tail),
        };
        let value = tail_no_cidr
            .strip_prefix(':')
            .unwrap_or_default()
            .to_owned();

        if !is_mechanism(&name) {
            out.unknown.push(token.to_string());
            continue;
        }
        if is_lookup_mechanism(&name) {
            out.lookups += 1;
        }

        let mechanism = SpfMechanism {
            qualifier,
            name: name.clone(),
            value,
            cidr,
            raw: token.to_string(),
        };
        out.mechanisms.push(mechanism);
        if name == "all" {
            out.all = Some(SpfAll {
                qualifier,
                raw: token.to_string(),
            });
        }
    }

    out
}

/// One entry of `countSpfLookups().chain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpfChainEntry {
    pub domain: String,
    pub depth: u32,
    pub lookups: u32,
}

/// `countSpfLookups()` — walk include and redirect targets, adding each record's own lookup
/// terms, with cycle detection and a hard depth cap. Never fails: a loop or a dead include ends
/// the walk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpfLookups {
    pub lookups: u32,
    pub cycles: u32,
    pub depth_capped: bool,
    pub unreadable: u32,
    pub missing_targets: Vec<String>,
    pub chain: Vec<SpfChainEntry>,
}

pub async fn count_spf_lookups<D: DnsResolver + ?Sized>(
    domain: &str,
    record: &str,
    dns: &D,
    max_depth: u32,
) -> SpfLookups {
    let mut root_domain = domain.trim().to_lowercase();
    if let Some(stripped) = root_domain.strip_suffix('.') {
        root_domain = stripped.to_owned();
    }
    let mut visited: HashSet<String> = HashSet::new();
    if !root_domain.is_empty() {
        visited.insert(root_domain.clone());
    }

    let mut out = SpfLookups {
        lookups: 0,
        cycles: 0,
        depth_capped: false,
        unreadable: 0,
        missing_targets: Vec::new(),
        chain: Vec::new(),
    };

    let mut queue: VecDeque<(String, String, u32)> =
        VecDeque::from([(root_domain, record.to_owned(), 0)]);

    while let Some((current_domain, current_record, depth)) = queue.pop_front() {
        let parsed = parse_spf(&current_record);
        if !parsed.valid {
            continue;
        }

        out.lookups += parsed.lookups;
        out.chain.push(SpfChainEntry {
            domain: current_domain.clone(),
            depth,
            lookups: parsed.lookups,
        });

        let mut targets: Vec<String> = Vec::new();
        for mechanism in &parsed.mechanisms {
            if mechanism.name == "include"
                && let Some(target) = normalise_target(&mechanism.value)
            {
                targets.push(target);
            }
        }
        if let Some(redirect) = &parsed.redirect {
            targets.push(redirect.clone());
        }

        for target in targets {
            if visited.contains(&target) {
                out.cycles += 1;
                continue;
            }
            if depth + 1 > max_depth {
                out.depth_capped = true;
                continue;
            }
            visited.insert(target.clone());

            let answer = query_txt(dns, &target).await;
            if !answer.ok {
                out.unreadable += 1;
                continue;
            }
            let nested = find_spf_records(&answer.records);
            if nested.is_empty() {
                out.missing_targets.push(target);
                continue;
            }
            queue.push_back((target, nested[0].clone(), depth + 1));
        }
    }

    out
}

// ---------------------------------------------------------------------------
// DMARC
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DmarcParsed {
    pub record: String,
    pub valid: bool,
    pub version: Option<String>,
    pub p: Option<String>,
    pub sp: Option<String>,
    pub pct: i64,
    pub rua: Vec<String>,
    pub ruf: Vec<String>,
    pub adkim: Option<String>,
    pub aspf: Option<String>,
    pub fo: Option<String>,
    pub tags: BTreeMap<String, String>,
}

/// JS `Number.parseInt(text, 10)`: leading whitespace, optional sign, then the digit run.
fn js_parse_int(text: &str) -> Option<i64> {
    let trimmed = text.trim_start();
    let mut chars = trimmed.chars().peekable();
    let mut sign = 1i64;
    if let Some(&c) = chars.peek()
        && (c == '+' || c == '-')
    {
        sign = if c == '-' { -1 } else { 1 };
        chars.next();
    }
    let mut digits = String::new();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() {
            digits.push(c);
            chars.next();
        } else {
            break;
        }
    }
    if digits.is_empty() {
        return None;
    }
    let value: i64 = digits.parse().ok()?;
    Some(sign * value)
}

fn non_empty_lower(value: Option<&String>) -> Option<String> {
    match value {
        Some(text) if !text.is_empty() => Some(text.to_lowercase()),
        _ => None,
    }
}

fn split_uris(value: Option<&String>) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split(',')
        .map(|part| part.trim().to_owned())
        .filter(|part| !part.is_empty())
        .collect()
}

/// Parse a `_dmarc` TXT record. Pure. Unknown tags are kept in `tags` for the report.
pub fn parse_dmarc(record: &str) -> DmarcParsed {
    let text = record.trim().to_owned();
    let mut out = DmarcParsed {
        record: text.clone(),
        valid: false,
        version: None,
        p: None,
        sp: None,
        pct: 100,
        rua: Vec::new(),
        ruf: Vec::new(),
        adkim: None,
        aspf: None,
        fo: None,
        tags: BTreeMap::new(),
    };
    if text.is_empty() {
        return out;
    }

    for part in text.split(';') {
        let Some(equals) = part.find('=') else {
            continue;
        };
        if equals == 0 {
            continue;
        }
        let key = part[..equals].trim().to_lowercase();
        let value = part[equals + 1..].trim().to_owned();
        if !key.is_empty() {
            out.tags.insert(key, value);
        }
    }

    if !out
        .tags
        .get("v")
        .is_some_and(|version| version.eq_ignore_ascii_case("dmarc1"))
    {
        return out;
    }
    out.valid = true;
    out.version = Some("DMARC1".to_owned());

    let policies = ["none", "quarantine", "reject"];
    let policy = out
        .tags
        .get("p")
        .cloned()
        .unwrap_or_default()
        .to_lowercase();
    out.p = policies.contains(&policy.as_str()).then(|| policy.clone());
    let subdomain = out
        .tags
        .get("sp")
        .cloned()
        .unwrap_or_default()
        .to_lowercase();
    out.sp = policies
        .contains(&subdomain.as_str())
        .then(|| subdomain.clone());

    let pct_text = out
        .tags
        .get("pct")
        .cloned()
        .unwrap_or_else(|| "100".to_owned());
    out.pct = match js_parse_int(&pct_text) {
        Some(pct) => pct.clamp(0, 100),
        None => 100,
    };

    out.rua = split_uris(out.tags.get("rua"));
    out.ruf = split_uris(out.tags.get("ruf"));
    out.adkim = non_empty_lower(out.tags.get("adkim"));
    out.aspf = non_empty_lower(out.tags.get("aspf"));
    out.fo = non_empty_lower(out.tags.get("fo"));

    out
}

// ---------------------------------------------------------------------------
// DKIM
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DkimRead {
    pub key: bool,
    pub revoked: bool,
    pub tags: BTreeMap<String, String>,
}

/// Read one selector's TXT records. `p=` empty means the key was revoked, not published.
pub fn read_dkim_key(records: &[String]) -> DkimRead {
    let mut out = DkimRead {
        key: false,
        revoked: false,
        tags: BTreeMap::new(),
    };
    for record in records {
        let mut tags: BTreeMap<String, String> = BTreeMap::new();
        for part in record.split(';') {
            let Some(equals) = part.find('=') else {
                continue;
            };
            if equals == 0 {
                continue;
            }
            let key = part[..equals].trim().to_lowercase();
            let value = part[equals + 1..].trim().to_owned();
            tags.insert(key, value);
        }
        match tags.get("p") {
            Some(p) if !p.is_empty() => {
                out.key = true;
                out.tags = tags;
                return out;
            }
            Some(_) => {
                out.revoked = true;
                out.tags = tags;
            }
            None => {}
        }
    }
    out
}

// ---------------------------------------------------------------------------
// MX
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MxParsed {
    pub records: Vec<MxRecord>,
    pub null_mx: bool,
    pub count: usize,
}

/// Normalise MX answers, detect a null MX, and sort by priority. Pure.
pub fn parse_mx(records: &[MxRecord]) -> MxParsed {
    let mut list: Vec<MxRecord> = records
        .iter()
        .map(|record| {
            let mut exchange = record.exchange.trim().to_lowercase();
            if let Some(stripped) = exchange.strip_suffix('.') {
                exchange = stripped.to_owned();
            }
            MxRecord {
                exchange,
                priority: record.priority,
            }
        })
        .collect();

    // RFC 7505: a single "0 ." says the domain accepts no mail on purpose.
    let null_mx = !list.is_empty()
        && list
            .iter()
            .all(|record| record.exchange.is_empty() || record.exchange == ".");
    let mut sorted: Vec<MxRecord> = if null_mx {
        Vec::new()
    } else {
        list.retain(|record| !record.exchange.is_empty() && record.exchange != ".");
        list
    };
    sorted.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.exchange.cmp(&b.exchange))
    });

    let count = if null_mx { 0 } else { sorted.len() };
    MxParsed {
        records: sorted,
        null_mx,
        count,
    }
}

// ---------------------------------------------------------------------------
// gather (the only I/O)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TxtOutcome {
    ok: bool,
    records: Vec<String>,
    code: Option<String>,
}

async fn query_txt<D: DnsResolver + ?Sized>(dns: &D, host: &str) -> TxtOutcome {
    match dns.resolve_txt(host).await {
        Ok(raw) => TxtOutcome {
            ok: true,
            records: join_answer(&raw),
            code: None,
        },
        Err(error) => {
            let code = error.code().to_owned();
            if error.is_empty_answer() {
                return TxtOutcome {
                    ok: true,
                    records: Vec::new(),
                    code: Some(code),
                };
            }
            TxtOutcome {
                ok: false,
                records: Vec::new(),
                code: Some(code),
            }
        }
    }
}

#[derive(Debug, Clone)]
struct MxOutcome {
    ok: bool,
    records: Vec<MxRecord>,
    code: Option<String>,
}

async fn query_mx<D: DnsResolver + ?Sized>(dns: &D, host: &str) -> MxOutcome {
    match dns.resolve_mx(host).await {
        Ok(records) => MxOutcome {
            ok: true,
            records,
            code: None,
        },
        Err(error) => {
            let code = error.code().to_owned();
            if error.is_empty_answer() {
                return MxOutcome {
                    ok: true,
                    records: Vec::new(),
                    code: Some(code),
                };
            }
            MxOutcome {
                ok: false,
                records: Vec::new(),
                code: Some(code),
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AddressOutcome {
    pub ok: bool,
    pub addresses: Vec<String>,
    pub code: Option<String>,
    pub empty: bool,
    pub unreadable: bool,
}

async fn query_addresses<D: DnsResolver + ?Sized>(dns: &D, host: &str) -> AddressOutcome {
    match dns.resolve_a(host).await {
        Ok(raw) => {
            let addresses: Vec<String> = raw.into_iter().filter(|a| !a.is_empty()).collect();
            let empty = addresses.is_empty();
            AddressOutcome {
                ok: !empty,
                addresses,
                code: None,
                empty,
                unreadable: false,
            }
        }
        Err(error) => {
            let code = error.code().to_owned();
            if error.is_empty_answer() {
                return AddressOutcome {
                    ok: false,
                    addresses: Vec::new(),
                    code: Some(code),
                    empty: true,
                    unreadable: false,
                };
            }
            AddressOutcome {
                ok: false,
                addresses: Vec::new(),
                code: Some(code),
                empty: false,
                unreadable: true,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Fatal {
    pub code: String,
    /// `"unreadable"` or `"not_found"`.
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DmarcGathered {
    pub checked: bool,
    pub code: Option<String>,
    pub record: Option<String>,
    pub parsed: Option<DmarcParsed>,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DkimProbe {
    pub selector: String,
    pub name: String,
    /// `"key"`, `"revoked"`, `"none"` or `"unreadable"`.
    pub status: String,
    pub key: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MxAddress {
    pub host: String,
    pub ok: bool,
    pub addresses: Vec<String>,
    pub code: Option<String>,
    pub empty: bool,
    pub unreadable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MxGathered {
    pub checked: bool,
    pub code: Option<String>,
    pub records: Vec<MxRecord>,
    pub null_mx: bool,
    pub addresses: Vec<MxAddress>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatheredMailAuth {
    pub domain: String,
    pub fatal: Option<Fatal>,
    pub spf_records: Vec<String>,
    pub spf_lookups: Option<SpfLookups>,
    pub dmarc: DmarcGathered,
    pub dkim: Vec<DkimProbe>,
    pub mx: MxGathered,
}

async fn gather<D: DnsResolver + ?Sized>(domain: &str, dns: &D) -> GatheredMailAuth {
    let mut gathered = GatheredMailAuth {
        domain: domain.to_owned(),
        fatal: None,
        spf_records: Vec::new(),
        spf_lookups: None,
        dmarc: DmarcGathered {
            checked: false,
            code: None,
            record: None,
            parsed: None,
            count: 0,
        },
        dkim: Vec::new(),
        mx: MxGathered {
            checked: false,
            code: None,
            records: Vec::new(),
            null_mx: false,
            addresses: Vec::new(),
        },
    };

    let apex_txt = query_txt(dns, domain).await;
    let apex_mx = query_mx(dns, domain).await;

    // The whole zone is unreadable: SERVFAIL/timeout is not a finding against the visitor.
    if !apex_txt.ok || !apex_mx.ok {
        let code = if !apex_txt.ok {
            apex_txt.code.clone()
        } else {
            apex_mx.code.clone()
        };
        gathered.fatal = Some(Fatal {
            code: code.unwrap_or_else(|| "UNKNOWN".to_owned()),
            kind: "unreadable".to_owned(),
        });
        return gathered;
    }
    if apex_txt.code.as_deref() == Some("ENOTFOUND") && apex_mx.code.as_deref() == Some("ENOTFOUND")
    {
        gathered.fatal = Some(Fatal {
            code: "ENOTFOUND".to_owned(),
            kind: "not_found".to_owned(),
        });
        return gathered;
    }

    gathered.spf_records = find_spf_records(&apex_txt.records);

    let mx = parse_mx(&apex_mx.records);
    gathered.mx = MxGathered {
        checked: true,
        code: apex_mx.code.clone(),
        records: mx.records.clone(),
        null_mx: mx.null_mx,
        addresses: Vec::new(),
    };

    let dmarc_answer = query_txt(dns, &format!("{DMARC_SUBDOMAIN}.{domain}")).await;
    gathered.dmarc.checked = dmarc_answer.ok;
    gathered.dmarc.code = dmarc_answer.code.clone();
    let dmarc_records: Vec<String> = dmarc_answer
        .records
        .iter()
        .filter(|record| is_dmarc_record(record))
        .cloned()
        .collect();
    gathered.dmarc.count = dmarc_records.len();
    gathered.dmarc.record = dmarc_records.first().cloned();
    gathered.dmarc.parsed = dmarc_records.first().map(|record| parse_dmarc(record));

    for selector in DKIM_SELECTORS {
        let name = format!("{selector}._domainkey.{domain}");
        let answer = query_txt(dns, &name).await;
        if !answer.ok {
            gathered.dkim.push(DkimProbe {
                selector: selector.to_owned(),
                name,
                status: "unreadable".to_owned(),
                key: false,
                tags: None,
            });
            continue;
        }
        let hit = read_dkim_key(&answer.records);
        if hit.key {
            gathered.dkim.push(DkimProbe {
                selector: selector.to_owned(),
                name,
                status: "key".to_owned(),
                key: true,
                tags: Some(hit.tags),
            });
        } else if hit.revoked {
            gathered.dkim.push(DkimProbe {
                selector: selector.to_owned(),
                name,
                status: "revoked".to_owned(),
                key: false,
                tags: Some(hit.tags),
            });
        } else {
            gathered.dkim.push(DkimProbe {
                selector: selector.to_owned(),
                name,
                status: "none".to_owned(),
                key: false,
                tags: None,
            });
        }
    }

    if !mx.null_mx {
        let mut addresses = Vec::new();
        for record in &mx.records {
            let outcome = query_addresses(dns, &record.exchange).await;
            addresses.push(MxAddress {
                host: record.exchange.clone(),
                ok: outcome.ok,
                addresses: outcome.addresses,
                code: outcome.code,
                empty: outcome.empty,
                unreadable: outcome.unreadable,
            });
        }
        gathered.mx.addresses = addresses;
    }

    if gathered.spf_records.len() == 1 {
        gathered.spf_lookups =
            Some(count_spf_lookups(domain, &gathered.spf_records[0], dns, SPF_MAX_DEPTH).await);
    }

    gathered
}

// ---------------------------------------------------------------------------
// summary
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Receive {
    Null,
    NoMailServers,
    Broken,
    Yes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Send {
    Locked,
    Partial,
    Open,
}

fn build_summary(receive: Receive, send: Send) -> &'static str {
    match receive {
        Receive::Null => {
            if send == Send::Locked {
                "This domain deliberately accepts no mail, and only your own servers can send as it."
            } else {
                "This domain deliberately accepts no mail (a valid setup), but anyone can still send as it."
            }
        }
        Receive::NoMailServers => {
            if send == Send::Locked {
                "Mail sent to this domain may bounce, because no mail server is listed, but only your own servers can send as it."
            } else {
                "Mail sent to this domain may bounce, and spoofed email is not blocked."
            }
        }
        Receive::Broken => {
            "Mail sent to this domain will bounce, because none of the listed mail servers resolve."
        }
        Receive::Yes => match send {
            Send::Locked => {
                "Mail can be delivered, and only your own servers can send as your domain."
            }
            Send::Partial => "Mail can be delivered, but a spoofed email could still get through.",
            Send::Open => {
                "Mail can be delivered, but anyone can send email pretending to be your domain."
            }
        },
    }
}

fn worst_state(findings: &[Finding]) -> State {
    if findings.iter().any(|finding| finding.level == Level::Fail) {
        return State::Fail;
    }
    if findings.iter().any(|finding| finding.level == Level::Warn) {
        return State::Warn;
    }
    State::Ok
}

// ---------------------------------------------------------------------------
// analysis (pure)
// ---------------------------------------------------------------------------

/// Turn gathered DNS answers into the report. Pure: everything it needs was already fetched by
/// `gather()`, so replay fixtures can feed it directly.
pub fn analyse_mail_auth(gathered: &GatheredMailAuth) -> CheckOutput {
    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();
    let domain = if gathered.domain.is_empty() {
        "this domain".to_owned()
    } else {
        gathered.domain.clone()
    };

    if let Some(fatal) = &gathered.fatal {
        let not_found = fatal.kind == "not_found";
        findings.push(if not_found {
            Finding::new(
                Level::Info,
                "domain_not_found",
                "DNS has no records at all for this name, so nothing about its email could be read.",
            )
            .with_fix("Check the spelling, or ask your registrar whether the domain is active.")
        } else {
            Finding::new(
                Level::Info,
                "dns_unavailable",
                "The DNS server did not answer for this domain, so nothing here is a verdict.",
            )
            .with_fix("Try again in a minute.")
        });
        return CheckOutput {
            state: State::NotEvaluated,
            summary: if not_found {
                "This domain does not appear to exist in DNS, so there is nothing to check yet."
                    .to_owned()
            } else {
                "We could not read this domain’s DNS just now, so this is not a verdict — try again in a minute.".to_owned()
            },
            evidence: vec![Evidence::new(
                "DNS",
                if not_found {
                    "no records".to_owned()
                } else {
                    format!("unreadable ({})", fatal.code)
                },
            )],
            findings,
        };
    }

    // ---- SPF ---------------------------------------------------------------
    let mut spf: Option<SpfRecord> = None;
    if gathered.spf_records.is_empty() {
        findings.push(
            Finding::new(
                Level::Fail,
                "spf_missing",
                "There is no SPF record, so anyone can send email claiming to come from this domain.",
            )
            .with_fix(format!(
                "Publish a TXT record at {domain}: v=spf1 include:<your mail provider> -all"
            )),
        );
        evidence.push(Evidence::new("SPF record", "none"));
    } else if gathered.spf_records.len() > 1 {
        let count = gathered.spf_records.len();
        findings.push(
            Finding::new(
                Level::Fail,
                "spf_multiple",
                format!(
                    "{count} SPF records are published. Receivers cannot choose between them, so SPF returns permerror and the domain loses its protection."
                ),
            )
            .with_fix("Merge them into a single v=spf1 record and delete the others."),
        );
        evidence.push(Evidence {
            label: "SPF record".to_owned(),
            value: format!("{count} records (permerror)"),
            note: Some(gathered.spf_records.join("  |  ")),
        });
    } else {
        let parsed = parse_spf(&gathered.spf_records[0]);
        evidence.push(Evidence::new("SPF record", parsed.record.clone()));

        if !parsed.valid {
            findings.push(Finding::new(
                Level::Fail,
                "spf_malformed",
                "The SPF record does not start with v=spf1, so receivers ignore it.",
            ));
        }

        match &parsed.all {
            Some(all) if all.qualifier == '-' => findings.push(Finding::new(
                Level::Ok,
                "spf_all_hardfail",
                "SPF ends in -all: servers you did not list are told to fail.",
            )),
            Some(all) if all.qualifier == '~' => findings.push(
                Finding::new(
                    Level::Warn,
                    "spf_all_softfail",
                    "SPF ends in ~all (softfail): unauthorised mail is marked but usually still delivered.",
                )
                .with_fix(
                    "Change ~all to -all once you are sure every legitimate sender is listed.",
                ),
            ),
            Some(all) if all.qualifier == '?' => findings.push(
                Finding::new(
                    Level::Fail,
                    "spf_all_neutral",
                    "SPF ends in ?all (neutral), which tells receivers nothing — anyone can still send as this domain.",
                )
                .with_fix("Change ?all to -all."),
            ),
            Some(_) => findings.push(
                Finding::new(
                    Level::Fail,
                    "spf_all_pass_all",
                    "SPF ends in +all, which authorises every server on the internet to send as this domain.",
                )
                .with_fix("Replace +all with -all."),
            ),
            None => {
                if let Some(redirect) = &parsed.redirect {
                    findings.push(Finding::new(
                        Level::Warn,
                        "spf_no_all",
                        format!(
                            "SPF has no all mechanism; it delegates to redirect={redirect}, so the result depends on that record."
                        ),
                    ));
                } else {
                    findings.push(
                        Finding::new(
                            Level::Warn,
                            "spf_no_all",
                            "SPF has no all mechanism, so unmatched senders get a neutral result and mail is not blocked.",
                        )
                        .with_fix("Add -all to the end of the record."),
                    );
                }
            }
        }

        if parsed.mechanisms.iter().any(|m| m.name == "ptr") {
            findings.push(Finding::new(
                Level::Info,
                "spf_ptr_deprecated",
                "SPF uses ptr, which RFC 7208 discourages because it is slow and unreliable.",
            ));
        }
        if !parsed.unknown.is_empty() {
            let listed = parsed
                .unknown
                .iter()
                .take(MAX_LISTED_INCLUDES)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            findings.push(
                Finding::new(
                    Level::Warn,
                    "spf_unknown_mechanism",
                    format!(
                        "SPF contains {} term(s) that are not valid mechanisms or modifiers: {listed}",
                        parsed.unknown.len()
                    ),
                )
                .with_fix("Remove or correct them; an unknown mechanism makes the record a permerror."),
            );
        }

        if let Some(lookups) = &gathered.spf_lookups {
            let count = lookups.lookups;
            if count > SPF_LOOKUP_LIMIT {
                findings.push(
                    Finding::new(
                        Level::Fail,
                        "spf_lookup_limit",
                        format!(
                            "SPF needs {count} DNS lookups; the limit is {SPF_LOOKUP_LIMIT}, so receivers return permerror and treat the mail as unprotected."
                        ),
                    )
                    .with_fix(
                        "Flatten the record: replace some include: entries with the ip4/ip6 ranges they resolve to.",
                    ),
                );
            } else if count >= SPF_LOOKUP_WARN_AT {
                findings.push(
                    Finding::new(
                        Level::Warn,
                        "spf_lookups_near_limit",
                        format!(
                            "SPF needs {count} of the {SPF_LOOKUP_LIMIT} allowed DNS lookups. One more include and it breaks."
                        ),
                    )
                    .with_fix("Flatten the record before adding another provider."),
                );
            }
            if lookups.cycles > 0 {
                findings.push(Finding::new(
                    Level::Warn,
                    "spf_include_loop",
                    "SPF includes loop back to a domain already checked, so the evaluation never finishes cleanly.",
                ));
            }
            if lookups.depth_capped {
                findings.push(Finding::new(
                    Level::Warn,
                    "spf_too_deep",
                    "The SPF include chain is deeper than 10 levels, which is a permerror.",
                ));
            }
            if !lookups.missing_targets.is_empty() {
                let listed = lookups
                    .missing_targets
                    .iter()
                    .take(MAX_LISTED_INCLUDES)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                findings.push(
                    Finding::new(
                        Level::Warn,
                        "spf_include_no_record",
                        format!(
                            "An included domain has no SPF record: {listed}. Receivers treat that as a permanent error."
                        ),
                    )
                    .with_fix("Ask that provider for its current include: value, or drop the include."),
                );
            }
            evidence.push(Evidence {
                label: "SPF lookups".to_owned(),
                value: format!("{count} of {SPF_LOOKUP_LIMIT}"),
                note: Some(
                    "Counts include, a, mx, ptr, exists and redirect across the whole chain."
                        .to_owned(),
                ),
            });
        } else {
            evidence.push(Evidence::new("SPF lookups", "not counted"));
        }

        spf = Some(parsed);
    }

    // ---- DMARC -------------------------------------------------------------
    let mut dmarc: Option<&DmarcParsed> = None;
    if !gathered.dmarc.checked {
        findings.push(Finding::new(
            Level::Info,
            "dmarc_not_checked",
            "The _dmarc record could not be read just now, so its policy is unknown rather than missing.",
        ));
        evidence.push(Evidence::new(
            "DMARC record",
            format!(
                "unreadable ({})",
                gathered.dmarc.code.as_deref().unwrap_or("DNS error")
            ),
        ));
    } else if gathered.dmarc.record.is_none() {
        findings.push(
            Finding::new(
                Level::Warn,
                "dmarc_missing",
                "There is no DMARC record, so receivers have no instruction for mail that fails SPF or DKIM.",
            )
            .with_fix(format!(
                "Publish a TXT record at _dmarc.{domain}: v=DMARC1; p=none; rua=mailto:dmarc@{domain} — then tighten to p=quarantine when the reports look clean."
            )),
        );
        evidence.push(Evidence::new("DMARC record", "none"));
    } else if let Some(parsed) = &gathered.dmarc.parsed {
        dmarc = Some(parsed);
        evidence.push(Evidence::new("DMARC record", parsed.record.clone()));

        if !parsed.valid {
            findings.push(Finding::new(
                Level::Fail,
                "dmarc_malformed",
                "The _dmarc record does not start with v=DMARC1, so receivers ignore it.",
            ));
        } else if parsed.p.as_deref() == Some("none") {
            findings.push(
                Finding::new(
                    Level::Warn,
                    "dmarc_none",
                    "DMARC is set to p=none — monitoring only: spoofing is still allowed, you just get reports about it.",
                )
                .with_fix("Once the reports look clean, change p=none to p=quarantine, then p=reject."),
            );
        } else if parsed.p.as_deref() == Some("quarantine") {
            findings.push(Finding::new(
                Level::Ok,
                "dmarc_quarantine",
                "DMARC is set to p=quarantine: failing mail is sent to spam.",
            ));
        } else if parsed.p.as_deref() == Some("reject") {
            findings.push(Finding::new(
                Level::Ok,
                "dmarc_reject",
                "DMARC is set to p=reject: failing mail is refused outright.",
            ));
        } else {
            findings.push(Finding::new(
                Level::Warn,
                "dmarc_no_policy",
                "The DMARC record has no usable p= policy, so it does nothing.",
            ));
        }

        if parsed.valid && parsed.pct < 100 {
            findings.push(Finding::new(
                Level::Info,
                "dmarc_partial_pct",
                format!(
                    "DMARC pct={}, so the policy is applied to only part of failing mail; the rest is delivered.",
                    parsed.pct
                ),
            ));
        }
        if parsed.valid && parsed.rua.is_empty() {
            findings.push(Finding::new(
                Level::Info,
                "dmarc_no_rua",
                "DMARC has no rua= address, so nobody collects the reports and you cannot see who is spoofing you.",
            ));
        }

        let note = if parsed.valid {
            Some(format!(
                "pct={}{}{}",
                parsed.pct,
                match &parsed.sp {
                    Some(sp) => format!(", sp={sp}"),
                    None => String::new(),
                },
                if parsed.rua.is_empty() {
                    ", no rua".to_owned()
                } else {
                    format!(", rua={}", parsed.rua.join(","))
                }
            ))
        } else {
            None
        };
        evidence.push(Evidence {
            label: "DMARC policy".to_owned(),
            value: if parsed.valid {
                format!("p={}", parsed.p.as_deref().unwrap_or("none"))
            } else {
                "invalid".to_owned()
            },
            note,
        });
    }

    // ---- DKIM --------------------------------------------------------------
    let with_key: Vec<&DkimProbe> = gathered
        .dkim
        .iter()
        .filter(|entry| entry.status == "key")
        .collect();
    let revoked: Vec<&DkimProbe> = gathered
        .dkim
        .iter()
        .filter(|entry| entry.status == "revoked")
        .collect();
    if !with_key.is_empty() {
        let selectors = with_key
            .iter()
            .map(|entry| entry.selector.clone())
            .collect::<Vec<_>>()
            .join(", ");
        findings.push(Finding::new(
            Level::Ok,
            "dkim_key_found",
            format!("A DKIM key is published at {selectors}."),
        ));
        evidence.push(Evidence {
            label: "DKIM key".to_owned(),
            value: selectors,
            note: Some(format!(
                "Found among the {} common selectors.",
                DKIM_SELECTORS.len()
            )),
        });
    } else {
        // Absence of evidence, not evidence of absence. The wording is fixed on purpose.
        findings.push(Finding::new(
            Level::Info,
            "dkim_no_key_found",
            DKIM_NO_KEY_MESSAGE,
        ));
        evidence.push(Evidence {
            label: "DKIM key".to_owned(),
            value: "none of 13 selectors".to_owned(),
            note: if revoked.is_empty() {
                None
            } else {
                Some(format!(
                    "Revoked key at {}.",
                    revoked
                        .iter()
                        .map(|entry| entry.selector.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            },
        });
    }
    if !revoked.is_empty() && !with_key.is_empty() {
        findings.push(Finding::new(
            Level::Info,
            "dkim_revoked",
            format!(
                "A key at {} is revoked (p= is empty).",
                revoked
                    .iter()
                    .map(|entry| entry.selector.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }

    // ---- MX ----------------------------------------------------------------
    let receive;
    if gathered.mx.null_mx {
        receive = Receive::Null;
        findings.push(Finding::new(
            Level::Ok,
            "mx_null",
            "A null MX record (0 .) is published: this domain explicitly accepts no email. That is a deliberate, valid setup, not a fault.",
        ));
        evidence.push(Evidence::new(
            "MX records",
            "0 . (null MX — no mail accepted)",
        ));
    } else if gathered.mx.records.is_empty() {
        receive = Receive::NoMailServers;
        findings.push(
            Finding::new(
                Level::Warn,
                "mx_missing",
                "No MX record is published, so senders have no mail server to deliver to.",
            )
            .with_fix(format!(
                "Add an MX record for {domain} pointing at your mail provider (for example 10 mx.<provider>.com)."
            )),
        );
        evidence.push(Evidence::new("MX records", "none"));
    } else {
        let listed = gathered
            .mx
            .records
            .iter()
            .map(|record| format!("{} {}", record.priority, record.exchange))
            .collect::<Vec<_>>()
            .join(", ");
        evidence.push(Evidence::new("MX records", listed));

        let resolved = gathered.mx.addresses.iter().filter(|e| e.ok).count();
        let provably_empty = gathered
            .mx
            .addresses
            .iter()
            .filter(|e| e.empty)
            .collect::<Vec<_>>();
        let unreadable = gathered
            .mx
            .addresses
            .iter()
            .filter(|e| e.unreadable)
            .collect::<Vec<_>>();

        for entry in &gathered.mx.addresses {
            let value = if entry.ok {
                format!("{} → {}", entry.host, entry.addresses[0])
            } else {
                format!(
                    "{} → {}",
                    entry.host,
                    if entry.unreadable {
                        "not checked"
                    } else {
                        "no address"
                    }
                )
            };
            let note = if entry.ok && entry.addresses.len() > 1 {
                Some(format!("{} addresses", entry.addresses.len()))
            } else {
                None
            };
            evidence.push(Evidence {
                label: "MX address".to_owned(),
                value,
                note,
            });
        }

        if resolved == 0 && provably_empty.len() == gathered.mx.addresses.len() {
            receive = Receive::Broken;
            findings.push(
                Finding::new(
                    Level::Fail,
                    "mx_no_address",
                    "None of the listed mail servers resolve to an address, so mail sent here will bounce.",
                )
                .with_fix("Fix the MX hostnames or ask your provider for the correct ones."),
            );
        } else {
            receive = Receive::Yes;
            let dead = provably_empty
                .iter()
                .filter(|entry| !entry.ok)
                .collect::<Vec<_>>();
            if !dead.is_empty() {
                findings.push(
                    Finding::new(
                        Level::Warn,
                        "mx_host_no_address",
                        format!(
                            "{} does not resolve, so part of your incoming mail will bounce.",
                            dead.iter()
                                .map(|entry| entry.host.clone())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    )
                    .with_fix("Remove the dead MX record or point it at a host that resolves."),
                );
            }
            if !unreadable.is_empty() {
                findings.push(Finding::new(
                    Level::Info,
                    "mx_host_not_checked",
                    format!(
                        "Could not check {} just now.",
                        unreadable
                            .iter()
                            .map(|entry| entry.host.clone())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
            }
            findings.push(Finding::new(
                Level::Ok,
                "mx_present",
                format!(
                    "{} mail server(s) listed, lowest priority tried first.",
                    gathered.mx.records.len()
                ),
            ));
        }
    }

    // ---- summary -----------------------------------------------------------
    let spf_hard = spf
        .as_ref()
        .is_some_and(|parsed| parsed.all.as_ref().is_some_and(|all| all.qualifier == '-'));
    let spf_soft = spf
        .as_ref()
        .is_some_and(|parsed| parsed.all.as_ref().is_some_and(|all| all.qualifier == '~'));
    let dmarc_enforcing = dmarc.is_some_and(|parsed| {
        parsed.valid
            && matches!(parsed.p.as_deref(), Some("reject") | Some("quarantine"))
            && parsed.pct >= 100
    });
    let dmarc_present = dmarc.is_some_and(|parsed| {
        parsed.valid && matches!(parsed.p.as_deref(), Some(policy) if policy != "none")
    });
    let send = if spf_hard && dmarc_enforcing {
        Send::Locked
    } else if spf_hard || spf_soft || dmarc_present {
        Send::Partial
    } else {
        Send::Open
    };

    let state = worst_state(&findings);
    CheckOutput {
        state,
        summary: build_summary(receive, send).to_owned(),
        evidence,
        findings,
    }
}

// ---------------------------------------------------------------------------
// host role: a subdomain with no mail setup is normal, not a broken domain
// ---------------------------------------------------------------------------

const SECOND_LEVEL: [&str; 16] = [
    "com", "net", "org", "edu", "gov", "mil", "name", "biz", "sch", "co", "ac", "or", "ne", "go",
    "web", "my",
];

/// The registrable domain: tools.hoelee.com → hoelee.com, shop.example.com.my → example.com.my.
///
/// W3 decision (Neon, 2027-01-01): this table is the oracle's, kept on purpose instead of pulling
/// in the Public Suffix List. Oracle parity first; do not "fix" it to use `psl` (plan §3.2 was
/// overruled here on purpose).
pub fn registrable_apex(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host.to_owned();
    }
    let tld = labels[labels.len() - 1];
    let sld = labels[labels.len() - 2];
    if tld.len() == 2 && SECOND_LEVEL.contains(&sld) {
        labels[labels.len() - 3..].join(".")
    } else {
        labels[labels.len() - 2..].join(".")
    }
}

/// A subdomain that publishes no mail surface at all reads as OK with a pointer to the domain
/// that actually sends the mail.
pub fn apply_host_role(
    result: CheckOutput,
    host: &str,
    gathered: &GatheredMailAuth,
) -> CheckOutput {
    let apex = registrable_apex(host);
    if apex == host {
        return result;
    }
    if gathered.fatal.is_some() {
        return result;
    }
    let publishes_nothing = gathered.spf_records.is_empty()
        && !gathered.mx.null_mx
        && gathered.mx.records.is_empty()
        && gathered.dmarc.record.is_none()
        && !gathered.dkim.iter().any(|entry| entry.key);
    if !publishes_nothing {
        return result;
    }
    CheckOutput {
        state: State::Ok,
        summary: format!(
            "This host does not send or receive email of its own. Email for {apex} is what matters — check {apex}."
        ),
        evidence: result.evidence,
        findings: vec![Finding::new(
            Level::Info,
            "subdomain_no_mail",
            format!(
                "{host} publishes no mail servers and no email records, which is normal for a subdomain that only hosts a website or an app."
            ),
        )
        .with_fix(format!(
            "Check {apex} for SPF, DKIM and DMARC — that is the domain your mail is actually sent from."
        ))],
    }
}

// ---------------------------------------------------------------------------
// check
// ---------------------------------------------------------------------------

/// Check a domain's email setup.
///
/// `host` is already validated (`parse_target(raw).host` at the edge); the oracle's own
/// `parseTarget` try/catch inside `check()` is therefore not ported (see the module docs).
pub async fn check_mail_auth<D: DnsResolver + ?Sized>(host: &str, dns: &D) -> CheckOutput {
    let gathered = gather(host, dns).await;
    apply_host_role(analyse_mail_auth(&gathered), host, &gathered)
}
