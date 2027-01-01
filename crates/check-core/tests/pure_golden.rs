//! Pure-function golden replay: every recorded `fixtures/pure/**` case is run through the Rust
//! analyser and the result is compared with the oracle's JSON, field for field.
//!
//! Each fixture has the shape `{module, fn, note, args, expected}` (see
//! `tools/record-fixtures.mjs`). The harness deserialises `args` into the Rust signature, calls
//! the function, serialises the answer, and requires `serde_json::Value` equality — so a missing
//! field, a renamed field or an extra `null` fails loudly.

use std::fs;
use std::path::{Path, PathBuf};

use check_core::checks::hardening as hd;
use check_core::checks::host_shape as hs;
use check_core::checks::http as ht;
use check_core::checks::mail_auth as ma;
use check_core::checks::mail_transport as mt;
use check_core::checks::tls as tl;
use check_core::ports::{MxRecord, TlsInfo};
use serde_json::Value;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

/// All `.json` fixtures under `fixtures/pure/<module>` (recursively), sorted by path: the relative
/// path, the parsed value and the raw text (kept because a `Value` sorts object keys and would lose
/// the order of distinguished-name attributes).
fn pure_fixtures(module: &str) -> Vec<(String, Value, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().map(|e| e == "json").unwrap_or(false) {
                out.push(path);
            }
        }
    }
    let root = fixtures_dir().join("pure").join(module);
    let mut paths = Vec::new();
    walk(&root, &mut paths);
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let value: Value = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
            let relative = path
                .strip_prefix(&root)
                .expect("path is under root")
                .to_string_lossy()
                .replace('\\', "/");
            (relative, value, text)
        })
        .collect()
}

fn check(label: &str, expected: &Value, actual: Value) {
    assert_eq!(
        &actual, expected,
        "\n{label}\n  oracle: {expected}\n  rust  : {actual}\n"
    );
}

/// JS `String(x ?? '')` for the JSON subset the fixtures contain: `null` → `""`, arrays joined
/// with `,` (their own `null` elements → `""`), numbers/booleans via `to_string`.
fn js_record_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(true) => "true".to_owned(),
        Value::Bool(false) => "false".to_owned(),
        Value::Number(number) => number.to_string(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Null => String::new(),
                other => js_record_string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_owned(),
    }
}

/// JS `/^v=spf1(\s|$)/i` on `String(record ?? '').trim()`.
fn js_is_spf_record(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("v=spf1") {
        return false;
    }
    match trimmed[6..].chars().next() {
        None => true,
        Some(c) => c.is_whitespace(),
    }
}

fn run_mail_auth(function: &str, args: &Value) -> Option<Value> {
    let arg = |index: usize| args.get(index).cloned().unwrap_or(Value::Null);
    match function {
        "joinTxtChunks" => {
            let records: Vec<ma::TxtRecordInput> = serde_json::from_value(arg(0))
                .expect("joinTxtChunks arg 0 is a list of chunk arrays / strings / null");
            Some(serde_json::to_value(ma::join_txt_chunks(&records)).expect("serialise"))
        }
        "findSpfRecords" => {
            let txts: Vec<Value> =
                serde_json::from_value(arg(0)).expect("findSpfRecords arg 0 is an array");
            let expected: Vec<Value> = txts
                .iter()
                .filter(|record| js_is_spf_record(&js_record_string(record)))
                .cloned()
                .collect();
            let rust: Vec<Value> = txts
                .iter()
                .filter(|record| {
                    // the Rust analyser only ever sees joined strings; mirror that by checking
                    // the same predicate through the string path and then keeping the original
                    let text = js_record_string(record);
                    let records = ma::find_spf_records(std::slice::from_ref(&text));
                    records.len() == 1
                })
                .cloned()
                .collect();
            assert_eq!(rust, expected, "findSpfRecords: rust filter != JS filter");
            Some(Value::Array(rust))
        }
        "parseSpf" => {
            let record = arg(0);
            let text = js_record_string(&record);
            Some(serde_json::to_value(ma::parse_spf(&text)).expect("serialise"))
        }
        "parseDmarc" => {
            let text = js_record_string(&arg(0));
            Some(serde_json::to_value(ma::parse_dmarc(&text)).expect("serialise"))
        }
        "readDkimKey" => {
            let records: Vec<String> =
                serde_json::from_value(arg(0)).expect("readDkimKey arg 0 is an array of strings");
            Some(serde_json::to_value(ma::read_dkim_key(&records)).expect("serialise"))
        }
        "parseMx" => {
            #[derive(serde::Deserialize)]
            struct RawMx {
                #[serde(default)]
                exchange: Option<String>,
                #[serde(default)]
                priority: Option<serde_json::Number>,
            }
            let raw: Vec<RawMx> =
                serde_json::from_value(arg(0)).expect("parseMx arg 0 is an array");
            let records: Vec<MxRecord> = raw
                .into_iter()
                .map(|record| MxRecord {
                    exchange: record.exchange.unwrap_or_default(),
                    priority: record
                        .priority
                        .and_then(|n| n.as_f64())
                        .filter(|n| n.is_finite())
                        .map(|n| n as u16)
                        .unwrap_or(0),
                })
                .collect();
            Some(serde_json::to_value(ma::parse_mx(&records)).expect("serialise"))
        }
        "registrableApex" => {
            let host = arg(0);
            let text = host.as_str().expect("registrableApex arg is a string");
            Some(Value::String(ma::registrable_apex(text)))
        }
        _ => None,
    }
}

#[test]
fn pure_mail_auth_matches_the_oracle() {
    let fixtures = pure_fixtures("mail-auth");
    assert!(!fixtures.is_empty(), "no mail-auth pure fixtures found");

    let mut ran = 0usize;
    let mut skipped: Vec<String> = Vec::new();
    for (relative, fixture, _) in &fixtures {
        let module = fixture["module"].as_str().expect("module");
        assert_eq!(module, "mail-auth", "{relative}: module");
        let function = fixture["fn"].as_str().expect("fn");
        let args = fixture.get("args").cloned().unwrap_or(Value::Null);
        let expected = &fixture["expected"];
        match run_mail_auth(function, &args) {
            Some(actual) => {
                check(
                    &format!("{relative} ({}: {})", function, fixture["note"]),
                    expected,
                    actual,
                );
                ran += 1;
            }
            None => skipped.push(format!("{relative}: fn {function}")),
        }
    }

    assert!(
        skipped.is_empty(),
        "unhandled mail-auth pure functions: {skipped:#?}"
    );
    assert!(
        ran >= 132,
        "expected at least 132 mail-auth cases, ran {ran}"
    );
}

#[derive(serde::Deserialize)]
struct SummariseOptions {
    #[serde(default)]
    host: Option<String>,
    now: i64,
}

#[derive(serde::Deserialize)]
struct SummariseCase {
    args: (TlsInfo, SummariseOptions),
}

fn run_tls(function: &str, args: &Value, text: Option<&str>) -> Option<Value> {
    let arg = |index: usize| args.get(index).cloned().unwrap_or(Value::Null);
    let as_string = |index: usize| match arg(index) {
        Value::String(value) => value,
        Value::Null => String::new(),
        other => other.to_string(),
    };
    match function {
        "parseCertDate" => Some(match arg(0) {
            Value::String(value) => tl::parse_cert_date(&value)
                .map(Value::from)
                .unwrap_or(Value::Null),
            _ => Value::Null,
        }),
        "parseSanList" => Some(match arg(0) {
            Value::String(value) => serde_json::to_value(tl::parse_san_list(&value)).unwrap(),
            _ => Value::Array(Vec::new()),
        }),
        "matchesName" => Some(Value::Bool(tl::matches_name(&as_string(0), &as_string(1)))),
        "sanNames" => Some(match arg(0) {
            Value::String(value) => serde_json::to_value(tl::san_names(&value)).unwrap(),
            _ => serde_json::to_value(Vec::<String>::new()).unwrap(),
        }),
        "isWeakSignature" => Some(Value::Bool(tl::is_weak_signature(&as_string(0)))),
        "summariseTls" => {
            let text = text.expect("summariseTls needs the raw fixture text");
            let case: SummariseCase = serde_json::from_str(text)
                .unwrap_or_else(|e| panic!("parse summariseTls case: {e}"));
            let (info, options) = case.args;
            let analysis = tl::summarise_tls(&info, options.host.as_deref(), options.now);
            Some(serde_json::to_value(analysis).expect("serialise TlsAnalysis"))
        }
        _ => None,
    }
}

#[test]
fn pure_tls_matches_the_oracle() {
    let fixtures = pure_fixtures("tls");
    assert!(!fixtures.is_empty(), "no tls pure fixtures found");

    let mut ran = 0usize;
    let mut skipped: Vec<String> = Vec::new();
    for (relative, fixture, text) in &fixtures {
        let module = fixture["module"].as_str().expect("module");
        assert_eq!(module, "tls", "{relative}: module");
        let function = fixture["fn"].as_str().expect("fn");
        let args = fixture.get("args").cloned().unwrap_or(Value::Null);
        let expected = &fixture["expected"];
        match run_tls(function, &args, Some(text)) {
            Some(actual) => {
                check(
                    &format!("{relative} ({}: {})", function, fixture["note"]),
                    expected,
                    actual,
                );
                ran += 1;
            }
            None => skipped.push(format!("{relative}: fn {function}")),
        }
    }

    assert!(
        skipped.is_empty(),
        "unhandled tls pure functions: {skipped:#?}"
    );
    assert!(ran >= 53, "expected at least 53 tls cases, ran {ran}");
}

fn run_host_shape(function: &str, args: &Value) -> Option<Value> {
    let as_string = |index: usize| match args.get(index).cloned().unwrap_or(Value::Null) {
        Value::String(value) => value,
        Value::Null => String::new(),
        other => other.to_string(),
    };
    match function {
        "normaliseAddress" => Some(Value::String(hs::normalise_address(&as_string(0)))),
        "planForms" => Some(serde_json::to_value(hs::plan_forms(&as_string(0))).unwrap()),
        _ => None,
    }
}

#[test]
fn pure_host_shape_matches_the_oracle() {
    let fixtures = pure_fixtures("host-shape");
    assert!(!fixtures.is_empty(), "no host-shape pure fixtures found");

    let mut ran = 0usize;
    let mut skipped: Vec<String> = Vec::new();
    for (relative, fixture, _) in &fixtures {
        let module = fixture["module"].as_str().expect("module");
        assert_eq!(module, "host-shape", "{relative}: module");
        let function = fixture["fn"].as_str().expect("fn");
        let args = fixture.get("args").cloned().unwrap_or(Value::Null);
        let expected = &fixture["expected"];
        match run_host_shape(function, &args) {
            Some(actual) => {
                check(
                    &format!("{relative} ({}: {})", function, fixture["note"]),
                    expected,
                    actual,
                );
                ran += 1;
            }
            None => skipped.push(format!("{relative}: fn {function}")),
        }
    }

    assert!(
        skipped.is_empty(),
        "unhandled host-shape pure functions: {skipped:#?}"
    );
    assert!(ran >= 9, "expected at least 9 host-shape cases, ran {ran}");
}

fn run_http(function: &str, args: &Value) -> Option<Value> {
    match function {
        "parseHead" => {
            let body = args.get(0).and_then(Value::as_str).unwrap_or("");
            let limit = args
                .get(1)
                .and_then(|options| options.get("limit"))
                .and_then(Value::as_u64)
                .map(|limit| limit as usize)
                .unwrap_or(200_000);
            Some(serde_json::to_value(ht::parse_head(body, limit)).unwrap())
        }
        _ => None,
    }
}

#[test]
fn pure_http_matches_the_oracle() {
    let fixtures = pure_fixtures("http");
    assert!(!fixtures.is_empty(), "no http pure fixtures found");

    let mut ran = 0usize;
    let mut skipped: Vec<String> = Vec::new();
    for (relative, fixture, _) in &fixtures {
        let module = fixture["module"].as_str().expect("module");
        assert_eq!(module, "http", "{relative}: module");
        let function = fixture["fn"].as_str().expect("fn");
        let args = fixture.get("args").cloned().unwrap_or(Value::Null);
        let expected = &fixture["expected"];
        match run_http(function, &args) {
            Some(actual) => {
                check(
                    &format!("{relative} ({}: {})", function, fixture["note"]),
                    expected,
                    actual,
                );
                ran += 1;
            }
            None => skipped.push(format!("{relative}: fn {function}")),
        }
    }

    assert!(
        skipped.is_empty(),
        "unhandled http pure functions: {skipped:#?}"
    );
    assert!(ran >= 3, "expected at least 3 http cases, ran {ran}");
}

fn txt_records(args: &Value) -> Vec<String> {
    args.get(0)
        .and_then(Value::as_array)
        .map(|records| {
            records
                .iter()
                .map(|record| record.as_str().unwrap_or("").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn run_mail_transport(function: &str, args: &Value) -> Option<Value> {
    match function {
        "parseTags" => {
            let record = args.get(0).and_then(Value::as_str).unwrap_or("");
            Some(serde_json::to_value(mt::parse_tags(record)).unwrap())
        }
        "parseMtaStsTxt" => {
            Some(serde_json::to_value(mt::parse_mta_sts_txt(&txt_records(args))).unwrap())
        }
        "parseMtaStsPolicy" => {
            let text = args.get(0).and_then(Value::as_str).unwrap_or("");
            Some(serde_json::to_value(mt::parse_mta_sts_policy(text)).unwrap())
        }
        "parseTlsRptTxt" => {
            Some(serde_json::to_value(mt::parse_tls_rpt_txt(&txt_records(args))).unwrap())
        }
        "parseBimiTxt" => {
            Some(serde_json::to_value(mt::parse_bimi_txt(&txt_records(args))).unwrap())
        }
        "policyUrl" => {
            let domain = args.get(0).and_then(Value::as_str).unwrap_or("");
            Some(Value::String(mt::policy_url(domain)))
        }
        _ => None,
    }
}

#[test]
fn pure_mail_transport_matches_the_oracle() {
    let fixtures = pure_fixtures("mail-transport");
    assert!(
        !fixtures.is_empty(),
        "no mail-transport pure fixtures found"
    );

    let mut ran = 0usize;
    let mut skipped: Vec<String> = Vec::new();
    for (relative, fixture, _) in &fixtures {
        let module = fixture["module"].as_str().expect("module");
        assert_eq!(module, "mail-transport", "{relative}: module");
        let function = fixture["fn"].as_str().expect("fn");
        let args = fixture.get("args").cloned().unwrap_or(Value::Null);
        let expected = &fixture["expected"];
        match run_mail_transport(function, &args) {
            Some(actual) => {
                check(
                    &format!("{relative} ({}: {})", function, fixture["note"]),
                    expected,
                    actual,
                );
                ran += 1;
            }
            None => skipped.push(format!("{relative}: fn {function}")),
        }
    }

    assert!(
        skipped.is_empty(),
        "unhandled mail-transport pure functions: {skipped:#?}"
    );
    assert!(
        ran >= 24,
        "expected at least 24 mail-transport cases, ran {ran}"
    );
}

fn caa_inputs(args: &Value) -> Vec<hd::CaaInput> {
    args.get(0)
        .and_then(Value::as_array)
        .map(|records| {
            records
                .iter()
                .map(|record| {
                    serde_json::from_value::<hd::CaaInput>(record.clone()).expect("caa input")
                })
                .collect()
        })
        .unwrap_or_default()
}

fn headers_of(args: &Value) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut out = std::collections::BTreeMap::new();
    if let Some(object) = args.get(0).and_then(Value::as_object) {
        for (key, value) in object {
            let values = match value {
                Value::String(text) => vec![text.clone()],
                Value::Array(items) => items
                    .iter()
                    .map(|item| item.as_str().unwrap_or("").to_owned())
                    .collect(),
                _ => Vec::new(),
            };
            out.insert(key.clone(), values);
        }
    }
    out
}

fn run_hardening(function: &str, args: &Value) -> Option<Value> {
    match function {
        "analyseCompression" => {
            let facts: hd::CompressionFacts =
                serde_json::from_value(args.get(0).cloned().unwrap_or(Value::Null))
                    .expect("compression facts");
            Some(serde_json::to_value(hd::analyse_compression(&facts)).unwrap())
        }
        "analyseCookies" => {
            let raw: Vec<String> = args
                .get(0)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .map(|item| item.as_str().unwrap_or("").to_owned())
                        .collect()
                })
                .unwrap_or_default();
            Some(serde_json::to_value(hd::analyse_cookies(&raw)).unwrap())
        }
        "caaIssueValues" => {
            let records = hd::normalise_caa(&caa_inputs(args));
            Some(serde_json::to_value(hd::caa_issue_values(&records)).unwrap())
        }
        "caaNames" => {
            let host = args.get(0).and_then(Value::as_str).unwrap_or("");
            Some(serde_json::to_value(hd::caa_names(host)).unwrap())
        }
        "describeIssuer" => {
            let issuer: Option<check_core::ports::NameAttributes> = match args.get(0) {
                None | Some(Value::Null) => None,
                Some(value) => {
                    Some(serde_json::from_value(value.clone()).expect("issuer name attributes"))
                }
            };
            Some(serde_json::to_value(hd::describe_issuer(issuer.as_ref())).unwrap())
        }
        "detectVersionBanner" => {
            let headers = headers_of(args);
            Some(serde_json::to_value(hd::detect_version_banner(&headers)).unwrap())
        }
        "formatBytes" => {
            let value = args.get(0).and_then(Value::as_f64).unwrap_or(f64::NAN);
            Some(Value::String(hd::format_bytes(value)))
        }
        "normaliseCaa" => {
            let records = hd::normalise_caa(&caa_inputs(args));
            Some(serde_json::to_value(records).unwrap())
        }
        "parseSetCookie" => {
            let raw = args.get(0).and_then(Value::as_str).unwrap_or("");
            Some(serde_json::to_value(hd::parse_set_cookie(raw)).unwrap())
        }
        _ => None,
    }
}

#[test]
fn pure_hardening_matches_the_oracle() {
    let fixtures = pure_fixtures("hardening");
    assert!(!fixtures.is_empty(), "no hardening pure fixtures found");
    let mut ran = 0usize;
    let mut skipped: Vec<String> = Vec::new();
    for (relative, fixture, _) in &fixtures {
        let function = fixture["fn"].as_str().expect("fn");
        let args = fixture.get("args").cloned().unwrap_or(Value::Null);
        match run_hardening(function, &args) {
            Some(actual) => {
                check(
                    &format!("{relative} ({function}: {})", fixture["note"]),
                    &fixture["expected"],
                    actual,
                );
                ran += 1;
            }
            None => skipped.push(format!("{relative}: fn {function}")),
        }
    }
    assert!(
        skipped.is_empty(),
        "unhandled hardening pure functions: {skipped:#?}"
    );
    assert!(ran >= 34, "expected at least 34 hardening cases, ran {ran}");
}
