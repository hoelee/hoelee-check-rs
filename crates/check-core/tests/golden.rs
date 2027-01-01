//! Golden fixtures: what the Node oracle recorded, replayed against the Rust contract.
//!
//! W1 scope: the fixtures load, every recorded check output deserialises into [`CheckOutput`]
//! and serialises back to **exactly** the oracle's JSON. The per-check replay tests (feeding the
//! recorded DNS/HTTP/TLS inputs through the Rust analysers) arrive with the analysers in W3/W4.

use std::fs;
use std::path::{Path, PathBuf};

use check_core::{CheckId, CheckOutput};
use serde_json::Value;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn read_json_dir(dir: &Path) -> Vec<(PathBuf, Value)> {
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
    let mut paths = Vec::new();
    walk(dir, &mut paths);
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let text =
                fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
            let value: Value = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("parse {}: {e}", p.display()));
            (p, value)
        })
        .collect()
}

#[test]
fn live_fixtures_cover_every_check_and_every_state() {
    let files = read_json_dir(&fixtures_dir().join("live"));
    assert!(
        files.len() >= 8,
        "expected at least 8 live domains, found {}",
        files.len()
    );

    let mut seen_states = std::collections::BTreeSet::new();
    let mut total_outputs = 0usize;

    for (path, value) in &files {
        let domain = value["domain"].as_str().expect("domain");
        assert_eq!(
            value["now"], 1_798_804_800_000i64,
            "{domain}: the frozen clock is 2027-01-01T12:00:00Z"
        );
        assert_eq!(
            value["nowIso"], "2027-01-01T12:00:00.000Z",
            "{domain}: nowIso must be the same instant as now"
        );
        assert!(value["capturedAt"].is_string(), "{domain}: capturedAt");
        assert!(value["lookup"].is_object(), "{domain}: lookup map");
        assert!(value["dns"].is_array(), "{domain}: dns exchanges");
        assert!(value["http"].is_array(), "{domain}: http exchanges");
        assert!(value["tls"].is_array(), "{domain}: tls exchanges");

        let results = value["results"].as_object().expect("results object");
        for id in CheckId::ALL {
            let raw = results
                .get(id.as_str())
                .unwrap_or_else(|| panic!("{}: missing result for {id}", path.display()));

            let parsed: CheckOutput = serde_json::from_value(raw.clone())
                .unwrap_or_else(|e| panic!("{domain}/{id}: CheckOutput decode failed: {e}"));
            seen_states.insert(parsed.state.to_string());
            total_outputs += 1;

            // The contract is only useful if it round-trips the oracle's JSON byte for byte
            // (a stray extra field would be silently dropped otherwise).
            let back = serde_json::to_value(&parsed).expect("serialise CheckOutput");
            assert_eq!(
                &back, raw,
                "{domain}/{id}: round-trip changed the oracle JSON"
            );
        }
    }

    assert_eq!(total_outputs, files.len() * CheckId::ALL.len());
    assert!(
        seen_states.contains("ok")
            && seen_states.contains("warn")
            && seen_states.contains("fail")
            && seen_states.contains("not-evaluated"),
        "live fixtures should exercise all four states, saw {seen_states:?}"
    );
}

#[test]
fn pure_fixtures_are_well_formed_and_numerous() {
    let dir = fixtures_dir().join("pure");
    let mut count = 0usize;
    let mut functions = std::collections::BTreeSet::new();

    for (path, value) in read_json_dir(&dir) {
        let module = value["module"].as_str().expect("module");
        let function = value["fn"].as_str().expect("fn");
        assert!(
            value["args"].is_array(),
            "{}: args must be an array",
            path.display()
        );
        assert!(
            value.get("expected").is_some(),
            "{}: expected",
            path.display()
        );
        count += 1;
        functions.insert(format!("{module}.{function}"));
    }

    assert!(
        count >= 100,
        "expected a substantial pure corpus (>= 100 cases), found {count}"
    );
    for expected in [
        "mail-auth.parseSpf",
        "mail-auth.parseDmarc",
        "mail-auth.readDkimKey",
        "mail-transport.parseMtaStsPolicy",
        "tls.matchesName",
        "http.parseHead",
        "host-shape.planForms",
        "hardening.parseSetCookie",
    ] {
        assert!(
            functions.contains(expected),
            "pure corpus is missing {expected}"
        );
    }
}

#[test]
fn node_source_fingerprint_exists_and_names_the_oracle() {
    let text = fs::read_to_string(fixtures_dir().join("node-source.sha256"))
        .expect("fixtures/node-source.sha256 is written by tools/record-fixtures.mjs");
    assert!(text.contains("# node repo :"), "fingerprint header");
    assert!(text.contains("# git head  :"), "fingerprint git line");
    let hashed = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .count();
    assert!(
        hashed >= 20,
        "expected the whole oracle source tree, hashed {hashed} files"
    );
}

/// The harness reports what is still pending: W1 ships zero analysers, so all six checks are
/// listed here until their analysers land (and this list is what W3/W4 delete entries from).
#[test]
fn pending_checks_are_exactly_the_six_oracle_checks() {
    let pending: Vec<&str> = vec![
        "mail-auth",
        "mail-transport",
        "tls",
        "http",
        "host-shape",
        "hardening",
    ];
    let all: Vec<&str> = CheckId::ALL.iter().map(|id| id.as_str()).collect();
    assert_eq!(
        pending, all,
        "pending list must mirror CheckId::ALL in report order"
    );
}
