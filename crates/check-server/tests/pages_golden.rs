//! HTML golden gate for W5: every page the server can render must equal the oracle's bytes.
//!
//! The fixtures in `fixtures/pages/` were recorded by `tools/record-pages.mjs` from the Node
//! oracle at the live fixtures' frozen clock (no network). Report inputs live in
//! `fixtures/pages/inputs/*.json` and feed `pages::report_page` directly; elsewhere the route
//! tests feed the same inputs through a fake runner.

use std::fs;
use std::path::{Path, PathBuf};

use check_server::pages;
use check_server::report::ReportEntry;

const DOMAINS: [&str; 9] = [
    "digikedai.com",
    "example.com",
    "expired.badssl.com",
    "google.com",
    "hoelee.com",
    "http.badssl.com",
    "microsoft.com",
    "self-signed.badssl.com",
    "sifumail.com",
];

const SYNTHETICS: [&str; 5] = [
    "synthetic-probe-ok",
    "synthetic-probe-bytes-at-least",
    "synthetic-probe-not-checked",
    "synthetic-probe-too-large",
    "synthetic-no-http",
];

fn pages_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/pages")
}

fn read_fixture(name: &str) -> String {
    let path = pages_dir().join(name);
    fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("missing page fixture {}: {err}", path.display()))
}

fn assert_page(name: &str, rendered: &str) {
    let expected = read_fixture(name);
    if rendered != expected {
        let mismatch = rendered
            .bytes()
            .zip(expected.bytes())
            .position(|(a, b)| a != b)
            .unwrap_or_else(|| rendered.len().min(expected.len()));
        let lo = mismatch.saturating_sub(120);
        let hi_a = (mismatch + 200).min(rendered.len());
        let hi_b = (mismatch + 200).min(expected.len());
        panic!(
            "{name} differs from the oracle page at byte {mismatch} \
             (rust {} B, oracle {} B)\n--- rust[{lo}..{hi_a}] ---\n{}\n--- oracle[{lo}..{hi_b}] ---\n{}",
            rendered.len(),
            expected.len(),
            &rendered[lo..hi_a],
            &expected[lo..hi_b],
        );
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReportInput {
    host: String,
    checked_at: String,
    results: Vec<ReportEntry>,
    http_result: Option<ReportEntry>,
}

fn load_report_input(name: &str) -> ReportInput {
    let path = pages_dir().join("inputs").join(name);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("missing report input {}: {err}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("report input {} did not parse: {err}", path.display()))
}

fn render_report(name: &str, stale: bool) -> String {
    let input = load_report_input(name);
    pages::report_page(
        &input.host,
        &input.results,
        input.http_result.as_ref(),
        &input.checked_at,
        stale,
    )
}

#[test]
fn indexable_pages_match_the_oracle_bytes() {
    assert_page("hub.html", &pages::hub_page());
    assert_page("ssl.html", &pages::ssl_page());
    assert_page("email-auth.html", &pages::email_auth_page());
    assert_page("headers.html", &pages::headers_page());
    assert_page("about.html", &pages::about_page());
}

#[test]
fn error_pages_match_the_oracle_bytes() {
    assert_page(
        "error-not-here.html",
        &pages::error_page("Not here", "This service lives under /check/.", 404).html,
    );
    assert_page(
        "error-page-not-found.html",
        &pages::error_page(
            "Page not found",
            "That address is not part of Hoelee Check. Start from the front page.",
            404,
        )
        .html,
    );
    assert_page(
        "error-something-went-wrong.html",
        &pages::error_page(
            "Something went wrong",
            "The check failed on our side, not yours. Try again in a moment.",
            500,
        )
        .html,
    );
    assert_page(
        "error-too-many.html",
        &pages::error_page(
            "Too many checks from this connection",
            "This service allows ten checks a minute and a hundred a day, because it is one small machine \
             and every check dials out to somebody else's server. Try again in 60 seconds.",
            429,
        )
        .html,
    );
    let meta: serde_json::Value = serde_json::from_str(&read_fixture("meta.json")).unwrap();
    let bad_message = meta["badMessage"].as_str().unwrap();
    assert_page(
        "error-bad-domain.html",
        &pages::error_page("That is not a domain we can check", bad_message, 400).html,
    );
    assert_eq!(pages::error_page("x", "y", 404).status, 404);
    assert_eq!(pages::error_page("x", "y", 500).status, 500);
}

#[test]
fn live_reports_match_the_oracle_bytes_and_differ_only_by_the_stale_flag() {
    for domain in DOMAINS {
        let fresh = render_report(&format!("report-{domain}.json"), false);
        assert_page(&format!("report-{domain}.html"), &fresh);
        let stale = render_report(&format!("report-{domain}.json"), true);
        assert_page(&format!("report-{domain}-stale.html"), &stale);
        assert!(stale.contains("served from a short-lived cache"));
        assert!(!fresh.contains("served from a short-lived cache"));
    }
}

#[test]
fn oracle_report_inputs_round_trip_through_the_rust_report_types() {
    // The golden inputs include preview/redirects on the http entry; re-serialising the parsed
    // entries must be lossless for those page-only fields.
    for domain in DOMAINS {
        let input = load_report_input(&format!("report-{domain}.json"));
        let http = input
            .results
            .iter()
            .find(|r| r.id == check_core::CheckId::Http)
            .expect("http entry");
        let extras = fs::read_to_string(
            pages_dir()
                .join("http-extras")
                .join(format!("{domain}.json")),
        )
        .unwrap();
        let extras: serde_json::Value = serde_json::from_str(&extras).unwrap();
        assert_eq!(
            http.preview.is_some(),
            extras["hasPreview"].as_bool().unwrap(),
            "{domain} preview presence"
        );
        assert_eq!(
            http.redirects.is_some(),
            extras["hasRedirects"].as_bool().unwrap(),
            "{domain} redirects presence"
        );
        if let Some(preview) = &extras["preview"].as_object() {
            let got = serde_json::to_value(http.preview.as_ref().unwrap()).unwrap();
            let expected = serde_json::Value::Object(serde_json::Map::clone(preview));
            assert_eq!(got, expected, "{domain} preview json");
        }
        if let Some(redirects) = &extras["redirects"].as_object() {
            let got = serde_json::to_value(http.redirects.as_ref().unwrap()).unwrap();
            let expected = serde_json::Value::Object(serde_json::Map::clone(redirects));
            assert_eq!(got, expected, "{domain} redirects json");
        }
    }
}

#[test]
fn synthetic_probe_and_missing_http_cases_match_the_oracle_bytes() {
    for name in SYNTHETICS {
        let rendered = render_report(&format!("{name}.json"), false);
        assert_page(&format!("{name}.html"), &rendered);
    }
    // The synthetic cases must actually exercise the three image-probe branches plus no-http.
    let ok = read_fixture("synthetic-probe-ok.html");
    assert!(
        ok.contains("200 image/png, 136 KB"),
        "ok probe line missing"
    );
    let at_least = read_fixture("synthetic-probe-bytes-at-least.html");
    assert!(
        at_least.contains("at least 1 KB"),
        "bytesAtLeast probe line missing"
    );
    let not_checked = read_fixture("synthetic-probe-not-checked.html");
    assert!(
        not_checked.contains("not checked —"),
        "not-checked probe line missing"
    );
    let too_large = read_fixture("synthetic-probe-too-large.html");
    assert!(
        too_large.contains("over the 300 KB WhatsApp limit"),
        "too-large verdict missing"
    );
    let no_http = read_fixture("synthetic-no-http.html");
    assert!(!no_http.contains("What your customer sees"));
}

#[test]
fn preview_card_is_present_exactly_when_the_http_entry_has_one() {
    for domain in DOMAINS {
        let input = load_report_input(&format!("report-{domain}.json"));
        let html = pages::report_page(
            &input.host,
            &input.results,
            input.http_result.as_ref(),
            &input.checked_at,
            false,
        );
        let has_preview = input
            .http_result
            .as_ref()
            .is_some_and(|r| r.preview.is_some());
        assert_eq!(
            html.contains("How your link looks in WhatsApp"),
            has_preview,
            "{domain} WhatsApp card"
        );
    }
}

#[test]
fn six_check_copy_is_clean_across_every_page_and_report() {
    // W6.0 closed DEVIATIONS #10: no page or report may advertise who-holds, the registry step or
    // seven checks (the SSL page's "seven days" reminder is unrelated and stays).
    let forbidden = [
        "Who holds the keys",
        "who holds the domain",
        "who-holds",
        "domain ownership",
        "Seven things",
        "seven narrow",
        "Run all seven",
        "FIVE CHECKS",
        "<h3>Registry</h3>",
    ];
    let mut pages = vec![
        ("hub.html".to_owned(), pages::hub_page()),
        ("ssl.html".to_owned(), pages::ssl_page()),
        ("email-auth.html".to_owned(), pages::email_auth_page()),
        ("headers.html".to_owned(), pages::headers_page()),
        ("about.html".to_owned(), pages::about_page()),
        (
            "error-not-here.html".to_owned(),
            pages::error_page("Not here", "This service lives under /check/.", 404).html,
        ),
    ];
    for domain in DOMAINS {
        pages.push((
            format!("report-{domain}.html"),
            render_report(&format!("report-{domain}.json"), false),
        ));
    }
    for (name, html) in &pages {
        for needle in forbidden {
            assert!(
                !html.contains(needle),
                "{name} still contains forbidden copy {needle:?}"
            );
        }
        assert!(
            html.contains("mail transport, link preview, www and page hardening in one pass"),
            "{name} missing the six-check og:image:alt"
        );
    }
    let hub = pages::hub_page();
    for expected in [
        "Six things decide whether a Malaysian business looks real online",
        "This service reads all six from the public",
        "<h3>DNS &amp; mail</h3>",
        "<h3>Redirects &amp; www</h3>",
        "<h3>HTTPS &amp; SSL</h3>",
        "<h3>Preview &amp; hardening</h3>",
        "All four are public records and public responses.",
        "It answers six narrow questions with evidence you can see",
        "Run all six checks",
    ] {
        assert!(hub.contains(expected), "hub missing {expected:?}");
    }
    let about = pages::about_page();
    assert!(!about.contains("domain registry"));
    assert!(!about.contains("registry record"));
    let report = render_report("report-hoelee.com.json", false);
    assert!(
        report.contains(
            "hoelee.com — certificate, email, link preview, www and page hardening report"
        )
    );
    assert!(report
        .contains("Certificate, email authentication, link preview, www consistency and page hardening for hoelee.com."));
}
