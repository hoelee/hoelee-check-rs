//! Offline route gate for the W5 axum server: every route, header set, status code and cache /
//! rate-limit behaviour is exercised through `tower::ServiceExt::oneshot` against a fake runner
//! and a pinned clock. No network, no listening socket.
//!
//! Golden pages come from `fixtures/pages/` (recorded from the Node oracle by
//! `tools/record-pages.mjs`); report inputs live in `fixtures/pages/inputs/` and feed the fake
//! runner so the cold-path report HTML must equal the oracle's bytes.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use check_core::checks::http::HttpExtras;
use check_core::{CheckId, CheckOutput, State};
use check_server::assets;
use check_server::clock::{FixedClock, SystemClock};
use check_server::report::{AppState, CheckRunner, Config, PaidReport, ReportEntry, RunOutput};
use check_server::router;
use http_body_util::BodyExt;
use tokio::sync::Barrier;
use tower::ServiceExt;

const NOW: i64 = 1_798_804_800_000; // 2027-01-01T12:00:00.000Z, the fixtures' frozen clock
const CSP_PAGE: &str = "default-src 'none'; img-src 'self' https: data:; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

fn pages_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/pages")
}

fn fixture(name: &str) -> String {
    let path = pages_dir().join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("missing page fixture {}: {err}", path.display()))
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    let path = pages_dir().join(name);
    std::fs::read(&path)
        .unwrap_or_else(|err| panic!("missing page fixture {}: {err}", path.display()))
}

#[derive(serde::Deserialize)]
struct ReportInput {
    results: Vec<ReportEntry>,
}

fn input_entries(name: &str) -> ReportInput {
    let text = fixture(&format!("inputs/{name}"));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("input {name}: {err}"))
}

/// One fake host's scripted check outputs.
#[derive(Clone)]
struct HostScript {
    outputs: HashMap<CheckId, RunOutput>,
    delay_ms: u64,
    per_id_delay: HashMap<CheckId, u64>,
    barrier: Option<Arc<Barrier>>,
}

impl HostScript {
    fn uniform(state: State) -> Self {
        let mut outputs = HashMap::new();
        for id in CheckId::ALL {
            outputs.insert(
                id,
                RunOutput {
                    output: CheckOutput {
                        state,
                        summary: format!("{state} summary"),
                        evidence: vec![],
                        findings: vec![],
                    },
                    extras: HttpExtras::default(),
                },
            );
        }
        HostScript {
            outputs,
            delay_ms: 0,
            per_id_delay: HashMap::new(),
            barrier: None,
        }
    }

    fn state(mut self, id: CheckId, state: State) -> Self {
        self.outputs.get_mut(&id).expect("id present").output.state = state;
        self
    }

    fn delay(mut self, id: CheckId, ms: u64) -> Self {
        self.per_id_delay.insert(id, ms);
        self
    }

    fn every_delay(mut self, ms: u64) -> Self {
        self.delay_ms = ms;
        self
    }
}

fn script_from_input(name: &str) -> HostScript {
    let input = input_entries(name);
    let mut outputs = HashMap::new();
    for entry in input.results {
        outputs.insert(
            entry.id,
            RunOutput {
                output: entry.output.clone(),
                extras: HttpExtras {
                    preview: entry.preview.clone(),
                    redirects: entry.redirects.clone(),
                },
            },
        );
    }
    HostScript {
        outputs,
        delay_ms: 0,
        per_id_delay: HashMap::new(),
        barrier: None,
    }
}

#[derive(Default)]
struct FakeRunner {
    hosts: HashMap<String, HostScript>,
    runs: Mutex<Vec<(String, CheckId)>>,
    active_by_host: Mutex<HashMap<String, usize>>,
    overlapped_hosts: AtomicBool,
}

impl FakeRunner {
    fn new(hosts: impl IntoIterator<Item = (String, HostScript)>) -> Arc<Self> {
        Arc::new(FakeRunner {
            hosts: hosts.into_iter().collect(),
            runs: Mutex::new(Vec::new()),
            active_by_host: Mutex::new(HashMap::new()),
            overlapped_hosts: AtomicBool::new(false),
        })
    }

    fn run_count(&self) -> usize {
        self.runs.lock().unwrap().len()
    }

    fn run_count_for(&self, host: &str) -> usize {
        self.runs
            .lock()
            .unwrap()
            .iter()
            .filter(|(h, _)| h == host)
            .count()
    }

    fn run_ids(&self) -> Vec<(String, CheckId)> {
        self.runs.lock().unwrap().clone()
    }
}

impl CheckRunner for FakeRunner {
    fn run<'a>(
        &'a self,
        id: CheckId,
        host: &'a str,
        _now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = RunOutput> + Send + 'a>> {
        Box::pin(async move {
            self.runs.lock().unwrap().push((host.to_owned(), id));
            {
                let mut active = self.active_by_host.lock().unwrap();
                *active.entry(host.to_owned()).or_insert(0) += 1;
                if active.iter().any(|(h, count)| h != host && *count > 0) {
                    self.overlapped_hosts.store(true, Ordering::SeqCst);
                }
            }
            let script = self
                .hosts
                .get(host)
                .unwrap_or_else(|| panic!("FakeRunner: no script for host {host}"));
            if let Some(barrier) = &script.barrier {
                barrier.wait().await;
            }
            let delay = script
                .per_id_delay
                .get(&id)
                .copied()
                .unwrap_or(script.delay_ms);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            let output = script
                .outputs
                .get(&id)
                .unwrap_or_else(|| panic!("FakeRunner: no output for {host}/{id}"))
                .clone();
            {
                let mut active = self.active_by_host.lock().unwrap();
                let count = active.get_mut(host).expect("active host entry");
                *count -= 1;
                if *count == 0 {
                    active.remove(host);
                }
            }
            output
        })
    }
}

fn test_config() -> Config {
    let mut config = Config::defaults();
    config.version = "1.0.0".to_owned();
    config.commit = "dev".to_owned();
    config
}

fn state_with(
    config: Config,
    clock: Arc<dyn check_server::clock::Clock>,
    runner: Arc<dyn CheckRunner>,
) -> AppState {
    AppState::new(config, clock, runner)
}

struct Harness {
    app: Router,
    state: AppState,
    clock: Option<Arc<FixedClock>>,
    runner: Arc<FakeRunner>,
}

fn harness(scripts: impl IntoIterator<Item = (String, HostScript)>, config: Config) -> Harness {
    let runner = FakeRunner::new(scripts);
    let fixed = Arc::new(FixedClock::new(NOW));
    let state = state_with(
        config,
        fixed.clone(),
        runner.clone() as Arc<dyn CheckRunner>,
    );
    let app = router(state.clone());
    Harness {
        app,
        state,
        clock: Some(fixed),
        runner,
    }
}

fn live_harness(domains: &[&str]) -> Harness {
    harness(
        domains.iter().map(|domain| {
            (
                domain.to_string(),
                script_from_input(&format!("report-{domain}.json")),
            )
        }),
        test_config(),
    )
}

impl Harness {
    async fn get(&self, uri: &str) -> Response {
        self.request(Method::GET, uri, &[]).await
    }

    async fn get_xff(&self, uri: &str, xff: &str) -> Response {
        self.request(Method::GET, uri, &[("x-forwarded-for", xff)])
            .await
    }

    async fn request(&self, method: Method, uri: &str, headers: &[(&str, &str)]) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(Body::empty()).expect("request");
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("router is infallible");
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body collect")
            .to_bytes()
            .to_vec();
        Response {
            status,
            headers,
            body,
        }
    }
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Response {
    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).expect("utf-8 body")
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn header_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .headers
            .keys()
            .map(|name| name.as_str().to_owned())
            .collect();
        names.sort();
        names
    }

    fn assert_security_headers(&self) {
        assert_eq!(self.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(
            self.header("referrer-policy"),
            Some("strict-origin-when-cross-origin")
        );
        assert_eq!(self.header("x-frame-options"), Some("DENY"));
        assert_eq!(self.header("content-security-policy"), Some(CSP_PAGE));
    }

    fn assert_html_defaults(&self, body: &str) {
        assert_eq!(
            self.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            self.header("content-length"),
            Some(body.len().to_string().as_str())
        );
        self.assert_security_headers();
    }
}

/* ------------------------------------------------------------------------------------ pages */

#[tokio::test]
async fn indexable_pages_served_byte_for_byte_with_cache_and_security_headers() {
    let h = harness(Vec::new(), test_config());
    let cases = [
        ("/check", "hub.html"),
        ("/check/", "hub.html"),
        ("/check/ssl/", "ssl.html"),
        ("/check/spf-dkim-dmarc/", "email-auth.html"),
        ("/check/headers/", "headers.html"),
        ("/check/about/", "about.html"),
    ];
    for (uri, name) in cases {
        let res = h.get(uri).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}");
        assert_eq!(
            res.header("cache-control"),
            Some("public, max-age=600"),
            "{uri}"
        );
        res.assert_html_defaults(&res.text());
        assert_eq!(res.text(), fixture(name), "{uri} body");
    }
}

#[tokio::test]
async fn head_requests_return_headers_only() {
    let h = live_harness(&["hoelee.com"]);
    let golden = fixture("hub.html");
    let res = h.request(Method::HEAD, "/check/", &[]).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(
        res.header("content-length"),
        Some(golden.len().to_string().as_str())
    );
    assert_eq!(res.header("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(res.header("cache-control"), Some("public, max-age=600"));
    res.assert_security_headers();
    assert!(res.body.is_empty(), "HEAD body must be empty");

    // Static asset HEAD keeps the asset's content-length.
    let css = fixture_bytes("assets/style.css");
    let res = h
        .request(Method::HEAD, "/check/assets/style.css", &[])
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(
        res.header("content-length"),
        Some(css.len().to_string().as_str())
    );
    assert!(res.body.is_empty());

    // 404 HEAD.
    let not_here = fixture("error-not-here.html");
    let res = h.request(Method::HEAD, "/elsewhere", &[]).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(
        res.header("content-length"),
        Some(not_here.len().to_string().as_str())
    );
    assert!(res.body.is_empty());

    // Health HEAD.
    let res = h.request(Method::HEAD, "/check/api/health", &[]).await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.header("content-length").is_some());
    assert!(res.body.is_empty());

    // Redirect HEAD.
    let res = h.request(Method::HEAD, "/check/?d=hoelee.com", &[]).await;
    assert_eq!(res.status, StatusCode::FOUND);
    assert_eq!(res.header("location"), Some("/check/report/hoelee.com"));
    assert!(res.body.is_empty());

    // Report HEAD: content-length is the fresh golden report.
    let report = fixture("report-hoelee.com.html");
    let res = h
        .request(Method::HEAD, "/check/report/hoelee.com", &[])
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(
        res.header("content-length"),
        Some(report.len().to_string().as_str())
    );
    assert_eq!(res.header("x-robots-tag"), Some("noindex, nofollow"));
    assert!(res.body.is_empty());
    assert_eq!(h.runner.run_count(), 6, "HEAD report computes like GET");
}

#[tokio::test]
async fn outside_the_prefix_and_unknown_paths_answer_the_oracle_404_pages() {
    let h = harness(Vec::new(), test_config());
    // Outside /check → "Not here"; the oracle sends no cache-control header here.
    for uri in ["/", "/ssl/", "/checking", "/favicon.ico"] {
        let res = h.get(uri).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(res.text(), fixture("error-not-here.html"), "{uri}");
        res.assert_html_defaults(&res.text());
        assert_eq!(
            res.header("cache-control"),
            None,
            "{uri} must not set cache-control"
        );
    }
    // Inside the prefix but unknown → "Page not found" (trailing slash is significant).
    for uri in [
        "/check/nope",
        "/check/ssl",
        "/check/headers",
        "/check/about",
        "/check/report",
    ] {
        let res = h.get(uri).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(res.text(), fixture("error-page-not-found.html"), "{uri}");
        res.assert_html_defaults(&res.text());
        assert_eq!(res.header("cache-control"), None, "{uri}");
    }
}

#[tokio::test]
async fn only_get_and_head_are_allowed_and_the_405_comes_before_routing() {
    let h = live_harness(&["hoelee.com"]);
    for (method, uri) in [
        (Method::POST, "/check/"),
        (Method::POST, "/check/definitely-not-a-page"),
        (Method::PUT, "/check/report/hoelee.com"),
        (Method::DELETE, "/check/assets/style.css"),
        (Method::PATCH, "/check/api/health"),
        (Method::OPTIONS, "/check/?d=hoelee.com"),
    ] {
        let res = h.request(method.clone(), uri, &[]).await;
        assert_eq!(res.status, StatusCode::METHOD_NOT_ALLOWED, "{method} {uri}");
        assert_eq!(res.text(), "Method not allowed", "{method} {uri}");
        assert_eq!(res.header("allow"), Some("GET, HEAD"), "{method} {uri}");
        res.assert_html_defaults("Method not allowed");
    }
    assert_eq!(
        h.runner.run_count(),
        0,
        "no check runs for rejected methods"
    );
}

#[tokio::test]
async fn static_assets_match_the_oracle_bytes_and_carry_only_their_four_headers() {
    let h = harness(Vec::new(), test_config());
    let cases = [
        (
            "/check/assets/style.css",
            "text/css; charset=utf-8",
            "assets/style.css",
        ),
        ("/check/assets/og.png", "image/png", "assets/og.png"),
    ];
    for (uri, content_type, file) in cases {
        let expected = fixture_bytes(file);
        let res = h.get(uri).await;
        assert_eq!(res.status, StatusCode::OK, "{uri}");
        assert_eq!(res.body, expected, "{uri} bytes");
        assert_eq!(res.header("content-type"), Some(content_type), "{uri}");
        assert_eq!(
            res.header("content-length"),
            Some(expected.len().to_string().as_str()),
            "{uri}"
        );
        assert_eq!(
            res.header("cache-control"),
            Some("public, max-age=86400"),
            "{uri}"
        );
        assert_eq!(
            res.header_names(),
            vec![
                "cache-control".to_owned(),
                "content-length".to_owned(),
                "content-type".to_owned(),
                "x-content-type-options".to_owned(),
            ],
            "{uri} must not carry CSP / referrer / frame headers"
        );
        assert_eq!(res.header("x-content-type-options"), Some("nosniff"));
    }
    // The crate's compile-time assets are the same bytes the fixture recorded.
    assert_eq!(
        assets::STYLE_CSS,
        fixture_bytes("assets/style.css").as_slice()
    );
    assert_eq!(assets::OG_PNG, fixture_bytes("assets/og.png").as_slice());
}

#[tokio::test]
async fn api_health_reports_only_the_six_rust_checks() {
    let h = harness(Vec::new(), test_config());
    let res = h.get("/check/api/health").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(
        res.text(),
        "{\"ok\":true,\"version\":\"1.0.0\",\"commit\":\"dev\",\"checks\":[\"mail-auth\",\"mail-transport\",\"tls\",\"http\",\"host-shape\",\"hardening\"]}"
    );
    assert_eq!(
        res.header("content-type"),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(res.header("cache-control"), Some("no-store"));
    res.assert_security_headers();
    assert!(
        !res.text().contains("who-holds"),
        "must never advertise who-holds"
    );
}

/* ------------------------------------------------------------------------------- start report */

#[tokio::test]
async fn start_report_redirects_a_valid_domain_with_the_oracles_headers() {
    let h = harness(Vec::new(), test_config());
    let cases = [
        ("/check/?d=hoelee.com", "/check/report/hoelee.com"),
        ("/check?d=hoelee.com", "/check/report/hoelee.com"),
        ("/check/ssl/?d=Example.COM", "/check/report/example.com"),
        (
            "/check/spf-dkim-dmarc/?d=hoelee.com",
            "/check/report/hoelee.com",
        ),
        ("/check/headers/?d=hoelee.com", "/check/report/hoelee.com"),
        (
            "/check/?d=https%3A%2F%2Fwww.hoelee.com%2Fsome%2Fpath",
            "/check/report/www.hoelee.com",
        ),
    ];
    for (uri, location) in cases {
        let res = h.get(uri).await;
        assert_eq!(res.status, StatusCode::FOUND, "{uri}");
        assert_eq!(res.header("location"), Some(location), "{uri}");
        assert_eq!(res.header("content-length"), Some("0"), "{uri}");
        assert_eq!(res.header("cache-control"), Some("no-store"), "{uri}");
        assert_eq!(
            res.header_names(),
            vec![
                "cache-control".to_owned(),
                "content-length".to_owned(),
                "location".to_owned(),
            ],
            "{uri}: redirect carries no security headers"
        );
        assert!(res.body.is_empty(), "{uri}");
    }
    assert_eq!(h.runner.run_count(), 0);
}

#[tokio::test]
async fn start_report_rejects_an_ip_and_a_malformed_domain_with_the_400_page() {
    let h = harness(Vec::new(), test_config());
    let res = h.get("/check/?d=127.0.0.1").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(res.text(), fixture("error-bad-domain.html"));
    res.assert_html_defaults(&res.text());
    assert_eq!(res.header("cache-control"), Some("no-store"));

    let res = h.get("/check/ssl/?d=bad%20domain").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(
        res.text()
            .contains("That does not look like a domain name.")
    );
    assert_eq!(res.header("cache-control"), Some("no-store"));
    res.assert_security_headers();

    let res = h.get("/check/?d=hoelee.com%3A8080").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(res.text().contains("Only ports 80 and 443 can be checked."));
}

#[tokio::test]
async fn the_d_parameter_only_applies_to_the_four_form_pages() {
    let h = harness(Vec::new(), test_config());
    // /about/ ignores ?d= and /about/ is not one of the form pages.
    let res = h.get("/check/about/?d=hoelee.com").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), fixture("about.html"));
    // An empty ?d= falls through to the page itself.
    let res = h.get("/check/?d=").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), fixture("hub.html"));
    // Unknown path with ?d= is a 404, not a redirect.
    let res = h.get("/check/nope?d=hoelee.com").await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn start_report_is_rate_limited_before_parsing() {
    let h = harness(Vec::new(), test_config());
    for _ in 0..10 {
        let res = h.get_xff("/check/?d=hoelee.com", "1.2.3.4").await;
        assert_eq!(res.status, StatusCode::FOUND);
    }
    // Eleventh hit is denied, even though the input is valid…
    let res = h.get_xff("/check/?d=hoelee.com", "1.2.3.4").await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(res.text(), fixture("error-too-many.html"));
    res.assert_html_defaults(&res.text());
    assert_eq!(res.header("retry-after"), Some("60"));
    assert_eq!(res.header("cache-control"), Some("no-store"));
    // …and the counter is checked before parseTarget for bad input too.
    let res = h.get_xff("/check/?d=127.0.0.1", "1.2.3.4").await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    // A different forwarded address has its own bucket.
    let res = h.get_xff("/check/?d=hoelee.com", "5.6.7.8").await;
    assert_eq!(res.status, StatusCode::FOUND);
}

#[tokio::test]
async fn client_ip_uses_the_first_forwarded_entry_and_falls_back_to_unknown() {
    let h = harness(Vec::new(), test_config());
    for _ in 0..10 {
        assert_eq!(
            h.get_xff("/check/?d=hoelee.com", " 9.9.9.9 , 10.0.0.1")
                .await
                .status,
            StatusCode::FOUND
        );
    }
    let res = h.get_xff("/check/?d=hoelee.com", "9.9.9.9").await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);

    // No forwarded header and no ConnectInfo: every anonymous caller shares "unknown".
    let h2 = harness(Vec::new(), test_config());
    for _ in 0..10 {
        assert_eq!(
            h2.get("/check/?d=hoelee.com").await.status,
            StatusCode::FOUND
        );
    }
    assert_eq!(
        h2.get("/check/?d=hoelee.com").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/* ---------------------------------------------------------------------------------- reports */

#[tokio::test]
async fn report_cold_path_matches_the_oracle_and_stale_hits_the_cache_without_spending_quota() {
    let h = live_harness(&["hoelee.com"]);
    let fresh_golden = fixture("report-hoelee.com.html");
    let stale_golden = fixture("report-hoelee.com-stale.html");

    let res = h
        .request(
            Method::GET,
            "/check/report/hoelee.com",
            &[("x-forwarded-for", "1.2.3.4")],
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), fresh_golden);
    res.assert_html_defaults(&fresh_golden);
    assert_eq!(res.header("cache-control"), Some("public, max-age=300"));
    assert_eq!(res.header("x-robots-tag"), Some("noindex, nofollow"));
    assert_eq!(h.runner.run_count(), 6, "cold report runs all six checks");

    let paid: PaidReport =
        check_server::report::cached_report(&h.state, "hoelee.com").expect("report was cached");
    assert_eq!(paid.host, "hoelee.com");
    assert_eq!(paid.checked_at, "2027-01-01T12:00:00.000Z");
    assert_eq!(paid.agent, netguard::DEFAULT_USER_AGENT);
    assert_eq!(paid.results.len(), 6);
    assert!(paid.http_result.is_some());
    assert!(
        paid.http_result.as_ref().unwrap().preview.is_some(),
        "the http preview must be cached with the report"
    );

    // Burn the rest of this IP's minute quota: 1 used + 9 here = 10.
    for _ in 0..9 {
        let decision = h.state.limiter.hit("1.2.3.4", NOW);
        assert!(decision.allowed);
    }

    // The cached report is still served (stale), with the original checkedAt timestamp.
    let res = h
        .request(
            Method::GET,
            "/check/report/hoelee.com",
            &[("x-forwarded-for", "1.2.3.4")],
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), stale_golden);
    res.assert_html_defaults(&stale_golden);
    assert_eq!(h.runner.run_count(), 6, "cache hit runs no checks");
    let paid_after = check_server::report::cached_report(&h.state, "hoelee.com").unwrap();
    assert_eq!(paid_after.checked_at, paid.checked_at);
    assert_eq!(paid_after.duration_ms, paid.duration_ms);
    assert_eq!(paid_after.agent, paid.agent);
    for (before, after) in paid.results.iter().zip(paid_after.results.iter()) {
        assert_eq!(
            before.ms, after.ms,
            "check ms must not change on a cache hit"
        );
        assert_eq!(before.checked_at, after.checked_at);
        assert_eq!(before.output, after.output);
        assert!(
            !after.from_cache,
            "the cached report's paid entries are untouched"
        );
    }

    // Trailing slashes are trimmed like the oracle.
    let res = h
        .request(
            Method::GET,
            "/check/report/hoelee.com////",
            &[("x-forwarded-for", "1.2.3.4")],
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), stale_golden);

    // ?fresh=1 skips the report cache and therefore hits the exhausted quota → 429.
    let res = h
        .request(
            Method::GET,
            "/check/report/hoelee.com?fresh=1",
            &[("x-forwarded-for", "1.2.3.4")],
        )
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(res.text(), fixture("error-too-many.html"));
    assert_eq!(h.runner.run_count(), 6, "a 429 must not run checks");

    // Another IP's ?fresh=1 recomputes and renders the fresh page again.
    let res = h
        .request(
            Method::GET,
            "/check/report/hoelee.com?fresh=1",
            &[("x-forwarded-for", "5.6.7.8")],
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), fresh_golden);
    assert_eq!(
        h.runner.run_count(),
        12,
        "fresh=1 drops the check cache and re-runs all six"
    );
}

#[tokio::test]
async fn report_rejects_bad_hosts_and_bad_percent_encoding() {
    let h = live_harness(&["hoelee.com"]);
    let res = h.get("/check/report/127.0.0.1").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(res.text(), fixture("error-bad-domain.html"));
    assert_eq!(res.header("cache-control"), Some("no-store"));

    let res = h.get("/check/report/bad%20domain").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(
        res.text()
            .contains("That does not look like a domain name.")
    );

    let res = h.get("/check/report/a%2Fb").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // A malformed escape is the oracle's uncaught URIError → top-level 500 page.
    for uri in [
        "/check/report/%ZZ",
        "/check/report/hoelee.com%2",
        "/check/report/%E0%A4%A",
    ] {
        let res = h.get(uri).await;
        assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR, "{uri}");
        assert_eq!(
            res.text(),
            fixture("error-something-went-wrong.html"),
            "{uri}"
        );
        res.assert_html_defaults(&res.text());
        assert_eq!(res.header("cache-control"), Some("no-store"), "{uri}");
    }
    assert_eq!(h.runner.run_count(), 0, "invalid hosts never run checks");
}

#[tokio::test]
async fn report_accepts_percent_encoded_hosts_and_trailing_slashes() {
    let h = live_harness(&["hoelee.com", "example.com"]);
    let res = h.get("/check/report/hoelee%2Ecom").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), fixture("report-hoelee.com.html"));
    assert!(h.state.report_cache.lock().unwrap().len() == 1);
    // A trailing slash after an encoded host still trims.
    let res = h
        .request(
            Method::GET,
            "/check/report/hoelee.com/",
            &[("x-forwarded-for", "7.7.7.7")],
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), fixture("report-hoelee.com-stale.html"));
    // ?fresh=0 is not "1" → cache path.
    let res = h
        .request(
            Method::GET,
            "/check/report/hoelee.com?fresh=0",
            &[("x-forwarded-for", "7.7.7.7")],
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.text(), fixture("report-hoelee.com-stale.html"));
}

#[tokio::test]
async fn report_cache_ttl_follows_the_worst_state() {
    let mut scripts = HashMap::new();
    scripts.insert("all-ok.test".to_owned(), HostScript::uniform(State::Ok));
    scripts.insert(
        "warn.test".to_owned(),
        HostScript::uniform(State::Ok).state(CheckId::Tls, State::Warn),
    );
    let h = harness(scripts, test_config());
    let clock = h.clock.as_ref().unwrap();

    let res = h.get("/check/report/all-ok.test").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(h.runner.run_count_for("all-ok.test"), 6);
    // TTL 3_600_000: stale at +3_599_999, missing at +3_600_000.
    clock.set(NOW + 3_599_999);
    let res = h.get("/check/report/all-ok.test").await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.text().contains("served from a short-lived cache"));
    assert!(res.text().contains("Checked Fri, 01 Jan 2027 12:00:00 GMT"));
    assert_eq!(h.runner.run_count_for("all-ok.test"), 6);
    clock.set(NOW + 3_600_000);
    let res = h.get("/check/report/all-ok.test").await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(!res.text().contains("served from a short-lived cache"));
    // All six checks also had ttl 3_600_000 and are now expired, so they re-run.
    assert_eq!(h.runner.run_count_for("all-ok.test"), 12);

    // A warn anywhere drops the report TTL to 300_000.
    clock.set(NOW);
    let res = h.get("/check/report/warn.test").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(h.runner.run_count_for("warn.test"), 6);
    clock.set(NOW + 299_999);
    let res = h.get("/check/report/warn.test").await;
    assert!(res.text().contains("served from a short-lived cache"));
    assert_eq!(h.runner.run_count_for("warn.test"), 6);
    clock.set(NOW + 300_000);
    let res = h.get("/check/report/warn.test").await;
    assert!(!res.text().contains("served from a short-lived cache"));
    assert_eq!(
        h.runner.run_count_for("warn.test"),
        7,
        "only the expired warn check re-ran; the five ok checks stayed cached"
    );
    // The ok checks stayed in the check cache; only the warn tls re-ran.
    let reran: Vec<CheckId> = h
        .runner
        .run_ids()
        .into_iter()
        .filter(|(host, _)| host == "warn.test")
        .skip(6)
        .map(|(_, id)| id)
        .collect();
    assert_eq!(reran, vec![CheckId::Tls]);
}

#[tokio::test]
async fn check_cache_hits_keep_the_http_preview_and_mark_from_cache() {
    let h = live_harness(&["hoelee.com"]);
    let res = h.get("/check/report/hoelee.com").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(h.runner.run_count(), 6);
    // Drop the report cache only, then advance 60 s: every check is still within its TTL.
    h.state.report_cache.lock().unwrap().clear();
    h.clock.as_ref().unwrap().set(NOW + 60_000);
    let res = h.get("/check/report/hoelee.com").await;
    assert_eq!(res.status, StatusCode::OK, "{res:?}", res = res.status);
    let body = res.text();
    assert!(
        body.contains("How your link looks in WhatsApp"),
        "preview survived the check cache"
    );
    assert!(
        body.contains("Checked Fri, 01 Jan 2027 12:01:00 GMT"),
        "report clock moved"
    );
    assert!(!body.contains("served from a short-lived cache"));
    assert_eq!(
        h.runner.run_count(),
        6,
        "all six checks came from the check cache"
    );

    let paid = check_server::report::cached_report(&h.state, "hoelee.com").unwrap();
    assert_eq!(paid.checked_at, "2027-01-01T12:01:00.000Z");
    for entry in &paid.results {
        assert!(entry.from_cache, "{} must be marked from_cache", entry.id);
        assert_eq!(entry.ms, 0, "ms reuse the cached value");
        assert_eq!(entry.checked_at, "2027-01-01T12:00:00.000Z");
    }
    let http = paid.http_result.expect("http result present");
    assert!(
        http.preview.is_some(),
        "preview is cached alongside the check output"
    );
    let cached_http = h
        .state
        .check_cache
        .lock()
        .unwrap()
        .get("check:http:hoelee.com", NOW + 60_000)
        .expect("http check cached");
    assert!(
        cached_http.preview.is_some(),
        "the per-check cache entry itself carries the preview (Neon caveat 2)"
    );
}

/* ------------------------------------------------------------------------- timeout / timing */

#[tokio::test]
async fn a_timed_out_check_becomes_not_evaluated_and_is_not_cached() {
    let mut config = test_config();
    config.check_timeout_ms = 50;
    let scripts = vec![(
        "slow.test".to_owned(),
        HostScript::uniform(State::Ok).delay(CheckId::MailAuth, 300),
    )];
    let h = harness(scripts, config);

    let started = Instant::now();
    let res = h.get("/check/report/slow.test").await;
    let elapsed = started.elapsed();
    assert_eq!(res.status, StatusCode::OK);
    assert!(
        elapsed < Duration::from_millis(250),
        "the 50 ms timeout must cancel the 300 ms check, took {elapsed:?}"
    );
    let paid = check_server::report::cached_report(&h.state, "slow.test").unwrap();
    let mail = paid
        .results
        .iter()
        .find(|r| r.id == CheckId::MailAuth)
        .unwrap();
    assert_eq!(mail.output.state, State::NotEvaluated);
    assert_eq!(
        mail.output.summary,
        "That site did not answer in time, so this part was skipped."
    );
    assert_eq!(mail.output.evidence[0].label, "Reason");
    assert_eq!(mail.output.evidence[0].value, "timeout");
    assert_eq!(mail.output.findings.len(), 1);
    assert_eq!(mail.output.findings[0].code, "timeout");
    assert_eq!(mail.ms, 0);
    assert!(mail.preview.is_none());
    assert!(mail.redirects.is_none());
    // The other five checks ran normally.
    for entry in paid.results.iter().filter(|r| r.id != CheckId::MailAuth) {
        assert_eq!(entry.output.state, State::Ok, "{}", entry.id);
    }
    assert_eq!(
        h.state
            .check_cache
            .lock()
            .unwrap()
            .get("check:mail-auth:slow.test", NOW),
        None,
        "a timeout must not enter the check cache"
    );
    assert!(
        h.state
            .check_cache
            .lock()
            .unwrap()
            .get("check:http:slow.test", NOW)
            .is_some(),
        "the healthy checks were cached"
    );

    // Clear the report cache and re-request: the timed-out check runs again, the others don't.
    h.state.report_cache.lock().unwrap().clear();
    let res = h.get_xff("/check/report/slow.test", "6.6.6.6").await;
    assert_eq!(res.status, StatusCode::OK);
    let mail_runs = h
        .runner
        .run_ids()
        .into_iter()
        .filter(|(host, id)| host == "slow.test" && *id == CheckId::MailAuth)
        .count();
    assert_eq!(mail_runs, 2, "mail-auth retried after a timeout");
    assert_eq!(
        h.runner.run_count_for("slow.test"),
        7,
        "other five served from cache"
    );
}

#[tokio::test]
async fn six_checks_run_in_parallel_for_one_report() {
    let barrier = Arc::new(Barrier::new(6));
    let mut script = HostScript::uniform(State::Ok);
    script.barrier = Some(barrier);
    let h = harness(vec![("parallel.test".to_owned(), script)], test_config());
    let started = Instant::now();
    let res = tokio::time::timeout(Duration::from_secs(3), h.get("/check/report/parallel.test"))
        .await
        .expect("join! must poll all six checks before any returns");
    assert_eq!(res.status, StatusCode::OK);
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(h.runner.run_count(), 6);
}

#[tokio::test]
async fn the_semaphore_caps_concurrent_reports_and_duration_excludes_queue_wait() {
    let mut config = test_config();
    config.max_concurrent_reports = 1;
    let scripts = vec![
        (
            "a.test".to_owned(),
            HostScript::uniform(State::Ok).every_delay(80),
        ),
        (
            "b.test".to_owned(),
            HostScript::uniform(State::Ok).every_delay(80),
        ),
    ];
    let runner = FakeRunner::new(scripts);
    let state = state_with(
        config,
        Arc::new(SystemClock),
        runner.clone() as Arc<dyn CheckRunner>,
    );
    let app = router(state.clone());
    let slot_probe = state.clone();

    let started = Instant::now();
    let request = |uri: &'static str| {
        let app = app.clone();
        async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            res.into_body().collect().await.unwrap().to_bytes().len()
        }
    };
    let (len_a, len_b) = tokio::join!(
        request("/check/report/a.test"),
        request("/check/report/b.test")
    );
    let elapsed = started.elapsed();
    assert!(len_a > 0 && len_b > 0);
    assert!(
        !runner.overlapped_hosts.load(Ordering::SeqCst),
        "with MAX_CONCURRENT_REPORTS=1 the two reports must never run checks at the same time"
    );
    assert!(
        elapsed >= Duration::from_millis(160),
        "two 80 ms reports behind one slot take at least 160 ms, took {elapsed:?}"
    );
    let a = check_server::report::cached_report(&state, "a.test").unwrap();
    let b = check_server::report::cached_report(&state, "b.test").unwrap();
    for paid in [&a, &b] {
        assert!(
            paid.duration_ms >= 70 && paid.duration_ms < 150,
            "{}: durationMs = {} (queue wait must not be counted)",
            paid.host,
            paid.duration_ms
        );
        assert!(
            paid.duration_ms < elapsed.as_millis() as u64,
            "{}: durationMs {} should be less than the wall clock {:?}",
            paid.host,
            paid.duration_ms,
            elapsed
        );
        assert_eq!(paid.results.len(), 6);
    }
    assert_eq!(
        slot_probe.slots.available_permits(),
        1,
        "the permit is released when checks finish"
    );
}

#[tokio::test]
async fn there_is_no_singleflight_so_two_cold_requests_both_compute() {
    let scripts = vec![(
        "dup.test".to_owned(),
        HostScript::uniform(State::Ok).every_delay(40),
    )];
    let h = harness(scripts, test_config());
    let (first, second) = tokio::join!(
        h.get_xff("/check/report/dup.test", "1.1.1.1"),
        h.get_xff("/check/report/dup.test", "2.2.2.2")
    );
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(second.status, StatusCode::OK);
    assert_eq!(
        h.runner.run_count_for("dup.test"),
        12,
        "no singleflight: both concurrent cold requests run all six checks (W5 decision)"
    );
}

#[tokio::test]
async fn outside_prefix_is_decided_before_the_method_check() {
    let h = harness(Vec::new(), test_config());
    // `/checkfoo` shares the prefix as a string but is outside the service; it must not be
    // truncated to `/foo`, and the 404 "Not here" wins over the 405 check, like the oracle.
    for (method, uri) in [
        (Method::GET, "/checkfoo"),
        (Method::POST, "/checkfoo"),
        (Method::PUT, "/checkfoo?d=hoelee.com"),
        (Method::POST, "/"),
    ] {
        let res = h.request(method.clone(), uri, &[]).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{method} {uri}");
        assert_eq!(res.text(), fixture("error-not-here.html"), "{method} {uri}");
        res.assert_html_defaults(&res.text());
        assert_eq!(res.header("cache-control"), None, "{method} {uri}");
    }
    // Inside the prefix the method check still comes before routing.
    let res = h.request(Method::POST, "/check", &[]).await;
    assert_eq!(res.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(res.header("allow"), Some("GET, HEAD"));
}

#[tokio::test]
async fn head_error_paths_keep_the_get_content_length_and_send_no_body() {
    let h = harness(Vec::new(), test_config());
    let cases = [
        (
            "/check/report/%ZZ",
            StatusCode::INTERNAL_SERVER_ERROR,
            "error-something-went-wrong.html",
        ),
        (
            "/check/?d=127.0.0.1",
            StatusCode::BAD_REQUEST,
            "error-bad-domain.html",
        ),
        (
            "/check/report/127.0.0.1",
            StatusCode::BAD_REQUEST,
            "error-bad-domain.html",
        ),
    ];
    for (uri, status, fixture_name) in cases {
        let golden = fixture(fixture_name);
        let get = h.get(uri).await;
        assert_eq!(get.status, status, "GET {uri}");
        assert_eq!(get.text(), golden, "GET {uri}");
        assert_eq!(get.header("cache-control"), Some("no-store"), "GET {uri}");

        let head = h.request(Method::HEAD, uri, &[]).await;
        assert_eq!(head.status, status, "HEAD {uri}");
        assert!(head.body.is_empty(), "HEAD {uri} body must be empty");
        assert_eq!(
            head.header("content-length"),
            Some(golden.len().to_string().as_str()),
            "HEAD {uri} carries the GET body's content-length"
        );
        assert_eq!(
            head.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(head.header("cache-control"), Some("no-store"));
        head.assert_security_headers();
    }
}

#[tokio::test]
async fn a_blank_forwarded_for_falls_back_to_the_socket_address() {
    let h = harness(Vec::new(), test_config());
    // No ConnectInfo in these requests, so the fallback is "unknown" for every malformed header.
    for i in 0..10 {
        let value = if i % 2 == 0 { "   " } else { ", 1.2.3.4" };
        let res = h.get_xff("/check/?d=hoelee.com", value).await;
        assert_eq!(res.status, StatusCode::FOUND, "hit {i} with xff {value:?}");
    }
    let res = h.get("/check/?d=hoelee.com").await;
    assert_eq!(
        res.status,
        StatusCode::TOO_MANY_REQUESTS,
        "malformed headers share the anonymous bucket, never an empty-string bucket"
    );
    let res = h.get_xff("/check/?d=hoelee.com", "8.8.8.8").await;
    assert_eq!(
        res.status,
        StatusCode::FOUND,
        "a real first hop keeps its own bucket"
    );
}
