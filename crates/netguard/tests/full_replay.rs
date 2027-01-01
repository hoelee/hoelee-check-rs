//! W4 close-out gate: every one of the NINE recorded live domains, all SIX checks, replayed in
//! the same order the recorder ran them (`mail-auth`, `mail-transport`, `tls`, `http`,
//! `host-shape`, `hardening`), against ONE shared pool of recorded DNS answers, HTTP requests and
//! TLS handshakes.
//!
//! What this proves that the per-check replay tests cannot:
//!
//! * **nothing was skipped** — the initial pool sizes equal the recorded array lengths, and every
//!   counter is asserted non-zero before the run;
//! * **nothing was left over** — after all six checks ran, `dns[]`, `http[]` and `tls[]` are each
//!   fully drained (pool totals back to zero), so no recorded answer belongs to a code path the
//!   Rust port never took, and none was consumed twice;
//! * **no cross-check drift** — each check's output still equals its recorded `results[id]`
//!   byte-for-byte in the same run, with the shared queues live.
//!
//! The oracle fires the checks with `Promise.allSettled`, so answers for the same `(op, name)`
//! could be recorded in either interleaving; for one name they are the same DNS answer, so the
//! sequential order here reads the same values.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use check_core::checks::hardening::check_hardening;
use check_core::checks::host_shape::check_host_shape;
use check_core::checks::http::check_http;
use check_core::checks::mail_auth::check_mail_auth;
use check_core::checks::mail_transport::check_mail_transport;
use check_core::checks::tls::check_tls;
use check_core::ports::{
    CaaRecord, Connector, DnsError, DnsResolver, FetchResult, FollowSpec, Hop, HttpError,
    HttpResponse, InspectSpec, MxRecord, NetGuardError, RequestSpec, TlsInfo,
};
use serde_json::{Value, json};

/// The order the recorder ran the checks in; `results` keys appear in this order in each fixture.
const CHECK_ORDER: [&str; 6] = [
    "mail-auth",
    "mail-transport",
    "tls",
    "http",
    "host-shape",
    "hardening",
];

fn live_fixtures() -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/live");
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().map(|e| e == "json").unwrap_or(false))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let value: Value = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
            let domain = value["domain"].as_str().expect("domain").to_owned();
            (domain, value)
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// recorded DNS
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Answer {
    Txt(Vec<Vec<String>>),
    Mx(Vec<MxRecord>),
    A(Vec<String>),
    Caa(Vec<CaaRecord>),
}

type DnsQueues = HashMap<(String, String), VecDeque<Result<Answer, DnsError>>>;

struct RecordedDns {
    answers: Mutex<DnsQueues>,
    /// Total answers the fixture recorded, asserted against before the run.
    initial: usize,
}

impl RecordedDns {
    fn from_fixture(fixture: &Value) -> Self {
        let mut answers: DnsQueues = HashMap::new();
        let mut initial = 0usize;
        for entry in fixture["dns"].as_array().expect("dns array") {
            let op = entry["op"].as_str().expect("op").to_owned();
            let name = entry["name"].as_str().expect("name").to_owned();
            let result = match entry.get("error") {
                Some(error) => Err(DnsError::from_code(
                    error["code"].as_str().unwrap_or("UNKNOWN"),
                )),
                None => {
                    let ok = &entry["ok"];
                    let answer = match op.as_str() {
                        "resolveTxt" => Answer::Txt(
                            serde_json::from_value(ok.clone())
                                .unwrap_or_else(|e| panic!("resolveTxt {name}: {e}")),
                        ),
                        "resolveMx" => Answer::Mx(
                            serde_json::from_value(ok.clone())
                                .unwrap_or_else(|e| panic!("resolveMx {name}: {e}")),
                        ),
                        "resolve4" => Answer::A(
                            serde_json::from_value(ok.clone())
                                .unwrap_or_else(|e| panic!("resolve4 {name}: {e}")),
                        ),
                        "resolveCaa" => Answer::Caa(
                            serde_json::from_value(ok.clone())
                                .unwrap_or_else(|e| panic!("resolveCaa {name}: {e}")),
                        ),
                        other => panic!("unrecorded DNS op {other}"),
                    };
                    Ok(answer)
                }
            };
            answers.entry((op, name)).or_default().push_back(result);
            initial += 1;
        }
        RecordedDns {
            answers: Mutex::new(answers),
            initial,
        }
    }

    fn next(&self, op: &str, name: &str) -> Result<Answer, DnsError> {
        let mut answers = self.answers.lock().expect("dns lock");
        let queue = answers
            .get_mut(&(op.to_owned(), name.to_owned()))
            .unwrap_or_else(|| panic!("the oracle never made {op}({name})"));
        queue
            .pop_front()
            .unwrap_or_else(|| panic!("more {op}({name}) calls than the oracle made"))
    }

    fn remaining(&self) -> usize {
        self.answers
            .lock()
            .expect("dns lock")
            .values()
            .map(VecDeque::len)
            .sum()
    }
}

impl DnsResolver for RecordedDns {
    async fn resolve_txt(&self, name: &str) -> Result<Vec<Vec<String>>, DnsError> {
        match self.next("resolveTxt", name) {
            Ok(Answer::Txt(answer)) => Ok(answer),
            Ok(other) => panic!("resolveTxt({name}) answered with {other:?}"),
            Err(error) => Err(error),
        }
    }

    async fn resolve_mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
        match self.next("resolveMx", name) {
            Ok(Answer::Mx(answer)) => Ok(answer),
            Ok(other) => panic!("resolveMx({name}) answered with {other:?}"),
            Err(error) => Err(error),
        }
    }

    async fn resolve_a(&self, name: &str) -> Result<Vec<String>, DnsError> {
        match self.next("resolve4", name) {
            Ok(Answer::A(answer)) => Ok(answer),
            Ok(other) => panic!("resolve4({name}) answered with {other:?}"),
            Err(error) => Err(error),
        }
    }

    async fn resolve_caa(&self, name: &str) -> Result<Vec<CaaRecord>, DnsError> {
        match self.next("resolveCaa", name) {
            Ok(Answer::Caa(answer)) => Ok(answer),
            Ok(other) => panic!("resolveCaa({name}) answered with {other:?}"),
            Err(error) => Err(error),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// recorded connector
// ---------------------------------------------------------------------------------------------

/// Recorded options omit `method` when the oracle relied on the guard's GET default; fill it on
/// both sides so every comparison is like-for-like.
fn canonical(mut options: Value) -> String {
    if let Some(object) = options.as_object_mut()
        && !object.contains_key("method")
    {
        object.insert("method".to_owned(), json!("GET"));
    }
    serde_json::to_string(&options).expect("canonical options")
}

type HttpQueue = VecDeque<Result<HttpResponse, NetGuardError>>;
type TlsQueue = VecDeque<Result<TlsInfo, NetGuardError>>;

struct RecordedConnector {
    requests: Mutex<HashMap<(String, String), HttpQueue>>,
    inspects: Mutex<HashMap<String, TlsQueue>>,
    follow: Mutex<HashMap<String, Result<FetchResult, NetGuardError>>>,
    initial_http: usize,
    initial_tls: usize,
}

fn recorded_follow(domain: &str, fixture: &Value) -> Result<FetchResult, NetGuardError> {
    let page = &fixture["httpPage"];
    let hops_source = page
        .get("ok")
        .map(|ok| &ok["hops"])
        .unwrap_or_else(|| &page["hops"]);
    let hops: Vec<Hop> = hops_source
        .as_array()
        .map(|hops| {
            hops.iter()
                .map(|hop| Hop {
                    url: hop["url"].as_str().expect("hop url").to_owned(),
                    status: hop["status"].as_u64().expect("hop status") as u16,
                    location: hop
                        .get("location")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    total_ms: 0,
                })
                .collect()
        })
        .unwrap_or_default();

    if let Some(error) = page.get("error") {
        let code = error["code"].as_str().unwrap_or("request_failed");
        let message = error["message"].as_str().unwrap_or("").to_owned();
        let err = NetGuardError::new(HttpError::from_code(code), message);
        if code == "too_many_redirects" && !hops.is_empty() {
            let final_response = page
                .get("final")
                .filter(|value| value.is_object())
                .map(|value| {
                    serde_json::from_value::<HttpResponse>(value.clone())
                        .unwrap_or_else(|e| panic!("{domain}: httpPage.final: {e}"))
                });
            return Err(err.with_partial(hops, final_response));
        }
        return Err(err);
    }

    let ok = page
        .get("ok")
        .unwrap_or_else(|| panic!("{domain}: httpPage has neither ok nor error"));
    let mut final_value = ok["final"].clone();
    if let Some(object) = final_value.as_object_mut() {
        object.insert("body".to_owned(), ok["body"].clone());
    }
    let response = serde_json::from_value::<HttpResponse>(final_value)
        .unwrap_or_else(|e| panic!("{domain}: httpPage.ok.final: {e}"));
    Ok(FetchResult { response, hops })
}

impl RecordedConnector {
    fn from_fixture(domain: &str, fixture: &Value) -> Self {
        let mut requests: HashMap<(String, String), HttpQueue> = HashMap::new();
        let mut initial_http = 0usize;
        for entry in fixture["http"].as_array().expect("http array") {
            let url = entry["url"].as_str().expect("url").to_owned();
            let options = entry.get("options").cloned().unwrap_or(Value::Null);
            let key = (url.clone(), canonical(options));
            let answer = match entry.get("error") {
                Some(error) => Err(NetGuardError::new(
                    HttpError::from_code(error["code"].as_str().unwrap_or("request_failed")),
                    error["message"].as_str().unwrap_or("").to_owned(),
                )),
                None => Ok(serde_json::from_value::<HttpResponse>(entry["ok"].clone())
                    .unwrap_or_else(|e| panic!("http ok for {url}: {e}"))),
            };
            requests.entry(key).or_default().push_back(answer);
            initial_http += 1;
        }

        let mut inspects: HashMap<String, TlsQueue> = HashMap::new();
        let mut initial_tls = 0usize;
        for entry in fixture["tls"].as_array().expect("tls array") {
            let host = entry["host"].as_str().expect("host").to_owned();
            let answer = match entry.get("error") {
                Some(error) => Err(NetGuardError::new(
                    HttpError::from_code(error["code"].as_str().unwrap_or("request_failed")),
                    error["message"].as_str().unwrap_or("").to_owned(),
                )),
                None => Ok(
                    serde_json::from_value::<TlsInfo>(entry["ok"]["info"].clone())
                        .unwrap_or_else(|e| panic!("tls info for {host}: {e}")),
                ),
            };
            inspects.entry(host).or_default().push_back(answer);
            initial_tls += 1;
        }

        let mut follow: HashMap<String, Result<FetchResult, NetGuardError>> = HashMap::new();
        if fixture.get("httpPage").is_some_and(Value::is_object) {
            follow.insert(domain.to_owned(), recorded_follow(domain, fixture));
        }

        RecordedConnector {
            requests: Mutex::new(requests),
            inspects: Mutex::new(inspects),
            follow: Mutex::new(follow),
            initial_http,
            initial_tls,
        }
    }

    fn remaining_http(&self) -> usize {
        self.requests
            .lock()
            .expect("requests lock")
            .values()
            .map(VecDeque::len)
            .sum()
    }

    fn remaining_tls(&self) -> usize {
        self.inspects
            .lock()
            .expect("inspects lock")
            .values()
            .map(VecDeque::len)
            .sum()
    }

    fn remaining_follow(&self) -> usize {
        self.follow.lock().expect("follow lock").len()
    }
}

impl Connector for RecordedConnector {
    async fn request_once(
        &self,
        url: &str,
        spec: &RequestSpec<'_>,
    ) -> Result<HttpResponse, NetGuardError> {
        let options = serde_json::to_value(spec).expect("serialise RequestSpec");
        let key = (url.to_owned(), canonical(options));
        let mut requests = self.requests.lock().expect("requests lock");
        match requests.get_mut(&key) {
            None => panic!("the oracle never made this request: {url} {key:?}"),
            Some(queue) => queue
                .pop_front()
                .unwrap_or_else(|| panic!("more requests than the oracle made: {url} {key:?}")),
        }
    }

    async fn fetch_following(
        &self,
        url: &str,
        _spec: &FollowSpec<'_>,
    ) -> Result<FetchResult, NetGuardError> {
        let mut follow = self.follow.lock().expect("follow lock");
        match follow.remove(url) {
            Some(result) => result,
            None => panic!("the oracle never fetchFollowing'd {url}"),
        }
    }

    async fn inspect_tls(&self, host: &str, _spec: &InspectSpec) -> Result<TlsInfo, NetGuardError> {
        let mut inspects = self.inspects.lock().expect("inspects lock");
        match inspects.get_mut(host) {
            None => panic!("the oracle never inspected {host}"),
            Some(queue) => queue
                .pop_front()
                .unwrap_or_else(|| panic!("inspected {host} more often than the oracle did")),
        }
    }

    fn guard_hop(&self, next_url: &str) -> Option<NetGuardError> {
        netguard::guard_hop(next_url)
    }
}

// ---------------------------------------------------------------------------------------------
// the gate
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn all_six_checks_replay_every_live_domain_and_drain_the_pools() {
    let fixtures = live_fixtures();
    assert_eq!(
        fixtures.len(),
        9,
        "expected the nine recorded live domains, found {}",
        fixtures.len()
    );

    let mut totals = (0usize, 0usize, 0usize);
    for (domain, fixture) in &fixtures {
        // The recorder's key order is fixed; if a fixture ever loses a check this fails here
        // rather than silently comparing nothing.
        // (serde_json's map is sorted, so the file's key order is not visible here: assert the
        // exact SET of check ids instead, plus the order this test runs them in.)
        let mut recorded_ids: Vec<&str> = fixture["results"]
            .as_object()
            .expect("results object")
            .keys()
            .map(String::as_str)
            .collect();
        recorded_ids.sort_unstable();
        let mut expected_ids = CHECK_ORDER.to_vec();
        expected_ids.sort_unstable();
        assert_eq!(
            recorded_ids, expected_ids,
            "{domain}: results do not hold exactly the six W4 checks"
        );

        let dns = RecordedDns::from_fixture(fixture);
        let connector = RecordedConnector::from_fixture(domain, fixture);

        // Initial counts: the pool starts at exactly what the fixture recorded, and none of the
        // three pools is empty (an empty pool would make the drain assertion vacuously true).
        assert_eq!(
            dns.initial,
            fixture["dns"].as_array().expect("dns").len(),
            "{domain}: dns pool count"
        );
        assert_eq!(
            connector.initial_http,
            fixture["http"].as_array().expect("http").len(),
            "{domain}: http pool count"
        );
        assert_eq!(
            connector.initial_tls,
            fixture["tls"].as_array().expect("tls").len(),
            "{domain}: tls pool count"
        );
        assert!(dns.initial > 0, "{domain}: fixture recorded no DNS answers");
        assert!(
            connector.initial_http > 0,
            "{domain}: fixture recorded no HTTP calls"
        );
        assert!(
            connector.initial_tls > 0,
            "{domain}: fixture recorded no TLS handshakes"
        );

        let now = fixture["now"].as_i64().expect("fixture now");

        // Recorder order, one shared pool.
        let outputs: [(&str, Value); 6] = [
            (
                "mail-auth",
                serde_json::to_value(check_mail_auth(domain, &dns).await).expect("mail-auth json"),
            ),
            (
                "mail-transport",
                serde_json::to_value(check_mail_transport(domain, &dns, &connector).await)
                    .expect("mail-transport json"),
            ),
            (
                "tls",
                serde_json::to_value(check_tls(domain, &connector, now).await).expect("tls json"),
            ),
            (
                "http",
                serde_json::to_value(check_http(domain, &connector).await).expect("http json"),
            ),
            (
                "host-shape",
                serde_json::to_value(check_host_shape(domain, &connector).await)
                    .expect("host-shape json"),
            ),
            (
                "hardening",
                serde_json::to_value(check_hardening(domain, &dns, &connector).await)
                    .expect("hardening json"),
            ),
        ];

        for (id, actual) in &outputs {
            let expected = &fixture["results"][*id];
            assert_eq!(
                actual, expected,
                "\n{domain} / {id}\n  oracle: {expected}\n  rust  : {actual}\n"
            );
        }

        // Drain assertions: nothing recorded was left unread, nothing read twice.
        let left_dns = dns.remaining();
        let left_http = connector.remaining_http();
        let left_tls = connector.remaining_tls();
        assert_eq!(
            left_dns, 0,
            "{domain}: {left_dns} recorded DNS answer(s) never read"
        );
        assert_eq!(
            left_http, 0,
            "{domain}: {left_http} recorded HTTP call(s) never made"
        );
        assert_eq!(
            left_tls, 0,
            "{domain}: {left_tls} recorded TLS handshake(s) never made"
        );
        if fixture.get("httpPage").is_some_and(Value::is_object) {
            assert_eq!(
                connector.remaining_follow(),
                0,
                "{domain}: recorded httpPage was never fetched"
            );
        }

        totals.0 += dns.initial;
        totals.1 += connector.initial_http;
        totals.2 += connector.initial_tls;
    }

    assert!(
        totals.0 > 0 && totals.1 > 0 && totals.2 > 0,
        "pool totals must be non-zero across the nine domains: {totals:?}"
    );
}
