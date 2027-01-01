//! Replay the recorded live fixtures through the connector-based checks (`tls`, `host-shape`)
//! with a recorded connector.
//!
//! The recorder stored every `requestOnce()` call (`http[]`) and every `inspectTls()` call
//! (`tls[]`) in the order the oracle made them. `RecordedConnector` answers each call from a
//! queue keyed by the exact spec, so a call the Rust side makes that the oracle did not — or one
//! it makes with a different method/timeout/byte cap — fails loudly instead of reading a
//! neighbour's answer. `guardHop` is the real, pure `netguard::guard_hop`.
//!
//! This test lives in `netguard` (not `check-core`) because the guard rules are netguard's and
//! `check-core` must stay I/O-free; `netguard` already depends on `check-core`.
//!
//! `http[]` is shared between checks (the `http` check's `fetchFollowing` calls live in the same
//! array, and `dns[]` in `replay.rs` is shared with `mail-auth`/`mail-transport`/`hardening`), so
//! "queue must end empty" can only be asserted for `tls[]`, which only the `tls` check reads. The
//! recorded `http[].error` / `tls[].error` carry `{code, message}` only (no `hops`/`final`), so
//! this replay compares code and message, not the partial redirect state — that path is covered
//! by netguard's own loopback tests.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use check_core::checks::host_shape::check_host_shape;
use check_core::checks::tls::check_tls;
use check_core::ports::{
    Connector, FetchResult, FollowSpec, HttpError, HttpResponse, InspectSpec, NetGuardError,
    RequestSpec, TlsInfo,
};
use netguard::guard_hop;
use serde_json::Value;

type Queue<T> = VecDeque<Result<T, NetGuardError>>;

struct RecordedConnector {
    requests: Mutex<HashMap<(String, String), Queue<HttpResponse>>>,
    inspects: Mutex<HashMap<String, Queue<TlsInfo>>>,
}

fn canonical_options(spec: &RequestSpec<'_>) -> String {
    let value = serde_json::to_value(spec).expect("serialise RequestSpec");
    serde_json::to_string(&value).expect("canonical options")
}

impl RecordedConnector {
    fn from_fixture(fixture: &Value) -> Self {
        let mut requests: HashMap<(String, String), Queue<HttpResponse>> = HashMap::new();
        for entry in fixture["http"].as_array().expect("http array") {
            let url = entry["url"].as_str().expect("url").to_owned();
            let options = entry.get("options").cloned().unwrap_or(Value::Null);
            let key = (
                url,
                serde_json::to_string(&options).expect("canonical recorded options"),
            );
            let result = match entry.get("error") {
                Some(error) => Err(NetGuardError::new(
                    HttpError::from_code(error["code"].as_str().unwrap_or("request_failed")),
                    error["message"].as_str().unwrap_or("").to_owned(),
                )),
                None => Ok(serde_json::from_value::<HttpResponse>(entry["ok"].clone())
                    .unwrap_or_else(|e| panic!("http ok for {}: {e}", entry["url"]))),
            };
            requests.entry(key).or_default().push_back(result);
        }

        let mut inspects: HashMap<String, Queue<TlsInfo>> = HashMap::new();
        for entry in fixture["tls"].as_array().expect("tls array") {
            let host = entry["host"].as_str().expect("host").to_owned();
            let result = match entry.get("error") {
                Some(error) => Err(NetGuardError::new(
                    HttpError::from_code(error["code"].as_str().unwrap_or("request_failed")),
                    error["message"].as_str().unwrap_or("").to_owned(),
                )),
                None => Ok(
                    serde_json::from_value::<TlsInfo>(entry["ok"]["info"].clone())
                        .unwrap_or_else(|e| panic!("tls info for {host}: {e}")),
                ),
            };
            inspects.entry(host).or_default().push_back(result);
        }

        RecordedConnector {
            requests: Mutex::new(requests),
            inspects: Mutex::new(inspects),
        }
    }

    fn next_request(
        &self,
        url: &str,
        spec: &RequestSpec<'_>,
    ) -> Result<HttpResponse, NetGuardError> {
        let key = (url.to_owned(), canonical_options(spec));
        let mut queues = self.requests.lock().expect("requests lock");
        match queues.get_mut(&key) {
            None => panic!("the oracle never made this request: {url} {key:?}"),
            Some(queue) => queue
                .pop_front()
                .unwrap_or_else(|| panic!("more requests than the oracle made: {url} {key:?}")),
        }
    }

    /// After the `tls` check ran, every recorded `inspectTls` call must have been consumed.
    fn assert_inspects_consumed(&self, label: &str) {
        let inspects = self.inspects.lock().expect("inspects lock");
        for (host, queue) in inspects.iter() {
            assert!(
                queue.is_empty(),
                "{label}: {host} — {} recorded inspectTls call(s) were never made",
                queue.len()
            );
        }
    }
}

impl Connector for RecordedConnector {
    async fn request_once(
        &self,
        url: &str,
        spec: &RequestSpec<'_>,
    ) -> Result<HttpResponse, NetGuardError> {
        self.next_request(url, spec)
    }

    async fn fetch_following(
        &self,
        _url: &str,
        _spec: &FollowSpec<'_>,
    ) -> Result<FetchResult, NetGuardError> {
        panic!("the tls and host-shape checks do not use fetch_following")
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
        guard_hop(next_url)
    }
}

fn live_fixtures() -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/live");
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().map(|e| e == "json").unwrap_or(false))
        .collect();
    paths.sort();
    assert!(paths.len() >= 8, "expected the recorded live domains");
    paths
        .into_iter()
        .map(|path| {
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let fixture: Value = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
            let domain = fixture["domain"].as_str().expect("domain").to_owned();
            (domain, fixture)
        })
        .collect()
}

#[tokio::test]
async fn live_tls_replays_the_oracle() {
    for (domain, fixture) in live_fixtures() {
        let now = fixture["now"].as_i64().expect("fixture now");
        let connector = RecordedConnector::from_fixture(&fixture);
        let output = check_tls(&domain, &connector, now).await;
        let actual = serde_json::to_value(&output).expect("serialise CheckOutput");
        let expected = &fixture["results"]["tls"];
        assert_eq!(
            &actual, expected,
            "\n{domain} / tls\n  oracle: {expected}\n  rust  : {actual}\n"
        );
        connector.assert_inspects_consumed(&format!("{domain} / tls"));
    }
}

#[tokio::test]
async fn live_host_shape_replays_the_oracle() {
    for (domain, fixture) in live_fixtures() {
        let connector = RecordedConnector::from_fixture(&fixture);
        let output = check_host_shape(&domain, &connector).await;
        let actual = serde_json::to_value(&output).expect("serialise CheckOutput");
        let expected = &fixture["results"]["host-shape"];
        assert_eq!(
            &actual, expected,
            "\n{domain} / host-shape\n  oracle: {expected}\n  rust  : {actual}\n"
        );
    }
}
