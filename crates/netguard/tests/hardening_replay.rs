//! Replay the recorded live fixtures for `hardening`: the CAA DNS walk plus one (occasionally two)
//! recorded GETs through the Rust check.
//!
//! Recorded GETs omit `method` when the oracle did not pass it (the guard defaults to GET), so the
//! canonical form fills `"method": "GET"` on both sides before comparing.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use check_core::checks::hardening::check_hardening;
use check_core::ports::{
    CaaRecord, Connector, DnsError, DnsResolver, FetchResult, FollowSpec, HttpError, HttpResponse,
    InspectSpec, MxRecord, NetGuardError, RequestSpec, TlsInfo,
};
use serde_json::{Value, json};

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn live_fixtures() -> Vec<(String, Value)> {
    let dir = fixtures_dir().join("live");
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
            let domain = value["domain"]
                .as_str()
                .expect("fixture has a domain")
                .to_owned();
            (domain, value)
        })
        .collect()
}

/// Canonical options JSON: missing `method` means GET, and the key order is serde_json's sorted
/// map order on both sides.
fn canonical(mut options: Value) -> String {
    if let Some(object) = options.as_object_mut()
        && !object.contains_key("method")
    {
        object.insert("method".to_owned(), json!("GET"));
    }
    serde_json::to_string(&options).expect("canonical options")
}

type CaaQueue = VecDeque<Result<Vec<CaaRecord>, DnsError>>;
type HttpQueue = VecDeque<Result<HttpResponse, NetGuardError>>;

struct RecordedDns {
    caa: Mutex<HashMap<String, CaaQueue>>,
}

impl RecordedDns {
    fn from_fixture(fixture: &Value) -> Self {
        let mut caa: HashMap<String, CaaQueue> = HashMap::new();
        for entry in fixture["dns"].as_array().expect("dns array") {
            if entry["op"].as_str() != Some("resolveCaa") {
                continue;
            }
            let name = entry["name"].as_str().expect("name").to_owned();
            let answer = match entry.get("error") {
                Some(error) => Err(DnsError::from_code(
                    error["code"].as_str().unwrap_or("UNKNOWN"),
                )),
                None => Ok(
                    serde_json::from_value::<Vec<CaaRecord>>(entry["ok"].clone())
                        .unwrap_or_else(|e| panic!("resolveCaa {name}: {e}")),
                ),
            };
            caa.entry(name).or_default().push_back(answer);
        }
        RecordedDns {
            caa: Mutex::new(caa),
        }
    }
}

impl DnsResolver for RecordedDns {
    async fn resolve_txt(&self, name: &str) -> Result<Vec<Vec<String>>, DnsError> {
        panic!("hardening does not resolveTxt ({name})")
    }

    async fn resolve_mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
        panic!("hardening does not resolveMx ({name})")
    }

    async fn resolve_a(&self, name: &str) -> Result<Vec<String>, DnsError> {
        panic!("hardening does not resolveA ({name})")
    }

    async fn resolve_caa(&self, name: &str) -> Result<Vec<CaaRecord>, DnsError> {
        let mut caa = self.caa.lock().expect("caa lock");
        match caa.get_mut(name).and_then(CaaQueue::pop_front) {
            Some(answer) => answer,
            None => panic!("the oracle never resolveCaa'd {name}"),
        }
    }
}

struct RecordedConnector {
    requests: Mutex<HashMap<(String, String), HttpQueue>>,
}

impl RecordedConnector {
    fn from_fixture(fixture: &Value) -> Self {
        let mut requests: HashMap<(String, String), HttpQueue> = HashMap::new();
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
        }
        RecordedConnector {
            requests: Mutex::new(requests),
        }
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
        match requests.get_mut(&key).and_then(HttpQueue::pop_front) {
            Some(answer) => answer,
            None => panic!("the oracle never requestOnce'd {} with {:?}", key.0, key.1),
        }
    }

    async fn fetch_following(
        &self,
        url: &str,
        _spec: &FollowSpec<'_>,
    ) -> Result<FetchResult, NetGuardError> {
        panic!("hardening does not fetchFollowing ({url})")
    }

    async fn inspect_tls(&self, host: &str, _spec: &InspectSpec) -> Result<TlsInfo, NetGuardError> {
        panic!("hardening does not inspectTls ({host})")
    }

    fn guard_hop(&self, url: &str) -> Option<NetGuardError> {
        netguard::guard_hop(url)
    }
}

#[tokio::test]
async fn live_hardening_replays_the_oracle() {
    for (domain, fixture) in live_fixtures() {
        let dns = RecordedDns::from_fixture(&fixture);
        let connector = RecordedConnector::from_fixture(&fixture);
        let output = check_hardening(&domain, &dns, &connector).await;
        let actual = serde_json::to_value(&output).expect("serialise CheckOutput");
        let expected = &fixture["results"]["hardening"];
        assert_eq!(
            &actual, expected,
            "\n{domain} / hardening\n  oracle: {expected}\n  rust  : {actual}\n"
        );
    }
}
