//! Replay the recorded live fixtures for `mail-transport`: recorded DNS TXT answers plus the one
//! recorded policy fetch (in `http[]`) through the Rust check.
//!
//! Lives in `netguard` because `mail-transport` needs both a `DnsResolver` and a `Connector`;
//! `check-core` stays I/O-free, and `netguard` already depends on it.
//!
//! `http[]` is shared across checks, so an unused entry there is not an error; the queue is keyed
//! by `(url, canonical options)` so a call with a different timeout, byte cap or `Accept` fails
//! loudly instead of reading a neighbour's answer.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use check_core::checks::mail_transport::check_mail_transport;
use check_core::ports::{
    Connector, DnsError, DnsResolver, FetchResult, FollowSpec, HttpError, HttpResponse,
    InspectSpec, NetGuardError, RequestSpec, TlsInfo,
};
use serde_json::Value;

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

type TxtQueue = VecDeque<Result<Vec<Vec<String>>, DnsError>>;
type HttpQueue = VecDeque<Result<HttpResponse, NetGuardError>>;

struct RecordedDns {
    txt: Mutex<HashMap<String, TxtQueue>>,
}

impl RecordedDns {
    fn from_fixture(fixture: &Value) -> Self {
        let mut txt: HashMap<String, TxtQueue> = HashMap::new();
        for entry in fixture["dns"].as_array().expect("dns array") {
            if entry["op"].as_str() != Some("resolveTxt") {
                continue;
            }
            let name = entry["name"].as_str().expect("name").to_owned();
            let answer = match entry.get("error") {
                Some(error) => Err(DnsError::from_code(
                    error["code"].as_str().unwrap_or("UNKNOWN"),
                )),
                None => Ok(
                    serde_json::from_value::<Vec<Vec<String>>>(entry["ok"].clone())
                        .unwrap_or_else(|e| panic!("resolveTxt {name}: {e}")),
                ),
            };
            txt.entry(name).or_default().push_back(answer);
        }
        RecordedDns {
            txt: Mutex::new(txt),
        }
    }
}

impl DnsResolver for RecordedDns {
    async fn resolve_txt(&self, name: &str) -> Result<Vec<Vec<String>>, DnsError> {
        let mut txt = self.txt.lock().expect("txt lock");
        match txt.get_mut(name).and_then(VecDeque::pop_front) {
            Some(answer) => answer,
            None => panic!("the oracle never resolveTxt'd {name}"),
        }
    }

    async fn resolve_mx(&self, name: &str) -> Result<Vec<check_core::ports::MxRecord>, DnsError> {
        panic!("mail-transport does not resolveMx ({name})")
    }

    async fn resolve_a(&self, name: &str) -> Result<Vec<String>, DnsError> {
        panic!("mail-transport does not resolveA ({name})")
    }

    async fn resolve_caa(&self, name: &str) -> Result<Vec<check_core::ports::CaaRecord>, DnsError> {
        panic!("mail-transport does not resolveCaa ({name})")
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
            let key = (
                url.clone(),
                serde_json::to_string(&options).expect("canonical recorded options"),
            );
            let answer = match entry.get("error") {
                Some(error) => Err(NetGuardError::new(
                    HttpError::from_code(error["code"].as_str().unwrap_or("request_failed")),
                    error["message"].as_str().unwrap_or("").to_owned(),
                )),
                None => {
                    let ok = &entry["ok"];
                    let mut response = ok.clone();
                    let status = ok["status"].as_u64().unwrap_or(0) as u16;
                    if let Some(object) = response.as_object_mut() {
                        object.insert("status".to_owned(), Value::from(status));
                    }
                    Ok(serde_json::from_value::<HttpResponse>(response)
                        .unwrap_or_else(|e| panic!("http ok for {url}: {e}")))
                }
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
        let key = (
            url.to_owned(),
            serde_json::to_string(&serde_json::to_value(spec).expect("spec"))
                .expect("canonical spec"),
        );
        let mut requests = self.requests.lock().expect("requests lock");
        match requests.get_mut(&key).and_then(VecDeque::pop_front) {
            Some(answer) => answer,
            None => panic!("the oracle never requestOnce'd {} with {:?}", key.0, key.1),
        }
    }

    async fn fetch_following(
        &self,
        url: &str,
        _spec: &FollowSpec<'_>,
    ) -> Result<FetchResult, NetGuardError> {
        panic!("mail-transport does not fetchFollowing ({url})")
    }

    async fn inspect_tls(&self, host: &str, _spec: &InspectSpec) -> Result<TlsInfo, NetGuardError> {
        panic!("mail-transport does not inspectTls ({host})")
    }

    fn guard_hop(&self, url: &str) -> Option<NetGuardError> {
        netguard::guard_hop(url)
    }
}

#[tokio::test]
async fn live_mail_transport_replays_the_oracle() {
    for (domain, fixture) in live_fixtures() {
        let dns = RecordedDns::from_fixture(&fixture);
        let connector = RecordedConnector::from_fixture(&fixture);
        let output = check_mail_transport(&domain, &dns, &connector).await;
        let actual = serde_json::to_value(&output).expect("serialise CheckOutput");
        let expected = &fixture["results"]["mail-transport"];
        assert_eq!(
            &actual, expected,
            "\n{domain} / mail-transport\n  oracle: {expected}\n  rust  : {actual}\n"
        );
    }
}
