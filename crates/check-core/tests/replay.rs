//! Replay the recorded live fixtures: feed each domain's recorded DNS answers through the Rust
//! analyser and require the exact `CheckOutput` the Node oracle produced.
//!
//! W3 covers `mail-auth`; `tls` and `host-shape` add their connector replays here as they land.
//!
//! The recorder stored every resolver call in the order it was made (`{op, name, ok}` or
//! `{op, name, error: {code}}`). The replay answers each `(op, name)` from a queue in that order,
//! so a call the Rust side makes that the oracle did not (or one it makes twice) fails loudly
//! instead of silently reading a neighbour's answer.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use check_core::checks::mail_auth::check_mail_auth;
use check_core::ports::{CaaRecord, DnsError, DnsResolver, MxRecord, TxtAnswer};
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

#[derive(Debug, Clone)]
enum Answer {
    Txt(TxtAnswer),
    Mx(Vec<MxRecord>),
    A(Vec<String>),
    Caa(Vec<CaaRecord>),
}

type Queues = HashMap<(String, String), VecDeque<Result<Answer, DnsError>>>;

struct RecordedDns {
    answers: Mutex<Queues>,
}

impl RecordedDns {
    fn from_fixture(fixture: &Value) -> Self {
        let mut answers: HashMap<(String, String), VecDeque<Result<Answer, DnsError>>> =
            HashMap::new();
        for entry in fixture["dns"].as_array().expect("dns array") {
            let op = entry["op"].as_str().expect("op").to_owned();
            let name = entry["name"].as_str().expect("name").to_owned();
            let result = if let Some(error) = entry.get("error") {
                let code = error["code"].as_str().unwrap_or("UNKNOWN");
                Err(DnsError::from_code(code))
            } else {
                let ok = &entry["ok"];
                let answer = match op.as_str() {
                    "resolveTxt" => Answer::Txt(
                        serde_json::from_value::<TxtAnswer>(ok.clone())
                            .unwrap_or_else(|e| panic!("{op} {name}: {e}")),
                    ),
                    "resolveMx" => {
                        #[derive(serde::Deserialize)]
                        struct RawMx {
                            exchange: String,
                            priority: u16,
                        }
                        let raw: Vec<RawMx> = serde_json::from_value(ok.clone())
                            .unwrap_or_else(|e| panic!("{op} {name}: {e}"));
                        Answer::Mx(
                            raw.into_iter()
                                .map(|record| MxRecord {
                                    exchange: record.exchange,
                                    priority: record.priority,
                                })
                                .collect(),
                        )
                    }
                    "resolve4" => Answer::A(
                        serde_json::from_value(ok.clone())
                            .unwrap_or_else(|e| panic!("{op} {name}: {e}")),
                    ),
                    "resolveCaa" => Answer::Caa(
                        serde_json::from_value(ok.clone())
                            .unwrap_or_else(|e| panic!("{op} {name}: {e}")),
                    ),
                    other => panic!("unhandled recorded dns op {other}"),
                };
                Ok(answer)
            };
            answers.entry((op, name)).or_default().push_back(result);
        }
        RecordedDns {
            answers: Mutex::new(answers),
        }
    }

    fn next(&self, op: &str, name: &str) -> Result<Answer, DnsError> {
        let mut answers = self.answers.lock().expect("replay lock");
        let key = (op.to_owned(), name.to_owned());
        if !answers.contains_key(&key) {
            panic!("the oracle never called {op}({name})");
        }
        match answers.get_mut(&key).and_then(VecDeque::pop_front) {
            None => panic!("{op}({name}) was called more often by Rust than by the oracle"),
            Some(result) => result,
        }
    }
}

impl DnsResolver for RecordedDns {
    async fn resolve_txt(&self, name: &str) -> Result<TxtAnswer, DnsError> {
        match self.next("resolveTxt", name)? {
            Answer::Txt(answer) => Ok(answer),
            other => panic!("resolveTxt({name}) recorded as {other:?}"),
        }
    }

    async fn resolve_mx(&self, name: &str) -> Result<Vec<MxRecord>, DnsError> {
        match self.next("resolveMx", name)? {
            Answer::Mx(answer) => Ok(answer),
            other => panic!("resolveMx({name}) recorded as {other:?}"),
        }
    }

    async fn resolve_a(&self, name: &str) -> Result<Vec<String>, DnsError> {
        match self.next("resolve4", name)? {
            Answer::A(answer) => Ok(answer),
            other => panic!("resolve4({name}) recorded as {other:?}"),
        }
    }

    async fn resolve_caa(&self, name: &str) -> Result<Vec<CaaRecord>, DnsError> {
        match self.next("resolveCaa", name)? {
            Answer::Caa(answer) => Ok(answer),
            other => panic!("resolveCaa({name}) recorded as {other:?}"),
        }
    }
}

#[tokio::test]
async fn live_mail_auth_replays_the_oracle() {
    let fixtures = live_fixtures();
    assert!(fixtures.len() >= 8, "expected the recorded live domains");

    let mut ran = 0usize;
    for (domain, fixture) in &fixtures {
        let dns = RecordedDns::from_fixture(fixture);
        let output = check_mail_auth(domain, &dns).await;
        let actual = serde_json::to_value(&output).expect("serialise CheckOutput");
        let expected = &fixture["results"]["mail-auth"];
        assert_eq!(
            &actual, expected,
            "\n{domain} / mail-auth\n  oracle: {expected}\n  rust  : {actual}\n"
        );
        ran += 1;
    }
    assert_eq!(ran, fixtures.len());
}
