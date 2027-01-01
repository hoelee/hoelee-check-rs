use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The four states a check can be in.
///
/// `NotEvaluated` is **not** an ordering over the other three. The Node oracle computes a check
/// state with `worstLevel(findings)` over `{ok, info, warn, fail}` and decides `not-evaluated`
/// separately (a WAF answered 403, DNS timed out, the MTA-STS policy file could not be read).
/// Never sort states to mean "not-evaluated wins" — read the check code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    Ok,
    Warn,
    Fail,
    NotEvaluated,
}

impl State {
    /// Mirrors Node `worstLevel(findings)`: fallback `ok`, `info` is a finding level and not a
    /// state, so `[info]` is `Ok` while `[info, warn]` is `Warn`.
    pub fn worst_of(findings: &[Finding]) -> State {
        Self::worst_of_with(findings, State::Ok)
    }

    /// Mirrors Node `worstLevel(findings, fallback)` for callers that pass a non-default
    /// fallback. `fallback` must be one of `Ok`/`Warn`/`Fail`; Node has no rank for
    /// `not-evaluated` (it is handled by the callers themselves).
    pub fn worst_of_with(findings: &[Finding], fallback: State) -> State {
        let mut worst = fallback
            .rank()
            .expect("worst_of_with: fallback has no rank");
        for finding in findings {
            worst = worst.max(finding.level.rank());
        }
        match worst {
            0 | 1 => State::Ok,
            2 => State::Warn,
            _ => State::Fail,
        }
    }

    const fn rank(self) -> Option<u8> {
        match self {
            State::Ok => Some(0),
            State::Warn => Some(2),
            State::Fail => Some(3),
            State::NotEvaluated => None,
        }
    }

    /// Node `server.mjs` `worst(results)` — the precedence used for the **cache TTL bucket**:
    /// `fail` > `warn` > `not-evaluated` > `ok`. This is a different thing from `worst_of()`
    /// (which ranks finding levels) and it does not mean `not-evaluated` is a fault: the site is
    /// not blamed, the report is just cached for less time. Lower wins.
    ///
    /// TTL bucket only — never a UI aggregate, a diagnostic verdict or a CLI exit code.
    pub const fn cache_precedence(self) -> u8 {
        match self {
            State::Fail => 0,
            State::Warn => 1,
            State::NotEvaluated => 2,
            State::Ok => 3,
        }
    }
}

/// Mirrors `server.mjs` `worst(results)`: the state of the whole report, **for the cache TTL
/// bucket only** — never a UI aggregate, a diagnostic verdict or a CLI exit code. Empty input is
/// `Ok`, exactly like the Node fallback.
pub fn cache_bucket(states: impl IntoIterator<Item = State>) -> State {
    states
        .into_iter()
        .min_by_key(|state| state.cache_precedence())
        .unwrap_or(State::Ok)
}

impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            State::Ok => "ok",
            State::Warn => "warn",
            State::Fail => "fail",
            State::NotEvaluated => "not-evaluated",
        })
    }
}

/// Severity carried by a single finding, mirroring Node's `LEVEL_RANK = {ok:0, info:1, warn:2, fail:3}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    Ok,
    Info,
    Warn,
    Fail,
}

impl Level {
    pub const fn rank(self) -> u8 {
        match self {
            Level::Ok => 0,
            Level::Info => 1,
            Level::Warn => 2,
            Level::Fail => 3,
        }
    }
}

impl std::fmt::Display for Level {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Level::Ok => "ok",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Fail => "fail",
        })
    }
}

/// One finding. `fix` is optional and omitted from the wire when absent, like the oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    pub level: Level,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl Finding {
    pub fn new(level: Level, code: impl Into<String>, message: impl Into<String>) -> Self {
        Finding {
            level,
            code: code.into(),
            message: message.into(),
            fix: None,
        }
    }

    pub fn with_fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }
}

/// One evidence row: what was observed, in the visitor's language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Evidence {
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Evidence {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Evidence {
            label: label.into(),
            value: value.into(),
            note: None,
        }
    }
}

/// What every check returns: the part that is compared against the Node oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckOutput {
    pub state: State,
    pub summary: String,
    pub evidence: Vec<Evidence>,
    pub findings: Vec<Finding>,
}

impl CheckOutput {
    /// The exact shape `server.mjs` `runChecks()` produces when a check throws or times out:
    /// evidence `[Reason: <code>]`, one `info` finding carrying `<code>`, state `not-evaluated`.
    pub fn not_evaluated(
        code: impl Into<String>,
        summary: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        let code = code.into();
        CheckOutput {
            state: State::NotEvaluated,
            summary: summary.into(),
            evidence: vec![Evidence::new("Reason", code.clone())],
            findings: vec![Finding::new(Level::Info, code, message)],
        }
    }
}

/// A check result as the server/cache layer sees it: output + identity + clock.
///
/// Field names match the Node object (`checkedAt`, `fromCache`). `ms` is wall-clock timing,
/// carried for the HTML/log-free metrics but never part of the golden diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CheckResult {
    pub id: CheckId,
    #[serde(flatten)]
    pub output: CheckOutput,
    pub checked_at: String,
    pub from_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
}

impl CheckResult {
    pub fn new(id: CheckId, output: CheckOutput, checked_at: impl Into<String>) -> Self {
        CheckResult {
            id,
            output,
            checked_at: checked_at.into(),
            from_cache: false,
            ms: None,
        }
    }
}

/// The six checks in v1 (in report order; `who-holds` is deferred to Phase 2).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum CheckId {
    MailAuth,
    MailTransport,
    Tls,
    Http,
    HostShape,
    Hardening,
}

impl CheckId {
    /// Report order — same order as `server.mjs`'s loaders minus `who-holds`.
    pub const ALL: [CheckId; 6] = [
        CheckId::MailAuth,
        CheckId::MailTransport,
        CheckId::Tls,
        CheckId::Http,
        CheckId::HostShape,
        CheckId::Hardening,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            CheckId::MailAuth => "mail-auth",
            CheckId::MailTransport => "mail-transport",
            CheckId::Tls => "tls",
            CheckId::Http => "http",
            CheckId::HostShape => "host-shape",
            CheckId::Hardening => "hardening",
        }
    }
}

impl std::fmt::Display for CheckId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for CheckId {
    type Err = UnknownCheckId;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        CheckId::ALL
            .into_iter()
            .find(|id| id.as_str() == s)
            .ok_or_else(|| UnknownCheckId(s.to_owned()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown check id: {0}")]
pub struct UnknownCheckId(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_serialises_kebab_case() {
        let json = serde_json::to_string(&State::NotEvaluated).unwrap();
        assert_eq!(json, "\"not-evaluated\"");
        assert_eq!(serde_json::to_string(&State::Ok).unwrap(), "\"ok\"");
        assert_eq!(serde_json::to_string(&State::Warn).unwrap(), "\"warn\"");
        assert_eq!(serde_json::to_string(&State::Fail).unwrap(), "\"fail\"");
    }

    #[test]
    fn check_ids_round_trip_through_their_string_names() {
        for id in CheckId::ALL {
            let json = serde_json::to_string(&id).unwrap();
            assert_eq!(json, format!("\"{}\"", id.as_str()));
            let back: CheckId = serde_json::from_str(&json).unwrap();
            assert_eq!(back, id);
            assert_eq!(id.as_str().parse::<CheckId>().unwrap(), id);
        }
        assert!("who-holds".parse::<CheckId>().is_err());
    }

    #[test]
    fn worst_of_mirrors_node_worst_level() {
        let finding = |level| Finding::new(level, "x", "y");

        assert_eq!(State::worst_of(&[]), State::Ok);
        assert_eq!(State::worst_of(&[finding(Level::Info)]), State::Ok);
        assert_eq!(
            State::worst_of(&[finding(Level::Info), finding(Level::Warn)]),
            State::Warn
        );
        assert_eq!(
            State::worst_of(&[finding(Level::Warn), finding(Level::Fail)]),
            State::Fail
        );
        assert_eq!(State::worst_of(&[finding(Level::Ok)]), State::Ok);
        assert_eq!(
            State::worst_of_with(&[], State::Warn),
            State::Warn,
            "explicit fallback is honoured"
        );
    }

    #[test]
    fn cache_bucket_matches_the_node_worst_order() {
        assert_eq!(cache_bucket(std::iter::empty()), State::Ok);
        assert_eq!(cache_bucket([State::Ok]), State::Ok);
        assert_eq!(
            cache_bucket([State::Ok, State::NotEvaluated]),
            State::NotEvaluated
        );
        assert_eq!(
            cache_bucket([State::Ok, State::NotEvaluated, State::Warn]),
            State::Warn
        );
        assert_eq!(
            cache_bucket([State::Warn, State::NotEvaluated, State::Fail]),
            State::Fail
        );
    }

    #[test]
    #[should_panic(expected = "fallback has no rank")]
    fn not_evaluated_is_not_an_ordering() {
        State::worst_of_with(&[], State::NotEvaluated);
    }

    #[test]
    fn not_evaluated_shape_matches_server_fallback() {
        let out = CheckOutput::not_evaluated("timeout", "Could not check", "The check timed out");
        assert_eq!(out.state, State::NotEvaluated);
        assert_eq!(
            out.evidence,
            vec![Evidence::new("Reason", "timeout")],
            "server.mjs writes evidence [Reason: <code>]"
        );
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].level, Level::Info);
        assert_eq!(out.findings[0].code, "timeout");
        assert_eq!(out.findings[0].fix, None);
    }

    #[test]
    fn check_result_wire_shape_is_camel_case_with_flattened_output() {
        let result = CheckResult {
            id: CheckId::MailAuth,
            output: CheckOutput::not_evaluated("timeout", "Could not check", "timed out"),
            checked_at: "2027-01-01T12:00:00.000Z".into(),
            from_cache: true,
            ms: Some(42),
        };
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["id"], "mail-auth");
        assert_eq!(value["state"], "not-evaluated");
        assert_eq!(value["checkedAt"], "2027-01-01T12:00:00.000Z");
        assert_eq!(value["fromCache"], true);
        assert_eq!(value["ms"], 42);
        assert!(value.get("output").is_none(), "output is flattened");
        assert_eq!(value["evidence"][0]["label"], "Reason");
        assert_eq!(value["findings"][0]["level"], "info");

        let back: CheckResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, result);
    }

    #[test]
    fn absent_fix_and_note_are_omitted_from_the_wire() {
        let finding = Finding::new(Level::Warn, "c", "m");
        assert_eq!(
            serde_json::to_string(&finding).unwrap(),
            r#"{"level":"warn","code":"c","message":"m"}"#
        );
        let evidence = Evidence::new("label", "value");
        assert_eq!(
            serde_json::to_string(&evidence).unwrap(),
            r#"{"label":"label","value":"value"}"#
        );
    }
}
