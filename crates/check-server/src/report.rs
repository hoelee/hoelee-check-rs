//! `server.mjs` `runChecks()` + the report pipeline, with the runner behind a trait so the
//! offline tests can feed recorded check outputs and a fake clock.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use check_core::checks::hardening::check_hardening;
use check_core::checks::host_shape::check_host_shape;
use check_core::checks::http::{HttpExtras, Preview, Redirects, check_http_with_extras};
use check_core::checks::mail_auth::check_mail_auth;
use check_core::checks::mail_transport::check_mail_transport;
use check_core::checks::tls::check_tls;
use check_core::{CheckId, CheckOutput, State, cache_bucket};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::cache::{TtlCache, ttl_for};
use crate::clock::{Clock, iso_from_ms};
use crate::ratelimit::RateLimiter;

/// Environment-driven configuration, defaults matching `server.mjs` (`PORT`, `HOST`,
/// `APP_VERSION`, `APP_COMMIT`) plus the two W5 budgets Neon approved.
#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub host: String,
    pub version: String,
    pub commit: String,
    pub check_timeout_ms: u64,
    pub max_concurrent_reports: usize,
}

impl Config {
    /// The values `server.mjs` and the W5 design card agree on: port 3000 on 0.0.0.0, version
    /// `1.0.0`, commit `dev`, a 25 s per-check budget, eight reports in flight.
    pub fn defaults() -> Self {
        Config {
            port: 3000,
            host: "0.0.0.0".to_owned(),
            version: "1.0.0".to_owned(),
            commit: "dev".to_owned(),
            check_timeout_ms: 25_000,
            max_concurrent_reports: 8,
        }
    }

    pub fn from_env() -> Self {
        let env = |key: &str| std::env::var(key).ok().filter(|v| !v.is_empty());
        let defaults = Self::defaults();
        Config {
            port: env("PORT")
                .and_then(|v| v.parse().ok())
                .unwrap_or(defaults.port),
            host: env("HOST").unwrap_or(defaults.host),
            version: env("APP_VERSION").unwrap_or(defaults.version),
            commit: env("APP_COMMIT").unwrap_or(defaults.commit),
            check_timeout_ms: env("CHECK_TIMEOUT_MS")
                .and_then(|v| v.parse().ok())
                .filter(|n| *n > 0)
                .unwrap_or(defaults.check_timeout_ms),
            max_concurrent_reports: env("MAX_CONCURRENT_REPORTS")
                .and_then(|v| v.parse().ok())
                .filter(|n| *n > 0)
                .unwrap_or(defaults.max_concurrent_reports),
        }
    }
}

/// One check result as the server/cache layer stores it: the frozen `CheckOutput` plus the two
/// page-only `http` fields. Caching the extras with the output is what keeps the WhatsApp card
/// alive when the report cache expires but the `http` check cache entry is still fresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportEntry {
    pub id: CheckId,
    #[serde(flatten)]
    pub output: CheckOutput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<Preview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirects: Option<Redirects>,
    pub checked_at: String,
    #[serde(default)]
    pub from_cache: bool,
    #[serde(default)]
    pub ms: u64,
}

/// What a runner produces for one check: the contract output plus (for `http`) its extras.
#[derive(Debug, Clone)]
pub struct RunOutput {
    pub output: CheckOutput,
    pub extras: HttpExtras,
}

/// The seam between the report pipeline and the real checks. Tests substitute recorded outputs.
pub trait CheckRunner: Send + Sync {
    fn run<'a>(
        &'a self,
        id: CheckId,
        host: &'a str,
        now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = RunOutput> + Send + 'a>>;
}

/// The production runner: `check_core` analysers over `netguard`'s resolver and connector.
pub struct LiveRunner {
    dns: std::sync::Arc<netguard::SystemResolver>,
}

impl LiveRunner {
    pub fn new(dns: std::sync::Arc<netguard::SystemResolver>) -> Self {
        Self { dns }
    }
}

impl CheckRunner for LiveRunner {
    fn run<'a>(
        &'a self,
        id: CheckId,
        host: &'a str,
        now_ms: i64,
    ) -> Pin<Box<dyn Future<Output = RunOutput> + Send + 'a>> {
        Box::pin(async move {
            let connector = netguard::NetGuard;
            let dns = self.dns.as_ref();
            match id {
                CheckId::MailAuth => RunOutput {
                    output: check_mail_auth(host, dns).await,
                    extras: HttpExtras::default(),
                },
                CheckId::MailTransport => RunOutput {
                    output: check_mail_transport(host, dns, &connector).await,
                    extras: HttpExtras::default(),
                },
                CheckId::Tls => RunOutput {
                    output: check_tls(host, &connector, now_ms).await,
                    extras: HttpExtras::default(),
                },
                CheckId::Http => {
                    let (output, extras) = check_http_with_extras(host, &connector).await;
                    RunOutput { output, extras }
                }
                CheckId::HostShape => RunOutput {
                    output: check_host_shape(host, &connector).await,
                    extras: HttpExtras::default(),
                },
                CheckId::Hardening => RunOutput {
                    output: check_hardening(host, dns, &connector).await,
                    extras: HttpExtras::default(),
                },
            }
        })
    }
}

/// The whole report for one host. Shape matches the Node `paid` object; `httpResult` is the `http`
/// entry itself (including `preview`/`redirects`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaidReport {
    pub host: String,
    pub results: Vec<ReportEntry>,
    pub http_result: Option<ReportEntry>,
    pub checked_at: String,
    pub duration_ms: u64,
    pub agent: String,
}

/// Everything a request needs, shared across handlers.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub clock: Arc<dyn Clock>,
    pub runner: Arc<dyn CheckRunner>,
    pub check_cache: Arc<Mutex<TtlCache<ReportEntry>>>,
    pub report_cache: Arc<Mutex<TtlCache<PaidReport>>>,
    pub limiter: Arc<RateLimiter>,
    pub slots: Arc<Semaphore>,
}

impl AppState {
    pub fn new(config: Config, clock: Arc<dyn Clock>, runner: Arc<dyn CheckRunner>) -> Self {
        let now = clock.now_ms();
        let slots = Arc::new(Semaphore::new(config.max_concurrent_reports));
        Self {
            config: Arc::new(config),
            clock,
            runner,
            check_cache: Arc::new(Mutex::new(TtlCache::new())),
            report_cache: Arc::new(Mutex::new(TtlCache::new())),
            limiter: Arc::new(RateLimiter::new(now)),
            slots,
        }
    }
}

/// `messageForError(code)` from `server.mjs`.
pub fn message_for_error(code: &str) -> &'static str {
    match code {
        "timeout" => "That site did not answer in time, so this part was skipped.",
        "refused" => "The server refused the connection, so this part was skipped.",
        "dns_nxdomain" => "That domain does not resolve, so this part was skipped.",
        "private_address" => {
            "That domain points at a private address, which this service will not open."
        }
        "tls_expired" => "The certificate has expired — a browser would show a warning page.",
        "tls_invalid" => {
            "The certificate could not be verified, so the page could not be read safely."
        }
        _ => "This part of the check could not be completed.",
    }
}

/// The `Promise.allSettled` fallback object (`server.mjs`): never cached, `ms: 0`.
pub fn fallback_entry(id: CheckId, code: &str, now_ms: i64) -> ReportEntry {
    let message = message_for_error(code);
    ReportEntry {
        id,
        output: CheckOutput::not_evaluated(code, message, message),
        preview: None,
        redirects: None,
        checked_at: iso_from_ms(now_ms),
        from_cache: false,
        ms: 0,
    }
}

/// `runChecks(host, {fresh})`: six checks in parallel, each cached separately under
/// `check:{id}:{host}` with `ttlFor(state)`; a timeout is **not** cached and becomes the
/// `not-evaluated` fallback at this level (mirroring `cache.cached` rejecting in Node).
pub async fn run_checks(
    state: &AppState,
    host: &str,
    fresh: bool,
) -> (Vec<ReportEntry>, Option<ReportEntry>) {
    let ids = CheckId::ALL;
    let outcomes = tokio::join!(
        run_one(state, ids[0], host, fresh),
        run_one(state, ids[1], host, fresh),
        run_one(state, ids[2], host, fresh),
        run_one(state, ids[3], host, fresh),
        run_one(state, ids[4], host, fresh),
        run_one(state, ids[5], host, fresh),
    );
    let gathered = [
        (ids[0], outcomes.0),
        (ids[1], outcomes.1),
        (ids[2], outcomes.2),
        (ids[3], outcomes.3),
        (ids[4], outcomes.4),
        (ids[5], outcomes.5),
    ];
    let now = state.clock.now_ms();
    let results: Vec<ReportEntry> = gathered
        .into_iter()
        .map(|(id, outcome)| outcome.unwrap_or_else(|code| fallback_entry(id, code, now)))
        .collect();
    let http_result = results.iter().find(|r| r.id == CheckId::Http).cloned();
    (results, http_result)
}

async fn run_one(
    state: &AppState,
    id: CheckId,
    host: &str,
    fresh: bool,
) -> Result<ReportEntry, &'static str> {
    let key = format!("check:{}:{}", id.as_str(), host);
    let now = state.clock.now_ms();
    {
        let mut cache = state.check_cache.lock().expect("check cache lock");
        if fresh {
            cache.drop_key(&key);
        }
        if let Some(hit) = cache.get(&key, now) {
            let mut hit = hit;
            hit.from_cache = true;
            return Ok(hit);
        }
    }

    let started = state.clock.now_ms();
    let timeout = Duration::from_millis(state.config.check_timeout_ms);
    let future = state.runner.run(id, host, started);
    let result = match tokio::time::timeout(timeout, future).await {
        Ok(output) => output,
        Err(_elapsed) => return Err("timeout"),
    };
    let done = state.clock.now_ms();
    let entry = ReportEntry {
        id,
        output: result.output,
        preview: result.extras.preview,
        redirects: result.extras.redirects,
        checked_at: iso_from_ms(done),
        from_cache: false,
        ms: (done - started).max(0) as u64,
    };
    let ttl = ttl_for(entry.output.state);
    state
        .check_cache
        .lock()
        .expect("check cache lock")
        .set(&key, entry.clone(), ttl, done);
    Ok(entry)
}

/// `renderReport`'s cold path: run every check, wrap into a [`PaidReport`], cache it for
/// `ttlFor(worst(results))` and log the one summary line. Assumes the caller holds a slot permit
/// (the time spent waiting for a permit is **not** part of `durationMs`).
pub async fn build_report(state: &AppState, host: &str, fresh: bool) -> PaidReport {
    let started = state.clock.now_ms();
    let (results, http_result) = run_checks(state, host, fresh).await;
    let duration_ms = (state.clock.now_ms() - started).max(0) as u64;
    let checked_at = iso_from_ms(state.clock.now_ms());
    let paid = PaidReport {
        host: host.to_owned(),
        http_result,
        results,
        checked_at,
        duration_ms,
        agent: netguard::DEFAULT_USER_AGENT.to_owned(),
    };
    let worst = cache_bucket(paid.results.iter().map(|r| r.output.state));
    let ttl = ttl_for(worst);
    let now = state.clock.now_ms();
    state.report_cache.lock().expect("report cache lock").set(
        &format!("report:{host}"),
        paid.clone(),
        ttl,
        now,
    );
    paid
}

/// A cached report served stale: the stored `paid` object untouched, only the page flag flips.
pub fn cached_report(state: &AppState, host: &str) -> Option<PaidReport> {
    let now = state.clock.now_ms();
    state
        .report_cache
        .lock()
        .expect("report cache lock")
        .get(&format!("report:{host}"), now)
}

/// `worst(results)` exposed for the report log line's callers/tests.
pub fn worst_state(results: &[ReportEntry]) -> State {
    cache_bucket(results.iter().map(|r| r.output.state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_approved_w5_budgets() {
        let config = Config::defaults();
        assert_eq!(config.port, 3000);
        assert_eq!(config.host, "0.0.0.0");
        assert_eq!(config.version, "1.0.0");
        assert_eq!(config.commit, "dev");
        assert_eq!(config.check_timeout_ms, 25_000);
        assert_eq!(config.max_concurrent_reports, 8);
    }

    #[test]
    fn message_for_error_covers_the_oracle_codes() {
        assert!(message_for_error("timeout").contains("did not answer in time"));
        assert!(message_for_error("refused").contains("refused the connection"));
        assert!(message_for_error("dns_nxdomain").contains("does not resolve"));
        assert!(message_for_error("private_address").contains("private address"));
        assert!(message_for_error("tls_expired").contains("expired"));
        assert!(message_for_error("tls_invalid").contains("could not be verified"));
        assert!(message_for_error("something_else").contains("could not be completed"));
    }

    #[test]
    fn fallback_entry_is_the_not_evaluated_shape_at_the_clock() {
        let entry = fallback_entry(CheckId::MailAuth, "timeout", 1_798_804_800_000);
        assert_eq!(entry.id, CheckId::MailAuth);
        assert_eq!(entry.output.state, State::NotEvaluated);
        assert_eq!(
            entry.output.summary,
            "That site did not answer in time, so this part was skipped."
        );
        assert_eq!(entry.output.evidence[0].label, "Reason");
        assert_eq!(entry.output.evidence[0].value, "timeout");
        assert_eq!(entry.output.findings[0].code, "timeout");
        assert_eq!(entry.output.findings[0].level, check_core::Level::Info);
        assert!(entry.preview.is_none());
        assert!(entry.redirects.is_none());
        assert_eq!(entry.checked_at, "2027-01-01T12:00:00.000Z");
        assert!(!entry.from_cache);
        assert_eq!(entry.ms, 0);
    }
}
