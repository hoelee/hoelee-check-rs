//! host-shape — does the site answer on both the bare domain and on www, and do the two forms
//! end on the same page?
//!
//! This is the breakage we meet most often on Malaysian SME sites. The designer tested
//! www.example.com, the link in the WhatsApp group says www.example.com, and nobody in the office
//! ever types the bare domain — so a customer who does is the first person to discover that it
//! does not resolve, or that it lands on a half-finished page. The two forms drifting apart is
//! also what quietly breaks a login: the session cookie is set on example.com and the form the
//! customer is filling in is served from www.example.com, so the site forgets them on every click.
//!
//! The check is deliberately small: three requests at most, HEAD only, no page body. It reports
//! what it saw and nothing else — a form that refuses the probe is "not evaluated", never broken.

use std::collections::HashSet;

use serde::Serialize;
use url::Url;

use crate::checks::mail_auth::registrable_apex;
use crate::model::{CheckOutput, Evidence, Finding, Level, State};
use crate::ports::{Connector, RequestSpec};

/// Two forms, plus one retry. Every request in this module is counted against this number.
pub const REQUEST_BUDGET: u32 = 3;
/// A HEAD that has not answered in five seconds is not going to tell us anything useful.
pub const PROBE_TIMEOUT_MS: u64 = 5000;
/// Only ever read when a server refuses HEAD and we have to ask for the first kilobyte.
const GET_FALLBACK_BYTES: usize = 1024;
/// 405/501 mean "this server does not implement HEAD", not "this site is down".
const HEAD_REFUSED: [u16; 2] = [405, 501];

/// Domains where the "customer's site" is one subdomain of somebody else's platform. There is no
/// www.myshop.github.io for the owner to create, so inventing that probe would report a missing
/// address that was never supposed to exist — a false accusation against a working site.
const SHARED_HOSTING: [&str; 36] = [
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "bitbucket.io",
    "netlify.app",
    "netlify.com",
    "vercel.app",
    "now.sh",
    "pages.dev",
    "workers.dev",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "azurewebsites.net",
    "cloudapp.azure.com",
    "onrender.com",
    "railway.app",
    "fly.dev",
    "deno.dev",
    "glitch.me",
    "surge.sh",
    "wordpress.com",
    "blogspot.com",
    "wixsite.com",
    "myshopify.com",
    "webflow.io",
    "notion.site",
    "substack.com",
    "medium.com",
    "tumblr.com",
    "readthedocs.io",
    "carrd.co",
    "godaddysites.com",
    "weebly.com",
    "jimdo.com",
    "strikingly.com",
];

/// An error that means the name does not exist. That is a measured fact about the address, so it
/// can be reported as a broken form. A refused connection is NOT in this set: a site that only
/// runs on http refuses https on purpose, and calling that dead would be a false alarm — it is
/// decided after the plain-http probe below comes back empty.
const DEAD_CODES: [&str; 1] = ["dns_nxdomain"];
/// Everything that is not a dead name — a timeout, an unverifiable certificate, a loop, a spent
/// budget — only means we could not look, so it stays neutral and is never a finding. When https
/// does not complete at all, one plain-http HEAD is worth spending: a site that only answers on
/// http is a real finding, and it is invisible from the https side.
const HTTP_FALLBACK_CODES: [&str; 5] = [
    "refused",
    "timeout",
    "request_failed",
    "tls_invalid",
    "tls_expired",
];

// --- planning: which two addresses does this visitor actually have? ----------------------------

/// `normaliseHost(input)` — trim, lowercase, drop scheme, path, port and trailing dot.
pub fn normalise_host(input: &str) -> String {
    let mut text = input.trim().to_ascii_lowercase();
    if let Some(index) = scheme_prefix_len(&text) {
        text = text[index..].to_owned();
    }
    if let Some(index) = text.find(['/', '?', '#']) {
        text.truncate(index);
    }
    if let Some(colon) = text.rfind(':')
        && colon + 1 < text.len()
        && text[colon + 1..].bytes().all(|b| b.is_ascii_digit())
    {
        text.truncate(colon);
    }
    if text.ends_with('.') {
        text.pop();
    }
    text
}

/// Length of a leading `scheme://` (the oracle's `/^[a-z][a-z0-9+.-]*:\/\//`), if present.
fn scheme_prefix_len(text: &str) -> Option<usize> {
    let colon = text.find("://")?;
    if colon == 0 {
        return None;
    }
    let scheme = &text.as_bytes()[..colon];
    let valid = scheme[0].is_ascii_alphabetic()
        && scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'));
    valid.then_some(colon + 3)
}

pub fn start_url_for(form: &str) -> String {
    format!("https://{form}/")
}

/// The two forms worth comparing. Serialises to the oracle's `{typed, forms, single}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FormPlan {
    pub typed: String,
    pub forms: Vec<String>,
    pub single: Option<String>,
}

/// - example.com        → example.com and www.example.com
/// - www.example.com    → www.example.com and example.com
/// - shop.example.com → shop.example.com and example.com (the apex is what a customer would type
///   if they dropped the "shop.")
/// - myshop.github.io → one form only: github.io is not the customer's domain, and
///   www.myshop.github.io is not an address they can create.
pub fn plan_forms(input: &str) -> FormPlan {
    let typed = normalise_host(input);
    if typed.is_empty() {
        return FormPlan {
            typed: String::new(),
            forms: Vec::new(),
            single: Some("empty".to_owned()),
        };
    }

    let apex = registrable_apex(&typed);
    if typed != apex && SHARED_HOSTING.contains(&apex.as_str()) {
        return FormPlan {
            typed: typed.clone(),
            forms: vec![typed],
            single: Some("platform".to_owned()),
        };
    }
    if typed == apex {
        return FormPlan {
            typed: typed.clone(),
            forms: vec![typed.clone(), format!("www.{typed}")],
            single: None,
        };
    }
    if typed == format!("www.{apex}") {
        return FormPlan {
            typed: typed.clone(),
            forms: vec![typed, apex],
            single: None,
        };
    }
    FormPlan {
        typed: typed.clone(),
        forms: vec![typed, apex],
        single: None,
    }
}

/// Compare addresses the way a browser does: case, default port and a missing trailing slash on
/// the root are not two different pages. A different path, query or scheme is.
pub fn normalise_address(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(url) => {
            let protocol = format!("{}:", url.scheme());
            let host = url.host_str().unwrap_or("").to_ascii_lowercase();
            let port = match url.port() {
                Some(port) => format!(":{port}"),
                None => String::new(),
            };
            let path = url.path();
            let search = match url.query() {
                Some(query) => format!("?{query}"),
                None => String::new(),
            };
            format!("{protocol}//{host}{port}{path}{search}")
        }
        Err(_) => raw.to_owned(),
    }
}

// --- probing: at most three HEADs, shared across both forms ------------------------------------

fn looks_like_cdn(headers: &crate::ports::HttpResponse) -> bool {
    let server = headers.header("server").unwrap_or("").to_ascii_lowercase();
    const CDN_NAMES: [&str; 10] = [
        "cloudflare",
        "akamai",
        "sucuri",
        "incapsula",
        "imperva",
        "fastly",
        "cloudfront",
        "varnish",
        "ddos-guard",
        "stackpath",
    ];
    if CDN_NAMES.iter().any(|name| server.contains(name)) {
        return true;
    }
    const CDN_HEADERS: [&str; 8] = [
        "cf-ray",
        "cf-mitigated",
        "x-sucuri-id",
        "x-akamai-request-id",
        "x-azure-ref",
        "x-fastly-request-id",
        "x-iinfo",
        "x-cdn",
    ];
    CDN_HEADERS
        .iter()
        .any(|name| headers.header(name).is_some_and(|value| !value.is_empty()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Answered,
    Blocked,
    Dead,
}

/// A status code is only a broken form when it is a 5xx that is not a bot wall. A 403 from a CDN
/// challenge page is not the customer's website, and calling it "broken" would be a false alarm
/// about a site that is fine for every real browser.
fn classify_status(status: u16, headers: &crate::ports::HttpResponse) -> (Verdict, Option<String>) {
    if (200..300).contains(&status) {
        return (Verdict::Answered, None);
    }
    if status == 403 || status == 429 {
        return (Verdict::Blocked, Some("status".to_owned()));
    }
    if status == 503 && looks_like_cdn(headers) {
        return (Verdict::Blocked, Some("status".to_owned()));
    }
    if status >= 500 {
        return (Verdict::Dead, Some(format!("status_{status}")));
    }
    // Any other 4xx (404, 410, 451) is an answer: the address exists and the server replied. The
    // page itself is the HTTP check's business, not this one's.
    (Verdict::Answered, None)
}

#[derive(Debug, Clone)]
struct Budget {
    left: u32,
}

struct HopResult {
    error: Option<String>,
    status: u16,
    headers: Option<crate::ports::HttpResponse>,
    location: Option<String>,
    url: String,
    requests: u32,
}

async fn fetch_hop<C: Connector + ?Sized>(
    url: &str,
    connector: &C,
    budget: &mut Budget,
    reserve: u32,
) -> HopResult {
    let mut requests = 0u32;
    if budget.left == 0 {
        return HopResult {
            error: Some("budget".to_owned()),
            status: 0,
            headers: None,
            location: None,
            url: url.to_owned(),
            requests: 0,
        };
    }
    budget.left -= 1;
    requests += 1;

    let head = RequestSpec {
        method: "HEAD",
        accept: None,
        accept_encoding: None,
        user_agent: None,
        timeout_ms: Some(PROBE_TIMEOUT_MS),
        max_bytes: None,
    };
    let mut response = match connector.request_once(url, &head).await {
        Ok(response) => response,
        Err(err) => {
            return HopResult {
                error: Some(error_code(&err)),
                status: 0,
                headers: None,
                location: None,
                url: url.to_owned(),
                requests,
            };
        }
    };

    if HEAD_REFUSED.contains(&response.status) && budget.left > reserve {
        budget.left -= 1;
        requests += 1;
        let mut get = head;
        get.method = "GET";
        get.max_bytes = Some(GET_FALLBACK_BYTES);
        response = match connector.request_once(url, &get).await {
            Ok(response) => response,
            Err(err) => {
                return HopResult {
                    error: Some(error_code(&err)),
                    status: 0,
                    headers: None,
                    location: None,
                    url: url.to_owned(),
                    requests,
                };
            }
        };
    }

    let location = response
        .header("location")
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let final_url = if response.url.is_empty() {
        url.to_owned()
    } else {
        response.url.clone()
    };
    HopResult {
        error: None,
        status: response.status,
        headers: Some(response),
        location,
        url: final_url,
        requests,
    }
}

fn error_code(err: &crate::ports::NetGuardError) -> String {
    if err.code_str().is_empty() {
        "request_failed".to_owned()
    } else {
        err.code_str().to_owned()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Answered,
    Dead,
    Blocked,
    Unjudged,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Probe {
    pub form: String,
    pub start_url: String,
    pub final_url: Option<String>,
    pub status: u16,
    pub outcome: Outcome,
    pub reason: Option<String>,
    pub http_only: bool,
    pub requests: u32,
}

/// A form that answers on http but not on https. One HEAD, no redirect following: either the
/// address serves a page (a finding) or it sends the visitor to https (which means the https
/// failure is a certificate or connection question, and not this check's to judge).
async fn probe_http_fallback<C: Connector + ?Sized>(
    form: &str,
    connector: &C,
    budget: &mut Budget,
) -> Option<Probe> {
    if budget.left == 0 {
        return None;
    }
    let url = format!("http://{form}/");
    budget.left -= 1;
    let head = RequestSpec {
        method: "HEAD",
        accept: None,
        accept_encoding: None,
        user_agent: None,
        timeout_ms: Some(PROBE_TIMEOUT_MS),
        max_bytes: None,
    };
    let response = connector.request_once(&url, &head).await.ok()?;
    let location = response
        .header("location")
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if (300..400).contains(&response.status)
        && let Some(location) = location.as_deref()
    {
        let next = Url::parse(&url)
            .and_then(|base| base.join(location))
            .ok()?
            .to_string();
        if Url::parse(&next).ok()?.scheme() == "https" {
            return None;
        }
        if connector.guard_hop(&next).is_some() {
            return None;
        }
        return Some(Probe {
            form: form.to_owned(),
            start_url: start_url_for(form),
            final_url: Some(next),
            status: response.status,
            outcome: Outcome::Answered,
            reason: None,
            http_only: true,
            requests: 0,
        });
    }
    if (200..400).contains(&response.status) {
        return Some(Probe {
            form: form.to_owned(),
            start_url: start_url_for(form),
            final_url: Some(url),
            status: response.status,
            outcome: Outcome::Answered,
            reason: None,
            http_only: true,
            requests: 0,
        });
    }
    if response.status == 403 || response.status == 429 {
        return Some(Probe {
            form: form.to_owned(),
            start_url: start_url_for(form),
            final_url: None,
            status: response.status,
            outcome: Outcome::Blocked,
            reason: Some("status".to_owned()),
            http_only: false,
            requests: 0,
        });
    }
    None
}

/// Follow one form to the page a browser would land on, spending at most what the shared budget
/// allows. `stop_at` holds the other form's address: when the chain arrives there, the other
/// probe answers it and a second request would only re-measure the same page.
async fn probe_form<C: Connector + ?Sized>(
    form: &str,
    connector: &C,
    budget: &mut Budget,
    stop_at: &HashSet<String>,
    reserve: u32,
) -> Probe {
    let start_url = start_url_for(form);
    let mut probe = Probe {
        form: form.to_owned(),
        start_url: start_url.clone(),
        final_url: None,
        status: 0,
        outcome: Outcome::Unjudged,
        reason: None,
        http_only: false,
        requests: 0,
    };

    let mut current = start_url.clone();
    let mut seen: HashSet<String> = HashSet::new();

    for _hop in 0..=crate::ports::MAX_REDIRECTS {
        let key = normalise_address(&current);
        if seen.contains(&key) {
            probe.reason = Some("loop".to_owned());
            probe.final_url = Some(current);
            return probe;
        }
        seen.insert(key);

        // Keep one request back for the other form: a long redirect chain on the first form must
        // not leave the second address unmeasured.
        if budget.left <= reserve {
            probe.reason = Some("budget".to_owned());
            probe.final_url = Some(current);
            return probe;
        }

        let result = fetch_hop(&current, connector, budget, reserve).await;
        probe.requests += result.requests;

        if let Some(code) = result.error {
            probe.reason = Some(code.clone());
            probe.outcome = if DEAD_CODES.contains(&code.as_str()) {
                Outcome::Dead
            } else {
                Outcome::Unjudged
            };
            probe.final_url = Some(current.clone());
            break;
        }

        probe.status = result.status;

        if (300..400).contains(&result.status)
            && let Some(location) = result.location.as_deref()
        {
            let next = match Url::parse(&result.url).and_then(|base| base.join(location)) {
                Ok(next) => next.to_string(),
                Err(_) => {
                    probe.reason = Some("unread".to_owned());
                    probe.final_url = Some(result.url.clone());
                    return probe;
                }
            };
            // Every hop restarts at the guard: a public site must not be able to make this service
            // dial the LAN through a redirect.
            if let Some(blocked) = connector.guard_hop(&next) {
                probe.reason = Some(blocked.code_str().to_owned());
                probe.outcome = Outcome::Unjudged;
                probe.final_url = Some(next);
                return probe;
            }
            if stop_at.contains(&normalise_address(&next)) {
                probe.outcome = Outcome::Answered;
                probe.final_url = Some(next);
                return probe;
            }
            current = next;
            continue;
        }

        let (verdict, reason) = classify_status(
            result.status,
            result
                .headers
                .as_ref()
                .expect("a successful hop carries headers"),
        );
        probe.outcome = match verdict {
            Verdict::Answered => Outcome::Answered,
            Verdict::Blocked => Outcome::Blocked,
            Verdict::Dead => Outcome::Dead,
        };
        probe.reason = reason;
        probe.final_url = Some(result.url.clone());
        break;
    }

    // The chain ran past the redirect cap without an answer: the visitor would keep being sent on,
    // so say so rather than presenting the last hop as a final page.
    if probe.outcome == Outcome::Unjudged && probe.reason.is_none() {
        probe.reason = Some("too_many_redirects".to_owned());
    }
    if probe.final_url.is_none() {
        probe.final_url = Some(current.clone());
    }

    if probe.outcome == Outcome::Unjudged
        && probe
            .reason
            .as_deref()
            .is_some_and(|reason| HTTP_FALLBACK_CODES.contains(&reason))
        && budget.left > 0
    {
        match probe_http_fallback(form, connector, budget).await {
            Some(http) => {
                probe.final_url = http.final_url;
                probe.status = http.status;
                probe.outcome = http.outcome;
                probe.reason = http.reason;
                probe.http_only = http.http_only;
            }
            None => {
                // Nothing answers on http either, so the refusal is not "https is switched off" —
                // this address genuinely has no server behind it.
                if probe.reason.as_deref() == Some("refused") {
                    probe.outcome = Outcome::Dead;
                }
            }
        }
    }

    probe
}

// --- analysis: pure, so the tests can hand it probes and read the verdict ----------------------

fn reason_phrase(probe: &Probe) -> String {
    match probe.reason.as_deref() {
        Some("dns_nxdomain") => "the name does not exist in DNS".to_owned(),
        Some("refused") => "the server refuses the connection".to_owned(),
        Some("timeout") => "it did not answer in time".to_owned(),
        Some("tls_invalid") => "its certificate could not be verified".to_owned(),
        Some("tls_expired") => "its certificate has expired".to_owned(),
        Some("private_host") => "it points at a private network address".to_owned(),
        Some("ip_literal") => "it points at a bare IP address".to_owned(),
        Some("bad_port") => "it uses a port this tool will not open".to_owned(),
        Some("budget") => "the check ran out of its three requests before reaching it".to_owned(),
        Some("loop") => "it redirects in a loop".to_owned(),
        Some("unread") => "it would not say where it redirects".to_owned(),
        _ => {
            if probe.status >= 500 {
                format!("the server returns a {} error", probe.status)
            } else {
                "the request failed".to_owned()
            }
        }
    }
}

fn describe_probe(probe: &Probe) -> String {
    match probe.outcome {
        Outcome::Answered => {
            let final_url = probe.final_url.clone().unwrap_or_default();
            let redirected = normalise_address(&final_url) != normalise_address(&probe.start_url);
            if redirected {
                format!("{final_url} ({}, after a redirect)", probe.status)
            } else {
                format!("{final_url} ({})", probe.status)
            }
        }
        Outcome::Dead => format!("no answer -- {}", reason_phrase(probe)),
        Outcome::Blocked => format!("refused our automated request ({})", probe.status),
        Outcome::Unjudged => format!("not judged -- {}", reason_phrase(probe)),
    }
}

fn ended_on_http(probe: &Probe) -> bool {
    probe
        .final_url
        .as_deref()
        .is_some_and(|url| url.to_ascii_lowercase().starts_with("http://"))
}

fn describe_refusal(probe: &Probe) -> String {
    if probe.outcome == Outcome::Blocked {
        return format!(
            "The site refused our automated request at {} ({}), so nothing was judged about its two addresses.",
            probe.form, probe.status
        );
    }
    match probe.reason.as_deref() {
        Some("private_host") | Some("ip_literal") => format!(
            "{} points at a private network address, so we did not contact it and nothing was judged about it.",
            probe.form
        ),
        Some("timeout") => format!(
            "{} did not answer in time, so nothing was judged about its two addresses.",
            probe.form
        ),
        Some("tls_invalid") | Some("tls_expired") => format!(
            "{} would not complete a secure connection, so nothing was judged about its two addresses.",
            probe.form
        ),
        Some("budget") => format!(
            "The first address used the whole request budget before {} could be reached, so nothing was judged about it.",
            probe.form
        ),
        _ => format!(
            "{} could not be reached, so nothing was judged about its two addresses.",
            probe.form
        ),
    }
}

fn other_form(plan: &FormPlan, probe: &Probe) -> String {
    plan.forms
        .iter()
        .find(|form| *form != &probe.form)
        .cloned()
        .unwrap_or_else(|| plan.typed.clone())
}

/// Pure analysis over the probes, in plan order. Mirrors `analyseHostShape(plan, probes, {now})`.
pub fn analyse_host_shape(plan: &FormPlan, probes: &[Probe]) -> CheckOutput {
    let mut findings: Vec<Finding> = Vec::new();

    let answered: Vec<&Probe> = probes
        .iter()
        .filter(|probe| probe.outcome == Outcome::Answered)
        .collect();
    let dead: Vec<&Probe> = probes
        .iter()
        .filter(|probe| probe.outcome == Outcome::Dead)
        .collect();
    let refused: Vec<&Probe> = probes
        .iter()
        .filter(|probe| matches!(probe.outcome, Outcome::Blocked | Outcome::Unjudged))
        .collect();

    // A redirect that points at a form which does not answer must not read as "lands here": the
    // visitor following it gets an error page, not that address.
    let evidence: Vec<Evidence> = probes
        .iter()
        .map(|probe| {
            let lands_on_dead = probe.outcome == Outcome::Answered
                && probe.final_url.as_deref().is_some_and(|final_url| {
                    dead.iter().any(|entry| {
                        normalise_address(&entry.start_url) == normalise_address(final_url)
                    })
                });
            let value = if lands_on_dead {
                format!(
                    "{} (redirects to an address that does not answer)",
                    probe.final_url.clone().unwrap_or_default()
                )
            } else {
                describe_probe(probe)
            };
            Evidence::new(probe.start_url.clone(), value)
        })
        .collect();

    // --- a form that is measurably dead --------------------------------------------------------
    for probe in &dead {
        findings.push(
            Finding::new(
                Level::Fail,
                "host_form_dead",
                format!(
                    "{} does not answer at all -- {}, so a customer who types it sees an error page.",
                    probe.form,
                    reason_phrase(probe)
                ),
            )
            .with_fix(format!(
                "Point {} at the same server as {}, or redirect it there with a permanent (301) redirect.",
                probe.form,
                other_form(plan, probe)
            )),
        );
    }

    // --- encryption ------------------------------------------------------------------------------
    for probe in &answered {
        if !probe.http_only && !ended_on_http(probe) {
            continue;
        }
        let message = if probe.http_only {
            format!(
                "{} answers on http://{}/ but not on https, so the page a customer gets is not encrypted.",
                probe.form, probe.form
            )
        } else {
            format!(
                "{} sends the visitor to {}, which is a plain http address, so the page is not encrypted.",
                probe.form,
                probe.final_url.clone().unwrap_or_default()
            )
        };
        findings.push(
            Finding::new(Level::Warn, "host_form_http", message).with_fix(
                "Serve the site on https and send every http request to the https address with a permanent (301) redirect.",
            ),
        );
    }

    // --- do the two forms end on the same page? --------------------------------------------------
    let comparable: Vec<&&Probe> = answered
        .iter()
        .filter(|probe| probe.final_url.is_some())
        .collect();
    if comparable.len() == 2 {
        let (first, second) = (comparable[0], comparable[1]);
        let first_url = first.final_url.clone().unwrap_or_default();
        let second_url = second.final_url.clone().unwrap_or_default();
        if normalise_address(&first_url) == normalise_address(&second_url) {
            findings.push(Finding::new(
                Level::Ok,
                "host_forms_converge",
                format!(
                    "{} and {} both end on {first_url}.",
                    first.form, second.form
                ),
            ));
        } else {
            findings.push(
                Finding::new(
                    Level::Warn,
                    "host_forms_split",
                    format!(
                        "{} ends on {first_url} but {} ends on {second_url}, so the same site has two addresses.",
                        first.form, second.form
                    ),
                )
                .with_fix("Redirect one form to the other with a permanent (301) redirect so both land on the same page."),
            );
        }
    }

    // --- nothing to compare ----------------------------------------------------------------------
    for probe in &refused {
        let (code, message) = if probe.outcome == Outcome::Blocked {
            (
                "host_forms_blocked",
                format!(
                    "{} answered with a {} to our automated request, so nothing was judged about it.",
                    probe.form, probe.status
                ),
            )
        } else {
            (
                "host_form_unjudged",
                format!(
                    "{} could not be judged -- {}.",
                    probe.form,
                    reason_phrase(probe)
                ),
            )
        };
        findings.push(Finding::new(Level::Info, code, message));
    }

    if plan.single.is_some() && probes.len() == 1 && answered.len() == 1 {
        findings.push(Finding::new(
            Level::Info,
            "host_form_single",
            format!(
                "{} is a hosted subdomain, so there is no separate www address of your own to compare it with.",
                plan.typed
            ),
        ));
    }

    // --- state and the one sentence an owner reads -----------------------------------------------
    let has = |code: &str| findings.iter().any(|finding| finding.code == code);
    let mut state = State::Ok;
    if findings.iter().any(|finding| finding.level == Level::Fail) {
        state = State::Fail;
    } else if findings.iter().any(|finding| finding.level == Level::Warn) {
        state = State::Warn;
    } else if probes.is_empty()
        || answered.is_empty()
        || (plan.single.is_none() && answered.len() < 2)
    {
        state = State::NotEvaluated;
    }

    let summary = if state == State::Fail {
        if dead.len() == probes.len() && dead.len() > 1 {
            format!(
                "Neither {} nor {} answers, so a customer cannot reach the site by either address.",
                dead[0].form, dead[1].form
            )
        } else {
            format!(
                "{} does not answer at all, so a customer who types it sees an error page.",
                dead[0].form
            )
        }
    } else if has("host_forms_split") {
        let (first, second) = (comparable[0], comparable[1]);
        format!(
            "{} ends on {} but {} ends on {}, so the same site has two addresses and a shared link can land on the wrong one.",
            first.form,
            first.final_url.clone().unwrap_or_default(),
            second.form,
            second.final_url.clone().unwrap_or_default()
        )
    } else if has("host_form_http") {
        let probe = answered
            .iter()
            .find(|entry| entry.http_only || ended_on_http(entry))
            .expect("host_form_http was raised by an answered probe");
        if probe.http_only {
            format!(
                "{} only answers on http, so a customer who types it gets an unencrypted page.",
                probe.form
            )
        } else {
            format!(
                "{} sends visitors back to a plain http address, so the page they land on is not encrypted.",
                probe.form
            )
        }
    } else if state == State::NotEvaluated {
        let fallback = Probe {
            form: plan.typed.clone(),
            start_url: String::new(),
            final_url: None,
            status: 0,
            outcome: Outcome::Unjudged,
            reason: None,
            http_only: false,
            requests: 0,
        };
        describe_refusal(
            refused
                .first()
                .copied()
                .unwrap_or_else(|| probes.first().unwrap_or(&fallback)),
        )
    } else if has("host_forms_converge") {
        let (first, second) = (comparable[0], comparable[1]);
        format!(
            "Typing {} or {} both land on the same page, so a shared link works however a customer types it.",
            first.form, second.form
        )
    } else if plan.single.is_some() {
        format!(
            "{} is a hosted subdomain with no separate www address, so there was nothing to compare.",
            plan.typed
        )
    } else {
        format!("Both {} answer.", plan.forms.join(" and "))
    };

    CheckOutput {
        state,
        summary,
        evidence,
        findings,
    }
}

// --- check -------------------------------------------------------------------------------------

/// Check that a domain works both with and without "www", and that both forms end on one page.
pub async fn check_host_shape<C: Connector + ?Sized>(host: &str, connector: &C) -> CheckOutput {
    let plan = plan_forms(host);

    if plan.forms.is_empty() {
        return CheckOutput {
            state: State::NotEvaluated,
            summary:
                "That does not look like a domain name, so there were no two addresses to compare."
                    .to_owned(),
            evidence: Vec::new(),
            findings: Vec::new(),
        };
    }

    let mut budget = Budget {
        left: REQUEST_BUDGET,
    };
    let mut probes: Vec<Probe> = Vec::new();

    for (index, form) in plan.forms.iter().enumerate() {
        let stop_at: HashSet<String> = plan
            .forms
            .iter()
            .filter(|other| *other != form)
            .map(|other| start_url_for(other))
            .collect();
        // Only hold a request back while a form is still unmeasured; the last one may spend the
        // rest.
        let reserve = if index + 1 < plan.forms.len() { 1 } else { 0 };
        probes.push(probe_form(form, connector, &mut budget, &stop_at, reserve).await);
    }

    analyse_host_shape(&plan, &probes)
}
