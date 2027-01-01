//! `server.mjs` `handle()` — one dispatcher, the oracle's if/else chain reproduced in order.
//!
//! Everything goes through [`dispatch`]: no per-path axum routes, because axum's own 404/405
//! answers, trailing-slash redirects and body-less method-not-allowed responses disagree with the
//! oracle on headers and order. The checks happen in exactly this sequence:
//!
//! 1. `stripPrefix` — outside `/check` → 404 "Not here" (no `cache-control: no-store`).
//! 2. method check — anything but GET/HEAD → 405 with `allow: GET, HEAD` (this comes **before**
//!    the route is known, so an unknown path still answers 405 first).
//! 3. static assets, `/api/health`, the five indexable pages.
//! 4. `?d=` on the four form pages → `startReport`.
//! 5. `/report/...` → `renderReport`.
//! 6. anything else → 404 "Page not found".

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderMap;
use axum::response::Response;
use check_core::CheckId;

use crate::assets;
use crate::pages::{self, ErrorPage, PREFIX};
use crate::report::{AppState, build_report, cached_report};

const CONTENT_TYPE_HTML: &str = "text/html; charset=utf-8";
const CONTENT_TYPE_JSON: &str = "application/json; charset=utf-8";
const CSP_PAGE: &str = "default-src 'none'; img-src 'self' https: data:; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

/// Build the axum router: one fallback handler, no framework routing semantics on top.
pub fn router(state: AppState) -> Router {
    Router::new().fallback(dispatch).with_state(state)
}

async fn dispatch(State(state): State<AppState>, req: Request) -> Response {
    let head = req.method() == axum::http::Method::HEAD;
    let method_ok = req.method() == axum::http::Method::GET || head;
    let raw_path = req.uri().path().to_owned();
    let raw_query = req.uri().query().unwrap_or("").to_owned();
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string());
    let forwarded = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let ip = client_ip(forwarded.as_deref(), peer.as_deref());

    let Some(route) = strip_prefix(&raw_path) else {
        return send(
            404,
            &[],
            &pages::error_page("Not here", "This service lives under /check/.", 404).html,
            head,
        );
    };
    if !method_ok {
        return send(405, &[("allow", "GET, HEAD")], "Method not allowed", head);
    }

    if route == "/assets/style.css" {
        return static_response(assets::STYLE_CSS, "text/css; charset=utf-8", head);
    }
    if route == "/assets/og.png" {
        return static_response(assets::OG_PNG, "image/png", head);
    }

    if route == "/api/health" {
        let checks: Vec<String> = CheckId::ALL
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        let body = format!(
            "{{\"ok\":true,\"version\":{},\"commit\":{},\"checks\":{}}}",
            serde_json::to_string(&state.config.version).expect("version json"),
            serde_json::to_string(&state.config.commit).expect("commit json"),
            serde_json::to_string(&checks).expect("checks json"),
        );
        return send_with_type(
            200,
            CONTENT_TYPE_JSON,
            &[("cache-control", "no-store")],
            &body,
            head,
        );
    }

    let d_value = query_param(&raw_query, "d");
    if let Some(raw_d) = d_value.as_deref().filter(|v| !v.is_empty())
        && matches!(
            route.as_str(),
            "/" | "/ssl/" | "/spf-dkim-dmarc/" | "/headers/"
        )
    {
        return start_report(&state, &ip, raw_d, head);
    }

    let page = match route.as_str() {
        "/" => Some(pages::hub_page()),
        "/ssl/" => Some(pages::ssl_page()),
        "/spf-dkim-dmarc/" => Some(pages::email_auth_page()),
        "/headers/" => Some(pages::headers_page()),
        "/about/" => Some(pages::about_page()),
        _ => None,
    };
    if let Some(html) = page {
        return send(
            200,
            &[("cache-control", "public, max-age=600")],
            &html,
            head,
        );
    }

    if let Some(encoded) = route.strip_prefix("/report/") {
        let fresh = query_param(&raw_query, "fresh").as_deref() == Some("1");
        return render_report(&state, encoded, fresh, &ip, head).await;
    }

    send(
        404,
        &[],
        &pages::error_page(
            "Page not found",
            "That address is not part of Hoelee Check. Start from the front page.",
            404,
        )
        .html,
        head,
    )
}

fn strip_prefix(path: &str) -> Option<String> {
    if path == PREFIX {
        return Some("/".to_owned());
    }
    // PREFIX has no trailing slash: `/check/ssl/` → `/ssl/` (the leading slash stays).
    path.strip_prefix(PREFIX)
        .filter(|rest| rest.starts_with('/'))
        .map(str::to_owned)
}

/// First value of a query parameter; `+` decodes to a space and percent escapes are decoded like
/// `URLSearchParams`.
fn query_param(query: &str, key: &str) -> Option<String> {
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn client_ip(forwarded: Option<&str>, peer: Option<&str>) -> String {
    // The oracle checks `forwarded.length > 0` then takes the first hop trimmed, so a header
    // whose first hop is empty (`, 1.2.3.4`) lands in the "" bucket. Trim first and fall back to
    // the socket address instead, so no malformed header can pool unlimited callers under "".
    // (Node's HTTP parser already trims a whitespace-only header to "" → same fallback there.)
    if let Some(first) = forwarded
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|hop| !hop.is_empty())
    {
        return first.to_owned();
    }
    peer.filter(|addr| !addr.is_empty())
        .unwrap_or("unknown")
        .to_owned()
}

fn start_report(state: &AppState, ip: &str, raw_d: &str, head: bool) -> Response {
    let decision = state.limiter.hit(ip, state.clock.now_ms());
    if !decision.allowed {
        return too_many(&decision, head);
    }
    match netguard::parse_target(raw_d) {
        Ok(parsed) => {
            let host = parsed.target().host().as_str();
            let location = format!("{PREFIX}/report/{}", encode_uri_component(host));
            redirect(&location, 302)
        }
        Err(err) => send(
            400,
            &[("cache-control", "no-store")],
            &pages::error_page("That is not a domain we can check", &err.message, 400).html,
            head,
        ),
    }
}

async fn render_report(
    state: &AppState,
    encoded: &str,
    fresh: bool,
    ip: &str,
    head: bool,
) -> Response {
    let raw = match decode_uri_component(encoded) {
        Some(raw) => raw,
        None => {
            // The oracle's decodeURIComponent throws URIError here, which escapes handle() and
            // lands in the top-level 500 catch.
            return send(
                500,
                &[("cache-control", "no-store")],
                &pages::error_page(
                    "Something went wrong",
                    "The check failed on our side, not yours. Try again in a moment.",
                    500,
                )
                .html,
                head,
            );
        }
    };
    let raw = raw.trim_end_matches('/');
    let host = match netguard::parse_target(raw) {
        Ok(parsed) => parsed.target().host().as_str().to_owned(),
        Err(err) => {
            return send(
                400,
                &[("cache-control", "no-store")],
                &pages::error_page("That is not a domain we can check", &err.message, 400).html,
                head,
            );
        }
    };

    // Cached reports are served without spending a rate-limit token or touching the target.
    if !fresh && let Some(paid) = cached_report(state, &host) {
        let html = pages::report_page(
            &host,
            &paid.results,
            paid.http_result.as_ref(),
            &paid.checked_at,
            true,
        );
        return send(200, &report_headers(), &html, head);
    }

    let decision = state.limiter.hit(ip, state.clock.now_ms());
    if !decision.allowed {
        return too_many(&decision, head);
    }

    // Waiting for a slot is not part of durationMs; the permit is dropped as soon as the checks
    // finish (build_report returns), before rendering and before the response is written.
    let permit = match state.slots.clone().acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => {
            return send(
                500,
                &[("cache-control", "no-store")],
                &pages::error_page(
                    "Something went wrong",
                    "The check failed on our side, not yours. Try again in a moment.",
                    500,
                )
                .html,
                head,
            );
        }
    };
    let paid = build_report(state, &host, fresh).await;
    drop(permit);
    println!(
        "[check] {} {} {}ms",
        host,
        paid.results
            .iter()
            .map(|r| format!("{}={}", r.id, r.output.state))
            .collect::<Vec<_>>()
            .join(" "),
        paid.duration_ms
    );
    let html = pages::report_page(
        &host,
        &paid.results,
        paid.http_result.as_ref(),
        &paid.checked_at,
        false,
    );
    send(200, &report_headers(), &html, head)
}

fn report_headers() -> [(&'static str, &'static str); 2] {
    [
        ("cache-control", "public, max-age=300"),
        ("x-robots-tag", "noindex, nofollow"),
    ]
}

fn too_many(decision: &crate::ratelimit::Decision, head: bool) -> Response {
    let seconds = decision.retry_after_seconds.unwrap_or(1);
    let message = format!(
        "This service allows ten checks a minute and a hundred a day, because it is one small machine \
         and every check dials out to somebody else's server. Try again in {seconds} seconds."
    );
    let html = pages::error_page("Too many checks from this connection", &message, 429).html;
    let retry = seconds.to_string();
    send(
        429,
        &[
            ("retry-after", retry.as_str()),
            ("cache-control", "no-store"),
        ],
        &html,
        head,
    )
}

/// `send(res, status, headers, body)` — default HTML content type + the five security headers,
/// with `headers` merged in after the defaults (the oracle spreads caller headers last).
fn send(status: u16, extras: &[(&str, &str)], body: &str, head: bool) -> Response {
    send_with_type(status, CONTENT_TYPE_HTML, extras, body, head)
}

fn send_with_type(
    status: u16,
    content_type: &str,
    extras: &[(&str, &str)],
    body: &str,
    head: bool,
) -> Response {
    use axum::http::header::{HeaderName, HeaderValue};
    let bytes = body.as_bytes();
    let mut headers = HeaderMap::new();
    let put = |headers: &mut HeaderMap, name: &str, value: &str| {
        headers.insert(
            HeaderName::from_bytes(name.as_bytes()).expect("valid header name"),
            HeaderValue::from_str(value).expect("valid header value"),
        );
    };
    put(&mut headers, "content-type", content_type);
    put(&mut headers, "content-length", &bytes.len().to_string());
    put(&mut headers, "x-content-type-options", "nosniff");
    put(
        &mut headers,
        "referrer-policy",
        "strict-origin-when-cross-origin",
    );
    put(&mut headers, "x-frame-options", "DENY");
    put(&mut headers, "content-security-policy", CSP_PAGE);
    // Caller headers override the defaults, like the object spread in server.mjs.
    for (name, value) in extras {
        put(&mut headers, name, value);
    }
    let mut response = Response::new(if head {
        Body::empty()
    } else {
        Body::from(bytes.to_vec())
    });
    *response.status_mut() = axum::http::StatusCode::from_u16(status).expect("valid status");
    *response.headers_mut() = headers;
    response
}

/// Static assets: only the four headers the oracle writes (no CSP / referrer / frame headers).
fn static_response(bytes: &'static [u8], content_type: &str, head: bool) -> Response {
    let builder = Response::builder()
        .status(200)
        .header("content-type", content_type)
        .header("content-length", bytes.len().to_string())
        .header("cache-control", "public, max-age=86400")
        .header("x-content-type-options", "nosniff");
    let body = if head {
        Body::empty()
    } else {
        Body::from(bytes)
    };
    builder
        .body(body)
        .expect("static response headers are valid")
}

/// `redirect(res, location, status)` — no security headers, no body, `cache-control: no-store`.
fn redirect(location: &str, status: u16) -> Response {
    Response::builder()
        .status(status)
        .header("location", location)
        .header("content-length", "0")
        .header("cache-control", "no-store")
        .body(Body::empty())
        .expect("redirect headers are valid")
}

/// `encodeURIComponent(host)` — unreserved characters stay, everything else percent-encoded.
fn encode_uri_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if keep {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Strict `decodeURIComponent`: validates every `%XX`, decodes UTF-8 and rejects invalid
/// sequences (where `percent_encoding` would pass malformed escapes through).
fn decode_uri_component(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_value(bytes[i + 1])?;
                let lo = hex_value(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Used by the binary's 500 fallback if the router itself were to be wrapped; kept public for the
/// tests that want the oracle's "Something went wrong" page verbatim.
pub fn internal_error_page() -> ErrorPage {
    pages::error_page(
        "Something went wrong",
        "The check failed on our side, not yours. Try again in a moment.",
        500,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_decode_rejects_bad_percent() {
        assert_eq!(
            decode_uri_component("example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            decode_uri_component("ex%61mple.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(decode_uri_component("%E4%B8%AD").as_deref(), Some("中"));
        assert_eq!(decode_uri_component("%ZZ"), None);
        assert_eq!(decode_uri_component("%E0%A4%A"), None);
        assert_eq!(decode_uri_component("abc%2"), None);
    }

    #[test]
    fn encode_matches_encode_uri_component() {
        assert_eq!(encode_uri_component("example.com"), "example.com");
        assert_eq!(encode_uri_component("a b"), "a%20b");
        assert_eq!(encode_uri_component("a/b?c"), "a%2Fb%3Fc");
    }

    #[test]
    fn strip_prefix_follows_the_oracle() {
        assert_eq!(strip_prefix("/check").as_deref(), Some("/"));
        assert_eq!(strip_prefix("/check/ssl/").as_deref(), Some("/ssl/"));
        assert_eq!(strip_prefix("/checking"), None);
        assert_eq!(strip_prefix("/").as_deref(), None);
    }

    #[test]
    fn query_param_takes_the_first_value() {
        assert_eq!(
            query_param("d=hoelee.com&d=other.com", "d").as_deref(),
            Some("hoelee.com")
        );
        assert_eq!(query_param("d=a+b", "d").as_deref(), Some("a b"));
        assert_eq!(query_param("d=", "d").as_deref(), Some(""));
        assert_eq!(query_param("fresh=1", "fresh").as_deref(), Some("1"));
        assert_eq!(query_param("", "d"), None);
    }

    #[test]
    fn client_ip_prefers_the_first_forwarded_entry() {
        assert_eq!(
            client_ip(Some(" 1.2.3.4 , 5.6.7.8"), Some("9.9.9.9")),
            "1.2.3.4"
        );
        assert_eq!(client_ip(Some(""), Some("9.9.9.9")), "9.9.9.9");
        assert_eq!(client_ip(None, Some("::1")), "::1");
        assert_eq!(client_ip(None, None), "unknown");
    }
}
