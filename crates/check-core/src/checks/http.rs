//! http — redirects, security headers and link-preview metadata for one page.
//!
//! Port of the oracle's `src/checks/http.mjs`. `fetch_following()` is the single network call for
//! the page; `analyse_http()` is pure; the declared `og:image` gets one guarded HEAD (plus a 1 KB
//! GET only when HEAD is refused) through `request_once()`.
//!
//! Severity ruling (same as the oracle, do not change):
//!   HSTS missing on an https page                → warn
//!   HSTS without max-age, or max-age < 180 days  → fail
//!   CSP / X-Content-Type-Options / X-Frame-Options (or frame-ancestors) / Referrer-Policy
//!     / Permissions-Policy missing               → info
//!   version banner (x-powered-by, Server/x.y.z)  → info
//! The only failures here are a broken redirect chain, malformed HSTS, a final 4xx/5xx, and a page
//! served with no HTTPS anywhere in the chain. Missing optional headers are never called insecure.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::model::{CheckOutput, Evidence, Finding, Level, State};
use crate::ports::{Connector, FollowSpec, Hop, HttpResponse, NetGuardError, RequestSpec};

const HSTS_MIN_AGE: u64 = 15_552_000; // 180 days, per the HSTS guidance browsers follow
const MAX_REDIRECTS: usize = 5;
const HEAD_SCAN_LIMIT: usize = 200_000;

pub const BLOCKED_MESSAGE: &str = "The site's firewall or CDN blocked our automated probe — that is normal protection, not a fault.";

const BLOCK_STATUSES: [u16; 4] = [401, 403, 429, 503];
const CHALLENGE_MARKERS: [&str; 8] = [
    "cf-browser-verification",
    "just a moment",
    "attention required",
    "captcha",
    "challenge-platform",
    "checking your browser",
    "_cf_chl_opt",
    "enable javascript and cookies to continue",
];
const EDGE_HEADERS: [&str; 8] = [
    "cf-ray",
    "cf-cache-status",
    "x-vercel-id",
    "x-akamai-request-id",
    "x-sucuri-id",
    "x-amz-cf-id",
    "x-fastly-request-id",
    "x-azure-ref",
];
const EDGE_SERVERS: [&str; 11] = [
    "cloudflare",
    "akamai",
    "sucuri",
    "incapsula",
    "imperva",
    "cloudfront",
    "fastly",
    "vercel",
    "azure",
    "ddos-guard",
    "gws",
];

/// WhatsApp silently drops preview images above roughly this.
const IMAGE_SIZE_LIMIT: u64 = 300 * 1024;
/// The GET fallback reads just enough to prove bytes exist.
const IMAGE_GET_BYTES: usize = 1024;
/// Hard budget for the whole probe, HEAD and fallback together.
const IMAGE_PROBE_MS: u64 = 3000;

type Headers = BTreeMap<String, Vec<String>>;

// --- small shared helpers ----------------------------------------------------------------------

fn scheme_of(url: &str) -> Option<String> {
    let colon = url.find("://")?;
    if colon == 0 {
        return None;
    }
    let scheme = url.as_bytes()[..colon].to_vec();
    let valid = scheme[0].is_ascii_alphabetic()
        && scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'));
    valid.then(|| String::from_utf8_lossy(&scheme).to_ascii_lowercase())
}

/// `new URL(raw, base || undefined).toString()` — `None` when either would throw.
fn resolve_url(value: &str, base: Option<&str>) -> Option<String> {
    let raw = value.trim();
    if raw.is_empty() {
        return None;
    }
    match base {
        Some(base) => Url::parse(base)
            .ok()?
            .join(raw)
            .ok()
            .map(|url| url.to_string()),
        None => Url::parse(raw).ok().map(|url| url.to_string()),
    }
}

/// `normaliseUrl(url)` — drop the fragment and a trailing slash, so `/` and `` compare equal.
pub fn normalise_url(url: &str) -> String {
    match Url::parse(url) {
        Ok(mut parsed) => {
            parsed.set_fragment(None);
            let text = parsed.to_string();
            text.strip_suffix('/').map(str::to_owned).unwrap_or(text)
        }
        Err(_) => url.to_owned(),
    }
}

fn host_of(input: &str) -> String {
    let candidate = if scheme_of(input).is_some() {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    match Url::parse(&candidate) {
        Ok(url) => url.host_str().unwrap_or("").to_owned(),
        Err(_) => input.to_owned(),
    }
}

/// `headerValue(headers, name)`: the first matching header's values joined with `", "`.
fn header_value(headers: &Headers, name: &str) -> Option<String> {
    headers
        .get(name)
        .or_else(|| headers.get(&name.to_ascii_lowercase()))
        .map(|values| values.join(", "))
}

// --- HTML head parsing -------------------------------------------------------------------------

fn decode_entities(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'&' {
            let next = text[index..].chars().next().expect("char boundary");
            out.push(next);
            index += next.len_utf8();
            continue;
        }
        let rest = &text[index..];
        if let Some(after) = rest
            .strip_prefix("&#x")
            .or_else(|| rest.strip_prefix("&#X"))
        {
            if let Some((hex, tail)) = after.split_once(';')
                && !hex.is_empty()
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && let Ok(code) = u32::from_str_radix(hex, 16)
            {
                out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                index = text.len() - tail.len();
                continue;
            }
        } else if let Some(after) = rest.strip_prefix("&#") {
            if let Some((digits, tail)) = after.split_once(';')
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && let Ok(code) = digits.parse::<u32>()
            {
                out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                index = text.len() - tail.len();
                continue;
            }
        } else {
            let named: [(&str, char); 6] = [
                ("&quot;", '"'),
                ("&apos;", '\''),
                ("&lt;", '<'),
                ("&gt;", '>'),
                ("&nbsp;", ' '),
                ("&amp;", '&'),
            ];
            if let Some((entity, replacement)) =
                named.iter().find(|(entity, _)| rest.starts_with(entity))
            {
                out.push(*replacement);
                index += entity.len();
                continue;
            }
        }
        out.push('&');
        index += 1;
    }
    out
}

/// Find `needle` (ASCII, lower-case) in `hay`, case-insensitively, from byte index `from`.
fn find_ci(hay: &str, needle: &str, from: usize) -> Option<usize> {
    let needle_len = needle.len();
    let mut index = from;
    while index + needle_len <= hay.len() {
        if hay.is_char_boundary(index)
            && hay.as_bytes()[index..index + needle_len].eq_ignore_ascii_case(needle.as_bytes())
        {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// End (exclusive) of the tag starting at `start`, honouring quoted attribute values.
fn tag_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut index = start;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(open) => {
                if byte == open {
                    quote = None;
                }
            }
            None => {
                if byte == b'"' || byte == b'\'' {
                    quote = Some(byte);
                } else if byte == b'>' {
                    return Some(index + 1);
                }
            }
        }
        index += 1;
    }
    None
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// All `<name …>` tags in `text` (case-insensitive, `\b` after the name like the oracle regexes).
fn scan_tags(text: &str, name: &str) -> Vec<(usize, usize)> {
    let mut tags = Vec::new();
    let mut search = 0usize;
    let needle = format!("<{name}");
    while let Some(start) = find_ci(text, &needle, search) {
        let after = start + needle.len();
        let boundary = match text.as_bytes().get(after) {
            None => true,
            Some(&byte) => !is_word_byte(byte),
        };
        if !boundary {
            search = after;
            continue;
        }
        match tag_end(text, start) {
            Some(end) => {
                tags.push((start, end));
                search = end;
            }
            None => break,
        }
    }
    tags
}

/// `parseAttrs(tag)` — the oracle's attribute regex, scanned left to right; first value of a name
/// wins, later duplicates are ignored.
fn parse_attrs(tag: &str) -> Vec<(String, String)> {
    let bytes = tag.as_bytes();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        let name_start = byte.is_ascii_alphabetic() || byte == b'_' || byte == b':';
        if !name_start {
            index += 1;
            continue;
        }
        let mut cursor = index + 1;
        while cursor < bytes.len() {
            let b = bytes[cursor];
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.') {
                cursor += 1;
            } else {
                break;
            }
        }
        let name = &tag[index..cursor];
        let mut after_name = cursor;
        while after_name < bytes.len() && bytes[after_name].is_ascii_whitespace() {
            after_name += 1;
        }
        if bytes.get(after_name) != Some(&b'=') {
            index += 1;
            continue;
        }
        let mut value_start = after_name + 1;
        while value_start < bytes.len() && bytes[value_start].is_ascii_whitespace() {
            value_start += 1;
        }
        let Some(&first) = bytes.get(value_start) else {
            break;
        };
        let (value, next_index) = if first == b'"' || first == b'\'' {
            let quote = first;
            let inner_start = value_start + 1;
            match bytes[inner_start..].iter().position(|&b| b == quote) {
                Some(offset) => {
                    let value = &tag[inner_start..inner_start + offset];
                    (value.to_owned(), inner_start + offset + 1)
                }
                None => {
                    // Unterminated quote: the oracle regex cannot match this attribute.
                    index += 1;
                    continue;
                }
            }
        } else {
            let mut end = value_start;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'`' | b'=' | b'<' | b'>')
                {
                    break;
                }
                end += 1;
            }
            if end == value_start {
                index += 1;
                continue;
            }
            (tag[value_start..end].to_owned(), end)
        };
        let lower = name.to_ascii_lowercase();
        if !out.iter().any(|(candidate, _)| *candidate == lower) {
            out.push((lower, decode_entities(&value)));
        }
        index = next_index;
    }
    out
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(candidate, _)| candidate == name)
        .map(|(_, value)| value.as_str())
}

/// What `parseHead()` returns: `{head, title, metas, favicon}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParsedHead {
    pub head: String,
    pub title: Option<String>,
    pub metas: BTreeMap<String, String>,
    pub favicon: Option<String>,
}

/// Parse the `<head>` only: stop at `</head>` or 200 KB, whichever comes first.
pub fn parse_head(body: &str, limit: usize) -> ParsedHead {
    let empty = ParsedHead {
        head: String::new(),
        title: None,
        metas: BTreeMap::new(),
        favicon: None,
    };
    if body.is_empty() {
        return empty;
    }

    // `body.slice(0, limit)` — byte cap; a multi-byte character straddling the cap is dropped
    // whole rather than split.
    let mut end = body.len().min(limit);
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    let mut text = &body[..end];
    if let Some(head_close) = find_ci(text, "</head", 0) {
        text = &text[..head_close];
    }

    let mut metas: BTreeMap<String, String> = BTreeMap::new();
    for (start, end) in scan_tags(text, "meta") {
        let attrs = parse_attrs(&text[start..end]);
        let Some(key) = attr(&attrs, "property")
            .filter(|key| !key.is_empty())
            .or_else(|| attr(&attrs, "name").filter(|key| !key.is_empty()))
            .or_else(|| attr(&attrs, "itemprop").filter(|key| !key.is_empty()))
        else {
            continue;
        };
        let Some(content) = attr(&attrs, "content") else {
            continue;
        };
        let name = key.to_ascii_lowercase();
        metas.entry(name).or_insert_with(|| content.to_owned());
    }

    let title = find_ci(text, "<title", 0).and_then(|start| {
        let open_end = tag_end(text, start)?;
        let close = find_ci(text, "</title", open_end)?;
        let inner = &text[open_end..close];
        let decoded = collapse_whitespace(&decode_entities(inner));
        if decoded.is_empty() {
            None
        } else {
            Some(decoded)
        }
    });

    let mut favicon = None;
    for (start, end) in scan_tags(text, "link") {
        let attrs = parse_attrs(&text[start..end]);
        let rel = attr(&attrs, "rel").unwrap_or("").to_ascii_lowercase();
        if attr(&attrs, "href").is_none() {
            continue;
        }
        if rel.split_whitespace().any(|part| part == "icon") {
            favicon = attr(&attrs, "href").map(str::to_owned);
            break;
        }
    }

    ParsedHead {
        head: text.to_owned(),
        title,
        metas,
        favicon,
    }
}

fn collapse_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_space = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !in_space {
                out.push(' ');
                in_space = true;
            }
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    out.trim().to_owned()
}

fn clean(value: &str) -> Option<String> {
    let text = collapse_whitespace(value);
    if text.is_empty() { None } else { Some(text) }
}

// --- the WhatsApp-style card -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    pub title: Option<String>,
    pub description: Option<String>,
    pub image: Option<String>,
    pub site_name: Option<String>,
    pub has_image: bool,
    pub image_is_absolute: bool,
    pub favicon: Option<String>,
    pub image_declared: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_probe: Option<ImageProbe>,
}

fn is_http_url(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// `buildPreview(parsed, finalUrl)`.
pub fn build_preview(parsed: &ParsedHead, final_url: Option<&str>) -> Preview {
    let pick = |name: &str| {
        parsed
            .metas
            .get(name)
            .filter(|value| !value.is_empty())
            .cloned()
    };
    let raw_title = pick("og:title").or_else(|| pick("twitter:title"));
    let raw_description = pick("og:description")
        .or_else(|| pick("twitter:description"))
        .or_else(|| pick("description"));
    let raw_image = pick("og:image")
        .or_else(|| pick("og:image:url"))
        .or_else(|| pick("twitter:image"));

    let image = raw_image
        .as_deref()
        .and_then(|raw| resolve_url(raw, final_url));
    let image_is_absolute = raw_image.as_deref().map(is_http_url).unwrap_or(false);
    let usable_image = image.as_deref().map(is_http_url).unwrap_or(false);
    let site_name = pick("og:site_name").or_else(|| final_url.map(host_of));

    Preview {
        title: raw_title
            .as_deref()
            .and_then(clean)
            .or_else(|| parsed.title.as_deref().and_then(clean)),
        description: raw_description.as_deref().and_then(clean),
        image: if usable_image { image } else { None },
        site_name: site_name.as_deref().and_then(clean),
        has_image: usable_image,
        image_is_absolute,
        favicon: parsed
            .favicon
            .as_deref()
            .and_then(|favicon| resolve_url(favicon, final_url)),
        image_declared: raw_image
            .as_deref()
            .map(|raw| !raw.trim().is_empty())
            .unwrap_or(false),
        image_probe: None,
    }
}

// --- declared og:image probe -------------------------------------------------------------------

fn format_bytes(bytes: f64) -> String {
    if !bytes.is_finite() {
        return "unknown size".to_owned();
    }
    if bytes >= 1024.0 * 1024.0 {
        return format!("{:.1} MB", js_round_to_fixed(bytes / (1024.0 * 1024.0), 1));
    }
    if bytes >= 1024.0 {
        return format!("{} KB", (bytes / 1024.0).round() as i64);
    }
    format!("{} bytes", bytes as i64)
}

/// JS `Number.prototype.toFixed(1)` on the values this module sees (positive, small): round half
/// away from zero on the decimal representation, not Rust's round-half-to-even.
fn js_round_to_fixed(value: f64, digits: i32) -> f64 {
    let factor = 10f64.powi(digits);
    let scaled = value * factor;
    let rounded = if scaled >= 0.0 {
        (scaled + 0.5).floor()
    } else {
        (scaled - 0.5).ceil()
    };
    rounded / factor
}

fn content_length_of(headers: &Headers) -> Option<u64> {
    let raw = header_value(headers, "content-length")?;
    let text = raw.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn content_type_of(headers: &Headers) -> Option<String> {
    let raw = header_value(headers, "content-type")?;
    let kind = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if kind.is_empty() { None } else { Some(kind) }
}

/// The result of one `probePreviewImage()` call (`checked`, status, type …).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageProbe {
    pub checked: bool,
    pub status: Option<u16>,
    #[serde(rename = "type")]
    pub content_type: Option<String>,
    pub bytes: Option<u64>,
    pub bytes_at_least: Option<u64>,
    pub truncated: bool,
    pub problem: Option<String>,
    pub reason: String,
}

fn probe_not_checked(reason: impl Into<String>) -> ImageProbe {
    ImageProbe {
        checked: false,
        status: None,
        content_type: None,
        bytes: None,
        bytes_at_least: None,
        truncated: false,
        problem: None,
        reason: reason.into(),
    }
}

fn probe_error_reason(err: &NetGuardError) -> String {
    match err.code_str() {
        "timeout" => "the image address did not answer within the time allowed".to_owned(),
        "private_address" | "private_host" | "ip_literal" | "bad_port" | "bad_scheme"
        | "bad_input" => format!(
            "the image address is not one this tool will fetch ({})",
            if err.message.is_empty() {
                err.code_str()
            } else {
                &err.message
            }
        ),
        "refused" => "the server refused the connection for the image".to_owned(),
        "dns_nxdomain" => "the image address does not resolve".to_owned(),
        "tls_invalid" | "tls_expired" => {
            "the certificate on the image address could not be verified".to_owned()
        }
        _ => format!(
            "the image address could not be fetched ({})",
            if err.message.is_empty() {
                "unknown error"
            } else {
                &err.message
            }
        ),
    }
}

fn needs_get_fallback(status: u16, headers: &Headers) -> bool {
    if status == 405 || status == 501 {
        return true; // HEAD not implemented: ask once as GET
    }
    if !(200..300).contains(&status) {
        return false; // a 4xx/5xx answer is already an answer
    }
    content_type_of(headers).is_none() && content_length_of(headers).is_none()
}

fn classify_image_response(response: &HttpResponse, used_get: bool) -> ImageProbe {
    let status = response.status;
    let headers = &response.headers;
    let content_type = content_type_of(headers);
    let bytes = content_length_of(headers);
    let truncated = response.truncated;
    // Only a truncated GET proves a lower bound.
    let bytes_at_least = if truncated && used_get {
        Some(IMAGE_GET_BYTES as u64)
    } else {
        None
    };
    let base = |problem: Option<&str>, reason: String, checked: bool| ImageProbe {
        checked,
        status: Some(status),
        content_type: content_type.clone(),
        bytes,
        bytes_at_least,
        truncated,
        problem: problem.map(str::to_owned),
        reason,
    };

    if status == 0 {
        return base(
            Some("unreachable"),
            "the image address did not answer".to_owned(),
            true,
        );
    }
    if (300..400).contains(&status) {
        return ImageProbe {
            checked: false,
            ..base(
                None,
                format!(
                    "the image address answers {status} and this probe does not follow redirects on the image"
                ),
                true,
            )
        };
    }
    if status >= 400 {
        return base(
            Some("unreachable"),
            format!("the image address answered {status}"),
            true,
        );
    }
    if let Some(kind) = content_type.as_deref()
        && !kind.starts_with("image/")
    {
        return base(
            Some("not_an_image"),
            format!("the image address answered {status} with {kind}, not an image"),
            true,
        );
    }
    let size = bytes.or(bytes_at_least);
    if let Some(size) = size
        && size > IMAGE_SIZE_LIMIT
    {
        return base(
            Some("too_large"),
            format!(
                "the image is {}, over the {} WhatsApp keeps",
                format_bytes(size as f64),
                format_bytes(IMAGE_SIZE_LIMIT as f64)
            ),
            true,
        );
    }
    if content_type.as_deref() == Some("image/webp") {
        return base(
            Some("type_weak"),
            "the image is a WebP file, which WhatsApp and older previewers do not always render"
                .to_owned(),
            true,
        );
    }
    let described = match content_type.as_deref() {
        Some(kind) => format!("the image answered {status} as {kind}"),
        None => format!("the image answered {status}"),
    };
    match size {
        None => base(
            None,
            format!("{described} but did not report its size"),
            true,
        ),
        Some(size) => base(
            None,
            format!("{described}, {}", format_bytes(size as f64)),
            true,
        ),
    }
}

const IMAGE_ACCEPT: &str = "image/*,*/*;q=0.5";

/// Fetch the declared `og:image` once (HEAD, 1 KB GET only when HEAD is refused) and say what came
/// back. Never fails the check: a blocked or slow image is `checked: false` with a reason.
pub async fn probe_preview_image<C: Connector + ?Sized>(
    image_url: &str,
    connector: &C,
) -> ImageProbe {
    if !is_http_url(image_url) {
        return probe_not_checked("there is no absolute http(s) image address to fetch");
    }
    if let Some(guarded) = connector.guard_hop(image_url) {
        return probe_not_checked(format!(
            "the image address is not one this tool will fetch ({})",
            guarded.message
        ));
    }

    let deadline = Instant::now() + Duration::from_millis(IMAGE_PROBE_MS);
    let head = RequestSpec {
        method: "HEAD",
        accept: Some(IMAGE_ACCEPT),
        accept_encoding: None,
        user_agent: None,
        timeout_ms: Some(IMAGE_PROBE_MS),
        max_bytes: Some(IMAGE_GET_BYTES),
    };
    let mut response = match connector.request_once(image_url, &head).await {
        Ok(response) => response,
        // A refused or timed-out HEAD is not worth a second attempt at the visitor's expense.
        Err(err) => return probe_not_checked(probe_error_reason(&err)),
    };

    let mut used_get = false;
    if needs_get_fallback(response.status, &response.headers) {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if remaining < 250 {
            return probe_not_checked(
                "the image address did not report its type or size, and there was no time left to ask again",
            );
        }
        used_get = true;
        let get = RequestSpec {
            method: "GET",
            accept: Some(IMAGE_ACCEPT),
            accept_encoding: None,
            user_agent: None,
            timeout_ms: Some(remaining),
            max_bytes: Some(IMAGE_GET_BYTES),
        };
        response = match connector.request_once(image_url, &get).await {
            Ok(response) => response,
            Err(err) => return probe_not_checked(probe_error_reason(&err)),
        };
    }

    classify_image_response(&response, used_get)
}

/// One plain line for the evidence table.
pub fn describe_image_probe(probe: &ImageProbe) -> String {
    if !probe.checked {
        return format!("not checked — {}", probe.reason);
    }
    let size = match probe.bytes {
        Some(bytes) => format_bytes(bytes as f64),
        None => match probe.bytes_at_least {
            Some(bytes) => format!("at least {}", format_bytes(bytes as f64)),
            None => "size not reported".to_owned(),
        },
    };
    let verdict = match probe.problem.as_deref() {
        Some("too_large") => Some(format!(
            "over the {} WhatsApp limit",
            format_bytes(IMAGE_SIZE_LIMIT as f64)
        )),
        Some("not_an_image") => Some("not an image".to_owned()),
        Some("type_weak") => Some("WebP, which not every previewer renders".to_owned()),
        Some("unreachable") => Some("the image does not load".to_owned()),
        _ => None,
    };
    let kind = probe.content_type.as_deref().unwrap_or("type not reported");
    match verdict {
        Some(verdict) => format!("{} {kind}, {size} — {verdict}", probe.status.unwrap_or(0)),
        None => format!("{} {kind}, {size}", probe.status.unwrap_or(0)),
    }
}

/// Findings for the probe result. Warn at most: an unhelpful image never fails the page.
fn image_probe_findings(probe: &ImageProbe) -> Vec<Finding> {
    if !probe.checked {
        return vec![Finding::new(
            Level::Info,
            "og_image_not_checked",
            format!(
                "The og:image was not fetched: {}. Nothing was judged about it.",
                probe.reason
            ),
        )];
    }
    match probe.problem.as_deref() {
        Some("unreachable") => vec![Finding::new(
            Level::Warn,
            "og_image_unreachable",
            format!(
                "The og:image address answered {}, so WhatsApp, Telegram and Facebook draw the card without a picture.",
                probe.status.unwrap_or(0)
            ),
        )
        .with_fix(
            "Point og:image at a file that returns 200, or remove the tag so the missing image is visible in the HTML.",
        )],
        Some("too_large") => {
            let size = probe.bytes.or(probe.bytes_at_least).unwrap_or(0);
            vec![Finding::new(
                Level::Warn,
                "og_image_too_large",
                format!(
                    "The og:image is {} — WhatsApp drops preview images over 300 KB, so the card appears without a picture.",
                    format_bytes(size as f64)
                ),
            )
            .with_fix("Resize the card to 1200x630 and compress it under 300 KB.")]
        }
        Some("not_an_image") => vec![Finding::new(
            Level::Warn,
            "og_image_not_an_image",
            format!(
                "The og:image address returns {} instead of an image, so previewers draw a blank or wrong card.",
                probe.content_type.as_deref().unwrap_or("")
            ),
        )
        .with_fix("Point og:image at a PNG or JPEG file, not at a page.")],
        Some("type_weak") => vec![Finding::new(
            Level::Info,
            "og_image_type_weak",
            "The og:image is a WebP file. WhatsApp and some older previewers do not render WebP, so the card may appear without a picture — a PNG or JPEG is safer.",
        )
        .with_fix("Export the card as PNG or JPEG for the og:image tag.")],
        _ => Vec::new(),
    }
}

// --- header audit ------------------------------------------------------------------------------

fn hsts_max_age(hsts: &str) -> Option<u64> {
    // /(?:^|;)\s*max-age\s*=\s*"?(\d+)"?/i — leftmost match wins.
    let bytes = hsts.as_bytes();
    let mut start = 0usize;
    while let Some(index) = find_ci(hsts, "max-age", start) {
        let mut cursor = index + "max-age".len();
        let prefix_ok = {
            let mut back = index;
            while back > 0 && bytes[back - 1].is_ascii_whitespace() {
                back -= 1;
            }
            back == 0 || bytes[back - 1] == b';'
        };
        if prefix_ok {
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b'=') {
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if bytes.get(cursor) == Some(&b'"') {
                    cursor += 1;
                }
                let digit_start = cursor;
                while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
                    cursor += 1;
                }
                if cursor > digit_start
                    && let Ok(age) = hsts[digit_start..cursor].parse::<u64>()
                {
                    return Some(age);
                }
            }
        }
        start = index + 1;
    }
    None
}

fn has_version_banner(server: &str) -> bool {
    let bytes = server.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        if !byte.is_ascii_digit() {
            continue;
        }
        let mut cursor = index;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        if cursor < bytes.len() && bytes[cursor] == b'.' {
            let mut after = cursor + 1;
            let digits_start = after;
            while after < bytes.len() && bytes[after].is_ascii_digit() {
                after += 1;
            }
            if after > digits_start {
                return true;
            }
        }
    }
    false
}

/// Header audit. Returns findings only — the caller decides the state.
/// `url` is the FINAL url: HSTS is only meaningful on an https page.
pub fn audit_headers(headers: &Headers, url: Option<&str>) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let is_https = url.and_then(scheme_of).as_deref() == Some("https");

    // --- HSTS -------------------------------------------------------------------------------
    let hsts = header_value(headers, "strict-transport-security").filter(|value| !value.is_empty());
    if is_https {
        match hsts.as_deref() {
            None => findings.push(
                Finding::new(
                    Level::Warn,
                    "hsts_missing",
                    "HTTPS works but browsers are not told to always use it — add a Strict-Transport-Security header.",
                )
                .with_fix("Strict-Transport-Security: max-age=31536000; includeSubDomains"),
            ),
            Some(hsts) => match hsts_max_age(hsts) {
                None => findings.push(
                    Finding::new(
                        Level::Fail,
                        "hsts_no_max_age",
                        "The Strict-Transport-Security header has no max-age value, so browsers ignore it entirely.",
                    )
                    .with_fix("Strict-Transport-Security: max-age=31536000; includeSubDomains"),
                ),
                Some(age) if age < HSTS_MIN_AGE => findings.push(
                    Finding::new(
                        Level::Fail,
                        "hsts_max_age_short",
                        format!(
                            "The Strict-Transport-Security max-age is {age} seconds — below the 180-day minimum of {HSTS_MIN_AGE}, so browsers will not enforce it."
                        ),
                    )
                    .with_fix("Strict-Transport-Security: max-age=31536000; includeSubDomains"),
                ),
                Some(_) => {}
            },
        }
    }

    // --- optional hardening -----------------------------------------------------------------
    let csp = header_value(headers, "content-security-policy").filter(|value| !value.is_empty());
    if csp.is_none() {
        findings.push(
            Finding::new(
                Level::Info,
                "csp_missing",
                "Content-Security-Policy is not set — optional hardening not present.",
            )
            .with_fix(
                "Start with default-src 'self' and widen only where a third-party script is genuinely needed.",
            ),
        );
    }
    if header_value(headers, "x-content-type-options")
        .filter(|value| !value.is_empty())
        .is_none()
    {
        findings.push(
            Finding::new(
                Level::Info,
                "x_content_type_options_missing",
                "X-Content-Type-Options is not set — optional hardening not present.",
            )
            .with_fix("X-Content-Type-Options: nosniff"),
        );
    }
    let has_frame_options = header_value(headers, "x-frame-options")
        .filter(|value| !value.is_empty())
        .is_some()
        || csp
            .as_deref()
            .map(|csp| find_ci(csp, "frame-ancestors", 0).is_some())
            .unwrap_or(false);
    if !has_frame_options {
        findings.push(
            Finding::new(
                Level::Info,
                "frame_ancestors_missing",
                "X-Frame-Options / frame-ancestors is not set — optional hardening not present.",
            )
            .with_fix("X-Frame-Options: DENY (or Content-Security-Policy: frame-ancestors 'none')"),
        );
    }
    if header_value(headers, "referrer-policy")
        .filter(|value| !value.is_empty())
        .is_none()
    {
        findings.push(
            Finding::new(
                Level::Info,
                "referrer_policy_missing",
                "Referrer-Policy is not set — optional hardening not present.",
            )
            .with_fix("Referrer-Policy: strict-origin-when-cross-origin"),
        );
    }
    if header_value(headers, "permissions-policy")
        .filter(|value| !value.is_empty())
        .is_none()
    {
        findings.push(
            Finding::new(
                Level::Info,
                "permissions_policy_missing",
                "Permissions-Policy is not set — optional hardening not present.",
            )
            .with_fix("Permissions-Policy: camera=(), microphone=(), geolocation=()"),
        );
    }

    // --- version banners --------------------------------------------------------------------
    if let Some(powered_by) =
        header_value(headers, "x-powered-by").filter(|value| !value.is_empty())
    {
        findings.push(
            Finding::new(
                Level::Info,
                "x_powered_by",
                format!(
                    "The x-powered-by header advertises {powered_by}. Version banners help an attacker pick an exploit — remove it."
                ),
            )
            .with_fix("Turn off expose_php / the framework banner in the server config."),
        );
    }
    if let Some(server) = header_value(headers, "server").filter(|value| !value.is_empty())
        && has_version_banner(&server)
    {
        findings.push(
            Finding::new(
                Level::Info,
                "server_version_banner",
                format!(
                    "The Server header reports the exact version ({server}). That tells an attacker which exploit to try — trim it to the product name."
                ),
            )
            .with_fix("server_tokens off (nginx) / ServerTokens Prod (Apache) / remove the header at the CDN."),
        );
    }

    findings
}

fn protection_of(headers: &Headers) -> String {
    let server = header_value(headers, "server").unwrap_or_default();
    let lower = server.to_ascii_lowercase();
    if EDGE_SERVERS.iter().any(|name| lower.contains(name)) {
        return server
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("")
            .to_owned();
    }
    for name in EDGE_HEADERS {
        if header_value(headers, name).is_some() {
            return format!("edge header {name}");
        }
    }
    "not identified".to_owned()
}

#[derive(Debug, Clone)]
pub struct BlockVerdict {
    pub blocked: bool,
    pub status: u16,
    pub reason: Option<String>,
    pub protection: Option<String>,
}

/// A 401/403/429/503, or a challenge page, means we were not allowed to look — not that the site
/// is broken.
pub fn detect_block(
    hops: &[Hop],
    final_response: Option<&HttpResponse>,
    headers: &Headers,
    body: &str,
) -> BlockVerdict {
    let status = match final_response {
        Some(response) => response.status,
        None => hops.last().map(|hop| hop.status).unwrap_or(0),
    };
    let scanned: String = {
        let mut end = body.len().min(HEAD_SCAN_LIMIT);
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        body[..end].to_ascii_lowercase()
    };

    if let Some(marker) = CHALLENGE_MARKERS
        .iter()
        .find(|needle| scanned.contains(*needle))
    {
        return BlockVerdict {
            blocked: true,
            status,
            reason: Some(format!("challenge page ({marker})")),
            protection: Some(protection_of(headers)),
        };
    }
    if BLOCK_STATUSES.contains(&status) {
        return BlockVerdict {
            blocked: true,
            status,
            reason: Some(format!("answered {status}")),
            protection: Some(protection_of(headers)),
        };
    }
    BlockVerdict {
        blocked: false,
        status,
        reason: None,
        protection: None,
    }
}

// --- the pure analyser -------------------------------------------------------------------------

/// What `analyseHttp()` returns; `preview` and `redirects` are carried for the server (W5) even
/// though the wire contract compared against the oracle is `{state, summary, evidence, findings}`.
#[derive(Debug, Clone)]
pub struct HttpAnalysis {
    pub state: State,
    pub summary: String,
    pub findings: Vec<Finding>,
    pub evidence: Vec<Evidence>,
    pub preview: Option<Preview>,
    pub redirects: Redirects,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Redirects {
    pub count: usize,
    pub final_url: Option<String>,
    pub hops: Vec<RedirectHop>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedirectHop {
    pub url: String,
    pub status: u16,
    pub location: Option<String>,
}

fn summarise(state: State, findings: &[Finding], upgraded: bool) -> String {
    if state == State::Ok {
        return if upgraded {
            "The page loads over HTTPS after upgrading from http, and nothing needs fixing."
                .to_owned()
        } else {
            "The page loads over HTTPS and nothing needs fixing.".to_owned()
        };
    }
    let level = match state {
        State::Warn => Level::Warn,
        _ => Level::Fail,
    };
    if let Some(worst) = findings.iter().find(|finding| finding.level == level) {
        return worst.message.clone();
    }
    if state == State::Warn {
        "The page works but something should be tidied up.".to_owned()
    } else {
        "The page has a problem.".to_owned()
    }
}

/// `analyseHttp(result, {imageProbe})` — pure.
///
/// `final_response` is the oracle's `result.final` (`None` for a chain abandoned mid-redirect);
/// `body`/`truncated` are the top-level `result.body` / `result.truncated`.
pub fn analyse_http(
    hops: &[Hop],
    final_response: Option<&HttpResponse>,
    body: &str,
    truncated: bool,
    image_probe: Option<&ImageProbe>,
) -> HttpAnalysis {
    let empty_headers: Headers = BTreeMap::new();
    let headers: &Headers = match final_response {
        Some(response) => &response.headers,
        None => &empty_headers,
    };

    let last_hop = hops.last();
    let final_url: Option<String> = final_response
        .map(|response| response.url.clone())
        .filter(|url| !url.is_empty())
        .or_else(|| last_hop.map(|hop| hop.url.clone()));
    let final_status: u16 = match final_response {
        Some(response) => response.status,
        None => last_hop.map(|hop| hop.status).unwrap_or(0),
    };
    let ends_on_redirect = last_hop
        .map(|hop| (300..400).contains(&hop.status))
        .unwrap_or(false);
    let redirect_count = (hops.len() as isize - 1
        + if ends_on_redirect && final_response.is_none() {
            1
        } else {
            0
        })
    .max(0) as usize;

    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence: Vec<Evidence> = Vec::new();
    let redirect_hops: Vec<RedirectHop> = hops
        .iter()
        .map(|hop| RedirectHop {
            url: hop.url.clone(),
            status: hop.status,
            location: hop.location.clone(),
        })
        .collect();
    let redirects = Redirects {
        count: redirect_count,
        final_url: final_url.clone(),
        hops: redirect_hops,
    };

    if hops.is_empty() && final_response.is_none() {
        return HttpAnalysis {
            state: State::NotEvaluated,
            summary: "No response came back, so there is nothing to judge.".to_owned(),
            findings: Vec::new(),
            evidence: Vec::new(),
            preview: None,
            redirects,
        };
    }

    for (index, hop) in hops.iter().enumerate() {
        let location = hop
            .location
            .as_deref()
            .map(|location| format!(" → {location}"))
            .unwrap_or_default();
        evidence.push(Evidence::new(
            format!("hop {}", index + 1),
            format!("{} {}{}", hop.status, hop.url, location),
        ));
    }
    if let Some(final_url) = final_url.as_deref() {
        evidence.push(Evidence::new("final address", final_url));
    }
    evidence.push(Evidence::new(
        "requests",
        format!(
            "{} ({redirect_count} redirect{})",
            hops.len(),
            if redirect_count == 1 { "" } else { "s" }
        ),
    ));

    // --- blocked by a firewall? Stop before saying anything about the site -------------------
    let block = detect_block(hops, final_response, headers, body);
    if block.blocked {
        let status_text = if block.status == 0 {
            "unknown".to_owned()
        } else {
            block.status.to_string()
        };
        evidence.push(Evidence::new(
            "response",
            format!(
                "{status_text} — {}",
                block.reason.clone().unwrap_or_default()
            ),
        ));
        evidence.push(Evidence::new(
            "protection",
            block.protection.clone().unwrap_or_default(),
        ));
        return HttpAnalysis {
            state: State::NotEvaluated,
            summary: BLOCKED_MESSAGE.to_owned(),
            findings: Vec::new(),
            evidence,
            preview: None,
            redirects,
        };
    }

    // --- redirect chain ---------------------------------------------------------------------
    if redirect_count > MAX_REDIRECTS {
        findings.push(
            Finding::new(
                Level::Fail,
                "http_too_many_hops",
                format!(
                    "The page took {redirect_count} redirects before it loaded ({} requests). Anything past {MAX_REDIRECTS} makes the site feel slow and wastes crawl budget.",
                    hops.len()
                ),
            )
            .with_fix("Point the advertised address straight at the final page."),
        );
    }

    let mut visited: HashSet<String> = HashSet::new();
    let mut loop_at: Option<usize> = None;
    for (index, hop) in hops.iter().enumerate() {
        let key = normalise_url(&hop.url);
        if visited.contains(&key) && loop_at.is_none() {
            loop_at = Some(index);
        }
        visited.insert(key);
        if loop_at.is_none()
            && let Some(location) = hop.location.as_deref()
        {
            let next = resolve_url(location, Some(&hop.url)).unwrap_or_else(|| location.to_owned());
            if visited.contains(&normalise_url(&next)) {
                loop_at = Some(index);
            }
        }
    }
    if let Some(index) = loop_at {
        findings.push(
            Finding::new(
                Level::Fail,
                "http_redirect_loop",
                format!(
                    "The redirect chain loops back on itself at {} — visitors get \"too many redirects\" instead of the page.",
                    hops[index].url
                ),
            )
            .with_fix("Remove the redirect that points back at an address already in the chain."),
        );
    }

    // Walk every URL the chain touches, including the target of each Location header.
    let mut walked: Vec<String> = Vec::new();
    for hop in hops {
        walked.push(hop.url.clone());
        if let Some(location) = hop.location.as_deref() {
            walked
                .push(resolve_url(location, Some(&hop.url)).unwrap_or_else(|| location.to_owned()));
        }
    }
    let mut saw_https = false;
    let mut downgrade_at: Option<usize> = None;
    for (index, url) in walked.iter().enumerate() {
        match scheme_of(url).as_deref() {
            Some("https") => saw_https = true,
            Some("http") if saw_https && downgrade_at.is_none() => downgrade_at = Some(index),
            _ => {}
        }
    }
    if let Some(index) = downgrade_at {
        findings.push(
            Finding::new(
                Level::Fail,
                "http_downgrade",
                format!(
                    "The chain goes back to plain http at {} — everything after that point travels unencrypted and can be read on the network.",
                    walked[index]
                ),
            )
            .with_fix("Make the https address the last hop; never redirect an https URL back to http."),
        );
    }

    let first_scheme = scheme_of(
        hops.first()
            .map(|hop| hop.url.as_str())
            .or(final_url.as_deref())
            .unwrap_or(""),
    );
    let final_scheme = final_url.as_deref().and_then(scheme_of);
    let upgraded =
        first_scheme.as_deref() == Some("http") && final_scheme.as_deref() == Some("https");
    if upgraded {
        findings.push(Finding::new(
            Level::Ok,
            "http_upgraded",
            "The plain http address redirects to https — that is the correct setup.",
        ));
    }
    if !saw_https && final_scheme.as_deref() == Some("http") {
        findings.push(
            Finding::new(
                Level::Fail,
                "http_no_https",
                "The page is served over plain http and never redirects to https — anything a visitor types or reads can be seen and changed on the network.",
            )
            .with_fix("Install a certificate and redirect every http request to https."),
        );
    }

    // --- final response ---------------------------------------------------------------------
    if final_response.is_some() && final_status >= 400 {
        findings.push(
            Finding::new(
                Level::Fail,
                "http_final_status",
                format!(
                    "The final page answered {final_status}, so a visitor would see an error page instead of the site."
                ),
            )
            .with_fix("Fix the error the server reports, or point the redirect at a page that exists."),
        );
    }

    // --- headers and preview, only when a real response came back ---------------------------
    let mut preview: Option<Preview> = None;
    if final_response.is_some() {
        findings.extend(audit_headers(headers, final_url.as_deref()));

        let parsed = parse_head(body, HEAD_SCAN_LIMIT);
        let mut built = build_preview(&parsed, final_url.as_deref());

        if !built.has_image {
            let message = if built.image_declared {
                "The og:image address is not a usable web link, so a shared link shows a blank card in WhatsApp, Telegram and Facebook."
            } else {
                "There is no og:image, so a link to this page shows a blank card in WhatsApp, Telegram and Facebook."
            };
            findings.push(
                Finding::new(Level::Warn, "og_image_missing", message)
                    .with_fix("Add <meta property=\"og:image\" content=\"https://…/card.png\"> — 1200×630 works everywhere."),
            );
        } else if !built.image_is_absolute {
            findings.push(
                Finding::new(
                    Level::Info,
                    "og_image_relative",
                    "og:image is a relative path; some apps ignore it. Use the full https:// address.",
                )
                .with_fix("Make og:image an absolute https URL."),
            );
        }

        // Only ever present when the check actually fetched the image; the pure analyser stays
        // pure, so a unit test that calls it directly sees exactly the old report.
        if built.has_image
            && let Some(probe) = image_probe
        {
            built.image_probe = Some(probe.clone());
            findings.extend(image_probe_findings(probe));
            evidence.push(Evidence::new("og:image check", describe_image_probe(probe)));
        }

        if let Some(title) = built.title.as_deref() {
            evidence.push(Evidence::new("preview title", title));
        }
        if let Some(image) = built.image.as_deref() {
            evidence.push(Evidence::new("preview image", image));
        }
        evidence.push(Evidence::new(
            "favicon",
            built
                .favicon
                .clone()
                .unwrap_or_else(|| "none declared".to_owned()),
        ));
        if truncated {
            evidence.push(Evidence::new("body", "truncated at the size cap"));
        }
        preview = Some(built);
    }

    let state = State::worst_of(&findings);
    HttpAnalysis {
        state,
        summary: summarise(state, &findings, upgraded),
        findings,
        evidence,
        preview,
        redirects,
    }
}

/// `analyseHttpWithImageProbe(result, {host, imageProbe})` — the pure core: the probe is fetched by
/// [`check_http`] and handed in on the second pass.
pub fn analyse_http_with_image_probe(
    hops: &[Hop],
    final_response: Option<&HttpResponse>,
    body: &str,
    truncated: bool,
    image_probe: Option<&ImageProbe>,
) -> HttpAnalysis {
    analyse_http(hops, final_response, body, truncated, image_probe)
}

/// `describeFetchError(err)` — the one sentence for a page that could not be fetched at all.
pub fn describe_fetch_error(err: &NetGuardError) -> String {
    match err.code_str() {
        "timeout" => "The site did not answer in time. Nothing was judged about it.".to_owned(),
        "refused" => "The server refused the connection, so the page could not be checked.".to_owned(),
        "dns_nxdomain" => "That domain did not resolve, so there is no page to check.".to_owned(),
        "tls_invalid" | "tls_expired" => {
            "The certificate could not be verified, so the page could not be loaded and nothing was judged about it."
                .to_owned()
        }
        "too_many_redirects" => {
            "The site redirects in a loop and never reaches a page.".to_owned()
        }
        "private_address" | "private_host" => {
            "That address points into a private network and was not contacted.".to_owned()
        }
        "ip_literal" | "bad_input" | "bad_port" | "bad_scheme" => {
            if err.message.is_empty() {
                "That address could not be checked.".to_owned()
            } else {
                err.message.clone()
            }
        }
        _ => {
            if err.message.is_empty() {
                "The page could not be loaded.".to_owned()
            } else {
                format!("The page could not be loaded: {}", err.message)
            }
        }
    }
}

// --- check -------------------------------------------------------------------------------------

fn output(analysis: HttpAnalysis) -> CheckOutput {
    CheckOutput {
        state: analysis.state,
        summary: analysis.summary,
        evidence: analysis.evidence,
        findings: analysis.findings,
    }
}

/// The two `http` fields the report page reads that are deliberately **not** part of the frozen
/// `CheckResult` wire contract: `preview` (the WhatsApp card) and `redirects` (the hop list).
/// Mirrors the oracle envelope: both keys are present on the success and `too_many_redirects`
/// branches, and absent on the catch-all failure branch (`None` + `skip_serializing_if`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpExtras {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<Preview>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirects: Option<Redirects>,
}

/// The check entry point: one redirect-following fetch, one guarded HEAD at the declared og:image,
/// then the pure analyser. Returns the contract `CheckOutput` plus the page-only [`HttpExtras`].
pub async fn check_http_with_extras<C: Connector + ?Sized>(
    input: &str,
    connector: &C,
) -> (CheckOutput, HttpExtras) {
    match connector
        .fetch_following(input, &FollowSpec::default())
        .await
    {
        Ok(result) => {
            let first = analyse_http(
                &result.hops,
                Some(&result.response),
                result.body(),
                result.truncated(),
                None,
            );
            let wants_probe = first.state != State::NotEvaluated
                && first
                    .preview
                    .as_ref()
                    .map(|preview| preview.has_image)
                    .unwrap_or(false);
            let analysis = if !wants_probe {
                first
            } else {
                let image_url = first
                    .preview
                    .as_ref()
                    .and_then(|preview| preview.image.clone())
                    .expect("has_image implies an image url");
                let probe = probe_preview_image(&image_url, connector).await;
                analyse_http(
                    &result.hops,
                    Some(&result.response),
                    result.body(),
                    result.truncated(),
                    Some(&probe),
                )
            };
            let extras = HttpExtras {
                preview: analysis.preview.clone(),
                redirects: Some(analysis.redirects.clone()),
            };
            (output(analysis), extras)
        }
        Err(err) => {
            // A chain that ran past the redirect cap still has hops worth showing, and is a real
            // fault.
            if err.code_str() == "too_many_redirects" && !err.hops().is_empty() {
                let analysis = analyse_http(err.hops(), err.final_response(), "", false, None);
                let mut output = output(analysis.clone());
                output.state = State::Fail;
                let extras = HttpExtras {
                    preview: None,
                    redirects: Some(analysis.redirects),
                };
                return (output, extras);
            }
            (
                CheckOutput {
                    state: State::NotEvaluated,
                    summary: describe_fetch_error(&err),
                    evidence: vec![Evidence::new("address", input)],
                    findings: Vec::new(),
                },
                HttpExtras::default(),
            )
        }
    }
}

/// The check entry point used by the golden replays: [`check_http_with_extras`] minus the page-only
/// extras.
pub async fn check_http<C: Connector + ?Sized>(input: &str, connector: &C) -> CheckOutput {
    check_http_with_extras(input, connector).await.0
}
