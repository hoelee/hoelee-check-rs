//! The pinned HTTP client — Node `requestOnce` and `fetchFollowing`.
//!
//! Every hop is dialled at the exact address `resolvePublic()` validated; TLS is chosen by port
//! (443 → TLS, everything else → plain HTTP), exactly like the oracle's
//! `const transport = port === 443 ? https : http`.

use std::collections::BTreeMap;
use std::io::Read;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use check_core::ports::{HttpError, HttpResponse, PeerCertificate};
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::connect::{Budget, map_io_error};
use crate::error::NetGuardError;
use crate::guard::{ParsedTarget, Policy, guard_hop_with, parse_target_with};
use crate::resolve::{DNS_TIMEOUT_MS, Lookup, PinnedAddress, SystemLookup, resolve_public_with};
use crate::tls::{peer_certificate, strict_config};

/// `DEFAULT_TIMEOUT_MS` in the oracle.
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
/// `DEFAULT_MAX_BYTES` in the oracle (2 MiB).
pub const DEFAULT_MAX_BYTES: usize = 2 * 1024 * 1024;
/// `MAX_REDIRECTS` in the oracle.
pub const MAX_REDIRECTS: usize = 5;
/// Response head limit for hyper (Neon ruling #8). The oracle's Node client has no such cap, so
/// this is a documented deviation: a head bigger than this fails as `request_failed`.
pub const MAX_HEADER_SIZE: usize = 16 * 1024;
/// `accept` default — a page-shaped request.
pub const DEFAULT_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
/// The one User-Agent this tool sends.
pub const DEFAULT_USER_AGENT: &str = "HoeleeCheck/1.0 (+https://www.hoelee.com/check/about/)";

/// Options for [`request_once`] (Node: the `requestOnce(rawUrl, {…})` bag).
#[derive(Clone, Copy)]
pub struct RequestOptions<'a> {
    pub method: &'a str,
    pub accept: &'a str,
    pub accept_encoding: &'a str,
    pub user_agent: &'a str,
    pub timeout_ms: u64,
    pub max_bytes: usize,
    pub lookup: Option<&'a dyn Lookup>,
}

impl Default for RequestOptions<'_> {
    fn default() -> Self {
        Self {
            method: "GET",
            accept: DEFAULT_ACCEPT,
            accept_encoding: "identity",
            user_agent: DEFAULT_USER_AGENT,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_bytes: DEFAULT_MAX_BYTES,
            lookup: None,
        }
    }
}

/// One hop of a redirect chain (`fetchFollowing`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub url: String,
    pub status: u16,
    pub location: Option<String>,
    /// How long this hop took, in milliseconds — the oracle's `res.timing.totalMs`, not time since
    /// the first hop started.
    pub total_ms: u64,
}

/// What [`fetch_following`] returns: the final response and every hop walked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchResult {
    pub response: HttpResponse,
    pub hops: Vec<Hop>,
}

impl FetchResult {
    pub fn body(&self) -> &str {
        &self.response.body
    }

    pub fn headers(&self) -> &BTreeMap<String, Vec<String>> {
        &self.response.headers
    }

    pub fn truncated(&self) -> bool {
        self.response.truncated
    }
}

/// Options for [`fetch_following`]. `user_agent` is `Option` because the oracle's
/// `fetchFollowing` passes it straight through to `requestOnce` (which then falls back to the
/// default).
#[derive(Clone, Copy)]
pub struct FollowOptions<'a> {
    pub lookup: Option<&'a dyn Lookup>,
    pub max_redirects: usize,
    pub timeout_ms: u64,
    pub max_bytes: usize,
    pub user_agent: Option<&'a str>,
}

impl Default for FollowOptions<'_> {
    fn default() -> Self {
        Self {
            lookup: None,
            max_redirects: MAX_REDIRECTS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_bytes: DEFAULT_MAX_BYTES,
            user_agent: None,
        }
    }
}

/// The socket under a request: plain TCP or TLS over TCP (chosen by port).
enum Transport {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Transport::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Transport::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Transport::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Transport::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Transport::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Transport::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Transport::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Transport::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

fn header_map(headers: &http::HeaderMap) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in headers.iter() {
        // HTTP/1.1 header octets are Latin-1; Node hands them to JS the same way (b → U+00b).
        let value: String = value.as_bytes().iter().map(|&byte| byte as char).collect();
        out.entry(name.as_str().to_ascii_lowercase())
            .or_default()
            .push(value);
    }
    out
}

fn map_hyper_error(err: &hyper::Error) -> NetGuardError {
    if err.is_timeout() {
        return NetGuardError::new(HttpError::Timeout, "The site did not answer in time.");
    }
    NetGuardError::new(HttpError::RequestFailed, err.to_string())
}

/// Node `decompress()` with the W2 guard: never decode more than `max_bytes * 4` bytes — a
/// decompression bomb fails as "not measured" (`decoded_bytes = None`) instead of eating memory.
fn decode_body(encoding: &str, raw: &[u8], limit: usize) -> Option<Vec<u8>> {
    let cap = limit.saturating_add(1);
    let mut out = Vec::new();
    let outcome = match encoding {
        "br" => {
            let mut reader = brotli::Decompressor::new(raw, 4096);
            (&mut reader).take(cap as u64).read_to_end(&mut out)
        }
        "gzip" | "x-gzip" => {
            let mut reader = flate2::read::MultiGzDecoder::new(raw);
            (&mut reader).take(cap as u64).read_to_end(&mut out)
        }
        _ => {
            let mut reader = flate2::read::ZlibDecoder::new(raw);
            (&mut reader).take(cap as u64).read_to_end(&mut out)
        }
    };
    match outcome {
        Ok(_) if out.len() < cap => Some(out),
        _ => None,
    }
}

/// One HTTP hop at the pinned address (Node `requestOnce`, after `parseTarget` + `resolvePublic`).
pub(crate) async fn request_pinned(
    pinned: &PinnedAddress,
    parsed: &ParsedTarget,
    opts: &RequestOptions<'_>,
    use_tls: bool,
    budget: &Budget,
) -> Result<HttpResponse, NetGuardError> {
    const TIMED_OUT: &str = "The site did not answer in time.";
    let started = Instant::now();
    let method = opts.method;
    let accept = opts.accept;
    let accept_encoding = opts.accept_encoding;
    let user_agent = opts.user_agent;
    let max_bytes = opts.max_bytes;

    let exchange = async {
        let stream = match budget
            .idle(TcpStream::connect(pinned.socket_addr()), TIMED_OUT)
            .await?
        {
            Ok(stream) => stream,
            Err(err) => return Err(map_io_error(&err)),
        };

        // The certificate is read off THIS socket, before hyper takes the stream (ADR: one
        // connection per check). The TLS handshake itself is strict WebPKI.
        let mut tls_info: Option<PeerCertificate> = None;
        let transport = if use_tls {
            let connector = TlsConnector::from(strict_config()?);
            let server_name = rustls_pki_types::ServerName::try_from(pinned.host().to_string())
                .map_err(|_| {
                    NetGuardError::new(
                        HttpError::BadInput,
                        "That does not look like a domain name.",
                    )
                })?;
            let tls_stream = match budget
                .idle(connector.connect(server_name, stream), TIMED_OUT)
                .await?
            {
                Ok(stream) => stream,
                Err(err) => return Err(map_io_error(&err)),
            };
            let connection = tls_stream.get_ref().1;
            let protocol = connection.protocol_version().map(|version| match version {
                rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
                rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
                other => format!("{other:?}"),
            });
            let chain_der: Vec<Vec<u8>> = connection
                .peer_certificates()
                .map(|certs| certs.iter().map(|cert| cert.to_vec()).collect())
                .unwrap_or_default();
            tls_info = peer_certificate(&chain_der, true, None, protocol);
            Transport::Tls(Box::new(tls_stream))
        } else {
            Transport::Plain(stream)
        };

        let io = TokioIo::new(transport);
        let (mut sender, connection) = match budget
            .idle(
                hyper::client::conn::http1::Builder::new()
                    .max_header_size(MAX_HEADER_SIZE)
                    .handshake(io),
                TIMED_OUT,
            )
            .await?
        {
            Ok(pair) => pair,
            Err(err) => return Err(map_hyper_error(&err)),
        };
        // Drive the connection; dropping the sender ends it.
        let connection_task = tokio::spawn(async move {
            let _ = connection.await;
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(parsed.path_and_query());
        let headers: [(&str, &str); 6] = [
            ("host", pinned.host()),
            ("user-agent", user_agent),
            ("accept", accept),
            ("accept-language", "en-MY,en;q=0.9"),
            ("accept-encoding", accept_encoding),
            ("connection", "close"),
        ];
        for (name, value) in headers {
            match http::HeaderValue::from_str(value) {
                Ok(value) => builder = builder.header(name, value),
                Err(_) => {
                    connection_task.abort();
                    return Err(NetGuardError::new(
                        HttpError::RequestFailed,
                        "Invalid character in header content",
                    ));
                }
            }
        }
        let request = match builder.body(Empty::<hyper::body::Bytes>::new()) {
            Ok(request) => request,
            Err(err) => {
                connection_task.abort();
                return Err(NetGuardError::new(
                    HttpError::RequestFailed,
                    err.to_string(),
                ));
            }
        };

        let response = match budget.idle(sender.send_request(request), TIMED_OUT).await? {
            Ok(response) => response,
            Err(err) => {
                connection_task.abort();
                return Err(map_hyper_error(&err));
            }
        };

        let status = response.status().as_u16();
        let headers = header_map(response.headers());
        let mut incoming = response.into_body();
        let mut chunks: Vec<u8> = Vec::new();
        let mut truncated = false;
        loop {
            match budget.idle(incoming.frame(), TIMED_OUT).await? {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        // Node counts the crossing chunk in `size` and does not keep it.
                        if chunks.len() + data.len() > max_bytes {
                            truncated = true;
                            break;
                        }
                        chunks.extend_from_slice(data);
                    }
                }
                Some(Err(err)) => {
                    connection_task.abort();
                    return Err(map_hyper_error(&err));
                }
                None => break,
            }
        }
        connection_task.abort();

        let raw = chunks;
        let encoding = headers
            .get("content-encoding")
            .map(|values| values.join(", "))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let mut body = String::from_utf8_lossy(&raw).into_owned();
        let mut decoded_bytes = if encoding.is_empty() || encoding == "identity" {
            Some(raw.len())
        } else {
            None
        };
        let decoded = if decoded_bytes.is_none() && !truncated {
            decode_body(&encoding, &raw, max_bytes.saturating_mul(4))
        } else {
            None
        };
        if let Some(decoded) = decoded {
            body = String::from_utf8_lossy(&decoded).into_owned();
            decoded_bytes = Some(decoded.len());
        }
        let content_encoding = if encoding.is_empty() {
            None
        } else {
            Some(encoding)
        };

        Ok(HttpResponse {
            status,
            headers,
            body,
            body_bytes: raw.len(),
            decoded_bytes,
            content_encoding,
            url: parsed.display_url().to_string(),
            address: pinned.ip().to_string(),
            family: pinned.family(),
            truncated,
            tls: tls_info,
            timing_ms: Some(started.elapsed().as_millis() as u64),
        })
    };

    budget.outer(exchange, "That took too long.").await?
}

/// Node `requestOnce(rawUrl, opts)`: one hop, pinned, no redirects.
pub async fn request_once(
    raw_url: &str,
    opts: &RequestOptions<'_>,
) -> Result<HttpResponse, NetGuardError> {
    request_once_with(raw_url, opts, &Policy::PRODUCTION).await
}

pub(crate) async fn request_once_with(
    raw_url: &str,
    opts: &RequestOptions<'_>,
    policy: &Policy,
) -> Result<HttpResponse, NetGuardError> {
    let parsed = parse_target_with(raw_url, 443, policy)?;
    let target = parsed.target();
    let system = SystemLookup;
    let lookup: &dyn Lookup = match opts.lookup {
        Some(lookup) => lookup,
        None => &system,
    };
    let resolved = resolve_public_with(
        target,
        lookup,
        Duration::from_millis(DNS_TIMEOUT_MS),
        policy,
    )
    .await?;
    let pinned = resolved.pin();
    let budget = Budget::new(opts.timeout_ms);
    let use_tls = policy.uses_tls(target.port());
    request_pinned(&pinned, &parsed, opts, use_tls, &budget).await
}

/// Node `fetchFollowing(rawInput, opts)`: follow 3xx hops by hand, re-validating every hop
/// through `parseTarget` + `guardHop` + `resolvePublic`.
pub async fn fetch_following(
    raw_input: &str,
    opts: &FollowOptions<'_>,
) -> Result<FetchResult, NetGuardError> {
    fetch_following_with(raw_input, opts, &Policy::PRODUCTION).await
}

pub(crate) async fn fetch_following_with(
    raw_input: &str,
    opts: &FollowOptions<'_>,
    policy: &Policy,
) -> Result<FetchResult, NetGuardError> {
    let initial = if has_explicit_scheme(raw_input) {
        raw_input.to_string()
    } else {
        format!("https://{raw_input}")
    };
    let mut current = initial;

    let mut hops: Vec<Hop> = Vec::new();
    let started = Instant::now();
    let deadline =
        started + Duration::from_millis(opts.timeout_ms * (opts.max_redirects as u64 + 1));
    let user_agent = opts.user_agent.unwrap_or(DEFAULT_USER_AGENT);

    let system = SystemLookup;
    let lookup: &dyn Lookup = match opts.lookup {
        Some(lookup) => lookup,
        None => &system,
    };

    for _ in 0..=opts.max_redirects {
        if Instant::now() > deadline {
            return Err(NetGuardError::new(
                HttpError::Timeout,
                "That took too long.",
            ));
        }
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        let hop_timeout = remaining.max(1000).min(opts.timeout_ms);

        let parsed = parse_target_with(&current, 443, policy)?;
        let target = parsed.target();
        let resolved = resolve_public_with(
            target,
            lookup,
            Duration::from_millis(DNS_TIMEOUT_MS),
            policy,
        )
        .await?;
        let pinned = resolved.pin();
        let budget = Budget::new(hop_timeout);
        let use_tls = policy.uses_tls(target.port());
        // fetchFollowing() always fetches GET / identity / page Accept, whatever the caller passed.
        let hop_opts = RequestOptions {
            method: "GET",
            accept: DEFAULT_ACCEPT,
            accept_encoding: "identity",
            user_agent,
            timeout_ms: hop_timeout,
            max_bytes: opts.max_bytes,
            lookup: opts.lookup,
        };
        let response = request_pinned(&pinned, &parsed, &hop_opts, use_tls, &budget).await?;

        let total_ms = response.timing_ms.unwrap_or_default();
        let location = response.header_joined("location");
        hops.push(Hop {
            url: response.url.clone(),
            status: response.status,
            location: location.clone(),
            total_ms,
        });

        // Any 3xx with a Location header is followed (the oracle's `status >= 300 && < 400`).
        let is_redirect = (300..400).contains(&response.status);
        let location = match (is_redirect, location) {
            (true, Some(location)) if !location.is_empty() => location,
            _ => {
                return Ok(FetchResult { response, hops });
            }
        };

        // A Location the URL parser cannot resolve is not an error: the 3xx is returned as the
        // final response (Neon ruling #7; ADR-003 records the deviation from the Node oracle,
        // where `new URL(...)` would throw a TypeError that is not a NetGuardError).
        let Some(next) = join_redirect(&response.url, &location) else {
            return Ok(FetchResult { response, hops });
        };
        if let Some(hop_error) = guard_hop_with(&next, policy) {
            return Err(hop_error.with_partial(hops, Some(response)));
        }
        current = next;
    }

    Err(NetGuardError::new(
        HttpError::TooManyRedirects,
        format!("More than {} redirects.", opts.max_redirects),
    )
    .with_partial(hops, None))
}

fn has_explicit_scheme(input: &str) -> bool {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b':' {
            return input[i..].starts_with("://");
        }
        if !(c.is_ascii_alphanumeric() || c == b'+' || c == b'.' || c == b'-') {
            return false;
        }
        i += 1;
    }
    false
}

/// `new URL(location, response.url).toString()`.
fn join_redirect(base: &str, location: &str) -> Option<String> {
    let base = url::Url::parse(base).ok()?;
    base.join(location).ok().map(|joined| joined.to_string())
}
