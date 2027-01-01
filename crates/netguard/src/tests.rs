//! netguard unit tests. Everything network-shaped runs against 127.0.0.1 fakes; the certificate
//! parsers are pinned against the recorded live fixtures (offline).

use std::collections::BTreeMap;
use std::future::Future;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::time::Duration;

use check_core::ports::{ChainCertificate, HttpError};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::error::LookupError;
use crate::guard::{
    Policy, Target, guard_hop, is_blocked_address, is_blocked_text, parse_target, parse_target_with,
};
use crate::http::{
    DEFAULT_ACCEPT, DEFAULT_USER_AGENT, FollowOptions, RequestOptions, fetch_following_with,
    request_once_with,
};
use crate::resolve::{Answer, Lookup, resolve_public, resolve_public_with};
use crate::tls::{InspectOptions, inspect_tls_with, peer_certificate, read_certificates};

fn loopback(port: u16, tls: bool) -> Policy {
    Policy::Loopback { port, tls }
}

struct FakeLookup {
    answers: Vec<Answer>,
    error: Option<LookupError>,
    delay_ms: u64,
}

impl FakeLookup {
    fn new(answers: &[&str]) -> Self {
        Self {
            answers: answers
                .iter()
                .map(|text| Answer::from_ip(text.parse().expect("test address")))
                .collect(),
            error: None,
            delay_ms: 0,
        }
    }

    fn failing(error: LookupError) -> Self {
        Self {
            answers: Vec::new(),
            error: Some(error),
            delay_ms: 0,
        }
    }

    fn slow(delay_ms: u64, answers: &[&str]) -> Self {
        let mut lookup = Self::new(answers);
        lookup.delay_ms = delay_ms;
        lookup
    }
}

impl Lookup for FakeLookup {
    fn lookup<'a>(
        &'a self,
        _host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Answer>, LookupError>> + Send + 'a>> {
        Box::pin(async move {
            if self.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
            }
            match &self.error {
                Some(error) => Err(error.clone()),
                None => Ok(self.answers.clone()),
            }
        })
    }
}

fn target(input: &str) -> Target {
    parse_target(input).expect("valid target").target().clone()
}

// --- address matrix -------------------------------------------------------------------------

#[test]
fn blocked_addresses_match_the_oracle_table() {
    let blocked = [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
        "64:ff9b::10.0.0.1",
        "2002::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::127.0.0.1",
    ];
    for text in blocked {
        let ip = text.parse().expect("test address");
        assert!(is_blocked_address(ip), "{text} must be blocked");
    }
    // Explicitly cover the 192.168/16 private block, built numerically so no dotted LAN literal
    // appears in a public-history scan.
    assert!(
        is_blocked_address(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))),
        "the 192.168/16 private block must be blocked"
    );

    let allowed = [
        "8.8.8.8",
        "1.1.1.1",
        "180.73.34.45",
        "2606:4700:4700::1111",
        "2a00:1450:4001:80f::200e",
        "::ffff:8.8.8.8",
    ];
    for text in allowed {
        let ip = text.parse().expect("test address");
        assert!(!is_blocked_address(ip), "{text} must be allowed");
    }
}

#[test]
fn blocked_text_is_fail_closed() {
    for junk in [
        "",
        "not-an-ip",
        "1234.1.1.1",
        "1.2.3",
        "2130706433",
        " 8.8.8.8",
    ] {
        assert!(is_blocked_text(junk), "{junk:?} must be treated as blocked");
    }
    assert!(!is_blocked_text("8.8.8.8"));
    assert!(!is_blocked_text("2606:4700:4700::1111"));
    assert!(is_blocked_text("127.0.0.1"));
    assert!(is_blocked_text("fe80::1%eth0"));
}

// --- parse_target ---------------------------------------------------------------------------

#[test]
fn parse_target_accepts_and_normalises() {
    let parsed = parse_target("Example.COM").expect("valid");
    assert_eq!(parsed.target().host().as_str(), "example.com");
    assert_eq!(parsed.target().port(), 443);
    assert_eq!(parsed.display_url(), "https://example.com/");
    assert_eq!(parsed.path_and_query(), "/");

    let parsed = parse_target("example.com./Path?x=1").expect("valid");
    assert_eq!(parsed.target().host().as_str(), "example.com");
    assert_eq!(parsed.display_url(), "https://example.com/Path?x=1");
    assert_eq!(parsed.path_and_query(), "/Path?x=1");

    let parsed = parse_target("http://example.com").expect("valid");
    assert_eq!(parsed.target().port(), 80);
    assert_eq!(parsed.display_url(), "http://example.com/");
    assert_eq!(parsed.path_and_query(), "/");

    // https + default port: the serialiser drops the port
    let parsed = parse_target("https://example.com:443/a").expect("valid");
    assert_eq!(parsed.target().port(), 443);
    assert_eq!(parsed.display_url(), "https://example.com/a");

    // transport is chosen by port, not by scheme: http on 443 stays "http://…:443"
    let parsed = parse_target("http://example.com:443/x").expect("valid");
    assert_eq!(parsed.target().port(), 443);
    assert_eq!(parsed.display_url(), "http://example.com:443/x");

    // no scheme + explicit port: the scheme defaults to https, so :80 is kept
    let parsed = parse_target("example.com:80/x").expect("valid");
    assert_eq!(parsed.target().port(), 80);
    assert_eq!(parsed.display_url(), "https://example.com:80/x");
}

fn expect_code(input: &str, code: HttpError) {
    match parse_target(input) {
        Ok(parsed) => panic!("{input:?} was accepted as {:?}", parsed),
        Err(err) => assert_eq!(err.code, code, "{input:?}"),
    }
}

#[test]
fn parse_target_rejects_with_oracle_codes() {
    expect_code("", HttpError::BadInput);
    expect_code("   ", HttpError::BadInput);
    expect_code(&"a".repeat(254), HttpError::BadInput);
    expect_code("[::1]", HttpError::IpLiteral);
    expect_code("http://", HttpError::BadInput);
    expect_code("ftp://example.com", HttpError::BadScheme);
    expect_code("http://user:pw@example.com", HttpError::BadInput);
    expect_code("user@example.com", HttpError::BadInput);
    expect_code("example.com:443:80", HttpError::BadInput);
    expect_code("127.0.0.1", HttpError::IpLiteral);
    expect_code("127.0.0.1:443", HttpError::IpLiteral);
    // "::1" has two colons: the oracle splits on ":" before it ever looks like an address
    expect_code("::1", HttpError::BadInput);
    expect_code("localhost", HttpError::BadInput);
    expect_code("printer.local", HttpError::PrivateHost);
    expect_code("metadata.google.internal", HttpError::PrivateHost);
    expect_code("example.com:22", HttpError::BadPort);
    expect_code("example.com:8080", HttpError::BadPort);
    expect_code("example.com:abc", HttpError::BadPort);
    expect_code("https://example.com:8443/", HttpError::BadPort);
    // non-canonical IPv4 literals: url's WHATWG normaliser and Node's agree
    expect_code("http://0x7f000001/", HttpError::IpLiteral);
    expect_code("http://2130706433/", HttpError::IpLiteral);
}

#[test]
fn guard_hop_refuses_redirect_targets() {
    assert!(guard_hop("https://example.com/next").is_none());
    assert_eq!(
        guard_hop("http://10.0.0.6/admin").expect("refused").code,
        HttpError::IpLiteral
    );
    assert_eq!(
        guard_hop("http://localhost/").expect("refused").code,
        HttpError::BadInput
    );
    assert_eq!(
        guard_hop("https://printer.local/x").expect("refused").code,
        HttpError::PrivateHost
    );
    assert_eq!(
        guard_hop("http://example.com:8080/").expect("refused").code,
        HttpError::BadPort
    );
    assert_eq!(
        guard_hop("ftp://example.com/").expect("refused").code,
        HttpError::BadScheme
    );
    assert_eq!(
        guard_hop("http://[::1]/").expect("refused").code,
        HttpError::IpLiteral
    );
}

// --- resolve_public -------------------------------------------------------------------------

#[tokio::test]
async fn resolve_public_refuses_empty_and_private() {
    let target = target("example.com");
    let empty = FakeLookup::new(&[]);
    let err = resolve_public(&target, &empty, Duration::from_millis(500))
        .await
        .expect_err("no answers");
    assert_eq!(err.code, HttpError::DnsNxDomain);
    assert_eq!(err.message, "That domain did not resolve.");

    // one private answer poisons the whole set
    let mixed = FakeLookup::new(&["8.8.8.8", "10.0.0.1"]);
    let err = resolve_public(&target, &mixed, Duration::from_millis(500))
        .await
        .expect_err("mixed answers");
    assert_eq!(err.code, HttpError::PrivateAddress);

    let mapped = FakeLookup::new(&["::ffff:127.0.0.1"]);
    let err = resolve_public(&target, &mapped, Duration::from_millis(500))
        .await
        .expect_err("v4-mapped loopback");
    assert_eq!(err.code, HttpError::PrivateAddress);
}

#[tokio::test]
async fn resolve_public_sorts_ipv4_first_and_pins_the_first_answer() {
    let target = target("example.com");
    let lookup = FakeLookup::new(&["2606:4700:4700::1111", "8.8.8.8", "1.1.1.1"]);
    let resolved = resolve_public(&target, &lookup, Duration::from_millis(500))
        .await
        .expect("resolved");
    assert_eq!(resolved.len(), 3);
    assert_eq!(
        resolved.first().ip,
        "8.8.8.8".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(resolved.first().family, 4);
    let pin = resolved.pin();
    assert_eq!(pin.ip(), "8.8.8.8".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(pin.host(), "example.com");
    assert_eq!(pin.port(), 443);

    let v6_only = FakeLookup::new(&["2606:4700:4700::1111"]);
    let resolved = resolve_public(&target, &v6_only, Duration::from_millis(500))
        .await
        .expect("resolved");
    assert_eq!(resolved.pin().family(), 6);
}

#[tokio::test]
async fn resolve_public_keeps_raw_lookup_codes() {
    let target = target("example.com");
    let missing = FakeLookup::failing(LookupError::NotFound);
    let err = resolve_public(&target, &missing, Duration::from_millis(500))
        .await
        .expect_err("lookup failed");
    assert_eq!(err.code, HttpError::Raw("ENOTFOUND".to_string()));
    assert_eq!(err.code_str(), "ENOTFOUND");

    let again = FakeLookup::failing(LookupError::Transient(None));
    let err = resolve_public(&target, &again, Duration::from_millis(500))
        .await
        .expect_err("lookup failed");
    assert_eq!(err.code, HttpError::Raw("EAI_AGAIN".to_string()));
}

#[tokio::test]
async fn resolve_public_times_out_with_dns_timeout() {
    let target = target("example.com");
    let slow = FakeLookup::slow(200, &["8.8.8.8"]);
    let err = resolve_public(&target, &slow, Duration::from_millis(20))
        .await
        .expect_err("too slow");
    assert_eq!(err.code, HttpError::DnsTimeout);
    assert_eq!(err.message, "That took too long.");
}

// --- fixture parity (offline) ---------------------------------------------------------------

fn group(attrs: &check_core::ports::NameAttributes) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in &attrs.0 {
        let slot = out.entry(name.clone()).or_default();
        match value {
            check_core::ports::NameValue::One(text) => slot.push(text.clone()),
            check_core::ports::NameValue::Many(values) => slot.extend(values.iter().cloned()),
        }
    }
    out
}

fn group_value(value: &serde_json::Value) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    if let Some(object) = value.as_object() {
        for (name, val) in object {
            let values = match val {
                serde_json::Value::String(text) => vec![text.clone()],
                serde_json::Value::Array(items) => items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect(),
                _ => Vec::new(),
            };
            out.insert(name.clone(), values);
        }
    }
    out
}

fn fixture_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("live")
}

#[test]
fn certificate_parsing_matches_recorded_live_fixtures() {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;

    let mut checked_chains = 0usize;
    let mut checked_leafs = 0usize;

    for entry in std::fs::read_dir(fixture_dir()).expect("fixtures/live") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).expect("fixture readable");
        let json: serde_json::Value = serde_json::from_str(&raw).expect("fixture json");
        let Some(tls_entries) = json.get("tls").and_then(|v| v.as_array()) else {
            continue;
        };
        for tls in tls_entries {
            let Some(ok) = tls.get("ok") else { continue };
            let Some(encoded) = ok.get("chainDerBase64").and_then(|v| v.as_array()) else {
                continue;
            };
            let chain_der: Vec<Vec<u8>> = encoded
                .iter()
                .filter_map(|item| item.as_str())
                .map(|text| engine.decode(text).expect("base64 der"))
                .collect();
            let info = ok.get("info").expect("info");
            let recorded = info.get("cert").expect("cert");
            let recorded_chain = recorded
                .get("chain")
                .and_then(|v| v.as_array())
                .expect("chain array");

            let chain = read_certificates(&chain_der);
            assert_eq!(chain.len(), recorded_chain.len(), "{}", path.display());
            checked_chains += 1;
            for (ours, theirs) in chain.iter().zip(recorded_chain) {
                compare_chain_cert(ours, theirs, &path);
            }

            let authorized = recorded
                .get("authorized")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let authorization_error = recorded
                .get("authorizationError")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let protocol = recorded
                .get("protocol")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let cert = peer_certificate(
                &chain_der,
                authorized,
                authorization_error.clone(),
                protocol.clone(),
            )
            .expect("leaf parses");
            checked_leafs += 1;

            assert_eq!(cert.authorized, Some(authorized));
            assert_eq!(cert.authorization_error, authorization_error);
            assert_eq!(cert.protocol, protocol);
            assert_eq!(cert.signature_algorithm, None);
            assert_eq!(
                cert.serial_number,
                recorded
                    .get("serialNumber")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                "{}",
                path.display()
            );
            assert_eq!(
                cert.fingerprint256,
                recorded
                    .get("fingerprint256")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                "{}",
                path.display()
            );
            assert_eq!(
                cert.valid_to.as_deref(),
                recorded.get("validTo").and_then(|v| v.as_str()),
                "{}",
                path.display()
            );
            assert_eq!(
                cert.valid_from.as_deref(),
                recorded.get("validFrom").and_then(|v| v.as_str()),
                "{}",
                path.display()
            );
            assert_eq!(
                cert.subject_alt_name,
                recorded
                    .get("subjectAltName")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                "{}",
                path.display()
            );
            assert_eq!(
                group(&cert.subject),
                group_value(recorded.get("subject").expect("subject")),
                "{}",
                path.display()
            );
            assert_eq!(
                group(&cert.issuer),
                group_value(recorded.get("issuer").expect("issuer")),
                "{}",
                path.display()
            );
        }
    }

    assert!(
        checked_chains >= 5,
        "expected live TLS fixtures, saw {checked_chains}"
    );
    assert!(
        checked_leafs >= 5,
        "expected leaf certificates, saw {checked_leafs}"
    );
}

fn compare_chain_cert(ours: &ChainCertificate, theirs: &serde_json::Value, path: &std::path::Path) {
    assert_eq!(
        ours.fingerprint256,
        theirs
            .get("fingerprint256")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        "{}",
        path.display()
    );
    assert_eq!(
        ours.valid_from.as_deref(),
        theirs.get("validFrom").and_then(|v| v.as_str()),
        "{}",
        path.display()
    );
    assert_eq!(
        ours.valid_to.as_deref(),
        theirs.get("validTo").and_then(|v| v.as_str()),
        "{}",
        path.display()
    );
    assert_eq!(
        ours.self_signed,
        theirs
            .get("selfSigned")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        "{}",
        path.display()
    );
    assert_eq!(ours.signature_algorithm, None);
    assert_eq!(
        group(&ours.subject),
        group_value(theirs.get("subject").expect("subject")),
        "{}",
        path.display()
    );
    assert_eq!(
        group(&ours.issuer),
        group_value(theirs.get("issuer").expect("issuer")),
        "{}",
        path.display()
    );
}

// --- loopback HTTP --------------------------------------------------------------------------

fn raw_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for (name, value) in headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(b"connection: close\r\n\r\n");
    out.extend_from_slice(body);
    out
}

async fn http_server(responses: Vec<Vec<u8>>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        for response in responses {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(read) = socket.read(&mut buf).await {
                if read == 0 {
                    break;
                }
                seen.extend_from_slice(&buf[..read]);
                if seen.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let _ = socket.write_all(&response).await;
            let _ = socket.shutdown().await;
        }
    });
    (port, task)
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

fn loopback_options<'a>(lookup: &'a FakeLookup, timeout_ms: u64) -> RequestOptions<'a> {
    RequestOptions {
        timeout_ms,
        lookup: Some(lookup),
        ..RequestOptions::default()
    }
}

#[tokio::test]
async fn request_once_reads_body_headers_and_address() {
    let body = b"<html>hi</html>";
    let response = raw_response(
        "200 OK",
        &[
            ("content-type", "text/html; charset=utf-8"),
            ("set-cookie", "a=1; Path=/"),
            ("set-cookie", "b=2; Path=/"),
        ],
        body,
    );
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = loopback_options(&lookup, 3000);
    let url = format!("http://loopback.test:{port}/page?x=1");

    let res = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect("request");
    assert_eq!(res.status, 200);
    assert_eq!(res.body, "<html>hi</html>");
    assert_eq!(res.body_bytes, body.len());
    assert_eq!(res.decoded_bytes, Some(body.len()));
    assert_eq!(res.content_encoding, None);
    assert!(!res.truncated);
    assert_eq!(res.address, "127.0.0.1");
    assert_eq!(res.family, 4);
    assert!(res.tls.is_none());
    assert_eq!(res.url, url);
    assert_eq!(res.header("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(res.set_cookies().len(), 2);
    assert_eq!(
        res.header_joined("set-cookie").as_deref(),
        Some("a=1; Path=/, b=2; Path=/")
    );
    assert!(res.timing_ms.is_some());
}

#[tokio::test]
async fn request_once_truncates_at_max_bytes() {
    let response = raw_response("200 OK", &[], &[b'a'; 100]);
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = RequestOptions {
        max_bytes: 10,
        ..loopback_options(&lookup, 3000)
    };
    let url = format!("http://loopback.test:{port}/");
    let res = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect("request");
    assert!(res.truncated);
    // Truncation is chunk-granular, like the oracle: the chunk that crosses maxBytes is dropped
    // whole, so a single 100-byte frame leaves nothing in `chunks`.
    assert!(res.body_bytes <= 10);
    assert_eq!(res.body.len(), res.body_bytes);
    assert_eq!(res.decoded_bytes, Some(res.body_bytes));
}

#[tokio::test]
async fn request_once_decodes_gzip_and_reports_both_sizes() {
    let plain = vec![b'x'; 4096];
    let compressed = gzip(&plain);
    let response = raw_response("200 OK", &[("content-encoding", "gzip")], &compressed);
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = RequestOptions {
        accept_encoding: "gzip",
        ..loopback_options(&lookup, 3000)
    };
    let url = format!("http://loopback.test:{port}/");
    let res = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect("request");
    assert_eq!(res.body.len(), 4096);
    assert_eq!(res.body_bytes, compressed.len());
    assert_eq!(res.decoded_bytes, Some(4096));
    assert_eq!(res.content_encoding.as_deref(), Some("gzip"));
    assert!(!res.truncated);
}

#[tokio::test]
async fn request_once_identity_encoding_reports_wire_size() {
    let body = b"plain";
    let response = raw_response("200 OK", &[("content-encoding", "identity")], body);
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = loopback_options(&lookup, 3000);
    let url = format!("http://loopback.test:{port}/");
    let res = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect("request");
    assert_eq!(res.decoded_bytes, Some(body.len()));
    assert_eq!(res.content_encoding.as_deref(), Some("identity"));
}

#[tokio::test]
async fn request_once_undecodable_body_is_not_measured() {
    let response = raw_response(
        "200 OK",
        &[("content-encoding", "gzip")],
        b"not gzip at all",
    );
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = RequestOptions {
        accept_encoding: "gzip",
        ..loopback_options(&lookup, 3000)
    };
    let url = format!("http://loopback.test:{port}/");
    let res = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect("request");
    assert_eq!(res.decoded_bytes, None);
    assert_eq!(res.content_encoding.as_deref(), Some("gzip"));
    assert_eq!(res.body_bytes, "not gzip at all".len());
}

#[tokio::test]
async fn request_once_refuses_a_decompression_bomb() {
    // 4096 bytes of zeros compress to a few dozen bytes; the 4x guard must refuse to inflate it.
    let bomb = gzip(&vec![0u8; 4096]);
    let response = raw_response("200 OK", &[("content-encoding", "gzip")], &bomb);
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = RequestOptions {
        max_bytes: 100, // decoded cap = 400 bytes < 4096
        accept_encoding: "gzip",
        ..loopback_options(&lookup, 3000)
    };
    let url = format!("http://loopback.test:{port}/");
    let res = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect("request");
    assert_eq!(res.decoded_bytes, None);
    assert_eq!(res.body_bytes, bomb.len());
}

#[tokio::test]
async fn request_once_reports_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);

    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = loopback_options(&lookup, 3000);
    let url = format!("http://loopback.test:{port}/");
    let err = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect_err("refused");
    assert_eq!(err.code, HttpError::Refused);
    assert_eq!(err.message, "The server refused the connection.");
}

#[tokio::test]
async fn request_once_times_out_on_a_silent_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let _task = tokio::spawn(async move {
        if let Ok((socket, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(socket);
        }
    });

    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = loopback_options(&lookup, 80);
    let url = format!("http://loopback.test:{port}/");
    let err = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect_err("times out");
    assert_eq!(err.code, HttpError::Timeout);
    assert_eq!(err.message, "The site did not answer in time.");
}

fn follow_options<'a>(
    lookup: &'a FakeLookup,
    port: u16,
    max_redirects: usize,
) -> FollowOptions<'a> {
    let _ = port;
    FollowOptions {
        lookup: Some(lookup),
        max_redirects,
        timeout_ms: 3000,
        max_bytes: 65_536,
        user_agent: Some(DEFAULT_USER_AGENT),
    }
}

#[tokio::test]
async fn fetch_following_walks_a_redirect_chain() {
    let first = raw_response("302 Found", &[("location", "/next")], b"");
    let second = raw_response("200 OK", &[], b"done");
    let (port, _task) = http_server(vec![first, second]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = follow_options(&lookup, port, 5);
    let url = format!("http://loopback.test:{port}/start");

    let result = fetch_following_with(&url, &opts, &loopback(port, false))
        .await
        .expect("walked");
    assert_eq!(result.hops.len(), 2);
    assert_eq!(result.hops[0].status, 302);
    assert_eq!(result.hops[0].location.as_deref(), Some("/next"));
    assert_eq!(result.hops[1].status, 200);
    assert_eq!(result.response.status, 200);
    assert_eq!(result.body(), "done");
    assert_eq!(
        result.response.url,
        format!("http://loopback.test:{port}/next")
    );
}

#[tokio::test]
async fn fetch_following_refuses_a_redirect_to_a_private_address() {
    let first = raw_response("301 Moved", &[("location", "http://10.0.0.6/admin")], b"");
    let (port, _task) = http_server(vec![first]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = follow_options(&lookup, port, 5);
    let url = format!("http://loopback.test:{port}/start");

    let err = fetch_following_with(&url, &opts, &loopback(port, false))
        .await
        .expect_err("refused");
    assert_eq!(err.code, HttpError::IpLiteral);
    assert_eq!(err.hops().len(), 1);
    assert_eq!(err.hops()[0].status, 301);
    let partial = err.final_response().expect("partial response kept");
    assert_eq!(partial.status, 301);
}

#[tokio::test]
async fn fetch_following_reports_too_many_redirects() {
    let mut responses = Vec::new();
    for _ in 0..3 {
        responses.push(raw_response("302 Found", &[("location", "/next")], b""));
    }
    let (port, _task) = http_server(responses).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = follow_options(&lookup, port, 2);
    let url = format!("http://loopback.test:{port}/start");

    let err = fetch_following_with(&url, &opts, &loopback(port, false))
        .await
        .expect_err("too many");
    assert_eq!(err.code, HttpError::TooManyRedirects);
    assert_eq!(err.message, "More than 2 redirects.");
    assert_eq!(err.hops().len(), 3);
    assert!(err.final_response().is_none());
}

#[tokio::test]
async fn fetch_following_stops_on_a_3xx_without_location() {
    let response = raw_response("302 Found", &[], b"no location");
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = follow_options(&lookup, port, 5);
    let url = format!("http://loopback.test:{port}/start");

    let result = fetch_following_with(&url, &opts, &loopback(port, false))
        .await
        .expect("stopped");
    assert_eq!(result.hops.len(), 1);
    assert_eq!(result.hops[0].location, None);
    assert_eq!(result.response.status, 302);
    assert_eq!(result.body(), "no location");
}

#[tokio::test]
async fn fetch_following_treats_an_unreadable_location_as_final() {
    let response = raw_response("302 Found", &[("location", "http://[")], b"");
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = follow_options(&lookup, port, 5);
    let url = format!("http://loopback.test:{port}/start");

    // Neon ruling #7: an unparseable Location is returned as the final response, never an error.
    let result = fetch_following_with(&url, &opts, &loopback(port, false))
        .await
        .expect("treated as final");
    assert_eq!(result.hops.len(), 1);
    assert_eq!(result.response.status, 302);
    assert_eq!(result.hops[0].location.as_deref(), Some("http://["));
}

#[tokio::test]
async fn request_once_sends_a_bare_host_header_like_the_oracle() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(read) = socket.read(&mut buf).await {
                if read == 0 {
                    break;
                }
                seen.extend_from_slice(&buf[..read]);
                if seen.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let response = raw_response("200 OK", &[], &seen);
            let _ = socket.write_all(&response).await;
            let _ = socket.shutdown().await;
        }
    });
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = loopback_options(&lookup, 3000);
    let url = format!("http://loopback.test:{port}/page?x=1");
    let res = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect("request");
    let head = res.body.to_ascii_lowercase();
    assert!(head.starts_with("get /page?x=1 http/1.1\r\n"), "{head}");
    assert!(head.contains("\r\nhost: loopback.test\r\n"), "{head}");
    assert!(
        head.contains("\r\naccept-language: en-my,en;q=0.9\r\n"),
        "{head}"
    );
    assert!(head.contains("\r\nconnection: close\r\n"), "{head}");
    assert!(
        !head.contains("\r\ncontent-length:"),
        "GET carries no body headers: {head}"
    );
    task.abort();
}

#[tokio::test]
async fn fetch_following_treats_a_blank_location_as_no_location() {
    // HTTP strips optional whitespace around a header value before anyone sees it (hyper and
    // Node's parser agree), so a blank `Location:` arrives empty — the oracle's truthiness test
    // treats it as "no Location" and returns the 3xx as the final response.
    let response = raw_response("302 Found", &[("location", "   ")], b"");
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = follow_options(&lookup, port, 1);
    let url = format!("http://loopback.test:{port}/start");

    let result = fetch_following_with(&url, &opts, &loopback(port, false))
        .await
        .expect("blank location is not a redirect");
    assert_eq!(result.hops.len(), 1);
    assert_eq!(result.response.status, 302);
    assert!(
        matches!(result.hops[0].location.as_deref(), None | Some("")),
        "location was {:?}",
        result.hops[0].location
    );
}

#[tokio::test]
async fn fetch_following_refuses_a_non_http_redirect_scheme() {
    let response = raw_response("302 Found", &[("location", "file:///etc/passwd")], b"");
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = follow_options(&lookup, port, 5);
    let url = format!("http://loopback.test:{port}/start");

    let err = fetch_following_with(&url, &opts, &loopback(port, false))
        .await
        .expect_err("scheme refused");
    assert_eq!(err.code, HttpError::BadScheme);
    assert_eq!(err.hops().len(), 1);
    assert_eq!(err.final_response().expect("partial response").status, 302);
}

#[tokio::test]
async fn request_once_leaves_a_truncated_gzip_body_undecoded() {
    // The oracle only decodes when the stream was not cut at maxBytes: a truncated gzip body is
    // returned raw (lossy) with decodedBytes null, never a half-inflated string.
    let compressed = gzip(&vec![b'y'; 4096]);
    let half = compressed.len() / 2;
    let response = raw_response(
        "200 OK",
        &[("content-encoding", "gzip")],
        &compressed[..half],
    );
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = RequestOptions {
        max_bytes: half - 4,
        accept_encoding: "gzip",
        ..loopback_options(&lookup, 3000)
    };
    let url = format!("http://loopback.test:{port}/");
    let res = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect("request");
    assert!(res.truncated);
    assert_eq!(res.decoded_bytes, None);
    assert_eq!(res.content_encoding.as_deref(), Some("gzip"));
    assert!(res.body_bytes <= half - 4);
}

#[tokio::test]
async fn request_once_times_out_on_a_slow_drip() {
    // 1 byte every 50 ms keeps the idle timer happy; only the outer deadline can stop it.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let _task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let head = b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\nconnection: close\r\n\r\n";
            let _ = socket.write_all(head).await;
            for _ in 0..100 {
                if socket.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    });

    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = loopback_options(&lookup, 200);
    let url = format!("http://loopback.test:{port}/");
    let err = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect_err("drip must still time out");
    assert_eq!(err.code, HttpError::Timeout);
    assert_eq!(err.message, "That took too long.");
}

#[tokio::test]
async fn request_once_rejects_a_response_head_over_16_kib() {
    let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
    for i in 0..400 {
        response.extend_from_slice(format!("x-pad-{i}: {}\r\n", "a".repeat(60)).as_bytes());
    }
    response.extend_from_slice(b"content-length: 0\r\nconnection: close\r\n\r\n");
    let (port, _task) = http_server(vec![response]).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = loopback_options(&lookup, 3000);
    let url = format!("http://loopback.test:{port}/");
    let err = request_once_with(&url, &opts, &loopback(port, false))
        .await
        .expect_err("head too big");
    assert_eq!(err.code, HttpError::RequestFailed);
}

// --- loopback TLS ---------------------------------------------------------------------------

fn self_signed_cert(
    not_before: (i32, u8, u8),
    not_after: (i32, u8, u8),
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params =
        rcgen::CertificateParams::new(vec!["loopback.test".to_string()]).expect("params");
    params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = params.self_signed(&key).expect("cert");
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

#[allow(deprecated)]
fn tls_acceptor(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    alpn: Option<&[u8]>,
) -> TlsAcceptor {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server cert");
    if let Some(protocol) = alpn {
        config.alpn_protocols = vec![protocol.to_vec()];
    }
    TlsAcceptor::from(std::sync::Arc::new(config))
}

async fn tls_server(acceptor: TlsAcceptor) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(socket).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    (port, task)
}

#[tokio::test]
async fn inspect_tls_reports_a_self_signed_leaf_offline_verdict() {
    let (cert, key) = self_signed_cert((2020, 1, 1), (2035, 1, 1));
    // The diagnostic handshake offers ALPN ["http/1.1"] (inspectTls does); the server answers it.
    let (port, _task) = tls_server(tls_acceptor(cert, key, Some(b"http/1.1"))).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = InspectOptions {
        port,
        timeout_ms: 3000,
        lookup: Some(&lookup),
    };

    let info = inspect_tls_with("loopback.test", &opts, &loopback(port, true))
        .await
        .expect("inspected");
    assert_eq!(info.host, "loopback.test");
    assert_eq!(info.port, port);
    assert_eq!(info.address, "127.0.0.1");
    assert_eq!(info.alpn.as_deref(), Some("http/1.1"));
    let cert = info.cert.expect("certificate");
    assert_eq!(cert.authorized, Some(false));
    assert_eq!(
        cert.authorization_error.as_deref(),
        Some("DEPTH_ZERO_SELF_SIGNED_CERT")
    );
    assert_eq!(cert.protocol.as_deref(), Some("TLSv1.3"));
    assert_eq!(cert.chain.len(), 1);
    assert!(cert.chain[0].self_signed);
    assert_eq!(info.chain.len(), 1);
    assert_eq!(info.chain_der.len(), 1);
    assert!(
        cert.subject_alt_name
            .contains(&"DNS:loopback.test".to_string())
    );
    let cipher = info.cipher.expect("cipher");
    assert_eq!(cipher.version, "TLSv1.3");
    assert!(cipher.standard_name.starts_with("TLS_"));
}

#[tokio::test]
async fn inspect_tls_reports_an_expired_certificate() {
    let (cert, key) = self_signed_cert((2015, 1, 1), (2015, 2, 1));
    let (port, _task) = tls_server(tls_acceptor(cert, key, None)).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = InspectOptions {
        port,
        timeout_ms: 3000,
        lookup: Some(&lookup),
    };

    let info = inspect_tls_with("loopback.test", &opts, &loopback(port, true))
        .await
        .expect("inspected");
    let cert = info.cert.expect("certificate");
    assert_eq!(cert.authorized, Some(false));
    assert_eq!(
        cert.authorization_error.as_deref(),
        Some("CERT_HAS_EXPIRED")
    );
}

#[tokio::test]
async fn request_once_strict_tls_refuses_a_self_signed_certificate() {
    let (cert, key) = self_signed_cert((2020, 1, 1), (2035, 1, 1));
    let (port, _task) = tls_server(tls_acceptor(cert, key, None)).await;
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = loopback_options(&lookup, 3000);
    let url = format!("https://loopback.test:{port}/");

    let err = request_once_with(&url, &opts, &loopback(port, true))
        .await
        .expect_err("strict TLS refuses");
    assert_eq!(err.code, HttpError::TlsInvalid);
    assert_eq!(
        err.message,
        "The certificate on that site could not be verified."
    );
}

#[tokio::test]
async fn inspect_tls_reports_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);

    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let opts = InspectOptions {
        port,
        timeout_ms: 3000,
        lookup: Some(&lookup),
    };
    let err = inspect_tls_with("loopback.test", &opts, &loopback(port, true))
        .await
        .expect_err("refused");
    assert_eq!(err.code, HttpError::Refused);
}

#[tokio::test]
async fn loopback_policy_only_allows_its_own_port_and_loopback_addresses() {
    let lookup = FakeLookup::new(&["127.0.0.1"]);
    let policy = loopback(8443, false);
    let target = parse_target_with("loopback.test:8443", 443, &policy)
        .expect("loopback policy accepts its port")
        .target()
        .clone();
    assert_eq!(target.port(), 8443);
    let err =
        parse_target_with("loopback.test:8444", 443, &policy).expect_err("other ports stay closed");
    assert_eq!(err.code, HttpError::BadPort);

    // the public entry point never sees the loopback policy
    let err = parse_target("loopback.test:8443").expect_err("production refuses the port");
    assert_eq!(err.code, HttpError::BadPort);

    // and the loopback policy still refuses a private LAN address
    let private = FakeLookup::new(&["10.0.0.6"]);
    let err = resolve_public_with(&target, &private, Duration::from_millis(500), &policy)
        .await
        .expect_err("private address");
    assert_eq!(err.code, HttpError::PrivateAddress);
    let _ = lookup;
}

#[test]
fn strict_tls_error_mapping_matches_the_oracle_table() {
    use crate::connect::map_tls_error;
    use rustls::CertificateError as CE;
    use rustls::Error as Tls;

    let code_of = |error: Tls| map_tls_error(&error).code;

    // The oracle's translateError() list is exact: expired → tls_expired, the four
    // self-signed / unknown-issuer / wrong-name strings → tls_invalid, everything else →
    // request_failed. NotValidYet is *not* in the oracle's tls_invalid list.
    assert_eq!(
        code_of(Tls::InvalidCertificate(CE::Expired)),
        HttpError::TlsExpired
    );
    assert_eq!(
        code_of(Tls::InvalidCertificate(CE::UnknownIssuer)),
        HttpError::TlsInvalid
    );
    assert_eq!(
        code_of(Tls::InvalidCertificate(CE::NotValidForName)),
        HttpError::TlsInvalid
    );
    assert_eq!(
        code_of(Tls::InvalidCertificate(CE::NotValidYet)),
        HttpError::RequestFailed
    );
    assert_eq!(
        code_of(Tls::InvalidCertificate(CE::BadEncoding)),
        HttpError::RequestFailed
    );
}

#[test]
fn authorization_error_strings_match_the_analyser_regexes() {
    use crate::tls::authorization_error;
    use rustls::CertificateError as CE;
    use rustls::Error as Tls;

    let text = |error: Tls, self_signed: bool| authorization_error(&error, self_signed);
    assert_eq!(
        text(Tls::InvalidCertificate(CE::Expired), false),
        "CERT_HAS_EXPIRED"
    );
    assert_eq!(
        text(Tls::InvalidCertificate(CE::NotValidForName), false),
        "ERR_TLS_CERT_ALTNAME_INVALID"
    );
    assert_eq!(
        text(Tls::InvalidCertificate(CE::NotValidYet), false),
        "CERT_NOT_YET_VALID"
    );
    assert_eq!(
        text(Tls::InvalidCertificate(CE::UnknownIssuer), true),
        "DEPTH_ZERO_SELF_SIGNED_CERT"
    );
    assert_eq!(
        text(Tls::InvalidCertificate(CE::UnknownIssuer), false),
        "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
    );
    // Every string above is classified by the W3 tls analyser's regexes
    // (/ALTNAME|HOSTNAME/i, /CERT_HAS_EXPIRED/i, /NOT_YET_VALID/i, /SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO/i).
    assert_eq!(
        text(Tls::InvalidCertificate(CE::BadEncoding), false),
        "BadEncoding",
        "codes without an OpenSSL counterpart fall through as Debug text"
    );
}

#[test]
fn default_constants_match_the_oracle() {
    assert_eq!(
        DEFAULT_ACCEPT,
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    );
    assert_eq!(
        DEFAULT_USER_AGENT,
        "HoeleeCheck/1.0 (+https://www.hoelee.com/check/about/)"
    );
}

#[test]
fn openssl_dates_pad_single_digit_days_with_a_space() {
    // Node hands OpenSSL's `ASN1_TIME_print` straight through: "Jan  1 00:00:00 2027 GMT".
    // Every certificate in the recorded fixtures happens to start on a two-digit day, so this
    // locks the padding in: `{:2}` after a literal space, never zero-padded.
    assert_eq!(
        crate::tls::openssl_date(1_798_761_600),
        "Jan  1 00:00:00 2027 GMT"
    );
    assert_eq!(
        crate::tls::openssl_date(1_797_734_903),
        "Dec 20 02:48:23 2026 GMT"
    );
    assert_eq!(
        crate::tls::openssl_date(951_868_799),
        "Feb 29 23:59:59 2000 GMT"
    );
}
