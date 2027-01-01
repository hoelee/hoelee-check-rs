//! TLS: certificate reading (Node `readCertificate`), the strict/diagnostic verifier split, and
//! `inspectTls`.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use check_core::ports::{ChainCertificate, HttpError, NameAttributes, NameValue, PeerCertificate};
pub use check_core::ports::{CipherInfo, TlsInfo};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate, X509Name};

use crate::connect::{Budget, map_io_error};
use crate::error::NetGuardError;
use crate::guard::{Policy, parse_target_with};
use crate::resolve::{DNS_TIMEOUT_MS, Lookup, SystemLookup, resolve_public_with};

/// The oracle's inspect budget: `inspectTls(rawHost, { timeoutMs = 6000 })`.
pub const DEFAULT_TLS_TIMEOUT_MS: u64 = 6000;

/// Options for [`inspect_tls`]. `lookup` defaults to [`SystemLookup`].
#[derive(Clone, Copy)]
pub struct InspectOptions<'a> {
    pub port: u16,
    pub timeout_ms: u64,
    pub lookup: Option<&'a dyn Lookup>,
}

impl Default for InspectOptions<'_> {
    fn default() -> Self {
        Self {
            port: 443,
            timeout_ms: DEFAULT_TLS_TIMEOUT_MS,
            lookup: None,
        }
    }
}

/// Conversation from `oid` to OpenSSL's short attribute name (`CN`, `O`, `C`, …).
const OID_SHORT_NAMES: [(&str, &str); 16] = [
    ("2.5.4.3", "CN"),
    ("2.5.4.6", "C"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.5", "serialNumber"),
    ("2.5.4.9", "street"),
    ("2.5.4.12", "title"),
    ("2.5.4.4", "SN"),
    ("2.5.4.42", "GN"),
    ("1.2.840.113549.1.9.1", "emailAddress"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("2.5.4.15", "businessCategory"),
    ("2.5.4.13", "description"),
    ("2.5.4.17", "postalCode"),
];

/// Ordered attributes: `[("C","US"),("O","Google Trust Services"),("CN","WE6")]`.
/// Duplicates stay in place (`OU` twice is two entries) — Node turns them into an array under the
/// first occurrence's position, which iterates the same way.
pub fn name_attributes(name: &X509Name<'_>) -> NameAttributes {
    let mut attributes: Vec<(String, NameValue)> = Vec::new();
    for attr in name.iter_attributes() {
        let oid = attr.attr_type().to_id_string();
        let short = OID_SHORT_NAMES
            .iter()
            .find(|(candidate, _)| *candidate == oid)
            .map(|(_, short)| (*short).to_string())
            .unwrap_or(oid);
        let value = match attr.as_str() {
            Ok(text) => text.to_string(),
            Err(_) => String::from_utf8_lossy(attr.as_slice()).into_owned(),
        };
        // OpenSSL allows a type to repeat; Node hands repeats over as an array, in order.
        match attributes.iter_mut().find(|(key, _)| *key == short) {
            Some((_, slot)) => match slot {
                NameValue::One(first) => {
                    let first = std::mem::take(first);
                    *slot = NameValue::Many(vec![first, value]);
                }
                NameValue::Many(values) => values.push(value),
            },
            None => attributes.push((short, NameValue::One(value))),
        }
    }
    NameAttributes(attributes)
}

/// `AA:BB:…` over the SHA-256 of the DER — Node `fingerprint256`.
pub fn fingerprint256(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// OpenSSL `BN_bn2hex`: leading zero bytes dropped, upper-case, two hex digits per byte.
pub fn serial_hex(serial: &[u8]) -> String {
    let mut bytes = serial;
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes = &bytes[1..];
    }
    if bytes == [0] {
        return "0".to_string();
    }
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// OpenSSL's `ASN1_TIME_print` shape Node hands to JS: `"Dec 20 02:48:23 2026 GMT"` (the day is
/// space-padded, never zero-padded). `tls.mjs parseCertDate()` reads exactly this string.
pub(crate) fn openssl_date(timestamp_secs: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = timestamp_secs.div_euclid(86_400);
    let seconds_of_day = timestamp_secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days: days since 1970-01-01 → (year, month, day).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    if month <= 2 {
        year += 1;
    }
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!(
        "{} {:2} {:02}:{:02}:{:02} {} GMT",
        MONTHS[(month - 1) as usize],
        day,
        hour,
        minute,
        second,
        year
    )
}

fn san_string(cert: &X509Certificate<'_>) -> String {
    san_entries(cert).join(", ")
}

fn san_entries(cert: &X509Certificate<'_>) -> Vec<String> {
    let Ok(Some(extension)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    extension
        .value
        .general_names
        .iter()
        .map(|name| match name {
            GeneralName::DNSName(value) => format!("DNS:{value}"),
            GeneralName::RFC822Name(value) => format!("email:{value}"),
            GeneralName::URI(value) => format!("URI:{value}"),
            GeneralName::IPAddress(bytes) => match *bytes {
                [a, b, c, d] => format!("IP Address:{}.{}.{}.{}", a, b, c, d),
                _ => match <[u8; 16]>::try_from(*bytes) {
                    Ok(raw) => format!("IP Address:{}", std::net::Ipv6Addr::from(raw)),
                    Err(_) => "IP Address:invalid".to_string(),
                },
            },
            other => format!("{other:?}"),
        })
        .collect()
}

/// Parse the DER chain into `readCertificate().chain` entries (leaf-first, as sent).
pub fn read_certificates(chain_der: &[Vec<u8>]) -> Vec<ChainCertificate> {
    chain_der
        .iter()
        .filter_map(|der| chain_certificate(der))
        .collect()
}

fn chain_certificate(der: &[u8]) -> Option<ChainCertificate> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject = name_attributes(cert.subject());
    let issuer = name_attributes(cert.issuer());
    Some(ChainCertificate {
        self_signed: subject == issuer,
        subject,
        issuer,
        valid_from: Some(openssl_date(cert.validity().not_before.timestamp())),
        valid_to: Some(openssl_date(cert.validity().not_after.timestamp())),
        // Faithful to the oracle: Node's getPeerCertificate() has no `sigalg`, so the recorded
        // `signatureAlgorithm` is always null (ADR-003). x509-parser could fill it; we do not.
        signature_algorithm: None,
        fingerprint256: fingerprint256(der),
    })
}

/// The flat `readCertificate()` object for a chain (leaf-first DER).
pub(crate) fn peer_certificate(
    chain_der: &[Vec<u8>],
    authorized: bool,
    authorization_error: Option<String>,
    protocol: Option<String>,
) -> Option<PeerCertificate> {
    let leaf = chain_der.first()?;
    let (_, cert) = X509Certificate::from_der(leaf).ok()?;
    Some(PeerCertificate {
        subject: name_attributes(cert.subject()),
        issuer: name_attributes(cert.issuer()),
        valid_from: Some(openssl_date(cert.validity().not_before.timestamp())),
        valid_to: Some(openssl_date(cert.validity().not_after.timestamp())),
        subject_alt_name: san_string(&cert),
        serial_number: serial_hex(cert.raw_serial()),
        fingerprint256: fingerprint256(leaf),
        signature_algorithm: None,
        authorized: Some(authorized),
        authorization_error,
        protocol,
        chain: read_certificates(chain_der),
    })
}

fn leaf_is_self_signed(der: &[u8]) -> bool {
    match X509Certificate::from_der(der) {
        Ok((_, cert)) => name_attributes(cert.subject()) == name_attributes(cert.issuer()),
        Err(_) => false,
    }
}

/// The OpenSSL-flavoured name the oracle's `describeAuthorizationError()` matches on.
pub(crate) fn authorization_error(err: &rustls::Error, leaf_self_signed: bool) -> String {
    match err {
        rustls::Error::InvalidCertificate(cert) => match cert {
            rustls::CertificateError::Expired | rustls::CertificateError::ExpiredContext { .. } => {
                "CERT_HAS_EXPIRED".to_string()
            }
            rustls::CertificateError::NotValidForName
            | rustls::CertificateError::NotValidForNameContext { .. } => {
                "ERR_TLS_CERT_ALTNAME_INVALID".to_string()
            }
            rustls::CertificateError::NotValidYet
            | rustls::CertificateError::NotValidYetContext { .. } => {
                "CERT_NOT_YET_VALID".to_string()
            }
            rustls::CertificateError::UnknownIssuer => {
                if leaf_self_signed {
                    "DEPTH_ZERO_SELF_SIGNED_CERT".to_string()
                } else {
                    "UNABLE_TO_VERIFY_LEAF_SIGNATURE".to_string()
                }
            }
            other => format!("{other:?}"),
        },
        other => format!("{other:?}"),
    }
}

/// The only provider this crate ever uses. Passed to each `ClientConfig` explicitly — the
/// process-global `CryptoProvider::install_default()` is never called.
#[allow(deprecated)] // ring is the agreed provider (pure Rust, no cmake); PQ suites are not needed
fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Mozilla's bundled root table (`webpki-roots`), the same source the oracle's bundled store uses.
fn root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

type ConfigCell = OnceLock<Result<Arc<ClientConfig>, String>>;

fn cached_config(
    cell: &ConfigCell,
    build: impl FnOnce() -> Result<ClientConfig, rustls::Error>,
) -> Result<Arc<ClientConfig>, NetGuardError> {
    let stored = cell.get_or_init(|| build().map(Arc::new).map_err(|err| err.to_string()));
    stored
        .clone()
        .map_err(|message| NetGuardError::new(HttpError::RequestFailed, message))
}

/// Strict WebPKI verification — used by `request_once` / `fetch_following` only.
pub(crate) fn strict_config() -> Result<Arc<ClientConfig>, NetGuardError> {
    static CELL: ConfigCell = OnceLock::new();
    cached_config(&CELL, || {
        let provider = crypto_provider();
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store())
            .with_no_client_auth();
        Ok(config)
    })
}

/// Accepts any certificate, still verifies the handshake signature. Private to this module and
/// used **only** by `inspect_tls` — the verification verdict is computed afterwards, offline, by
/// the strict verifier (see `verify_chain`).
#[derive(Debug)]
struct DiagnosticVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for DiagnosticVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn diagnostic_config() -> Result<Arc<ClientConfig>, NetGuardError> {
    static CELL: ConfigCell = OnceLock::new();
    cached_config(&CELL, || {
        let provider = crypto_provider();
        let verifier = Arc::new(DiagnosticVerifier {
            provider: Arc::clone(&provider),
        });
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    })
}

fn strict_verifier() -> Result<Arc<WebPkiServerVerifier>, NetGuardError> {
    static CELL: OnceLock<Result<Arc<WebPkiServerVerifier>, String>> = OnceLock::new();
    let stored = CELL.get_or_init(|| {
        WebPkiServerVerifier::builder_with_provider(Arc::new(root_store()), crypto_provider())
            .build()
            .map_err(|err| err.to_string())
    });
    stored
        .clone()
        .map_err(|message| NetGuardError::new(HttpError::RequestFailed, message))
}

/// Run the strict verifier on a captured chain, offline, and turn its verdict into the oracle's
/// `authorized` / `authorizationError` pair.
fn verify_chain(
    chain_der: &[Vec<u8>],
    server_name: &ServerName<'static>,
) -> Result<(bool, Option<String>), NetGuardError> {
    let Some((leaf, rest)) = chain_der.split_first() else {
        return Ok((false, None));
    };
    let verifier = strict_verifier()?;
    let leaf_der = CertificateDer::from(leaf.clone());
    let intermediates: Vec<CertificateDer<'static>> = rest
        .iter()
        .map(|der| CertificateDer::from(der.clone()))
        .collect();
    let verdict = ServerCertVerifier::verify_server_cert(
        verifier.as_ref(),
        &leaf_der,
        &intermediates,
        server_name,
        &[],
        UnixTime::now(),
    );
    match verdict {
        Ok(_) => Ok((true, None)),
        Err(err) => Ok((
            false,
            Some(authorization_error(&err, leaf_is_self_signed(leaf))),
        )),
    }
}

fn protocol_name(version: Option<rustls::ProtocolVersion>) -> Option<String> {
    version.map(|version| match version {
        rustls::ProtocolVersion::TLSv1_0 => "TLSv1".to_string(),
        rustls::ProtocolVersion::TLSv1_1 => "TLSv1.1".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        rustls::ProtocolVersion::SSLv3 => "SSLv3".to_string(),
        other => format!("{other:?}"),
    })
}

fn cipher_info(suite: rustls::CipherSuite) -> CipherInfo {
    use rustls::CipherSuite as S;
    let named: Option<(&str, &str, &str)> = match suite {
        S::TLS13_AES_128_GCM_SHA256 => Some((
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_128_GCM_SHA256",
            "TLSv1.3",
        )),
        S::TLS13_AES_256_GCM_SHA384 => Some((
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_256_GCM_SHA384",
            "TLSv1.3",
        )),
        S::TLS13_CHACHA20_POLY1305_SHA256 => Some((
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLSv1.3",
        )),
        S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => Some((
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLSv1.2",
        )),
        S::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => Some((
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLSv1.2",
        )),
        S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => Some((
            "ECDHE-ECDSA-CHACHA20-POLY1305",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLSv1.2",
        )),
        S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => Some((
            "ECDHE-RSA-AES128-GCM-SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLSv1.2",
        )),
        S::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => Some((
            "ECDHE-RSA-AES256-GCM-SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLSv1.2",
        )),
        S::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => Some((
            "ECDHE-RSA-CHACHA20-POLY1305",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLSv1.2",
        )),
        _ => None,
    };
    match named {
        Some((name, standard_name, version)) => CipherInfo {
            name: name.to_string(),
            standard_name: standard_name.to_string(),
            version: version.to_string(),
        },
        None => {
            // rustls' variant names are the IANA names; only the OpenSSL form is unknown here.
            let iana = format!("{suite:?}");
            CipherInfo {
                name: iana.clone(),
                standard_name: iana,
                version: String::new(),
            }
        }
    }
}

/// Node `inspectTls(rawHost)`: one pinned handshake, cert read off the same socket, verification
/// verdict computed offline against the same WebPKI verifier the request path uses.
pub async fn inspect_tls(
    raw_host: &str,
    opts: &InspectOptions<'_>,
) -> Result<TlsInfo, NetGuardError> {
    inspect_tls_with(raw_host, opts, &Policy::PRODUCTION).await
}

pub(crate) async fn inspect_tls_with(
    raw_host: &str,
    opts: &InspectOptions<'_>,
    policy: &Policy,
) -> Result<TlsInfo, NetGuardError> {
    let parsed = parse_target_with(raw_host, opts.port, policy)?;
    let target = parsed.target().with_port(opts.port, policy)?;
    let host = target.host().as_str().to_string();

    let system = SystemLookup;
    let lookup: &dyn Lookup = match opts.lookup {
        Some(lookup) => lookup,
        None => &system,
    };
    let resolved = resolve_public_with(
        &target,
        lookup,
        Duration::from_millis(DNS_TIMEOUT_MS),
        policy,
    )
    .await?;
    let pinned = resolved.pin();

    const TIMED_OUT: &str = "The TLS handshake timed out.";
    let budget = Budget::new(opts.timeout_ms);
    let connector = TlsConnector::from(diagnostic_config()?);
    let server_name = ServerName::try_from(host.clone()).map_err(|_| {
        NetGuardError::new(
            HttpError::BadInput,
            "That does not look like a domain name.",
        )
    })?;
    let mut tls_stream = budget
        .outer(
            async {
                let stream = match budget
                    .idle(TcpStream::connect(pinned.socket_addr()), TIMED_OUT)
                    .await?
                {
                    Ok(stream) => stream,
                    Err(err) => return Err(map_io_error(&err)),
                };
                match budget
                    .idle(connector.connect(server_name.clone(), stream), TIMED_OUT)
                    .await?
                {
                    Ok(stream) => Ok(stream),
                    Err(err) => Err(map_io_error(&err)),
                }
            },
            "That took too long.",
        )
        .await??;

    let (protocol, cipher, alpn, chain_der) = {
        let (_, connection) = tls_stream.get_ref();
        let protocol = protocol_name(connection.protocol_version());
        let cipher = connection
            .negotiated_cipher_suite()
            .map(|suite| cipher_info(suite.suite()));
        let alpn = connection
            .alpn_protocol()
            .map(|raw| String::from_utf8_lossy(raw).into_owned());
        let chain_der: Vec<Vec<u8>> = connection
            .peer_certificates()
            .map(|certs| certs.iter().map(|cert| cert.to_vec()).collect())
            .unwrap_or_default();
        (protocol, cipher, alpn, chain_der)
    };

    // Best-effort close_notify, like the oracle's `socket.end()`.
    let _ = tokio::time::timeout(Duration::from_millis(200), tls_stream.shutdown()).await;

    let (authorized, authorization_error) = verify_chain(&chain_der, &server_name)?;
    let cert = peer_certificate(&chain_der, authorized, authorization_error, protocol);
    let chain = cert
        .as_ref()
        .map(|cert| cert.chain.clone())
        .unwrap_or_default();

    Ok(TlsInfo {
        host,
        port: opts.port,
        address: pinned.ip().to_string(),
        alpn,
        cipher,
        cert,
        chain,
        chain_der,
    })
}
