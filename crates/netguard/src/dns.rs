//! `SystemResolver` — the production [`DnsResolver`] on `hickory-resolver`.
//!
//! Node's checks create `new dns.promises.Resolver({ timeout: 2000, tries: 2 })`: no cache, no
//! search-domain guessing, queries sent as given. This adapter sets the same options:
//!
//! * every name is made fully qualified (trailing dot) so `ndots`/search domains can never
//!   rewrite it — `_dmarc.hoelee.com` must be asked for literally;
//! * `cache_size = 0` — the oracle's resolver never serves a cached answer, and a long-running
//!   server must not hand out records from a previous report;
//! * `use_hosts_file = Never` — `resolve4` in the checks is a DNS question, not getaddrinfo;
//! * `timeout = 2s`, `attempts = 2` — the oracle's `Resolver` options.
//!
//! The error mapping keeps the oracle's grouping ([`DnsError`]): NXDOMAIN and "no data" are
//! [`DnsError::NoRecords`]; SERVFAIL/REFUSED and everything transport-shaped are
//! [`DnsError::Transient`].

use std::future::Future;
use std::time::Duration;

use check_core::ports::{CaaRecord, DnsError, DnsResolver, MxRecord, TxtAnswer};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ResolveHosts, ResolverOpts};
use hickory_resolver::net::DnsError as HickoryDnsError;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::rdata::caa::CAA;
use hickory_resolver::proto::rr::{RData, RecordType};

/// The production DNS resolver.
pub struct SystemResolver {
    inner: TokioResolver,
}

impl SystemResolver {
    /// A resolver reading the system's DNS servers (`resolv.conf` / the Windows adapters).
    pub fn new() -> Result<Self, NetError> {
        let mut builder = TokioResolver::builder_tokio()?;
        let options: &mut ResolverOpts = builder.options_mut();
        options.timeout = Duration::from_secs(2);
        options.attempts = 2;
        options.cache_size = 0;
        options.use_hosts_file = ResolveHosts::Never;
        options.edns0 = true;
        Ok(Self {
            inner: builder.build()?,
        })
    }

    /// Ask for `name` as a fully qualified name: `_dmarc.hoelee.com.`
    fn fqdn(name: &str) -> String {
        if name.ends_with('.') {
            name.to_owned()
        } else {
            format!("{name}.")
        }
    }

    /// hickory's error → the oracle's `err.code` grouping.
    fn map_error(err: &NetError) -> DnsError {
        match err {
            NetError::Dns(HickoryDnsError::NoRecordsFound(no_records)) => {
                match no_records.response_code {
                    // NXDOMAIN: the name does not exist. Node: ENOTFOUND.
                    ResponseCode::NXDomain => DnsError::NotFound,
                    // The name exists, this type does not. Node: ENODATA.
                    ResponseCode::NoError => DnsError::NoRecords,
                    ResponseCode::ServFail => DnsError::Transient("ESERVFAIL".to_owned()),
                    ResponseCode::Refused => DnsError::Transient("EREFUSED".to_owned()),
                    _ => DnsError::Transient("ESERVFAIL".to_owned()),
                }
            }
            NetError::Dns(HickoryDnsError::ResponseCode(code)) => match code {
                ResponseCode::NXDomain => DnsError::NotFound,
                ResponseCode::ServFail => DnsError::Transient("ESERVFAIL".to_owned()),
                ResponseCode::Refused => DnsError::Transient("EREFUSED".to_owned()),
                _ => DnsError::Transient("ESERVFAIL".to_owned()),
            },
            NetError::Timeout => DnsError::Transient("ETIMEOUT".to_owned()),
            NetError::Io(io) if io.kind() == std::io::ErrorKind::ConnectionRefused => {
                DnsError::Transient("ECONNREFUSED".to_owned())
            }
            _ => DnsError::Transient("EAI_AGAIN".to_owned()),
        }
    }
}

/// One CAA record from hickory's shape to `node:dns`'s `{critical, issue, issuewild, iodef}`.
fn caa_record(caa: &CAA) -> CaaRecord {
    let value = String::from_utf8_lossy(&caa.value).into_owned();
    let mut record = CaaRecord {
        critical: Some(caa.flags()),
        ..CaaRecord::default()
    };
    match caa.tag.to_ascii_lowercase().as_str() {
        "issue" => record.issue = Some(value),
        "issuewild" => record.issuewild = Some(value),
        "iodef" => record.iodef = Some(value),
        _ => {}
    }
    record
}

impl DnsResolver for SystemResolver {
    fn resolve_txt(&self, name: &str) -> impl Future<Output = Result<TxtAnswer, DnsError>> + Send {
        let name = Self::fqdn(name);
        async move {
            let lookup = self
                .inner
                .lookup(name, RecordType::TXT)
                .await
                .map_err(|err| Self::map_error(&err))?;
            let mut answer: TxtAnswer = Vec::new();
            for record in lookup.answers() {
                if let RData::TXT(txt) = &record.data {
                    answer.push(
                        txt.txt_data
                            .iter()
                            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                            .collect(),
                    );
                }
            }
            Ok(answer)
        }
    }

    fn resolve_mx(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Vec<MxRecord>, DnsError>> + Send {
        let name = Self::fqdn(name);
        async move {
            let lookup = self
                .inner
                .lookup(name, RecordType::MX)
                .await
                .map_err(|err| Self::map_error(&err))?;
            let mut answer = Vec::new();
            for record in lookup.answers() {
                if let RData::MX(mx) = &record.data {
                    answer.push(MxRecord {
                        exchange: mx.exchange.to_utf8(),
                        priority: mx.preference,
                    });
                }
            }
            Ok(answer)
        }
    }

    fn resolve_a(&self, name: &str) -> impl Future<Output = Result<Vec<String>, DnsError>> + Send {
        let name = Self::fqdn(name);
        async move {
            let lookup = self
                .inner
                .lookup(name, RecordType::A)
                .await
                .map_err(|err| Self::map_error(&err))?;
            let mut answer = Vec::new();
            for record in lookup.answers() {
                if let RData::A(a) = &record.data {
                    answer.push(a.0.to_string());
                }
            }
            Ok(answer)
        }
    }

    fn resolve_caa(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Vec<CaaRecord>, DnsError>> + Send {
        let name = Self::fqdn(name);
        async move {
            // The oracle wraps the CAA walk in `withTimeout(resolver.resolveCaa(name), 3000)`
            // (W4 decision Q2(a)): a hung DNS server turns into the `dns_timeout` reason code
            // instead of stalling the whole check.
            self.with_timeout(
                async move {
                    let lookup = self
                        .inner
                        .lookup(name, RecordType::CAA)
                        .await
                        .map_err(|err| Self::map_error(&err))?;
                    let mut answer = Vec::new();
                    for record in lookup.answers() {
                        if let RData::CAA(caa) = &record.data {
                            answer.push(caa_record(caa));
                        }
                    }
                    Ok(answer)
                },
                3_000,
            )
            .await
        }
    }

    async fn with_timeout<'a, T, F>(&'a self, fut: F, timeout_ms: u64) -> Result<T, DnsError>
    where
        T: Send + 'a,
        F: Future<Output = Result<T, DnsError>> + Send + 'a,
    {
        match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
            Ok(result) => result,
            Err(_) => Err(DnsError::Other("dns_timeout".to_owned())),
        }
    }
}
