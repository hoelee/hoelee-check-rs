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
//! * `timeout = 2s`, `attempts = 2` — the oracle's `Resolver` options;
//! * `try_tcp_on_error = true` — when a UDP answer comes back truncated (bit TC set, common for
//!   large TXT sets such as `zoho.com`), retry the same question over TCP. Node's c-ares does
//!   this automatically.
//!
//! One hickory resolver is built **per system nameserver** and queried in order, like c-ares
//! walking its server list: `hickory-resolver 0.26.4` returns `NetError::Truncated` for every
//! truncated UDP answer as soon as the config lists more than one server (the pool's TCP retry
//! gives up instead of moving to the next server), so a multi-server resolver breaks `zoho.com`'s
//! nested SPF TXT chain — caught by the W5 live acceptance diff on `hoelee.com`. A definitive
//! `NXDOMAIN`/`NoError/NoRecords` answer stops the walk; transport-shaped errors try the next
//! server and the last error is mapped as before.
//!
//! The error mapping keeps the oracle's grouping ([`DnsError`]): NXDOMAIN and "no data" are
//! [`DnsError::NoRecords`]; SERVFAIL/REFUSED and everything transport-shaped are
//! [`DnsError::Transient`].

use std::future::Future;
use std::time::Duration;

use check_core::ports::{CaaRecord, DnsError, DnsResolver, MxRecord, TxtAnswer};
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::DnsError as HickoryDnsError;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::rdata::caa::CAA;
use hickory_resolver::proto::rr::{RData, RecordType};

/// The production DNS resolver.
pub struct SystemResolver {
    inners: Vec<hickory_resolver::TokioResolver>,
}

impl SystemResolver {
    /// A resolver reading the system's DNS servers (`resolv.conf` / the Windows adapters), one
    /// single-server hickory resolver per nameserver in list order.
    pub fn new() -> Result<Self, NetError> {
        let (config, _) = hickory_resolver::system_conf::read_system_conf()?;
        let domain = config.domain().cloned();
        let search = config.search().to_vec();
        let servers: Vec<NameServerConfig> = config.name_servers().to_vec();
        let mut inners = Vec::with_capacity(servers.len());
        // hickory-resolver 0.26.4: with >=2 nameservers in the config, a truncated UDP answer
        // fails with NetError::Truncated instead of retrying over TCP. Re-check when upgrading
        // hickory: one lookup against a multi-NS config must resolve TXT zoho.com (~27 answers).
        for server in servers {
            let single = ResolverConfig::from_parts(domain.clone(), search.clone(), vec![server]);
            let mut builder = hickory_resolver::TokioResolver::builder_with_config(
                single,
                TokioRuntimeProvider::default(),
            );
            let options: &mut ResolverOpts = builder.options_mut();
            options.timeout = Duration::from_secs(2);
            options.attempts = 2;
            options.cache_size = 0;
            options.use_hosts_file = ResolveHosts::Never;
            options.edns0 = true;
            options.try_tcp_on_error = true;
            inners.push(builder.build()?);
        }
        if inners.is_empty() {
            let mut builder = hickory_resolver::TokioResolver::builder_tokio()?;
            let options: &mut ResolverOpts = builder.options_mut();
            options.timeout = Duration::from_secs(2);
            options.attempts = 2;
            options.cache_size = 0;
            options.use_hosts_file = ResolveHosts::Never;
            options.edns0 = true;
            options.try_tcp_on_error = true;
            inners.push(builder.build()?);
        }
        Ok(Self { inners })
    }

    /// One question against the system nameservers in order. A definitive NXDOMAIN / NODATA
    /// answer is final; timeout, refusal, SERVFAIL and truncation move to the next server.
    async fn lookup(&self, fqdn: &str, record_type: RecordType) -> Result<Lookup, NetError> {
        let mut last: Option<NetError> = None;
        for inner in &self.inners {
            match inner.lookup(fqdn, record_type).await {
                Ok(lookup) => return Ok(lookup),
                Err(err) => {
                    let definitive = matches!(
                        &err,
                        NetError::Dns(HickoryDnsError::NoRecordsFound(no_records))
                            if matches!(
                                no_records.response_code,
                                ResponseCode::NXDomain | ResponseCode::NoError
                            )
                    );
                    if definitive {
                        return Err(err);
                    }
                    last = Some(err);
                }
            }
        }
        Err(last.unwrap_or(NetError::Timeout))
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
                .lookup(&name, RecordType::TXT)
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
                .lookup(&name, RecordType::MX)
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
                .lookup(&name, RecordType::A)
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
                        .lookup(&name, RecordType::CAA)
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
