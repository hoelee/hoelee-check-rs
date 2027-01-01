//! DNS resolution with fail-closed validation — Node `resolvePublic`.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use check_core::ports::HttpError;

use crate::error::{LookupError, NetGuardError};
use crate::guard::{Policy, Target};

/// The oracle's DNS budget: `resolvePublic(host, { timeoutMs = 4000 })`.
pub const DNS_TIMEOUT_MS: u64 = 4000;

/// One address answer. `family` is 4 or 6 — kept explicitly because the oracle's answers carry
/// it and `HttpResponse.family` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub ip: IpAddr,
    pub family: u8,
}

impl Answer {
    pub fn from_ip(ip: IpAddr) -> Self {
        let family = if ip.is_ipv4() { 4 } else { 6 };
        Self { ip, family }
    }
}

/// The resolver seam. Implementations return every A/AAAA answer (order does not matter: IPv4 is
/// sorted first later) or a [`LookupError`].
pub trait Lookup: Send + Sync {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Answer>, LookupError>> + Send + 'a>>;
}

/// getaddrinfo via `tokio::net::lookup_host` — the same path curl and a browser take: honours the
/// OS cache and hosts file, and returns v4 and v6 answers in one call.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemLookup;

impl Lookup for SystemLookup {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Answer>, LookupError>> + Send + 'a>> {
        Box::pin(async move {
            match tokio::net::lookup_host((host, 0)).await {
                Ok(addrs) => Ok(addrs.map(|sa| Answer::from_ip(sa.ip())).collect()),
                Err(err) => Err(classify_lookup_error(&err)),
            }
        })
    }
}

/// getaddrinfo failures do not carry a portable code: classify on the kind plus the libc text
/// (glibc / musl / Windows), conservatively.
fn classify_lookup_error(err: &std::io::Error) -> LookupError {
    let text = err.to_string();
    if err.kind() == std::io::ErrorKind::NotFound
        || text.contains("No such host")
        || text.contains("Name or service not known")
        || text.contains("nodename nor servname")
    {
        return LookupError::NotFound;
    }
    if text.contains("Temporary failure")
        || text.contains("try again")
        || text.contains("EAI_AGAIN")
        || text.contains("timed out")
    {
        return LookupError::Transient(None);
    }
    LookupError::Other("EAI_FAIL".to_string())
}

/// A non-empty, fully validated answer set — construction is private to this module, so any
/// `Resolved` that exists has passed every address through the block list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    target: Target,
    first: Answer,
    rest: Vec<Answer>,
}

impl Resolved {
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// The answer that will be dialled: `addresses[0]` after the IPv4-first sort.
    pub fn first(&self) -> Answer {
        self.first
    }

    pub fn answers(&self) -> Vec<Answer> {
        std::iter::once(self.first)
            .chain(self.rest.iter().copied())
            .collect()
    }

    pub fn len(&self) -> usize {
        1 + self.rest.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// The one address this request is allowed to dial. Only takes `answers[0]` — the oracle
    /// never falls back to the second answer (one failure is one failure, not a retry on another
    /// IP).
    pub fn pin(&self) -> PinnedAddress {
        PinnedAddress {
            target: self.target.clone(),
            answer: self.first,
        }
    }
}

/// A validated address bound to the host name and port it was validated for. Fields are private
/// and only [`Resolved::pin`] produces one — the dialers in this crate take nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedAddress {
    target: Target,
    answer: Answer,
}

impl PinnedAddress {
    pub fn host(&self) -> &str {
        self.target.host().as_str()
    }

    pub fn port(&self) -> u16 {
        self.target.port()
    }

    pub fn ip(&self) -> IpAddr {
        self.answer.ip
    }

    pub fn family(&self) -> u8 {
        self.answer.family
    }

    pub(crate) fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.answer.ip, self.target.port())
    }
}

/// Node `resolvePublic(host)`: resolve, refuse an empty answer set, refuse the host when **any**
/// answer is private (a mixed public+private answer set is a rebinding attempt, not a mistake),
/// then sort IPv4 first.
pub async fn resolve_public(
    target: &Target,
    lookup: &dyn Lookup,
    timeout: Duration,
) -> Result<Resolved, NetGuardError> {
    resolve_public_with(target, lookup, timeout, &Policy::PRODUCTION).await
}

pub(crate) async fn resolve_public_with(
    target: &Target,
    lookup: &dyn Lookup,
    timeout: Duration,
    policy: &Policy,
) -> Result<Resolved, NetGuardError> {
    let answers = match tokio::time::timeout(timeout, lookup.lookup(target.host().as_str())).await {
        Err(_) => {
            return Err(NetGuardError::new(
                HttpError::DnsTimeout,
                "That took too long.",
            ));
        }
        // resolvePublic() does not run lookup errors through translateError(): the raw code
        // (ENOTFOUND, EAI_AGAIN, …) travels on as HttpError::Raw.
        Ok(Err(err)) => {
            let code = err.code().to_owned();
            return Err(NetGuardError::new(HttpError::Raw(code.clone()), code));
        }
        Ok(Ok(answers)) => answers,
    };

    let addresses: Vec<Answer> = answers
        .into_iter()
        .filter(|answer| answer.family == 4 || answer.family == 6)
        .collect();
    if addresses.is_empty() {
        return Err(NetGuardError::new(
            HttpError::DnsNxDomain,
            "That domain did not resolve.",
        ));
    }

    for answer in &addresses {
        if !policy.allows_address(answer.ip) {
            return Err(NetGuardError::new(
                HttpError::PrivateAddress,
                "That domain points at a private address.",
            ));
        }
    }

    let mut sorted = addresses;
    sorted.sort_by_key(|answer| if answer.family == 4 { 0u8 } else { 1u8 });
    let mut iter = sorted.into_iter();
    let Some(first) = iter.next() else {
        return Err(NetGuardError::new(
            HttpError::DnsNxDomain,
            "That domain did not resolve.",
        ));
    };
    Ok(Resolved {
        target: target.clone(),
        first,
        rest: iter.collect(),
    })
}
