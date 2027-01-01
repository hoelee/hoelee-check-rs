//! [`NetGuard`] — the production [`Connector`]: netguard's own functions behind the port trait
//! the checks talk to.
//!
//! A spec carries only what the caller made explicit (`RequestSpec { method: "HEAD",
//! timeout_ms: Some(5000), .. }` mirrors the oracle's `{method:'HEAD', timeoutMs:5000}`); `None`
//! fields fall back to netguard's defaults.

use check_core::ports::{
    Connector, FetchResult, FollowSpec, HttpResponse, InspectSpec, NetGuardError, RequestSpec,
    TlsInfo,
};

use crate::http::{
    DEFAULT_ACCEPT, DEFAULT_MAX_BYTES, DEFAULT_TIMEOUT_MS, DEFAULT_USER_AGENT, FollowOptions,
    MAX_REDIRECTS, RequestOptions,
};
use crate::{
    DEFAULT_TLS_TIMEOUT_MS, InspectOptions, fetch_following, guard_hop, inspect_tls, request_once,
};

/// The production connector.
#[derive(Debug, Clone, Copy, Default)]
pub struct NetGuard;

impl Connector for NetGuard {
    async fn request_once(
        &self,
        url: &str,
        spec: &RequestSpec<'_>,
    ) -> Result<HttpResponse, NetGuardError> {
        let options = RequestOptions {
            method: spec.method,
            accept: spec.accept.unwrap_or(DEFAULT_ACCEPT),
            accept_encoding: spec.accept_encoding.unwrap_or("identity"),
            user_agent: spec.user_agent.unwrap_or(DEFAULT_USER_AGENT),
            timeout_ms: spec.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
            max_bytes: spec.max_bytes.unwrap_or(DEFAULT_MAX_BYTES),
            lookup: None,
        };
        request_once(url, &options).await
    }

    async fn fetch_following(
        &self,
        url: &str,
        spec: &FollowSpec<'_>,
    ) -> Result<FetchResult, NetGuardError> {
        let options = FollowOptions {
            lookup: None,
            max_redirects: spec.max_redirects.unwrap_or(MAX_REDIRECTS),
            timeout_ms: spec.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
            max_bytes: spec.max_bytes.unwrap_or(DEFAULT_MAX_BYTES),
            user_agent: spec.user_agent,
        };
        fetch_following(url, &options).await
    }

    async fn inspect_tls(&self, host: &str, spec: &InspectSpec) -> Result<TlsInfo, NetGuardError> {
        let options = InspectOptions {
            port: spec.port.unwrap_or(443),
            timeout_ms: spec.timeout_ms.unwrap_or(DEFAULT_TLS_TIMEOUT_MS),
            lookup: None,
        };
        inspect_tls(host, &options).await
    }

    fn guard_hop(&self, next_url: &str) -> Option<NetGuardError> {
        guard_hop(next_url)
    }
}
