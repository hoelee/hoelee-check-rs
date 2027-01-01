//! Deadlines and the Node `translateError` table.

use std::future::Future;
use std::time::Duration;

use check_core::ports::HttpError;
use tokio::time::Instant;

use crate::error::NetGuardError;

/// One request's wall clock:
/// - [`Budget::idle`] is Node's `socket.setTimeout(timeoutMs)` — no progress for `timeout` ms;
/// - [`Budget::outer`] is Node's `withTimeout(..., timeoutMs + 500)` — the whole call.
pub(crate) struct Budget {
    outer: Instant,
    idle: Duration,
}

impl Budget {
    pub(crate) fn new(timeout_ms: u64) -> Self {
        Self {
            outer: Instant::now() + Duration::from_millis(timeout_ms + 500),
            idle: Duration::from_millis(timeout_ms),
        }
    }

    /// One step under the socket idle timer.
    pub(crate) async fn idle<F: Future>(
        &self,
        future: F,
        message: &'static str,
    ) -> Result<F::Output, NetGuardError> {
        match tokio::time::timeout(self.idle, future).await {
            Ok(value) => Ok(value),
            Err(_) => Err(NetGuardError::new(HttpError::Timeout, message)),
        }
    }

    /// The whole call under the outer deadline (`timeout + 500 ms`).
    pub(crate) async fn outer<F: Future>(
        &self,
        future: F,
        message: &'static str,
    ) -> Result<F::Output, NetGuardError> {
        match tokio::time::timeout_at(self.outer, future).await {
            Ok(value) => Ok(value),
            Err(_) => Err(NetGuardError::new(HttpError::Timeout, message)),
        }
    }
}

/// Node `translateError()` for socket/TLS failures.
pub(crate) fn map_io_error(err: &std::io::Error) -> NetGuardError {
    if err.kind() == std::io::ErrorKind::ConnectionRefused {
        return NetGuardError::new(HttpError::Refused, "The server refused the connection.");
    }
    if err.kind() == std::io::ErrorKind::TimedOut {
        return NetGuardError::new(HttpError::Timeout, "The site did not answer in time.");
    }
    if let Some(inner) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return map_tls_error(inner);
    }
    NetGuardError::new(HttpError::RequestFailed, err.to_string())
}

/// rustls handshake errors → the oracle's `translateError()` codes.
///
/// The oracle's list is exact: `CERT_HAS_EXPIRED` → `tls_expired`; `DEPTH_ZERO_SELF_SIGNED_CERT`,
/// `SELF_SIGNED_CERT_IN_CHAIN`, `UNABLE_TO_VERIFY_LEAF_SIGNATURE` and `ERR_TLS_CERT_ALTNAME_INVALID`
/// → `tls_invalid`; **everything else** → `request_failed`. In particular a not-yet-valid
/// certificate is `request_failed` in the oracle, not `tls_invalid`, so rustls'
/// `NotValidYet` must not be folded into `tls_invalid` here.
pub(crate) fn map_tls_error(err: &rustls::Error) -> NetGuardError {
    if let rustls::Error::InvalidCertificate(cert) = err {
        return match cert {
            rustls::CertificateError::Expired | rustls::CertificateError::ExpiredContext { .. } => {
                NetGuardError::new(
                    HttpError::TlsExpired,
                    "The certificate on that site has expired.",
                )
            }
            rustls::CertificateError::UnknownIssuer
            | rustls::CertificateError::NotValidForName
            | rustls::CertificateError::NotValidForNameContext { .. } => NetGuardError::new(
                HttpError::TlsInvalid,
                "The certificate on that site could not be verified.",
            ),
            _ => NetGuardError::new(HttpError::RequestFailed, err.to_string()),
        };
    }
    NetGuardError::new(HttpError::RequestFailed, err.to_string())
}
