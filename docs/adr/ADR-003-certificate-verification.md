# ADR-003 — Certificate verification: strict handshake for requests, offline WebPKI verdict for `inspect_tls`

- Status: accepted
- Context: W2 (`netguard`), TLS data capture and verification

## Context

The oracle does two different things with TLS:

- `requestOnce` / `fetchFollowing`: a normal strict HTTPS request (`rejectUnauthorized: true`).
  A bad certificate fails the request: `CERT_HAS_EXPIRED` → `tls_expired`, a self-signed / unknown
  chain / name mismatch → `tls_invalid`.
- `inspectTls`: `tls.connect({ rejectUnauthorized: false })` — it must complete the handshake even
  for a broken certificate, then report `socket.authorized` and `socket.authorizationError`
  (OpenSSL's spelling, e.g. `DEPTH_ZERO_SELF_SIGNED_CERT`) plus the chain.

Doing the same in Rust with rustls needs a custom verifier for the inspect path, and that verifier
must not become a second, subtly different verification rulebook.

## Decision

1. **Strict path uses rustls' stock WebPKI verifier.** `ClientConfig::builder_with_provider(ring)`
   → `with_root_certificates(webpki-roots)` → `with_no_client_auth()`. No ALPN is offered (Node's
   `https.request` does not offer one either). One shared `ClientConfig` per process
   (`OnceLock<Result<Arc<ClientConfig>, String>>`).
2. **Inspect path is a two-stage verification.** `DiagnosticVerifier` (private to `tls.rs`) returns
   `ServerCertVerified::assertion()` from `verify_server_cert` but still verifies the handshake
   signature (`verify_tls12_signature`/`verify_tls13_signature` delegate to the ring provider) and
   delegates `supported_verify_schemes()` to
   `provider.signature_verification_algorithms.supported_schemes()` — without that delegation the
   TLS 1.3 extension is empty and every handshake fails.
3. **The verdict is computed offline by the strict verifier, on the chain read off the same
   socket.** After the diagnostic handshake, the chain DER is copied out of
   `tls_stream.get_ref().1.peer_certificates()` and passed to
   `WebPkiServerVerifier::verify_server_cert(leaf, intermediates, &server_name, &[], UnixTime::now())`.
   `Ok` → `authorized = true`; `Err` → `authorized = false` and an OpenSSL-flavoured
   `authorizationError` (`CERT_HAS_EXPIRED`, `ERR_TLS_CERT_ALTNAME_INVALID`, `CERT_NOT_YET_VALID`,
   `DEPTH_ZERO_SELF_SIGNED_CERT` when the leaf is self-issued, else `UNABLE_TO_VERIFY_LEAF_SIGNATURE`).
   Both paths therefore use the same WebPKI rules; only the timing differs.
4. **The chain is returned exactly as the server sent it** (leaf-first). Real servers often omit
   the trust anchor root; nothing is synthesised or patched in.
5. **`signatureAlgorithm` is always `None`.** Node's `getPeerCertificate()` has no `sigalg`, so
   every recorded fixture has `null` (confirmed by running `node -e` against the oracle; F5).
   `x509-parser` could fill the field, but parity wins: the field stays `Option<String>` so a
   later ticket (after W6) can populate it without a breaking change.
6. **Names keep the oracle's shape.** `subject` / `issuer` are ordered attribute lists (duplicates
   kept — Node turns a repeated `OU` into an array under the first position); `subjectAltName` is
   split on `","` with OpenSSL's prefixes (`DNS:`, `IP Address:`, `email:`, `URI:`).

## Consequences

- One verdict implementation; `inspect_tls` and the strict request path can never disagree about
  what "a valid certificate for this name" means.
- No `Arc<Mutex<Captured>>` shared between verifier and handshake: the chain is a value read after
  the fact.
- rustls 0.23.48+ marks the *ring* provider deprecated ("no support for post-quantum algorithms").
  `crypto_provider()` carries `#[allow(deprecated)]` with that reason: ring is pure Rust (no cmake,
  licence already allowed) and a checker does not need PQ suites. Revisit with the rustls default
  provider change, not before.
- Live handshakes can fail on a certificate rustls rejects but OpenSSL accepts (e.g. a chain with
  a non-critical basicConstraints quirk). Such a failure surfaces as `tls_invalid`; the fixture
  parity test pins the recorded chains, not this edge.

## Alternatives considered

- **`rejectUnauthorized: false` equivalent + `danger::ServerCertVerifier` that returns Ok for
  everything** (including the signature) — a handshake that verifies nothing is a different
  machine, and a MITM could feed us any cert this tool would then describe; rejected.
- **Two separate verifiers (strict + a "lenient" OpenSSL-like checker)** — two rulebooks drift;
  Neon review (design decision #6) chose two stages, one verdict.
- **`webpki` directly** — more code for the same verdict; rustls already wraps it.
