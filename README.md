# hoelee-check-rs

Rust rewrite of the engine behind [`www.hoelee.com/check/`](https://www.hoelee.com/check/) — a free
domain health check for Malaysian small businesses: certificate, SPF/DKIM/DMARC, MTA-STS/TLS-RPT/BIMI,
redirect/HSTS/security headers, apex-vs-www consistency, compression/CAA/cookies/banner.

The Node 24 implementation (`hoelee-check`, zero npm dependencies) stays the **golden oracle**: its
recorded inputs and outputs are in [`fixtures/`](fixtures/), and the Rust code is diffed against it
field by field. See [`docs/adr/ADR-002-keep-node-as-oracle.md`](docs/adr/ADR-002-keep-node-as-oracle.md);
deliberate differences live in [`DEVIATIONS.md`](DEVIATIONS.md).

**Status: W6 complete — public-release candidate** (W5 sealed at `w5-sealed`) — workspace, wire contract, golden fixtures,
CI, the `netguard` connector (W2), all six analysers (W3/W4: 255/255 pure cases, 9 domains × 6
checks replaying green with the shared `dns[]`/`http[]`/`tls[]` pools drained) and the axum server
(W5): single-fallback dispatcher, TTL cache with FIFO eviction, per-IP rate limiter, 33 HTML pages
(oracle rendering + the W6.0 six-check copy table, 57 golden files), and the `pages`/`router` gates
below. W6.0 cleared the `who-holds` copy and regenerated `og.png` (`tools/make-og.py`);
The W5 live acceptance run (G5) is recorded in the private review archive.

## Workspace

| crate | what | lands |
|---|---|---|
| `crates/netguard` | the only way out: SSRF-pinned DNS/HTTP/TLS connector | W2 (landed) |
| `crates/check-core` | wire contract (`model`), port data models (`ports`), six pure analysers | W1 contract, W3/W4 analysers |
| `crates/check-cli` | `hoelee-check` — CLI; `hoelee-check schema` prints the contract schema | W1 (`schema`), W3+ |
| `crates/check-server` | `hoelee-check-server` — axum server, same routes, headers, pages, cache and rate limits as Node | W5 (landed) |

v1 ships **six** checks — `mail-auth`, `mail-transport`, `tls`, `http`, `host-shape`, `hardening`.
`who-holds` (RDAP/WHOIS registrar prose) is deferred to Phase 2; the pages no longer advertise it
(W6.0, DEVIATIONS #10 resolved).

## Wire contract

`crates/check-core/src/model.rs` is the contract, exported as JSON Schema in
[`docs/contract.schema.json`](docs/contract.schema.json) (`hoelee-check schema > docs/contract.schema.json`):

- `State` — `ok | warn | fail | not-evaluated`. `not-evaluated` is **not** an ordering over the
  other three; Node decides it per check (WAF 403, timeout, policy file unreadable).
  `State::worst_of(&findings)` mirrors Node `worstLevel(findings)` (`info` is a level, not a state).
- `Finding { level, code, message, fix? }`, `Evidence { label, value, note? }`.
- `CheckResult { id, state, summary, evidence, findings, checkedAt, fromCache, ms? }` — camelCase
  exactly like the Node object; `serde(flatten)` on the output; `ms` is timing, never in a golden diff.

## Golden fixtures

```
fixtures/
  live/<domain>.json       9 domains: every lookup/DNS answer, HTTP exchange, TLS handshake (with DER
                           chain) + the six check outputs the oracle produced at `now` = 2027-01-01T12:00Z
  pages/                    pointer to W5's HTML golden:
                            <name>.html (indexable pages, error pages, reports, synthetics),
                            inputs/<name>.json (exact report inputs fed to the fake runner),
                            http-extras/<domain>.json (oracle preview/redirects per live domain),
                            assets/ (style.css oracle copy, og.png from tools/make-og.py) and
                            meta.json (bad-input message)
  pure/<module>/<fn>/NNN.json   255 pure-function calls (args + oracle output), 31 functions
  node-source.sha256       sha256 of the oracle source at capture time (drift detection)
```

Re-record (the oracle repo is only read; `record-fixtures` needs the network, `record-pages` does
not — it renders recorded data at the frozen clock):

```bash
HOELEE_CHECK_NODE=/path/to/hoelee-check node tools/record-fixtures.mjs
node tools/record-fixtures.mjs --pure-only     # pure cases against the existing live captures
HOELEE_CHECK_NODE=/path/to/hoelee-check node tools/record-pages.mjs   # W6 HTML golden (offline)
python tools/make-og.py                                             # W6.0 1200×630 og.png
```

Every `.html` golden is oracle rendering passed through `tools/v1-copy.mjs` (`applyV1Copy`), the
counted W6.0 six-check copy table: each rule states its expected hit count and throws on a miss, so
the oracle stays the structural anchor for tags, escaping and classes while the v1 copy is an
explicit, auditable diff.

Notes baked into the fixtures:

- `http` exchanges keep Node's own `maxBytes` (`DEFAULT_MAX_BYTES` = 2 MB) — nothing is truncated by
  the recorder. `set-cookie` values are replaced with `REDACTED` (flags survive; the checks read flags).
- `httpPage` (what `checkHttp` fetched via `fetchFollowing`, which is not injectable) stores the body
  once at the top level, not a second time inside `final`.
- `timing` is dropped; `checkedAt` is not stored in `results` (the oracle mixes frozen and wall clock).
- The frozen clock is `now` = 1798804800000 = `2027-01-01T12:00:00.000Z` (asserted in `golden.rs`).
- Days-to-expiry is `Math.floor((validToMs - now) / 86_400_000)`. In Rust use `div_euclid`:
  a truncating `/` would report one second past expiry as `0` days instead of `-1`.

## netguard (W2)

A faithful port of the oracle's `src/lib/net-guard.mjs`; everything else in the workspace is pure.

- `parse_target` / `guard_hop` — the SSRF host/port matrix (blocked v4/v6 ranges, blocked host
  suffixes, 80/443 only, IP literals refused), fail closed.
- `resolve_public(&Target, &dyn Lookup, Duration) -> Resolved` — one lookup, any private answer
  poisons the host, IPv4 sorted first; `Resolved::pin() -> PinnedAddress` is the only way to obtain
  an address the dialers accept (see [`ADR-001`](docs/adr/ADR-001-pinned-address-typestate.md)).
- `request_once` / `fetch_following` — HTTP(S) at the pinned address; TLS chosen by **port** (443),
  redirects re-validated hop by hop, gzip/br/zlib decoded under a `maxBytes * 4` cap.
- `inspect_tls` — one pinned handshake with a diagnostic verifier, then the certificate verdict
  computed offline by the same strict WebPKI verifier the request path uses
  (see [`ADR-003`](docs/adr/ADR-003-certificate-verification.md)).
- Errors are `NetGuardError { code: HttpError, message, .. }` with the oracle's code strings
  (`check_core::HttpError`: 14 named codes + `Raw(String)` for codes the oracle passes through,
  e.g. `ENOTFOUND`).

Tests never touch the network: address/parse tables, a `Lookup` fake, loopback HTTP servers on
`127.0.0.1:0`, rcgen TLS servers, and an offline parity test that parses the DER chains recorded in
`fixtures/live/*.json` and compares them field by field (`read_certificates` ↔ the oracle's
`readCertificate()` output).

## check-core analysers (W3 + W4)

`check_core::checks::{mail_auth, tls, host_shape, http, mail_transport, hardening}` are pure ports of
the oracle modules of the same name; `check_core::ports` is the frozen seam (`DnsResolver`, `Connector`) so `check-core` never
touches the network — `netguard::NetGuard` / `netguard::SystemResolver` are the production
implementations, and the tests drive recorded fakes.

| test | what it proves |
|---|---|
| `crates/check-core/tests/pure_golden.rs` | every recorded pure call — 255 in all: 132 mail-auth, 24 mail-transport, 53 tls, 3 http, 9 host-shape, 34 hardening — matches `Value ==` |
| `crates/check-core/tests/replay.rs` | 9 live domains: `mail-auth` over the recorded `dns[]` exchange |
| `crates/netguard/tests/connector_replay.rs` | 9 live domains: `tls` (via `inspectTls` + `http[]`), `host-shape`, `http` (via the recorded `httpPage` + image probe), and W5's `check_http_with_extras` — the preview/redirects extras must equal the oracle's recorded `http-extras/<domain>.json` |
| `crates/netguard/tests/mail_transport_replay.rs` | 9 live domains: `mail-transport` over recorded TXT answers plus the single policy fetch in `http[]` |
| `crates/netguard/tests/hardening_replay.rs` | 9 live domains: `hardening` over the recorded CAA walk plus its GET(s) |
| `crates/netguard/tests/full_replay.rs` | **W4 close-out gate**: all six checks, recorder order, one shared pool per domain — asserts initial pool counts, `Value ==` per check, and that `dns[]`/`http[]`/`tls[]` end empty |
| `crates/netguard/tests/golden_report.rs` | writes `docs/golden-report.md` only when `WRITE_GOLDEN_REPORT=1` (default `cargo test` has no side effects) |
| `crates/check-server/tests/pages_golden.rs` | W5: 5 indexable pages, 5 error pages, 9 live reports × fresh/stale, 5 synthetic probe/missing-http reports — all byte-equal to `fixtures/pages/*.html`; oracle report inputs round-trip through `ReportEntry` |
| `crates/check-server/tests/routes_offline.rs` | W5: 23 route tests through `tower::ServiceExt::oneshot` with a fake runner and pinned clock — exact headers per route, 404/405 ordering, static assets, `/check/api/health` (six ids), `?d=` 302/400/429, report cache TTL `ttlFor(worst)`, stale semantics (cached report payload untouched, no quota spent), check-cache hits keeping `preview` + `fromCache`, timeout → `not-evaluated`, kept out of the check cache, six checks in parallel, semaphore cap + `durationMs` excluding queue wait, no singleflight |

`tests/golden.rs` checks that every `fixtures/live/*.json` still round-trips through `CheckResult`.

## Server (W5)

`crates/check-server` is a 1:1 port of the oracle's `server.mjs`, `pages.mjs`, `lib/html.mjs`,
`lib/cache.mjs` and `lib/ratelimit.mjs`:

```bash
PORT=8080 cargo run --locked --offline -p check-server   # http://127.0.0.1:8080/check/
PORT=8080 HOST=127.0.0.1 APP_VERSION=1.0.0 APP_COMMIT=$(git rev-parse --short HEAD) \
  CHECK_TIMEOUT_MS=25000 MAX_CONCURRENT_REPORTS=8 cargo run --offline -p check-server
```

- **Routing** is a single `Router::new().fallback(dispatch)` — no axum per-path routes, because the
  oracle answers 405 (`allow: GET, HEAD`, before routing) on every non-GET/HEAD, 404 "Not here"
  outside `/check`, and serves HEAD with a content-length but no body. Unknown paths under
  `/check` return 404 "Page not found".
- **Reports** live under `/check/report/<host>`: the full `PaidReport` (six checks, each cached for
  `ttlFor(state)` — 1 h clean, 5 min otherwise — with preview/redirects carried alongside) is cached
  for `ttlFor(worst(results))`. Cached hits render the stale page without spending rate-limit quota;
  `?fresh=1` drops every per-check cache entry and re-runs (still subject to the limiter).
- **Budgets** (DEVIATIONS #12): `CHECK_TIMEOUT_MS=25000` per check via `tokio::time::timeout`
  inside the cache producer (a timeout returns `Err` → never cached, rendered as the oracle's
  `not-evaluated` fallback), `MAX_CONCURRENT_REPORTS=8` via `Semaphore` (permits released when checks
  finish; `durationMs` starts after the permit is acquired). No singleflight, like the oracle.
- **Rate limiting** is `perMinute=10`, `perDay=100` per `X-Forwarded-For` first hop (else socket IP,
  else `unknown`), relative windows, 10-minute sweep — `lib/ratelimit.mjs` line for line.
- **Pages** are literal transcriptions of `pages.mjs`/`lib/html.mjs` with the W6.0 six-check copy
  diff (no `who-holds` card/section, six-check hero/CTA/report meta). HTML golden = oracle rendering
  + `tools/v1-copy.mjs` (DEVIATIONS #10 resolved).
- Route/header details and the W5 caveats are in [`docs/WEBUI.md`](docs/WEBUI.md).
- Release binary/memory/latency measurements and reproduction commands are in
  [`docs/benchmarks.md`](docs/benchmarks.md).

## Dev

```bash
cargo fmt --all --check
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo test --locked --offline --workspace     # tests never touch the network
cargo deny check
```

CI runs the same gates on GitHub Actions (`.github/workflows/ci.yml`) and Gitea Actions
(`.gitea/workflows/ci.yml`). Both `cargo fetch --locked` first, then everything `--locked --offline`;
a purity step asserts `check-core`'s direct dependencies are only `schemars`, `serde`, `thiserror` and
`url`, and its normal graph has no I/O stack. The Gitea workflow keeps its clone host in the repo
secret `CLONEHOST`, so the workflow file carries no LAN address.

## Licence

MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).

Third-party dependencies are checked by `cargo deny check` against `deny.toml`. The allowed licence
expressions are MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC,
Unicode-3.0 and Zlib. One per-crate exception allows CDLA-Permissive-2.0 for `webpki-roots` (it
embeds Mozilla's root store). Notable cases: `ring` is `Apache-2.0 AND ISC`; the `url` → `idna` →
ICU and `unicode-ident` chain carries Unicode-3.0; `rustls`/`rustls-webpki` are ISC/MIT/Apache-2.0.
The lockfile pins 244 packages at W6; `cargo deny check` passes advisories, bans, licences and
sources.
