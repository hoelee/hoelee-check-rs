# hoelee-check-rs

Rust rewrite of the engine behind [`www.hoelee.com/check/`](https://www.hoelee.com/check/) — a free
domain health check for Malaysian small businesses: certificate, SPF/DKIM/DMARC, MTA-STS/TLS-RPT/BIMI,
redirect/HSTS/security headers, apex-vs-www consistency, compression/CAA/cookies/banner.

The Node 24 implementation (`hoelee-check`, zero npm dependencies) stays the **golden oracle**: its
recorded inputs and outputs are in [`fixtures/`](fixtures/), and the Rust code is diffed against it
field by field. See [`docs/adr/ADR-002-keep-node-as-oracle.md`](docs/adr/ADR-002-keep-node-as-oracle.md);
deliberate differences live in [`DEVIATIONS.md`](DEVIATIONS.md).

**Status: W4 complete** — workspace, wire contract, golden fixtures, CI, the `netguard` connector
(W2), and all six analysers: W3's `mail-auth` (132 pure + 9 live), `tls` (53 pure + 9 live),
`host-shape` (9 pure + 9 live); W4's `http` (3 pure + 9 live), `mail-transport` (24 pure + 9 live),
`hardening` (34 pure + 9 live). 255/255 pure cases and 9 domains × 6 checks replay green, with the
shared `dns[]`/`http[]`/`tls[]` pools drained. The axum server lands in W5.

## Workspace

| crate | what | lands |
|---|---|---|
| `crates/netguard` | the only way out: SSRF-pinned DNS/HTTP/TLS connector | W2 (landed) |
| `crates/check-core` | wire contract (`model`), port data models (`ports`), six pure analysers | W1 contract, W3/W4 analysers |
| `crates/check-cli` | `hoelee-check` — CLI; `hoelee-check schema` prints the contract schema | W1 (`schema`), W3+ |
| `crates/check-server` | `hoelee-check-server` — axum server, same routes and headers as Node | W5 |

v1 ships **six** checks — `mail-auth`, `mail-transport`, `tls`, `http`, `host-shape`, `hardening`.
`who-holds` (RDAP/WHOIS registrar prose) is deferred to Phase 2 and stays in the Node oracle's
recorded set only where a fixture already includes it (it does not; the recorder calls six checks).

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
  pure/<module>/<fn>/NNN.json   255 pure-function calls (args + oracle output), 31 functions
  node-source.sha256       sha256 of the oracle source at capture time (drift detection)
```

Re-record (network needed; the oracle repo is only read):

```bash
HOELEE_CHECK_NODE=~/src/hoelee-check node tools/record-fixtures.mjs
node tools/record-fixtures.mjs --pure-only     # pure cases against the existing live captures
```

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
| `crates/netguard/tests/connector_replay.rs` | 9 live domains: `tls` (via `inspectTls` + `http[]`), `host-shape` and `http` (via the recorded `httpPage` + image probe); `guardHop` is the real `netguard::guard_hop` |
| `crates/netguard/tests/mail_transport_replay.rs` | 9 live domains: `mail-transport` over recorded TXT answers plus the single policy fetch in `http[]` |
| `crates/netguard/tests/hardening_replay.rs` | 9 live domains: `hardening` over the recorded CAA walk plus its GET(s) |
| `crates/netguard/tests/full_replay.rs` | **W4 close-out gate**: all six checks, recorder order, one shared pool per domain — asserts initial pool counts, `Value ==` per check, and that `dns[]`/`http[]`/`tls[]` end empty |
| `crates/netguard/tests/golden_report.rs` | writes `docs/golden-report.md` only when `WRITE_GOLDEN_REPORT=1` (default `cargo test` has no side effects) |

`tests/golden.rs` checks that every `fixtures/live/*.json` still round-trips through `CheckResult`.

## Dev

```bash
cargo fmt --all --check
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo test --locked --offline --workspace     # tests never touch the network
cargo deny check
```

CI (`.github/workflows/ci.yml`): `cargo fetch --locked` first, then everything `--locked --offline`.

## Licence

MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
