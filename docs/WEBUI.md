# WEBUI — `check-server` routes, headers and limits (W5)

The axum server is a port of the oracle's `src/server.mjs`. This page is the reference a reviewer
(or the W6 deployment checklist) can diff against `deploy/check.nginx.conf` and the live Node
service. Everything below is asserted offline by `crates/check-server/tests/routes_offline.rs`
unless marked *live acceptance*.

## Environment

| variable | default | meaning |
|---|---|---|
| `PORT` | `3000` | listen port |
| `HOST` | `0.0.0.0` | listen address |
| `APP_VERSION` | `1.0.0` | shown in `/api/health` and the startup line |
| `APP_COMMIT` | `dev` | shown in `/api/health` and the startup line |
| `CHECK_TIMEOUT_MS` | `25000` | per-check timeout; a timeout is never cached (DEVIATIONS #12) |
| `MAX_CONCURRENT_REPORTS` | `8` | reports computing at once; excess requests wait for a permit |

Startup prints exactly:

```
hoelee-check <VERSION> (<COMMIT>) on http://<HOST>:<PORT>/check/ — checks loaded: mail-auth, mail-transport, tls, http, host-shape, hardening
```

`SIGINT`/`SIGTERM` trigger graceful shutdown with a 5-second forced exit, like the oracle.

## Dispatch order (`Router::new().fallback(dispatch)`)

| # | condition | answer |
|---|---|---|
| 1 | path outside `/check` (not `/check`, not `/check/...`) | `404` "Not here" page — HTML defaults, **no** `cache-control` |
| 2 | method not `GET`/`HEAD` | `405`, body `Method not allowed`, `allow: GET, HEAD` — before any route is known |
| 3 | `/check/assets/style.css`, `/check/assets/og.png` | `200`, asset bytes, only 4 headers (see below) |
| 4 | `/check/api/health` | `200` JSON `{"ok":true,"version":…,"commit":…,"checks":["mail-auth","mail-transport","tls","http","host-shape","hardening"]}`, `content-type: application/json; charset=utf-8`, `cache-control: no-store` |
| 5 | `?d=<non-empty>` on `/check`, `/check/`, `/check/ssl/`, `/check/spf-dkim-dmarc/`, `/check/headers/` | rate-limit hit first; then `parseTarget` → `302` `location: /check/report/<encodeURIComponent(host)>` or `400` "That is not a domain we can check" (`cache-control: no-store`) |
| 6 | `/check/`, `/check/ssl/`, `/check/spf-dkim-dmarc/`, `/check/headers/`, `/check/about/` | `200` page, `cache-control: public, max-age=600` |
| 7 | `/check/report/<encoded host>[/…]` | see "Report route" |
| 8 | anything else under `/check` | `404` "Page not found" page — HTML defaults, no `cache-control` |

`HEAD` returns the same status and headers (including the GET body's `content-length`) with an
empty body on every route.

## Header sets

**HTML defaults** (pages, error pages, `/api/health`, `405`):

```
content-type: text/html; charset=utf-8   (health: application/json; charset=utf-8)
content-length: <bytes>
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
x-frame-options: DENY
content-security-policy: default-src 'none'; img-src 'self' https: data:; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'
```

Caller extras override defaults by name (e.g. `cache-control: no-store` on 400/429/500 and health;
`retry-after` on 429; `allow` on 405).

**Static assets** carry exactly four headers and none of the security headers:

```
content-type: text/css; charset=utf-8 | image/png
content-length: <bytes>
cache-control: public, max-age=86400
x-content-type-options: nosniff
```

**Redirect (`?d=`)** carries exactly three headers and no body:

```
location: /check/report/<host>
content-length: 0
cache-control: no-store
```

**Report** extras on top of the HTML defaults:

```
cache-control: public, max-age=300
x-robots-tag: noindex, nofollow
```

## Report route

- The encoded host is decoded with a strict `decodeURIComponent` equivalent; a malformed escape
  (`%ZZ`, truncated `%2`, bad UTF-8) reproduces the oracle's uncaught `URIError` → `500`
  "Something went wrong" page with `cache-control: no-store`.
- Trailing slashes are trimmed **after** decoding. The host goes through `netguard::parse_target`;
  failures → `400` "That is not a domain we can check" (`cache-control: no-store`).
- `fresh=1` (first value exactly `"1"`) skips the report cache and drops each `check:<id>:<host>`
  entry before running.
- Cache hit (not fresh): `200`, stale page (`· served from a short-lived cache`), **no rate-limit
  hit**, no checks run, the cached `paid` object (`checkedAt`, `durationMs`, `agent`, each check's
  `ms`) untouched.
- Otherwise: rate-limit hit → `429` "Too many checks from this connection" (`retry-after`,
  `cache-control: no-store`) → wait for a concurrency permit → run the six checks in parallel
  (`tokio::join!`) with each cached individually under `check:<id>:<host>` for `ttlFor(state)`
  (1 h `ok`, 5 min otherwise) → cache the whole report for `ttlFor(worst(results))` → release the
  permit → render. `durationMs` excludes permit wait. Logs one line:
  `[check] <host> <id>=<state> … <ms>ms`.
- A check that exceeds `CHECK_TIMEOUT_MS` renders as the oracle's `not-evaluated` fallback
  (`summary` = "That site did not answer in time, so this part was skipped.", evidence
  `Reason: timeout`, one `info` finding `timeout`, `ms: 0`) and is not cached.

## Cache and limiter constants

| constant | value | source |
|---|---|---|
| cache cap | `5000` entries per cache (check cache and report cache separately), FIFO eviction by insertion order; updating an existing key does not move it | `lib/cache.mjs` |
| check TTL | `3_600_000` if `state == ok`, else `300_000` | `ttlFor` |
| report TTL | `ttlFor(worst(results))` (ordering: `ok < warn < fail`, `not-evaluated` decides via the check) | `server.mjs` |
| rate limit | `10` per minute, `100` per day, windows relative to the first hit; 429 `retry-after = max(1, ceil(ms / 1000))`; sweep every 10 min | `lib/ratelimit.mjs` |
| client IP | first `X-Forwarded-For` entry (trimmed); empty first hop falls back to the socket address, else `unknown` (DEVIATIONS #14) | `clientIp()` |

## Deliberate differences

See `DEVIATIONS.md` #10–#14:

- #10 `who-holds` copy was cleared in W6.0 (hero/trust-flow/cards/CTA, about budget, report meta, `og.png`); the check itself stays deferred
  and `/api/health.checks` lists the six real ids — **must change before public launch**.
- #11 `preview`/`redirects` travel in `HttpExtras`; `CheckResult` / `docs/contract.schema.json`
  unchanged.
- #12 `CHECK_TIMEOUT_MS` / `MAX_CONCURRENT_REPORTS` / no singleflight.
- #13 check-cache hits keep the whole `ReportEntry` (output + extras) and set `fromCache: true`.
- #14 a blank first `X-Forwarded-For` hop falls back to the socket address instead of the oracle's empty-string bucket (Neon W5 review).

## Offline tests

- `cargo test -p check-server` — unit tests (clock, cache, rate limit, strict decode, config).
- `crates/check-server/tests/pages_golden.rs` — 33 HTML pages byte-equal to `fixtures/pages/*.html` (oracle rendering + `tools/v1-copy.mjs` six-check copy table).
- `crates/check-server/tests/routes_offline.rs` — 23 route/behaviour tests through
  `tower::ServiceExt::oneshot` with a fake runner and the fixture clock.
