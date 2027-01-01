# Deviations from the Node oracle (deliberate, each asserted by a test)

`ADR-002` says: where the Rust code intentionally differs from `hoelee-check`, the difference is
written down here and covered by a test. Everything else must match the recorded fixtures.

| # | Area | Node oracle | Rust | Why / test |
|---|---|---|---|---|
| 1 | Decompression limit | `zlib.unzip` has no output cap | decoded stream is `Read::take(max_bytes * 4 + 1)`; crossing the cap counts as "could not decode" → response is still `Ok`, `decoded_bytes = None` | zip-bomb guard (Neon design hard spot #4). `request_once_refuses_a_decompression_bomb` |
| 2 | Response head size | Node `http` has no explicit cap | hyper `max_header_size = 16 KiB` → `request_failed` | memory guard (Neon ruling #8). `request_once_rejects_a_response_head_over_16_kib` |
| 3 | Unparseable `Location` | `new URL(loc, res.url)` throws a `TypeError` (not a `NetGuardError`) | the 3xx is returned as the final response (`Ok(FetchResult)`) with its hop recorded | no panic, and no fake `bad_input` code (Neon ruling #7). `fetch_following_treats_an_unreadable_location_as_final` |
| 4 | `resolvePublic()` lookup errors | raw `err.code` (`ENOTFOUND`) propagated | `HttpError::Raw("ENOTFOUND")` — same string, case preserved | keeps `sifumail.com`'s recorded `(enotfound)` summary reproducible (design hard spot #2). `resolve_public_keeps_raw_lookup_codes` |
| 5 | Live TLS chain length | `getPeerCertificate(true)` walks `issuerCertificate` to the end; when verification succeeds OpenSSL appends the **trust-store root** even if the server never sent it (measured 2027-01-01: `github.com`, `www.hoolee.com` → Node chain 5, `openssl s_client -showcerts` wire chain 4 — actually `www.hoelee.com`) | `read_certificates()` returns only the DER the server sent (`peer_certificates()`), leaf-first | observable: for servers that do not send their root, `chain.length` is one shorter than Node's. The recorded fixtures are **not** affected (their chain came from the same Node walk, whose DER list matched the wire count: google.com 3, microsoft.com 4, example.com 4). W3's TLS analyser must not treat `chain.length` as an equality oracle against live Node runs. `inspect_tls_reports_a_self_signed_leaf_offline_verdict` (loopback: `info.chain`/`chain_der` are exactly the wire chain, length 1), `certificate_parsing_matches_recorded_live_fixtures` |
| 6 | TLS stack boundary (rustls + ring vs Node's OpenSSL) | OpenSSL: TLS 1.0–1.3, its cipher list, PQ hybrid groups, OpenSSL error strings | rustls 0.23 + ring: TLS 1.2/1.3 only, rustls' suite list, no PQ; `CertificateError` is coarse (`UnknownIssuer`, `NotValidForName`, `Expired`, `NotValidYet`, `BadEncoding`, …) | no observable difference for the 9 recorded live hosts (all TLS 1.2/1.3, modern suites). Where it shows: a server that only offers TLS 1.0/1.1 or an exotic suite — or a PQ-only peer — fails as `request_failed` instead of succeeding. Verdict strings are mapped back to OpenSSL's spelling so the W3 analyser's regexes (`ALTNAME|HOSTNAME`, `CERT_HAS_EXPIRED`, `NOT_YET_VALID`, `SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO`) classify them identically; codes with no OpenSSL counterpart fall through as `Debug` text. Tests: `strict_tls_error_mapping_matches_the_oracle_table`, `authorization_error_strings_match_the_analyser_regexes`, `inspect_tls_reports_a_self_signed_leaf_offline_verdict`, `inspect_tls_reports_an_expired_certificate`, `request_once_strict_tls_refuses_a_self_signed_certificate` |
| 7 | `registrableApex` | `mail-auth.mjs` has a hand-written suffix table | same table hand-ported (no `psl` crate; the W3 plan suggested one) | a psl crate can treat private suffixes (`github.io`) differently from the oracle and would silently change `planForms()`/`subdomain_no_mail`. Kept 100% behaviour-aligned with the oracle. `pure_mail_auth_matches_the_oracle` (`registrableApex`), `pure_host_shape_matches_the_oracle` (`planForms`) |
| 8 | TLS redirect budget clock | `Date.now()` deadline in `discoverFinalHost()` | monotonic `std::time::Instant` deadline | same "5 s total, < 300 ms left → timeout" rule; only observably different if the wall clock jumps mid-walk. Replay is unaffected (recorded calls resolve instantly). `live_tls_replays_the_oracle` |
| 9 | CAA lookup timeout | `withTimeout(resolver.resolveCaa(name), 3000, 'dns_timeout')` wraps every `resolveCaa()` call in `hardening.mjs` | `check-core` stays tokio-free and the `DnsResolver` trait takes no timeout: `netguard::SystemResolver::resolve_caa` wraps its own lookup in `tokio::time::timeout(3000 ms)` and maps expiry to `DnsError::Other("dns_timeout")`, which `hardening` prints verbatim as `not read (dns_timeout)`. Under that cap hickory itself runs `timeout = 2 s, attempts = 2`, so a black-holed resolver usually fails as a hickory timeout code first | W4 design Q2(a) (Neon): no port-shape change, no tokio in `check-core`. From the check's point of view the reason code is still a string; replay is unaffected because the recorded walk answered `ENODATA` every time. `live_hardening_replays_the_oracle`, `all_six_checks_replay_every_live_domain_and_drain_the_pools` |
| 10 | `who-holds` copy in the shared pages | seven checks advertised; hub card/hero and the report section draw `who-holds` (who holds the domain, mail and hosting) | v1 serves **six** checks; the four indexable pages and the shared `CTA` keep the oracle's seven-check prose **byte for byte** so the HTML golden stays comparable, the report's `who-holds` section is simply absent (`pages::report_page` passes `None`), and `/api/health.checks` lists only the six real ids | **must change before public launch** (W6 blocker, Neon condition on the W5 GO): the hub/hero still says "Seven things…" and shows a "Who holds the keys" card the report never renders. `indexable_pages_match_the_oracle_bytes`, `api_health_reports_only_the_six_rust_checks` |
| 11 | `preview` / `redirects` travel outside the contract | `checkHttp()` returns one object with `id/state/summary/evidence/findings/preview/redirects/checkedAt/fromCache` | `check_http_with_extras()` returns `(CheckOutput, HttpExtras)`; `CheckResult` and `docs/contract.schema.json` are **unchanged**, `HttpExtras { preview?, redirects? }` is page-only and lives on the server's `ReportEntry` (cached together with the check output) | Neon W5 ruling: keep the frozen wire contract untouched. Success branch has both keys; `too_many_redirects` has `preview: None` + `redirects: Some`; the catch-all branch has neither key (oracle emits `preview: null` there). `live_http_extras_replay_the_oracle`, `live_reports_match_the_oracle_bytes_and_differ_only_by_the_stale_flag`, `check_cache_hits_keep_the_http_preview_and_mark_from_cache` |
| 12 | Server budgets and singleflight | `server.mjs` has no per-check or per-request timeout and no concurrency cap; concurrent cold requests for one host all dial out | `CHECK_TIMEOUT_MS=25000` per check (`tokio::time::timeout` inside the cache producer, an `Err` so a timeout is **never cached** and renders as the oracle's `not-evaluated` fallback), `MAX_CONCURRENT_REPORTS=8` (`Semaphore` permit held while checks run; `durationMs` starts **after** the permit is acquired), and **no singleflight** — two cold requests for the same host still run both sets of checks, like the oracle | Neon W5 ruling (accepts both budgets, asks for no singleflight). `a_timed_out_check_becomes_not_evaluated_and_is_not_cached`, `the_semaphore_caps_concurrent_reports_and_duration_excludes_queue_wait`, `there_is_no_singleflight_so_two_cold_requests_both_compute` |
| 13 | Report `httpResult` / `fromCache` on a check-cache hit | a fresh check-cache hit inside a report recompute returns `{...cached, fromCache: true}` and the report's `httpResult` is that same entry | identical on the wire; internally the cached entry is a whole `ReportEntry` (output **plus** `HttpExtras`), so `httpResult.preview` can never silently turn `None` when the report cache expires before the check cache; `ReportEntry.from_cache` is set true on that path and `ms`/`checkedAt` keep the cached values | Neon caveat #2. `check_cache_hits_keep_the_http_preview_and_mark_from_cache`, `report_cache_ttl_follows_the_worst_state` |
| 14 | Blank `X-Forwarded-For` first hop | `clientIp()` checks `forwarded.length > 0`, then returns `forwarded.split(',')[0].trim()` — so `, 1.2.3.4` yields the empty string and every caller sending that malformed header shares one `""` rate-limit bucket (Node's parser already turns a whitespace-only header into `""`, which falls back) | trim the first hop and fall back to the socket address (else `unknown`) whenever it is empty, so no malformed header can pool callers under `""` | Neon's W5 review requested this guard, which is safer than the oracle's bucket and only differs for a header whose first hop is empty. `a_blank_forwarded_for_falls_back_to_the_socket_address`, `client_ip_uses_the_first_forwarded_entry_and_falls_back_to_unknown` |

## Not deviations, for the record (behaviour that matches the oracle exactly)

- Transport is chosen by **port** (443 → TLS), not by scheme — Node does the same.
- `resolvePublic()` refuses the host when **any** answer is private (fail closed), and pins
  `answers[0]` after an IPv4-first sort. `resolve_public_refuses_empty_and_private`,
  `resolve_public_sorts_ipv4_first_and_pins_the_first_answer`.
- A blank `Location:` header arrives as an empty value on both stacks (the HTTP parser strips
  optional whitespace), so it is "no Location", not a redirect to the current URL.
  `fetch_following_treats_a_blank_location_as_no_location`.
- A truncated or undecodable compressed body is returned raw with `decodedBytes = null`; decoding
  is only attempted when the stream was complete (Node's `!truncated` guard).
  `request_once_leaves_a_truncated_gzip_body_undecoded`, `request_once_undecodable_body_is_not_measured`.
- Truncation at `maxBytes` is chunk-granular: the chunk that crosses the limit is dropped whole,
  so `bodyBytes` can be well under `maxBytes` (Node behaves the same).
  `request_once_truncates_at_max_bytes`.
- `translateError()` is matched exactly: `CERT_HAS_EXPIRED` → `tls_expired`; self-signed /
  unknown-issuer / wrong-name → `tls_invalid`; **everything else, including a not-yet-valid
  certificate, → `request_failed`** (`connect.rs::map_tls_error`).
  `strict_tls_error_mapping_matches_the_oracle_table`.
- `signatureAlgorithm` is `None` everywhere: Node's `getPeerCertificate()` has no `sigalg`, so the
  recorded fixtures are `null` (field kept as `Option<String>` for a later ticket).
  `certificate_parsing_matches_recorded_live_fixtures`.
- Two deadlines per call, like the oracle: an idle timer per step (`timeoutMs`, message "The site
  did not answer in time." / "The TLS handshake timed out.") and one outer cap (`timeoutMs + 500`,
  "That took too long."). `request_once_times_out_on_a_silent_server`,
  `request_once_times_out_on_a_slow_drip`.
- `fetchFollowing()` shares one wall-clock deadline across hops (`timeoutMs * (maxRedirects + 1)`)
  and caps each hop at `min(max(1000, deadline - now), timeoutMs)`.
- `hops[].totalMs` is that hop's own duration (`res.timing.totalMs`), not time since hop 0.
- `fetchFollowing()` always sends `GET` + `identity` + the page `Accept`, and a bare `Host`
  hostname (no `:port`) on any port; no `content-length` on the GET.
  `request_once_sends_a_bare_host_header_like_the_oracle`.
- `too_many_redirects` carries `hops` only (the oracle attaches `.final` only on a `guardHop`
  refusal). `fetch_following_reports_too_many_redirects`,
  `fetch_following_refuses_a_redirect_to_a_private_address`.
- A `Location` with a non-http scheme is refused as `bad_scheme` (with `hops` and `final`).
  `fetch_following_refuses_a_non_http_redirect_scheme`.
- Distinguished-name attribute values that repeat are JSON **arrays** in Node
  (`"OU": ["Domain Control Validated", "PositiveSSL Wildcard"]`), single values plain strings, and
  `JSON.stringify(subject) === JSON.stringify(issuer)` is order-sensitive; `NameAttributes` keeps
  the insertion order and the One/Many shape. `pure_tls_matches_the_oracle` (`summariseTls/003`),
  `certificate_parsing_matches_recorded_live_fixtures`.
