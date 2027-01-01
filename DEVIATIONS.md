# Deviations from the Node oracle (deliberate, each asserted by a test)

`ADR-002` says: where the Rust code intentionally differs from `hoelee-check`, the difference is
written down here and covered by a test. Everything else must match the recorded fixtures.

| # | Area | Node oracle | Rust | Why / test |
|---|---|---|---|---|
| 1 | Decompression limit | `zlib.unzip` has no output cap | decoded stream is `Read::take(max_bytes * 4 + 1)`; crossing the cap counts as "could not decode" → `decoded_bytes = None` | zip-bomb guard (Neon design hard spot #4). `request_once_refuses_a_decompression_bomb` |
| 2 | Response head size | Node `http` has no explicit cap | hyper `max_header_size = 16 KiB` → `request_failed` | memory guard (Neon ruling #8). `request_once_rejects_a_response_head_over_16_kib` |
| 3 | Unparseable `Location` | `new URL(loc, res.url)` throws a `TypeError` (not a `NetGuardError`) | the 3xx is returned as the final response (`Ok(FetchResult)`) with its hop recorded | no panic, and no fake `bad_input` code (Neon ruling #7). `fetch_following_treats_an_unreadable_location_as_final` |
| 4 | `signatureAlgorithm` | `getPeerCertificate()` has no `sigalg` → `null` everywhere | always `None` (field kept as `Option<String>`) | parity with recorded fixtures (F5, ruling #2). `certificate_parsing_matches_recorded_live_fixtures` |
| 5 | Timeouts | one wall-clock timer per call site (`timeoutMs` socket, `timeoutMs + 500` outer) | same two budgets, implemented as `tokio::time::timeout` per step (`Budget::idle`) wrapped in one `Budget::outer` | identical deadlines; `request_once_times_out_on_a_silent_server`, `request_once_times_out_on_a_slow_drip` |
| 6 | `resolvePublic()` lookup errors | raw `err.code` (`ENOTFOUND`) propagated | `HttpError::Raw("ENOTFOUND")` — same string, case preserved | keeps `sifumail.com`'s recorded `(enotfound)` summary reproducible (design hard spot #2) |

Not deviations, for the record:

- Transport is chosen by **port** (443 → TLS), not by scheme — Node does the same.
- `resolvePublic()` refuses the host when **any** answer is private, and pins `answers[0]` after an
  IPv4-first sort.
- A live certificate chain may omit the trust-anchor root; it is reported as received.
- `fetchFollowing()` always sends `GET` + `identity` + the page `Accept`, whatever the caller's
  other options say (the oracle's `fetchFollowing` does not forward them).
- Truncation at `maxBytes` is chunk-granular: the chunk that crosses the limit is dropped whole,
  so `bodyBytes` can be well under `maxBytes` (Node behaves the same).
