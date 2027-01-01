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
| 7 | Live TLS chain length | `getPeerCertificate(true)` walks `issuerCertificate` to the end; when verification succeeds OpenSSL appends the **trust-store root** even if the server never sent it (measured 2027-01-01: `github.com`, `www.hoelee.com`, `en.wikipedia.org` → Node chain 5, `openssl s_client -showcerts` wire chain 4) | `read_certificates()` returns only the DER the server sent (`peer_certificates()`), leaf-first | observable: for servers that do not send their root, `chain.length` is one shorter than Node's. The recorded fixtures are **not** affected (their chain came from the same Node walk, whose DER list matched the wire count: google.com 3, microsoft.com 4, example.com 4). W3's TLS analyser must not treat `chain.length` as an equality oracle against live Node runs. `certificate_parsing_matches_recorded_live_fixtures` |
| 8 | TLS stack boundary (rustls + ring vs Node's OpenSSL) | OpenSSL: TLS 1.0–1.3, its cipher list, PQ hybrid groups, OpenSSL error strings | rustls 0.23 + ring: TLS 1.2/1.3 only, rustls' suite list, no PQ; `CertificateError` is coarse (`UnknownIssuer`, `NotValidForName`, `Expired`, `NotValidYet`, `BadEncoding`, …) | no observable difference for the 9 recorded live hosts (all TLS 1.2/1.3, modern suites). Where it shows: a server that only offers TLS 1.0/1.1 or an exotic suite fails as `request_failed` instead of succeeding. Verdict strings are mapped back to OpenSSL's spelling (`tls.rs::authorization_error`) so the W3 analyser's regexes (`ALTNAME|HOSTNAME`, `CERT_HAS_EXPIRED`, `NOT_YET_VALID`, `SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO`) classify them identically; codes with no OpenSSL counterpart fall through as `Debug` text |

Not deviations, for the record:

- Transport is chosen by **port** (443 → TLS), not by scheme — Node does the same.
- `resolvePublic()` refuses the host when **any** answer is private, and pins `answers[0]` after an
  IPv4-first sort.
- A live certificate chain may omit the trust-anchor root; it is reported as received.
- `fetchFollowing()` always sends `GET` + `identity` + the page `Accept`, whatever the caller's
  other options say (the oracle's `fetchFollowing` does not forward them).
- Truncation at `maxBytes` is chunk-granular: the chunk that crosses the limit is dropped whole,
  so `bodyBytes` can be well under `maxBytes` (Node behaves the same).
- A truncated or undecodable compressed body is returned raw with `decodedBytes = null`; decoding
  is only attempted when the stream was complete (Node's `!truncated` guard).
- A blank `Location:` header arrives as an empty value on both stacks (the HTTP parser strips
  optional whitespace), so it is "no Location", not a redirect to the current URL.
- `translateError()` is matched exactly: `CERT_HAS_EXPIRED` → `tls_expired`; self-signed /
  unknown-issuer / wrong-name → `tls_invalid`; **everything else, including a not-yet-valid
  certificate, → `request_failed`** (`connect.rs::map_tls_error`).
- `fetchFollowing()` shares one wall-clock deadline across hops (`timeoutMs * (maxRedirects + 1)`)
  and caps each hop at `min(max(1000, deadline - now), timeoutMs)` — same as the oracle.
- `hops[].totalMs` is that hop's own duration (`res.timing.totalMs`), not time since hop 0.
