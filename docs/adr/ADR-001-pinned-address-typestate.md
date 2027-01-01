# ADR-001 — `PinnedAddress` typestate: the connector cannot dial an unvalidated address

- Status: accepted
- Context: W2 (`netguard`), the SSRF boundary of the rewrite

## Context

The Node oracle sends every request to the exact IP that passed `resolvePublic()`: it injects a
`lookup` callback into `http.request`/`tls.connect` that answers with `addresses[0]` only. In Rust
the same property has to survive refactoring: a later edit that dials "the URL" again, or a helper
that takes an `&str` and calls `TcpStream::connect`, silently re-opens DNS rebinding, private-range
and redirect-smuggling holes.

## Decision

1. **Validation happens once, in a function that cannot be called with a raw host.**
   `parse_target(raw) -> ParsedTarget { target, path_and_query, display_url }` is the only constructor
   of `HostName` (private field, lower-case, LDH shape checked, not an IP literal, not a blocked
   suffix). `Target { host: HostName, port }` carries a port that already passed the policy.
2. **Resolution takes `&Target` and returns a non-empty, fully checked answer set.**
   `resolve_public(target, lookup, timeout) -> Resolved`: any private answer poisons the host,
   IPv4 is sorted first, and `Resolved { first, rest }` is non-empty by construction (an empty answer
   set is `dns_nxdomain` before `Resolved` exists).
3. **Only `Resolved::pin()` produces a `PinnedAddress`.** `PinnedAddress`'s fields are private and
   it bundles `(HostName, port, Answer)`. Every dialer in the crate takes `&PinnedAddress` — the
   public API has no function that accepts an address string.
4. **Redirects re-validate every hop.** `fetch_following` parses each `Location` through
   `parse_target` + `guard_hop` and resolves it again before dialling; nothing is reused from the
   previous hop except the wall-clock budget.
5. **Production and test reachability are different types, not a flag.** `Policy` is an enum:
   `Production` (private ranges refused, ports 80/443 only, TLS iff port 443) and, under
   `#[cfg(test)]` only, `Loopback { port, tls }` (loopback addresses + one port + explicit
   plaintext/TLS, so the TLS tests can bind `127.0.0.1:0`). There is no feature flag and no
   environment variable: a release build has exactly one variant.

## Consequences

- The compiler enforces "resolve before you dial": `TcpStream::connect` appears only inside
  `netguard` and only after a `PinnedAddress` exists.
- `parse_target` is also the single URL parser for a request: `ParsedTarget` carries `display_url`
  and origin-form `path_and_query` so `request_once` never re-parses the same input (no parser
  differential).
- Tests never touch the network: a `Lookup` fake returns `127.0.0.1` for `loopback.test`, the
  `Loopback` policy allows that address and port, and a local `TcpListener`/`TlsAcceptor` serves the
  fixture-free cases.
- `Policy::uses_tls(port)` is the one place transport is chosen; it mirrors the oracle's
  `const transport = port === 443 ? https : http` (which is why `http://example.com:443` really is
  a TLS handshake).

## Alternatives considered

- **`allowed_ports: &'static [u16]` + `private_ranges: bool`** — cannot hold the random port from
  `TcpListener::bind("127.0.0.1:0")` without `Box::leak`, and hard-coding `port == 443` for TLS
  would make a random-port TLS loopback test speak plaintext (Neon review, design hard spot #1).
- **A `test-network` feature flag** — a release could be built with it on; rejected.
- **Newtype over `String` with a runtime check at dial time** — the check can be forgotten at the
  next call site; the point is to make the forgotten case unrepresentable.
