# ADR-002 — Keep the Node implementation as the golden oracle (and rollback path)

- Status: accepted (draft wording, W1)
- Context: W1 of the Rust rewrite

## Context

`hoelee-check` is a live service (`www.hoelee.com/check/`): six checks over DNS, HTTP, TLS and mail
records, a four-state honesty contract and very specific wording rules (a missing CSP is an *info*,
a WAF 403 is *not-evaluated* with zero findings against the site, DKIM may only say "not found among
the 13 common selectors"). Rewriting it in Rust risks quiet behaviour drift: a finding code renamed,
a summary sentence reworded, a state that becomes `fail` where the oracle said `not-evaluated`.

## Decision

1. The existing Node repository stays untouched and **is the oracle**. We do not delete it and we do
   not "port it in place".
2. Every behaviour the Rust code must reproduce is pinned by **recorded fixtures**
   (`fixtures/live/*.json`, `fixtures/pure/*/*/*.json`, `fixtures/node-source.sha256`) written by
   `tools/record-fixtures.mjs` from the oracle's own functions.
3. Where Rust deliberately differs, the difference is written down in `DEVIATIONS.md` and asserted
   by a test — never left implicit.
4. The Node container stays deployed, tuned to the old image, as the rollback path until the Rust
   server has served production for a full week.

## Consequences

- The golden diff is a real, reproducible check instead of a memory of "it used to work".
- The fixture recorder reads the oracle through its injection seams (`lookup`, `dns`, `request`,
  `inspect`, `now`) — no monkey-patching, no edits to the oracle.
- Fixtures age (certificates expire, domains change). They are frozen at `now = 2027-01-01T12:00Z`;
  re-recording is a deliberate act (`tools/record-fixtures.mjs`) that shows up as a fixture diff.
- Two implementations exist during the rewrite: ~7.3k lines of Node (reference), and the Rust crate
  workspace. The oracle is cheap to keep: one `node:24-alpine` container, 53 MiB RSS.

## Alternatives considered

- **Big-bang port without fixtures** — no way to prove parity; rejected.
- **Run both and diff live responses** — needs traffic splitting and stores query logs for the
  duration; conflicts with the product's no-query-log promise; rejected.
- **Rewrite only the hot path with napi-rs** — the thing being changed is the trust boundary
  (pinned-IP connections, per-hop redirect validation, certificate capture), not a hot loop.
