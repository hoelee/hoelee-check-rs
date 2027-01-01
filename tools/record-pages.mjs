#!/usr/bin/env node
/**
 * tools/record-pages.mjs — records the W5 HTML golden fixtures from the Node oracle.
 *
 * This is a **new sample set**, not a re-recording of live fixtures: every page here is a pure
 * function of recorded data (the nine live fixtures plus synthetic probe cases), rendered at the
 * fixture's frozen clock. Nothing touches the network. The oracle repository is read only.
 *
 * WHAT IS RECORDED
 *   fixtures/pages/<name>.html              rendered pages (byte-for-byte golden)
 *   fixtures/pages/inputs/<name>.json       the exact {host, results, httpResult, checkedAt} that
 *                                           produced a report page (the Rust server tests feed this
 *                                           to the fake runner)
 *   fixtures/pages/http-extras/<domain>.json  oracle's http preview/redirects for each live domain
 *                                           (or the error-branch marker) so the Rust
 *                                           check_http_with_extras replay can be diffed against it
 *   fixtures/pages/meta.json                sample bad input and its oracle message, used by the
 *                                           route tests for the 400 page
 *
 * Every `.html` page is oracle rendering passed through `applyV1Copy` (tools/v1-copy.mjs), the
 * counted W6.0 six-check copy table. `pages_golden.rs` asserts Rust == these bytes.
 *
 * Usage:
 *   HOELEE_CHECK_NODE=/path/to/hoelee-check node tools/record-pages.mjs
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { applyV1Copy } from './v1-copy.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const ORACLE = path.resolve(process.env.HOELEE_CHECK_NODE || path.join(ROOT, '..', 'hoelee-check'));

const oracleUrl = (rel) => new URL(`file://${path.join(ORACLE, rel).replace(/\\/g, '/')}`).href;
const pages = await import(oracleUrl('src/pages.mjs'));
const http = await import(oracleUrl('src/checks/http.mjs'));
const guard = await import(oracleUrl('src/lib/net-guard.mjs'));

const PAGES_DIR = path.join(ROOT, 'fixtures', 'pages');
const INPUTS_DIR = path.join(PAGES_DIR, 'inputs');
const EXTRAS_DIR = path.join(PAGES_DIR, 'http-extras');
await fs.mkdir(INPUTS_DIR, { recursive: true });
await fs.mkdir(EXTRAS_DIR, { recursive: true });

const write = async (file, text) => {
  // v1 ships six checks; the oracle still renders seven-check copy, so every HTML page passes
  // through the explicit, counted `applyV1Copy` table (tools/v1-copy.mjs) before it is saved.
  const finalText = file.endsWith('.html') ? applyV1Copy(text, path.basename(file)) : text;
  await fs.writeFile(file, finalText, 'utf8');
  return `${path.relative(ROOT, file).replace(/\\/g, '/')} (${Buffer.byteLength(finalText)} B)`;
};

const written = [];

/* ------------------------------------------------------------ indexable + error pages */

written.push(await write(path.join(PAGES_DIR, 'hub.html'), pages.hubPage()));
written.push(await write(path.join(PAGES_DIR, 'ssl.html'), pages.sslPage()));
written.push(await write(path.join(PAGES_DIR, 'email-auth.html'), pages.emailAuthPage()));
written.push(await write(path.join(PAGES_DIR, 'headers.html'), pages.headersPage()));
written.push(await write(path.join(PAGES_DIR, 'about.html'), pages.aboutPage()));

written.push(await write(
  path.join(PAGES_DIR, 'error-not-here.html'),
  pages.errorPage({ title: 'Not here', message: 'This service lives under /check/.', status: 404 }).html
));
written.push(await write(
  path.join(PAGES_DIR, 'error-page-not-found.html'),
  pages.errorPage({
    title: 'Page not found',
    message: 'That address is not part of Hoelee Check. Start from the front page.',
    status: 404
  }).html
));
written.push(await write(
  path.join(PAGES_DIR, 'error-something-went-wrong.html'),
  pages.errorPage({
    title: 'Something went wrong',
    message: 'The check failed on our side, not yours. Try again in a moment.',
    status: 500
  }).html
));
written.push(await write(
  path.join(PAGES_DIR, 'error-too-many.html'),
  pages.errorPage({
    title: 'Too many checks from this connection',
    message:
      'This service allows ten checks a minute and a hundred a day, because it is one small machine ' +
      "and every check dials out to somebody else's server. Try again in 60 seconds.",
    status: 429
  }).html
));

// The oracle's own message for an IP literal — the route test drives 127.0.0.1 through parseTarget.
let badMessage = '';
try {
  guard.parseTarget('127.0.0.1');
} catch (err) {
  badMessage = err.message;
}
written.push(await write(
  path.join(PAGES_DIR, 'error-bad-domain.html'),
  pages.errorPage({ title: 'That is not a domain we can check', message: badMessage, status: 400 }).html
));
written.push(await write(
  path.join(PAGES_DIR, 'meta.json'),
  JSON.stringify({ badInput: '127.0.0.1', badMessage }, null, 2) + '\n'
));

/* ------------------------------------------------------------ live reports */

const domainFiles = (await fs.readdir(path.join(ROOT, 'fixtures', 'live')))
  .filter((f) => f.endsWith('.json'))
  .sort();

const ORDER = ['mail-auth', 'mail-transport', 'tls', 'http', 'host-shape', 'hardening'];

function replayRequestBuilder(fixture) {
  // Consume recorded http[] entries in order; the probe in the http check is the only caller.
  const queue = fixture.http.map((entry) => ({ ...entry }));
  return async (url, options = {}) => {
    const index = queue.findIndex((entry) => {
      if (entry.url !== url) return false;
      const a = entry.options || {};
      const b = options || {};
      return (a.method || 'GET') === (b.method || 'GET')
        && a.maxBytes === b.maxBytes
        && (a.accept ?? null) === (b.accept ?? null)
        && a.timeoutMs === b.timeoutMs;
    });
    if (index < 0) throw new Error(`record-pages: no recorded http exchange for ${url}`);
    const entry = queue.splice(index, 1)[0];
    if (entry.error) {
      const err = new Error(entry.error.message);
      err.code = entry.error.code;
      throw err;
    }
    return entry.ok;
  };
}

async function httpEntryFor(fixture, checkedAt) {
  const page = fixture.httpPage;
  if (page && page.ok) {
    const result = {
      hops: page.ok.hops,
      final: page.ok.final,
      body: page.ok.body,
      headers: page.ok.headers,
      truncated: page.ok.truncated
    };
    const request = replayRequestBuilder(fixture);
    return await http.analyseHttpWithImageProbe(result, {
      host: fixture.domain,
      now: fixture.now,
      lookup: async () => {},
      request
    });
  }
  const err = page && page.error ? page.error : { code: 'unknown', message: 'no recorded page' };
  if (err.code === 'too_many_redirects' && Array.isArray(err.hops) && err.hops.length > 0) {
    const analysis = http.analyseHttp({ hops: err.hops, final: err.final || null, headers: {}, body: '' }, { host: fixture.domain });
    return {
      state: 'fail',
      summary: analysis.summary,
      evidence: analysis.evidence,
      findings: analysis.findings,
      preview: null,
      redirects: analysis.redirects
    };
  }
  return {
    state: 'not-evaluated',
    summary: http.describeFetchError(err),
    evidence: [{ label: 'address', value: String(fixture.domain) }],
    findings: []
  };
}

async function reportInput(fixture) {
  const checkedAt = fixture.nowIso;
  const results = ORDER.map((id) => ({ id, ...fixture.results[id], checkedAt, fromCache: false, ms: 10 }));
  const httpRaw = await httpEntryFor(fixture, checkedAt);
  const httpResult = { id: 'http', ...httpRaw, checkedAt, fromCache: false, ms: 10 };
  // The results entry for http comes from the oracle's fresh analysis (preview/redirects included).
  const replaced = results.map((r) => (r.id === 'http' ? httpResult : r));
  const extras = { hasPreview: 'preview' in httpRaw, hasRedirects: 'redirects' in httpRaw };
  if (extras.hasPreview) extras.preview = httpRaw.preview;
  if (extras.hasRedirects) extras.redirects = httpRaw.redirects;
  return { checkedAt, results: replaced, httpResult, extras };
}

for (const file of domainFiles) {
  const fixture = JSON.parse(await fs.readFile(path.join(ROOT, 'fixtures', 'live', file), 'utf8'));
  const domain = fixture.domain;
  const input = await reportInput(fixture);
  written.push(await write(
    path.join(INPUTS_DIR, `report-${domain}.json`),
    JSON.stringify({ host: domain, checkedAt: input.checkedAt, results: input.results, httpResult: input.httpResult }, null, 2) + '\n'
  ));
  written.push(await write(
    path.join(EXTRAS_DIR, `${domain}.json`),
    JSON.stringify(input.extras, null, 2) + '\n'
  ));
  const base = {
    host: domain,
    results: input.results,
    httpResult: input.httpResult,
    checkedAt: input.checkedAt
  };
  written.push(await write(path.join(PAGES_DIR, `report-${domain}.html`), pages.reportPage(base)));
  written.push(await write(path.join(PAGES_DIR, `report-${domain}-stale.html`), pages.reportPage({ ...base, stale: true })));
}

/* ------------------------------------------------------------ synthetic preview / probe cases */

function fakeResult(id, state, summary, evidence = [], findings = []) {
  return { id, state, summary, evidence, findings, checkedAt: '2027-01-01T12:00:00.000Z', fromCache: false, ms: 10 };
}

function probePreview(probe, overrides = {}) {
  return {
    title: 'Example Domain',
    description: 'A placeholder description for the card.',
    image: 'https://example.test/card.png',
    siteName: 'Example',
    hasImage: true,
    imageIsAbsolute: true,
    favicon: 'https://example.test/favicon.ico',
    imageDeclared: true,
    ...(probe ? { imageProbe: probe } : {}),
    ...overrides
  };
}

const synthetics = {
  'synthetic-probe-ok': {
    host: 'example.test',
    checkedAt: '2027-01-01T12:00:00.000Z',
    results: [
      fakeResult('mail-auth', 'ok', 'Monitoring only.'),
      fakeResult('http', 'warn', 'The card is fine.'),
      fakeResult('tls', 'ok', 'Certificate is valid.')
    ],
    httpResult: fakeResult('http', 'warn', 'The card is fine.', [], []),
    preview: probePreview({ checked: true, status: 200, type: 'image/png', bytes: 139548, bytesAtLeast: null, truncated: false, problem: null, reason: '' })
  },
  'synthetic-probe-bytes-at-least': {
    host: 'example.test',
    checkedAt: '2027-01-01T12:00:00.000Z',
    results: [fakeResult('http', 'warn', 'The card is fine.')],
    httpResult: fakeResult('http', 'warn', 'The card is fine.', [], []),
    preview: probePreview({ checked: true, status: 200, type: null, bytes: null, bytesAtLeast: 1024, truncated: true, problem: null, reason: '' })
  },
  'synthetic-probe-not-checked': {
    host: 'example.test',
    checkedAt: '2027-01-01T12:00:00.000Z',
    results: [fakeResult('http', 'warn', 'The card is fine.')],
    httpResult: fakeResult('http', 'warn', 'The card is fine.', [], []),
    preview: probePreview({
      checked: false,
      status: null,
      type: null,
      bytes: null,
      bytesAtLeast: null,
      truncated: false,
      problem: null,
      reason: 'the image address did not report its type or size, and there was no time left to ask again'
    })
  },
  'synthetic-probe-too-large': {
    host: 'example.test',
    checkedAt: '2027-01-01T12:00:00.000Z',
    results: [fakeResult('http', 'warn', 'The card is fine.')],
    httpResult: fakeResult('http', 'warn', 'The card is fine.', [], []),
    preview: probePreview({ checked: true, status: 200, type: 'image/webp', bytes: 400000, bytesAtLeast: null, truncated: true, problem: 'too_large', reason: 'the image is 391 KB, over the 300 KB WhatsApp keeps' })
  },
  'synthetic-no-http': {
    host: 'example.test',
    checkedAt: '2027-01-01T12:00:00.000Z',
    results: [fakeResult('tls', 'fail', 'Certificate has expired.', [], [])],
    httpResult: null,
    preview: null
  }
};

for (const [name, spec] of Object.entries(synthetics)) {
  const httpResult = spec.httpResult
    ? { ...spec.httpResult, ...(spec.preview ? { preview: spec.preview } : {}) }
    : null;
  const results = spec.results.map((r) => (r.id === 'http' && httpResult ? { ...r, ...(spec.preview ? { preview: spec.preview } : {}) } : r));
  const input = { host: spec.host, checkedAt: spec.checkedAt, results, httpResult };
  written.push(await write(path.join(INPUTS_DIR, `${name}.json`), JSON.stringify(input, null, 2) + '\n'));
  written.push(await write(path.join(PAGES_DIR, `${name}.html`), pages.reportPage(input)));
}

console.log(`recorded ${written.length} page golden file(s) from oracle ${ORACLE}:`);
for (const line of written) console.log(`  ${line}`);
