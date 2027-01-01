#!/usr/bin/env node
/**
 * tools/record-fixtures.mjs — records the golden fixtures from the Node oracle.
 *
 * The oracle is the existing Node implementation (`HOELEE_CHECK_NODE`, default ../hoelee-check).
 * It is read only: nothing in this script writes to that repository.
 *
 * WHAT IS RECORDED
 *   fixtures/live/<domain>.json   one file per domain: every DNS answer, HTTP exchange, TLS
 *                                 handshake and the six check outputs the oracle produced from
 *                                 them at a frozen clock (`now` = NOW). Rust replays the inputs
 *                                 through check-core and diffs the six outputs field by field.
 *   fixtures/pure/<fn>/<case>.json  one pure function call: args + oracle output.
 *   fixtures/node-source.sha256   sha256 of every oracle source file at capture time, so a
 *                                 drift between oracle code and fixtures is detectable.
 *
 * The recorder never fights the oracle: the check modules already accept injected
 * `lookup` / `dns` / `request` / `inspect` seams, and where one is missing (checkHttp calls
 * fetchFollowing internally and only `request` is injectable for the image probe) the recorder
 * reproduces checkHttp's own three lines and records the raw fetchFollowing result too.
 *
 * Usage:
 *   HOELEE_CHECK_NODE=/path/to/hoelee-check node tools/record-fixtures.mjs
 *   HOELEE_CHECK_NODE=... HOELEE_DOMAINS=hoelee.com,example.com node tools/record-fixtures.mjs
 *   node tools/record-fixtures.mjs --pure-only      (re-run the pure cases against existing live captures)
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import tls from 'node:tls';
import dnsPromises from 'node:dns/promises';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const NODE_REPO = path.resolve(process.env.HOELEE_CHECK_NODE || path.join(ROOT, '..', 'hoelee-check'));
const FIXTURES = path.join(ROOT, 'fixtures');

/** Frozen clock: every check that accepts `now` sees this instant. */
const NOW = Date.UTC(2027, 0, 1, 12, 0, 0);
const NOW_ISO = new Date(NOW).toISOString();

// Chosen for shape, not for fame: the two owned domains, two big sites, one SME site, one
// deliberately no-mail domain, and three badssl.com endpoints (expired, self-signed, http-only).
// github.com and cloudflare.com were dropped after the first capture: their CDN pages are 2 MB
// bodies (the probe caps at DEFAULT_MAX_BYTES) and both are bot-walled, which made the fixtures
// 7 MB without adding a single new finding shape.
const DEFAULT_DOMAINS = [
  'hoelee.com',
  'sifumail.com',
  'digikedai.com',
  'google.com',
  'microsoft.com',
  'example.com',
  'expired.badssl.com',
  'self-signed.badssl.com',
  'http.badssl.com'
];
const DOMAINS = (process.env.HOELEE_DOMAINS || DEFAULT_DOMAINS.join(','))
  .split(',')
  .map((d) => d.trim().toLowerCase())
  .filter(Boolean);
const PURE_ONLY = process.argv.includes('--pure-only');

const load = (rel) => import(pathToFileURL(path.join(NODE_REPO, rel)).href);

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
const json = (value) => JSON.stringify(value, null, 2) + '\n';

async function writeJson(file, value) {
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(file, json(value));
}

/** Lower-case header names; every value an array (so `set-cookie` lists survive). */
function normalizeHeaders(headers = {}) {
  const out = {};
  for (const [name, value] of Object.entries(headers || {})) {
    const list = Array.isArray(value) ? value.map(String) : [String(value)];
    out[String(name).toLowerCase()] = list;
  }
  return out;
}

/** Cookie values are credentials in practice; keep the shape (flags) and drop the secret. */
function redactSetCookie(list) {
  return list.map((raw) => {
    const text = String(raw);
    const semi = text.indexOf(';');
    const first = semi === -1 ? text : text.slice(0, semi);
    const rest = semi === -1 ? '' : text.slice(semi);
    const eq = first.indexOf('=');
    const name = eq === -1 ? first.trim() : first.slice(0, eq).trim();
    return `${name}=REDACTED${rest}`;
  });
}
function redactHeaders(headers) {
  const out = {};
  for (const [name, list] of Object.entries(headers)) {
    out[name] = name === 'set-cookie' ? redactSetCookie(list) : list;
  }
  return out;
}

function errorPayload(err) {
  return {
    name: (err && err.name) || 'Error',
    code: (err && (err.code || err.errno)) || null,
    message: String((err && err.message) || err || '').slice(0, 300)
  };
}

/** Adds `validFromMs` / `validToMs` (Date.parse of OpenSSL's "Dec 20 02:48:23 2026 GMT" string)
 *  next to the string form, on the certificate itself and on every `chain[i]`. Only adds a key when
 *  the matching string is present. */
function addCertMs(cert) {
  if (!cert || typeof cert !== 'object') return cert;
  const out = { ...cert };
  if (out.validFromMs === undefined && typeof out.validFrom === 'string') {
    const ms = Date.parse(out.validFrom);
    out.validFromMs = Number.isFinite(ms) ? ms : null;
  }
  if (out.validToMs === undefined && typeof out.validTo === 'string') {
    const ms = Date.parse(out.validTo);
    out.validToMs = Number.isFinite(ms) ? ms : null;
  }
  if (Array.isArray(out.chain)) out.chain = out.chain.map(addCertMs);
  return out;
}

/** readCertificate() shape, minus anything non-deterministic; carries validFromMs/validToMs. */
function sanitizeCert(cert) {
  if (!cert) return null;
  return addCertMs(JSON.parse(JSON.stringify(cert)));
}

/** Two shapes ride on `res` / `inspectTls()`; distinguish them by `hasOwnProperty('cert')`, not
 *  truthiness — an inspect result can legitimately carry `cert: null`. */
function sanitizeTlsInfo(info) {
  if (!info) return null;
  if (Object.prototype.hasOwnProperty.call(info, 'cert')) {
    // inspectTls() output: { host, port, address, alpn, cipher, cert, chain }
    const chain = info.chain ?? (info.cert && info.cert.chain) ?? [];
    return {
      host: info.host,
      port: info.port,
      address: info.address,
      alpn: info.alpn ?? null,
      cipher: info.cipher ?? null,
      cert: sanitizeCert(info.cert),
      chain: Array.isArray(chain) ? chain.map(addCertMs) : []
    };
  }
  // readCertificate() output on a response (flat leaf fields + chain) — copy whole, never reshape.
  return sanitizeCert(info);
}

/** requestOnce() result as stored in fixtures (no timing, headers arrayed, cookies redacted). */
function sanitizeResponse(res) {
  return {
    status: res.status,
    headers: redactHeaders(normalizeHeaders(res.headers)),
    body: res.body,
    bodyBytes: res.bodyBytes,
    decodedBytes: res.decodedBytes ?? null,
    contentEncoding: res.contentEncoding ?? null,
    url: res.url,
    address: res.address,
    family: res.family,
    truncated: !!res.truncated,
    tls: sanitizeTlsInfo(res.tls)
  };
}

/**
 * Mirrors net-guard's private translateError() so a failed handshake carries the same code the
 * oracle's inspectTls() would have produced.
 */
function translateInspectError(netguard, err) {
  if (err instanceof netguard.NetGuardError) return err;
  const code = err && err.code ? err.code : 'request_failed';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return new netguard.NetGuardError('dns_nxdomain', 'That domain did not resolve.');
  if (code === 'ECONNREFUSED') return new netguard.NetGuardError('refused', 'The server refused the connection.');
  if (code === 'CERT_HAS_EXPIRED') return new netguard.NetGuardError('tls_expired', 'The certificate on that site has expired.');
  if (['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'ERR_TLS_CERT_ALTNAME_INVALID'].includes(code)) {
    return new netguard.NetGuardError('tls_invalid', 'The certificate on that site could not be verified.');
  }
  return new netguard.NetGuardError('request_failed', err && err.message ? err.message : 'The request failed.');
}

/**
 * One handshake, two readings. The same socket yields the `readCertificate()` object the oracle's
 * checkTls() consumes **and** the raw DER chain the Rust x509 audit will parse. Two separate
 * connections could land on two different certificates (ECDSA vs RSA behind a load balancer), and
 * then the DER chain would not be the chain `tlsInfo` describes.
 */
async function inspectWithDer(netguard, host, { lookup, port = 443, timeoutMs = 6000 } = {}) {
  const addresses = await netguard.resolvePublic(host, { lookup });
  const pinned = addresses[0];
  const handshake = new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: pinned.address,
      port,
      servername: host,
      rejectUnauthorized: false,
      ALPNProtocols: ['http/1.1'],
      lookup: (_h, _o, cb) => cb(null, pinned.address, pinned.family)
    });
    socket.setTimeout(timeoutMs);
    socket.once('secureConnect', () => {
      const cert = netguard.readCertificate(socket);
      const info = {
        host,
        port,
        address: pinned.address,
        alpn: socket.alpnProtocol || null,
        cipher: socket.getCipher(),
        cert,
        chain: cert ? cert.chain : []
      };
      const der = [];
      const seen = new Set();
      let cursor = socket.getPeerCertificate(true);
      while (cursor && cursor.raw && !seen.has(cursor.fingerprint256)) {
        seen.add(cursor.fingerprint256);
        der.push(cursor.raw.toString('base64'));
        cursor = cursor.issuerCertificate;
      }
      socket.end();
      resolve({ info, der });
    });
    socket.once('timeout', () => {
      socket.destroy();
      reject(new netguard.NetGuardError('timeout', 'The TLS handshake timed out.'));
    });
    socket.once('error', (err) => reject(translateInspectError(netguard, err)));
  });
  return netguard.withTimeout(handshake, timeoutMs + 500, 'timeout');
}

// ---------------------------------------------------------------------------
// one recording session per domain
// ---------------------------------------------------------------------------

function newRecording(domain) {
  return {
    domain,
    capturedAt: new Date().toISOString(),
    now: NOW,
    nowIso: NOW_ISO,
    lookup: {},
    dns: [],
    http: [],
    tls: [],
    httpPage: null,
    results: {}
  };
}

function makeLookup(rec) {
  return async (host) => {
    const key = String(host).toLowerCase().replace(/\.$/, '');
    if (Object.prototype.hasOwnProperty.call(rec.lookup, key)) {
      const known = rec.lookup[key];
      if (known.error) throw Object.assign(new Error(known.error.code || 'lookup_failed'), { code: known.error.code });
      return known.addresses;
    }
    try {
      const answers = await dnsPromises.lookup(key, { all: true, verbatim: true });
      rec.lookup[key] = { addresses: answers.map(({ address, family }) => ({ address, family })) };
      return rec.lookup[key].addresses;
    } catch (err) {
      const code = String((err && err.code) || 'UNKNOWN');
      rec.lookup[key] = { addresses: [], error: { code } };
      throw Object.assign(new Error(code), { code });
    }
  };
}

function makeResolver(rec) {
  const real = new dnsPromises.Resolver({ timeout: 3000, tries: 2 });
  const wrapped = {};
  for (const op of ['resolveTxt', 'resolveMx', 'resolve4', 'resolve6', 'resolveCaa']) {
    wrapped[op] = async (name) => {
      const key = String(name).toLowerCase().replace(/\.$/, '');
      try {
        const value = await real[op](key);
        rec.dns.push({ op, name: key, ok: value });
        return value;
      } catch (err) {
        const code = String((err && err.code) || 'UNKNOWN');
        rec.dns.push({ op, name: key, error: { code } });
        throw Object.assign(new Error(code), { code });
      }
    };
  }
  return wrapped;
}

function pickOptions(options = {}) {
  const out = {};
  for (const key of ['method', 'maxBytes', 'timeoutMs', 'accept', 'acceptEncoding', 'head']) {
    if (options[key] !== undefined) out[key] = options[key];
  }
  if (out.method) out.method = String(out.method).toUpperCase();
  return out;
}

function makeRequest(rec, netguard, lookup) {
  const request = async (url, options = {}) => {
    const entry = { method: String(options.method || 'GET').toUpperCase(), url: String(url), options: pickOptions(options) };
    try {
      const res = await netguard.requestOnce(url, { ...options, lookup });
      entry.ok = sanitizeResponse(res);
      rec.http.push(entry);
      return res;
    } catch (err) {
      entry.error = errorPayload(err);
      rec.http.push(entry);
      throw err;
    }
  };
  return request;
}

function makeInspect(rec, netguard, lookup) {
  return async (host) => {
    try {
      const { info, der } = await inspectWithDer(netguard, String(host), { lookup });
      rec.tls.push({
        host: String(host),
        ok: { info: sanitizeTlsInfo(info), chainDerBase64: der }
      });
      return info;
    } catch (err) {
      rec.tls.push({ host: String(host), error: errorPayload(err) });
      throw err;
    }
  };
}

/** The `checkHttp` shape without calling checkHttp (fetchFollowing is not injectable). */
async function recordHttpPage(rec, mods, lookup, request, domain) {
  const { netguard, http } = mods;
  const host = domain;
  try {
    const result = await netguard.fetchFollowing(domain, { lookup });
    // The body is stored once, at the top level; `final` keeps everything but that (a 2 MB page
    // would otherwise sit in the fixture twice).
    const final = sanitizeResponse(result.final);
    delete final.body;
    rec.httpPage = {
      ok: {
        hops: result.hops.map((hop) => ({ url: hop.url, status: hop.status, location: hop.location ?? null })),
        final,
        body: result.body,
        headers: redactHeaders(normalizeHeaders(result.headers)),
        truncated: !!result.truncated
      }
    };
    const analysis = await http.analyseHttpWithImageProbe(result, { host, lookup, request });
    return {
      state: analysis.state,
      summary: analysis.summary,
      evidence: analysis.evidence,
      findings: analysis.findings
    };
  } catch (err) {
    if (err && err.code === 'too_many_redirects' && Array.isArray(err.hops) && err.hops.length > 0) {
      const hops = err.hops.map((hop) => ({ url: hop.url, status: hop.status, location: hop.location ?? null }));
      rec.httpPage = {
        error: errorPayload(err),
        hops,
        final: err.final ? sanitizeResponse(err.final) : null
      };
      const analysis = http.analyseHttp({ hops: err.hops, final: err.final || null, headers: {}, body: '' }, { host });
      return { state: 'fail', summary: analysis.summary, evidence: analysis.evidence, findings: analysis.findings };
    }
    rec.httpPage = { error: errorPayload(err) };
    return {
      state: 'not-evaluated',
      summary: http.describeFetchError(err),
      evidence: [{ label: 'address', value: String(domain) }],
      findings: []
    };
  }
}

function pickOutput(result) {
  return {
    state: result.state,
    summary: result.summary,
    evidence: result.evidence,
    findings: result.findings
  };
}

async function recordDomain(domain, mods) {
  const rec = newRecording(domain);
  const lookup = makeLookup(rec);
  const resolver = makeResolver(rec);
  const request = makeRequest(rec, mods.netguard, lookup);
  const inspect = makeInspect(rec, mods.netguard, lookup);

  const { mailAuth, mailTransport, tls: tlsCheck, hostShape, hardening } = mods;

  // 1. mail-auth (DNS only)
  rec.results['mail-auth'] = pickOutput(await mailAuth.check(domain, { dns: resolver, lookup, now: NOW }));

  // 2. mail-transport (DNS + at most one policy fetch through the injected request)
  rec.results['mail-transport'] = pickOutput(
    await mailTransport.checkMailTransport(domain, { dns: resolver, lookup, request, now: NOW })
  );

  // 3. tls (inspect + redirect discovery through the injected request)
  rec.results.tls = pickOutput(await tlsCheck.checkTls(domain, { lookup, inspect, request }));

  // 4. http — fetchFollowing internally, image probe through the injected request
  rec.results.http = await recordHttpPage(rec, mods, lookup, request, domain);

  // 5. host-shape
  rec.results['host-shape'] = pickOutput(await hostShape.checkHostShape(domain, { lookup, request }));

  // 6. hardening
  rec.results.hardening = pickOutput(
    await hardening.checkHardening(domain, { lookup, dns: resolver, request, now: NOW })
  );

  return rec;
}

// ---------------------------------------------------------------------------
// oracle source fingerprint
// ---------------------------------------------------------------------------

async function walk(dir) {
  const out = [];
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await walk(full)));
    else out.push(full);
  }
  return out;
}

async function sourceFingerprint() {
  const files = [];
  for (const rel of ['src', 'test']) {
    const filesUnder = await walk(path.join(NODE_REPO, rel)).catch(() => []);
    for (const full of filesUnder) {
      if (/\.(mjs|js|json)$/.test(full)) files.push(path.relative(NODE_REPO, full).replaceAll('\\', '/'));
    }
  }
  for (const rel of ['package.json', 'SPEC.md']) {
    try {
      await fs.access(path.join(NODE_REPO, rel));
      files.push(rel);
    } catch {
      /* optional */
    }
  }
  files.sort();
  const lines = [];
  for (const rel of files) {
    const data = await fs.readFile(path.join(NODE_REPO, rel));
    lines.push(`${sha256(data)}  ${rel}`);
  }
  let git = 'unknown';
  let dirty = 'unknown';
  try {
    git = execFileSync('git', ['-C', NODE_REPO, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    dirty = String(execFileSync('git', ['-C', NODE_REPO, 'status', '--porcelain'], { encoding: 'utf8' }).trim().length > 0);
  } catch {
    /* not a git checkout — still record the hashes */
  }
  return [
    `# node repo : ${NODE_REPO}`,
    `# git head  : ${git} (dirty: ${dirty})`,
    `# node      : ${process.version}`,
    `# captured  : ${new Date().toISOString()}`,
    `# files     : ${files.length}`,
    ...lines,
    ''
  ].join('\n');
}


// ---------------------------------------------------------------------------
// pure cases
// ---------------------------------------------------------------------------

function slugCase(value) {
  return JSON.stringify(value);
}

/** Hand-picked edge cases: values below are the ones the Node tests pin by hand. */
const SYNTHETIC = [
  // ---- mail-auth: SPF ----
  ['mail-auth', 'parseSpf', ['v=spf1 -all'], 'hard deny, simplest possible record'],
  ['mail-auth', 'parseSpf', ['v=spf1 include:spf.mailhost.my -all'], 'a realistic Malaysian SME'],
  ['mail-auth', 'parseSpf', ['v=spf1 ip4:203.0.113.0/24 ip6:2001:db8::/32 a:mail.example.my/24 mx ptr exists:%{i}.example.my include:_spf.example.my redirect=_spf2.example.my ~all'], 'every mechanism and modifier at once'],
  ['mail-auth', 'parseSpf', ['v=spf1 include:a.my include:b.my include:c.my include:d.my include:e.my include:f.my include:g.my include:h.my include:i.my include:j.my include:k.my -all'], '11 includes: over the RFC 7208 ten-lookup limit'],
  ['mail-auth', 'parseSpf', ['v=spf2.0/pra -all'], 'wrong version'],
  ['mail-auth', 'parseSpf', ['spf1 -all'], 'no v= prefix'],
  ['mail-auth', 'parseSpf', ['v=spf1 +all'], 'permissive all'],
  ['mail-auth', 'parseSpf', ['v=spf1'], 'bare version, no terms'],
  ['mail-auth', 'findSpfRecords', [[['v=spf1 -all']]], 'findSpfRecords expects joined strings, not chunk arrays'],
  ['mail-auth', 'joinTxtChunks', [[['v=spf1 ', 'include:a.my ', '-all'], 'not-an-array', null]], 'chunked TXT answer'],
  // ---- mail-auth: DMARC / DKIM / MX ----
  ['mail-auth', 'parseDmarc', ['v=DMARC1; p=quarantine; sp=reject; pct=75; adkim=s; aspf=r; rua=mailto:a@x.my, mailto:b@y.my; fo=1'], 'all the common tags'],
  ['mail-auth', 'parseDmarc', ['v=DMARC1; p=reject'], 'minimal reject'],
  ['mail-auth', 'parseDmarc', ['p=reject'], 'missing v=DMARC1'],
  ['mail-auth', 'parseDmarc', ['v=DMARC1; p=none'], 'monitor only'],
  ['mail-auth', 'parseDmarc', ['v=DMARC1; p=bogus'], 'invalid policy'],
  ['mail-auth', 'parseDmarc', ['v=DMARC1; p=reject; pct=0'], 'pct zero'],
  ['mail-auth', 'readDkimKey', [['v=DKIM1; k=rsa; p=']], 'empty p=: revoked key'],
  ['mail-auth', 'readDkimKey', [['v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A']], 'rsa key present'],
  ['mail-auth', 'readDkimKey', [['v=DKIM1; k=rsa']], 'no p= at all'],
  ['mail-auth', 'readDkimKey', [['p=abc']], 'missing v=DKIM1'],
  ['mail-auth', 'readDkimKey', [[]], 'no records'],
  ['mail-auth', 'parseMx', [[{ exchange: 'mx2.mailhost.my', priority: 20 }, { exchange: 'mx1.mailhost.my', priority: 10 }]], 'two MX out of order'],
  ['mail-auth', 'parseMx', [[{ exchange: '.', priority: 0 }]], 'null MX (RFC 7505)'],
  ['mail-auth', 'parseMx', [[]], 'no MX records'],
  ['mail-auth', 'registrableApex', ['mail.example.co.uk'], 'multi-label public suffix'],
  ['mail-auth', 'registrableApex', ['www.hoelee.com'], 'www under apex'],
  // ---- mail-transport ----
  ['mail-transport', 'parseTags', ['v=DMARC1; p=reject; rua=mailto:a@b.c'], 'generic tag parser'],
  ['mail-transport', 'parseTags', ['v=STSv1; id=1; id=2'], 'repeated tag'],
  ['mail-transport', 'parseMtaStsTxt', [['v=STSv1; id=20240101T000000']], 'valid'],
  ['mail-transport', 'parseMtaStsTxt', [['v=STSv1x; id=abc']], 'wrong version'],
  ['mail-transport', 'parseMtaStsTxt', [[]], 'missing record'],
  ['mail-transport', 'parseMtaStsPolicy', ['version: STSv1\nmode: enforce\nmax_age: 86400\nmx: mx.zoho.com\nmx: mx2.zoho.com\n'], 'canonical enforce policy'],
  ['mail-transport', 'parseMtaStsPolicy', ['# generated\r\nversion: STSv1\r\nmode: TESTING\r\nmax_age: 604800\r\nmx: MX.Example.COM.\r\n'], 'CRLF, comments, uppercase'],
  ['mail-transport', 'parseMtaStsPolicy', ['<html><body>Welcome to nginx</body></html>'], 'not a policy file at all'],
  ['mail-transport', 'parseMtaStsPolicy', ['version: STSv1\nmode: enforce\nmx: mx.example.com\n'], 'missing max_age'],
  ['mail-transport', 'parseMtaStsPolicy', ['version: STSv1\nmode: enforce\nmax_age: 86400\n'], 'missing mx'],
  ['mail-transport', 'parseMtaStsPolicy', ['version: STSv1\nmode: strict\nmax_age: 86400\nmx: mx.example.com\n'], 'unknown mode'],
  ['mail-transport', 'parseTlsRptTxt', [['v=TLSRPTv1; rua=mailto:tls@example.com,mailto:ops@example.com']], 'valid TLS-RPT'],
  ['mail-transport', 'parseTlsRptTxt', [['v=TLSRPTv1;']], 'no rua'],
  ['mail-transport', 'parseTlsRptTxt', [['v=TLSRPTv2; rua=mailto:tls@example.com']], 'wrong version'],
  ['mail-transport', 'parseBimiTxt', [['v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem']], 'full BIMI'],
  ['mail-transport', 'parseBimiTxt', [['v=BIMI1; l=']], 'no logo'],
  ['mail-transport', 'parseBimiTxt', [[]], 'no record'],
  ['mail-transport', 'policyUrl', ['example.com'], 'policy URL builder'],
  // ---- tls ----
  ['tls', 'parseCertDate', ['Mar  1 12:00:00 2027 GMT'], 'OpenSSL date with double space'],
  ['tls', 'parseCertDate', ['Jan  8 00:00:00 2026 GMT'], 'single-digit day'],
  ['tls', 'parseCertDate', ['2026-01-08T00:00:00.000Z'], 'ISO date'],
  ['tls', 'parseCertDate', ['not a date'], 'garbage'],
  ['tls', 'parseCertDate', [null], 'null'],
  ['tls', 'parseSanList', ['DNS:example.com, DNS:www.example.com'], 'two DNS SANs'],
  ['tls', 'sanNames', ['DNS:example.com, DNS:*.example.com'], 'wildcard SAN'],
  ['tls', 'matchesName', ['example.com', 'example.com'], 'exact'],
  ['tls', 'matchesName', ['WWW.Example.com', '*.example.com'], 'case-insensitive wildcard'],
  ['tls', 'matchesName', ['www.example.com', 'example.com'], 'no wildcard on parent'],
  ['tls', 'matchesName', ['example.com', '*.example.com'], 'wildcard does not cover the apex'],
  ['tls', 'matchesName', ['a.b.example.com', '*.example.com'], 'wildcard covers one label only'],
  ['tls', 'matchesName', ['www.example.com.', 'www.example.com'], 'trailing dot'],
  ['tls', 'isWeakSignature', ['sha256WithRSAEncryption'], 'SHA-256 RSA is fine'],
  ['tls', 'isWeakSignature', ['sha1WithRSAEncryption'], 'SHA-1 is weak'],
  ['tls', 'isWeakSignature', ['md5WithRSAEncryption'], 'MD5 is weak'],
  ['tls', 'isWeakSignature', ['ecdsa-with-SHA256'], 'ECDSA SHA-256 is fine'],
  // ---- http ----
  ['http', 'parseHead', ['<html><head><title>Hello there</title><meta name="description" content="A description"><meta property="og:title" content="OG title"></head><body><h1>Hi</h1></body></html>'], 'title + description + og:title'],
  ['http', 'parseHead', ['<html><head></head><body>no head tags</body></html>'], 'nothing to find'],
  ['http', 'parseHead', [''], 'empty body'],
  // ---- host-shape ----
  ['host-shape', 'planForms', ['example.com'], 'bare apex: plan both forms'],
  ['host-shape', 'planForms', ['www.example.com'], 'www input'],
  ['host-shape', 'planForms', ['shop.example.co.uk'], 'multi-label suffix'],
  ['host-shape', 'planForms', ['localhost'], 'not a public domain'],
  ['host-shape', 'planForms', ['127.0.0.1'], 'IP literal'],
  ['host-shape', 'planForms', ['not a domain'], 'spaces'],
  ['host-shape', 'normaliseAddress', ['https://Example.COM/'], 'URL with mixed case and path'],
  ['host-shape', 'normaliseAddress', ['WWW.Example.com'], 'bare mixed-case host'],
  ['host-shape', 'normaliseAddress', ['example.com.'], 'trailing dot'],
  // ---- hardening ----
  ['hardening', 'formatBytes', [0], 'zero'],
  ['hardening', 'formatBytes', [512], 'bytes'],
  ['hardening', 'formatBytes', [1024], 'one KiB'],
  ['hardening', 'formatBytes', [1536], '1.5 KiB'],
  ['hardening', 'formatBytes', [1048576], 'one MiB'],
  ['hardening', 'parseSetCookie', ['sid=abc; Path=/; HttpOnly; Secure; SameSite=Lax'], 'full flags'],
  ['hardening', 'parseSetCookie', ['a=b'], 'bare name=value'],
  ['hardening', 'parseSetCookie', ['x=y; Max-Age=3600; SameSite=None'], 'max-age session cookie'],
  ['hardening', 'detectVersionBanner', [{ server: 'nginx/1.24.0' }], 'nginx with version'],
  ['hardening', 'detectVersionBanner', [{ server: 'cloudflare' }], 'vendor without version'],
  ['hardening', 'detectVersionBanner', [{ 'x-powered-by': 'PHP/8.1.2' }], 'x-powered-by'],
  ['hardening', 'detectVersionBanner', [{}], 'no banner'],
  ['hardening', 'describeIssuer', [{ O: "Let's Encrypt", CN: 'R3' }], 'O + CN'],
  ['hardening', 'describeIssuer', [{ CN: 'R3' }], 'CN only'],
  ['hardening', 'describeIssuer', [null], 'no issuer'],
  ['hardening', 'caaNames', ['www.shop.example.com'], 'CAA walk names'],
  ['hardening', 'analyseCookies', [['sid=abc; HttpOnly; Secure; SameSite=Lax', 'theme=dark']], 'one hardened, one bare'],
  ['hardening', 'analyseCookies', [[]], 'no cookies'],
  ['hardening', 'analyseCompression', [{ contentEncoding: 'gzip', contentLength: 4096, decodedBytes: 16384 }], 'gzip 4x shrink'],
  ['hardening', 'analyseCompression', [{}], 'nothing measured']
];

/** Boundary cases for `Math.floor((validToMs - now) / DAY_MS)` in summariseTls(). */
function tlsExpirySynthetic(now) {
  const leaf = (validTo) => addCertMs({
    validTo,
    subjectAltName: 'DNS:example.com',
    issuer: { O: 'Example CA', CN: 'Example R1' },
    signatureAlgorithm: 'sha256WithRSAEncryption'
  });
  const info = (validTo) => {
    const cert = leaf(validTo);
    return { host: 'example.com', cert, chain: [{ ...cert }] };
  };
  // summariseTls(tlsInfo, options) takes TWO arguments: the case arguments are [info, options].
  // (The first recording wrapped them in an extra array, so the oracle only ever saw the wrapper.)
  const at = (validTo) => [info(validTo), { host: 'example.com', now }];
  return [
    ['tls', 'summariseTls', at('Jan  1 11:59:59 2027 GMT'), 'floor not trunc: one second past expiry is -1 day, not 0'],
    ['tls', 'summariseTls', at('Jan  1 12:00:01 2027 GMT'), 'one second left floors to 0 days'],
    ['tls', 'summariseTls', at('Jan  3 12:00:00 2027 GMT'), 'exactly two days left is 2'],
    ['tls', 'summariseTls', at('Jan  3 11:59:59 2027 GMT'), 'two days minus one second floors to 1'],
    ['tls', 'summariseTls', at('Dec 30 12:00:00 2026 GMT'), 'two days expired is -2']
  ];
}

function buildPureCases(records, mods) {
  const calls = [];
  const add = (module, fn, args, note) => calls.push({ module, fn, args, note });

  for (const rec of records) {
    for (const e of rec.dns || []) {
      if (!e.ok) continue;
      if (e.op === 'resolveTxt' && Array.isArray(e.ok)) {
        const joined = mods.mailAuth.joinTxtChunks(e.ok);
        add('mail-auth', 'joinTxtChunks', [e.ok], `resolveTxt(${e.name})`);
        add('mail-auth', 'findSpfRecords', [joined], `resolveTxt(${e.name})`);
        for (const one of joined) {
          if (/^v=spf1(\s|$)/i.test(String(one).trim())) add('mail-auth', 'parseSpf', [one], `live ${e.name}`);
        }
        if (e.name.startsWith('_dmarc.') && joined[0] !== undefined) add('mail-auth', 'parseDmarc', [joined[0]], `live ${e.name}`);
        if (e.name.includes('._domainkey.')) add('mail-auth', 'readDkimKey', [joined], `live ${e.name}`);
        if (e.name.startsWith('_mta-sts.')) add('mail-transport', 'parseMtaStsTxt', [joined], `live ${e.name}`);
        if (e.name.startsWith('_smtp._tls.')) add('mail-transport', 'parseTlsRptTxt', [joined], `live ${e.name}`);
        if (e.name.startsWith('default._bimi.')) add('mail-transport', 'parseBimiTxt', [joined], `live ${e.name}`);
      }
      if (e.op === 'resolveMx') add('mail-auth', 'parseMx', [e.ok], `live ${e.name}`);
      if (e.op === 'resolveCaa') {
        add('hardening', 'normaliseCaa', [e.ok], `live ${e.name}`);
        add('hardening', 'caaIssueValues', [e.ok], `live ${e.name}`);
      }
    }

    for (const e of rec.tls || []) {
      if (!e.ok) continue;
      const info = e.ok.info;
      const cert = (info && info.cert) || {};
      add('tls', 'summariseTls', [info, { host: e.host, now: NOW }], `live inspect ${e.host}`);
      if (cert.subjectAltName) {
        add('tls', 'sanNames', [cert.subjectAltName], `live ${e.host}`);
        add('tls', 'parseSanList', [cert.subjectAltName], `live ${e.host}`);
      }
      if (cert.validTo) add('tls', 'parseCertDate', [cert.validTo], `live ${e.host}`);
      if (cert.signatureAlgorithm) add('tls', 'isWeakSignature', [cert.signatureAlgorithm], `live ${e.host}`);
      if (cert.issuer) add('hardening', 'describeIssuer', [cert.issuer], `live ${e.host}`);
    }

    const page = rec.httpPage && rec.httpPage.ok;
    if (page) {
      const cookies = (page.final && page.final.headers && page.final.headers['set-cookie']) || [];
      if (cookies.length) add('hardening', 'analyseCookies', [cookies], `live set-cookie ${rec.domain}`);
    }
  }

  for (const c of tlsExpirySynthetic(NOW)) add(...c);
  for (const [module, fn, args, note] of SYNTHETIC) add(module, fn, args, note);
  return calls;
}

function resolveFn(mods, module, fn) {
  const table = {
    'mail-auth': mods.mailAuth,
    'mail-transport': mods.mailTransport,
    tls: mods.tls,
    http: mods.http,
    'host-shape': mods.hostShape,
    hardening: mods.hardening
  };
  const target = table[module];
  if (!target || typeof target[fn] !== 'function') throw new Error(`unknown pure function ${module}.${fn}`);
  return target[fn];
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

async function main() {
  const mods = {
    mailAuth: await load('src/checks/mail-auth.mjs'),
    mailTransport: await load('src/checks/mail-transport.mjs'),
    tls: await load('src/checks/tls.mjs'),
    http: await load('src/checks/http.mjs'),
    hostShape: await load('src/checks/host-shape.mjs'),
    hardening: await load('src/checks/hardening.mjs'),
    netguard: await load('src/lib/net-guard.mjs')
  };

  await fs.mkdir(FIXTURES, { recursive: true });

  if (!PURE_ONLY) {
    for (const domain of DOMAINS) {
      const rec = await recordDomain(domain, mods);
      await writeJson(path.join(FIXTURES, 'live', `${domain}.json`), rec);
      const states = Object.entries(rec.results)
        .map(([id, out]) => `${id}=${out.state}`)
        .join(' ');
      console.log(`live ${domain}: ${states} (dns ${rec.dns.length}, http ${rec.http.length}, tls ${rec.tls.length})`);
    }
    await fs.writeFile(path.join(FIXTURES, 'node-source.sha256'), await sourceFingerprint());
  }

  const liveDir = path.join(FIXTURES, 'live');
  const live = [];
  for (const file of (await fs.readdir(liveDir)).filter((f) => f.endsWith('.json')).sort()) {
    live.push(JSON.parse(await fs.readFile(path.join(liveDir, file), 'utf8')));
  }

  const calls = buildPureCases(live, mods);
  const pureDir = path.join(FIXTURES, 'pure');
  await fs.rm(pureDir, { recursive: true, force: true });

  const seen = new Set();
  const counters = new Map();
  let written = 0;
  for (const call of calls) {
    const key = slugCase([call.module, call.fn, call.args]);
    if (seen.has(key)) continue;
    seen.add(key);

    const fn = resolveFn(mods, call.module, call.fn);
    let expected;
    try {
      expected = JSON.parse(JSON.stringify((await fn(...call.args)) ?? null));
    } catch (err) {
      console.warn(`skip ${call.module}.${call.fn}: ${err && err.message}`);
      continue;
    }

    const bucket = `${call.module}/${call.fn}`;
    const index = (counters.get(bucket) || 0) + 1;
    counters.set(bucket, index);
    const file = path.join(pureDir, call.module, call.fn, `${String(index).padStart(3, '0')}.json`);
    await writeJson(file, { module: call.module, fn: call.fn, note: call.note, args: call.args, expected });
    written += 1;
  }

  console.log(`fixtures: ${live.length} live domains, ${written} pure cases, ${counters.size} pure functions`);
}

await main();
