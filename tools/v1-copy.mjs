/**
 * tools/v1-copy.mjs — the explicit W6.0 copy diff applied on top of oracle-rendered HTML.
 *
 * The Node oracle still renders the seven-check copy (with the who-holds check). v1 ships six
 * checks, so the HTML golden fixtures are "oracle bytes + this table". Every rule states how many
 * times it must match; a rule that stops matching (or matches more often than expected) throws,
 * so an oracle template tweak can never silently disable a substitution.
 *
 * Rules are scoped by page kind: 'all', 'hub', 'about' (about.html) and 'report' (report-*.html and
 * synthetic-*.html). Blank-line rules undo the deleted `{who_holds}` line in the report template.
 */

const ALT_OLD =
  'Hoelee domain check: certificate, email records, WhatsApp card, www and registry in one pass';
const ALT_NEW =
  'Hoelee domain check: certificate, email records, mail transport, link preview, www and page hardening in one pass';

const HUB_LEDE_OLD = `<p class="lede">Seven things decide whether a Malaysian business looks real online: the padlock that
expires without warning, the email settings that let anyone spoof your address, the records that
stop mail being downgraded on the way, the link preview your customer sees when you send them a
WhatsApp, whether the address works both with and without www, who actually holds the domain, the
mail and the hosting, and whether the page is served with compression, cookie flags and a version
banner. This service reads all seven from the public internet, in a few seconds.</p>`;
const HUB_LEDE_NEW = `<p class="lede">Six things decide whether a Malaysian business looks real online: the padlock that
expires without warning, the email settings that let anyone spoof your address, the records that
stop mail being downgraded on the way, the link preview your customer sees when you send them a
WhatsApp, whether the address works both with and without www, and whether the page is served with
compression, cookie flags and a version banner. This service reads all six from the public
internet, in a few seconds.</p>`;

const HUB_TRUST_OLD = `  <div class="node"><span class="step">01</span><h3>Registry</h3><p>The domain is registered, paid for and not on hold.</p></div>
  <div class="node"><span class="step">02</span><h3>Redirects</h3><p>With and without www both land on the same live page.</p></div>
  <div class="node"><span class="step">03</span><h3>HTTPS &amp; SSL</h3><p>The certificate is valid at the address a visitor actually reaches.</p></div>
  <div class="node"><span class="step">04</span><h3>Mail &amp; preview</h3><p>Mail records hold, and the chat card shows your real image and title.</p></div>`;
const HUB_TRUST_NEW = `  <div class="node"><span class="step">01</span><h3>DNS &amp; mail</h3><p>The SPF, DKIM and DMARC records that say who may send as you.</p></div>
  <div class="node"><span class="step">02</span><h3>Redirects &amp; www</h3><p>With and without www both land on the same live page.</p></div>
  <div class="node"><span class="step">03</span><h3>HTTPS &amp; SSL</h3><p>The certificate is valid at the address a visitor actually reaches.</p></div>
  <div class="node"><span class="step">04</span><h3>Preview &amp; hardening</h3><p>The chat card shows your real image and title, and the page is served carefully.</p></div>`;

const HUB_CARD_OLD = `  <div class="card">
    <h3>Who holds the keys</h3>
    <p class="muted">Registrar and expiry date from the registry, who runs your mail, where the site
    sits and how many nameservers hold it up — the facts a business owner is usually paying somebody
    else to remember.</p>
  </div>
`;

const ABOUT_REQUESTS_OLD = `  policy file for MTA-STS; one HEAD for the preview image your page declares; three requests to
  compare your address with and without www; and two for the registry record behind the expiry
  date. That is under twenty-five requests in the worst case, none of which downloads a second page`;
const ABOUT_REQUESTS_NEW = `  policy file for MTA-STS; one HEAD for the preview image your page declares; three requests to
  compare your address with and without www. That is under twenty-five requests in the worst case,
  none of which downloads a second page`;

const ABOUT_PROOF_OLD = `<code>og:image</code>, three requests comparing your address with and without www, and two to the
domain registry — all carrying the user agent`;
const ABOUT_PROOF_NEW = `<code>og:image</code>, three requests comparing your address with and without www — all carrying the
user agent`;

/** Every rule has an exact expected hit count for the files it applies to. */
const TEXT_RULES = [
  { scope: 'all', name: 'og:image:alt', find: ALT_OLD, replace: ALT_NEW, expect: 1 },
  { scope: 'hub', name: 'hub lede', find: HUB_LEDE_OLD, replace: HUB_LEDE_NEW, expect: 1 },
  { scope: 'hub', name: 'trust-flow nodes', find: HUB_TRUST_OLD, replace: HUB_TRUST_NEW, expect: 1 },
  { scope: 'hub', name: 'remove who-holds card', find: HUB_CARD_OLD, replace: '', expect: 1 },
  {
    scope: 'hub',
    name: 'seven narrow questions',
    find: 'It answers seven narrow questions with evidence you can see',
    replace: 'It answers six narrow questions with evidence you can see',
    expect: 1
  },
  {
    scope: 'hub',
    name: 'run all checks button',
    find: 'Run all seven checks',
    replace: 'Run all six checks',
    expect: 1
  },
  { scope: 'about', name: 'about request budget', find: ABOUT_REQUESTS_OLD, replace: ABOUT_REQUESTS_NEW, expect: 1 },
  { scope: 'about', name: 'about proof requests', find: ABOUT_PROOF_OLD, replace: ABOUT_PROOF_NEW, expect: 1 },
  {
    scope: 'report',
    name: 'report ownership -> page hardening (title + description, also og)',
    find: 'domain ownership',
    replace: 'page hardening',
    expect: 4
  }
];

function scopeMatches(scope, file) {
  if (scope === 'all') return true;
  if (scope === 'hub') return file === 'hub.html';
  if (scope === 'about') return file === 'about.html';
  if (scope === 'report') return file.startsWith('report-') || file.startsWith('synthetic-');
  throw new Error(`v1-copy: unknown scope ${scope}`);
}

function replaceExact(html, rule, file) {
  const parts = html.split(rule.find);
  const hits = parts.length - 1;
  if (hits !== rule.expect) {
    throw new Error(
      `v1-copy: rule "${rule.name}" (${rule.scope}) expected ${rule.expect} hit(s) in ${file}, got ${hits}`
    );
  }
  return parts.join(rule.replace);
}

/**
 * Remove the single newline that the deleted `{who_holds}` template line contributed between the
 * preview section and the TLS section. The oracle renders `{preview}\n\n{who}\n{tls}`; v1 renders
 * `{preview}\n\n{tls}`. Two shapes exist because {preview} / {tls} can be empty:
 *   - preview card present:  first `</section>\n\n\n` run after the WhatsApp card loses one `\n`;
 *   - preview empty, TLS present: `</div>\n\n\n\n\n<section ... id="tls">` loses one `\n`.
 */
function applyReportBlankLineRule(html, file) {
  const previewMarker = 'How your link looks in WhatsApp';
  if (html.includes(previewMarker)) {
    const markerAt = html.indexOf(previewMarker);
    const needle = '</section>\n\n\n';
    const at = html.indexOf(needle, markerAt);
    if (at < 0) {
      throw new Error(`v1-copy: report blank-line rule could not find preview boundary in ${file}`);
    }
    return html.slice(0, at) + '</section>\n\n' + html.slice(at + needle.length);
  }
  const tlsNeedle = '</div>\n\n\n\n\n<section class="card" id="tls">';
  const parts = html.split(tlsNeedle);
  if (parts.length - 1 !== 1) {
    throw new Error(
      `v1-copy: report blank-line rule expected 1 summary->TLS boundary in ${file}, got ${parts.length - 1}`
    );
  }
  return parts.join('</div>\n\n\n\n<section class="card" id="tls">');
}

/** Apply the complete v1 copy table to one oracle-rendered HTML page. */
export function applyV1Copy(html, file) {
  let out = html;
  let applied = 0;
  for (const rule of TEXT_RULES) {
    if (!scopeMatches(rule.scope, file)) continue;
    out = replaceExact(out, rule, file);
    applied += 1;
  }
  if (file.startsWith('report-') || file.startsWith('synthetic-')) {
    out = applyReportBlankLineRule(out, file);
    applied += 1;
  }
  return out;
}

export const V1_COPY_META = {
  rules: TEXT_RULES.length,
  scopes: [...new Set(TEXT_RULES.map((rule) => rule.scope))]
};
