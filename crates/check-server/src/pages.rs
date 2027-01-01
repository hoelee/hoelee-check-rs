//! `lib/html.mjs` + `pages.mjs`, transcribed line for line.
//!
//! Every template literal's whitespace matters: the HTML golden fixtures compare byte for byte.
//! Keep the raw strings exactly as they read in the oracle, and route every dynamic value through
//! [`esc`].

use check_core::checks::http::describe_image_probe;
use check_core::{Evidence, Finding, Level, State};

use crate::clock::utc_string_from_iso;
use crate::report::ReportEntry;

pub const PREFIX: &str = "/check";
pub const ORIGIN: &str = "https://www.hoelee.com";

/// `esc()` — `&`, `<`, `>`, `"`, `'` in that order; `null`/`undefined` print as empty.
pub fn esc(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// `abs(path)` — absolute URL under the `/check` prefix.
pub fn abs(path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_owned();
    }
    let tail = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    format!("{ORIGIN}{PREFIX}{tail}")
}

const NAV: [(&str, &str, &str); 4] = [
    ("/spf-dkim-dmarc/", "Email", "spf-dkim-dmarc"),
    ("/ssl/", "Certificate", "ssl"),
    ("/headers/", "Redirects & headers", "headers"),
    ("/about/", "How this works", "about"),
];

/// `layout({title, description, body, active, robots, canonical, extraHead})`.
pub struct Layout<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub body: &'a str,
    pub active: &'a str,
    pub robots: &'a str,
    pub canonical: Option<&'a str>,
    pub extra_head: &'a str,
}

impl<'a> Layout<'a> {
    pub fn new(title: &'a str, description: &'a str, body: &'a str) -> Self {
        Layout {
            title,
            description,
            body,
            active: "",
            robots: "index,follow",
            canonical: None,
            extra_head: "",
        }
    }
}

pub fn layout(l: Layout<'_>) -> String {
    let nav: String = NAV
        .iter()
        .map(|(href, label, key)| {
            let current = if *key == l.active {
                " aria-current=\"page\""
            } else {
                ""
            };
            format!(
                "<a href=\"{}\"{}>{}</a>",
                esc(&format!("{PREFIX}{href}")),
                current,
                esc(label)
            )
        })
        .collect();
    let canonical_owned = l.canonical.map(str::to_owned).unwrap_or_else(|| abs("/"));
    let canonical = esc(&canonical_owned);
    format!(
        r#"<!doctype html>
<html lang="en-MY">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{description}">
<meta name="robots" content="{robots}">
<link rel="canonical" href="{canonical}">
<link rel="stylesheet" href="{prefix}/assets/style.css">
<meta property="og:type" content="website">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<meta property="og:url" content="{canonical}">
<meta property="og:image" content="{og_image}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="Hoelee domain check: certificate, email records, WhatsApp card, www and registry in one pass">
<meta name="twitter:card" content="summary_large_image">
{extra_head}
</head>
<body>
<header class="site"><div class="wrap">
  <a class="brand" href="{prefix}/">Hoelee Check <span>by Hoelee Enterprise</span></a>
  <nav>{nav}</nav>
</div></header>
<main><div class="wrap">
{body}
</div></main>
<footer class="site"><div class="wrap">
  <p>Built and hosted by <a href="https://www.hoelee.com/">Hoelee Enterprise</a>, Perak, Malaysia.
  No trackers, no cookies, no account. Every check reads only what the public internet can already see.</p>
  <p><a href="{prefix}/about/">What this service queries, and what it refuses to do</a></p>
</div></footer>
</body>
</html>
"#,
        title = esc(l.title),
        description = esc(l.description),
        robots = esc(l.robots),
        canonical = canonical,
        prefix = esc(PREFIX),
        og_image = esc(&abs("/assets/og.png")),
        extra_head = l.extra_head,
        nav = nav,
        body = l.body,
    )
}

/// `badge(state, label)`.
pub fn badge(state: &str, label: &str) -> String {
    let cls = if state == "not-evaluated" {
        "neutral"
    } else {
        state
    };
    format!("<span class=\"badge {}\">{}</span>", esc(cls), esc(label))
}

/// `form({action, value, label, button})`.
pub fn form(action: &str, value: &str, label: &str, button: &str) -> String {
    format!(
        r#"<form class="check" method="get" action="{action}">
  <label class="sr" for="d" hidden>{label}</label>
  <input id="d" name="d" type="text" inputmode="url" autocomplete="off" spellcheck="false"
         placeholder="yourbusiness.com.my" value="{value}" required>
  <button type="submit">{button}</button>
</form>"#,
        action = esc(&format!("{PREFIX}{action}")),
        label = esc(label),
        value = esc(value),
        button = esc(button),
    )
}

/// `evidenceTable(rows)`.
pub fn evidence_table(rows: &[Evidence]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let body: String = rows
        .iter()
        .map(|r| {
            let note = match &r.note {
                Some(note) => format!("<div class=\"faint\">{}</div>", esc(note)),
                None => String::new(),
            };
            format!(
                "<tr><th scope=\"row\">{}</th><td><span class=\"mono\">{}</span>{}</td></tr>",
                esc(&r.label),
                esc(&r.value),
                note
            )
        })
        .collect();
    format!("<table class=\"evidence\">{body}</table>")
}

/// `findingList(findings)`.
pub fn finding_list(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return String::new();
    }
    let body: String = findings
        .iter()
        .map(|f| {
            let level = match f.level {
                Level::Ok => "ok",
                Level::Info => "info",
                Level::Warn => "warn",
                Level::Fail => "fail",
            };
            let fix = match &f.fix {
                Some(fix) => format!("<span class=\"fix\">{}</span>", esc(fix)),
                None => String::new(),
            };
            format!(
                "<li class=\"{}\">{}{}</li>",
                esc(level),
                esc(&f.message),
                fix
            )
        })
        .collect();
    format!("<ul class=\"findings\">{body}</ul>")
}

/// `whatsappPreview(preview, host)`.
pub fn whatsapp_preview(preview: Option<&check_core::checks::http::Preview>, host: &str) -> String {
    let image = match preview.and_then(|p| p.image.as_deref()) {
        Some(image) => format!(
            "<img src=\"{}\" alt=\"\" referrerpolicy=\"no-referrer\" loading=\"lazy\">",
            esc(image)
        ),
        None => "No preview image found".to_owned(),
    };
    let title = preview
        .and_then(|p| p.title.as_deref())
        .filter(|t| !t.is_empty())
        .unwrap_or(host);
    let description = preview
        .and_then(|p| p.description.as_deref())
        .filter(|d| !d.is_empty())
        .unwrap_or("No description found — WhatsApp will show the bare link.");
    format!(
        r#"<div class="wa">
  <div class="wa-label">How your link looks in WhatsApp</div>
  <div class="wa-img">{image}</div>
  <div class="wa-title">{title}</div>
  <div class="wa-desc">{desc}</div>
  <div class="wa-url">{host_upper}</div>
</div>"#,
        image = image,
        title = esc(title),
        desc = esc(description),
        host_upper = esc(&host.to_uppercase()),
    )
}

const STATE_BADGE: [(&str, &str, &str); 4] = [
    ("ok", "ok", "OK"),
    ("warn", "warn", "Attention"),
    ("fail", "fail", "Broken"),
    ("not-evaluated", "neutral", "Skipped — not a fault"),
];

fn state_badge(state: State) -> String {
    let key = match state {
        State::Ok => "ok",
        State::Warn => "warn",
        State::Fail => "fail",
        State::NotEvaluated => "not-evaluated",
    };
    let (cls, label) = STATE_BADGE
        .iter()
        .find(|(k, _, _)| *k == key)
        .map(|(_, cls, label)| (*cls, *label))
        .unwrap_or(("neutral", "Skipped — not a fault"));
    badge(cls, label)
}

const CTA: &str = r#"<div class="card">
  <h3>Want this fixed rather than explained?</h3>
  <p class="muted">Hoelee Enterprise is a one-person studio in Perak that looks after Malaysian business
  websites and business email. If a check above is red and you would rather someone just did it,
  <a href="https://www.hoelee.com/">have a look at what we do</a> or write to
  <a href="mailto:me@hoelee.com">me@hoelee.com</a>.</p>
</div>"#;

/* ---------------------------------------------------------------- hub */

pub fn hub_page() -> String {
    let body = format!(
        r#"
<h1>Check your domain the way a customer meets it</h1>
<p class="lede">Seven things decide whether a Malaysian business looks real online: the padlock that
expires without warning, the email settings that let anyone spoof your address, the records that
stop mail being downgraded on the way, the link preview your customer sees when you send them a
WhatsApp, whether the address works both with and without www, who actually holds the domain, the
mail and the hosting, and whether the page is served with compression, cookie flags and a version
banner. This service reads all seven from the public internet, in a few seconds.</p>

{form}
<p class="faint">Enter the domain you send email from and put on your name card. Nothing is installed,
nothing is uploaded, and no account is needed.</p>

<h2>What a customer&rsquo;s phone settles before it trusts your link</h2>
<div class="trust-flow">
  <div class="node"><span class="step">01</span><h3>Registry</h3><p>The domain is registered, paid for and not on hold.</p></div>
  <div class="node"><span class="step">02</span><h3>Redirects</h3><p>With and without www both land on the same live page.</p></div>
  <div class="node"><span class="step">03</span><h3>HTTPS &amp; SSL</h3><p>The certificate is valid at the address a visitor actually reaches.</p></div>
  <div class="node"><span class="step">04</span><h3>Mail &amp; preview</h3><p>Mail records hold, and the chat card shows your real image and title.</p></div>
</div>
<p class="faint">All four are public records and public responses. That is why this needs no login, installs
nothing, and can be re-run by anyone you send the report to.</p>

<div class="grid" style="margin-top:28px">
  <div class="card">
    <h3><a href="{prefix}/ssl/">Certificate &amp; HTTPS</a></h3>
    <p class="muted">When the padlock expires, Chrome shows a full-page warning and every customer
    turns back. We read the live certificate off the same connection a browser would make.</p>
  </div>
  <div class="card">
    <h3><a href="{prefix}/spf-dkim-dmarc/">Email: SPF, DKIM, DMARC</a></h3>
    <p class="muted">Without these, anyone can send mail that claims to be from your address — and
    your own invoices start landing in spam.</p>
  </div>
  <div class="card">
    <h3><a href="{prefix}/headers/">Redirects, headers &amp; link preview</a></h3>
    <p class="muted">We follow the redirect chain a visitor follows, then draw the card WhatsApp will
    show when someone pastes your link into a chat.</p>
  </div>
  <div class="card">
    <h3>With and without www</h3>
    <p class="muted">Both forms of your address are requested. If they end on different pages, a link
    you share on WhatsApp opens the wrong one for half the people who tap it.</p>
  </div>
  <div class="card">
    <h3>Mail transport: MTA-STS, TLS reports, BIMI</h3>
    <p class="muted">SPF and DMARC say who may send as you. These three say the mail cannot be
    downgraded in transit, that you hear about failures, and that your logo can appear in the inbox.</p>
  </div>
  <div class="card">
    <h3>Compression, CAA, cookies, version banners</h3>
    <p class="muted">Four small facts about how the page is served: whether it arrives compressed,
    which authorities may issue a certificate, whether cookies are locked down, and whether the
    server is advertising its own version.</p>
  </div>
  <div class="card">
    <h3>Who holds the keys</h3>
    <p class="muted">Registrar and expiry date from the registry, who runs your mail, where the site
    sits and how many nameservers hold it up — the facts a business owner is usually paying somebody
    else to remember.</p>
  </div>
</div>

<h2>What this is not</h2>
<p>It is not a security audit, not a penetration test, and not a guarantee about where your email
lands. It answers seven narrow questions with evidence you can see, and it says
<strong>skipped</strong> — not <strong>broken</strong> — when a site's firewall refuses to talk to a
machine. <a href="{prefix}/about/">Exactly what it queries is written down here.</a></p>

<p class="faint">More browser-based utilities that never upload your data — CSV, WhatsApp links, email
headers: <a href="https://tools.hoelee.com/">tools.hoelee.com</a>.</p>
"#,
        form = form("/", "", "Domain name", "Run all seven checks"),
        prefix = esc(PREFIX),
    );
    layout(Layout {
        title: "Hoelee Check — free domain, certificate and email check for Malaysian businesses",
        description: "Check the certificate, the SPF/DKIM/DMARC records and the WhatsApp link preview of any Malaysian business domain. Free, no account, nothing uploaded, results you can share.",
        body: &body,
        active: "",
        robots: "index,follow",
        canonical: Some(&abs("/")),
        extra_head: "",
    })
}

/* ----------------------------------------------------------- ssl page */

pub fn ssl_page() -> String {
    let body = format!(
        r#"
<h1>SSL certificate check — will the padlock still be there next month?</h1>
<p class="lede">Most Malaysian SME sites do not break because of an attack. They break because a free
certificate expired quietly on a Sunday and cPanel AutoSSL did not renew it. This check reads the
certificate your server is presenting right now and tells you how many days are left.</p>

{form}

<h2>What the check reads</h2>
<ul class="muted">
  <li>The certificate the server actually presents on port 443 — not what a control panel claims.</li>
  <li>Days until expiry, and the exact expiry date.</li>
  <li>Whether the name you typed is listed in the certificate (including a wildcard match), because
  a valid certificate for the wrong name is still a warning page.</li>
  <li>The issuer, the chain, and the signature algorithm — SHA-1 certificates were deprecated years
  ago and some Android devices refuse them outright.</li>
</ul>

<h2>What it cannot tell you</h2>
<p>Whether the certificate is trusted on every old phone in Malaysia, and whether your host renews it
automatically. It also cannot read a certificate that is only served on a port other than 443, and it
cannot see a site behind a CDN that refuses automated visitors — in that case the result says
<strong>skipped</strong>, and it does not pretend otherwise.</p>

<h2>How to read the result</h2>
<p class="muted"><strong>Looks right</strong> means the certificate is valid for this name with more
than a month left. <strong>Needs attention</strong> means under 30 days — plenty of time, which is
exactly why it is worth acting on now. <strong>Broken</strong> means expired, wrong name, or a chain
that browsers do not accept: visitors are seeing a warning page today.</p>

<h2>Frequently asked</h2>
<h3>Is this the same as an SSL Labs grade?</h3>
<p>No. A grade weighs cipher suites, protocol versions and dozens of other things. This answers a
smaller question — is the certificate valid for this name, and when does it die — because that is the
one that takes a small business offline.</p>
<h3>Why does it say skipped?</h3>
<p>The site's firewall or CDN refused an automated connection. Blocking bots is normal protection.
We report it as skipped so nobody can screenshot our page and claim your site is unsafe.</p>
<h3>How often should I check?</h3>
<p>Once a month is enough for a certificate, or whenever a hosting bill changes. Set a reminder seven
days before the expiry date shown.</p>
{cta}
"#,
        form = form("/ssl/", "", "Domain name", "Check the certificate"),
        cta = CTA,
    );
    layout(Layout {
        title: "SSL certificate check for Malaysian websites — expiry, chain and wildcard match",
        description: "Read the live SSL certificate of any domain: days to expiry, issuer, chain and whether the name matches. Free, no account, nothing uploaded, and a firewall block is reported as skipped.",
        body: &body,
        active: "ssl",
        robots: "index,follow",
        canonical: Some(&abs("/ssl/")),
        extra_head: "",
    })
}

/* ------------------------------------------------------- email page */

pub fn email_auth_page() -> String {
    let body = format!(
        r#"
<h1>SPF, DKIM and DMARC check — can someone else send email as your business?</h1>
<p class="lede">If your domain has no SPF record and no DMARC policy, a stranger can send an invoice
from <span class="mono">accounts@yourbusiness.com.my</span> and your customer has no way to tell.
The same missing records are why your own quotations end up in the spam folder. This check reads the
public DNS records and explains what they mean in business terms.</p>

{form}

<h2>What we look at</h2>
<ul class="muted">
  <li><strong>SPF</strong> — which servers are allowed to send mail as your domain, what happens to
  everyone else, and how many DNS lookups the record costs (the limit is ten, and a record that
  quietly passes it fails for everybody).</li>
  <li><strong>DMARC</strong> — what your domain asks receivers to do with mail that fails the check.
  A policy of <span class="mono">p=none</span> only asks for reports: spoofing is still allowed.</li>
  <li><strong>DKIM</strong> — whether a public key exists at the common selector names, so receivers
  can prove a message was not altered on the way.</li>
  <li><strong>MX</strong> — the servers that receive your mail, in priority order, and whether a
  null MX says this domain deliberately accepts none.</li>
</ul>

<h2>What this check cannot claim</h2>
<p>A real SPF verdict is computed by the receiving mail server against the IP address that sent the
message. We do not have that message, so we report the <em>shape</em> of your record and what it
implies — never "SPF passes". Likewise, a DKIM key is published under a selector only the sender
knows; we can look at the thirteen common ones, and if none answer we say so instead of declaring
DKIM missing.</p>

<h2>How to read the result</h2>
<p class="muted"><strong>Looks right</strong>: an SPF record that ends in a hard fail, a DMARC policy
that rejects, at least one DKIM key, and mail servers that answer.
<strong>Needs attention</strong>: monitoring-only DMARC, a soft SPF ending, or no key at the common
selectors. <strong>Broken</strong>: no SPF record, more than one SPF record, or no MX at all — mail is
either spoofable or not arriving.</p>

<h2>Frequently asked</h2>
<h3>Does this read my email?</h3>
<p>No. It reads public DNS records that anyone can look up, and nothing else. There is no mailbox
access and no message content anywhere in this service.</p>
<h3>I use Google Workspace or Microsoft 365. Is this still relevant?</h3>
<p>Yes, and it is usually fine by default — but a domain that was migrated often keeps an old SPF
record that no longer lists the right servers, and that is exactly what this check finds.</p>
<h3>Somebody already spoofed us. What now?</h3>
<p>Publish DMARC with <span class="mono">p=reject</span> after a month of reports, and make sure SPF
and DKIM both align first. Doing it in the other order breaks your own outbound mail.</p>
{cta}
"#,
        form = form(
            "/spf-dkim-dmarc/",
            "",
            "Domain name",
            "Check the email records"
        ),
        cta = CTA,
    );
    layout(Layout {
        title: "SPF, DKIM and DMARC check for Malaysian domains — in plain English",
        description: "Read the SPF, DMARC, DKIM and MX records of any domain and see what they mean for spoofing and deliverability. Free, no account, nothing uploaded, with the limits of the check stated openly.",
        body: &body,
        active: "spf-dkim-dmarc",
        robots: "index,follow",
        canonical: Some(&abs("/spf-dkim-dmarc/")),
        extra_head: "",
    })
}

/* ------------------------------------------------------ headers page */

pub fn headers_page() -> String {
    let body = format!(
        r#"
<h1>Redirect and link preview check — what a customer sees when you send your link</h1>
<p class="lede">When you paste a link into a WhatsApp chat, the app fetches the page and draws a card:
an image, a title, a short description. If those tags are missing the customer sees a bare grey URL,
which looks like a scam. This check follows the same redirects a visitor's browser follows, then draws
the card WhatsApp would draw.</p>

{form}

<h2>What the check reads</h2>
<ul class="muted">
  <li>Every hop in the redirect chain, with its status code — including the common fault where
  <span class="mono">http://</span> redirects to <span class="mono">https://</span> and then straight
  back to <span class="mono">http://</span>.</li>
  <li>Whether the final page answers at all: a 404 or a 500 after two redirects is a broken link that
  passes a quick glance.</li>
  <li>The Open Graph tags that build the WhatsApp, Facebook and Telegram preview card: title,
  description, image, and whether the image URL is absolute and reachable.</li>
  <li>Security headers — HSTS, CSP, frame protection, referrer policy — with the honest label that a
  missing CSP is <em>optional hardening</em>, not a hole.</li>
</ul>

<h2>What it cannot tell you</h2>
<p>How Google ranks the page, whether the site is fast for a customer on Maxis in Ipoh, and what the
page looks like once JavaScript runs — the check stops at the head of the HTML. A site that hides
behind a bot wall is reported as <strong>skipped</strong>, because a 403 challenge page is not your
website and we will not audit it as if it were.</p>

<h2>Frequently asked</h2>
<h3>Why does my preview card look different from the one in this check?</h3>
<p>WhatsApp caches previews it has already fetched. After fixing the tags, share the URL with
<span class="mono">?v=2</span> appended to force a fresh fetch — a trick worth knowing before you
conclude the fix did nothing.</p>
<h3>Is a missing Content-Security-Policy a security problem?</h3>
<p>It is missing hardening, not a break-in. Almost every small business site runs without one. We
list it as information, not as a failure, because a red badge on something harmless teaches people to
ignore red badges.</p>
<h3>My site blocks bots on purpose. Will this always say skipped?</h3>
<p>Yes, and that is the correct answer. We do not disguise the checker as a browser to get around a
protection you deliberately turned on.</p>
{cta}
"#,
        form = form(
            "/headers/",
            "",
            "Domain name",
            "Check redirects and preview"
        ),
        cta = CTA,
    );
    layout(Layout {
        title: "Redirect chain and WhatsApp link preview check for any website",
        description: "Follow the redirects a visitor follows and see the WhatsApp link preview card your page builds from its Open Graph tags. Free, no account, nothing uploaded, firewall blocks reported as skipped.",
        body: &body,
        active: "headers",
        robots: "index,follow",
        canonical: Some(&abs("/headers/")),
        extra_head: "",
    })
}

/* -------------------------------------------------------- about page */

pub fn about_page() -> String {
    let body = format!(
        r#"
<h1>What this service does, and how to prove it</h1>
<p class="lede">A tool that asks you to trust it should let you check it. This page describes exactly
what happens when you press the button, and gives you a way to test the central promise yourself.</p>

<h2>What happens when you run a check</h2>
<ol class="muted">
  <li>Your domain is validated. IP addresses, private ranges, ports other than 80 and 443, and
  anything that resolves into a private network are refused. This service runs inside a home network
  in Perak; without those rules a public box like this would be a way into that network.</li>
  <li>The hostname is resolved once, and the address is checked again on every redirect hop, because
  a redirect is the obvious way to smuggle a request somewhere it should not go.</li>
  <li>Nothing is opened that the report does not need. One run spends at most: a handful of DNS
  lookups (including the CAA, MTA-STS, TLS-report and BIMI records); one TLS handshake; up to six
  page requests (the page itself, capped at 2 MB and ten seconds, plus five HEAD hops following your
  redirects); one second page fetch to read compression, cookie flags and the server banner; one
  policy file for MTA-STS; one HEAD for the preview image your page declares; three requests to
  compare your address with and without www; and two for the registry record behind the expiry
  date. That is under twenty-five requests in the worst case, none of which downloads a second page
  body beyond the two named above. The certificate is read from the socket the request already
  opened, so checking the padlock never creates a second visit.</li>
  <li>The result is rendered and cached for an hour; results with a warning or a firewall block are
  cached for five minutes, so a fix you just published shows up quickly.</li>
</ol>

<h2>What is kept</h2>
<p>No query log. No account. No cookie. No third-party script, font or image on these pages — open the
network panel of your browser and you will see one stylesheet, served by this service.</p>
<p>Two counters exist, in memory only, and both die when the process restarts: a per-IP request count
(ten a minute, a hundred a day) and a cache of the public DNS and HTTP answers so that a link shared
on WhatsApp is not re-fetched every time somebody opens it. Nothing is written to disk.</p>

<h2>How to prove it</h2>
<p>Point the checker at a host you control and watch its log. One run shows at most: one request for
the page, up to five HEAD hops if you redirect, one HEAD for the image your page declares as
<code>og:image</code>, three requests comparing your address with and without www, and two to the
domain registry — all carrying the user agent
<span class="mono">HoeleeCheck/1.0 (+https://www.hoelee.com/check/about/)</span>, and nothing else.
If you see more, or from somewhere unexpected, that is a bug worth reporting.</p>

<h2>What this service will not do</h2>
<ul class="muted">
  <li>It will not test whether your email lands in the inbox — that needs a real message from a real
  server, and claiming otherwise would be dishonest.</li>
  <li>It will not check IP blacklists. The free DNSBL feeds that make this easy forbid commercial use
  and refuse queries from cloud resolvers, and a false positive there could cost somebody real mail.</li>
  <li>It will not crawl your site, measure its speed from one location, or identify your tech stack
  from a distance.</li>
  <li>It will not pretend a firewall is a fault. When a CDN refuses an automated probe, the row says
  <strong>skipped</strong> in grey, never red.</li>
</ul>

<h2>Who runs it</h2>
<p>Hoelee Enterprise, a one-person studio in Perak, Malaysia, that builds websites and hosts business
email for small Malaysian companies. This service is free because it is useful, and because a
business that discovers a broken padlock here usually wants it fixed by somebody.</p>
{cta}
"#,
        cta = CTA,
    );
    layout(Layout {
        title: "How Hoelee Check works — what it queries, what it keeps, how to verify it",
        description: "Exactly what the domain check queries, what it refuses to do, what it keeps (nothing on disk) and how to prove the promise by watching your own server log.",
        body: &body,
        active: "about",
        robots: "index,follow",
        canonical: Some(&abs("/about/")),
        extra_head: "",
    })
}

/* ------------------------------------------------------- report page */

fn section(id: &str, title: &str, result: Option<&ReportEntry>, extra: &str) -> String {
    let Some(result) = result else {
        return String::new();
    };
    let bits = [
        format!(
            "<div class=\"check-head\"><h2>{}</h2>{}</div>",
            esc(title),
            state_badge(result.output.state)
        ),
        format!("<p class=\"muted\">{}</p>", esc(&result.output.summary)),
        extra.to_owned(),
        finding_list(&result.output.findings),
        format!(
            "<details class=\"raw\"><summary>What the check saw</summary>{}</details>",
            evidence_table(&result.output.evidence)
        ),
    ];
    format!(
        "<section class=\"card\" id=\"{}\">{}</section>",
        esc(id),
        bits.join("\n")
    )
}

/// `reportPage({host, results, httpResult, checkedAt, stale})`.
pub fn report_page(
    host: &str,
    results: &[ReportEntry],
    http_result: Option<&ReportEntry>,
    checked_at: &str,
    stale: bool,
) -> String {
    let verified = results
        .iter()
        .filter(|r| r.output.state != State::NotEvaluated)
        .count();
    let skipped = results
        .iter()
        .filter(|r| r.output.state == State::NotEvaluated)
        .count();
    let bad = results
        .iter()
        .filter(|r| r.output.state == State::Fail)
        .count();
    let warn = results
        .iter()
        .filter(|r| r.output.state == State::Warn)
        .count();

    let headline = if bad > 0 {
        let word = if bad == 1 { "thing" } else { "things" };
        let look = if warn > 0 {
            format!(", {warn} worth a look")
        } else {
            String::new()
        };
        format!("{bad} {word} broken{look}.")
    } else if warn > 0 {
        let word = if warn == 1 { "thing" } else { "things" };
        format!("Nothing broken. {warn} {word} worth a look.")
    } else {
        "Everything we can see looks right.".to_owned()
    };

    let counts = [
        if verified > 0 {
            format!("<span class=\"badge ok\">{verified} verified</span>")
        } else {
            String::new()
        },
        if warn > 0 {
            format!("<span class=\"badge warn\">{warn} to look at</span>")
        } else {
            String::new()
        },
        if bad > 0 {
            format!("<span class=\"badge fail\">{bad} broken</span>")
        } else {
            String::new()
        },
        if skipped > 0 {
            format!("<span class=\"badge neutral\">{skipped} skipped by firewall</span>")
        } else {
            String::new()
        },
    ]
    .concat();

    let preview_html = match http_result.and_then(|r| r.preview.as_ref()) {
        Some(preview) => whatsapp_preview(Some(preview), host),
        None => String::new(),
    };

    let image_probe = http_result
        .and_then(|r| r.preview.as_ref())
        .and_then(|p| p.image_probe.as_ref());
    let image_badge = match http_result.and_then(|r| r.preview.as_ref()) {
        None => state_badge(State::Warn),
        Some(preview) if !preview.has_image => state_badge(State::Warn),
        Some(_) => match image_probe {
            None => state_badge(State::Ok),
            Some(probe) if !probe.checked || probe.problem.is_none() => state_badge(State::Ok),
            Some(_) => state_badge(State::Warn),
        },
    };

    let tls_result = results.iter().find(|r| r.id == check_core::CheckId::Tls);
    let tls_at = tls_result.and_then(|r| {
        r.output
            .evidence
            .iter()
            .find(|row| row.label == "checked at")
    });
    let tls_typed = tls_result.and_then(|r| {
        r.output
            .evidence
            .iter()
            .find(|row| row.label == "typed address")
    });
    let tls_note = match (tls_at, tls_typed) {
        (Some(at), Some(typed)) => format!(
            "<p class=\"faint\">You typed <span class=\"mono\">{}</span>; the certificate was judged at <span class=\"mono\">{}</span>, where the site sends visitors.</p>",
            esc(&typed.value),
            esc(&at.value)
        ),
        _ => String::new(),
    };

    let stale_suffix = if stale {
        " · served from a short-lived cache"
    } else {
        ""
    };
    let checked = esc(&utc_string_from_iso(checked_at));
    let prefix = esc(PREFIX);
    let host_esc = esc(host);
    let preview_section = if preview_html.is_empty() {
        String::new()
    } else {
        let probe_line = match image_probe {
            Some(probe) => format!(
                "<p class=\"faint\">The declared image was fetched once: {}.</p>",
                esc(&describe_image_probe(probe))
            ),
            None => String::new(),
        };
        format!(
            r#"<section class="card">
  <div class="check-head"><h2>What your customer sees</h2>{image_badge}</div>
  <p class="muted">Paste your link into a WhatsApp chat and this is the card that appears. No image,
  no description, or a generic title makes a real business look like a forwarded scam.</p>
  {preview_html}
  {probe_line}
</section>"#,
            image_badge = image_badge,
            preview_html = preview_html,
            probe_line = probe_line,
        )
    };

    // v1 runs six checks; `who-holds` is deferred, so this section is always empty for now.
    let who_holds = section("who-holds", "Who holds the keys", None, "");
    let tls_section = section("tls", "Certificate & HTTPS", tls_result, &tls_note);
    let mail_section = section(
        "mail",
        "Email: SPF, DKIM, DMARC",
        results
            .iter()
            .find(|r| r.id == check_core::CheckId::MailAuth),
        "",
    );
    let transport_section = section(
        "mail-transport",
        "Mail transport: MTA-STS, TLS reports, BIMI",
        results
            .iter()
            .find(|r| r.id == check_core::CheckId::MailTransport),
        "",
    );
    let http_section = section(
        "http",
        "Redirects, headers & preview",
        results.iter().find(|r| r.id == check_core::CheckId::Http),
        "",
    );
    let shape_section = section(
        "host-shape",
        "With and without www",
        results
            .iter()
            .find(|r| r.id == check_core::CheckId::HostShape),
        "",
    );
    let hardening_section = section(
        "hardening",
        "How the page is served: compression, CAA, cookies, banners",
        results
            .iter()
            .find(|r| r.id == check_core::CheckId::Hardening),
        "",
    );
    let cta = if bad > 0 || warn > 0 { CTA } else { "" };

    let body = format!(
        r#"
<p class="faint"><a href="{prefix}/">Hoelee Check</a> · report for</p>
<h1>{host}</h1>
<div class="summary">
  <div>
    <p class="lede" style="margin-bottom:6px">{headline}</p>
    <div class="counts">{counts}</div>
    <p class="faint" style="margin-top:10px">Checked {checked}{stale_suffix}.
    Re-run for a fresh look: <a href="{prefix}/report/{host}?fresh=1">recheck now</a></p>
  </div>
</div>

{preview_section}

{who_holds}
{tls_section}
{mail_section}
{transport_section}
{http_section}
{shape_section}
{hardening_section}

{cta}

<p class="faint">Run a <a href="{prefix}/">new domain check</a> ·
<a href="https://www.hoelee.com/">see the client work</a>.</p>

<p class="faint">This report is not an audit and not a guarantee. It reads what the public internet
can already see, once, from one machine in Malaysia.
<a href="{prefix}/about/">What that means.</a></p>
"#,
        prefix = prefix,
        host = host_esc,
        headline = esc(&headline),
        counts = counts,
        checked = checked,
        stale_suffix = stale_suffix,
        preview_section = preview_section,
        who_holds = who_holds,
        tls_section = tls_section,
        mail_section = mail_section,
        transport_section = transport_section,
        http_section = http_section,
        shape_section = shape_section,
        hardening_section = hardening_section,
        cta = cta,
    );

    let title =
        format!("{host} — certificate, email, link preview, www and domain ownership report");
    let description = format!(
        "Certificate, email authentication, link preview, www consistency and domain ownership for {host}."
    );
    let canonical = abs(&format!("/report/{host}"));
    layout(Layout {
        title: &title,
        description: &description,
        body: &body,
        active: "",
        robots: "noindex,nofollow",
        canonical: Some(&canonical),
        extra_head: "",
    })
}

/* -------------------------------------------------------- error page */

pub struct ErrorPage {
    pub status: u16,
    pub html: String,
}

/// `errorPage({title, message, status})`.
pub fn error_page(title: &str, message: &str, status: u16) -> ErrorPage {
    let body = format!(
        r#"
<h1>{title}</h1>
<p class="lede">{message}</p>
{form}
<p class="faint"><a href="{prefix}/about/">What this service accepts</a></p>
"#,
        title = esc(title),
        message = esc(message),
        form = form("/", "", "Domain name", "Try another domain"),
        prefix = esc(PREFIX),
    );
    let page_title = format!("{title} — Hoelee Check");
    ErrorPage {
        status,
        html: layout(Layout {
            title: &page_title,
            description: message,
            body: &body,
            active: "",
            robots: "noindex,follow",
            canonical: None,
            extra_head: "",
        }),
    }
}
