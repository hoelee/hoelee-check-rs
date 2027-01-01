//! Target parsing and the SSRF address matrix — Node `parseTarget`, `guardHop`, `isBlockedAddress`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use check_core::ports::HttpError;
use url::{Host, Url};

use crate::error::NetGuardError;

/// The only ports this tool will ever open.
pub const ALLOWED_PORTS: [u16; 2] = [80, 443];
/// Default port when the input carries no scheme and no port.
pub const DEFAULT_PORT: u16 = 443;

/// IPv4 ranges that must never be dialled (oracle `BLOCKED_V4`, same order).
const BLOCKED_V4: [(Ipv4Addr, u8); 15] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),       // "this" network
    (Ipv4Addr::new(10, 0, 0, 0), 8),      // private
    (Ipv4Addr::new(100, 64, 0, 0), 10),   // CGNAT
    (Ipv4Addr::new(127, 0, 0, 0), 8),     // loopback
    (Ipv4Addr::new(169, 254, 0, 0), 16),  // link-local + cloud metadata (169.254.169.254)
    (Ipv4Addr::new(172, 16, 0, 0), 12),   // private
    (Ipv4Addr::new(192, 0, 0, 0), 24),    // IETF protocol assignments
    (Ipv4Addr::new(192, 0, 2, 0), 24),    // documentation
    (Ipv4Addr::new(192, 88, 99, 0), 24),  // 6to4 relay anycast
    (Ipv4Addr::new(192, 168, 0, 0), 16),  // private
    (Ipv4Addr::new(198, 18, 0, 0), 15),   // benchmarking
    (Ipv4Addr::new(198, 51, 100, 0), 24), // documentation
    (Ipv4Addr::new(203, 0, 113, 0), 24),  // documentation
    (Ipv4Addr::new(224, 0, 0, 0), 4),     // multicast
    (Ipv4Addr::new(240, 0, 0, 0), 4),     // reserved + broadcast
];

/// IPv6 ranges that must never be dialled (oracle `BLOCKED_V6`, same order).
const BLOCKED_V6: [(u128, u8); 8] = [
    (0, 128),                     // ::
    (1, 128),                     // ::1
    (0xfc00_u128 << 112, 7),      // unique local
    (0xfe80_u128 << 112, 10),     // link-local
    (0xff00_u128 << 112, 8),      // multicast
    (0x0064_ff9b_u128 << 96, 96), // NAT64
    (0x2002_u128 << 112, 16),     // 6to4
    (0x2001_0db8_u128 << 96, 32), // documentation
];

const BLOCKED_HOST_SUFFIXES: [&str; 6] = [
    ".local",
    ".internal",
    ".localhost",
    ".home",
    ".lan",
    ".intranet",
];
const BLOCKED_HOSTS: [&str; 3] = [
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
];

fn v4_mask(bits: u8) -> u32 {
    if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    }
}

fn blocked_v4(ip: Ipv4Addr) -> bool {
    let value = u32::from(ip);
    BLOCKED_V4
        .iter()
        .any(|(base, bits)| (value & v4_mask(*bits)) == (u32::from(*base) & v4_mask(*bits)))
}

fn blocked_v6(ip: Ipv6Addr) -> bool {
    let value = u128::from(ip);
    BLOCKED_V6.iter().any(|(base, bits)| {
        let mask = if *bits == 128 {
            u128::MAX
        } else {
            u128::MAX << (128 - *bits)
        };
        (value & mask) == (base & mask)
    })
}

/// True when the address must never be dialled by this service.
///
/// The oracle runs this rule after `net.isIP` has parsed the text; the Rust entry point takes a
/// typed [`IpAddr`] (and [`is_blocked_text`] keeps the string-level fail-closed semantics).
///
/// v4-mapped (`::ffff:a.b.c.d`) and v4-compatible (`::a.b.c.d`) addresses are judged as the IPv4
/// address they embed — `::ffff:127.0.0.1` is loopback, not "some global IPv6".
pub fn is_blocked_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4),
        IpAddr::V6(v6) => {
            let value = u128::from(v6);
            let high = value >> 32;
            // ::ffff:0:0/96 (v4-mapped) or ::/96 (v4-compatible)
            if high == 0xffff || high == 0 {
                let v4 = Ipv4Addr::from((value & 0xffff_ffff) as u32);
                if blocked_v4(v4) {
                    return true;
                }
            }
            if value == 0 {
                return true; // "::"
            }
            blocked_v6(v6)
        }
    }
}

/// Parse text the way `net.isIP` does: strict dotted-quad IPv4 or IPv6 (a `%zone` suffix is
/// allowed on IPv6). Anything else is `None`.
fn parse_ip_loose(text: &str) -> Option<IpAddr> {
    if let Ok(v4) = text.parse::<Ipv4Addr>() {
        return Some(IpAddr::V4(v4));
    }
    if !text.contains(':') {
        return None;
    }
    let addr = text.split_once('%').map(|(a, _)| a).unwrap_or(text);
    addr.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

/// Node `isBlockedAddress(string)`: unparseable or empty input is **blocked** (fail closed), and
/// the parse is the raw text (no trimming — `" 8.8.8.8"` is not an address and is refused).
pub fn is_blocked_text(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    match parse_ip_loose(text) {
        Some(ip) => is_blocked_address(ip),
        None => true,
    }
}

/// Which ports/paths this connector enforces.
///
/// Production builds only ever hold [`Policy::Production`]. The loopback variant exists solely
/// under `#[cfg(test)]` (and compiles out otherwise), so a test build flag cannot open the
/// connector to the LAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Policy {
    Production,
    #[cfg(test)]
    Loopback {
        port: u16,
        tls: bool,
    },
}

impl Policy {
    pub(crate) const PRODUCTION: Policy = Policy::Production;

    /// TLS is chosen by port, not by scheme: the oracle takes `https` for port 443 and `http`
    /// for everything else (`const transport = port === 443 ? https : http`).
    pub(crate) fn uses_tls(&self, port: u16) -> bool {
        match self {
            Policy::Production => port == 443,
            #[cfg(test)]
            Policy::Loopback { tls, .. } => *tls,
        }
    }

    pub(crate) fn allows_port(&self, port: u16) -> bool {
        match self {
            Policy::Production => ALLOWED_PORTS.contains(&port),
            #[cfg(test)]
            Policy::Loopback { port: allowed, .. } => port == *allowed,
        }
    }

    pub(crate) fn allows_address(&self, ip: IpAddr) -> bool {
        match self {
            Policy::Production => !is_blocked_address(ip),
            #[cfg(test)]
            Policy::Loopback { .. } => ip.is_loopback() || !is_blocked_address(ip),
        }
    }
}

/// A validated host name: lower-case, no trailing dot, passed the LDH shape check and is not a
/// literal IP. Private field — [`parse_target`] is the only constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostName(String);

impl HostName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A validated target: host name + one of the two allowed ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    host: HostName,
    port: u16,
}

impl Target {
    pub fn host(&self) -> &HostName {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Same host, a different port — used by `inspect_tls`, whose `port` option wins over a port
    /// written in the input (the oracle dials `port`, not the parsed one).
    pub(crate) fn with_port(&self, port: u16, policy: &Policy) -> Result<Target, NetGuardError> {
        if !policy.allows_port(port) {
            return Err(bad_port());
        }
        Ok(Target {
            host: self.host.clone(),
            port,
        })
    }
}

/// Everything `parse_target` produced: the validated target plus the URL pieces `request_once`
/// needs. One parse of the input — nothing re-parses the same string later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTarget {
    target: Target,
    path_and_query: String,
    display_url: String,
}

impl ParsedTarget {
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Origin-form request target: `/path?query` (never empty, always starts with `/`).
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }

    /// The URL as the WHATWG serializer prints it — what the oracle puts in `response.url`.
    pub fn display_url(&self) -> &str {
        &self.display_url
    }
}

fn bad_input(message: &str) -> NetGuardError {
    NetGuardError::new(HttpError::BadInput, message)
}

fn ip_literal() -> NetGuardError {
    NetGuardError::new(
        HttpError::IpLiteral,
        "Enter a domain name, not an IP address.",
    )
}

fn bad_port() -> NetGuardError {
    NetGuardError::new(HttpError::BadPort, "Only ports 80 and 443 can be checked.")
}

fn is_blocked_host(host: &str) -> bool {
    BLOCKED_HOSTS.contains(&host) || BLOCKED_HOST_SUFFIXES.iter().any(|s| host.ends_with(s))
}

fn has_scheme(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b':' {
            return text[i..].starts_with("://");
        }
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'+' || c == b'.' || c == b'-') {
            return false;
        }
        i += 1;
    }
    false
}

/// `^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$` — at least two labels.
fn looks_like_domain(host: &str) -> bool {
    let mut labels = host.split('.');
    let mut count = 0usize;
    for label in labels.by_ref() {
        count += 1;
        let bytes = label.as_bytes();
        let Some(&first) = bytes.first() else {
            return false;
        };
        let last = bytes[bytes.len() - 1];
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return false;
        }
        if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
            return false;
        }
        if !bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return false;
        }
    }
    count >= 2
}

/// JS `Number(text)`: only the integer forms matter here. Returns `None` where JS gives `NaN`
/// (non-numeric) and `Some(n)` for any integer — `ALLOWED_PORTS` check happens later.
fn parse_number(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(0); // Number('') === 0
    }
    if let Ok(n) = trimmed.parse::<i64>() {
        return Some(n);
    }
    // Number('443.0') is 443; anything else non-numeric is NaN.
    let f: f64 = trimmed.parse().ok()?;
    if f.is_finite() && f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0 {
        Some(f as i64)
    } else {
        None
    }
}

/// Node `parseTarget(raw, { defaultPort })`: the one place an input becomes a [`Target`].
///
/// Order of the checks is the oracle's order, so the same junk gets the same code:
/// trim + lower → empty / too long → leading `[` → scheme parse (`bad_input`, `bad_scheme`,
/// userinfo) → host:port split → trailing dot → `:` / IP literal → LDH shape → port → private host.
pub fn parse_target(raw: &str) -> Result<ParsedTarget, NetGuardError> {
    parse_target_with(raw, DEFAULT_PORT, &Policy::PRODUCTION)
}

pub(crate) fn parse_target_with(
    raw: &str,
    default_port: u16,
    policy: &Policy,
) -> Result<ParsedTarget, NetGuardError> {
    let trimmed = raw.trim();
    let lowered = trimmed.to_lowercase();
    if lowered.is_empty() {
        return Err(bad_input("No domain given."));
    }
    if lowered.len() > 253 {
        return Err(bad_input("That domain is too long."));
    }
    if lowered.starts_with('[') {
        return Err(ip_literal());
    }

    let scheme_form = has_scheme(&lowered);
    let mut host: String;
    let port: Option<i64>;

    if scheme_form {
        let url = Url::parse(trimmed).map_err(|_| bad_input("That URL could not be read."))?;
        match url.scheme() {
            "http" | "https" => {}
            _ => {
                return Err(NetGuardError::new(
                    HttpError::BadScheme,
                    "Only http and https addresses can be checked.",
                ));
            }
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(bad_input(
                "Remove the username and password from the address.",
            ));
        }
        host = match url.host() {
            Some(Host::Domain(domain)) => domain.to_string(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => return Err(bad_input("That URL could not be read.")),
        };
        port = url
            .port()
            .map(i64::from)
            .or_else(|| default_port_for(url.scheme()));
    } else {
        let mut text = lowered.as_str();
        if let Some(slash) = text.find('/') {
            text = &text[..slash];
        }
        if text.contains('@') {
            return Err(bad_input("Remove the username from the address."));
        }
        let mut parts = text.split(':');
        host = parts.next().unwrap_or_default().to_string();
        let second = parts.next();
        if parts.next().is_some() {
            return Err(bad_input("That address has more than one colon."));
        }
        port = match second {
            Some(value) if !value.is_empty() => parse_number(value),
            _ => Some(i64::from(default_port)),
        };
    }

    if let Some(stripped) = host.strip_suffix('.') {
        host = stripped.to_string();
    }
    if host.contains(':') {
        return Err(ip_literal());
    }
    if parse_ip_loose(&host).is_some() {
        return Err(ip_literal());
    }
    if !looks_like_domain(&host) {
        return Err(bad_input("That does not look like a domain name."));
    }
    let port = match port {
        Some(p) if (1..=u16::MAX as i64).contains(&p) && policy.allows_port(p as u16) => p as u16,
        _ => return Err(bad_port()),
    };
    if is_blocked_host(&host) {
        return Err(NetGuardError::new(
            HttpError::PrivateHost,
            "That is a private address and cannot be checked.",
        ));
    }

    // --- URL normalisation, done once: what the oracle gets from `new URL(...)` ---------------
    let base = if scheme_form {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let mut url = Url::parse(&base).map_err(|_| bad_input("That URL could not be read."))?;
    url.set_host(Some(&host))
        .map_err(|_| bad_input("That URL could not be read."))?;
    let _ = url.set_port(Some(port));
    let mut path_and_query = url.path().to_string();
    if let Some(query) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(query);
    }
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }

    Ok(ParsedTarget {
        target: Target {
            host: HostName(host),
            port,
        },
        path_and_query,
        display_url: url.to_string(),
    })
}

fn default_port_for(scheme: &str) -> Option<i64> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

/// Node `guardHop(nextUrl)`: `None` when the redirect target may be followed, the refusal
/// otherwise. The oracle returns the error instead of throwing it; so does this.
pub fn guard_hop(next_url: &str) -> Option<NetGuardError> {
    guard_hop_with(next_url, &Policy::PRODUCTION)
}

pub(crate) fn guard_hop_with(next_url: &str, policy: &Policy) -> Option<NetGuardError> {
    match parse_target_with(next_url, DEFAULT_PORT, policy) {
        Ok(parsed) => {
            // parse_target already refuses these; kept because guardHop says them out loud.
            if !policy.allows_port(parsed.target().port()) {
                return Some(NetGuardError::new(
                    HttpError::BadPort,
                    format!(
                        "Redirected to a port this tool will not open ({}).",
                        parsed.target().port()
                    ),
                ));
            }
            if is_blocked_host(parsed.target().host().as_str()) {
                return Some(NetGuardError::new(
                    HttpError::PrivateHost,
                    "Redirected to a private address.",
                ));
            }
            None
        }
        Err(err) => Some(err),
    }
}
