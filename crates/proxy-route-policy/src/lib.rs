//! Canonical website and node identities and the limits of a route policy.
//! Independent of the proxy transport, runtime, controller and disk format.
mod access;
use std::borrow::Cow;
use std::fmt;
use std::num::NonZeroU16;
use std::str::FromStr;

pub use access::{WireChoice, valid_baseline, valid_tiers};
use serde::{Deserialize, Serialize};
use snafu::Snafu;

/// Longest node ID a rule can name.
const MAX_NODE_ID_BYTES: usize = 256;

#[derive(Debug, Snafu)]
#[snafu(display(
    "Use a domain, hostname glob, IP address or HTTP(S) URL, with an optional nonzero port"
))]
pub struct InvalidSite;

/// Host match class, ordered by lookup precedence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SiteKind {
    Exact,
    Subdomains,
    Glob,
    UnicodeGlob,
}

/// An exact host or a hostname pattern, optionally restricted to one port.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Site {
    kind: SiteKind,
    /// Canonical host or pattern. For subdomains, stores the suffix after `*.`.
    host: String,
    port: Option<NonZeroU16>,
}

impl FromStr for Site {
    type Err = InvalidSite;

    /// Accepts a host, a hostname glob with `*`, or an HTTP(S) URL whose host
    /// and effective port are kept. Bare hosts may specify `:port`.
    fn from_str(input: &str) -> Result<Self, InvalidSite> {
        let input = input.trim();
        let (is_url, authority) = match input.split_once("://") {
            Some((_, rest)) => (true, rest),
            None => (false, input),
        };
        let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
        // Credentials and raw percent-escapes never belong in a rule, and a
        // backslash is a path separator to some parsers but not to others.
        if authority.is_empty()
            || authority.contains(['@', '%'])
            || input.contains('\\')
            || input.contains(char::is_whitespace)
        {
            return Err(InvalidSite);
        }
        // A scheme that is not special leaves the host opaque, so `*.` survives
        // parsing and a bare host gets no default port; non-ASCII labels are
        // percent-encoded there and decoded back before IDNA mapping below.
        let parsed = url::Url::parse(&if is_url {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(format!("site://{input}"))
        })
        .map_err(|_| InvalidSite)?;
        let shape_ok = if is_url {
            matches!(parsed.scheme(), "http" | "https")
        } else {
            parsed.path().is_empty() && parsed.query().is_none() && parsed.fragment().is_none()
        };
        if !shape_ok {
            return Err(InvalidSite);
        }
        let raw = parsed.host_str().ok_or(InvalidSite)?;
        // An unfinished subdomain marker must never become a catch-all.
        if raw.ends_with('.') && raw.trim_end_matches('.').bytes().all(|b| b == b'*') {
            return Err(InvalidSite);
        }
        let raw = raw.trim_end_matches('.');
        let decoded = percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| InvalidSite)?;
        let (kind, host) = if decoded.contains('*') {
            let mut pattern = decoded.into_owned();
            // Consecutive stars mean the same thing as one star.
            let mut star = false;
            pattern.retain(|c| {
                let previous = std::mem::replace(&mut star, c == '*');
                !(star && previous)
            });
            match pattern.strip_prefix("*.") {
                Some(suffix) if !suffix.contains('*') => (
                    SiteKind::Subdomains,
                    parse_host(suffix, SiteKind::Subdomains)?,
                ),
                _ => {
                    let ascii = parse_host(&pattern, SiteKind::Glob)?;
                    // IDNA encodes whole labels. Match the decoded label when
                    // the pattern contains Unicode, even inside a starred label.
                    match unicode_glob_host(&ascii) {
                        Cow::Owned(unicode) if !unicode.is_ascii() => {
                            (SiteKind::UnicodeGlob, unicode)
                        }
                        _ => (SiteKind::Glob, ascii),
                    }
                }
            }
        } else {
            (SiteKind::Exact, parse_host(&decoded, SiteKind::Exact)?)
        };
        let port = parsed
            .port_or_known_default()
            .map(|port| NonZeroU16::new(port).ok_or(InvalidSite))
            .transpose()?;
        Ok(Self { host, kind, port })
    }
}

fn parse_host(raw: &str, kind: SiteKind) -> Result<String, InvalidSite> {
    match url::Host::parse(raw).map_err(|_| InvalidSite)? {
        url::Host::Domain(domain) if is_dns_name(&domain, kind == SiteKind::Glob) => Ok(domain),
        url::Host::Ipv4(ip) if kind == SiteKind::Exact => Ok(ip.to_string()),
        url::Host::Ipv6(ip) if kind == SiteKind::Exact => Ok(ip.to_string()),
        _ => Err(InvalidSite),
    }
}

fn is_dns_name(domain: &str, glob: bool) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || (glob && b == b'*'))
        })
}

/// Globs match DNS names only. Exact IP rules are looked up separately.
pub fn is_glob_host(host: &str) -> bool {
    is_dns_name(host, false) && host.parse::<std::net::Ipv4Addr>().is_err()
}

/// Decode IDNA labels once when evaluating Unicode hostname patterns.
pub fn unicode_glob_host(host: &str) -> Cow<'_, str> {
    if host.contains("xn--") {
        let (unicode, result) = idna::domain_to_unicode(host);
        if result.is_ok() {
            return Cow::Owned(unicode);
        }
    }
    Cow::Borrowed(host)
}

/// An anchored glob. Consume literal pieces in order, after reserving the
/// suffix so that earlier pieces cannot overlap it.
fn matches_glob(pattern: &str, host: &str) -> bool {
    let mut pieces = pattern.split('*');
    let Some(prefix) = pieces.next() else {
        return false;
    };
    let Some(suffix) = pieces.next_back() else {
        return false;
    };
    let Some(mut remaining) = host
        .strip_prefix(prefix)
        .and_then(|h| h.strip_suffix(suffix))
    else {
        return false;
    };
    for piece in pieces {
        let Some((_, rest)) = remaining.split_once(piece) else {
            return false;
        };
        remaining = rest;
    }
    true
}

impl TryFrom<String> for Site {
    type Error = InvalidSite;

    fn try_from(input: String) -> Result<Self, InvalidSite> {
        input.parse()
    }
}

impl From<Site> for String {
    fn from(site: Site) -> Self {
        site.to_string()
    }
}

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.kind == SiteKind::Subdomains {
            f.write_str("*.")?;
        }
        if self.host.contains(':') {
            write!(f, "[{}]", self.host)?;
        } else {
            f.write_str(&self.host)?;
        }
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

impl Site {
    /// Concrete destination for a read-only route lookup. A bare host defaults to HTTPS.
    pub fn destination(&self) -> Result<(&str, u16), InvalidSite> {
        if self.kind != SiteKind::Exact {
            return Err(InvalidSite);
        }
        Ok((&self.host, self.port.map_or(443, NonZeroU16::get)))
    }

    /// Sorting key shared by saved rules and concrete host lookups.
    pub fn key(&self) -> (SiteKind, &str, Option<u16>) {
        (self.kind, &self.host, self.port.map(NonZeroU16::get))
    }

    /// The caller checks [`is_glob_host`] once before scanning its compiled
    /// order and decodes IDNA labels for patterns of kind [`SiteKind::UnicodeGlob`].
    pub fn matches_glob(&self, host: &str, port: u16) -> bool {
        self.kind >= SiteKind::Glob
            && self.port.is_none_or(|p| p.get() == port)
            && matches_glob(&self.host, host)
    }

    /// Prefer more literal characters, then a port-qualified pattern.
    pub fn glob_specificity(&self) -> (usize, bool) {
        (
            self.host.chars().filter(|&c| c != '*').count(),
            self.port.is_some(),
        )
    }
}

/// The host as a client supplied it, in the form rules store.
pub fn normalize_host(host: &str) -> Option<Cow<'_, str>> {
    let host = host.trim_end_matches('.');
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<std::net::Ipv6Addr>() {
        return Some(Cow::Owned(ip.to_string()));
    }
    if host.is_ascii() {
        return Some(if host.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host)
        });
    }
    url::Host::parse(host)
        .ok()
        .map(|host| Cow::Owned(host.to_string()))
}

#[derive(Debug, Snafu)]
#[snafu(display("A node ID is 1 to {MAX_NODE_ID_BYTES} bytes with a visible character"))]
pub struct InvalidNodeId;

/// A catalogue node's identity, as its server reports it or a CLI profile
/// declares it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NodeId(String);

impl TryFrom<String> for NodeId {
    type Error = InvalidNodeId;

    fn try_from(id: String) -> Result<Self, InvalidNodeId> {
        if id.trim().is_empty() || id.len() > MAX_NODE_ID_BYTES {
            return Err(InvalidNodeId);
        }
        Ok(Self(id))
    }
}

impl From<NodeId> for String {
    fn from(id: NodeId) -> Self {
        id.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl NodeId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Short, URL-safe identity. The REST resource for the default graph is reserved.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GraphId(String);

#[derive(Debug, Snafu)]
#[snafu(display(
    "Use 1–64 ASCII letters, digits, underscores or hyphens for the graph ID. 'default' is \
     reserved."
))]
pub struct InvalidGraphId;

impl TryFrom<String> for GraphId {
    type Error = InvalidGraphId;

    fn try_from(id: String) -> Result<Self, Self::Error> {
        if id.is_empty()
            || id.len() > 64
            || id == "default"
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(InvalidGraphId);
        }
        Ok(Self(id))
    }
}

impl From<GraphId> for String {
    fn from(id: GraphId) -> Self {
        id.0
    }
}

impl GraphId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbePolicy {
    #[serde(default)]
    pub mode: ProbeMode,
    pub enabled: bool,
    pub interval_s: u64,
    pub recheck_s: u64,
    pub jitter_s: u64,
    pub max_concurrency: usize,
    pub idle_grace_s: u64,
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            mode: ProbeMode::default(),
            enabled: true,
            interval_s: 30,
            recheck_s: 10,
            jitter_s: 3,
            max_concurrency: 4,
            idle_grace_s: 300,
        }
    }
}

impl ProbePolicy {
    pub fn is_valid(&self) -> bool {
        (5..=3600).contains(&self.interval_s)
            && (1..=self.interval_s).contains(&self.recheck_s)
            && self.jitter_s <= 30
            && (1..=16).contains(&self.max_concurrency)
            && (1..=86400).contains(&self.idle_grace_s)
    }

    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Native verifies a response using the listener's configured proxy key.
/// Carrier is an explicit opt-in for peers with a separate control key.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMode {
    #[default]
    Native,
    Carrier,
}

#[cfg(test)]
mod tests {
    use super::Site;

    #[test]
    fn glob_fragments_are_anchored_and_cannot_overlap() {
        for (pattern, host, expected) in [
            ("example.*", "example.net", true),
            ("ex*ple.org", "example.org", true),
            ("ex*ple.org", "myexample.org", false),
            ("*media.example", "live.media.example", true),
            ("*media.example", "live.media.example.net", false),
            ("a*b*c", "abc", true),
            ("a*b*c", "abb.dcc", true),
            ("ab*bc", "abc", false),
            ("a*a*a", "aa", false),
            ("*foo*", "a.foo.com", true),
        ] {
            let pattern = pattern.parse::<Site>().unwrap();
            assert_eq!(
                pattern.matches_glob(host, 443),
                expected,
                "{pattern} on {host}"
            );
        }
        assert_eq!(
            "https://**MeDia**.example/path"
                .parse::<Site>()
                .unwrap()
                .to_string(),
            "*media*.example:443"
        );
        assert!("*[::1]".parse::<Site>().is_err());
        assert!(".*a".parse::<Site>().is_err());
    }

    #[test]
    fn sites_normalize_urls_wildcards_and_ports() {
        let site = |input: &str| input.parse::<Site>().unwrap();
        assert_eq!(site(" *.Example.COM. ").to_string(), "*.example.com");
        assert_eq!(
            site("https://API.example.com/@docs?q=private").to_string(),
            "api.example.com:443"
        );
        assert_eq!(site("[2001:DB8::1]:8443").to_string(), "[2001:db8::1]:8443");
        assert_eq!(
            site("B\u{fc}cher.Example").to_string(),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            site("*.B\u{fc}cher.Example:8443").to_string(),
            "*.xn--bcher-kva.example:8443"
        );
        for invalid in [
            "",
            "ftp://example.com",
            "example.com/path",
            "user@example.com",
            "bad%20host.example.com",
            "example%2ecom",
            "https://example%20bad.com/",
            "*.10.0.0.1",
            "*.",
            "*.:443",
            "https://*./path",
            "example.com:0",
            "-bad-.example.com",
        ] {
            assert!(invalid.parse::<Site>().is_err(), "{invalid} parsed");
        }
    }
}
