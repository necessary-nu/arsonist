//! TLS server names as grants list them and ClientHellos carry them.

use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

const MAX_NAME: usize = 253;
const MAX_LABEL: usize = 63;

/// A server name a grant gives a service: a DNS name, or `*.` and a DNS
/// name of at least two labels, which stands for any one label in place
/// of the star. Held in lowercase; IDNs are written as A-labels.
// [spec:ars:req:stack.network.tls.names]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServerName(String);

impl ServerName {
    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with("*.")
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether `name` is lowercase letters, digits and hyphens in dot-separated
/// labels of 1 to 63, 253 in all, no label starting or ending with a
/// hyphen and the last not all digits, as an IPv4 address's would be.
fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME {
        return false;
    }
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let last = name.rsplit('.').next().unwrap_or_default();
    name.split('.').all(label_ok) && !last.bytes().all(|b| b.is_ascii_digit())
}

impl FromStr for ServerName {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<ServerName> {
        if !text.is_ascii() {
            bail!("{text:?}: write an internationalized name as its xn-- A-labels");
        }
        let lower = text.to_ascii_lowercase();
        let (wildcard, rest) = match lower.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, lower.as_str()),
        };
        if !valid_dns_name(rest) {
            bail!(
                "{text:?} is not a server name: dot-separated labels of letters, digits and inner hyphens, with no trailing dot"
            );
        }
        if wildcard && !rest.contains('.') {
            bail!("{text:?}: a wildcard stands for one label of a name with at least two more");
        }
        Ok(ServerName(lower))
    }
}

impl fmt::Display for ServerName {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ServerName {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ServerName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse()
            .map_err(|e: anyhow::Error| de::Error::custom(format!("{e:#}")))
    }
}

/// The names a ClientHello's `host_name` may match, most specific first:
/// itself, then the wildcard for its first label. Matching ignores ASCII
/// case and one trailing dot. A name that is not a DNS name, as an IP
/// literal or stray bytes are not, matches nothing.
// [spec:ars:req:stack.network.tls.names]
pub fn candidates(host_name: &[u8]) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(host_name) else {
        return vec![];
    };
    let lower = text.to_ascii_lowercase();
    let name = lower.strip_suffix('.').unwrap_or(&lower);
    if !valid_dns_name(name) {
        return vec![];
    }
    let mut found = vec![name.to_string()];
    if let Some((_, parent)) = name.split_once('.')
        && parent.contains('.')
    {
        found.push(format!("*.{parent}"));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:stack.network.tls.names/test]
    #[test]
    fn server_names_parse_in_lowercase() {
        let good = [
            ("ci.example.com", "ci.example.com"),
            ("CI.Example.COM", "ci.example.com"),
            ("relay.ci.example.com", "relay.ci.example.com"),
            ("*.example.com", "*.example.com"),
            ("*.Example.com", "*.example.com"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("localhost", "localhost"),
            ("a-b.c1", "a-b.c1"),
            ("1.example.com", "1.example.com"),
        ];
        for (text, want) in good {
            let name: ServerName = text.parse().unwrap();
            assert_eq!(name.as_str(), want, "{text}");
            assert_eq!(name.is_wildcard(), want.starts_with('*'), "{text}");
        }
        let long_label = format!("{}.com", "a".repeat(64));
        let long_name = format!("{}.com", vec!["a".repeat(60); 5].join("."));
        let bad = [
            "",
            ".",
            "example.com.",
            ".example.com",
            "a..b",
            "-a.com",
            "a-.com",
            "a_b.com",
            "a b.com",
            "*.com",
            "*",
            "*.*.example.com",
            "a.*.example.com",
            "f*.example.com",
            "192.0.2.1",
            "example.123",
            "bücher.example",
            long_label.as_str(),
            long_name.as_str(),
        ];
        for text in bad {
            assert!(text.parse::<ServerName>().is_err(), "{text:?}");
        }
    }

    // [spec:ars:req:stack.network.tls.names/test]
    #[test]
    fn a_hello_name_matches_exactly_then_by_wildcard() {
        let cases: [(&[u8], &[&str]); 9] = [
            (b"ci.example.com", &["ci.example.com", "*.example.com"]),
            (b"CI.Example.COM", &["ci.example.com", "*.example.com"]),
            (b"ci.example.com.", &["ci.example.com", "*.example.com"]),
            (b"a.b.example.com", &["a.b.example.com", "*.b.example.com"]),
            (b"example.com", &["example.com"]),
            (b"localhost", &["localhost"]),
            (b"192.0.2.1", &[]),
            (b"bad_name.example.com", &[]),
            (b"\xff.example.com", &[]),
        ];
        for (sni, want) in cases {
            assert_eq!(candidates(sni), want, "{:?}", String::from_utf8_lossy(sni));
        }
        assert!(candidates(b"").is_empty());
        assert!(candidates(b"a..b").is_empty());
    }
}
