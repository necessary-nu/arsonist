//! Ports as stack files and grants write them.

use std::fmt;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// A transport protocol, as links, networks and the firewall name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        })
    }
}

/// What a host port is published as: TCP or UDP forwarded to one service,
/// or TCP passed to the service a TLS ClientHello's server name picks.
// [spec:ars:req:stack.network.publish+1]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PublishProto {
    Tcp,
    Udp,
    Tls,
}

impl PublishProto {
    /// The protocol on the wire, which a tls publish carries over TCP.
    pub fn transport(self) -> Protocol {
        match self {
            PublishProto::Udp => Protocol::Udp,
            PublishProto::Tcp | PublishProto::Tls => Protocol::Tcp,
        }
    }
}

impl fmt::Display for PublishProto {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            PublishProto::Tcp => "tcp",
            PublishProto::Udp => "udp",
            PublishProto::Tls => "tls",
        })
    }
}

fn parse_port(text: &str, whole: &str) -> Result<u16> {
    let port = if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse::<u16>().ok().filter(|&p| p > 0)
    } else {
        None
    };
    port.with_context(|| format!("{whole:?}: {text:?} is not a port from 1 through 65535"))
}

fn parse_proto(text: &str, whole: &str) -> Result<Protocol> {
    match text {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        _ => bail!("{whole:?}: the protocol must be tcp or udp"),
    }
}

fn parse_publish_proto(text: &str, whole: &str) -> Result<PublishProto> {
    match text {
        "tcp" => Ok(PublishProto::Tcp),
        "udp" => Ok(PublishProto::Udp),
        "tls" => Ok(PublishProto::Tls),
        _ => bail!("{whole:?}: the protocol must be tcp, udp or tls"),
    }
}

/// `PORT/PROTO`, such as `4500/tcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortProto {
    pub port: u16,
    pub proto: Protocol,
}

impl FromStr for PortProto {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<PortProto> {
        let (port, proto) = text
            .split_once('/')
            .with_context(|| format!("{text:?} is not a port like 4500/tcp"))?;
        Ok(PortProto {
            port: parse_port(port, text)?,
            proto: parse_proto(proto, text)?,
        })
    }
}

impl fmt::Display for PortProto {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.port, self.proto)
    }
}

/// `PORT/PROTO` on the host's side, `PROTO` being tcp, udp or tls: what a
/// grant lets a stack publish, and what publishes clash on.
// [spec:ars:req:stack.network.publish+1]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostPort {
    pub port: u16,
    pub proto: PublishProto,
}

impl HostPort {
    /// Whether two units may not both publish these: the same port and
    /// protocol, unless both are tls, or the same TCP port as tcp and tls.
    pub fn clashes_with(&self, other: &HostPort) -> bool {
        if self.port != other.port || self.proto.transport() != other.proto.transport() {
            return false;
        }
        !(self.proto == PublishProto::Tls && other.proto == PublishProto::Tls)
    }
}

impl FromStr for HostPort {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<HostPort> {
        let (port, proto) = text
            .split_once('/')
            .with_context(|| format!("{text:?} is not a port like 443/tls or 4500/tcp"))?;
        Ok(HostPort {
            port: parse_port(port, text)?,
            proto: parse_publish_proto(proto, text)?,
        })
    }
}

impl fmt::Display for HostPort {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.port, self.proto)
    }
}

/// `[HOSTPORT:]PORT/PROTO`: a host port forwarded to a service's guest
/// port, the same port when the host port is omitted.
// [spec:ars:req:stack.network.publish+1]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Publish {
    pub host_port: u16,
    pub port: u16,
    pub proto: PublishProto,
}

impl Publish {
    /// The host side, which grants and other units' publishes are compared on.
    pub fn host(&self) -> HostPort {
        HostPort {
            port: self.host_port,
            proto: self.proto,
        }
    }

    /// The guest side, as the firewall matches it.
    pub fn guest(&self) -> PortProto {
        PortProto {
            port: self.port,
            proto: self.proto.transport(),
        }
    }

    pub fn is_tls(&self) -> bool {
        self.proto == PublishProto::Tls
    }
}

impl FromStr for Publish {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Publish> {
        let (ports, proto) = text
            .split_once('/')
            .with_context(|| format!("{text:?} is not a port like 8080:80/tcp or 80/tcp"))?;
        let (host_port, port) = match ports.split_once(':') {
            Some((host, guest)) => (parse_port(host, text)?, parse_port(guest, text)?),
            None => {
                let port = parse_port(ports, text)?;
                (port, port)
            }
        };
        Ok(Publish {
            host_port,
            port,
            proto: parse_publish_proto(proto, text)?,
        })
    }
}

impl fmt::Display for Publish {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.host_port != self.port {
            write!(f, "{}:", self.host_port)?;
        }
        write!(f, "{}/{}", self.port, self.proto)
    }
}

macro_rules! serde_via_str {
    ($($t:ty),*) => {$(
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                let text = String::deserialize(d)?;
                text.parse()
                    .map_err(|e: anyhow::Error| de::Error::custom(format!("{e:#}")))
            }
        }
    )*};
}

serde_via_str!(PortProto, HostPort, Publish);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::testing::Rng;

    // [spec:ars:syn:stack.file.syntax+1/test]
    // [spec:ars:req:stack.network.publish+1/test]
    #[test]
    fn published_and_linked_ports_parse_and_print_back() {
        let good = [
            ("80/tcp", (80, 80, PublishProto::Tcp)),
            ("8080:80/udp", (8080, 80, PublishProto::Udp)),
            ("1:65535/tcp", (1, 65535, PublishProto::Tcp)),
            ("0443/tcp", (443, 443, PublishProto::Tcp)),
            ("443/tls", (443, 443, PublishProto::Tls)),
            ("443:8443/tls", (443, 8443, PublishProto::Tls)),
        ];
        for (text, (host_port, port, proto)) in good {
            let p: Publish = text.parse().unwrap();
            assert_eq!(
                p,
                Publish {
                    host_port,
                    port,
                    proto
                },
                "{text}"
            );
        }
        let bad = [
            "",
            "80",
            "80/",
            "/tcp",
            "0/tcp",
            "65536/tcp",
            "80/TCP",
            "80/sctp",
            "+80/tcp",
            "8080:/tcp",
            ":80/tcp",
            "a:80/tcp",
            "80:80:80/tcp",
            " 80/tcp",
            "80/tcp ",
            "-1/tcp",
            "80/tcp/udp",
            "1:0/udp",
            "443/TLS",
            "443/tls ",
        ];
        for text in bad {
            assert!(text.parse::<Publish>().is_err(), "{text:?}");
            assert!(text.parse::<PortProto>().is_err(), "{text:?}");
            assert!(text.parse::<HostPort>().is_err(), "{text:?}");
        }
        assert!("8080:80/tcp".parse::<PortProto>().is_err());
        assert!("8080:80/tls".parse::<HostPort>().is_err());
        // A link or a network names the protocol on the wire, never tls.
        let e = format!("{:#}", "443/tls".parse::<PortProto>().unwrap_err());
        assert!(e.contains("must be tcp or udp"), "{e}");
        assert_eq!(
            "443/tls".parse::<HostPort>().unwrap().to_string(),
            "443/tls"
        );

        let mut rng = Rng::new(3);
        for _ in 0..2000 {
            let proto =
                [PublishProto::Tcp, PublishProto::Udp, PublishProto::Tls][rng.below(3) as usize];
            let port = 1 + rng.below(65535) as u16;
            let host_port = if rng.chance(50) {
                port
            } else {
                1 + rng.below(65535) as u16
            };
            let p = Publish {
                host_port,
                port,
                proto,
            };
            assert_eq!(p.to_string().parse::<Publish>().unwrap(), p);
            assert_eq!(p.host().to_string().parse::<HostPort>().unwrap(), p.host());
            assert_eq!(
                p.guest().to_string().parse::<PortProto>().unwrap(),
                p.guest()
            );
            assert_eq!(p.to_string().contains(':'), host_port != port);
        }
    }

    // [spec:ars:req:stack.network.publish+1/test]
    #[test]
    fn tls_shares_a_port_only_with_tls() {
        let port = |text: &str| text.parse::<HostPort>().unwrap();
        let clashes = [
            ("443/tcp", "443/tcp", true),
            ("443/tcp", "443/tls", true),
            ("443/tls", "443/tcp", true),
            ("443/udp", "443/udp", true),
            ("443/tls", "443/tls", false),
            ("443/tls", "443/udp", false),
            ("443/tcp", "443/udp", false),
            ("443/tls", "444/tls", false),
            ("443/tcp", "444/tls", false),
        ];
        for (a, b, clash) in clashes {
            assert_eq!(port(a).clashes_with(&port(b)), clash, "{a} {b}");
        }
        assert_eq!(PublishProto::Tls.transport(), Protocol::Tcp);
    }
}
