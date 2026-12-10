//! Ports as stack files and grants write them.

use std::fmt;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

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

/// `[HOSTPORT:]PORT/PROTO`: a host port forwarded to a service's guest
/// port, the same port when the host port is omitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Publish {
    pub host_port: u16,
    pub port: u16,
    pub proto: Protocol,
}

impl Publish {
    /// The host side, which grants and other units' publishes are compared on.
    pub fn host(&self) -> PortProto {
        PortProto {
            port: self.host_port,
            proto: self.proto,
        }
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
            proto: parse_proto(proto, text)?,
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

serde_via_str!(PortProto, Publish);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::testing::Rng;

    // [spec:ars:syn:stack.file.syntax+1/test]
    #[test]
    fn published_and_linked_ports_parse_and_print_back() {
        let good = [
            ("80/tcp", (80, 80, Protocol::Tcp)),
            ("8080:80/udp", (8080, 80, Protocol::Udp)),
            ("1:65535/tcp", (1, 65535, Protocol::Tcp)),
            ("0443/tcp", (443, 443, Protocol::Tcp)),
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
        ];
        for text in bad {
            assert!(text.parse::<Publish>().is_err(), "{text:?}");
            assert!(text.parse::<PortProto>().is_err(), "{text:?}");
        }
        assert!("8080:80/tcp".parse::<PortProto>().is_err());

        let mut rng = Rng::new(3);
        for _ in 0..2000 {
            let proto = if rng.chance(50) {
                Protocol::Tcp
            } else {
                Protocol::Udp
            };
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
            assert_eq!(p.host().to_string().parse::<PortProto>().unwrap(), p.host());
            assert_eq!(p.to_string().contains(':'), host_port != port);
        }
    }
}
