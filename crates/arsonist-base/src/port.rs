//! Transport ports as `PORT/PROTO`.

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

/// The port `text` gives, as part of `whole`, which an error names.
pub fn parse_port(text: &str, whole: &str) -> Result<u16> {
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

impl Serialize for PortProto {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PortProto {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse()
            .map_err(|e: anyhow::Error| de::Error::custom(format!("{e:#}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_print_as_they_are_written() {
        for (text, port, proto) in [
            ("4500/tcp", 4500, Protocol::Tcp),
            ("53/udp", 53, Protocol::Udp),
            ("65535/tcp", 65535, Protocol::Tcp),
        ] {
            let parsed: PortProto = text.parse().unwrap();
            assert_eq!(parsed, PortProto { port, proto });
            assert_eq!(parsed.to_string(), text);
        }
        for bad in [
            "4500",
            "0/tcp",
            "65536/tcp",
            "+1/tcp",
            "/tcp",
            "443/tls",
            "1/TCP",
        ] {
            assert!(bad.parse::<PortProto>().is_err(), "{bad}");
        }
    }
}
