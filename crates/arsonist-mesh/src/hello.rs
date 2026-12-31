//! What two hosts tell each other when they connect: which run of the
//! mesh each is, its WireGuard public key and port if it has kernel
//! WireGuard and whether it takes [`super::liveness`]'s signals, and the
//! networks each defines with both of them in it, by name and digest. A
//! network is carried between them only if both offer it with the same
//! digest.

use std::fmt;

use anyhow::{Context, Result, bail};

/// The first line of every hello. A peer speaking another version is
/// refused rather than misread.
const MAGIC: &str = "arsonist-mesh 1";

pub const MAX_HELLO: usize = 64 << 10;

/// The version of [`super::liveness`]'s signals this host speaks, in the
/// line `wireguard-liveness` after `wireguard`. A peer that names any
/// version speaks every earlier one too. Version 2 answers each peer's
/// requests as often as every [`super::liveness::ANSWER_EVERY`], where
/// version 1 answers at most every 500 ms, and says it answered once
/// WireGuard has sent the keepalive ([`super::liveness::Owed`]).
pub const LIVENESS: u32 = 2;

/// A host's kernel WireGuard: the public half of the key its mesh made
/// for this run, the UDP port the device listens on, and the version of
/// [`super::liveness`]'s signals it takes, with this host's the most: 0
/// for a host of an older version, which takes none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireGuard {
    pub public_key: [u8; 32],
    pub port: u16,
    pub liveness: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Random for each run of the mesh, so that a peer can tell a restart
    /// from a second connection of the same run.
    pub boot: u64,
    /// None on a host without kernel WireGuard.
    pub wireguard: Option<WireGuard>,
    /// The networks that list both hosts, as the sender defines them.
    pub networks: Vec<(String, [u8; 32])>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut text = format!("{MAGIC}\nboot {}\n", hex(&self.boot.to_be_bytes()));
        if let Some(wg) = &self.wireguard {
            text += &format!("wireguard {} {}\n", hex(&wg.public_key), wg.port);
            if wg.liveness > 0 {
                text += &format!("wireguard-liveness {}\n", wg.liveness);
            }
        }
        for (name, digest) in &self.networks {
            text += &format!("network {name} {}\n", hex(digest));
        }
        text.into_bytes()
    }

    // [spec:ars:req:mesh.hello]
    pub fn decode(bytes: &[u8]) -> Result<Hello> {
        if bytes.len() > MAX_HELLO {
            bail!("a hello of {} bytes is too long", bytes.len());
        }
        let text = std::str::from_utf8(bytes).context("a hello must be text")?;
        let mut lines = text.lines();
        if lines.next() != Some(MAGIC) {
            bail!("not an arsonist mesh hello of a version this host speaks ({MAGIC})");
        }
        let boot = lines
            .next()
            .and_then(|l| l.strip_prefix("boot "))
            .and_then(unhex::<8>)
            .map(u64::from_be_bytes)
            .context("a hello names its boot")?;
        let mut wireguard_line = None;
        let mut liveness_line = None;
        let mut networks: Vec<(String, [u8; 32])> = vec![];
        for line in lines {
            match line.split(' ').next() {
                Some("wireguard") => {
                    if wireguard_line.replace(line).is_some() {
                        bail!("a hello offers WireGuard twice");
                    }
                }
                Some("wireguard-liveness") => {
                    if liveness_line.replace(line).is_some() {
                        bail!("a hello offers WireGuard liveness twice");
                    }
                }
                Some("network") => {
                    let (name, digest) =
                        network(line).with_context(|| format!("a hello line {line:?}"))?;
                    if networks.iter().any(|(n, _)| *n == name) {
                        bail!("a hello offers network {name} twice");
                    }
                    networks.push((name, digest));
                }
                // A line a later version added: this host has no use for it,
                // and refusing it would cut the two hosts off from each other
                // until both run the same version.
                _ => {}
            }
        }
        let liveness = match liveness_line {
            Some(line) => liveness(line).with_context(|| format!("a hello line {line:?}"))?,
            None => 0,
        };
        let wireguard = match wireguard_line {
            Some(line) => Some(WireGuard {
                liveness,
                ..wireguard(line).with_context(|| format!("a hello line {line:?}"))?
            }),
            None => None,
        };
        Ok(Hello {
            boot,
            wireguard,
            networks,
        })
    }
}

/// `network NAME DIGEST`: a network this host defines, and its digest in hex.
fn network(line: &str) -> Option<(String, [u8; 32])> {
    let mut words = line.split(' ');
    match (words.next(), words.next(), words.next(), words.next()) {
        (Some("network"), Some(name), Some(digest), None) if !name.is_empty() => {
            unhex::<32>(digest).map(|d| (name.to_string(), d))
        }
        _ => None,
    }
}

/// `wireguard KEY PORT`: the key in hex and a port that is not 0.
fn wireguard(line: &str) -> Option<WireGuard> {
    let mut words = line.split(' ');
    let (Some("wireguard"), Some(key), Some(port), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return None;
    };
    let port = port
        .parse()
        .ok()
        .filter(|p| *p != 0 && !port.starts_with('0'))?;
    Some(WireGuard {
        public_key: unhex::<32>(key)?,
        port,
        liveness: 0,
    })
}

/// `wireguard-liveness VERSION`: a version that is not 0, with no leading
/// zero; read as the version both hosts speak.
fn liveness(line: &str) -> Option<u32> {
    let mut words = line.split(' ');
    let (Some("wireguard-liveness"), Some(version), None) =
        (words.next(), words.next(), words.next())
    else {
        return None;
    };
    let version: u32 = version.parse().ok().filter(|_| !version.starts_with('0'))?;
    Some(version.min(LIVENESS))
}

/// Why a network one host defines with the other is not carried between
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disagreement {
    /// Both define it with both hosts, differently.
    Differs,
    /// Only this host defines it with both hosts.
    PeerLacks,
    /// Only the peer defines it with both hosts.
    WeLack,
}

impl fmt::Display for Disagreement {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Disagreement::Differs => {
                "the two hosts define it differently (subnet, transport, hosts or names)"
            }
            Disagreement::PeerLacks => "the peer does not define it with both hosts",
            Disagreement::WeLack => "only the peer defines it with both hosts",
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Agreement {
    /// The networks both define alike, in this host's order.
    pub carried: Vec<String>,
    pub refused: Vec<(String, Disagreement)>,
}

/// Compares what this host offers a peer with what the peer offers it.
// [spec:ars:req:network.agreement+1]
pub fn agree(ours: &[(String, [u8; 32])], theirs: &[(String, [u8; 32])]) -> Agreement {
    let mut agreement = Agreement::default();
    for (name, digest) in ours {
        match theirs.iter().find(|(n, _)| n == name) {
            Some((_, d)) if d == digest => agreement.carried.push(name.clone()),
            Some(_) => agreement
                .refused
                .push((name.clone(), Disagreement::Differs)),
            None => agreement
                .refused
                .push((name.clone(), Disagreement::PeerLacks)),
        }
    }
    for (name, _) in theirs {
        if !ours.iter().any(|(n, _)| n == name) {
            agreement.refused.push((name.clone(), Disagreement::WeLack));
        }
    }
    agreement
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod compat_tests {
    use super::*;

    // [spec:ars:req:mesh.hello/test]
    #[test]
    fn lines_from_later_versions_are_ignored() {
        let hello = Hello {
            boot: 7,
            wireguard: Some(WireGuard {
                public_key: [0xab; 32],
                port: 7844,
                liveness: 0,
            }),
            networks: vec![("fdb".into(), [1; 32]), ("garage".into(), [2; 32])],
        };
        let text = String::from_utf8(hello.encode()).unwrap();
        // The networks before the WireGuard line, with lines no version knows
        // around them.
        let (head, networks) = text.split_at(text.find("network ").unwrap());
        let (start, wireguard) = head.split_at(head.find("wireguard ").unwrap());
        let later = format!("{start}extra 1 2\n{networks}net fdb\n{wireguard}");
        assert_eq!(Hello::decode(later.as_bytes()).unwrap(), hello);
    }
}
