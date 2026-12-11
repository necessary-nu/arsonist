//! What one host tells another of its members: every member it has
//! registered on each network the two carry, by name, address and served
//! ports. Each message is the whole set, so a member left out of it is
//! gone. Messages follow one another on one stream that each host opens to
//! the other after their hellos, each prefixed with its length.
//!
//! The receiving host keeps only the entries the announcing host may make:
//! names under its own mesh name, at member addresses of its own block, on
//! networks the two carry. It refuses the others one by one and keeps the
//! rest of the message.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use iroh::endpoint::{ReadExactError, RecvStream, SendStream};
use serde::{Deserialize, Serialize};

use crate::net::Subnet;
use crate::stack::member_address::check_member_address;
use crate::stack::members::MemberName;
use crate::stack::port::PortProto;

/// The first line of every message. A message in another version is
/// refused whole rather than misread.
const MAGIC: &str = "arsonist-directory 1";

/// The longest message either side sends or reads, and the most entries
/// one may hold, so that what a peer announces costs a bounded amount of
/// memory.
pub const MAX_MESSAGE: usize = 1 << 20;
pub const MAX_ENTRIES: usize = 16384;

/// How many refusals of one message are described; the rest are counted.
const MAX_REASONS: usize = 8;

/// One member as its host announces it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub address: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serve: Vec<PortProto>,
}

pub type Members = BTreeMap<MemberName, Entry>;

/// Members by network: what a host announces, or what it accepted.
pub type Announcement = BTreeMap<String, Members>;

/// `announcement` as one message, and how many of its entries the message
/// had no room for.
// [spec:ars:req:network.directory]
pub fn encode(announcement: &Announcement) -> (Vec<u8>, usize) {
    let mut text = format!("{MAGIC}\n");
    let (mut entries, mut omitted) = (0, 0);
    for (network, members) in announcement.iter().filter(|(_, m)| !m.is_empty()) {
        let heading = format!("network {network}\n");
        let mut headed = false;
        for (name, entry) in members {
            let mut line = format!("member {name} {}", entry.address);
            for port in &entry.serve {
                line += &format!(" {port}");
            }
            line.push('\n');
            let room = MAX_MESSAGE - text.len();
            let needed = line.len() + if headed { 0 } else { heading.len() };
            if entries == MAX_ENTRIES || needed > room {
                omitted += 1;
                continue;
            }
            if !headed {
                text += &heading;
                headed = true;
            }
            text += &line;
            entries += 1;
        }
    }
    (text.into_bytes(), omitted)
}

/// What the receiving host knows of the host that announced a message:
/// its mesh name, and its block in each network the two carry.
pub struct Announcer<'a> {
    pub host: &'a str,
    pub blocks: &'a BTreeMap<String, Subnet>,
}

impl Announcer<'_> {
    /// Why the announcer may not make `entry` for `name` on `network`, if
    /// it may not.
    // [spec:ars:req:network.directory]
    pub fn check(&self, network: &str, name: &MemberName, entry: &Entry) -> Result<(), String> {
        let host = self.host;
        let Some(block) = self.blocks.get(network) else {
            return Err(format!(
                "{name} on network {network}: the two hosts do not both carry it"
            ));
        };
        if name.host != host {
            return Err(format!(
                "{name} on network {network}: the name is not under {host}"
            ));
        }
        check_member_address(*block, entry.address).map_err(|_| {
            format!(
                "{name} at {} on network {network}: not a member address of {host}'s block {block}",
                entry.address
            )
        })
    }
}

/// The entries of a message that its announcer may make, and why the
/// others were refused.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Accepted {
    pub members: Announcement,
    /// Why the first few were refused.
    pub refused: Vec<String>,
    /// How many entries and lines were refused in all.
    pub refused_count: usize,
}

impl Accepted {
    fn refuse(&mut self, why: String) {
        self.refused_count += 1;
        if self.refused.len() < MAX_REASONS {
            self.refused.push(why);
        }
    }

    /// Keeps `entry` unless the announcer may not make it, or the message
    /// already gave its name or its address on `network`.
    fn take(&mut self, from: &Announcer, network: &str, name: MemberName, entry: Entry) {
        if let Err(why) = from.check(network, &name, &entry) {
            return self.refuse(why);
        }
        let members = self.members.entry(network.to_string()).or_default();
        if members.contains_key(&name) {
            return self.refuse(format!("{name} on network {network}: named twice"));
        }
        if let Some((other, _)) = members.iter().find(|(_, e)| e.address == entry.address) {
            let why = format!(
                "{name} on network {network}: {} is {other}'s already",
                entry.address
            );
            return self.refuse(why);
        }
        members.insert(name, entry);
    }
}

/// A `member NAME ADDRESS PORT...` line's words after `member`.
fn parse_member<'a>(mut words: impl Iterator<Item = &'a str>) -> Result<(MemberName, Entry)> {
    let name: MemberName = words.next().context("no name")?.parse()?;
    let address = words.next().context("no address")?;
    let address = address
        .parse()
        .with_context(|| format!("{address:?} is not an IPv4 address"))?;
    let serve = words.map(str::parse).collect::<Result<_>>()?;
    Ok((name, Entry { address, serve }))
}

/// Reads a message from the host `from` describes, keeping the entries
/// it may make. Fails only for a message that is not a directory message
/// at all; a bad line or entry is refused alone.
// [spec:ars:req:network.directory]
pub fn accept(message: &[u8], from: &Announcer) -> Result<Accepted> {
    if message.len() > MAX_MESSAGE {
        bail!(
            "a directory message of {} bytes is longer than {MAX_MESSAGE}",
            message.len()
        );
    }
    let text = std::str::from_utf8(message).context("a directory message must be text")?;
    let mut lines = text.lines();
    if lines.next() != Some(MAGIC) {
        bail!("not a directory message of a version this host speaks ({MAGIC})");
    }
    let mut accepted = Accepted::default();
    let mut network = None;
    let mut entries = 0;
    for (i, line) in lines.enumerate() {
        let at = i + 2;
        let mut words = line.split(' ');
        match words.next() {
            Some("network") => {
                network = match (words.next(), words.next()) {
                    (Some(name), None) if !name.is_empty() => Some(name),
                    _ => {
                        accepted.refuse(format!("line {at}: {line:?} is not a network line"));
                        None
                    }
                };
            }
            Some("member") if entries == MAX_ENTRIES => {
                accepted.refuse(format!("line {at}: more than {MAX_ENTRIES} entries"));
            }
            Some("member") => {
                entries += 1;
                match (network, parse_member(words)) {
                    (Some(network), Ok((name, entry))) => {
                        accepted.take(from, network, name, entry);
                    }
                    (None, _) => accepted.refuse(format!("line {at}: a member of no network")),
                    (_, Err(e)) => accepted.refuse(format!("line {at}: {line:?}: {e:#}")),
                }
            }
            _ => accepted.refuse(format!(
                "line {at}: {line:?} is neither a network nor a member"
            )),
        }
    }
    accepted.members.retain(|_, members| !members.is_empty());
    Ok(accepted)
}

/// Sends `message` on `stream`, after its length.
pub async fn write_message(stream: &mut SendStream, message: &[u8]) -> Result<()> {
    let len = u32::try_from(message.len()).context("a directory message is too long")?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(message).await?;
    Ok(())
}

/// The next message on `stream`; none once the peer has finished it.
/// Fails, having read no more of it, for one longer than [`MAX_MESSAGE`].
// [spec:ars:req:network.directory]
pub async fn read_message(stream: &mut RecvStream) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len).await {
        Ok(()) => {}
        Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(e).context("reading a directory message"),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_MESSAGE {
        bail!("a directory message of {len} bytes is longer than {MAX_MESSAGE}");
    }
    let mut message = vec![0; len];
    stream
        .read_exact(&mut message)
        .await
        .context("reading a directory message")?;
    Ok(Some(message))
}

#[cfg(test)]
mod tests;
