//! A misbehaving mesh peer, for scripts/mesh-netns-test.sh.
//!
//!   mesh_rogue CONFIG PEER ADDRESS stranger
//!       Connects to PEER at ADDRESS with a fresh key that no host lists,
//!       and prints whether PEER refused it.
//!
//!   mesh_rogue CONFIG PEER ADDRESS send [--omit NETWORK]... PACKET...
//!       Connects as the host CONFIG describes, offers its networks less
//!       those omitted, and sends each PACKET as one datagram, unchecked:
//!       `ipv6`, or `udp:SRC:DST:PORT:TAG` for an IPv4 UDP datagram whose
//!       payload is TAG.
//!
//!   mesh_rogue CONFIG PEER ADDRESS announce [--omit NETWORK]... ENTRY...
//!       Connects in the same way and announces every ENTRY,
//!       `NETWORK:NAME:ADDRESS[:PORT,...]`, unchecked, in one directory
//!       message.

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    tokio::runtime::Runtime::new()?.block_on(rogue::main())
}

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod rogue {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::Path;
    use std::time::Duration;

    use anyhow::{Context, Result, bail};
    use arsonist::config::Config;
    use arsonist::mesh::run::table_of;
    use arsonist_mesh::announce::{self, Announcement, Entry};
    use arsonist_mesh::endpoint::{self, ALPN, Membership, Options};
    use arsonist_mesh::hello::{Hello, MAX_HELLO};
    use arsonist_mesh::offload::{fold, sum};
    use arsonist_mesh::{key, transport};
    use bytes::Bytes;
    use iroh::endpoint::Connection;
    use iroh::{EndpointAddr, EndpointId, RelayMode, SecretKey};

    fn udp(src: Ipv4Addr, dst: Ipv4Addr, port: u16, tag: &str) -> Vec<u8> {
        let len = 28 + tag.len();
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let c = !fold(sum(&p[..20], 0));
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p[20..22].copy_from_slice(&40000u16.to_be_bytes());
        p[22..24].copy_from_slice(&port.to_be_bytes());
        p[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
        p[28..].copy_from_slice(tag.as_bytes());
        let pseudo = sum(&p[12..20], 0) + 17 + (len - 20) as u64;
        let c = !fold(sum(&p[20..], pseudo));
        p[26..28].copy_from_slice(&c.to_be_bytes());
        p
    }

    fn packet(spec: &str) -> Result<Vec<u8>> {
        if spec == "ipv6" {
            let mut p = vec![0u8; 48];
            p[0] = 0x60;
            return Ok(p);
        }
        let parts: Vec<&str> = spec.split(':').collect();
        let ["udp", src, dst, port, tag] = parts.as_slice() else {
            bail!("{spec}: ipv6 or udp:SRC:DST:PORT:TAG");
        };
        Ok(udp(src.parse()?, dst.parse()?, port.parse()?, tag))
    }

    /// The endpoint, which closes its connections when dropped, and the
    /// connection.
    async fn connect(
        key: SecretKey,
        peer: EndpointId,
        at: SocketAddr,
    ) -> Result<(iroh::Endpoint, Connection)> {
        let ep = endpoint::bind(Options {
            key,
            bind: vec![SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))],
            relays: RelayMode::Disabled,
            relay_tls: None,
            members: Membership::new(vec![peer]),
            transport: transport::config(1500, true),
            max_udp_payload: transport::max_udp_payload(1500, &[]),
        })
        .await?;
        let conn = ep
            .connect(EndpointAddr::new(peer).with_ip_addr(at), ALPN)
            .await?;
        Ok((ep, conn))
    }

    fn announced(specs: &[&String]) -> Result<Announcement> {
        let mut announcement = Announcement::new();
        for spec in specs {
            let parts: Vec<&str> = spec.splitn(4, ':').collect();
            let [network, name, address, rest @ ..] = parts.as_slice() else {
                bail!("{spec}: NETWORK:NAME:ADDRESS[:PORT,...]");
            };
            let serve = match rest {
                [ports] => ports.split(',').map(str::parse).collect::<Result<_>>()?,
                _ => vec![],
            };
            let entry = Entry {
                address: address.parse()?,
                serve,
            };
            announcement
                .entry(network.to_string())
                .or_default()
                .insert(name.parse()?, entry);
        }
        Ok(announcement)
    }

    /// Announces `announcement` on a stream of its own and waits until the
    /// peer has read it.
    async fn announce(conn: &Connection, announcement: &Announcement) -> Result<()> {
        let mut stream = conn.open_uni().await?;
        let (message, _) = announce::encode(announcement, &announce::States::new());
        announce::write_message(&mut stream, &message).await?;
        stream.finish()?;
        tokio::time::timeout(Duration::from_secs(5), stream.stopped()).await??;
        Ok(())
    }

    async fn hello(conn: &Connection, ours: &Hello) -> Result<Hello> {
        let mut send = conn.open_uni().await?;
        send.write_all(&ours.encode()).await?;
        send.finish()?;
        let mut recv = conn.accept_uni().await?;
        Hello::decode(&recv.read_to_end(MAX_HELLO).await?)
    }

    pub async fn main() -> Result<()> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let [config, peer, at, action, rest @ ..] = args.as_slice() else {
            bail!("usage: mesh_rogue CONFIG PEER ADDRESS (stranger | send ...)");
        };
        let config = Config::load(Path::new(config))?;
        let table = table_of(&config)?;
        let index = table
            .peers
            .iter()
            .position(|p| p.name == *peer)
            .with_context(|| format!("{peer} is not in [mesh.hosts]"))?;
        let id = EndpointId::from_bytes(table.peers[index].id.as_bytes())?;
        let at: SocketAddr = at.parse()?;
        if action == "stranger" {
            let outcome = match connect(SecretKey::generate(), id, at).await {
                Err(e) => format!("refused: {e:#}"),
                Ok((_ep, conn)) => {
                    match tokio::time::timeout(Duration::from_secs(5), conn.closed()).await {
                        Ok(why) => format!("refused: {why}"),
                        Err(_) => "accepted".to_string(),
                    }
                }
            };
            println!("{outcome}");
            return Ok(());
        }
        let mesh = config.mesh.as_ref().context("no [mesh]")?;
        let mut omit = vec![];
        let mut items = vec![];
        let mut words = rest.iter();
        while let Some(word) = words.next() {
            if word == "--omit" {
                omit.push(words.next().context("--omit NETWORK")?.clone());
            } else {
                items.push(word);
            }
        }
        let (packets, announcement) = match action.as_str() {
            "send" => (
                items
                    .iter()
                    .map(|p| Ok(Bytes::from(packet(p)?)))
                    .collect::<Result<Vec<_>>>()?,
                None,
            ),
            "announce" => (vec![], Some(announced(&items)?)),
            _ => bail!("{action}: stranger, send or announce"),
        };
        let (_ep, conn) = connect(key::load(&mesh.key_file)?, id, at).await?;
        let mut networks = table.offer(index);
        networks.retain(|(name, _)| !omit.contains(name));
        let ours = Hello {
            boot: 4,
            wireguard: None,
            networks,
        };
        let theirs = hello(&conn, &ours).await?;
        println!(
            "connected; {peer} offers {:?}",
            theirs.networks.iter().map(|(n, _)| n).collect::<Vec<_>>()
        );
        if let Some(announcement) = &announcement {
            announce(&conn, announcement).await?;
            let count: usize = announcement.values().map(|m| m.len()).sum();
            println!("announced {count}");
        }
        for p in &packets {
            conn.send_datagram(p.clone())?;
        }
        if announcement.is_none() {
            tokio::time::sleep(Duration::from_millis(500)).await;
            println!("sent {}", packets.len());
        }
        conn.close(0u32.into(), b"done");
        Ok(())
    }
}
