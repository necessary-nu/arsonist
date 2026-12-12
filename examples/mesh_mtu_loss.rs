//! Measures whether a lossy path keeps its MTU under the mesh's QUIC
//! transport, with the mesh's black-hole detection or with noq's defaults,
//! for scripts/mesh-netns-test.sh.
//!
//!   mesh_mtu_loss listen ADDRESS TUNING
//!       Accepts one connection at ADDRESS and reads its datagrams.
//!
//!   mesh_mtu_loss send ADDRESS PEER TUNING MBITS SECONDS
//!       Connects to PEER, waits for MTU discovery to reach the ceiling,
//!       then sends 1400-byte datagrams at MBITS for SECONDS, as a unit's
//!       fixed-rate UDP would arrive in the mesh, and prints one JSON line:
//!       how often the path's MTU fell, how long it spent below the
//!       ceiling, and the lowest it reached.
//!
//! TUNING is `mesh`, the MTU discovery the mesh runs with, or `default`,
//! noq's.

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(loss::main())
}

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod loss {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail};
    use arsonist::mesh::endpoint::{self, ALPN, Membership, Options};
    use arsonist::mesh::transport;
    use bytes::Bytes;
    use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};

    const LISTENER: [u8; 32] = [1; 32];
    const SENDER: [u8; 32] = [2; 32];
    const DATAGRAM: usize = 1400;

    fn tuned(name: &str) -> Result<bool> {
        match name {
            "mesh" => Ok(true),
            "default" => Ok(false),
            _ => bail!("mesh or default, not {name}"),
        }
    }

    async fn bind(at: SocketAddr, own: [u8; 32], peer: [u8; 32], tuned: bool) -> Result<Endpoint> {
        endpoint::bind(Options {
            key: SecretKey::from_bytes(&own),
            bind: vec![at],
            relays: RelayMode::Disabled,
            relay_tls: None,
            members: Membership::new(vec![SecretKey::from_bytes(&peer).public()]),
            transport: transport::config(1500, tuned),
            max_udp_payload: transport::max_udp_payload(1500, &[at]),
        })
        .await
    }

    async fn listen(at: SocketAddr, tuned: bool) -> Result<()> {
        let ep = bind(at, LISTENER, SENDER, tuned).await?;
        let conn = ep.accept().await.context("closed")?.await?;
        let mut bufs = vec![Bytes::new(); 256];
        while conn.read_many_datagrams(&mut bufs).await.is_ok() {}
        Ok(())
    }

    async fn send(
        at: SocketAddr,
        peer: SocketAddr,
        name: &str,
        mbits: u64,
        secs: u64,
    ) -> Result<()> {
        let ep = bind(at, SENDER, LISTENER, tuned(name)?).await?;
        let to = EndpointAddr::new(SecretKey::from_bytes(&LISTENER).public()).with_ip_addr(peer);
        let conn = ep.connect(to, ALPN).await?;
        let ceiling = usize::from(transport::udp_ceiling(1500)) - 38;
        let deadline = Instant::now() + Duration::from_secs(20);
        while conn.max_datagram_size() < Some(ceiling) {
            if Instant::now() > deadline {
                bail!("MTU discovery reached only {:?}", conn.max_datagram_size());
            }
            let _ = conn.send_datagram(Bytes::from_static(&[0; 1]));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let per_ms = (mbits * 1_000_000 / 8 / 1000) as usize / DATAGRAM;
        let batch = vec![Bytes::from(vec![0u8; DATAGRAM]); per_ms.max(1)];
        let (mut falls, mut below, mut lowest) = (0, Duration::ZERO, ceiling);
        let mut last = ceiling;
        let mut tick = tokio::time::interval(Duration::from_millis(1));
        let start = Instant::now();
        let mut sampled = start;
        while start.elapsed() < Duration::from_secs(secs) {
            tick.tick().await;
            let max = conn.max_datagram_size().unwrap_or(0);
            if max >= DATAGRAM {
                let _ = conn.send_many_datagrams(&batch);
            }
            let now = Instant::now();
            if max < last {
                falls += 1;
            }
            if max < ceiling {
                below += now - sampled;
            }
            sampled = now;
            lowest = lowest.min(max);
            last = max;
        }
        println!(
            "{{\"config\": \"{}\", \"falls\": {falls}, \"below_ms\": {}, \"lowest\": {lowest}, \"ceiling\": {ceiling}}}",
            name,
            below.as_millis()
        );
        conn.close(0u32.into(), b"done");
        ep.close().await;
        Ok(())
    }

    pub async fn main() -> Result<()> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match args
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["listen", at, name] => listen(at.parse()?, tuned(name)?).await,
            ["send", at, peer, name, mbits, secs] => {
                send(
                    at.parse()?,
                    peer.parse()?,
                    name,
                    mbits.parse()?,
                    secs.parse()?,
                )
                .await
            }
            _ => bail!("usage: mesh_mtu_loss (listen ADDRESS | send ADDRESS PEER) TUNING ..."),
        }
    }
}
