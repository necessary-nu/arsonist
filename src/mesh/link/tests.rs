use super::*;

// [spec:ars:req:network.transport/test]
#[test]
fn direct_networks_use_only_direct_paths() {
    use PathKind::{Direct, Relay};
    use Transport::{Any, Direct as OnlyDirect};
    assert_eq!(usable(Some(Direct), Some(1414), true, OnlyDirect), Ok(1414));
    assert_eq!(usable(Some(Direct), Some(1414), true, Any), Ok(1414));
    assert_eq!(usable(Some(Relay), Some(1162), true, Any), Ok(1162));
    assert_eq!(
        usable(Some(Relay), Some(1162), true, OnlyDirect),
        Err(Reason::RelayOnDirect)
    );
}

// [spec:ars:req:network.failure/test]
#[test]
fn no_connection_or_agreement_means_no_path() {
    use PathKind::Direct;
    assert_eq!(
        usable(None, Some(1414), true, Transport::Any),
        Err(Reason::NoConnection)
    );
    assert_eq!(
        usable(Some(Direct), None, true, Transport::Any),
        Err(Reason::NoConnection),
        "a connection without datagrams carries nothing"
    );
    assert_eq!(
        usable(Some(Direct), Some(1414), false, Transport::Direct),
        Err(Reason::NotCarried)
    );
}

struct Fixed(Option<PathKind>);

impl PeerLink for Fixed {
    fn path(&self) -> Option<PathKind> {
        self.0
    }
    fn max_packet(&self) -> Option<usize> {
        Some(1414)
    }
    fn carries(&self, network: usize) -> bool {
        network == 0
    }
    fn send(&self, packets: &[Bytes]) -> usize {
        packets.len()
    }
}

#[test]
fn views_follow_link_changes_only_when_they_happen() {
    let links = Links::new(2);
    let mut view: View = (0, vec![]);
    links.refresh(&mut view);
    assert_eq!(view.1.len(), 2);
    assert!(view.1.iter().all(Option::is_none));
    let seen = view.0;
    links.refresh(&mut view);
    assert_eq!(view.0, seen);
    links.set(1, Some(Arc::new(Fixed(Some(PathKind::Relay)))));
    links.refresh(&mut view);
    assert_ne!(view.0, seen);
    let link = view.1[1].as_ref().unwrap();
    assert_eq!(link.path(), Some(PathKind::Relay));
    assert!(link.carries(0) && !link.carries(1));
    assert_eq!(links.get(1).map(|l| l.name()), Some("carriage"));
    links.set(1, None);
    links.refresh(&mut view);
    assert!(view.1[1].is_none());
    assert!(links.get(1).is_none());
    assert_eq!(PathKind::Direct.name(), "direct");
}

async fn loopback(key: iroh::SecretKey, member: iroh::EndpointId) -> iroh::Endpoint {
    use crate::mesh::endpoint::{Membership, Options, bind};
    use crate::mesh::transport::{config, max_udp_payload};
    let at = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    let options = Options {
        key,
        bind: vec![at],
        relays: iroh::RelayMode::Disabled,
        relay_tls: None,
        members: Membership::new(vec![member]),
        transport: config(1500, true),
        max_udp_payload: max_udp_payload(1500, &[at]),
    };
    bind(options).await.unwrap()
}

// [spec:ars:req:mesh.status/test]
#[tokio::test]
async fn drops_from_a_full_send_buffer_are_counted() {
    let (a, b) = (iroh::SecretKey::generate(), iroh::SecretKey::generate());
    let ea = loopback(a.clone(), b.public()).await;
    let eb = loopback(b.clone(), a.public()).await;
    let held = eb.clone();
    tokio::spawn(async move {
        while let Some(incoming) = held.accept().await {
            if let Ok(conn) = incoming.await {
                tokio::spawn(async move { conn.closed().await });
            }
        }
    });
    let to_b = iroh::EndpointAddr::new(b.public()).with_ip_addr(eb.bound_sockets()[0]);
    let conn = ea.connect(to_b, crate::mesh::endpoint::ALPN).await.unwrap();
    let tally = Arc::new(Tally::default());
    let link = IrohLink::new(conn.clone(), vec![true], tally.clone());
    let size = link.max_packet().unwrap().min(1000);
    // Five times what the send buffer holds, at once.
    let burst = vec![Bytes::from(vec![0u8; size]); 5 * SEND_BUFFER / size];
    assert_eq!(link.send(&burst), 0);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while conn.datagram_send_buffer_space() + size_of::<Bytes>() < SEND_BUFFER {
        assert!(std::time::Instant::now() < deadline, "the buffer drains");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    link.count_dropped();
    let full = tally.get(Reason::SendBuffer);
    let stats = conn.stats();
    assert!(full > 0, "the burst overflowed the buffer");
    assert_eq!(
        full + stats.frame_tx.datagram + stats.datagrams_dropped_on_path_switch,
        burst.len() as u64
    );
    assert_eq!(tally.get(Reason::PathSwitch), 0);
    link.count_dropped();
    assert_eq!(tally.get(Reason::SendBuffer), full, "counted once");
    ea.close().await;
    eb.close().await;
}
