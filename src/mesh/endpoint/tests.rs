use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

use super::*;
use crate::mesh::transport;

fn ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// A relay's server config, with a certificate for `relay.test` from `ca`.
fn relay(ca: &CertifiedIssuer<'static, KeyPair>) -> Arc<rustls::ServerConfig> {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["relay.test".to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.signed_by(&key, ca).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap(),
    )
}

/// Runs a TLS handshake in memory between `client` and `server`.
fn handshake(client: &rustls::ClientConfig, server: Arc<rustls::ServerConfig>) -> Result<()> {
    let name = ServerName::try_from("relay.test").unwrap();
    let mut c = rustls::ClientConnection::new(Arc::new(client.clone()), name)?;
    let mut s = rustls::ServerConnection::new(server)?;
    for _ in 0..10 {
        let mut buf = Vec::new();
        c.write_tls(&mut buf)?;
        s.read_tls(&mut buf.as_slice())?;
        s.process_new_packets()?;
        let mut buf = Vec::new();
        s.write_tls(&mut buf)?;
        c.read_tls(&mut buf.as_slice())?;
        c.process_new_packets()?;
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(());
        }
    }
    bail!("the handshake did not finish")
}

fn loopback() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

fn options(key: SecretKey, members: Vec<EndpointId>) -> Options {
    Options {
        key,
        bind: vec![loopback()],
        relays: RelayMode::Disabled,
        relay_tls: None,
        members: Membership::new(members),
        transport: transport::config(1500, true),
        max_udp_payload: transport::max_udp_payload(1500, &[loopback()]),
    }
}

/// Accepts every incoming connection on `ep`, sending each outcome: the
/// remote's id, or why the connection failed.
fn accept_all(ep: &Endpoint) -> tokio::sync::mpsc::UnboundedReceiver<Result<EndpointId, String>> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let ep = ep.clone();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let outcome = match incoming.await {
                    Ok(conn) => {
                        let id = conn.remote_id();
                        // Held until the connection ends, as the mesh holds it.
                        let _ = tx.send(Ok(id));
                        conn.closed().await;
                        return;
                    }
                    Err(e) => Err(e.to_string()),
                };
                let _ = tx.send(outcome);
            });
        }
    });
    rx
}

fn relay_url(text: &str) -> config::RelayUrl {
    text.parse().unwrap()
}

// [spec:ars:req:mesh.relays+2/test]
#[test]
fn only_the_listed_relays_are_used() {
    assert!(matches!(relay_mode(&[]).unwrap(), RelayMode::Disabled));
    let listed = [
        relay_url("https://relay-a.example.org"),
        relay_url("https://relay-b.example.org:8443"),
    ];
    let mode = relay_mode(&listed).unwrap();
    assert!(matches!(mode, RelayMode::Custom(_)));
    let mut urls: Vec<String> = mode
        .relay_map()
        .urls::<Vec<RelayUrl>>()
        .iter()
        .map(|u| u.to_string())
        .collect();
    urls.sort();
    assert_eq!(
        urls,
        [
            "https://relay-a.example.org/",
            "https://relay-b.example.org:8443/"
        ]
    );
}

// [spec:ars:req:mesh.relays+2/test]
#[tokio::test]
async fn relays_are_trusted_only_through_relay_ca() {
    let (ours, other) = (ca("relay-ca"), ca("other-ca"));
    let pem = format!("{}{}", ours.pem(), ours.pem());
    let tls = relay_tls(pem.as_bytes(), Path::new("relay-ca.pem")).unwrap();
    let mut opts = options(SecretKey::generate(), vec![]);
    opts.relays = relay_mode(&[relay_url("https://relay.test")]).unwrap();
    opts.relay_tls = Some(tls);
    let ep = bind(opts).await.unwrap();
    // What the endpoint verifies relays with accepts the CA's relay, and
    // nothing another CA signed.
    handshake(ep.tls_config(), relay(&ours)).unwrap();
    let e = handshake(ep.tls_config(), relay(&other)).unwrap_err();
    assert!(format!("{e}").contains("UnknownIssuer"), "{e}");
    ep.close().await;

    assert!(relay_tls(b"", Path::new("empty.pem")).is_err());
    assert!(
        relay_tls(
            b"-----BEGIN CERTIFICATE-----\nnot base64\n",
            Path::new("x.pem")
        )
        .is_err()
    );
}

// [spec:ars:req:mesh.relays+2/test]
#[tokio::test]
async fn without_relays_paths_are_direct_only() {
    let (a, b) = (SecretKey::generate(), SecretKey::generate());
    let (a_id, b_id) = (a.public(), b.public());
    let ea = bind(options(a, vec![b_id])).await.unwrap();
    let eb = bind(options(b, vec![a_id])).await.unwrap();
    let _accepted = accept_all(&eb);
    assert_eq!(ea.addr().relay_urls().count(), 0);
    // Through a relay alone, a peer cannot be reached.
    let via_relay = EndpointAddr::new(b_id).with_relay_url("https://relay.test".parse().unwrap());
    let refused = tokio::time::timeout(Duration::from_secs(10), ea.connect(via_relay, ALPN)).await;
    assert!(matches!(refused, Ok(Err(_))), "{refused:?}");
    let direct = EndpointAddr::new(b_id).with_ip_addr(eb.bound_sockets()[0]);
    let conn = ea.connect(direct, ALPN).await.unwrap();
    let paths = conn.paths();
    assert!(paths.iter().all(|p| p.is_ip()), "{paths:?}");
    ea.close().await;
    eb.close().await;
}

// [spec:ars:req:mesh.membership/test]
#[tokio::test]
async fn only_listed_endpoints_connect_either_way() {
    let (a, b, stranger) = (
        SecretKey::generate(),
        SecretKey::generate(),
        SecretKey::generate(),
    );
    let (a_id, b_id, s_id) = (a.public(), b.public(), stranger.public());
    let ea = bind(options(a, vec![b_id])).await.unwrap();
    let eb = bind(options(b, vec![a_id])).await.unwrap();
    // The stranger lists A, but A does not list it.
    let es = bind(options(stranger, vec![a_id])).await.unwrap();
    let at = |e: &Endpoint, id| EndpointAddr::new(id).with_ip_addr(e.bound_sockets()[0]);

    let mut accepted = accept_all(&ea);
    let refused = match es.connect(at(&ea, a_id), ALPN).await {
        Err(_) => true,
        Ok(conn) => {
            let why = conn.closed().await;
            format!("{why:?}").contains("not a member")
        }
    };
    assert!(refused, "A refuses an endpoint it does not list");
    let from_b = eb.connect(at(&ea, a_id), ALPN).await.unwrap();
    assert_eq!(from_b.remote_id(), a_id);
    let mut admitted = vec![];
    while let Ok(Some(outcome)) =
        tokio::time::timeout(Duration::from_millis(500), accepted.recv()).await
    {
        admitted.extend(outcome);
    }
    assert_eq!(admitted, [b_id], "A hands over only B's connection");

    // A dials no one it does not list, even at a known address.
    assert!(ea.connect(at(&es, s_id), ALPN).await.is_err());
    let members = Membership::new(vec![b_id]);
    assert!(members.admits(&b_id) && !members.admits(&s_id));
    for e in [ea, eb, es] {
        e.close().await;
    }
}

// [spec:ars:req:mesh.relays+2/test]
#[test]
fn relay_connections_are_logged_as_they_change() {
    let url = "https://relay.test/".to_string();
    let refused = RelayState::Failed("invalid peer certificate: UnknownIssuer".into());
    let mut logged = BTreeMap::new();
    assert_eq!(
        relay_changes(&mut logged, [(url.clone(), refused.clone())]),
        [(
            true,
            "mesh: the relay https://relay.test/: invalid peer certificate: UnknownIssuer"
                .to_string()
        )],
        "a refused relay is named, with why"
    );
    assert!(
        relay_changes(&mut logged, [(url.clone(), refused)]).is_empty(),
        "each retry that fails alike is not logged again"
    );
    let lines = relay_changes(
        &mut logged,
        [(url.clone(), RelayState::Failed("timed out".into()))],
    );
    assert_eq!(
        lines,
        [(
            true,
            "mesh: the relay https://relay.test/: timed out".to_string()
        )]
    );
    let lines = relay_changes(&mut logged, [(url.clone(), RelayState::Connected)]);
    assert_eq!(
        lines,
        [(
            false,
            "mesh: connected to the relay https://relay.test/".to_string()
        )]
    );
    assert!(relay_changes(&mut logged, [(url, RelayState::Connected)]).is_empty());
}
