use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::{fs::MetadataExt, net::UnixStream},
    time::Duration,
};

use super::*;
use crate::apple::session::protocol::GuestMessage;

struct Fixture {
    bootstrap: Bootstrap,
    host: BufReader<TcpStream>,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = nix::unistd::mkdtemp("/tmp/arsonist-signing-XXXXXX").unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let bootstrap =
            Bootstrap::accept(listener.accept().unwrap().0, Ipv4Addr::LOCALHOST, &root).unwrap();
        let mut fixture = Self {
            bootstrap,
            host: BufReader::new(stream),
            root,
        };
        assert!(matches!(fixture.event(), GuestEvent::Hello {}));
        fixture.bootstrap.phase = Phase::Agent;
        fixture.bootstrap.boot = Some("current".into());
        fixture
    }
    fn event(&mut self) -> GuestEvent {
        let mut line = String::new();
        self.host.read_line(&mut line).unwrap();
        serde_json::from_str::<GuestMessage>(&line).unwrap().event
    }
    fn connect(&self, signing: &Signing) -> UnixStream {
        let socket = UnixStream::connect(signing.path()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn replies_and_closes_cannot_reach_replacement_connections() {
    let mut fixture = Fixture::new();
    let mut signing = Signing::new(&fixture.root).unwrap();
    assert_eq!(fs::metadata(signing.path()).unwrap().mode() & 0o777, 0o600);
    let mut first = fixture.connect(&signing);
    first.write_all(&[0, 0, 0, 1, 11]).unwrap();
    signing.poll(&mut fixture.bootstrap).unwrap();
    assert!(matches!(
        fixture.event(),
        GuestEvent::SigningOpen { channel: 1 }
    ));
    assert!(
        matches!(fixture.event(), GuestEvent::SigningRequest { channel: 1, data } if decode(&data).unwrap() == [11])
    );
    let mut sibling = fixture.connect(&signing);
    signing.poll(&mut fixture.bootstrap).unwrap();
    assert!(matches!(
        fixture.event(),
        GuestEvent::SigningOpen { channel: 2 }
    ));
    signing.reply(1, &STANDARD.encode([5])).unwrap();
    signing.poll(&mut fixture.bootstrap).unwrap();
    let mut response = [0; 5];
    first.read_exact(&mut response).unwrap();
    assert_eq!(response, [0, 0, 0, 1, 5]);
    assert!(signing.reply(2, &STANDARD.encode([5])).is_err());
    assert!(signing.reply(3, &STANDARD.encode([5])).is_err());
    signing.close(1).unwrap();
    assert_eq!(first.read(&mut [0]).unwrap(), 0);
    let mut replacement = fixture.connect(&signing);
    signing.poll(&mut fixture.bootstrap).unwrap();
    assert!(matches!(
        fixture.event(),
        GuestEvent::SigningOpen { channel: 3 }
    ));
    signing.reply(1, &STANDARD.encode([5])).unwrap();
    signing.close(1).unwrap();
    assert!(signing.channels.contains_key(&3));
    assert!(signing.channels.contains_key(&2));
    drop(signing);
    assert_eq!(sibling.read(&mut [0]).unwrap(), 0);
    assert_eq!(replacement.read(&mut [0]).unwrap(), 0);
    assert!(!fixture.root.join("ssh-agent.sock").exists());
}

#[test]
fn invalid_clients_close_without_breaking_the_bootstrap() {
    let mut fixture = Fixture::new();
    let mut signing = Signing::new(&fixture.root).unwrap();
    fixture.bootstrap.phase = Phase::Inputs;
    assert!(signing.poll(&mut fixture.bootstrap).is_err());
    fixture.bootstrap.phase = Phase::Agent;
    for (index, length) in [0_u32, u32::MAX].into_iter().enumerate() {
        let channel = index as u64 + 1;
        let mut client = fixture.connect(&signing);
        client.write_all(&length.to_be_bytes()).unwrap();
        signing.poll(&mut fixture.bootstrap).unwrap();
        assert!(
            matches!(fixture.event(), GuestEvent::SigningOpen { channel: id } if id == channel)
        );
        assert!(
            matches!(fixture.event(), GuestEvent::SigningClose { channel: id } if id == channel)
        );
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
    }
    assert!(signing.channels.is_empty());
    let client = fixture.connect(&signing);
    signing.poll(&mut fixture.bootstrap).unwrap();
    assert!(matches!(
        fixture.event(),
        GuestEvent::SigningOpen { channel: 3 }
    ));
    drop(client);
    signing.poll(&mut fixture.bootstrap).unwrap();
    assert!(matches!(
        fixture.event(),
        GuestEvent::SigningClose { channel: 3 }
    ));
}
