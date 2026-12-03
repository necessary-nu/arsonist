use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader},
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
};

use super::*;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self(nix::unistd::mkdtemp(&std::env::temp_dir().join("arsonist-bootstrap-XXXXXX")).unwrap())
    }
    fn state(&self) -> PathBuf {
        self.0.join("state")
    }
    fn connect(&self) -> (Bootstrap, BufReader<TcpStream>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let bootstrap = Bootstrap::accept(
            listener.accept().unwrap().0,
            Ipv4Addr::LOCALHOST,
            &self.state(),
        )
        .unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        (bootstrap, BufReader::new(server))
    }
}

// [spec:ars:req:crabapple.guest.protocol/test]
#[test]
fn unexpected_peer_cannot_consume_boot_state() {
    let fixture = Fixture::new();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    assert!(
        Bootstrap::accept(
            listener.accept().unwrap().0,
            Ipv4Addr::new(127, 0, 0, 2),
            &fixture.state()
        )
        .is_err()
    );
    assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    assert!(!fixture.state().exists());
}

#[test]
fn cache_configuration_requires_one_matching_inspection() {
    let fixture = Fixture::new();
    let (mut client, mut server) = fixture.connect();
    let uuid = "FE40B014-6269-4C9B-A700-5580CF0D55A2";
    event(&mut server);
    send(&mut server, "boot", 0, HostCommand::Challenge {});
    poll(&mut client).unwrap();
    event(&mut server);
    let mut configured = job();
    configured.cache = Some(super::super::session::protocol::Cache {
        volume_uuid: uuid.into(),
        paths: vec!["/cache".into()],
    });
    send(
        &mut server,
        "boot",
        1,
        HostCommand::Configure { job: configured },
    );
    assert!(poll(&mut client).is_err());
    send(
        &mut server,
        "boot",
        1,
        HostCommand::InspectCache {
            volume_uuid: "disk2s1".into(),
        },
    );
    assert!(poll(&mut client).is_err());
    send(
        &mut server,
        "boot",
        1,
        HostCommand::InspectCache {
            volume_uuid: uuid.into(),
        },
    );
    assert!(
        matches!(poll(&mut client).unwrap(), Some(Request::InspectCache(value)) if value == uuid)
    );
    send(
        &mut server,
        "boot",
        2,
        HostCommand::Configure { job: job() },
    );
    assert!(poll(&mut client).is_err());
    client
        .cache_status(CacheStatus::Ready {
            used: 1,
            total: 100,
        })
        .unwrap();
    assert!(
        matches!(event(&mut server).event, GuestEvent::CacheStatus { volume_uuid, .. } if volume_uuid == uuid)
    );
    assert!(
        client
            .cache_status(CacheStatus::Ready {
                used: 1,
                total: 100
            })
            .is_err()
    );
    send(
        &mut server,
        "boot",
        2,
        HostCommand::InspectCache {
            volume_uuid: uuid.into(),
        },
    );
    assert!(poll(&mut client).is_err());
    let mut configured = job();
    configured.cache = Some(super::super::session::protocol::Cache {
        volume_uuid: "00000000-0000-0000-0000-000000000000".into(),
        paths: vec!["/cache".into()],
    });
    send(
        &mut server,
        "boot",
        2,
        HostCommand::Configure { job: configured },
    );
    assert!(poll(&mut client).is_err());
    let mut configured = job();
    configured.cache = Some(super::super::session::protocol::Cache {
        volume_uuid: uuid.into(),
        paths: vec!["/cache".into()],
    });
    send(
        &mut server,
        "boot",
        2,
        HostCommand::Configure { job: configured },
    );
    assert!(matches!(
        poll(&mut client).unwrap(),
        Some(Request::Configure(_))
    ));
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn send(server: &mut BufReader<TcpStream>, boot: &str, sequence: u64, command: HostCommand) {
    let message = HostMessage {
        version: VERSION,
        boot_id: boot.into(),
        sequence,
        command,
    };
    serde_json::to_writer(server.get_mut(), &message).unwrap();
    server.get_mut().write_all(b"\n").unwrap();
}
fn event(server: &mut BufReader<TcpStream>) -> GuestMessage {
    let mut line = String::new();
    server.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}
fn poll(client: &mut Bootstrap) -> Result<Option<Request>> {
    let sequence = client.host_sequence;
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        let request = client.poll()?;
        if client.host_sequence != sequence {
            return Ok(request);
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "host frame was not consumed"
        );
    }
}
fn job() -> Box<Job> {
    Box::new(Job {
        hostname: "host-mac-1".into(),
        slot: "mac-1".into(),
        host: "host".into(),
        image: "image@sha256:test".into(),
        arsonist: "test".into(),
        env: BTreeMap::from([("BUILDKITE_AGENT_TOKEN".into(), "synthetic-token".into())]),
        agent: vec!["buildkite-agent".into(), "start".into()],
        inputs: None,
        cache: None,
        signing: false,
    })
}

#[test]
fn readiness_completion_and_drain_are_distinct() {
    let fixture = Fixture::new();
    let (mut client, mut server) = fixture.connect();
    let hello = event(&mut server);
    assert!(matches!(hello.event, GuestEvent::Hello {}) && hello.boot_id.is_none());
    assert_eq!(hello.sequence, 0);
    send(&mut server, "boot-1", 0, HostCommand::Challenge {});
    assert!(poll(&mut client).unwrap().is_none());
    let bound = event(&mut server);
    assert!(matches!(bound.event, GuestEvent::BootstrapReady {}));
    assert_eq!(bound.boot_id.as_deref(), Some("boot-1"));
    assert_eq!(bound.sequence, 1);
    assert!(client.agent_ready().is_err());
    send(
        &mut server,
        "boot-1",
        1,
        HostCommand::Configure { job: job() },
    );
    assert!(matches!(
        poll(&mut client).unwrap(),
        Some(Request::Configure(_))
    ));
    assert!(client.completed(true).is_err());
    client.agent_ready().unwrap();
    assert!(client.agent_ready().is_err());
    let ready = event(&mut server);
    assert!(matches!(ready.event, GuestEvent::AgentReady {}));
    assert_eq!(ready.sequence, 2);
    send(&mut server, "boot-1", 2, HostCommand::Drain {});
    assert!(matches!(poll(&mut client).unwrap(), Some(Request::Drain)));
    send(&mut server, "boot-1", 3, HostCommand::Drain {});
    assert!(poll(&mut client).unwrap().is_none());
    client.completed(false).unwrap();
    let completed = event(&mut server);
    assert!(matches!(
        completed.event,
        GuestEvent::Completed { success: false }
    ));
    assert_eq!(completed.sequence, 3);
    assert!(poll(&mut client).is_err());
}

#[test]
fn restart_cannot_consume_the_private_boot_twice() {
    let fixture = Fixture::new();
    let (mut first, mut server) = fixture.connect();
    event(&mut server);
    send(&mut server, "first", 0, HostCommand::Challenge {});
    poll(&mut first).unwrap();
    event(&mut server);
    drop((first, server));
    let path = fixture.state().join("consumed.json");
    let original = fs::read(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    for boot in ["first", "replacement"] {
        let (mut client, mut server) = fixture.connect();
        event(&mut server);
        send(&mut server, boot, 0, HostCommand::Challenge {});
        assert!(poll(&mut client).is_err());
        client.failed("boot already consumed".into()).unwrap();
        assert!(matches!(
            event(&mut server).event,
            GuestEvent::Failed { .. }
        ));
        assert_eq!(fs::read(&path).unwrap(), original);
    }
}

// [spec:ars:req:crabapple.guest.protocol/test]
#[test]
fn malformed_stale_and_replayed_commands_are_rejected() {
    let fixture = Fixture::new();
    for (version, sequence, boot) in [(2, 0, "boot"), (1, 1, "boot"), (1, 0, "../escape")] {
        let (mut client, mut server) = fixture.connect();
        event(&mut server);
        writeln!(server.get_mut(), "{{\"version\":{version},\"sequence\":{sequence},\"boot_id\":\"{boot}\",\"command\":{{\"type\":\"challenge\"}}}}").unwrap();
        assert!(poll(&mut client).is_err());
        assert!(!fixture.state().exists());
    }
    let (mut client, mut server) = fixture.connect();
    event(&mut server);
    send(
        &mut server,
        "boot",
        0,
        HostCommand::Configure { job: job() },
    );
    assert!(poll(&mut client).is_err());
    assert!(!fixture.state().exists());
    send(&mut server, "boot", 0, HostCommand::Challenge {});
    poll(&mut client).unwrap();
    event(&mut server);
    send(
        &mut server,
        "copied-boot",
        1,
        HostCommand::Configure { job: job() },
    );
    assert!(poll(&mut client).is_err());
    send(
        &mut server,
        "boot",
        1,
        HostCommand::Configure { job: job() },
    );
    assert!(matches!(
        poll(&mut client).unwrap(),
        Some(Request::Configure(_))
    ));
    send(&mut server, "boot", 1, HostCommand::Drain {});
    assert!(poll(&mut client).is_err());
    send(
        &mut server,
        "boot",
        2,
        HostCommand::Configure { job: job() },
    );
    assert!(poll(&mut client).is_err());
}

#[test]
fn framing_handles_fragments_and_bounds_unterminated_input() {
    let fixture = Fixture::new();
    let (mut client, mut server) = fixture.connect();
    event(&mut server);
    server.get_mut().write_all(b"{\"version\":1,").unwrap();
    assert!(client.poll().unwrap().is_none());
    server
        .get_mut()
        .write_all(b"\"boot_id\":\"boot\",\"sequence\":0,\"command\":{\"type\":\"challenge\"}}\n")
        .unwrap();
    send(
        &mut server,
        "boot",
        1,
        HostCommand::Configure { job: job() },
    );
    poll(&mut client).unwrap();
    event(&mut server);
    assert!(matches!(
        poll(&mut client).unwrap(),
        Some(Request::Configure(_))
    ));
    server
        .get_mut()
        .write_all(&vec![b' '; MAX_FRAME + 1])
        .unwrap();
    assert!(poll(&mut client).is_err());
    assert_eq!(client.input.len(), MAX_FRAME + 1);
}

#[test]
fn state_rejects_redirects_shared_modes_and_racing_launches() {
    let fixture = Fixture::new();
    symlink(&fixture.0, fixture.state()).unwrap();
    assert!(state::consume(&fixture.state(), "boot").is_err());
    fs::remove_file(fixture.state()).unwrap();
    fs::create_dir(fixture.state()).unwrap();
    fs::set_permissions(fixture.state(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(state::consume(&fixture.state(), "boot").is_err());
    fs::set_permissions(fixture.state(), fs::Permissions::from_mode(0o700)).unwrap();
    let winners = std::thread::scope(|scope| {
        let attempts: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| state::consume(&fixture.state(), "boot").is_ok()))
            .collect();
        attempts
            .into_iter()
            .map(|t| usize::from(t.join().unwrap()))
            .sum::<usize>()
    });
    assert_eq!(winners, 1);
}
