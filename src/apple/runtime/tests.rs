use std::{fs, path::PathBuf};

use super::*;
use crate::slot::supervisor::Boot as _;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self(nix::unistd::mkdtemp("/tmp/arsonist-boot-cleanup-XXXXXX").unwrap())
    }

    fn boot(&self) -> (Boot, UnixDatagram) {
        let config = Config::parse(
            r#"
backend = "crabapple"
[crabapple]
executable = "/Applications/Crabapple.app/Contents/MacOS/crabapple"
[pools.mac]
image = "test"
count = 1
memory = "8G"
tags = ["queue=test"]
"#,
            &self.0.join("config.toml"),
            4,
        )
        .unwrap();
        let image = images::Meta {
            image: "test@digest".into(),
            env: vec![],
            macos: None,
        };
        let settings = Settings::new(&config, &config.slots[0], &image, None).unwrap();
        let (link, worker) = Link::new(config.network.subnet.slot(0).unwrap()).unwrap();
        let peer = worker.try_clone().unwrap();
        peer.set_nonblocking(true).unwrap();
        (
            Boot {
                prepared: None,
                ownership: Ownership::reserve(&self.0, "mac-1").unwrap(),
                cache: None,
                link: Some(link),
                worker: Some(worker),
                settings,
                session: Session::new("current".into(), None),
                executable: "/does/not/exist".into(),
                executor: None,
                attempted: false,
                stopped: false,
                reaped: false,
                stopping: false,
                disposed: false,
                startup_timeout: Duration::from_secs(1),
                startup_deadline: None,
                stop_deadline: None,
            },
            peer,
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn terminal_paths_close_the_assigned_network_endpoint() {
    for mode in [
        "force",
        "poll",
        "ownership",
        "stopped",
        "start",
        "dispose",
        "drain",
    ] {
        let fixture = Fixture::new();
        let (mut boot, peer) = fixture.boot();
        assert_eq!(peer.send(b"before revocation").unwrap(), 17);
        match mode {
            "force" => boot.force().unwrap(),
            "drain" => boot.drain().unwrap(),
            "poll" => assert!(boot.poll().is_err()),
            "ownership" => {
                fs::write(fixture.0.join("slots/mac-1/active.json"), b"changed").unwrap();
                assert!(boot.poll().is_err());
            }
            "stopped" => {
                boot.stopped = true;
                assert_eq!(boot.poll().unwrap(), Some(false));
            }
            "start" => assert!(boot.start().is_err()),
            "dispose" => boot.dispose().unwrap(),
            _ => unreachable!(),
        }
        assert!(boot.link.is_none() && boot.worker.is_none(), "{mode}");
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            // Parallel tests may fork before their inherited CLOEXEC descriptors close.
            if let Err(error) = peer.send(b"after revocation") {
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ECONNREFUSED | libc::ENOTCONN | libc::ECONNRESET)
                ) {
                    break;
                }
                assert!(
                    error.kind() == std::io::ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::ENOBUFS),
                    "{mode}: {error}"
                );
            }
            assert!(
                Instant::now() < deadline,
                "{mode} retained its network endpoint"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        if mode == "dispose" {
            boot.dispose().unwrap();
        }
    }
}
