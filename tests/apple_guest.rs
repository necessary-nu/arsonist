#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    net::{Ipv4Addr, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use arsonist::apple::session::protocol::{
    GuestEvent, GuestMessage, HostCommand, HostMessage, INPUT_CHUNK, Inputs, Job, VERSION,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};

#[cfg(feature = "macos-vm-tests")]
mod buildkite_fixture;

static GUEST_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Process(Child);
impl Process {
    fn finish(&mut self, success: bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert_eq!(status.success(), success, "{status}");
                return;
            }
            assert!(Instant::now() < deadline, "bootstrap did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            let _ = kill(Pid::from_raw(self.0.id() as i32), Signal::SIGTERM);
            let deadline = Instant::now() + Duration::from_secs(2);
            while self.0.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if self.0.try_wait().unwrap().is_none() {
                let _ = self.0.kill();
            }
        }
        self.0.wait().unwrap();
    }
}

fn start(root: &Path) -> (Process, BufReader<TcpStream>) {
    let child = Command::new(env!("CARGO_BIN_EXE_arsonist"))
        .args([
            "macos-guest",
            "--address",
            "127.0.0.1",
            "--gateway",
            "127.0.0.1",
            "--state-dir",
        ])
        .arg(root.join("state"))
        .env("ARSONIST_TEST_HOST_SECRET", "must-not-reach-agent")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let mut process = Process(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, 27222)) {
            Ok(socket) => {
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                return (process, BufReader::new(socket));
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
            Err(error) => panic!("{error}"),
        }
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "bootstrap exited before connecting"
        );
        assert!(Instant::now() < deadline, "bootstrap did not connect");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn send(socket: &mut BufReader<TcpStream>, sequence: u64, command: HostCommand) {
    let mut bytes = serde_json::to_vec(&HostMessage {
        version: VERSION,
        boot_id: "boot-1".into(),
        sequence,
        command,
    })
    .unwrap();
    bytes.push(b'\n');
    socket.get_mut().write_all(&bytes).unwrap();
}
fn event(socket: &mut BufReader<TcpStream>, sequence: u64) -> GuestEvent {
    let mut line = String::new();
    socket.read_line(&mut line).unwrap();
    let message: GuestMessage = serde_json::from_str(&line).unwrap();
    assert_eq!(message.version, VERSION);
    assert_eq!(message.sequence, sequence);
    assert_eq!(
        message.boot_id.as_deref(),
        (sequence != 0).then_some("boot-1")
    );
    message.event
}
fn job(root: &Path, mode: &str) -> Job {
    Job {
        hostname: "test-mac-1".into(),
        slot: "mac-1".into(),
        host: "test".into(),
        image: "synthetic".into(),
        arsonist: "test".into(),
        inputs: None,
        cache: None,
        signing: false,
        env: BTreeMap::from([
            ("PATH".into(), format!("{}:/usr/bin:/bin", root.display())),
            ("HOME".into(), root.to_str().unwrap().into()),
            ("FIXTURE_ROOT".into(), root.to_str().unwrap().into()),
            ("FIXTURE_MODE".into(), mode.into()),
            ("BUILDKITE_AGENT_TOKEN".into(), "synthetic-ci-token".into()),
        ]),
        agent: [
            "buildkite-agent",
            "start",
            "--config=/dev/null",
            "--spawn=1",
            "--disconnect-after-job",
            "--reflect-exit-status",
        ]
        .map(String::from)
        .into(),
    }
}
fn fixture() -> PathBuf {
    let root = nix::unistd::mkdtemp("/tmp/arsonist-guest-test-XXXXXX").unwrap();
    let executable = root.join("buildkite-agent");
    fs::write(
        &executable,
        r#"#!/bin/sh
set -eu
test "${ARSONIST_TEST_HOST_SECRET-unset}" = unset
test "$BUILDKITE_AGENT_TOKEN" = synthetic-ci-token
printf '%s\n' "$$" > "$FIXTURE_ROOT/pid"
printf '%s\n' "$@" > "$FIXTURE_ROOT/args"
test "$FIXTURE_MODE" != early || exit 7
if [ "$FIXTURE_MODE" = inputs ]; then
    test "$(/usr/bin/wc -c < "$FIXTURE_ROOT/input/payload")" -eq 100000
    test -x "$FIXTURE_ROOT/input/run"
    test "$("$FIXTURE_ROOT/input/run")" = input-ready
fi
trap 'printf "drain\n" >> "$FIXTURE_ROOT/drains"; exit 0' TERM
hooks=''
while [ "$#" -gt 0 ]; do
    if [ "$1" = --additional-hooks-paths ]; then shift; hooks=$1; fi
    shift
done
export BUILDKITE_AGENT_IDS=synthetic-agent
if [ "$FIXTURE_MODE" = multiple ]; then export BUILDKITE_AGENT_IDS=one,two; fi
"$hooks/agent-startup"
test "$FIXTURE_MODE" != complete || exit 0
test "$FIXTURE_MODE" != failed || exit 9
while :; do /bin/sleep 0.05; done
"#,
    )
    .unwrap();
    fs::set_permissions(executable, fs::Permissions::from_mode(0o700)).unwrap();
    root
}

#[test]
fn guest_cli_controls_one_agent_and_refuses_restart() {
    let _serial = GUEST_TEST.lock().unwrap();
    assert!(!nix::unistd::getuid().is_root());
    for mode in [
        "drain",
        "signal",
        "complete",
        "failed",
        "early",
        "multiple",
        "lost",
        "override",
        "inputs",
        "input-truncated",
        "input-drain",
        "input-lost",
    ] {
        let root = fixture();
        let (mut child, mut socket) = start(&root);
        assert!(matches!(event(&mut socket, 0), GuestEvent::Hello {}));
        send(&mut socket, 0, HostCommand::Challenge {});
        assert!(matches!(
            event(&mut socket, 1),
            GuestEvent::BootstrapReady {}
        ));
        assert!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, 27222)).is_err(),
            "bootstrap kept its listener open after binding the host"
        );
        let mut configuration = job(&root, mode);
        let mut archive = vec![];
        if mode.starts_with("input") {
            let mut cpio = arsonist::initramfs::Cpio::new(vec![]);
            cpio.dir("0", 0o700).unwrap();
            cpio.file("0/payload", 0o600, &vec![b'x'; 100000]).unwrap();
            cpio.file("0/run", 0o700, b"#!/bin/sh\nprintf 'input-ready\\n'\n")
                .unwrap();
            archive = cpio.finish().unwrap();
            configuration.inputs = Some(Inputs {
                paths: vec![root.join("input").to_str().unwrap().into()],
                size: archive.len() as u64,
            });
        }
        if mode == "override" {
            configuration.agent.insert(2, "--spawn=2".into());
        }
        send(
            &mut socket,
            1,
            HostCommand::Configure {
                job: Box::new(configuration),
            },
        );
        let mut host_sequence = 2;
        if !archive.is_empty() {
            for (index, chunk) in archive.chunks(INPUT_CHUNK).enumerate() {
                send(
                    &mut socket,
                    host_sequence,
                    HostCommand::InputChunk {
                        offset: (index * INPUT_CHUNK) as u64,
                        data: STANDARD.encode(chunk),
                    },
                );
                host_sequence += 1;
                if mode != "inputs" {
                    break;
                }
            }
            assert!(
                !root.join("pid").exists(),
                "agent started before input completion"
            );
            if mode != "input-lost" {
                send(
                    &mut socket,
                    host_sequence,
                    if mode == "input-drain" {
                        HostCommand::Drain {}
                    } else {
                        HostCommand::InputsDone {}
                    },
                );
                host_sequence += 1;
            }
        }
        if mode == "input-lost" {
            socket.get_mut().shutdown(std::net::Shutdown::Both).unwrap();
            child.finish(false);
        } else if [
            "early",
            "multiple",
            "override",
            "input-truncated",
            "input-drain",
        ]
        .contains(&mode)
        {
            assert!(matches!(event(&mut socket, 2), GuestEvent::Failed { .. }));
            child.finish(false);
        } else {
            assert!(matches!(event(&mut socket, 2), GuestEvent::AgentReady {}));
            if mode == "lost" {
                socket.get_mut().shutdown(std::net::Shutdown::Both).unwrap();
                child.finish(false);
            } else {
                if ["drain", "inputs"].contains(&mode) {
                    send(&mut socket, host_sequence, HostCommand::Drain {});
                    send(&mut socket, host_sequence + 1, HostCommand::Drain {});
                }
                if mode == "signal" {
                    kill(Pid::from_raw(child.0.id() as i32), Signal::SIGTERM).unwrap();
                }
                let GuestEvent::Completed { success } = event(&mut socket, 3) else {
                    panic!("expected completion after readiness");
                };
                assert_eq!(success, mode != "failed");
                child.finish(true);
            }
        }
        drop((socket, child));
        if mode == "override" || mode.starts_with("input-") {
            assert!(!root.join("pid").exists());
        } else {
            let pid = fs::read_to_string(root.join("pid"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert_eq!(
                kill(Pid::from_raw(pid), None),
                Err(nix::errno::Errno::ESRCH)
            );
            let arguments = fs::read_to_string(root.join("args")).unwrap();
            assert!(arguments.starts_with(
                "start\n--config=/dev/null\n--spawn=1\n--disconnect-after-job\n--reflect-exit-status\n--additional-hooks-paths\n"
            ));
        }
        if ["drain", "signal", "inputs"].contains(&mode) {
            assert_eq!(fs::read_to_string(root.join("drains")).unwrap(), "drain\n");
        }
        let (mut restarted, mut socket) = start(&root);
        assert!(matches!(event(&mut socket, 0), GuestEvent::Hello {}));
        send(&mut socket, 0, HostCommand::Challenge {});
        assert!(matches!(event(&mut socket, 1), GuestEvent::Failed { .. }));
        restarted.finish(false);
        drop((socket, restarted));
        fs::remove_dir_all(root).unwrap();
    }
}
