#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use base64::{Engine, engine::general_purpose::STANDARD};
use crabapple::protocol::{Action, Command as VmCommand, Event, EventKind, Launch, State, VERSION};
use objc2_virtualization::VZMacMachineIdentifier;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::{UnixDatagram, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Executor {
    process: Child,
    control: UnixStream,
    events: BufReader<UnixStream>,
    network: UnixDatagram,
    sequence: u64,
}

impl Executor {
    fn spawn(executable: &Path) -> Self {
        let (control, worker_control) = UnixStream::pair().unwrap();
        let (network, worker_network) = UnixDatagram::pair().unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(40)))
            .unwrap();
        network
            .set_read_timeout(Some(Duration::from_secs(90)))
            .unwrap();
        let control_fd = worker_control.as_raw_fd();
        let network_fd = worker_network.as_raw_fd();
        let mut command = Command::new(executable);
        // SAFETY: Identity queries do not change credentials; post-fork setup only calls fcntl.
        unsafe {
            command
                .args([
                    "--control-fd",
                    &control_fd.to_string(),
                    "--network-fd",
                    &network_fd.to_string(),
                    "--supervisor-uid",
                    &libc::getuid().to_string(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .env_clear();
            command.pre_exec(move || {
                for fd in [control_fd, network_fd] {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let process = command.spawn().unwrap();
        Self {
            process,
            events: BufReader::new(control.try_clone().unwrap()),
            control,
            network,
            sequence: 0,
        }
    }

    fn send(&mut self, value: &impl serde::Serialize) {
        serde_json::to_writer(&mut self.control, value).unwrap();
        self.control.write_all(b"\n").unwrap();
    }

    fn event(&mut self, boot: &str, state: State, kind: EventKind) -> Event {
        let mut line = String::new();
        self.events.read_line(&mut line).unwrap();
        let event: Event =
            serde_json::from_str(&line).unwrap_or_else(|_| panic!("expected event, got {line:?}"));
        self.sequence += 1;
        assert_eq!(event.version, VERSION);
        assert_eq!(event.boot_id, boot);
        assert_eq!(event.sequence, self.sequence);
        assert_eq!(event.state, state);
        assert_eq!(event.kind, kind);
        event
    }

    fn wait(&mut self, success: bool) {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                assert_eq!(status.success(), success, "{status}");
                return;
            }
            assert!(Instant::now() < deadline, "executor did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Executor {
    fn drop(&mut self) {
        if self.process.try_wait().ok().flatten().is_none() {
            let _ = self.process.kill();
        }
        let _ = self.process.wait();
    }
}

fn command(boot: &str, sequence: u64, action: Action) -> VmCommand {
    VmCommand {
        version: VERSION,
        boot_id: boot.into(),
        sequence,
        action,
    }
}

// [spec:ars:req:crabapple.executor.config/test/e2e]
// [spec:ars:req:crabapple.executor.control/test/e2e]
// [spec:ars:req:crabapple.executor.process/test/e2e]
#[test]
fn signed_executor_owns_one_real_macos_boot() {
    // SAFETY: Read-only identity queries; this test refuses privileged execution.
    unsafe {
        assert!(libc::getuid() > 0 && libc::getuid() == libc::geteuid());
    }
    let executable = PathBuf::from(
        std::env::var_os("CRABAPPLE_EXECUTABLE")
            .expect("set CRABAPPLE_EXECUTABLE to a signed Crabapple bundle executable"),
    );
    let source = PathBuf::from(
        std::env::var_os("CRABAPPLE_TEST_IMAGE")
            .expect("set CRABAPPLE_TEST_IMAGE to an idle prepared macOS image"),
    );
    assert!(
        Command::new(&executable)
            .arg("--help")
            .status()
            .unwrap()
            .success()
    );
    let home = std::env::var_os("HOME").unwrap();
    let container =
        PathBuf::from(home).join("Library/Containers/nu.necessary.arsonist.crabapple/Data");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = container.join(format!("executor-test-{}-{nonce}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let originals: Vec<_> = ["disk.img", "nvram.bin"]
        .into_iter()
        .map(|name| {
            let original = fs::metadata(source.join(name)).unwrap();
            assert!(
                Command::new("/bin/cp")
                    .arg("-c")
                    .arg(source.join(name))
                    .arg(directory.join(name))
                    .status()
                    .unwrap()
                    .success()
            );
            fs::set_permissions(directory.join(name), fs::Permissions::from_mode(0o600)).unwrap();
            (
                name,
                original.ino(),
                original.len(),
                original.mtime(),
                original.mtime_nsec(),
                original.ctime(),
                original.ctime_nsec(),
            )
        })
        .collect();
    let metadata: serde_json::Value =
        serde_json::from_slice(&fs::read(source.join("config.json")).unwrap()).unwrap();
    // SAFETY: This immutable platform value is created and serialized on the same thread.
    let identity = unsafe { VZMacMachineIdentifier::new().dataRepresentation().to_vec() };
    let launch = Launch {
        version: VERSION,
        boot_id: format!("test-{nonce}"),
        directory: directory.clone(),
        cpu_count: 4,
        memory_mib: 8192,
        hardware_model: metadata["hardwareModel"].as_str().unwrap().into(),
        machine_identifier: STANDARD.encode(identity),
        mac_address: "02:43:52:41:42:01".into(),
        cache: false,
    };
    let boot = &launch.boot_id;

    let mut vm = Executor::spawn(&executable);
    vm.send(&launch);
    vm.event(boot, State::Configured, EventKind::VmState);
    vm.send(&command("another-boot", 1, Action::Start));
    vm.event(boot, State::Configured, EventKind::CommandRejected);
    vm.send(&command(boot, 1, Action::Start));
    vm.event(boot, State::Starting, EventKind::VmState);
    vm.event(boot, State::Running, EventKind::VmState);
    vm.send(&command(boot, 1, Action::Stop));
    vm.event(boot, State::Running, EventKind::CommandRejected);
    vm.send(&command(boot, 2, Action::Start));
    vm.event(boot, State::Running, EventKind::CommandRejected);
    vm.send(&command(boot, 3, Action::Status));
    vm.event(boot, State::Running, EventKind::VmState);
    let mut packet = [0; 65536];
    let guest_wait = Instant::now();
    let length = vm
        .network
        .recv(&mut packet)
        .expect("the real macOS guest must transmit through its assigned endpoint");
    assert!(length >= 14);
    assert_eq!(&packet[6..12], &[2, 0x43, 0x52, 0x41, 0x42, 1]);
    eprintln!(
        "received guest Ethernet frame after {:?}",
        guest_wait.elapsed()
    );
    vm.send(&command(boot, 4, Action::Stop));
    vm.event(boot, State::Stopping, EventKind::VmState);
    vm.event(boot, State::Stopped, EventKind::VmState);
    vm.wait(true);
    drop(vm);

    let mut stopped = Executor::spawn(&executable);
    stopped.send(&launch);
    stopped.event(boot, State::Configured, EventKind::VmState);
    stopped.send(&command(boot, 1, Action::Stop));
    stopped.event(boot, State::Stopped, EventKind::VmState);
    stopped.wait(true);
    drop(stopped);

    let mut disconnected = Executor::spawn(&executable);
    disconnected.send(&launch);
    disconnected.event(boot, State::Configured, EventKind::VmState);
    disconnected.send(&command(boot, 1, Action::Start));
    disconnected.event(boot, State::Starting, EventKind::VmState);
    disconnected.event(boot, State::Running, EventKind::VmState);
    disconnected
        .control
        .shutdown(std::net::Shutdown::Both)
        .unwrap();
    disconnected.wait(false);
    drop(disconnected);

    fs::rename(directory.join("disk.img"), directory.join("disk.saved")).unwrap();
    std::os::unix::fs::symlink(source.join("disk.img"), directory.join("disk.img")).unwrap();
    let mut invalid = Executor::spawn(&executable);
    invalid.send(&launch);
    let failure = invalid.event(boot, State::Failed, EventKind::VmState);
    assert!(failure.message.unwrap().contains("disk.img must be"));
    invalid.wait(false);
    drop(invalid);
    fs::remove_file(directory.join("disk.img")).unwrap();
    fs::rename(directory.join("disk.saved"), directory.join("disk.img")).unwrap();

    for (name, ino, size, mtime, mtime_ns, ctime, ctime_ns) in originals {
        let current = fs::metadata(source.join(name)).unwrap();
        assert_eq!(
            (
                current.ino(),
                current.len(),
                current.mtime(),
                current.mtime_nsec(),
                current.ctime(),
                current.ctime_nsec()
            ),
            (ino, size, mtime, mtime_ns, ctime, ctime_ns)
        );
    }
    fs::remove_dir_all(directory).unwrap();
}
