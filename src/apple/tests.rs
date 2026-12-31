use std::{io::BufRead, path::Path};

use super::*;

// [spec:ars:req:crabapple.guest.protocol/test]
// [spec:ars:req:crabapple.guest.job+1/test]
#[test]
fn the_job_line_is_followed_by_its_files() {
    let dir = nix::unistd::mkdtemp("/tmp/arsonist-job-XXXXXX").unwrap();
    fs::write(dir.join("token"), "secret-token\n").unwrap();
    fs::write(dir.join("known_hosts"), "github.com ssh-ed25519 AAAA\n").unwrap();
    fs::create_dir(dir.join("hooks")).unwrap();
    fs::write(dir.join("hooks/environment"), "#!/bin/sh\n").unwrap();
    let config = Config::parse(
        &format!(
            r#"
backend = "crabapple"
[runner]
command = ["buildkite-agent", "start", "--disconnect-after-job", "--no-pty"]
env_files = {{ BUILDKITE_AGENT_TOKEN = "{dir}/token" }}
[cache]
paths = ["/Users/admin/Library/Caches"]
[[files]]
host = "{dir}/known_hosts"
guest = "/Users/admin/.ssh/known_hosts"
[[files]]
host = "{dir}/hooks"
guest = "/opt/buildkite/hooks"
[pools.macos]
image = "macos-image"
count = 1
memory = "8G"
env = {{ BUILDKITE_AGENT_TAGS = "queue=macos" }}
"#,
            dir = dir.display()
        ),
        Path::new("/etc/arsonist/config.toml"),
        4,
    )
    .unwrap();
    let image = images::Version {
        dir: dir.clone(),
        meta: images::Meta {
            image: "macos-image@sha256:1".into(),
            env: vec![("LANG".into(), "en_US.UTF-8".into())],
            ..Default::default()
        },
    };
    let mut bytes = job(&config, &config.slots[0], &image, "host-macos-1", true).unwrap();
    bytes.extend(b"\"drain\"\n");

    let mut reader = io::BufReader::new(&bytes[..]);
    let unpacked = dir.join("guest");
    let job = guest::receive(&mut reader, &unpacked).unwrap();
    assert_eq!(
        job.agent,
        [
            "buildkite-agent",
            "start",
            "--disconnect-after-job",
            "--no-pty"
        ]
    );
    assert_eq!(job.env[0], ("LANG".into(), "en_US.UTF-8".into()));
    assert!(
        job.env
            .contains(&("BUILDKITE_AGENT_TOKEN".into(), "secret-token".into()))
    );
    assert!(
        job.env
            .contains(&("ARSONIST_HOSTNAME".into(), "host-macos-1".into()))
    );
    assert_eq!(job.cache.unwrap().paths, ["/Users/admin/Library/Caches"]);
    assert!(job.ssh_agent);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(
        serde_json::from_str::<ToGuest>(&line).unwrap(),
        ToGuest::Drain
    );
    assert_eq!(
        fs::read_to_string(unpacked.join("Users/admin/.ssh/known_hosts")).unwrap(),
        "github.com ssh-ed25519 AAAA\n"
    );
    assert_eq!(
        fs::read_to_string(unpacked.join("opt/buildkite/hooks/environment")).unwrap(),
        "#!/bin/sh\n"
    );
    fs::remove_dir_all(dir).unwrap();
}

// [spec:ars:req:crabapple.confinement.resources/test]
#[test]
fn slot_command_clears_env_and_extra_fds() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let uid = nix::unistd::getuid().as_raw();
    let user = SlotUser {
        user: User::from_uid(Uid::from_raw(uid)).unwrap().unwrap(),
        root: false,
    };
    let null = fs::File::open("/dev/null").unwrap();
    // F_DUPFD leaves FD_CLOEXEC off, as on a leaked descriptor. From 100 up
    // it is none the shell opens itself, as it does 10 for a redirection.
    // SAFETY: fcntl only makes a copy of our own open file.
    let fd = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD, 100) };
    assert!(fd >= 100);
    // SAFETY: `fd` was just made and nothing else owns it.
    let leaked = unsafe { OwnedFd::from_raw_fd(fd) };

    let env_out = user.command(Path::new("/usr/bin/env")).output().unwrap();
    assert!(env_out.status.success());
    let mut vars: Vec<_> = String::from_utf8(env_out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    vars.sort();
    assert_eq!(
        vars,
        vec![
            format!("HOME={}", user.user.dir.display()),
            format!("USER={}", user.user.name),
        ]
    );

    let fd_check = user
        .command(Path::new("/bin/sh"))
        .args(["-c", &format!("exec <&{fd}")])
        .output()
        .unwrap();
    assert!(!fd_check.status.success());
    drop(leaked);
}

// [spec:ars:req:crabapple.lifecycle.recovery/test]
#[test]
fn guest_hangup_before_exit_fails_boot() {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let (link, worker) = link::Link::new(address, None, vec![], None).unwrap();
    let (host_control, guest_control) = UnixStream::pair().unwrap();
    host_control.set_nonblocking(true).unwrap();
    drop(guest_control);

    let mut boot = MacosBoot {
        slot: "macos-1".into(),
        dir: PathBuf::from("/nonexistent"),
        command: Command::new("/usr/bin/true"),
        link,
        worker: Some(worker),
        child: None,
        control: Some(host_control),
        outgoing: vec![],
        incoming: vec![],
        started: true,
        exited: None,
        exited_at: None,
        drained: false,
        stopped: None,
        failed: false,
        deadline: Instant::now() + STARTUP,
        ssh_agent: None,
        bridges: vec![],
        want_stdio: false,
        stdio_done: Arc::new(AtomicBool::new(false)),
        stdio_shutdown: None,
        stdio_thread: None,
        snapshot_key: None,
    };
    let error = boot.talk().unwrap_err();
    assert!(error.to_string().contains("hung up"));
}

// [spec:ars:req:sandbox.stdio+1/test]
// [spec:ars:req:sandbox.bridges+1/test]
#[test]
fn boot_dials_stdio_and_rejects_unknown_bridge() {
    let address = "172.30.0.0/16"
        .parse::<crate::net::Subnet>()
        .unwrap()
        .slot(0)
        .unwrap();
    let (link, worker) = link::Link::new(address, None, vec![], None).unwrap();
    let (host_control, mut guest_control) = UnixStream::pair().unwrap();
    host_control.set_nonblocking(true).unwrap();

    let mut boot = MacosBoot {
        slot: "macos-1".into(),
        dir: PathBuf::from("/nonexistent"),
        command: Command::new("/usr/bin/true"),
        link,
        worker: Some(worker),
        child: None,
        control: Some(host_control),
        outgoing: vec![],
        incoming: vec![],
        started: false,
        exited: None,
        exited_at: None,
        drained: false,
        stopped: None,
        failed: false,
        deadline: Instant::now() + STARTUP,
        ssh_agent: None,
        bridges: vec![],
        want_stdio: true,
        stdio_done: Arc::new(AtomicBool::new(false)),
        stdio_shutdown: None,
        stdio_thread: None,
        snapshot_key: None,
    };

    guest_control.write_all(b"\"started\"\n").unwrap();
    boot.talk().unwrap();
    assert!(boot.started);
    assert!(boot.stdio_thread.is_some());

    guest_control
        .write_all(b"{\"bridge\":{\"index\":0}}\n")
        .unwrap();
    let error = boot.talk().unwrap_err();
    assert!(error.to_string().contains("unknown bridge index 0"));
}
