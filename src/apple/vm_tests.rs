//! Boots real macOS guests, as the current user. Needs a signed Crabapple
//! and a fixture image:
//!
//! ```sh
//! cargo build --workspace --bins --examples
//! sh crates/crabapple/package.sh target/debug/crabapple /private/tmp/Crabapple.app
//! cargo run --example macos_guest_fixture -- ~/.tart/vms/<vm> /private/tmp/arsonist-fixture admin
//! CRABAPPLE=/private/tmp/Crabapple.app/Contents/MacOS/crabapple \
//! ARSONIST_FIXTURE=/private/tmp/arsonist-fixture GUEST_HOME=/Users/admin \
//!     cargo test --features macos-vm-tests apple::vm_tests -- --test-threads 1 --nocapture
//! ```

use std::{net::TcpListener, os::unix::fs::symlink};

use super::*;
use crate::{
    images::{Meta, macos::Metadata},
    slot::supervisor::{Boot as _, Runtime as _},
};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name}; see this module's docs"))
}

/// A listener on the host's uplink address, which the guest must not reach.
fn denied() -> (TcpListener, String) {
    let route = crate::cmd::Cmd::new("/sbin/route")
        .args(["-n", "get", "default"])
        .run()
        .unwrap()
        .stdout;
    let interface = route
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface: "))
        .unwrap();
    let address = crate::cmd::Cmd::new("/usr/sbin/ipconfig")
        .args(["getifaddr", interface])
        .run()
        .unwrap()
        .stdout;
    let listener = TcpListener::bind((address.trim(), 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, format!("{} {port}", address.trim()))
}

/// The host's ssh agent, as far as the guest can tell: answers `ping` with
/// `pong`.
fn ssh_agent(dir: &Path) -> PathBuf {
    let socket = dir.join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let mut client = client.unwrap();
            let mut ping = [0; 4];
            client.read_exact(&mut ping).unwrap();
            assert_eq!(&ping, b"ping");
            client.write_all(b"pong").unwrap();
        }
    });
    socket
}

/// A config for one macOS slot run by this user, with the fixture image
/// published as its pool's.
fn setup(pool_env: &str) -> (Config, PathBuf) {
    let state = nix::unistd::mkdtemp("/private/tmp/arsonist-vm-XXXXXX").unwrap();
    let home = env("GUEST_HOME");
    let (listener, denied) = denied();
    std::mem::forget(listener);
    fs::write(state.join("token"), "fixture-token\n").unwrap();
    fs::write(state.join("input"), "from-the-host").unwrap();
    let config = Config::parse(
        &format!(
            r#"
backend = "crabapple"
state_dir = "{state}"
uid_base = {uid}
[crabapple]
executable = "{crabapple}"
[runner]
command = ["buildkite-agent", "start", "--disconnect-after-job", "--no-pty"]
env_files = {{ BUILDKITE_AGENT_TOKEN = "{state}/token" }}
[cache]
paths = ["{home}/cache"]
[[files]]
host = "{state}/input"
guest = "{home}/.arsonist-fixture/input/file"
[pools.macos]
image = "fixture"
count = 1
memory = "8G"
env = {{ PATH = "{home}/.arsonist-fixture:/usr/bin:/bin:/usr/sbin:/sbin", FIXTURE_CACHE = "{home}/cache", FIXTURE_DENIED = "{denied}", {pool_env} }}
"#,
            state = state.display(),
            uid = nix::unistd::getuid(),
            crabapple = env("CRABAPPLE"),
        ),
        &state.join("config.toml"),
        4,
    )
    .unwrap();
    let fixture = PathBuf::from(env("ARSONIST_FIXTURE"));
    let images = images::image_dir(&config, "fixture");
    let version = images.join("0".repeat(64));
    fs::create_dir_all(&version).unwrap();
    for name in ["disk.img", "nvram.bin"] {
        fs::copy(fixture.join(name), version.join(name)).unwrap();
        fs::set_permissions(version.join(name), fs::Permissions::from_mode(0o444)).unwrap();
    }
    let macos: Metadata =
        serde_json::from_slice(&fs::read(fixture.join("macos.json")).unwrap()).unwrap();
    let meta = Meta {
        image: "fixture@sha256:0".into(),
        macos: Some(macos),
        ..Default::default()
    };
    fs::write(
        version.join("image.json"),
        serde_json::to_vec(&meta).unwrap(),
    )
    .unwrap();
    symlink(version.file_name().unwrap(), images.join("current")).unwrap();
    (config, state)
}

/// Run one boot to its end, draining it once its agent runs if asked to.
/// Whether the boot succeeded, and the job's own result.
fn boot(runtime: &mut AppleRuntime, config: &Config, drain: bool) -> (bool, Option<bool>) {
    let mut boot = runtime.prepare(config, &config.slots[0]).unwrap().unwrap();
    // Stand in for the OpenBao agent, which needs OpenBao.
    let image = images::current_version(&images::image_dir(config, "fixture"))
        .unwrap()
        .unwrap();
    boot.outgoing = job(config, &config.slots[0], &image, "fixture", true).unwrap();
    boot.link.ssh_agent = Some(ssh_agent(&config.state_dir));
    boot.start().unwrap();
    let mut drained = false;
    let started = Instant::now();
    let success = loop {
        if let Some(success) = boot.poll().unwrap() {
            break success;
        }
        if drain && boot.started && !drained {
            boot.drain().unwrap();
            drained = true;
        }
        if !boot.started && started.elapsed() > Duration::from_secs(150) {
            break false;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    if !success {
        // Keep the stopped guest's disk, with the agent's log on it.
        boot.stop().unwrap();
        boot.child.as_mut().unwrap().wait().unwrap();
        let kept = Path::new("/private/tmp/arsonist-failed-disk.img");
        let _ = fs::remove_file(kept);
        fs::copy(boot.dir.join("disk.img"), kept).unwrap();
        eprintln!("kept the failed guest's disk at {}", kept.display());
    }
    boot.dispose().unwrap();
    assert!(!boot.dir.exists());
    (success, boot.exited)
}

// [spec:ars:req:crabapple.executor.process/test/e2e]
// [spec:ars:req:crabapple.images.clone/test/e2e]
// [spec:ars:req:crabapple.guest.protocol/test/e2e]
// [spec:ars:req:crabapple.guest.job+1/test/e2e]
// [spec:ars:req:crabapple.confinement.identity/test/e2e]
// [spec:ars:req:crabapple.isolation.network/test/e2e]
// [spec:ars:req:crabapple.isolation.freshness/test/e2e]
// [spec:ars:req:crabapple.isolation.signing/test/e2e]
// [spec:ars:req:crabapple.isolation.cache/test/e2e]
// [spec:ars:req:crabapple.lifecycle.dispose/test/e2e]
#[test]
fn a_guest_runs_jobs_keeping_its_cache() {
    let (config, state) = setup("FIXTURE_CACHE_EXPECT = \"1\", FIXTURE_SSH = \"1\"");
    reset_cache(&config, &config.slots[0]).unwrap();
    let mut runtime = AppleRuntime::default();
    assert_eq!(boot(&mut runtime, &config, false), (true, Some(true)));
    let (config, second) = setup("FIXTURE_CACHE_EXPECT = \"2\", FIXTURE_SSH = \"1\"");
    assert_eq!(boot(&mut runtime, &config, false), (true, Some(true)));
    for dir in [state, second] {
        fs::remove_dir_all(dir).unwrap();
    }
}

// [spec:ars:req:crabapple.lifecycle.drain/test/e2e]
#[test]
fn a_drained_guest_finishes_its_job_first() {
    let (config, state) = setup("FIXTURE_HOLD = \"1\"");
    reset_cache(&config, &config.slots[0]).unwrap();
    let mut runtime = AppleRuntime::default();
    assert_eq!(boot(&mut runtime, &config, true), (true, Some(true)));
    fs::remove_dir_all(state).unwrap();
}

// [spec:ars:req:crabapple.confinement.resources/test/e2e]
#[test]
fn crabapple_confines_env_fds_and_entitlements() {
    use std::os::fd::AsRawFd;

    let crabapple = env("CRABAPPLE");
    let entitlements = crate::cmd::Cmd::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", ":-", "--xml", &crabapple])
        .run()
        .unwrap()
        .stdout;
    assert!(entitlements.contains("<key>com.apple.security.app-sandbox</key><true/>"));
    assert!(entitlements.contains("<key>com.apple.security.virtualization</key><true/>"));
    assert_eq!(entitlements.matches("<key>").count(), 2);

    let (config, state) = setup("");
    reset_cache(&config, &config.slots[0]).unwrap();

    let unsandboxed = state.join("crabapple-unsandboxed");
    fs::copy(&crabapple, &unsandboxed).unwrap();
    fs::set_permissions(&unsandboxed, fs::Permissions::from_mode(0o755)).unwrap();
    crate::cmd::Cmd::new("/usr/bin/codesign")
        .args(["-s", "-", "--force"])
        .arg(&unsandboxed)
        .run()
        .unwrap();
    let refused = Command::new(&unsandboxed).arg("--init").output().unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("App Sandbox"));

    let outside = state.join("outside.json");
    fs::write(&outside, "{}").unwrap();
    let denied = Command::new(&crabapple).arg(&outside).output().unwrap();
    assert!(!denied.status.success());

    let mut runtime = AppleRuntime::default();
    let mut boot = runtime.prepare(&config, &config.slots[0]).unwrap().unwrap();
    let envs: Vec<_> = boot
        .command
        .get_envs()
        .map(|(k, v)| (k.to_string_lossy().into_owned(), v.is_some()))
        .collect();
    assert_eq!(envs, vec![("HOME".into(), true), ("USER".into(), true)]);

    let canary_path = state.join("leaked-canary");
    fs::write(&canary_path, "secret").unwrap();
    let leaked = fs::File::open(&canary_path).unwrap();
    // SAFETY: clear FD_CLOEXEC on our own file to simulate a leaked descriptor.
    assert_eq!(
        unsafe { libc::fcntl(leaked.as_raw_fd(), libc::F_SETFD, 0) },
        0
    );

    boot.start().unwrap();
    let pid = boot.child.as_ref().unwrap().id().to_string();
    let lsof = crate::cmd::Cmd::new("/usr/sbin/lsof")
        .args(["-nP", "-a", "-p", &pid])
        .run()
        .unwrap()
        .stdout;
    assert!(!lsof.contains("leaked-canary"));
    assert!(!lsof.contains("IPv4") && !lsof.contains("IPv6"));
    drop(leaked);

    let started = Instant::now();
    let success = loop {
        if let Some(success) = boot.poll().unwrap() {
            break success;
        }
        assert!(boot.started || started.elapsed() < Duration::from_secs(150));
        std::thread::sleep(Duration::from_millis(5));
    };
    boot.dispose().unwrap();
    assert!(success);
    assert_eq!(boot.exited, Some(true));
    assert!(!boot.dir.exists());
    fs::remove_dir_all(state).unwrap();
}

// [spec:ars:req:crabapple.lifecycle.recovery/test/e2e]
#[test]
fn a_failed_boot_recovers_cleanly() {
    let (config, state) = setup("");
    reset_cache(&config, &config.slots[0]).unwrap();
    let mut runtime = AppleRuntime::default();

    let user = SlotUser::for_uid(config.slot_uid(&config.slots[0]), &config.slots[0].name).unwrap();
    let stale_dir = user
        .container(&config.crabapple.executable)
        .unwrap()
        .join("boot");
    fs::create_dir_all(&stale_dir).unwrap();
    let stale = stale_dir.join("stale-from-crash");
    fs::write(&stale, "leftover").unwrap();

    let mut timed_out = runtime.prepare(&config, &config.slots[0]).unwrap().unwrap();
    assert!(!stale.exists());
    timed_out.deadline = Instant::now() + Duration::from_secs(2);
    timed_out.start().unwrap();
    let result = loop {
        if let Some(ok) = timed_out.poll().unwrap() {
            break ok;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(!result);
    assert!(timed_out.failed);
    assert!(timed_out.stopped.is_some());
    timed_out.dispose().unwrap();
    assert!(!timed_out.dir.exists());

    let mut crashed = runtime.prepare(&config, &config.slots[0]).unwrap().unwrap();
    crashed.start().unwrap();
    crashed.child.as_mut().unwrap().kill().unwrap();
    let result = loop {
        if let Some(ok) = crashed.poll().unwrap() {
            break ok;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(!result);
    crashed.dispose().unwrap();
    assert!(!crashed.dir.exists());

    assert_eq!(boot(&mut runtime, &config, false), (true, Some(true)));
    fs::remove_dir_all(state).unwrap();
}
