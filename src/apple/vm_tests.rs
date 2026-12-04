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
[buildkite]
token_file = "{state}/token"
args = ["--no-pty"]
[cache]
paths = ["{home}/cache"]
[[files]]
host = "{state}/input"
guest = "{home}/.arsonist-fixture/input/file"
[pools.macos]
image = "fixture"
count = 1
memory = "8G"
tags = ["queue=macos"]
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
        env: vec![],
        macos: Some(macos),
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
// [spec:ars:req:crabapple.guest.job/test/e2e]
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
