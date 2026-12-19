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

use std::{
    net::TcpListener,
    os::unix::fs::symlink,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

use base64::{Engine, engine::general_purpose::STANDARD};

use super::*;
use crate::{
    images::{Meta, macos::Metadata},
    sandbox::{
        daemon::{Client, Limits, RunEvent, serve_until},
        io::{BridgeSpec, GuestEndpoint},
        network::NetworkMode,
        runtime::{InlineFile, RunIo, RunRequest, SandboxManager, StdinInput},
        trust::Access,
        volumes::VolumeMount,
    },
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
    let images = images::image_dir(&config, "fixture", crate::registry::Platform::MacosArm64);
    let version = images.join("0".repeat(64));
    fs::create_dir_all(&version).unwrap();
    for name in ["disk.img", "nvram.bin"] {
        fs::copy(fixture.join(name), version.join(name)).unwrap();
        fs::set_permissions(version.join(name), fs::Permissions::from_mode(0o444)).unwrap();
    }
    let macos: Metadata =
        serde_json::from_slice(&fs::read(fixture.join("macos.json")).unwrap()).unwrap();
    let meta = Meta {
        image: format!("docker.io/library/fixture@sha256:{}", "0".repeat(64)),
        reference: Some("docker.io/library/fixture:latest".into()),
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
    let Boot::Macos(mut boot) = runtime.prepare(config, &config.slots[0]).unwrap().unwrap() else {
        panic!("expected macOS boot")
    };
    // Stand in for the OpenBao agent, which needs OpenBao.
    let image = images::current_image(config, "fixture", crate::registry::Platform::MacosArm64)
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
// [spec:ars:req:crabapple.snapshot/test/e2e]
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
    let Boot::Macos(mut boot) = runtime.prepare(&config, &config.slots[0]).unwrap().unwrap() else {
        panic!("expected macOS boot")
    };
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

    let Boot::Macos(mut timed_out) = runtime.prepare(&config, &config.slots[0]).unwrap().unwrap()
    else {
        panic!("expected macOS boot")
    };
    assert!(!stale.exists());
    // Expire immediately so the test remains deterministic with fast warm snapshots.
    timed_out.deadline = Instant::now();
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

    let Boot::Macos(mut crashed) = runtime.prepare(&config, &config.slots[0]).unwrap().unwrap()
    else {
        panic!("expected macOS boot")
    };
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

fn setup_sandbox(mcp_port: u16) -> (Arc<Config>, PathBuf, String) {
    let state = nix::unistd::mkdtemp("/private/tmp/arsonist-sb-vm-XXXXXX").unwrap();
    let (listener, denied_addr) = denied();
    std::mem::forget(listener);
    let config = Config::parse(
        &format!(
            r#"
backend = "crabapple"
state_dir = "{state}"
uid_base = {uid}
[crabapple]
executable = "{crabapple}"
[runner]
command = ["/bin/true"]
[sandbox]
socket = "{state}/daemon.sock"
max_concurrent = 1
memory = "8G"
timeout_secs = 240
[sandbox.bridges.doop_mcp]
kind = "tcp"
port = {mcp_port}
[pools.macos]
image = "fixture"
count = 0
memory = "8G"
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
    let images = images::image_dir(&config, "fixture", crate::registry::Platform::MacosArm64);
    let version = images.join("0".repeat(64));
    fs::create_dir_all(&version).unwrap();
    for name in ["disk.img", "nvram.bin"] {
        fs::copy(fixture.join(name), version.join(name)).unwrap();
        fs::set_permissions(version.join(name), fs::Permissions::from_mode(0o444)).unwrap();
    }
    let macos: Metadata =
        serde_json::from_slice(&fs::read(fixture.join("macos.json")).unwrap()).unwrap();
    let meta = Meta {
        image: format!("docker.io/library/fixture@sha256:{}", "0".repeat(64)),
        reference: Some("docker.io/library/fixture:latest".into()),
        macos: Some(macos),
        ..Default::default()
    };
    fs::write(
        version.join("image.json"),
        serde_json::to_vec(&meta).unwrap(),
    )
    .unwrap();
    symlink(version.file_name().unwrap(), images.join("current")).unwrap();
    (Arc::new(config), state, denied_addr)
}

// [spec:ars:req:sandbox.run/test/e2e]
// [spec:ars:req:sandbox.stdio+1/test/e2e]
// [spec:ars:req:sandbox.volumes+1/test/e2e]
// [spec:ars:req:sandbox.bridges+1/test/e2e]
// [spec:ars:req:sandbox.network/test/e2e]
// [spec:ars:req:sandbox.daemon/test/e2e]
// [spec:ars:req:crabapple.snapshot/test/e2e]
#[test]
fn sandbox_daemon_verifies_stdio_volumes_bridges_and_network() {
    let mcp_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mcp_port = mcp_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in mcp_listener.incoming().flatten() {
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nmcp-ready",
            );
            let _ = stream.flush();
        }
    });

    let (config, state, denied_addr) = setup_sandbox(mcp_port);
    let home = env("GUEST_HOME");
    let sock = config.sandbox.as_ref().unwrap().socket.clone();
    let limits = Limits::from_config(config.sandbox.as_ref().unwrap());
    let access = Access::from_config(config.sandbox.as_ref().unwrap());
    let manager = Arc::new(SandboxManager::new(config.clone()).unwrap());
    let shutdown = Arc::new(AtomicBool::new(false));
    let sock_bg = sock.clone();
    let shutdown_bg = shutdown.clone();
    let server = thread::spawn(move || {
        serve_until(&sock_bg, manager, access, limits, shutdown_bg).unwrap();
    });
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(sock.exists());

    let client = Client::new(sock.clone()).served_by(nix::unistd::geteuid().as_raw());
    let profile_path = format!("{home}/tenant-profile");
    let (denied_ip, denied_port) = denied_addr.split_once(' ').unwrap();

    let (tx, rx) = mpsc::channel();
    tx.send(StdinInput::Data(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n".to_vec(),
    ))
    .unwrap();
    tx.send(StdinInput::Eof).unwrap();

    let stdout = Arc::new(Mutex::new(Vec::new()));
    let stderr = Arc::new(Mutex::new(Vec::new()));
    let out_c = stdout.clone();
    let err_c = stderr.clone();

    let script = format!(
        r#"set -eu
IFS= read -r line
printf 'ACP:%s\n' "$line"
printf 'INLINE:%s\n' "$(cat /tmp/acp-inline.json)"
vol_root=$(dirname "$(readlink '{profile_path}')")
test -f "$vol_root/.metadata_never_index"
printf 'RNG:%s\n' "$(/usr/bin/head -c 16 /dev/urandom | /usr/bin/xxd -p)"
printf 'secret-from-tenant-a' > '{profile_path}/token.txt'
bridge_out=$(/usr/bin/curl -sf --max-time 5 http://127.0.0.1:4400/acp/mcp/1)
printf 'BRIDGE:%s\n' "$bridge_out"
if /usr/bin/nc -z -G 2 1.1.1.1 80 2>/dev/null; then
  echo 'UNEXPECTED_EGRESS' >&2
  exit 91
fi
if /usr/bin/nc -z -G 2 {denied_ip} {denied_port} 2>/dev/null; then
  echo 'UNEXPECTED_HOST_ACCESS' >&2
  exit 92
fi
echo 'NET_NONE_OK'
echo 'stderr-marker' >&2
exit 7
"#
    );
    let req1 = RunRequest {
        command: Some(vec!["/bin/sh".into(), "-c".into(), script]),
        files: vec![InlineFile {
            guest_path: "/tmp/acp-inline.json".into(),
            content: Some("{\"mcp\":\"ok\"}".into()),
            content_base64: None,
            mode: 0o644,
        }],
        volumes: vec![VolumeMount {
            name: "tenant_a".into(),
            guest_path: profile_path.clone(),
            size_mib: 64,
        }],
        bridges: vec![BridgeSpec {
            name: "doop_mcp".into(),
            guest: GuestEndpoint::Tcp { port: 4400 },
        }],
        network: NetworkMode::None,
        timeout_secs: Some(180),
        ..RunRequest::new("fixture")
    };
    let (run_id, code) = client
        .run_framed(
            &req1,
            RunIo {
                stdin: Some(rx),
                on_stdout: Box::new(move |b| out_c.lock().unwrap().extend_from_slice(b)),
                on_stderr: Box::new(move |b| err_c.lock().unwrap().extend_from_slice(b)),
            },
        )
        .unwrap();
    assert!(run_id.starts_with("run-"));
    let out_text = String::from_utf8_lossy(&stdout.lock().unwrap()).into_owned();
    let err_text = String::from_utf8_lossy(&stderr.lock().unwrap()).into_owned();
    assert_eq!(code, 7, "stdout:\n{out_text}\nstderr:\n{err_text}");
    assert!(out_text.contains("ACP:{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"));
    assert!(out_text.contains("INLINE:{\"mcp\":\"ok\"}"));
    assert!(out_text.contains("BRIDGE:mcp-ready"));
    assert!(out_text.contains("NET_NONE_OK"));
    assert!(err_text.contains("stderr-marker"));
    let rng1 = out_text
        .lines()
        .find_map(|l| l.strip_prefix("RNG:"))
        .expect("guest printed RNG hex");
    assert_eq!(rng1.len(), 32);

    let req2 = RunRequest {
        command: Some(vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "printf '%s|%s' \"$(cat '{profile_path}/token.txt')\" \"$(/usr/bin/head -c 16 /dev/urandom | /usr/bin/xxd -p)\""
            ),
        ]),
        volumes: vec![VolumeMount {
            name: "tenant_a".into(),
            guest_path: profile_path.clone(),
            size_mib: 64,
        }],
        network: NetworkMode::None,
        timeout_secs: Some(180),
        ..RunRequest::new("fixture")
    };
    let mut ndjson_out = Vec::new();
    let mut saw_started = false;
    let outcome2 = client
        .run_ndjson(&req2, |ev| match ev {
            RunEvent::Started { .. } => saw_started = true,
            RunEvent::Stdout { data } => ndjson_out.extend(STANDARD.decode(data).unwrap()),
            _ => {}
        })
        .unwrap();
    assert!(saw_started);
    assert_eq!(outcome2.exit_code, 0);
    let out2 = String::from_utf8_lossy(&ndjson_out);
    let (token2, rng2) = out2.split_once('|').expect("token|rng output");
    assert_eq!(token2, "secret-from-tenant-a");
    assert_eq!(rng2.len(), 32);
    assert_ne!(
        rng1, rng2,
        "warm-restored guests must diverge in /dev/urandom"
    );

    let req3 = RunRequest {
        command: Some(vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                r#"set -eu
if [ -e '{profile_path}/token.txt' ]; then
  echo 'LEAKED_VOLUME' >&2
  exit 93
fi
/usr/bin/nc -z -G 5 1.1.1.1 80
if /usr/bin/nc -z -G 2 8.8.8.8 443 2>/dev/null; then
  echo 'ALLOWLIST_BYPASSED' >&2
  exit 94
fi
if /usr/bin/nc -z -G 2 {denied_ip} {denied_port} 2>/dev/null; then
  echo 'HOST_BYPASSED' >&2
  exit 95
fi
echo 'ISOLATED_AND_ALLOWLIST_OK'
"#
            ),
        ]),
        volumes: vec![VolumeMount {
            name: "tenant_b".into(),
            guest_path: profile_path,
            size_mib: 64,
        }],
        network: NetworkMode::Allowlist {
            cidrs: vec!["1.1.1.1/32".into()],
            hosts: vec![],
        },
        timeout_secs: Some(180),
        ..RunRequest::new("fixture")
    };
    let mut out3 = Vec::new();
    let outcome3 = client
        .run_ndjson(&req3, |ev| {
            if let RunEvent::Stdout { data } = ev {
                out3.extend(STANDARD.decode(data).unwrap());
            }
        })
        .unwrap();
    assert_eq!(outcome3.exit_code, 0);
    assert!(String::from_utf8_lossy(&out3).contains("ISOLATED_AND_ALLOWLIST_OK"));

    let vols = client.list_volumes().unwrap();
    let names: Vec<_> = vols.iter().map(|v| (v.name.as_str(), v.locked)).collect();
    assert_eq!(names, [("tenant_a", false), ("tenant_b", false)]);
    assert!(client.delete_volume("tenant_a").unwrap());
    assert!(client.delete_volume("tenant_b").unwrap());
    assert!(client.list_volumes().unwrap().is_empty());

    shutdown.store(true, Ordering::Release);
    server.join().unwrap();
    assert!(!sock.exists());
    fs::remove_dir_all(state).unwrap();
}
