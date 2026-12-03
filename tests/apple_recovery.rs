#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use arsonist::{
    apple::runtime::AppleRuntime,
    config::Config,
    slot::supervisor::{Boot, Runtime},
};

mod apple_fixture;
mod recovery_failure;

const CHILD_ROOT: &str = "ARSONIST_RECOVERY_CHILD_ROOT";

fn config(root: &Path) -> Result<Config> {
    let uid = nix::unistd::getuid();
    ensure!(
        !uid.is_root() && uid == nix::unistd::geteuid(),
        "unprivileged test required"
    );
    let executable =
        std::env::var_os("CRABAPPLE_EXECUTABLE").context("signed test executor is required")?;
    let home = std::env::var("CRABAPPLE_TEST_GUEST_HOME").context("guest home is required")?;
    let mut config = Config::parse(
        r#"
backend = "crabapple"
[crabapple]
executable = "/Applications/Crabapple.app/Contents/MacOS/crabapple"
service_domain = "user"
[pools.macos]
image = "guest-fixture"
count = 1
vcpus = 4
memory = "8G"
cache = "512M"
tags = ["queue=synthetic"]
"#,
        &root.join("config.toml"),
        4,
    )?;
    config.crabapple.as_mut().unwrap().executable = executable.into();
    config.state_dir = root.into();
    config.uid_base = uid.as_raw();
    config.buildkite.token_file = root.join("synthetic-token");
    let guest = format!("{home}/.arsonist-guest-test");
    let cache = format!("{guest}/cache");
    config.cache.paths.push(cache.clone());
    config.pools[0].env.extend([
        ("PATH".into(), format!("{guest}:/usr/bin:/bin")),
        ("FIXTURE_ROOT".into(), guest),
        ("FIXTURE_AUTO_COMPLETE".into(), "yes".into()),
        ("FIXTURE_CACHE_PATH".into(), cache),
    ]);
    Ok(config)
}

fn binding(root: &Path) -> Result<serde_json::Value> {
    Ok(serde_json::from_slice(&fs::read(
        root.join("slots/macos-1/active.json"),
    )?)?)
}

fn directory(record: &serde_json::Value) -> Result<PathBuf> {
    Ok(PathBuf::from(
        record["directory"]
            .as_str()
            .context("missing boot directory")?,
    ))
}

fn finish(boot: &mut impl Boot) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        if let Some(success) = boot.poll()? {
            ensure!(success, "guest fixture failed");
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "guest completion timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn interrupted(root: &Path) -> Result<()> {
    let mut config = config(root)?;
    config.pools[0]
        .env
        .insert("FIXTURE_CACHE_STAGE".into(), "write".into());
    let mut boot = AppleRuntime
        .prepare(&config, &config.slots[0])?
        .context("no image")?;
    let private = directory(&binding(root)?)?;
    eprintln!("boot before supervisor crash: {}", private.display());
    boot.start()?;
    finish(&mut boot)?;
    let conflict = root.join("macos-cache/macos-1/current/cache.img");
    let mut file = fs::File::create_new(&conflict)?;
    std::io::Write::write_all(&mut file, b"injected cleanup conflict")?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    let failure = boot
        .dispose()
        .err()
        .context("disposal ignored the injected filesystem denial")?;
    eprintln!("disposal interrupted after termination: {failure:#}");
    let record = binding(root)?;
    ensure!(
        record["state"] == "disposing" && record["cleanup"]["phase"] == "stopped",
        "termination checkpoint was not persisted"
    );
    fs::write(root.join("interrupted"), b"ready")?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    fs::remove_file(conflict)?;
    boot.dispose()?;
    anyhow::bail!("parent did not interrupt the supervisor fixture")
}

struct Supervisor(Child);
impl Drop for Supervisor {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn supervisor_restart_recovers_a_terminated_boot() -> Result<()> {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        return interrupted(Path::new(&root));
    }
    let source = PathBuf::from(
        std::env::var_os("CRABAPPLE_TEST_GUEST_IMAGE")
            .context("guest fixture image is required")?,
    );
    let root = nix::unistd::mkdtemp("/private/tmp/arsonist-restart-vm-XXXXXX")?;
    let mut config = config(&root)?;
    fs::write(&config.buildkite.token_file, b"synthetic-ci-token")?;
    let originals =
        ["disk.img", "nvram.bin"].map(|name| apple_fixture::fingerprint(&source.join(name)));
    apple_fixture::publish(&config, &source)?;
    let mut supervisor = Supervisor(
        Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "supervisor_restart_recovers_a_terminated_boot",
                "--nocapture",
            ])
            .env(CHILD_ROOT, &root)
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(270);
    while !root.join("interrupted").exists() {
        ensure!(
            supervisor.0.try_wait()?.is_none(),
            "supervisor exited before its checkpoint"
        );
        ensure!(
            Instant::now() < deadline,
            "supervisor did not reach its checkpoint"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let old = binding(&root)?;
    let private = directory(&old)?;
    let cache_identity = fs::metadata(private.join("cache.img"))?.ino();
    ensure!(
        AppleRuntime.prepare(&config, &config.slots[0]).is_err(),
        "live owner was reconciled"
    );
    supervisor.0.kill()?;
    ensure!(
        !supervisor.0.wait()?.success(),
        "supervisor did not terminate abruptly"
    );
    ensure!(
        binding(&root)? == old && private.exists(),
        "crash changed cleanup evidence"
    );
    let conflict = root.join("macos-cache/macos-1/current/cache.img");
    ensure!(
        AppleRuntime.prepare(&config, &config.slots[0]).is_err(),
        "recovery overwrote a conflicting cache"
    );
    ensure!(
        fs::read(&conflict)? == b"injected cleanup conflict" && private.exists(),
        "failed recovery changed resources"
    );
    fs::remove_file(conflict)?;
    config.pools[0]
        .env
        .insert("FIXTURE_CACHE_STAGE".into(), "read".into());
    let mut next = AppleRuntime
        .prepare(&config, &config.slots[0])?
        .context("recovery did not admit a replacement")?;
    let replacement = binding(&root)?;
    let next_private = directory(&replacement)?;
    ensure!(
        replacement["boot_id"] != old["boot_id"] && !private.exists(),
        "old boot survived replacement"
    );
    ensure!(
        fs::metadata(next_private.join("cache.img"))?.ino() == cache_identity,
        "recovery replaced the retained cache"
    );
    eprintln!("boot after supervisor restart: {}", next_private.display());
    next.start()?;
    let result = finish(&mut next);
    next.dispose()?;
    result?;
    ensure!(
        !next_private.exists() && !root.join("slots/macos-1/active.json").exists(),
        "replacement disposal failed"
    );
    ensure!(
        !root.join("macos-cache/macos-1/current/lease.json").exists(),
        "replacement retained its cache lease"
    );
    for (name, before) in ["disk.img", "nvram.bin"].into_iter().zip(originals) {
        ensure!(
            apple_fixture::fingerprint(&source.join(name)) == before,
            "source image changed"
        );
    }
    fs::remove_dir_all(root)?;
    Ok(())
}
