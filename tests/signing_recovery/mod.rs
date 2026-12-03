use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use arsonist::{
    apple::runtime::AppleRuntime,
    config::{Config, SharedFile},
    slot::supervisor::{Boot, Runtime},
};

use super::apple_fixture;
mod openbao;

#[test]
// [spec:ars:req:crabapple.isolation.signing/test/e2e]
fn live_grants_end_before_a_replacement_boot() -> Result<()> {
    let uid = nix::unistd::getuid();
    ensure!(
        !uid.is_root() && uid == nix::unistd::geteuid(),
        "unprivileged test required"
    );
    let source = PathBuf::from(
        std::env::var_os("CRABAPPLE_TEST_GUEST_IMAGE")
            .context("provisioned fixture image is required")?,
    );
    let executable = PathBuf::from(
        std::env::var_os("CRABAPPLE_EXECUTABLE").context("signed executor is required")?,
    );
    let probe = PathBuf::from(
        std::env::var_os("CRABAPPLE_TEST_SIGNING_PROBE")
            .context("built macos_signing_probe executable is required")?,
    );
    let home = std::env::var("CRABAPPLE_TEST_GUEST_HOME").context("guest home is required")?;
    let root = nix::unistd::mkdtemp("/tmp/arsonist-signing-recovery-XXXXXX")?;
    let server = openbao::Server::start(&root)?;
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
tags = ["queue=synthetic"]
"#,
        &root.join("config.toml"),
        4,
    )?;
    config.crabapple.as_mut().unwrap().executable = executable;
    config.state_dir = root.clone();
    config.uid_base = uid.as_raw();
    config.ssh_agent = Some(server.config.clone());
    let guest_root = format!("{home}/.arsonist-guest-test");
    config.pools[0].env.extend([
        ("PATH".into(), format!("{guest_root}:/usr/bin:/bin")),
        ("FIXTURE_ROOT".into(), guest_root.clone()),
        ("FIXTURE_INPUTS".into(), "required".into()),
    ]);
    let input = root.join("input");
    fs::create_dir(&input)?;
    fs::write(input.join("payload"), vec![b'x'; 100_000])?;
    symlink("payload", input.join("link"))?;
    fs::copy(probe, input.join("probe"))?;
    fs::set_permissions(input.join("probe"), fs::Permissions::from_mode(0o700))?;
    fs::write(
        input.join("run"),
        r#"#!/bin/sh
set -eu
test ! -e "$FIXTURE_ROOT/signed"
test ! -e "$FIXTURE_ROOT/signing-closed"
if [ "$FIXTURE_SIGNING_MODE" = once ]; then
    "$FIXTURE_ROOT/input/probe" once
else
    "$FIXTURE_ROOT/input/probe" repeat > "$FIXTURE_ROOT/signing-probe.log" 2>&1 &
    attempts=0
    while [ ! -f "$FIXTURE_ROOT/signed" ] && [ "$attempts" -lt 200 ]; do
        /bin/sleep 0.1
        attempts=$((attempts + 1))
    done
fi
test -f "$FIXTURE_ROOT/signed"
printf 'input-ready\n'
"#,
    )?;
    fs::set_permissions(input.join("run"), fs::Permissions::from_mode(0o700))?;
    config.files.push(SharedFile {
        host: input.clone(),
        guest: format!("{guest_root}/input"),
    });
    config.buildkite.token_file = root.join("synthetic-token");
    fs::write(&config.buildkite.token_file, "synthetic-ci-token")?;
    let originals =
        ["disk.img", "nvram.bin"].map(|name| apple_fixture::fingerprint(&source.join(name)));
    apple_fixture::publish(&config, &source)?;
    let mut runtime = AppleRuntime;
    let record = root.join("slots/macos-1/active.json");
    let mut previous = std::collections::BTreeSet::new();
    for mode in ["force", "ownership", "drain", "complete"] {
        fs::write(input.join("key.pub"), server.public_key()?)?;
        config.pools[0].env.insert(
            "FIXTURE_SIGNING_MODE".into(),
            if mode == "complete" { "once" } else { "repeat" }.into(),
        );
        config.pools[0].env.insert(
            "FIXTURE_AUTO_COMPLETE".into(),
            if mode == "complete" { "yes" } else { "no" }.into(),
        );
        let before = server.signatures()?;
        let mut boot = runtime
            .prepare(&config, &config.slots[0])?
            .context("no prepared boot")?;
        ensure!(
            runtime.prepare(&config, &config.slots[0]).is_err(),
            "an owned slot admitted another boot"
        );
        let binding = fs::read(&record)?;
        let owned: serde_json::Value = serde_json::from_slice(&binding)?;
        let boot_id = owned["boot_id"].as_str().context("missing boot identity")?;
        let directory = PathBuf::from(
            owned["directory"]
                .as_str()
                .context("missing boot directory")?,
        );
        ensure!(
            previous.insert(boot_id.to_string()),
            "replacement reused an old boot identity"
        );
        eprintln!("{mode} signing boot: {boot_id}");
        let result = exercise(&mut boot, &server, mode, &record, &binding, before);
        let cleanup = boot.dispose();
        result?;
        cleanup?;
        ensure!(
            !record.exists() && !directory.exists(),
            "disposed signing boot retained ownership or private state"
        );
        ensure!(boot.poll().is_err(), "disposed boot remains usable");
        let ended = server.signatures()?;
        std::thread::sleep(Duration::from_millis(250));
        ensure!(server.signatures()? == ended, "disposed boot still signs");
        server.rotate()?;
    }
    for (name, before) in ["disk.img", "nvram.bin"].into_iter().zip(originals) {
        ensure!(
            apple_fixture::fingerprint(&source.join(name)) == before,
            "source fixture changed"
        );
    }
    drop(server);
    fs::remove_dir_all(root)?;
    Ok(())
}

fn exercise(
    boot: &mut impl Boot,
    server: &openbao::Server,
    mode: &str,
    record: &Path,
    binding: &[u8],
    before: usize,
) -> Result<()> {
    boot.start()?;
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        let done = boot.poll()?;
        let signed = server.signatures()? - before;
        if mode == "complete" {
            if let Some(success) = done {
                ensure!(
                    success && signed == 1,
                    "replacement did not complete exactly one verified signature"
                );
                return Ok(());
            }
        } else {
            ensure!(done.is_none(), "boot ended before fault injection");
            if signed >= 3 {
                break;
            }
        }
        ensure!(
            Instant::now() < deadline,
            "guest signing readiness timed out"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    if mode == "ownership" {
        fs::write(record, b"lost ownership")?;
        let lost = boot
            .poll()
            .err()
            .context("changed ownership did not revoke the boot")?;
        ensure!(
            lost.to_string().contains("ownership binding changed"),
            "unexpected ownership failure: {lost:#}"
        );
        fs::write(record, binding)?;
        let deadline = Instant::now() + Duration::from_secs(1);
        let revoked = server.signatures()?;
        while Instant::now() < deadline {
            let failure = boot
                .poll()
                .err()
                .context("restoring ownership revived the old signing session")?;
            ensure!(
                failure
                    .to_string()
                    .contains("communication grants have been revoked"),
                "unexpected revoked-session failure: {failure:#}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        ensure!(
            server.signatures()? == revoked,
            "revoked guest reached OpenBao again"
        );
    }
    if mode == "drain" {
        boot.drain()?;
    } else {
        boot.force()?;
    }
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if let Some(success) = boot.poll()? {
            ensure!(
                success == (mode == "drain"),
                "unexpected completion after {mode}"
            );
            break;
        }
        ensure!(Instant::now() < deadline, "forced VM stop timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}
