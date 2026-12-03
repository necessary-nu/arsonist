#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use arsonist::{
    apple::{
        executor::Executor,
        image,
        link::Link,
        session::{Session, settings::Settings},
    },
    config::{Config, SharedFile},
};
use bao_ssh_agent::KeyStore;
use crabapple::protocol::{Action, State};
use signature::Signer;
use ssh_agent_lib::ssh_key::{Signature, private::Ed25519Keypair};

mod apple_fixture;
mod signing_recovery;

#[derive(Default)]
struct Memory(AtomicUsize);

impl KeyStore for Memory {
    fn latest(&self) -> Result<(u64, [u8; 32])> {
        Ok((1, Ed25519Keypair::from_seed(&[42; 32]).public.0))
    }
    fn sign(&self, version: u64, data: &[u8]) -> Result<[u8; 64]> {
        ensure!(version == 1, "unexpected key version");
        self.0.fetch_add(1, Ordering::SeqCst);
        let signature: Signature = Ed25519Keypair::from_seed(&[42; 32]).try_sign(data)?;
        Ok(signature.as_bytes().try_into()?)
    }
    fn name(&self) -> String {
        "host-memory-fixture".into()
    }
}

#[test]
fn real_guest_signs_with_the_host_broker() -> Result<()> {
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
    let home = std::env::var("CRABAPPLE_TEST_GUEST_HOME").context("guest home is required")?;
    let root = nix::unistd::mkdtemp("/tmp/arsonist-signing-vm-XXXXXX")?;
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
    config.state_dir = root.clone();
    config.uid_base = uid.as_raw();
    config.crabapple.as_mut().unwrap().executable = executable;
    let guest_root = format!("{home}/.arsonist-guest-test");
    config.pools[0].env.extend([
        ("PATH".into(), format!("{guest_root}:/usr/bin:/bin")),
        ("FIXTURE_ROOT".into(), guest_root.clone()),
        ("FIXTURE_INPUTS".into(), "required".into()),
        ("FIXTURE_AUTO_COMPLETE".into(), "yes".into()),
        ("SSH_AUTH_SOCK".into(), "/invalid/operator/socket".into()),
    ]);
    let input = root.join("input");
    fs::create_dir(&input)?;
    fs::write(input.join("payload"), vec![b'x'; 100_000])?;
    symlink("payload", input.join("link"))?;
    let store = Arc::new(Memory::default());
    let public = bao_ssh_agent::public_key(store.as_ref())?;
    fs::write(input.join("key.pub"), &public)?;
    fs::write(
        input.join("allowed_signers"),
        format!("crabapple {public}\n"),
    )?;
    fs::write(
        input.join("message"),
        "signature crosses the assigned guest control connection\n",
    )?;
    fs::write(
        input.join("run"),
        r#"#!/bin/sh
set -eu
test -S "$SSH_AUTH_SOCK"
test "$(/usr/bin/stat -f %Lp "$SSH_AUTH_SOCK")" = 600
/usr/bin/ssh-add -L > "$FIXTURE_ROOT/identities"
/usr/bin/grep -F -f "$FIXTURE_ROOT/input/key.pub" "$FIXTURE_ROOT/identities" > /dev/null
/usr/bin/ssh-keygen -Y sign -f "$FIXTURE_ROOT/input/key.pub" -n crabapple "$FIXTURE_ROOT/input/message"
/usr/bin/ssh-keygen -Y verify -f "$FIXTURE_ROOT/input/allowed_signers" -I crabapple -n crabapple -s "$FIXTURE_ROOT/input/message.sig" < "$FIXTURE_ROOT/input/message" > /dev/null
printf 'input-ready\n'
"#,
    )?;
    fs::set_permissions(input.join("run"), fs::Permissions::from_mode(0o700))?;
    config.files.push(SharedFile {
        host: input,
        guest: format!("{guest_root}/input"),
    });
    config.buildkite.token_file = root.join("synthetic-token");
    fs::write(&config.buildkite.token_file, "synthetic-ci-token")?;
    let originals =
        ["disk.img", "nvram.bin"].map(|name| apple_fixture::fingerprint(&source.join(name)));
    let metadata = apple_fixture::publish(&config, &source)?;
    let boot = image::prepare(&config, &config.slots[0])?.context("no prepared boot")?;
    eprintln!(
        "private signing fixture: {}",
        boot.launch.directory.display()
    );
    let settings =
        Settings::new(&config, &config.slots[0], &metadata, None)?.with_test_signer(store.clone());
    let mut session = Session::new(boot.launch.boot_id.clone(), None);
    let (mut link, worker) = Link::new(config.network.subnet.slot(0)?)?;
    let mut executor = Executor::spawn(&boot.executable, &boot.launch, worker, boot.uid)?;
    let result = (|| -> Result<()> {
        executor.command(Action::Start)?;
        executor.wait_for(State::Running, Duration::from_secs(40))?;
        let deadline = Instant::now() + Duration::from_secs(240);
        loop {
            link.poll()?;
            session.poll(&mut link, &settings)?;
            if let Some(success) = session.completed() {
                ensure!(
                    success && session.ready() && link.statistics.dhcp_acks > 0,
                    "guest signing checks failed"
                );
                ensure!(
                    store.0.load(Ordering::SeqCst) == 1,
                    "expected exactly one host signature"
                );
                ensure!(
                    session.poll(&mut link, &settings).is_err(),
                    "completed session still accepts requests"
                );
                return Ok(());
            }
            ensure!(Instant::now() < deadline, "guest signing checks timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    session.revoke()?;
    executor.command(Action::Stop)?;
    executor.wait_for(State::Stopped, Duration::from_secs(40))?;
    ensure!(
        executor.finish(Duration::from_secs(40))?.success(),
        "executor did not exit cleanly"
    );
    for (name, before) in ["disk.img", "nvram.bin"].into_iter().zip(originals) {
        ensure!(
            apple_fixture::fingerprint(&source.join(name)) == before,
            "source fixture changed"
        );
    }
    result?;
    boot.discard()?;
    fs::remove_dir_all(root)?;
    Ok(())
}
