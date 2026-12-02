#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use arsonist::{
    apple::{
        cache::lease::Lease,
        executor::Executor,
        image,
        link::Link,
        session::{Session, settings::Settings},
    },
    config::{Config, SharedFile},
    images::{self, Meta},
};
use crabapple::protocol::{Action, State};

mod apple_cache_runtime;

fn fingerprint(path: &Path) -> (u64, u64, i64, i64) {
    let m = fs::metadata(path).unwrap();
    (m.ino(), m.len(), m.mtime(), m.mtime_nsec())
}

// [spec:ars:req:crabapple.guest.protocol/test/e2e]
#[test]
fn real_guest_bootstrap_registers_and_drains_one_worker() -> Result<()> {
    let uid = nix::unistd::getuid();
    ensure!(
        !uid.is_root() && uid == nix::unistd::geteuid(),
        "unprivileged test required"
    );
    let source = PathBuf::from(
        std::env::var_os("CRABAPPLE_TEST_GUEST_IMAGE")
            .context("provisioned guest fixture image is required")?,
    );
    let executable = PathBuf::from(
        std::env::var_os("CRABAPPLE_EXECUTABLE").context("signed executor is required")?,
    );
    let home =
        std::env::var("CRABAPPLE_TEST_GUEST_HOME").context("fixture guest home is required")?;
    ensure!(
        Path::new(&home).is_absolute(),
        "guest home must be absolute"
    );
    let root = nix::unistd::mkdtemp("/tmp/arsonist-guest-vm-XXXXXX")?;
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
    config.state_dir = root.clone();
    config.uid_base = uid.as_raw();
    let guest_root = format!("{home}/.arsonist-guest-test");
    config.pools[0]
        .env
        .insert("PATH".into(), format!("{guest_root}:/usr/bin:/bin"));
    config.pools[0]
        .env
        .insert("FIXTURE_ROOT".into(), guest_root.clone());
    let input = root.join("input");
    fs::create_dir(&input)?;
    fs::write(input.join("payload"), vec![b'x'; 100_000])?;
    fs::write(input.join("run"), "#!/bin/sh\nprintf 'input-ready\\n'\n")?;
    fs::set_permissions(input.join("run"), fs::Permissions::from_mode(0o700))?;
    symlink("payload", input.join("link"))?;
    config.files.push(SharedFile {
        host: input,
        guest: format!("{guest_root}/input"),
    });
    config.pools[0]
        .env
        .insert("FIXTURE_INPUTS".into(), "required".into());
    config.buildkite.token_file = root.join("synthetic-token");
    fs::write(&config.buildkite.token_file, "synthetic-ci-token")?;
    let cache = root.join("cache.img");
    let volume_name = format!("cache-{}", root.file_name().unwrap().to_str().unwrap());
    let cache_uuid = arsonist::apple::cache::create(&cache, 512 * 1024 * 1024, &volume_name)?;
    config.pools[0]
        .env
        .insert("FIXTURE_CACHE_UUID".into(), cache_uuid.clone());
    config.cache.paths.push(format!("{guest_root}/cache"));
    config.pools[0]
        .env
        .insert("FIXTURE_CACHE_PATH".into(), format!("{guest_root}/cache"));
    config.pools[0]
        .env
        .insert("FIXTURE_CACHE_VOLUME".into(), volume_name);
    let originals = ["disk.img", "nvram.bin"].map(|name| fingerprint(&source.join(name)));
    let directory = images::image_dir(&config, "guest-fixture");
    let generation = directory.join("b".repeat(64));
    fs::create_dir_all(&generation)?;
    for name in ["disk.img", "nvram.bin"] {
        ensure!(
            Command::new("/bin/cp")
                .arg("-c")
                .arg(source.join(name))
                .arg(generation.join(name))
                .status()?
                .success(),
            "cloning fixture failed"
        );
        fs::set_permissions(generation.join(name), fs::Permissions::from_mode(0o444))?;
    }
    let original: serde_json::Value =
        serde_json::from_slice(&fs::read(source.join("config.json"))?)?;
    let metadata = Meta {
        image: "guest-fixture@synthetic".into(),
        env: vec![],
        macos: Some(images::macos::Metadata {
            format_version: 1,
            hardware_model: original["hardwareModel"]
                .as_str()
                .context("missing hardware model")?
                .into(),
            minimum_host_version: "26.0".into(),
        }),
    };
    fs::write(
        generation.join("image.json"),
        serde_json::to_vec(&metadata)?,
    )?;
    fs::set_permissions(
        generation.join("image.json"),
        fs::Permissions::from_mode(0o444),
    )?;
    symlink(generation.file_name().unwrap(), directory.join("current"))?;
    for stage in ["write", "read", "threshold", "missing"] {
        let rejected = matches!(stage, "threshold" | "missing");
        config.cache.reset_usage = if stage == "threshold" {
            f64::EPSILON
        } else {
            0.9
        };
        if rejected {
            config.buildkite.token_file = root.join("unavailable-token");
        }
        config.pools[0]
            .env
            .insert("FIXTURE_CACHE_STAGE".into(), stage.into());
        let mut boot = image::prepare(&config, &config.slots[0])?.context("no prepared boot")?;
        let mut lease = Lease::acquire(
            &root,
            &boot.launch.boot_id,
            &boot.launch.directory,
            boot.uid,
        )?;
        boot.launch.cache = true;
        eprintln!(
            "private bootstrap fixture: {}",
            boot.launch.directory.display()
        );
        let assigned_uuid = if stage == "missing" {
            "00000000-0000-0000-0000-000000000000"
        } else {
            &cache_uuid
        };
        let settings = Settings::new(&config, &config.slots[0], &metadata, Some(assigned_uuid))?;
        let mut session = Session::new(boot.launch.boot_id.clone(), settings.cache_inspection());
        let (mut link, worker) = Link::new(config.network.subnet.slot(0)?)?;
        let mut executor = Executor::spawn(&executable, &boot.launch, worker, boot.uid)?;
        let result = (|| -> Result<()> {
            executor.command(Action::Start)?;
            executor.wait_for(State::Running, Duration::from_secs(40))?;
            let deadline = Instant::now() + Duration::from_secs(180);
            let mut drained = false;
            loop {
                link.poll()?;
                session.poll(&mut link, &settings)?;
                if let Some(reason) = session.cache_reset() {
                    ensure!(
                        rejected && !session.ready() && session.completed().is_none(),
                        "unexpected cache rejection"
                    );
                    ensure!(
                        if stage == "threshold" {
                            reason.ends_with("% full")
                        } else {
                            reason.starts_with("guest cannot use the assigned cache:")
                        },
                        "cache was rejected for the wrong reason: {reason}"
                    );
                    eprintln!(
                        "cache admission rejected {stage} before credential delivery: {reason}"
                    );
                    return Ok(());
                }
                if session.ready() && !drained {
                    ensure!(!rejected, "rejected cache started an agent");
                    eprintln!("real guest agent ready; requesting drain");
                    ensure!(session.completed().is_none(), "completion preceded drain");
                    ensure!(
                        session.drain()? && session.drain()?,
                        "drain was not accepted"
                    );
                    drained = true;
                }
                if let Some(success) = session.completed() {
                    ensure!(
                        drained && success,
                        "guest agent did not complete successfully after drain"
                    );
                    ensure!(
                        link.statistics.dhcp_acks > 0,
                        "guest did not obtain its assigned lease"
                    );
                    return Ok(());
                }
                ensure!(
                    Instant::now() < deadline,
                    "guest bootstrap readiness/drain timed out"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        })();
        eprintln!(
            "guest transport: DHCP ACKs={}, accepted frames={}, denied frames={}, agent ready={}",
            link.statistics.dhcp_acks,
            link.statistics.accepted_frames,
            link.statistics.denied_frames,
            session.ready()
        );
        executor.command(Action::Stop)?;
        executor.wait_for(State::Stopped, Duration::from_secs(40))?;
        ensure!(
            executor.finish(Duration::from_secs(40))?.success(),
            "executor did not exit cleanly"
        );
        for (name, before) in ["disk.img", "nvram.bin"].into_iter().zip(originals) {
            ensure!(
                fingerprint(&source.join(name)) == before,
                "source image changed"
            );
        }
        result?;
        lease.reclaim()?;
        boot.discard()?;
    }
    apple_cache_runtime::exercise(&mut config, &executable)?;
    for (name, before) in ["disk.img", "nvram.bin"].into_iter().zip(originals) {
        ensure!(
            fingerprint(&source.join(name)) == before,
            "source image changed during supervisor exercise"
        );
    }
    fs::remove_dir_all(root)?;
    Ok(())
}
