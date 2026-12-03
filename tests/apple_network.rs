#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::{
    fs, io,
    net::{TcpListener, TcpStream},
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use arsonist::{
    apple::{
        executor::Executor,
        image,
        link::Link,
        network::Uplink,
        session::{Session, settings::Settings},
    },
    config::{Config, SharedFile},
};
use crabapple::protocol::{Action, State};

mod apple_fixture;

#[test]
fn real_guest_egress_denies_host_connections() -> Result<()> {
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
    let root = nix::unistd::mkdtemp("/tmp/arsonist-network-vm-XXXXXX")?;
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
    let uplink = Uplink::new(&config.network)?;
    config.network.uplink = Some(uplink.name().into());
    config.network.dns = uplink.resolvers(&[])?;
    let host_ip = nix::ifaddrs::getifaddrs()?
        .find_map(|interface| {
            (interface.interface_name == uplink.name())
                .then(|| {
                    interface
                        .address
                        .and_then(|a| a.as_sockaddr_in().map(|a| a.ip()))
                })
                .flatten()
        })
        .context("uplink has no IPv4 address")?;
    let listener = TcpListener::bind((host_ip, 0))?;
    let probe = TcpStream::connect(listener.local_addr()?)?;
    let accepted = listener.accept()?;
    drop((probe, accepted));
    listener.set_nonblocking(true)?;
    let guest_root = format!("{home}/.arsonist-guest-test");
    config.pools[0].env.extend([
        ("PATH".into(), format!("{guest_root}:/usr/bin:/bin")),
        ("FIXTURE_ROOT".into(), guest_root.clone()),
        ("FIXTURE_INPUTS".into(), "required".into()),
        ("FIXTURE_AUTO_COMPLETE".into(), "yes".into()),
        ("FIXTURE_DNS".into(), config.network.dns[0].to_string()),
        (
            "FIXTURE_DENIED_URL".into(),
            format!("http://{}/", listener.local_addr()?),
        ),
    ]);
    let input = root.join("input");
    fs::create_dir(&input)?;
    fs::write(input.join("payload"), vec![b'x'; 100_000])?;
    symlink("payload", input.join("link"))?;
    fs::write(
        input.join("run"),
        r#"#!/bin/sh
set -eu
/usr/bin/dig +time=10 +tries=1 "@$FIXTURE_DNS" one.one.one.one A > "$FIXTURE_ROOT/dns-result"
/usr/bin/grep -q 'status: NOERROR' "$FIXTURE_ROOT/dns-result"
/usr/bin/curl --noproxy '*' -4 --connect-timeout 10 --max-time 20 --silent --show-error --fail --output /dev/null https://one.one.one.one/cdn-cgi/trace
if /usr/bin/curl --noproxy '*' -4 --connect-timeout 2 --max-time 3 --silent --output /dev/null "$FIXTURE_DENIED_URL"; then exit 1; fi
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
        "private network fixture: {}",
        boot.launch.directory.display()
    );
    eprintln!(
        "guest egress via {}, DNS {:?}",
        uplink.name(),
        config.network.dns
    );
    let settings = Settings::new(&config, &config.slots[0], &metadata, None)?;
    let mut session = Session::new(boot.launch.boot_id.clone(), None);
    let (mut link, worker) = Link::with_network(config.network.subnet.slot(0)?, &config.network)?;
    let mut executor = Executor::spawn(&boot.executable, &boot.launch, worker, boot.uid)?;
    let result = (|| -> Result<()> {
        executor.command(Action::Start)?;
        executor.wait_for(State::Running, Duration::from_secs(40))?;
        let deadline = Instant::now() + Duration::from_secs(240);
        loop {
            link.poll()?;
            session.poll(&mut link, &settings)?;
            match listener.accept() {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into()),
                Ok(_) => anyhow::bail!("guest reached the denied host listener"),
            }
            if let Some(success) = session.completed() {
                ensure!(
                    success && session.ready() && link.statistics.dhcp_acks > 0,
                    "guest network checks did not pass"
                );
                return Ok(());
            }
            ensure!(Instant::now() < deadline, "guest network checks timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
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
