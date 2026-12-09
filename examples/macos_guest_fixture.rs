//! Make a macOS guest image for the `macos-vm-tests` tests, from a Tart VM
//! whose user logs in automatically:
//!
//! ```sh
//! cargo build --workspace --bins --examples
//! cargo run --example macos_guest_fixture -- ~/.tart/vms/<vm> /private/tmp/arsonist-fixture admin
//! ```
//!
//! It is `arsonist images prepare-macos` with this build of arsonist, plus a
//! fake `buildkite-agent` that checks what the host gave it, installed in
//! the user's `~/.arsonist-fixture`. Everything it installs is in that
//! user's home, so it runs as root or as the host user with the guest
//! user's uid, as Tart's `admin` and a Mac's first user both have 501. The
//! Tart VM is only read.

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn main() -> anyhow::Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

    use anyhow::{Context, bail, ensure};
    use arsonist::images::macos::prepare::{Install, Prepare, prepare};

    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [vm, out, user] = &args[..] else {
        bail!("usage: macos_guest_fixture <tart vm dir> <output dir> <guest user>");
    };
    let user = user.to_str().context("the user name is not UTF-8")?;
    let arsonist = std::env::current_exe()?
        .parent()
        .and_then(|examples| examples.parent())
        .context("no target dir")?
        .join("arsonist");
    ensure!(
        arsonist.is_file(),
        "build arsonist first: {}",
        arsonist.display()
    );

    let agent = std::env::temp_dir().join(format!("arsonist-fixture-agent-{}", std::process::id()));
    fs::write(&agent, FAKE_AGENT)?;
    fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
    let prepared = prepare(&Prepare {
        tart_vm: vm,
        out,
        user,
        arsonist: &arsonist,
        installs: &[Install {
            host: agent.clone(),
            guest: PathBuf::from("/Users")
                .join(user)
                .join(".arsonist-fixture/buildkite-agent"),
        }],
    });
    let _ = fs::remove_file(&agent);
    prepared?;
    println!("{}", out.display());
    Ok(())
}

/// What the host should have set up, checked from inside the guest. Exits
/// nonzero if anything is missing; with FIXTURE_HOLD, waits to be drained.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const FAKE_AGENT: &str = r#"#!/bin/sh
set -eux
# A drain lets the job finish, as Buildkite's agent does.
if [ -n "${FIXTURE_HOLD-}" ]; then trap 'drained=1' TERM; fi
test "$1 $2 $3" = "start --disconnect-after-job --no-pty"
test "$BUILDKITE_AGENT_TOKEN" = fixture-token
test "$(cat "$HOME/.arsonist-fixture/input/file")" = from-the-host
# A fresh root disk every boot.
test ! -e "$HOME/.arsonist-fixture/ran"
touch "$HOME/.arsonist-fixture/ran"
# DNS from DHCP and TCP out through the uplink work; the host does not answer.
/usr/bin/curl -sSf --max-time 30 -o /dev/null https://example.com
if /usr/bin/nc -z -G 5 $FIXTURE_DENIED; then exit 1; fi
if [ -n "${FIXTURE_SSH-}" ]; then
    test "$(printf ping | /usr/bin/nc -U "$SSH_AUTH_SOCK")" = pong
fi
if [ -n "${FIXTURE_CACHE-}" ]; then
    test -L "$FIXTURE_CACHE"
    if [ -e "$FIXTURE_CACHE/count" ]; then count=$(cat "$FIXTURE_CACHE/count"); else count=0; fi
    echo $((count + 1)) > "$FIXTURE_CACHE/count"
    test "$(cat "$FIXTURE_CACHE/count")" = "${FIXTURE_CACHE_EXPECT:-1}"
fi
if [ -n "${FIXTURE_HOLD-}" ]; then
    while [ -z "${drained-}" ]; do sleep 0.1; done
fi
"#;

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn main() {
    eprintln!("this needs an Apple silicon Mac");
    std::process::exit(1);
}
