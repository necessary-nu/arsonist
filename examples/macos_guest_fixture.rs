//! Make a macOS guest image for the `macos-vm-tests` tests, from a Tart VM
//! whose user logs in automatically:
//!
//! ```sh
//! cargo build --workspace --bins --examples
//! cargo run --example macos_guest_fixture -- ~/.tart/vms/<vm> /private/tmp/arsonist-fixture admin
//! ```
//!
//! It clones the VM's disk into the output directory and installs, in the
//! user's home on the clone, this build of arsonist as a launch agent and a
//! fake `buildkite-agent` that checks what the host gave it. The Tart VM is
//! only read.

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn main() -> anyhow::Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};

    use anyhow::{Context, bail, ensure};
    use serde_json::{Value, json};

    fn run(command: &mut Command) -> anyhow::Result<String> {
        let out = command.output()?;
        ensure!(
            out.status.success(),
            "{command:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8(out.stdout)?)
    }
    fn plist(xml: String) -> anyhow::Result<Value> {
        use std::io::Write;
        let mut child = Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(xml.as_bytes())?;
        Ok(serde_json::from_slice(&child.wait_with_output()?.stdout)?)
    }

    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [vm, out, user] = &args[..] else {
        bail!("usage: macos_guest_fixture <tart vm dir> <output dir> <guest user>");
    };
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

    fs::create_dir(out).with_context(|| format!("{} must not exist yet", out.display()))?;
    for name in ["disk.img", "nvram.bin"] {
        fs::copy(vm.join(name), out.join(name))?;
    }
    let tart: Value = serde_json::from_slice(&fs::read(vm.join("config.json"))?)?;
    fs::write(
        out.join("macos.json"),
        serde_json::to_vec(&json!({ "hardware_model": tart["hardwareModel"] }))?,
    )?;

    let attached = plist(run(Command::new("/usr/bin/hdiutil")
        .args(["attach", "-nomount", "-noverify", "-noautofsck", "-plist"])
        .arg(out.join("disk.img")))?)?;
    let devices: Vec<String> = attached["system-entities"]
        .as_array()
        .context("nothing attached")?
        .iter()
        .filter_map(|e| {
            e["dev-entry"]
                .as_str()
                .map(|d| d.trim_start_matches("/dev/").into())
        })
        .collect();
    let whole = devices
        .iter()
        .min_by_key(|d| d.len())
        .context("no disk")?
        .clone();
    let result = (|| {
        let containers = plist(run(
            Command::new("/usr/sbin/diskutil").args(["apfs", "list", "-plist"])
        )?)?;
        let data = containers["Containers"]
            .as_array()
            .context("no APFS containers")?
            .iter()
            .filter(|c| {
                c["PhysicalStores"].as_array().is_some_and(|stores| {
                    stores.iter().any(|s| {
                        s["DeviceIdentifier"]
                            .as_str()
                            .is_some_and(|d| devices.iter().any(|ours| ours == d))
                    })
                })
            })
            .flat_map(|c| c["Volumes"].as_array().cloned().unwrap_or_default())
            .find(|v| {
                v["Roles"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|r| r == "Data"))
            })
            .and_then(|v| v["DeviceIdentifier"].as_str().map(String::from))
            .context("the image has no Data volume")?;
        let mount = out.join("data");
        fs::create_dir(&mount)?;
        run(Command::new("/usr/sbin/diskutil")
            .args(["mount", "-mountOptions", "owners", "-mountPoint"])
            .arg(&mount)
            .arg(&data))?;
        let installed = (|| {
            let home = mount.join("Users").join(user);
            ensure!(home.is_dir(), "no {} on the image", home.display());
            let dir = home.join(".arsonist-fixture");
            fs::create_dir_all(&dir)?;
            fs::copy(&arsonist, dir.join("arsonist"))?;
            fs::write(dir.join("buildkite-agent"), FAKE_AGENT)?;
            for name in ["arsonist", "buildkite-agent"] {
                fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o755))?;
            }
            let guest_dir = PathBuf::from("/Users").join(user).join(".arsonist-fixture");
            let agents = home.join("Library/LaunchAgents");
            fs::create_dir_all(&agents)?;
            let label = "nu.necessary.arsonist.guest";
            let launch_agent = json!({
                "Label": label,
                "ProgramArguments": [guest_dir.join("arsonist"), "macos-guest"],
                "RunAtLoad": true,
                "StandardErrorPath": guest_dir.join("guest.log"),
                "StandardOutPath": guest_dir.join("guest.log"),
            });
            let path = agents.join(format!("{label}.plist"));
            fs::write(&path, serde_json::to_vec(&launch_agent)?)?;
            run(Command::new("/usr/bin/plutil")
                .args(["-convert", "xml1"])
                .arg(&path))?;
            Ok(())
        })();
        run(Command::new("/usr/sbin/diskutil")
            .arg("unmount")
            .arg(&mount))?;
        fs::remove_dir(&mount)?;
        installed
    })();
    run(Command::new("/usr/bin/hdiutil")
        .arg("detach")
        .arg(format!("/dev/{whole}")))?;
    result?;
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
