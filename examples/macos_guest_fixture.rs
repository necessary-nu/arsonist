#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn main() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        path::PathBuf,
    };
    let uid = nix::unistd::getuid();
    ensure!(
        !uid.is_root() && uid == nix::unistd::geteuid(),
        "unprivileged fixture preparation required"
    );
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    ensure!(
        args.len() == 3,
        "usage: macos_guest_fixture ARSONIST_BINARY CLONE_DATA_MOUNT GUEST_HOME"
    );
    let (binary, mount, home) = (&args[0], &args[1], &args[2]);
    ensure!(
        binary.is_absolute() && mount.is_absolute() && home.is_absolute(),
        "paths must be absolute"
    );
    ensure!(mount != std::path::Path::new("/"), "refusing the host root");
    let filesystem = nix::sys::statfs::statfs(mount)?;
    ensure!(
        !filesystem
            .flags()
            .contains(nix::mount::MntFlags::MNT_IGNORE_OWNERSHIP),
        "mount the disposable guest Data volume with ownership enabled"
    );
    ensure!(
        fs::metadata(mount)?.dev() != fs::metadata("/System/Volumes/Data")?.dev(),
        "refusing the host Data volume"
    );
    ensure!(
        home.components().all(|c| matches!(
            c,
            std::path::Component::RootDir | std::path::Component::Normal(_)
        )),
        "invalid guest home"
    );
    let mounted_home = mount.join(home.strip_prefix("/")?);
    let metadata = fs::symlink_metadata(&mounted_home)?;
    ensure!(
        metadata.is_dir() && metadata.uid() == uid.as_raw(),
        "fixture requires an existing guest home owned by the current UID"
    );
    let directory = mounted_home.join(".arsonist-guest-test");
    fs::DirBuilder::new().mode(0o700).create(&directory)?;
    fs::copy(binary, directory.join("arsonist"))?;
    fs::set_permissions(
        directory.join("arsonist"),
        fs::Permissions::from_mode(0o700),
    )?;
    fs::write(
        directory.join("buildkite-agent"),
        r#"#!/bin/sh
set -eu
test "$(/usr/bin/id -u)" != 0
test "$(/usr/bin/uname -s)" = Darwin
test "$BUILDKITE_AGENT_TOKEN" = synthetic-ci-token
trap '/bin/sync' EXIT
test ! -e "$FIXTURE_ROOT/private-sentinel"
printf 'private boot state\n' > "$FIXTURE_ROOT/private-sentinel"
if [ "${FIXTURE_CACHE_STAGE-unset}" != unset ]; then
    cache="$FIXTURE_CACHE_PATH"
    printf 'cache stage=%s path=%s\n' "$FIXTURE_CACHE_STAGE" "$cache"
    attempts=0
    while [ ! -d "$cache" ] && [ "$attempts" -lt 100 ]; do
        /bin/sleep 0.1
        attempts=$((attempts + 1))
    done
    /bin/ls -ld "$cache"
    test -d "$cache"
    test -L "$cache"
    test "$(/usr/bin/stat -Lf %d "$cache")" != "$(/usr/bin/stat -f %d "$FIXTURE_ROOT")"
    if [ "${FIXTURE_CACHE_UUID-unset}" != unset ]; then
        /usr/sbin/diskutil info "$FIXTURE_CACHE_UUID"
        uuid=$(/usr/sbin/diskutil info -plist "$FIXTURE_CACHE_UUID" | /usr/bin/plutil -extract VolumeUUID raw -o - -)
        test "$uuid" = "$FIXTURE_CACHE_UUID"
    fi
    if [ "$FIXTURE_CACHE_STAGE" = write ]; then
        test ! -e "$cache/persisted"
        printf 'retained cache state\n' > "$cache/persisted"
    else
        test "$(/bin/cat "$cache/persisted")" = 'retained cache state'
    fi
    /bin/sync
fi
if [ "${FIXTURE_INPUTS-unset}" = required ]; then
    test "$(/usr/bin/wc -c < "$FIXTURE_ROOT/input/payload")" -eq 100000
    /usr/bin/cmp "$FIXTURE_ROOT/input/payload" "$FIXTURE_ROOT/input/link"
    test -L "$FIXTURE_ROOT/input/link"
    test -x "$FIXTURE_ROOT/input/run"
    test "$("$FIXTURE_ROOT/input/run")" = input-ready
fi
printf '%s\n' "$$" > "$FIXTURE_ROOT/agent.pid"
/usr/bin/sw_vers > "$FIXTURE_ROOT/guest-version"
trap 'printf "drained\n" > "$FIXTURE_ROOT/drained"; exit 0' TERM
hooks=''
while [ "$#" -gt 0 ]; do
    if [ "$1" = --additional-hooks-paths ]; then shift; hooks=$1; fi
    shift
done
export BUILDKITE_AGENT_IDS=synthetic-guest-agent
"$hooks/agent-startup"
if [ "${FIXTURE_AUTO_COMPLETE-unset}" = yes ]; then exit 0; fi
while :; do /bin/sleep 0.1; done
"#,
    )?;
    fs::set_permissions(
        directory.join("buildkite-agent"),
        fs::Permissions::from_mode(0o700),
    )?;
    let guest = home.join(".arsonist-guest-test");
    let label = "nu.necessary.arsonist.guest-test";
    let agents = mounted_home.join("Library/LaunchAgents");
    fs::create_dir_all(&agents)?;
    let path = agents.join(format!("{label}.plist"));
    ensure!(!path.try_exists()?, "test launch agent already exists");
    arsonist::launchd::write_job(
        &arsonist::launchd::Job {
            label: label.into(),
            plist: serde_json::json!({
                "Label": label,
                "ProgramArguments": [guest.join("arsonist").to_str().context("non-UTF8 executable")?,
                    "macos-guest", "--state-dir", guest.join("state").to_str().context("non-UTF8 state")?],
                "RunAtLoad": true,
                "KeepAlive": false,
                "ProcessType": "Background",
                "Umask": 63,
                "StandardOutPath": guest.join("bootstrap.log"),
                "StandardErrorPath": guest.join("bootstrap.log"),
            }),
        },
        &path,
    )?;
    println!(
        "Prepared {}. Detach the clone before booting it.",
        directory.display()
    );
    Ok(())
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn main() {
    eprintln!("macOS guest fixture preparation requires an Apple silicon Mac");
    std::process::exit(1);
}
