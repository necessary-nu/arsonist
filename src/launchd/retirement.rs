use std::{fs, io, path::Path, process::Command, time::Duration};

use anyhow::{Context, Result, bail, ensure};

use crate::{cmd::Cmd, config::Config, info, signals};

pub(super) fn drain(config: &Config, slot: &str, target: &str) -> Result<()> {
    ensure!(
        !slot.is_empty()
            && slot
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "invalid retired slot name"
    );
    if super::loaded(target)? {
        info!("{target}: waiting for its current boot to drain");
        // bootout may tear down the process group before the supervisor finishes disposal.
        while signal(target, "SIGUSR1")? {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let active = config
        .state_dir
        .join("slots")
        .join(slot)
        .join("active.json");
    require_disposed(&active, slot)?;
    if super::loaded(target)? {
        Cmd::new("/bin/launchctl").args(["bootout", target]).run()?;
    }
    require_disposed(&active, slot)
}

fn require_disposed(active: &Path, slot: &str) -> Result<()> {
    match fs::symlink_metadata(active) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("checking retired slot ownership"),
        Ok(_) => bail!(
            "{slot} has unresolved boot ownership; retained its service definition for reconciliation"
        ),
    }
    Ok(())
}

fn signal(target: &str, signal: &str) -> Result<bool> {
    let output = signals::unblocked(&mut Command::new("/bin/launchctl"))
        .args(["kill", signal, target])
        .output()?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(libc::ESRCH | 113) => Ok(false),
        _ => bail!(
            "cannot signal {target}: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}
