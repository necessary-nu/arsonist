use std::{fs::File, io::Read, path::Path};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{cmd::Cmd, launchd};

mod record;

const SERVICE: &str = "com.apple.NetworkSharing";
const TARGET: &str = "system/com.apple.NetworkSharing";
const DIRECTORY: &str = "/private/var/db/nu.necessary.arsonist";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u32,
    configured_boot: String,
    os_build: String,
}

impl Policy {
    fn check(&self, boot: &str, build: &str) -> Result<()> {
        ensure!(self.version == 1, "unsupported Apple network policy record");
        validate_boot(&self.configured_boot)?;
        validate_boot(boot)?;
        ensure!(
            !build.is_empty() && self.os_build == build,
            "Apple network policy must be configured again after a macOS update"
        );
        ensure!(
            self.configured_boot != boot,
            "restart the host after disabling Apple VM networking; existing connections may still be alive"
        );
        Ok(())
    }
}

pub fn configure(print: bool) -> Result<()> {
    if print {
        println!(
            "Disable {TARGET} persistently, record the current host boot and macOS build in {DIRECTORY}/network-policy.json, then require a host restart.\n\
             This affects every VM using Apple's built-in networking and Internet Sharing. Arsonist uses its own network connection.\n\
             Ordinary launches also require the executor's network denial check to pass."
        );
        return Ok(());
    }
    let uid = nix::unistd::getuid();
    ensure!(
        uid.is_root() && uid == nix::unistd::geteuid(),
        "disabling Apple VM networking requires administrator host setup; --print makes no changes"
    );
    let directory = record::open(Path::new(DIRECTORY), true, 0)?;
    let boot = boot_session()?;
    let build = os_build()?;
    if let Some(policy) = record::read(&directory, 0)?
        && policy.check(&boot, &build).is_ok()
        && service_unavailable().is_ok()
    {
        println!("Apple VM networking is already disabled for this host boot");
        return Ok(());
    }
    // Disabling does not retire an already loaded service or its existing VM networks.
    // Persist the boot identity first so an interrupted setup still requires a restart.
    record::write(
        &directory,
        &Policy {
            version: 1,
            configured_boot: boot,
            os_build: build,
        },
        0,
    )?;
    Cmd::new("/bin/launchctl")
        .args(["disable", TARGET])
        .run()
        .context("macOS refused to disable Apple VM networking")?;
    require_disabled(&disabled_services()?, SERVICE)?;
    println!(
        "Apple VM networking is disabled for subsequent boots. Restart this host before starting Crabapple slots."
    );
    Ok(())
}

pub fn verify() -> Result<()> {
    let directory = record::open(Path::new(DIRECTORY), false, 0)
        .context("Apple network policy is not installed; use network disable-apple-networking during dedicated-host setup")?;
    let policy = record::read(&directory, 0)?.context("Apple network policy record is missing")?;
    policy.check(&boot_session()?, &os_build()?)?;
    service_unavailable()
}

fn service_unavailable() -> Result<()> {
    require_disabled(&disabled_services()?, SERVICE)?;
    ensure!(
        !launchd::loaded(TARGET)?,
        "Apple VM networking service is still loaded; restart the host after disabling it"
    );
    Ok(())
}

fn disabled_services() -> Result<String> {
    Ok(Cmd::new("/bin/launchctl")
        .args(["print-disabled", "system"])
        .run()?
        .stdout)
}

fn require_disabled(output: &str, service: &str) -> Result<()> {
    let mut lines = output.trim().lines().map(str::trim);
    ensure!(
        lines.next() == Some("disabled services = {"),
        "unrecognized launchd disabled-service report"
    );
    let key = format!("\"{service}\"");
    let mut disabled = None;
    let mut closed = false;
    for line in lines {
        ensure!(!closed, "unexpected data after launchd service report");
        if line == "}" {
            closed = true;
            continue;
        }
        let (name, value) = line
            .split_once(" => ")
            .context("malformed launchd service entry")?;
        ensure!(
            name.starts_with('"') && name.ends_with('"'),
            "malformed launchd service name"
        );
        let value = match value {
            "disabled" | "true" => true,
            "enabled" | "false" => false,
            _ => anyhow::bail!("unknown launchd service state"),
        };
        if name == key {
            ensure!(disabled.is_none(), "duplicate launchd service entry");
            disabled = Some(value);
        }
    }
    ensure!(closed, "incomplete launchd service report");
    ensure!(
        disabled == Some(true),
        "{service} must be persistently disabled on the CI host"
    );
    Ok(())
}

fn boot_session() -> Result<String> {
    let value = Cmd::new("/usr/sbin/sysctl")
        .args(["-n", "kern.bootsessionuuid"])
        .run()?
        .stdout;
    let value = value.trim().to_ascii_uppercase();
    validate_boot(&value)?;
    Ok(value)
}

fn validate_boot(value: &str) -> Result<()> {
    ensure!(
        value.len() == 36
            && value.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit() && !byte.is_ascii_lowercase()
                }
            }),
        "invalid host boot identity"
    );
    Ok(())
}

fn os_build() -> Result<String> {
    let value = Cmd::new("/usr/bin/sw_vers")
        .arg("-buildVersion")
        .run()?
        .stdout;
    let value = value.trim();
    ensure!(
        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "invalid macOS build identity"
    );
    Ok(value.into())
}

fn read_policy(file: File) -> Result<Policy> {
    let mut bytes = vec![];
    file.take(4097).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 4096,
        "Apple network policy record is too large"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests;
