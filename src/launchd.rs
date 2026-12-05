//! The launchd daemons that run arsonist on a macOS host, as the systemd
//! units do on Linux: one per slot, and the image updater.

use std::{fs, path::Path};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::{cmd::Cmd, config::Config, info};

const DAEMON_DIR: &str = "/Library/LaunchDaemons";
const PREFIX: &str = "nu.necessary.arsonist";
const IMAGES: &str = "nu.necessary.arsonist.images";
const SERVE: &str = "nu.necessary.arsonist.serve";

pub fn slot_label(slot: &str) -> String {
    format!("{PREFIX}.slot.{slot}")
}

// [spec:ars:req:crabapple.host.service]
pub fn render(exe: &Path, config: &Config) -> Result<Vec<(String, Value)>> {
    let daemon = |label: String, args: &[&str]| -> Result<(String, Value)> {
        let mut argv = vec![
            exe.to_str().context("the executable's path is not UTF-8")?,
            "--config",
            config
                .path
                .to_str()
                .context("the config's path is not UTF-8")?,
        ];
        argv.extend(args);
        let plist = json!({
            "Label": label,
            "ProgramArguments": argv,
            "RunAtLoad": true,
        });
        Ok((label, plist))
    };
    let (label, mut images) = daemon(IMAGES.into(), &["images", "update"])?;
    images["StartInterval"] = 300.into();
    let mut daemons = vec![(label, images)];
    for slot in &config.slots {
        let (label, mut plist) = daemon(slot_label(&slot.name), &["slot", "run", &slot.name])?;
        // Back after a failure or an upgrade, but not after a stop: a
        // stopped slot exits 0 once its job is done.
        plist["KeepAlive"] = json!({ "SuccessfulExit": false });
        // No SIGKILL while the job finishes.
        plist["ExitTimeOut"] = 0.into();
        daemons.push((label, plist));
    }
    if config.sandbox.is_some() {
        let (label, mut plist) = daemon(SERVE.into(), &["serve"])?;
        plist["KeepAlive"] = json!(true);
        plist["ExitTimeOut"] = 0.into();
        daemons.push((label, plist));
    }
    Ok(daemons)
}

/// Write the daemons and load the ones not running. Slots that went away
/// stop once their job is done, and are removed.
// [spec:ars:req:host.operations.reconcile]
pub fn install(config: &Config) -> Result<()> {
    ensure!(
        nix::unistd::geteuid().is_root(),
        "launchd daemons are root's to install; run `arsonist install --print` to see them"
    );
    let daemons = render(&std::env::current_exe()?, config)?;
    for (label, plist) in &daemons {
        let path = Path::new(DAEMON_DIR).join(format!("{label}.plist"));
        Cmd::new("/usr/bin/plutil")
            .args(["-convert", "xml1", "-o"])
            .arg(&path)
            .arg("-")
            .stdin(serde_json::to_vec(plist)?)
            .run()?;
        if state(label) == "not loaded" {
            Cmd::new("/bin/launchctl")
                .args(["bootstrap", "system"])
                .arg(&path)
                .run()?;
        }
        info!("{label}: {}", state(label));
    }
    for entry in fs::read_dir(DAEMON_DIR)? {
        let name = entry?.file_name();
        let Some(label) = name
            .to_str()
            .and_then(|n| n.strip_suffix(".plist"))
            .filter(|l| l.starts_with(&slot_label("")) || *l == SERVE)
        else {
            continue;
        };
        if !daemons.iter().any(|(wanted, _)| wanted == label) {
            info!("removing {label} once its job finishes");
            Cmd::new("/bin/launchctl")
                .args(["bootout", &format!("system/{label}")])
                .ok_codes(&[3, 113])
                .run()?;
            fs::remove_file(Path::new(DAEMON_DIR).join(&name))?;
        }
    }
    Ok(())
}

/// launchd's word for what a daemon is doing.
pub fn state(label: &str) -> String {
    let Ok(out) = Cmd::new("/bin/launchctl")
        .args(["print", &format!("system/{label}")])
        .run()
    else {
        return "not loaded".into();
    };
    out.stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("state = "))
        .unwrap_or("loaded")
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:crabapple.host.service/test]
    #[test]
    fn daemons_run_this_binary_with_the_hosts_config() {
        let config = Config::parse(
            r#"
backend = "crabapple"
state_dir = "/var/arsonist"
[runner]
command = ["buildkite-agent", "start", "--disconnect-after-job"]
[pools.macos]
image = "macos-image"
count = 2
memory = "8G"
"#,
            Path::new("/etc/arsonist/config.toml"),
            4,
        )
        .unwrap();
        let daemons = render(Path::new("/usr/local/bin/arsonist"), &config).unwrap();
        let labels: Vec<_> = daemons.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(
            labels,
            [
                "nu.necessary.arsonist.images",
                "nu.necessary.arsonist.slot.macos-1",
                "nu.necessary.arsonist.slot.macos-2"
            ]
        );
        let slot = &daemons[1].1;
        assert_eq!(
            slot["ProgramArguments"],
            json!([
                "/usr/local/bin/arsonist",
                "--config",
                "/etc/arsonist/config.toml",
                "slot",
                "run",
                "macos-1"
            ])
        );
        assert_eq!(slot["KeepAlive"], json!({ "SuccessfulExit": false }));
        assert_eq!(daemons[0].1["StartInterval"], 300);

        let with_sandbox = Config::parse(
            r#"
backend = "crabapple"
state_dir = "/var/arsonist"
[runner]
command = ["/bin/true"]
[sandbox]
max_concurrent = 1
[pools.macos]
image = "macos-image"
count = 0
memory = "8G"
"#,
            Path::new("/etc/arsonist/config.toml"),
            4,
        )
        .unwrap();
        let daemons = render(Path::new("/usr/local/bin/arsonist"), &with_sandbox).unwrap();
        assert_eq!(
            daemons.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
            [
                "nu.necessary.arsonist.images",
                "nu.necessary.arsonist.serve"
            ]
        );
        assert_eq!(daemons[1].1["KeepAlive"], json!(true));
    }
}
