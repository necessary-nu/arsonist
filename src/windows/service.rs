//! Windows Service Control Manager (SCM) definitions, reconciliation, and
//! host prerequisite checks for `arsonist install`, `setup`, and `status`,
//! among them the security of the directories the services trust.

use std::path::Path;

use anyhow::Result;
use arrowslit::host_dir::Entry;
use serde::Serialize;

use crate::{
    config::{Config, DEFAULT_CONFIG_PATH},
    windows::protocol::format_windows_command_line,
};

pub const SERVICE_PREFIX: &str = "ArsonistSlot-";
pub const IMAGES_SERVICE: &str = "ArsonistImages";
pub const SERVE_SERVICE: &str = "ArsonistServe";
pub const EVENT_SOURCE: &str = "Arsonist";
/// What each service's command line carries for `arsonist` to run it under
/// the service control manager.
pub const SERVICE_FLAG: &str = "--service";
/// .NET Framework's message file, whose every message is its first insert,
/// so that the Event Log shows each event's text as Arsonist wrote it.
pub const EVENT_MESSAGE_FILE: &str =
    r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";
/// Hyper-V's Host Compute Service, which runs compute systems and
/// container layers, and its Host Network Service.
const HCS_SERVICE: &str = "vmcompute";
const HNS_SERVICE: &str = "hns";

pub fn slot_service_name(slot: &str) -> String {
    format!("{SERVICE_PREFIX}{slot}")
}

/// One Windows service. Each starts automatically, delayed after the
/// services Windows starts first at boot, and SCM's failure actions restart
/// it ten seconds after it fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceSpec {
    pub name: String,
    pub display_name: String,
    pub command_line: String,
    /// The services SCM starts before this one.
    pub depends_on: Vec<&'static str>,
    /// It drains jobs, so that system shutdown waits for it as a stop does.
    pub waits_at_shutdown: bool,
}

/// Render the desired Windows Service specifications for configured slots,
/// periodic image updates, and `arsonist serve` (when `[sandbox]` is set).
// [spec:ars:req:arrowslit.host.service]
pub fn render_services(exe: &Path, config: &Config) -> Result<Vec<ServiceSpec>> {
    let command_line = |args: &[&str]| {
        let mut argv: Vec<String> = vec![
            exe.to_string_lossy().into_owned(),
            "--config".into(),
            config.path.to_string_lossy().into_owned(),
            SERVICE_FLAG.into(),
        ];
        argv.extend(args.iter().map(|arg| arg.to_string()));
        format_windows_command_line(&argv)
    };
    let mut specs = Vec::new();

    for slot in &config.slots {
        specs.push(ServiceSpec {
            name: slot_service_name(&slot.name),
            display_name: format!("Arsonist Slot {}", slot.name),
            command_line: command_line(&["slot", "run", &slot.name])?,
            depends_on: vec![HCS_SERVICE, HNS_SERVICE],
            waits_at_shutdown: true,
        });
    }

    specs.push(ServiceSpec {
        name: IMAGES_SERVICE.into(),
        display_name: "Arsonist Image Updater".into(),
        command_line: command_line(&["images", "update"])?,
        depends_on: vec![HCS_SERVICE],
        waits_at_shutdown: false,
    });

    if config.sandbox.is_some() {
        specs.push(ServiceSpec {
            name: SERVE_SERVICE.into(),
            display_name: "Arsonist Sandbox Daemon".into(),
            command_line: command_line(&["serve"])?,
            depends_on: vec![HCS_SERVICE, HNS_SERVICE],
            waits_at_shutdown: true,
        });
    }

    Ok(specs)
}

/// Compute which Arsonist-managed slot services should be stopped and removed
/// because they are no longer configured.
// [spec:ars:req:arrowslit.host.service]
pub fn stale_services(desired: &[ServiceSpec], installed: &[String]) -> Vec<String> {
    let wanted: std::collections::HashSet<&str> = desired.iter().map(|s| s.name.as_str()).collect();
    let mut stale: Vec<String> = installed
        .iter()
        .filter(|name| {
            (name.starts_with(SERVICE_PREFIX) || name.as_str() == SERVE_SERVICE)
                && !wanted.contains(name.as_str())
        })
        .cloned()
        .collect();
    stale.sort();
    stale
}

/// Register and reconcile the services. A running service gets
/// [`crate::windows::dispatcher::UPGRADE_CONTROL`], and restarts if it runs
/// other than the executable and command line installed for it; a stopped
/// one is started.
// [spec:ars:req:arrowslit.host.service]
#[cfg(windows)]
pub fn install(config: &Config) -> Result<()> {
    use crate::{cmd::Cmd, info, windows::dispatcher};

    secure_host_dirs(&config.path, Some(&config.state_dir))?;
    register_event_source()?;
    let exe = std::env::current_exe()?;
    let specs = render_services(&exe, config)?;

    let installed = list_installed_services();
    for obsolete in stale_services(&specs, &installed) {
        let _ = Cmd::new("sc.exe").args(["stop", &obsolete]).run();
        let _ = Cmd::new("sc.exe").args(["delete", &obsolete]).run();
        info!("removing obsolete Windows service {obsolete} once it has stopped");
    }

    for spec in &specs {
        let exists = installed.iter().any(|s| s.eq_ignore_ascii_case(&spec.name));
        let depends = spec.depends_on.join("/");
        // sc.exe takes each option's name, `=` included, and its value as
        // two arguments.
        let options = [
            "binPath=",
            &spec.command_line,
            "start=",
            "delayed-auto",
            "depend=",
            &depends,
        ];
        if exists {
            Cmd::new("sc.exe")
                .args(["config", &spec.name])
                .args(options)
                .run()?;
        } else {
            Cmd::new("sc.exe")
                .args(["create", &spec.name])
                .args(options)
                .args(["DisplayName=", &spec.display_name])
                .run()?;
        }
        Cmd::new("sc.exe")
            .args([
                "failure",
                &spec.name,
                "reset=",
                "86400",
                "actions=",
                "restart/10000/restart/10000/restart/10000",
            ])
            .run()?;
        // Also when it stops itself with an error, as it does to upgrade.
        Cmd::new("sc.exe")
            .args(["failureflag", &spec.name, "1"])
            .run()?;
        if spec.waits_at_shutdown {
            dispatcher::wait_at_shutdown(&spec.name)?;
        }
        if service_state(&spec.name) == "active" {
            let _ = Cmd::new("sc.exe")
                .args([
                    "control",
                    &spec.name,
                    &dispatcher::UPGRADE_CONTROL.to_string(),
                ])
                .run();
        } else {
            let _ = Cmd::new("sc.exe").args(["start", &spec.name]).run();
        }
        info!("reconciled Windows service {}", spec.name);
    }
    Ok(())
}

/// Register the Application log's `Arsonist` source, without which the
/// Event Log keeps each event's text but shows none of it, and
/// `Get-WinEvent` refuses to select the source's events.
// [spec:ars:req:arrowslit.host.service]
#[cfg(windows)]
fn register_event_source() -> Result<()> {
    let key =
        format!(r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\{EVENT_SOURCE}");
    for (value, kind, data) in [
        ("EventMessageFile", "REG_EXPAND_SZ", EVENT_MESSAGE_FILE),
        // Errors, warnings and information.
        ("TypesSupported", "REG_DWORD", "7"),
    ] {
        crate::cmd::Cmd::new("reg.exe")
            .args(["add", &key, "/v", value, "/t", kind, "/d", data, "/f"])
            .run()?;
    }
    Ok(())
}

#[cfg(windows)]
fn list_installed_services() -> Vec<String> {
    let Ok(out) = crate::cmd::Cmd::new("sc.exe")
        .args(["query", "type=", "service", "state=", "all"])
        .run()
    else {
        return Vec::new();
    };
    out.stdout
        .lines()
        .filter_map(|line| line.trim().strip_prefix("SERVICE_NAME:"))
        .map(|name| name.trim().to_owned())
        .filter(|name| {
            name.starts_with(SERVICE_PREFIX) || name == IMAGES_SERVICE || name == SERVE_SERVICE
        })
        .collect()
}

#[cfg(windows)]
pub fn service_state(name: &str) -> String {
    let Ok(out) = crate::cmd::Cmd::new("sc.exe")
        .args(["query", name])
        .ok_codes(&[1060])
        .run()
    else {
        return "unknown".into();
    };
    if out.stdout.contains("RUNNING") {
        "active".into()
    } else if out.stdout.contains("STOPPED") {
        "inactive".into()
    } else if out.code == 1060 {
        "uninstalled".into()
    } else {
        "unknown".into()
    }
}

// [spec:ars:req:arrowslit.host.service]
#[cfg(windows)]
pub fn check_setup_prerequisites(config: Option<&Config>) -> Result<()> {
    use crate::{info, warn};

    arrowslit::hcs::verify_host_ready()?;
    info!("verified Windows Hyper-V HCS availability");
    if let Some(cfg) = config {
        let exe = &cfg.arrowslit.executable;
        if !exe.is_file() {
            warn!(
                "Arrowslit executable not found at {}; place arrowslit.exe there before `arsonist install`",
                exe.display()
            );
        }
    }
    Ok(())
}

/// Whether `dir` is the default configuration file's directory, which
/// Arsonist owns as it owns its state directory. A configuration elsewhere
/// may sit in a directory that holds anything.
pub fn is_default_config_dir(dir: &Path) -> bool {
    Path::new(DEFAULT_CONFIG_PATH)
        .parent()
        .is_some_and(|default| {
            default
                .to_string_lossy()
                .eq_ignore_ascii_case(&dir.to_string_lossy())
        })
}

#[cfg(any(windows, test))]
fn default_config_dir(config_path: &Path) -> Option<&Path> {
    config_path
        .parent()
        .filter(|dir| is_default_config_dir(dir))
}

/// Where an entry of a host directory sits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Place {
    /// Inside a container layer's folder (or a boot's sandbox folder),
    /// where HCS gives the base hives a second name.
    pub layer: bool,
    /// An image's own files: a `Files` directory in a layer's folder or its
    /// utility VM, whose entries have the owners the image gives them.
    pub image_files: bool,
}

/// Why Arsonist cannot trust an entry of a host directory that inherited an
/// ACL letting local users make things in it, or `None` when it can. A local
/// user owns what they made; an empty directory they could not make, they
/// could still turn into a link; and a second name for a file made
/// elsewhere carries that file's owner. `owner` names the owner for the
/// message.
// [spec:ars:req:arrowslit.confinement.identity+1]
pub fn distrust(entry: &Entry, place: Place, owner_trusted: bool, owner: &str) -> Option<String> {
    if entry.link {
        Some("a link, which Arsonist never makes there".into())
    } else if !place.image_files && !owner_trusted {
        Some(format!(
            "owned by {owner}, not SYSTEM, TrustedInstaller or an administrator"
        ))
    } else if !place.layer && !entry.directory && entry.names > 1 {
        Some(format!("a file with {} names (hard links)", entry.names))
    } else {
        None
    }
}

/// Whether to look for untrusted entries inside a directory: one whose
/// DACL is protected keeps out what its parent let in, as a boot's or a
/// snapshot's does, and an image's own files are the image's.
pub fn audits_inside(entry: &Entry, place: Place) -> bool {
    entry.directory && !entry.link && !entry.protected && !place.image_files
}

/// The error `arsonist install` stops with, changing nothing, when it finds
/// what it cannot trust; at most `shown` of the `findings` are listed.
#[cfg(any(windows, test))]
fn refusal(dirs: &[&Path], findings: &[String], shown: usize) -> String {
    let dirs: Vec<String> = dirs.iter().map(|d| d.display().to_string()).collect();
    let mut text = format!(
        "{} let accounts other than SYSTEM and Administrators make files there, and Arsonist cannot trust {} of the entries:",
        dirs.join(" and "),
        findings.len()
    );
    for finding in findings.iter().take(shown) {
        text.push_str("\n  ");
        text.push_str(finding);
    }
    if findings.len() > shown {
        text.push_str(&format!("\n  and {} more", findings.len() - shown));
    }
    text.push_str(
        "\nNothing was changed. Remove these as an administrator (take ownership first, as `takeown /a /r /d y /f <path>` does, if access is denied), then run `arsonist setup` or `arsonist install` again.",
    );
    text
}

/// Give the state directory, and the configuration directory when it is the
/// default one, the owner and DACL of [`arrowslit::host_dir::HOST_DIR_SDDL`],
/// making those missing. An existing one whose DACL inherits its parent's
/// is first searched for anything a non-administrator could have made in
/// it; finding any, this changes nothing and fails, naming each.
// [spec:ars:req:arrowslit.confinement.identity+1]
// [spec:ars:req:arrowslit.host.service]
#[cfg(windows)]
pub fn secure_host_dirs(config_path: &Path, state_dir: Option<&Path>) -> Result<()> {
    use std::collections::HashMap;
    use std::io::ErrorKind;

    use anyhow::{Context, bail, ensure};
    use arrowslit::host_dir::{self, TRUSTED_INSTALLER_SID};

    // The state directory first, so that protecting the configuration
    // directory above it stops there.
    let dirs: Vec<&Path> = state_dir
        .into_iter()
        .chain(default_config_dir(config_path))
        .collect();
    let mut exposed = Vec::new();
    let mut ids = Vec::new();
    for &dir in &dirs {
        match host_dir::inspect(dir) {
            Ok(entry) if entry.link => {
                bail!(
                    "{} is a link; configure the directory it leads to",
                    dir.display()
                )
            }
            Ok(entry) => {
                ids.push(entry.id);
                if entry.host_dir_exposure().is_some() {
                    exposed.push((dir, entry));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("{}", dir.display())),
        }
    }
    let mut owners = HashMap::new();
    let mut trusted = |sid: &str| {
        *owners
            .entry(sid.to_owned())
            .or_insert_with(|| sid == TRUSTED_INSTALLER_SID || host_dir::is_administrator(sid))
    };
    let mut findings = Vec::new();
    for (dir, entry) in &exposed {
        if !trusted(&entry.owner) {
            findings.push(format!(
                "{}: owned by {}",
                dir.display(),
                owner_label(&entry.owner)
            ));
        }
        audit(dir, false, &ids, &mut trusted, &mut findings);
    }
    let exposed_dirs: Vec<&Path> = exposed.iter().map(|(dir, _)| *dir).collect();
    ensure!(
        findings.is_empty(),
        "{}",
        refusal(&exposed_dirs, &findings, 40)
    );

    for &dir in &dirs {
        if exposed_dirs.contains(&dir) {
            host_dir::protect(dir)?;
            crate::info!(
                "secured {}: only SYSTEM and Administrators can get in",
                dir.display()
            );
        } else {
            ensure_host_dir(dir)?;
        }
    }
    Ok(())
}

/// Look through `dir` for what Arsonist cannot trust, skipping the host
/// directories `skip` names, which are searched on their own.
#[cfg(windows)]
fn audit(
    dir: &Path,
    layer: bool,
    skip: &[(u32, u64)],
    trusted: &mut impl FnMut(&str) -> bool,
    findings: &mut Vec<String>,
) {
    use crate::images::windows::LAYERCHAIN_FILE;

    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            findings.push(format!("{}: cannot list it: {e}", dir.display()));
            return;
        }
    };
    let layer = layer || dir.join(LAYERCHAIN_FILE).is_file();
    for entry in entries {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(e) => {
                findings.push(format!("{}: cannot list it: {e}", dir.display()));
                continue;
            }
        };
        let place = Place {
            layer,
            image_files: layer && path.file_name().is_some_and(|n| n == "Files"),
        };
        match arrowslit::host_dir::inspect(&path) {
            Ok(entry) if skip.contains(&entry.id) => {}
            Ok(entry) => {
                let owner_trusted = trusted(&entry.owner);
                let owner = if owner_trusted {
                    String::new()
                } else {
                    owner_label(&entry.owner)
                };
                match distrust(&entry, place, owner_trusted, &owner) {
                    Some(why) => findings.push(format!("{}: {why}", path.display())),
                    None if audits_inside(&entry, place) => {
                        audit(&path, layer, skip, trusted, findings)
                    }
                    None => {}
                }
            }
            Err(e) => findings.push(format!("{}: cannot read its owner: {e}", path.display())),
        }
    }
}

#[cfg(windows)]
fn owner_label(sid: &str) -> String {
    match arrowslit::host_dir::account_name(sid) {
        Some(name) => format!("{name} ({sid})"),
        None => sid.to_owned(),
    }
}

/// Refuse to run from host directories that let accounts other than SYSTEM
/// and Administrators in: the state directory, and the configuration
/// directory when it is the default one. A missing state directory is made
/// with [`arrowslit::host_dir::HOST_DIR_SDDL`].
// [spec:ars:req:arrowslit.confinement.identity+1]
#[cfg(windows)]
pub fn check_host_dirs(config: &Config) -> Result<()> {
    if let Some(dir) = default_config_dir(&config.path) {
        ensure_host_dir(dir)?;
    }
    ensure_host_dir(&config.state_dir)
}

/// Make the host directory `dir` if it is missing, as only SYSTEM and
/// Administrators may enter it, or refuse it if it lets anyone else in.
// [spec:ars:req:arrowslit.confinement.identity+1]
#[cfg(windows)]
pub fn ensure_host_dir(dir: &Path) -> Result<()> {
    use std::io::ErrorKind;

    use anyhow::{Context, bail};
    use arrowslit::host_dir;

    let entry = match host_dir::inspect(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            match host_dir::create(dir) {
                Ok(()) => return Ok(()),
                // Another of Arsonist's services made it first.
                Err(e) if e.kind() == ErrorKind::AlreadyExists => host_dir::inspect(dir),
                Err(e) => Err(e),
            }
        }
        other => other,
    }
    .with_context(|| format!("{}", dir.display()))?;
    if entry.link {
        bail!(
            "{} is a link; configure the directory it leads to",
            dir.display()
        );
    }
    if let Some(why) = entry.host_dir_exposure() {
        bail!(
            "{} lets accounts other than SYSTEM and Administrators in: {why}. Run `arsonist setup` or `arsonist install` from an elevated prompt to secure it",
            dir.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.host.service/test]
    #[test]
    fn windows_services_render_and_detect_stale_slots() {
        let cfg = Config::parse(
            include_str!("../../config.windows.example.toml"),
            Path::new(r"C:\ProgramData\arsonist\config.toml"),
            8,
        )
        .unwrap();
        let specs =
            render_services(Path::new(r"C:\Program Files\Arsonist\arsonist.exe"), &cfg).unwrap();
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "ArsonistSlot-win-1",
                "ArsonistSlot-win-2",
                "ArsonistImages",
                "ArsonistServe",
            ]
        );
        assert_eq!(
            specs[0].command_line,
            r#""C:\Program Files\Arsonist\arsonist.exe" --config C:\ProgramData\arsonist\config.toml --service slot run win-1"#
        );
        assert!(specs[2].command_line.ends_with(" --service images update"));
        assert!(specs[3].command_line.ends_with(" --service serve"));
        // Slots and serve drain jobs, which shutdown waits for; the image
        // updater's pass can be cut off and done again.
        let waits: Vec<bool> = specs.iter().map(|s| s.waits_at_shutdown).collect();
        assert_eq!(waits, [true, true, false, true]);
        assert_eq!(specs[0].depends_on, ["vmcompute", "hns"]);
        assert_eq!(specs[2].depends_on, ["vmcompute"]);

        let installed = vec![
            "ArsonistSlot-win-1".into(),
            "ArsonistSlot-win-2".into(),
            "ArsonistSlot-old-1".into(),
            "ArsonistImages".into(),
            "ArsonistServe".into(),
            "Spooler".into(),
        ];
        assert_eq!(
            stale_services(&specs, &installed),
            vec!["ArsonistSlot-old-1"]
        );
    }

    // [spec:ars:req:arrowslit.confinement.identity+1/test]
    #[test]
    fn untrusted_entries_are_named_and_never_searched() {
        let dir = |protected| Entry {
            owner: "S-1-5-32-544".into(),
            dacl: None,
            protected,
            directory: true,
            link: false,
            names: 1,
            id: (1, 1),
        };
        let (state, layer) = (
            Place::default(),
            Place {
                layer: true,
                image_files: false,
            },
        );
        let image = Place {
            layer: true,
            image_files: true,
        };
        let inherited = dir(false);
        assert_eq!(distrust(&inherited, state, true, "BA"), None);
        assert!(audits_inside(&inherited, state));
        // A boot's directory keeps its own DACL; an image's files are its own.
        assert!(!audits_inside(&dir(true), state));
        assert!(!audits_inside(&inherited, image));

        let foreign = distrust(&inherited, layer, false, "HOST\\user (S-1-5-21-9)");
        assert_eq!(
            foreign.as_deref(),
            Some(
                "owned by HOST\\user (S-1-5-21-9), not SYSTEM, TrustedInstaller or an administrator"
            )
        );
        assert_eq!(distrust(&inherited, image, false, "x"), None);
        let link = Entry {
            link: true,
            ..dir(false)
        };
        assert!(distrust(&link, image, true, "BA").is_some_and(|why| why.contains("link")));
        assert!(!audits_inside(&link, state));
        let linked = Entry {
            directory: false,
            names: 2,
            ..dir(false)
        };
        assert_eq!(
            distrust(&linked, state, true, "BA").as_deref(),
            Some("a file with 2 names (hard links)")
        );
        // HCS links a base layer's hives.
        assert_eq!(distrust(&linked, layer, true, "BA"), None);

        let findings: Vec<String> = (0..3).map(|i| format!("f{i}")).collect();
        let text = refusal(&[Path::new("S")], &findings, 2);
        assert!(text.contains("cannot trust 3 of the entries"));
        assert!(text.contains("\n  f1\n  and 1 more\nNothing was changed."));

        assert!(is_default_config_dir(
            Path::new(DEFAULT_CONFIG_PATH).parent().unwrap()
        ));
        assert!(!is_default_config_dir(Path::new("/srv/arsonist")));
        let elsewhere = Path::new("/srv/config.toml");
        assert_eq!(default_config_dir(elsewhere), None);
    }
}
