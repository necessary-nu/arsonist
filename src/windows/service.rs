//! Windows Service Control Manager (SCM) definitions, reconciliation, and
//! host prerequisite checks for `arsonist install`, `setup`, and `status`.

use std::path::Path;

use anyhow::Result;
use serde::Serialize;

use crate::{config::Config, windows::protocol::format_windows_command_line};

pub const SERVICE_PREFIX: &str = "ArsonistSlot-";
pub const IMAGES_SERVICE: &str = "ArsonistImages";
pub const SERVE_SERVICE: &str = "ArsonistServe";
pub const EVENT_SOURCE: &str = "Arsonist";

pub fn slot_service_name(slot: &str) -> String {
    format!("{SERVICE_PREFIX}{slot}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceSpec {
    pub name: String,
    pub display_name: String,
    pub command_line: String,
    pub auto_start: bool,
    pub restart_on_failure: bool,
}

/// Render the desired Windows Service specifications for configured slots,
/// periodic image updates, and `arsonist serve` (when `[sandbox]` is set).
// [spec:ars:req:arrowslit.host.service]
pub fn render_services(exe: &Path, config: &Config) -> Result<Vec<ServiceSpec>> {
    let exe_str = exe.to_string_lossy().into_owned();
    let cfg_str = config.path.to_string_lossy().into_owned();
    let mut specs = Vec::new();

    for slot in &config.slots {
        let cmd = format_windows_command_line(&[
            exe_str.clone(),
            "--config".into(),
            cfg_str.clone(),
            "slot".into(),
            "run".into(),
            slot.name.clone(),
        ])?;
        specs.push(ServiceSpec {
            name: slot_service_name(&slot.name),
            display_name: format!("Arsonist Slot {}", slot.name),
            command_line: cmd,
            auto_start: true,
            restart_on_failure: true,
        });
    }

    let images_cmd = format_windows_command_line(&[
        exe_str.clone(),
        "--config".into(),
        cfg_str.clone(),
        "images".into(),
        "update".into(),
    ])?;
    specs.push(ServiceSpec {
        name: IMAGES_SERVICE.into(),
        display_name: "Arsonist Image Updater".into(),
        command_line: images_cmd,
        auto_start: true,
        restart_on_failure: false,
    });

    if config.sandbox.is_some() {
        let serve_cmd =
            format_windows_command_line(&[exe_str, "--config".into(), cfg_str, "serve".into()])?;
        specs.push(ServiceSpec {
            name: SERVE_SERVICE.into(),
            display_name: "Arsonist Sandbox Daemon".into(),
            command_line: serve_cmd,
            auto_start: true,
            restart_on_failure: true,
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

// [spec:ars:req:arrowslit.host.service]
#[cfg(windows)]
pub fn install(config: &Config) -> Result<()> {
    use crate::{cmd::Cmd, info};

    let exe = std::env::current_exe()?;
    let specs = render_services(&exe, config)?;

    let installed = list_installed_services();
    for obsolete in stale_services(&specs, &installed) {
        let _ = Cmd::new("sc.exe").args(["stop", &obsolete]).run();
        let _ = Cmd::new("sc.exe").args(["delete", &obsolete]).run();
        info!("removed obsolete Windows service {obsolete}");
    }

    for spec in &specs {
        let start_mode = if spec.auto_start { "auto" } else { "demand" };
        let exists = installed.iter().any(|s| s.eq_ignore_ascii_case(&spec.name));
        if exists {
            Cmd::new("sc.exe")
                .args([
                    "config",
                    &spec.name,
                    &format!("binPath= {}", spec.command_line),
                    &format!("start= {start_mode}"),
                ])
                .run()?;
        } else {
            Cmd::new("sc.exe")
                .args([
                    "create",
                    &spec.name,
                    &format!("binPath= {}", spec.command_line),
                    &format!("DisplayName= {}", spec.display_name),
                    &format!("start= {start_mode}"),
                ])
                .run()?;
        }
        if spec.restart_on_failure {
            let _ = Cmd::new("sc.exe")
                .args([
                    "failure",
                    &spec.name,
                    "reset=",
                    "86400",
                    "actions=",
                    "restart/10000/restart/10000/restart/10000",
                ])
                .run();
        }
        if service_state(&spec.name) != "active" {
            let _ = Cmd::new("sc.exe").args(["start", &spec.name]).run();
        }
        info!("reconciled Windows service {}", spec.name);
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
        assert!(specs[0].restart_on_failure);
        assert!(!specs[2].restart_on_failure);
        assert!(specs[0].command_line.contains("slot run win-1"));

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
}
