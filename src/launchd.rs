//! launchd definitions for Arsonist's image updater and slot supervisors.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    backend::Backend,
    config::{Config, apple::ServiceDomain},
};

#[cfg(target_os = "macos")]
mod retirement;

#[derive(Debug, Clone)]
pub struct Job {
    pub label: String,
    pub plist: Value,
}

pub struct Services {
    pub domain: String,
    pub directory: PathBuf,
    pub prefix: String,
    pub jobs: Vec<Job>,
}

impl Services {
    // [spec:ars:req:crabapple.host.service]
    pub fn new(config: &Config, executable: &Path, uid: u32, home: &Path) -> Result<Self> {
        ensure!(
            config.backend == Backend::Crabapple,
            "launchd requires the Crabapple backend"
        );
        let apple = config.crabapple.as_ref().context("missing [crabapple]")?;
        ensure!(
            executable.is_absolute() && config.path.is_absolute() && config.state_dir.is_absolute(),
            "service executable, config and state directory must be absolute"
        );
        let (domain, directory) = match apple.service_domain {
            ServiceDomain::System => ("system".into(), PathBuf::from("/Library/LaunchDaemons")),
            ServiceDomain::User => {
                ensure!(
                    uid > 0 && home.is_absolute(),
                    "user services require an unprivileged user and absolute home"
                );
                (format!("user/{uid}"), home.join("Library/LaunchAgents"))
            }
        };
        let digest = Sha256::digest(config.path.as_os_str().as_encoded_bytes());
        let identity: String = digest[..12]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let prefix = format!("nu.necessary.arsonist.{identity}");
        let log_dir = config.state_dir.join("logs");
        let make = |name: &str, arguments: &[&str], interval: Option<u32>| -> Result<Job> {
            let label = format!("{prefix}.{name}");
            let mut args = vec![
                executable.to_str().context("non-UTF8 executable")?,
                "--config",
                config.path.to_str().context("non-UTF8 config path")?,
            ];
            args.extend_from_slice(arguments);
            let mut plist = json!({
                "Label": label,
                "ProgramArguments": args,
                "WorkingDirectory": config.state_dir,
                "StandardOutPath": log_dir.join(format!("{name}.log")),
                "StandardErrorPath": log_dir.join(format!("{name}.log")),
                "ProcessType": "Background",
                "RunAtLoad": true,
                "Umask": 63,
                "ThrottleInterval": 10,
                "AbandonProcessGroup": false,
            });
            if let Some(seconds) = interval {
                plist["StartInterval"] = seconds.into();
            } else {
                // A clean drain stays stopped; failure or an upgrade requests another invocation.
                plist["KeepAlive"] = json!({"SuccessfulExit": false});
                plist["ExitTimeOut"] = 0.into();
            }
            if apple.service_domain == ServiceDomain::User {
                plist["LimitLoadToSessionType"] = "Background".into();
            }
            Ok(Job { label, plist })
        };
        let mut jobs = vec![make("images", &["images", "update"], Some(300))?];
        for slot in &config.slots {
            jobs.push(make(
                &format!("slot.{}", slot.name),
                &["slot", "run", &slot.name],
                None,
            )?);
        }
        Ok(Self {
            domain,
            directory,
            prefix,
            jobs,
        })
    }

    pub fn retired(&self) -> Result<Vec<(String, PathBuf)>> {
        let entries = match fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(error) => return Err(error.into()),
        };
        let mut retired = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(label) = name.to_str().and_then(|name| name.strip_suffix(".plist")) else {
                continue;
            };
            if label.starts_with(&format!("{}.slot.", self.prefix))
                && !self.jobs.iter().any(|job| job.label == label)
            {
                ensure!(
                    entry.file_type()?.is_file(),
                    "service definition must be a regular file"
                );
                retired.push((label.to_owned(), entry.path()));
            }
        }
        retired.sort();
        Ok(retired)
    }
}

#[cfg(target_os = "macos")]
pub fn write_job(job: &Job, path: &Path) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let xml = crate::cmd::Cmd::new("/usr/bin/plutil")
        .args(["-convert", "xml1", "-o", "-", "-"])
        .stdin(serde_json::to_vec(&job.plist)?)
        .run()?
        .stdout;
    let temporary = path.with_extension(format!("plist.{}.new", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| {
        file.write_all(xml.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "macos")]
pub(crate) fn loaded(target: &str) -> Result<bool> {
    let output = crate::signals::unblocked(&mut std::process::Command::new("/bin/launchctl"))
        .args(["print", target])
        .output()?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(113) => Ok(false),
        _ => anyhow::bail!(
            "cannot inspect {target}: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

#[cfg(target_os = "macos")]
// [spec:ars:req:crabapple.host.service]
pub fn install(config: &Config, services: &Services) -> Result<()> {
    use crate::{cmd::Cmd, info};
    use std::os::unix::fs::DirBuilderExt;

    let uid = nix::unistd::getuid();
    ensure!(
        uid == nix::unistd::geteuid(),
        "service installation rejects setuid execution"
    );
    ensure!(
        services.domain != "system" || uid.is_root(),
        "system-domain installation requires an administrator; use install --print to inspect definitions"
    );
    let retired = services.retired()?;
    let mut existing = Vec::new();
    for job in &services.jobs {
        let target = format!("{}/{}", services.domain, job.label);
        let present = loaded(&target)?;
        if present {
            let path = services.directory.join(format!("{}.plist", job.label));
            let prior = Cmd::new("/usr/bin/plutil")
                .args(["-convert", "json", "-o", "-"])
                .arg(&path)
                .run()?
                .stdout;
            ensure!(
                serde_json::from_str::<Value>(&prior)? == job.plist,
                "{target} has different launch arguments or grants; drain and unload it before replacing its definition"
            );
        }
        existing.push(present);
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(config.state_dir.join("logs"))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&services.directory)?;
    for (job, present) in services.jobs.iter().zip(existing) {
        let path = services.directory.join(format!("{}.plist", job.label));
        if !present {
            write_job(job, &path)?;
            Cmd::new("/bin/launchctl")
                .args(["bootstrap", &services.domain])
                .arg(&path)
                .run()?;
        }
        info!("{}: configured", job.label);
    }
    for (label, path) in retired {
        let target = format!("{}/{label}", services.domain);
        let slot = label
            .strip_prefix(&format!("{}.slot.", services.prefix))
            .context("invalid retired slot label")?;
        retirement::drain(config, slot, &target)?;
        fs::remove_file(path)?;
        info!("{label}: removed after drain");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config::parse(
            r#"
backend = "crabapple"
state_dir = "/private/arsonist state"
[crabapple]
executable = "/Applications/Crabapple.app/Contents/MacOS/crabapple"
[pools.macos]
image = "macos-image"
count = 2
memory = "8G"
tags = ["queue=macos"]
"#,
            Path::new("/private/arsonist & config.toml"),
            4,
        )
        .unwrap()
    }

    // [spec:ars:req:crabapple.host.service/test]
    #[test]
    fn service_arguments_preserve_paths_and_slot_inventory() {
        let config = config();
        let services = Services::new(
            &config,
            Path::new("/Applications/Arsonist Host/arsonist"),
            501,
            Path::new("/Users/test"),
        )
        .unwrap();
        assert_eq!(services.domain, "system");
        assert_eq!(services.directory, Path::new("/Library/LaunchDaemons"));
        assert_eq!(services.jobs.len(), 3);
        assert_eq!(services.jobs[0].plist["StartInterval"], 300);
        let slot = &services.jobs[1].plist;
        assert_eq!(
            slot["ProgramArguments"],
            json!([
                "/Applications/Arsonist Host/arsonist",
                "--config",
                "/private/arsonist & config.toml",
                "slot",
                "run",
                "macos-1"
            ])
        );
        assert_eq!(slot["KeepAlive"], json!({"SuccessfulExit": false}));
        assert_eq!(slot["ExitTimeOut"], 0);
        assert_eq!(slot["Umask"], 63);
        assert!(slot.get("UserName").is_none());
        assert!(slot.get("EnvironmentVariables").is_none());
    }

    // [spec:ars:req:crabapple.host.service/test]
    #[test]
    fn user_services_target_only_the_current_domain() {
        let mut config = config();
        config.crabapple.as_mut().unwrap().service_domain = ServiceDomain::User;
        let services = Services::new(
            &config,
            Path::new("/opt/arsonist"),
            501,
            Path::new("/Users/test"),
        )
        .unwrap();
        assert_eq!(services.domain, "user/501");
        assert_eq!(
            services.directory,
            Path::new("/Users/test/Library/LaunchAgents")
        );
        assert_eq!(
            services.jobs[1].plist["LimitLoadToSessionType"],
            "Background"
        );
        assert!(
            Services::new(
                &config,
                Path::new("/opt/arsonist"),
                0,
                Path::new("/Users/test")
            )
            .is_err()
        );
    }

    // [spec:ars:req:crabapple.host.service/test]
    #[cfg(target_os = "macos")]
    #[test]
    fn definitions_roundtrip_and_retire_only_owned_slots() {
        use std::{
            os::unix::fs::PermissionsExt,
            time::{SystemTime, UNIX_EPOCH},
        };

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("arsonist-services-{}-{nonce}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let config = config();
        let mut services = Services::new(
            &config,
            Path::new("/opt/arsonist"),
            501,
            Path::new("/Users/test"),
        )
        .unwrap();
        services.directory = directory.clone();
        for job in &services.jobs {
            let path = directory.join(format!("{}.plist", job.label));
            write_job(job, &path).unwrap();
            let first = fs::read(&path).unwrap();
            write_job(job, &path).unwrap();
            assert_eq!(fs::read(&path).unwrap(), first);
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let json = crate::cmd::Cmd::new("/usr/bin/plutil")
                .args(["-convert", "json", "-o", "-"])
                .arg(&path)
                .run()
                .unwrap()
                .stdout;
            assert_eq!(serde_json::from_str::<Value>(&json).unwrap(), job.plist);
        }
        let foreign = directory.join("nu.necessary.arsonist.other.slot.macos-2.plist");
        fs::write(&foreign, "foreign service").unwrap();
        assert!(services.retired().unwrap().is_empty());
        let removed = services.jobs.pop().unwrap();
        assert_eq!(
            services.retired().unwrap(),
            vec![(
                removed.label.clone(),
                directory.join(format!("{}.plist", removed.label))
            )]
        );
        assert_eq!(fs::read_to_string(foreign).unwrap(), "foreign service");
        fs::remove_dir_all(directory).unwrap();
    }
}
