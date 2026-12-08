//! Host commands that are not the slot loop: setup, status, registry login.

use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::backend::Backend;
use crate::cmd::Cmd;
use crate::config::Config;
#[cfg(unix)]
use crate::config::DEFAULT_CONFIG_PATH;
#[cfg(target_os = "linux")]
use crate::firecracker;
use crate::registry::{Credential, Credentials};
use crate::slot::{cache_paths, ext4_usage};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::warn;
use crate::{images, info, systemd};

#[cfg(target_os = "linux")]
const BIN_DIR: &str = "/usr/local/bin";
#[cfg(target_os = "linux")]
const APT_PACKAGES: &[&str] = &["e2fsprogs", "erofs-utils", "iproute2", "nftables"];
#[cfg(target_os = "linux")]
const EXAMPLE_CONFIG: &str = include_str!("../config.example.toml");
#[cfg(target_os = "macos")]
const EXAMPLE_CONFIG: &str = include_str!("../config.macos.example.toml");
#[cfg(target_os = "windows")]
const EXAMPLE_CONFIG: &str = include_str!("../config.windows.example.toml");

pub fn install(config: &Config, print: bool) -> Result<()> {
    let exe = std::env::current_exe()?;
    match (config.backend, print) {
        #[cfg(target_os = "macos")]
        (Backend::Crabapple, true) => {
            for (label, plist) in crate::launchd::render(&exe, config)? {
                println!("# {label}\n{}", serde_json::to_string_pretty(&plist)?);
            }
            Ok(())
        }
        #[cfg(target_os = "macos")]
        (Backend::Crabapple, false) => crate::launchd::install(config),
        (Backend::WindowsContainer | Backend::WindowsHyperv, true) => {
            for spec in crate::windows::service::render_services(&exe, config)? {
                println!("# {}\n{}", spec.name, serde_json::to_string_pretty(&spec)?);
            }
            Ok(())
        }
        #[cfg(windows)]
        (Backend::WindowsContainer | Backend::WindowsHyperv, false) => {
            crate::windows::service::install(config)
        }
        (_, true) => {
            for (name, text) in systemd::render_units(&exe, &config.path, config.sandbox.is_some())
            {
                println!("# {name}\n{text}");
            }
            Ok(())
        }
        (_, false) => systemd::install(config),
    }
}

/// Install what a host needs, and an example config if there is none.
// [spec:ars:req:host.operations.setup]
pub fn setup(config_path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::backend::Backend::Firecracker.check_host()?;
        if !Path::new("/dev/kvm").exists() {
            bail!(
                "/dev/kvm is missing: enable virtualisation in the firmware, or nested virtualisation on the hypervisor"
            );
        }
        if Cmd::new("apt-get").arg("--version").succeeds() {
            Cmd::new("apt-get").arg("update").run()?;
            Cmd::new("apt-get")
                .args(["install", "-y"])
                .args(APT_PACKAGES)
                .run()?;
            info!("installed {}", APT_PACKAGES.join(", "));
        } else {
            warn!(
                "no apt-get; install these yourself: {}",
                APT_PACKAGES.join(", ")
            );
        }
        firecracker::install(Path::new(BIN_DIR))?;
    }
    #[cfg(target_os = "macos")]
    crate::backend::Backend::Crabapple.check_host()?;
    #[cfg(target_os = "windows")]
    crate::backend::Backend::WindowsContainer.check_host()?;

    let dir = config_path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if config_path == Path::new(DEFAULT_CONFIG_PATH) {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    if !config_path.exists() {
        fs::write(config_path, EXAMPLE_CONFIG)?;
        info!(
            "wrote {} from the example. Edit it, put the agent token in the token_file, log in to the registries with `arsonist auth login`, then run `arsonist install`.",
            config_path.display()
        );
    }
    #[cfg(target_os = "macos")]
    if let Ok(config) = Config::load(config_path)
        && config.backend == Backend::Crabapple
    {
        check_macos_preflight(&config);
    }
    #[cfg(windows)]
    {
        let loaded = Config::load(config_path).ok();
        crate::windows::service::check_setup_prerequisites(loaded.as_ref())?;
    }
    Ok(())
}

/// Verify Crabapple's codesign XML grants only App Sandbox and Virtualization.
pub fn verify_crabapple_entitlements(xml: &str) -> Result<()> {
    let compact: String = xml.chars().filter(|c| !c.is_whitespace()).collect();
    if !compact.contains("<key>com.apple.security.app-sandbox</key><true/>") {
        bail!("missing com.apple.security.app-sandbox entitlement");
    }
    if !compact.contains("<key>com.apple.security.virtualization</key><true/>") {
        bail!("missing com.apple.security.virtualization entitlement");
    }
    if xml.matches("<key>").count() != 2 {
        bail!("unexpected extra entitlements; expected only app-sandbox and virtualization");
    }
    Ok(())
}

/// Required macOS slot UIDs across static pools and dynamic sandbox slots.
#[cfg(any(target_os = "macos", test))]
fn configured_slot_uids(config: &Config) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = config
        .slots
        .iter()
        .map(|s| (s.name.clone(), config.slot_uid(s)))
        .collect();
    if let Some(sb) = &config.sandbox {
        let base = config.slots.len() as u32;
        for offset in 0..sb.max_concurrent {
            out.push((
                format!("sandbox-{}", offset + 1),
                config.uid_base + base + offset,
            ));
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn check_macos_preflight(config: &Config) {
    let exe = &config.crabapple.executable;
    if !exe.is_file() {
        warn!(
            "Crabapple executable not found at {}; build and sign it with `sh crates/crabapple/package.sh`",
            exe.display()
        );
    } else {
        match Cmd::new("/usr/bin/codesign")
            .args(["-d", "--entitlements", ":-", "--xml"])
            .arg(exe)
            .run()
            .and_then(|o| verify_crabapple_entitlements(&o.stdout))
        {
            Ok(()) => info!("verified Crabapple entitlements at {}", exe.display()),
            Err(e) => warn!(
                "Crabapple at {} failed entitlement check: {e:#}",
                exe.display()
            ),
        }
    }
    let missing: Vec<String> = configured_slot_uids(config)
        .into_iter()
        .filter(|(_, uid)| {
            nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(*uid))
                .ok()
                .flatten()
                .is_none()
        })
        .map(|(name, uid)| format!("{name} (uid {uid})"))
        .collect();
    if !missing.is_empty() {
        warn!(
            "missing macOS user accounts for slots: {}; create them before `arsonist install`",
            missing.join(", ")
        );
    }
}

fn slot_state(config: &Config, slot: &str) -> String {
    #[cfg(target_os = "macos")]
    if config.backend == Backend::Crabapple {
        return crate::launchd::state(&crate::launchd::slot_label(slot));
    }
    #[cfg(windows)]
    if config.backend.is_windows() {
        return crate::windows::service::service_state(
            &crate::windows::service::slot_service_name(slot),
        );
    }
    let _ = config;
    Cmd::new("systemctl")
        .args(["is-active", &systemd::slot_unit(slot)])
        .ok_codes(&[1, 3, 4])
        .run()
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

// [spec:ars:req:host.operations]
pub fn status(config: &Config) -> Result<()> {
    if config.backend == Backend::Firecracker {
        let kernel = images::current_version(&images::kernel_dir(config))?;
        println!(
            "kernel  {}",
            kernel.map_or_else(
                || format!("{}, not converted yet", config.kernel.image),
                |k| k.meta.image
            )
        );
    }
    for pool in config.pools.values() {
        let image = images::current_version(&images::image_dir(config, &pool.image))?;
        println!(
            "pool    {}: {} x {} vCPU, {} GiB",
            pool.name,
            pool.count,
            pool.vcpus(),
            pool.memory_mib() / 1024,
        );
        println!(
            "        image {}",
            image.map_or_else(
                || format!("{}, not converted yet", pool.image),
                |i| i.meta.image
            )
        );
    }
    println!();
    let pool_images: std::collections::HashSet<&str> = config.pool_images().into_iter().collect();
    let extra_images: Vec<_> = images::list_installed(config)?
        .into_iter()
        .filter(|(dir_name, _)| {
            !pool_images.iter().any(|img| {
                images::image_dir(config, img)
                    .file_name()
                    .and_then(|n| n.to_str())
                    == Some(dir_name.as_str())
            })
        })
        .collect();
    if !extra_images.is_empty() {
        for (_dir, meta) in &extra_images {
            println!("image   {}", meta.image);
        }
        println!();
    }
    for slot in &config.slots {
        let disk = cache_paths(config, slot).disk;
        let cache = if config.backend == Backend::Crabapple {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            {
                match crate::apple::cache_disk_bytes(config, slot) {
                    Some(bytes) => format!("{} GiB image", bytes >> 30),
                    None => "none yet".into(),
                }
            }
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            {
                "in the guest".into()
            }
        } else if config.backend.is_windows() {
            match crate::windows::cache::cache_disk_bytes(config, slot) {
                Some(bytes) => format!("{} GiB VHDX", bytes >> 30),
                None => "none yet".into(),
            }
        } else if disk.exists() {
            match ext4_usage(&disk) {
                Ok((used, total)) => format!("{}/{} GiB used", used >> 30, total >> 30),
                Err(_) => "unreadable".into(),
            }
        } else {
            "none yet".into()
        };
        println!(
            "{:<24} {:<12} cache {cache}",
            slot.name,
            slot_state(config, &slot.name)
        );
    }
    if let Some(sb) = &config.sandbox {
        println!();
        let daemon = match crate::sandbox::daemon::Client::new(sb.socket.clone()).health() {
            Ok(h) => format!("running ({} active)", h.active_runs),
            Err(_) => "stopped".into(),
        };
        let volumes = crate::sandbox::volumes::VolumeStore::new(&config.state_dir).list()?;
        let vol_mib: u64 = volumes.iter().map(|v| v.bytes >> 20).sum();
        println!(
            "sandbox {daemon}, {} volumes ({vol_mib} MiB), socket {}",
            volumes.len(),
            sb.socket.display()
        );
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if config.backend == Backend::Crabapple {
        let snaps = crate::apple::snapshot::list_all(config)?;
        let ready = snaps.iter().filter(|s| s.ready).count();
        let state_mib: u64 = snaps.iter().map(|s| s.state_bytes >> 20).sum();
        println!(
            "snaps   {ready} ready ({:.1} GiB state)",
            state_mib as f64 / 1024.0
        );
    }
    if config.backend.is_windows() {
        let snaps = crate::windows::snapshot::list_all(config)?;
        let ready = snaps.iter().filter(|s| s.ready).count();
        let state_mib: u64 = snaps.iter().map(|s| s.state_bytes >> 20).sum();
        println!(
            "snaps   {ready} ready ({:.1} GiB state)",
            state_mib as f64 / 1024.0
        );
    }
    Ok(())
}

/// Store a registry password, read from stdin, in the auth file.
// [spec:ars:req:host.operations.registry-login]
pub fn login(auth_file: &Path, registry: &str, username: &str) -> Result<()> {
    let mut password = String::new();
    std::io::stdin().read_to_string(&mut password)?;
    let password = password.trim_end_matches(['\n', '\r']);
    if password.is_empty() {
        bail!("give the password or token on stdin");
    }
    let mut creds = Credentials::load(auth_file)?;
    creds.set(
        registry,
        Credential {
            username: username.into(),
            password: password.into(),
        },
    );
    if let Some(dir) = auth_file.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = auth_file.with_extension("json.new");
    let mut open = fs::OpenOptions::new();
    open.write(true).create(true).truncate(true);
    #[cfg(unix)]
    open.mode(0o600);
    let mut out = open
        .open(&tmp)
        .with_context(|| format!("{}", tmp.display()))?;
    std::io::Write::write_all(&mut out, creds.to_docker_config().as_bytes())?;
    drop(out);
    fs::rename(&tmp, auth_file)?;
    info!(
        "saved credentials for {registry} in {}",
        auth_file.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crabapple_entitlements_and_slot_uids_validate() {
        let valid = r#"<plist><dict>
            <key>com.apple.security.app-sandbox</key><true/>
            <key>com.apple.security.virtualization</key><true/>
        </dict></plist>"#;
        verify_crabapple_entitlements(valid).unwrap();

        let extra = r#"<plist><dict>
            <key>com.apple.security.app-sandbox</key><true/>
            <key>com.apple.security.virtualization</key><true/>
            <key>com.apple.security.network.client</key><true/>
        </dict></plist>"#;
        assert!(verify_crabapple_entitlements(extra).is_err());
        assert!(verify_crabapple_entitlements("<plist><dict/></plist>").is_err());

        let config = Config::parse(
            r#"
backend = "crabapple"
uid_base = 600
[runner]
command = ["/bin/true"]
[sandbox]
max_concurrent = 2
memory = "4G"
[pools.macos]
image = "ghcr.io/example/macos:latest"
count = 1
memory = "8G"
"#,
            Path::new("config.toml"),
            8,
        )
        .unwrap();
        assert_eq!(
            configured_slot_uids(&config),
            vec![
                ("macos-1".into(), 600),
                ("sandbox-1".into(), 601),
                ("sandbox-2".into(), 602),
            ]
        );
    }
}
