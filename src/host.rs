//! Host commands that are not the slot loop: setup, status, registry login.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::cmd::Cmd;
use crate::config::{Config, DEFAULT_CONFIG_PATH};
use crate::registry::{Credential, Credentials};
use crate::slot::{cache_paths, ext4_usage};
#[cfg(target_os = "linux")]
use crate::{firecracker, warn};
use crate::{images, info, systemd};

#[cfg(target_os = "linux")]
const BIN_DIR: &str = "/usr/local/bin";
#[cfg(target_os = "linux")]
const APT_PACKAGES: &[&str] = &["e2fsprogs", "erofs-utils", "iproute2", "nftables"];
#[cfg(target_os = "linux")]
const EXAMPLE_CONFIG: &str = include_str!("../config.example.toml");
#[cfg(target_os = "macos")]
const EXAMPLE_CONFIG: &str = include_str!("../config.macos.example.toml");

pub fn install(config: &Config, print: bool) -> Result<()> {
    config.backend.check_host()?;
    #[cfg(target_os = "linux")]
    {
        if print {
            let exe = std::env::current_exe()?;
            for (name, text) in systemd::render_units(&exe, &config.path) {
                println!("# {name}\n{text}");
            }
            Ok(())
        } else {
            systemd::install(config)
        }
    }
    #[cfg(target_os = "macos")]
    {
        let uid = nix::unistd::getuid();
        let user = nix::unistd::User::from_uid(uid)?.context("host user has no account record")?;
        let services = crate::launchd::Services::new(
            config,
            &std::env::current_exe()?,
            uid.as_raw(),
            &user.dir,
        )?;
        if print {
            for job in &services.jobs {
                println!("{}", serde_json::to_string_pretty(&job.plist)?);
            }
            Ok(())
        } else {
            crate::launchd::install(config, &services)
        }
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

    let dir = config_path.parent().unwrap_or(Path::new("/"));
    fs::create_dir_all(dir)?;
    if config_path == Path::new(DEFAULT_CONFIG_PATH) {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(config_path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::ensure!(
                fs::symlink_metadata(config_path)?.file_type().is_file(),
                "configuration must be a regular file"
            );
            info!("kept existing configuration at {}", config_path.display());
            return Ok(());
        }
        Err(error) => return Err(error).context("creating host configuration"),
    };
    file.write_all(EXAMPLE_CONFIG.as_bytes())?;
    file.sync_all()?;
    info!(
        "wrote {} from the example. Edit it, put the agent token in the token_file, log in to the registries with `arsonist auth login`, then run `arsonist install`.",
        config_path.display()
    );
    Ok(())
}

fn unit_state(slot: &str) -> String {
    Cmd::new("systemctl")
        .args(["is-active", &systemd::slot_unit(slot)])
        .ok_codes(&[1, 3, 4])
        .run()
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

// [spec:ars:req:host.operations]
pub fn status(config: &Config) -> Result<()> {
    config.backend.check_host()?;
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    if config.backend == crate::backend::Backend::Crabapple {
        return crate::apple::status::show(config);
    }
    let kernel = images::current_version(&images::kernel_dir(config))?;
    println!(
        "kernel  {}",
        kernel.map_or_else(
            || format!("{}, not converted yet", config.kernel.image),
            |k| k.meta.image
        )
    );
    for pool in config.pools.values() {
        let image = images::current_version(&images::image_dir(config, &pool.image))?;
        println!(
            "pool    {}: {} x {} vCPU, {} GiB, tags {}",
            pool.name,
            pool.count,
            pool.vcpus(),
            pool.memory_mib() / 1024,
            pool.tags.join(",")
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
    for slot in &config.slots {
        let disk = cache_paths(config, slot).disk;
        let cache = if disk.exists() {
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
            unit_state(&slot.name)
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
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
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

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod tests {
    use super::*;

    // [spec:ars:req:crabapple.host.platform/test]
    #[test]
    fn setup_preserves_configuration_and_rejects_redirects() {
        let directory = std::env::temp_dir().join(format!("arsonist-setup-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("config.toml");
        setup(&path).unwrap();
        let mut config = Config::load(&path).unwrap();
        assert_eq!(config.backend, crate::backend::Backend::Crabapple);
        assert_eq!(config.slots.len(), 1);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let edited = EXAMPLE_CONFIG.replace("count = 1", "count = 0");
        fs::write(&path, &edited).unwrap();
        setup(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), edited);
        let redirected = directory.join("redirected.toml");
        std::os::unix::fs::symlink(&path, &redirected).unwrap();
        assert!(setup(&redirected).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), edited);
        config.state_dir = directory.clone();
        let slot = &config.slots[0];
        let cache = crate::slot::cache_paths(&config, slot).disk;
        fs::create_dir(cache.parent().unwrap()).unwrap();
        fs::write(&cache, b"unrelated Linux cache").unwrap();
        assert!(crate::slot::reset_cache(&config, slot).is_err());
        assert_eq!(fs::read(&cache).unwrap(), b"unrelated Linux cache");
        let network = &config.network;
        let address = network.subnet.slot(0).unwrap();
        for result in [
            crate::net::network_up(network.subnet, network.uplink.as_deref()),
            crate::net::network_down(),
            crate::net::tap_up(&address, nix::unistd::getuid().as_raw()),
            crate::net::tap_down(&address),
        ] {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("Firecracker requires")
            );
        }
        fs::remove_dir_all(directory).unwrap();
    }
}
