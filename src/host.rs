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
use crate::disks::ext4_usage;
use crate::elf;
#[cfg(target_os = "linux")]
use crate::firecracker;
use crate::registry::{Credential, Credentials};
use crate::slot::cache_paths;
use crate::{images, info, systemd, warn};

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
            for (name, text) in systemd::host_units(&exe, &config.path, config) {
                println!("# {name}\n{text}");
            }
            Ok(())
        }
        (_, false) => {
            #[cfg(target_os = "linux")]
            {
                let report = crate::proxmox::detect_proxmox_host();
                if report.is_proxmox_ve {
                    info!(
                        "Proxmox VE host detected: bridges=[{}], kvm={}, headroom={} vCPUs / {} MiB free RAM (/etc/pve untouched)",
                        report.vmbr_bridges.join(", "),
                        report.kvm_available,
                        report.host_cpus,
                        report.available_memory_mib
                    );
                }
            }
            systemd::install(config)
        }
    }
}

/// Prints read-only host readiness diagnostics including Proxmox VE coexistence,
/// `vmbr*` uplink bridges, `/dev/kvm`, and memory/vCPU headroom.
// [spec:ars:req:proxmox.kvm.coexistence]
pub fn doctor(config_path: &Path) -> Result<()> {
    let loaded = Config::load(config_path).ok();
    let report = crate::proxmox::detect_proxmox_host();
    print!(
        "{}",
        crate::proxmox::format_doctor_report(&report, loaded.as_ref())
    );
    Ok(())
}

/// Install what a host needs, and an example config if there is none.
/// `init` replaces the guest init this build carries.
// [spec:ars:req:host.operations.setup]
pub fn setup(config_path: &Path, init: Option<&Path>) -> Result<()> {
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
        install_init(init)?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if let Some(init) = init {
        warn!(
            "ignoring --init {}: only Linux guests boot it",
            init.display()
        );
    }
    #[cfg(target_os = "macos")]
    {
        crate::backend::Backend::Crabapple.check_host()?;
        if init.is_some() || elf::BUILT_WITH_INIT.is_some() {
            install_init(init)?;
        }
    }
    #[cfg(target_os = "windows")]
    crate::backend::Backend::WindowsContainer.check_host()?;

    let dir = config_path.parent().unwrap_or(Path::new("."));
    #[cfg(windows)]
    crate::windows::service::secure_host_dirs(config_path, None)?;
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
    #[cfg(target_os = "linux")]
    if let Ok(config) = Config::load(config_path)
        && config.backend == Backend::WindowsKvm
    {
        check_windows_kvm_prerequisites(&config)?;
    }
    #[cfg(target_os = "linux")]
    if let Ok(config) = Config::load(config_path)
        && config.mesh.is_some()
    {
        arsonist_mesh::wireguard::report_setup();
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
        if let Some(config) = &loaded {
            crate::windows::service::secure_host_dirs(config_path, Some(&config.state_dir))?;
        }
        crate::windows::service::check_setup_prerequisites(loaded.as_ref())?;
    }
    Ok(())
}

/// Put the guests' init beside this executable: `from`, else the one this
/// build carries. A build that carries none only checks the one there.
// [spec:ars:req:macos-linux.guest-init.aarch64-bundle]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn install_init(from: Option<&Path>) -> Result<()> {
    let dest = elf::init_path(None)?;
    let init = match (from, elf::BUILT_WITH_INIT) {
        (Some(from), _) => fs::read(from).with_context(|| format!("reading {}", from.display()))?,
        (None, Some(init)) => init.to_vec(),
        (None, None) => {
            match elf::load_init(Some(&dest), elf::default_linux_platform()) {
                Ok(_) => info!("guest init {}", elf::describe_init(&dest)),
                Err(e) => warn!(
                    "{e:#}; this arsonist was built without an init to install, \
                     so pass one with `arsonist setup --init PATH`"
                ),
            }
            return Ok(());
        }
    };
    let installed = elf::install_init(&init, &dest, elf::default_linux_platform())
        .with_context(|| format!("installing the guest init at {}", dest.display()))?;
    let verb = if installed { "installed" } else { "kept" };
    info!("{verb} guest init {}", elf::describe_init(&dest));
    Ok(())
}

/// Candidate Debian/Ubuntu/Fedora/Arch paths for UEFI Secure Boot OVMF firmware.
pub const OVMF_CODE_CANDIDATES: &[&str] = &[
    "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
    "/usr/share/OVMF/OVMF_CODE_4M.ms.fd",
    "/usr/share/OVMF/OVMF_CODE.secboot.fd",
    "/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd",
    "/usr/share/edk2-ovmf/x64/OVMF_CODE.secboot.4m.fd",
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
];

pub const OVMF_VARS_CANDIDATES: &[&str] = &[
    "/usr/share/OVMF/OVMF_VARS_4M.ms.fd",
    "/usr/share/OVMF/OVMF_VARS_4M.fd",
    "/usr/share/OVMF/OVMF_VARS.ms.fd",
    "/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd",
    "/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd",
];

pub fn resolve_ovmf_pair(
    configured_code: Option<&Path>,
    configured_vars: Option<&Path>,
) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let code = match configured_code {
        Some(p) if p.is_file() => p.to_path_buf(),
        Some(p) => bail!("windows_kvm.ovmf_code not found at {}", p.display()),
        None => OVMF_CODE_CANDIDATES
            .iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .map(Path::to_path_buf)
            .with_context(|| {
                format!(
                    "OVMF firmware code image not found (checked {}); install `ovmf`",
                    OVMF_CODE_CANDIDATES.join(", ")
                )
            })?,
    };
    let vars = match configured_vars {
        Some(p) if p.is_file() => p.to_path_buf(),
        Some(p) => bail!("windows_kvm.ovmf_vars not found at {}", p.display()),
        None => OVMF_VARS_CANDIDATES
            .iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .map(Path::to_path_buf)
            .with_context(|| {
                format!(
                    "OVMF firmware vars template not found (checked {}); install `ovmf`",
                    OVMF_VARS_CANDIDATES.join(", ")
                )
            })?,
    };
    Ok((code, vars))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsKvmPrereqs {
    pub kvm_device: bool,
    pub vhost_vsock_device: bool,
    pub qemu: bool,
    pub qemu_img: bool,
    pub ovmf_code: bool,
    pub ovmf_vars: bool,
    pub swtpm: bool,
    pub mkfs_ntfs: bool,
}

// [spec:ars:req:windows-kvm.host.platform]
pub fn validate_windows_kvm_prereqs(prereqs: &WindowsKvmPrereqs) -> Result<()> {
    let mut missing = Vec::new();
    if !prereqs.kvm_device {
        missing.push("/dev/kvm");
    }
    if !prereqs.vhost_vsock_device {
        missing.push("/dev/vhost-vsock (load `vhost_vsock` kernel module)");
    }
    if !prereqs.qemu {
        missing.push("qemu-system-x86_64");
    }
    if !prereqs.qemu_img {
        missing.push("qemu-img");
    }
    if !prereqs.ovmf_code {
        missing.push("OVMF code firmware (install `ovmf`)");
    }
    if !prereqs.ovmf_vars {
        missing.push("OVMF vars firmware template (install `ovmf`)");
    }
    if !prereqs.swtpm {
        missing.push("swtpm");
    }
    if !prereqs.mkfs_ntfs {
        missing.push("mkfs.ntfs (install `ntfs-3g`)");
    }
    if !missing.is_empty() {
        bail!("windows-kvm prerequisites missing: {}", missing.join(", "));
    }
    Ok(())
}

/// What this host has of what `windows-kvm` needs.
// [spec:ars:req:windows-kvm.host.platform]
pub fn windows_kvm_prereqs(config: &Config) -> WindowsKvmPrereqs {
    let kvm = &config.windows_kvm;
    let ovmf = resolve_ovmf_pair(kvm.ovmf_code.as_deref(), kvm.ovmf_vars.as_deref());
    WindowsKvmPrereqs {
        kvm_device: Path::new("/dev/kvm").exists(),
        vhost_vsock_device: Path::new("/dev/vhost-vsock").exists(),
        qemu: kvm.qemu.is_file(),
        qemu_img: kvm.qemu_img.is_file(),
        ovmf_code: ovmf.is_ok(),
        ovmf_vars: ovmf.is_ok(),
        swtpm: kvm.swtpm.is_file(),
        mkfs_ntfs: kvm.mkfs_ntfs.is_file(),
    }
}

// [spec:ars:req:windows-kvm.host.platform]
pub fn check_windows_kvm_prerequisites(config: &Config) -> Result<()> {
    validate_windows_kvm_prereqs(&windows_kvm_prereqs(config))?;
    info!(
        "verified windows-kvm host prerequisites (KVM, vhost-vsock, QEMU, OVMF, swtpm, mkfs.ntfs)"
    );
    Ok(())
}

/// How `status` names the sandbox daemon: stopped, or running with its
/// readiness, or running an API this arsonist does not support.
// [spec:ars:req:sandbox.daemon.readiness]
fn describe_daemon(health: Result<arsonist_client::HealthStatus>) -> String {
    match health {
        Ok(h) if h.ready => format!("running ({} active), ready", h.active_runs),
        Ok(h) => {
            let problems: Vec<String> = h.problems.iter().map(|p| p.to_string()).collect();
            format!(
                "running ({} active), not ready: {}",
                h.active_runs,
                problems.join("; ")
            )
        }
        Err(err) => match err.downcast_ref::<arsonist_client::UnsupportedDaemon>() {
            Some(old) => format!(
                "running arsonist {} with API {}, which this arsonist does not support",
                old.health.version, old.health.api_version
            ),
            None => "stopped".into(),
        },
    }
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
// [spec:ars:req:images.local.status]
pub fn status(config: &Config) -> Result<()> {
    for linux_platform in config.linux_platforms() {
        let kernel = images::current_kernel(config, linux_platform)?;
        println!(
            "kernel  ({linux_platform}) {}",
            kernel.map_or_else(
                || format!("{}, not converted yet", config.kernel.image),
                |k| k.meta.image
            )
        );
    }
    if !config.linux_platforms().is_empty() || config.stacks.is_some() {
        let init = elf::init_path(config.linux_init_path())?;
        println!("init    {}", elf::describe_init(&init));
    }
    for pool in config.pools.values() {
        let platform = config.pool_platform(pool);
        let image = images::current_image(config, &pool.image, platform)?;
        println!(
            "pool    {}: {} x {} vCPU, {} GiB ({platform})",
            pool.name,
            pool.count,
            pool.vcpus(),
            pool.memory_mib() / 1024,
        );
        println!(
            "        image {}",
            image.map_or_else(
                || format!("{}, not converted yet", pool.image),
                |i| images::describe(&i.meta)
            )
        );
    }
    println!();
    let pool_images = config.pool_image_platforms();
    let extra_images: Vec<_> = images::list_installed(config)?
        .into_iter()
        .filter(|(dir_name, _)| {
            !pool_images.iter().any(|&(img, platform)| {
                images::image_dir(config, img, platform)
                    .file_name()
                    .and_then(|n| n.to_str())
                    == Some(dir_name.as_str())
            })
        })
        .collect();
    if !extra_images.is_empty() {
        for (_dir, meta) in &extra_images {
            println!("image   {}", images::describe(meta));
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
        } else if config.backend == Backend::WindowsKvm {
            match crate::windows_kvm::cache::cache_disk_bytes(config, slot) {
                Some(bytes) => format!("{} GiB NTFS", bytes >> 30),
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
        let daemon =
            describe_daemon(crate::sandbox::daemon::Client::new(sb.socket.clone()).health());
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
    if config.backend == Backend::WindowsKvm {
        let snaps = crate::windows_kvm::snapshot::list_all(config)?;
        let ready = snaps.iter().filter(|s| s.ready).count();
        let state_mib: u64 = snaps.iter().map(|s| s.state_bytes >> 20).sum();
        println!(
            "snaps   {ready} ready ({:.1} GiB state)",
            state_mib as f64 / 1024.0
        );
    }
    #[cfg(target_os = "linux")]
    if config.stacks.is_some() {
        println!();
        match crate::stack::ops::status_lines(config) {
            Ok(lines) => lines.iter().for_each(|line| println!("{line}")),
            Err(e) => println!("stacks  unreadable: {e:#}"),
        }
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
        #[cfg(windows)]
        if crate::config::is_default_config_dir(dir) {
            crate::config::ensure_host_dir(dir)?;
        }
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
    use anyhow::ensure;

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

    // [spec:ars:req:windows-kvm.host.platform/test]
    #[test]
    fn windows_kvm_prereq_validation_reports_missing_tools() {
        let ok = WindowsKvmPrereqs {
            kvm_device: true,
            vhost_vsock_device: true,
            qemu: true,
            qemu_img: true,
            ovmf_code: true,
            ovmf_vars: true,
            swtpm: true,
            mkfs_ntfs: true,
        };
        validate_windows_kvm_prereqs(&ok).unwrap();

        let bad = WindowsKvmPrereqs {
            vhost_vsock_device: false,
            swtpm: false,
            mkfs_ntfs: false,
            ..ok
        };
        let err = validate_windows_kvm_prereqs(&bad).unwrap_err().to_string();
        assert!(err.contains("vhost-vsock"), "{err}");
        assert!(err.contains("swtpm"), "{err}");
        assert!(err.contains("mkfs.ntfs"), "{err}");
    }

    // [spec:ars:req:windows-kvm.host.platform/test]
    #[test]
    fn configured_firmware_is_used_or_named_missing() -> Result<()> {
        struct Found {
            both: Result<(std::path::PathBuf, std::path::PathBuf)>,
            without_vars: String,
            without_code: String,
            ready: (bool, bool),
            unready: (bool, bool),
            dir: arsonist_base::testing::TempDir,
        }
        fn produce() -> Found {
            let dir = arsonist_base::testing::temp_dir("ovmf");
            let (code, vars) = (dir.join("code.fd"), dir.join("vars.fd"));
            std::fs::write(&code, b"code").unwrap();
            std::fs::write(&vars, b"vars").unwrap();
            let absent = dir.join("absent.fd");
            let error = |code: &Path, vars: &Path| match resolve_ovmf_pair(Some(code), Some(vars)) {
                Ok(pair) => format!("found {pair:?}"),
                Err(e) => e.to_string(),
            };
            let prereqs = |vars: &Path| {
                let mut config = Config::parse("[sandbox]\n", Path::new("config.toml"), 8).unwrap();
                config.windows_kvm.ovmf_code = Some(code.clone());
                config.windows_kvm.ovmf_vars = Some(vars.to_path_buf());
                let found = windows_kvm_prereqs(&config);
                (found.ovmf_code, found.ovmf_vars)
            };
            Found {
                both: resolve_ovmf_pair(Some(&code), Some(&vars)),
                without_vars: error(&code, &absent),
                without_code: error(&absent, &vars),
                ready: prereqs(&vars),
                unready: prereqs(&absent),
                dir,
            }
        }
        fn check(
            Found {
                both,
                without_vars,
                without_code,
                ready,
                unready,
                dir,
            }: Found,
        ) -> Result<()> {
            ensure!(both? == (dir.join("code.fd"), dir.join("vars.fd")));
            let absent = dir.join("absent.fd").display().to_string();
            ensure!(
                without_vars == format!("windows_kvm.ovmf_vars not found at {absent}"),
                "{without_vars}"
            );
            ensure!(
                without_code == format!("windows_kvm.ovmf_code not found at {absent}"),
                "{without_code}"
            );
            ensure!(ready == (true, true) && unready == (false, false));
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:sandbox.daemon.readiness/test]
    #[test]
    fn status_says_why_the_daemon_is_unusable() -> Result<()> {
        struct Described {
            ready: String,
            unready: String,
            unsupported: String,
            stopped: String,
        }
        fn produce() -> Described {
            let health = |ready: bool| -> arsonist_client::HealthStatus {
                serde_json::from_value(serde_json::json!({
                    "ok": true, "version": "0.0.9", "api_version": 1, "active_runs": 3, "ready": ready,
                    "problems": [
                        { "check": "kernel", "message": "none is installed" },
                        { "check": "capacity", "message": "every slot is taken" },
                    ],
                }))
                .unwrap()
            };
            let old = arsonist_client::UnsupportedDaemon {
                health: health(true),
            };
            Described {
                ready: describe_daemon(Ok(health(true))),
                unready: describe_daemon(Ok(health(false))),
                unsupported: describe_daemon(Err(old.into())),
                stopped: describe_daemon(Err(anyhow::anyhow!("no such socket"))),
            }
        }
        fn check(
            Described {
                ready,
                unready,
                unsupported,
                stopped,
            }: Described,
        ) -> Result<()> {
            ensure!(ready == "running (3 active), ready", "{ready}");
            let why = "kernel: none is installed; capacity: every slot is taken";
            ensure!(
                unready == format!("running (3 active), not ready: {why}"),
                "{unready}"
            );
            ensure!(
                unsupported.starts_with("running arsonist 0.0.9 with API 1,"),
                "{unsupported}"
            );
            ensure!(stopped == "stopped", "{stopped}");
            Ok(())
        }
        check(produce())
    }
}
