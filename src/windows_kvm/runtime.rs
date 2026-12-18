//! Linux KVM `Runtime` and `Boot` implementations for `backend = "windows-kvm"`,
//! reusing Linux `net::tap_up`/`nftables`, `bao-ssh-agent`, `AF_VSOCK`, and
//! `windows::protocol` / `windows::runtime::start_host_control_session`.

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
#[cfg(unix)]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use crate::config::{Config, Slot};
use crate::host::resolve_ovmf_pair;
use crate::images::{self, Version, windows as win_images};
use crate::net::SlotAddress;
use crate::protocol::VmInfo;
use crate::sandbox::network::{Ipv4Cidr, NetworkMode, ResolvedNetwork};
use crate::slot::prepare::ResolvedRunner;
use crate::slot::supervisor::{Boot, Runtime};
use crate::windows::protocol::{self, Cache, Job};
use crate::windows::runtime::{ControlHandle, HostEvent};
#[cfg(target_os = "linux")]
use crate::windows::runtime::{pack_files_tar, read_shared_files};
#[cfg(unix)]
use crate::windows_kvm::{
    cache,
    qmp::QmpClient,
    snapshot::{self, PreparedRestore, SnapshotKeyInput},
    vm::{ScsiDisk, qemu_version},
};
use crate::windows_kvm::{
    uvm,
    vm::{QemuConfig, QemuInstance, TapAttach},
    vsock,
};
use crate::{info, warn};

#[cfg(target_os = "linux")]
const BOOT_WAIT_TIMEOUT: Duration = Duration::from_secs(180);

/// Resolved Linux host networking plan for one `windows-kvm` boot.
// [spec:ars:req:windows-kvm.isolation.network]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkPlan {
    /// `--network none`: omit TAP and `virtio-net-pci` completely.
    None,
    /// `--network egress`: attach per-slot TAP under host `nftables` isolation.
    Egress { tap: String, mac: String },
    /// `--network allowlist`: per-slot TAP + default-deny `nftables` allowlist.
    Allowlist {
        tap: String,
        mac: String,
        allowed: Vec<Ipv4Cidr>,
        dns: Vec<Ipv4Addr>,
    },
}

/// Build the Linux host network enforcement plan for a `windows-kvm` boot.
// [spec:ars:req:windows-kvm.isolation.network]
pub fn plan_kvm_network(
    mode: &NetworkMode,
    slot_addr: &SlotAddress,
    dns: &[Ipv4Addr],
) -> Result<NetworkPlan> {
    let resolved = ResolvedNetwork::resolve(mode)?;
    match resolved {
        ResolvedNetwork::None => Ok(NetworkPlan::None),
        ResolvedNetwork::Egress => Ok(NetworkPlan::Egress {
            tap: slot_addr.tap.clone(),
            mac: slot_addr.guest_mac.clone(),
        }),
        ResolvedNetwork::Allowlist(allowed) => Ok(NetworkPlan::Allowlist {
            tap: slot_addr.tap.clone(),
            mac: slot_addr.guest_mac.clone(),
            allowed,
            dns: dns.to_vec(),
        }),
    }
}

impl NetworkPlan {
    pub fn tap_attach(&self) -> Option<TapAttach> {
        match self {
            Self::None => None,
            Self::Egress { tap, mac } | Self::Allowlist { tap, mac, .. } => Some(TapAttach {
                ifname: tap.clone(),
                mac: mac.clone(),
                fd: None,
            }),
        }
    }

    pub fn tap_name(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Egress { tap, .. } | Self::Allowlist { tap, .. } => Some(tap.as_str()),
        }
    }

    /// Apply TAP and optional per-slot `nftables` allowlist rules on Linux.
    // [spec:ars:req:windows-kvm.isolation.network]
    #[cfg(target_os = "linux")]
    pub fn apply(&self, slot_addr: &SlotAddress, uid: u32) -> Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Egress { .. } => crate::net::tap_up(slot_addr, uid),
            Self::Allowlist {
                tap, allowed, dns, ..
            } => {
                crate::net::tap_up(slot_addr, uid)?;
                crate::sandbox::network::apply_slot_allowlist(tap, allowed, dns)?;
                Ok(())
            }
        }
    }

    /// Remove per-slot `nftables` allowlist rules and TAP on Linux.
    // [spec:ars:req:windows-kvm.isolation.network]
    #[cfg(target_os = "linux")]
    pub fn teardown(&self, slot_addr: &SlotAddress) {
        match self {
            Self::None => {}
            Self::Egress { .. } => {
                let _ = crate::net::tap_down(slot_addr);
            }
            Self::Allowlist { tap, .. } => {
                let _ = crate::sandbox::network::remove_slot_allowlist(tap);
                let _ = crate::net::tap_down(slot_addr);
            }
        }
    }
}

pub fn now_utc_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Build the `windows::protocol::Job` sent over `AF_VSOCK` to `windows-guest`.
// [spec:ars:req:windows-kvm.lifecycle]
pub fn build_kvm_slot_job(
    config: &Config,
    slot: &Slot,
    image: &Version,
    resolved: &ResolvedRunner,
    files_tar_len: u64,
    ssh_agent: bool,
) -> Result<Job> {
    let cache = if config.cache.paths.is_empty() || config.pool(slot).cache.0 == 0 {
        None
    } else {
        Some(Cache {
            paths: config.cache.paths.clone(),
            reset_usage: config.cache.reset_usage,
        })
    };
    Ok(Job {
        env: resolved.env.clone(),
        command: resolved.command.clone(),
        working_dir: image.meta.working_dir.clone(),
        cache,
        files: files_tar_len,
        ssh_agent,
        stdio: false,
        bridges: Vec::new(),
        volumes: Vec::new(),
        info: Some(VmInfo {
            slot: slot.name.clone(),
            host: crate::slot::host_name(),
            image: image.meta.image.clone(),
            kernel: "windows-kvm".into(),
            arsonist: env!("CARGO_PKG_VERSION").into(),
        }),
        entropy_seed: Some(protocol::fresh_entropy_seed()?),
        utc_unix_secs: Some(now_utc_unix_secs()),
    })
}

pub fn boot_dir_for_slot(config: &Config, slot_name: &str) -> PathBuf {
    config.state_dir.join("jails").join(slot_name)
}

/// Copy an `OVMF_VARS.fd` template into `boot_dir/ovmf_vars.fd` so every boot
/// gets private writable UEFI NVRAM without mutating host or image templates.
pub fn copy_ovmf_vars(template: &Path, boot_dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(boot_dir)?;
    let dest = boot_dir.join("ovmf_vars.fd");
    fs::copy(template, &dest).with_context(|| {
        format!(
            "copying OVMF vars {} -> {}",
            template.display(),
            dest.display()
        )
    })?;
    Ok(dest)
}

/// Host supervisor runtime for static `windows-kvm` CI slots.
// [spec:ars:req:windows-kvm.lifecycle]
#[derive(Default)]
pub struct WindowsKvmRuntime {
    #[cfg(target_os = "linux")]
    ssh_transit: Option<(crate::config::SshAgent, Arc<bao_ssh_agent::Transit>)>,
    #[cfg(target_os = "linux")]
    ssh_bg: Option<bao_ssh_agent::Background>,
}

impl WindowsKvmRuntime {
    #[cfg(target_os = "linux")]
    fn ensure_ssh_agent_socket(
        &mut self,
        config: &Config,
        slot: &Slot,
        boot_dir: &Path,
    ) -> Result<Option<(PathBuf, bao_ssh_agent::Serving)>> {
        let Some(cfg) = &config.ssh_agent else {
            self.ssh_transit = None;
            return Ok(None);
        };
        if !self
            .ssh_transit
            .as_ref()
            .is_some_and(|(prev, _)| prev == cfg)
        {
            self.ssh_transit = Some((cfg.clone(), Arc::new(cfg.transit()?)));
        }
        if self.ssh_bg.is_none() {
            self.ssh_bg = Some(bao_ssh_agent::Background::new().context("starting ssh agent")?);
        }
        let (_, transit) = self.ssh_transit.as_ref().expect("initialized above");
        let bg = self.ssh_bg.as_ref().expect("initialized above");
        let sock = boot_dir.join("ssh-agent.sock");
        let _ = fs::remove_file(&sock);
        let store: Arc<dyn bao_ssh_agent::KeyStore> = transit.clone();
        let agent = bao_ssh_agent::Agent::new(store, &slot.name);
        let listener = std::os::unix::net::UnixListener::bind(&sock)
            .with_context(|| format!("binding {}", sock.display()))?;
        let serving = bg.serve(listener, agent)?;
        Ok(Some((sock, serving)))
    }
}

impl Runtime for WindowsKvmRuntime {
    type Boot = KvmBoot;

    // [spec:ars:req:windows-kvm.lifecycle]
    fn prepare(&mut self, config: &Config, slot: &Slot) -> Result<Option<Self::Boot>> {
        let pool = config.pool(slot);
        let Some(image) =
            images::current_image(config, &pool.image, crate::registry::Platform::WindowsAmd64)?
        else {
            return Ok(None);
        };
        #[cfg(target_os = "linux")]
        let resolved = crate::slot::prepare::resolve(config, slot, &image, &slot.name)?;
        let boot_dir = boot_dir_for_slot(config, &slot.name);
        let _ = fs::remove_dir_all(&boot_dir);
        fs::create_dir_all(&boot_dir)?;

        let uvm_plan = if uvm::is_container_image(&image) {
            let plan = uvm::plan_uvm_container(config, &image, &boot_dir)?;
            uvm::ensure_uvm_layer_disk(config, &plan, slot.index)?;
            uvm::prepare_sandbox_disk(config, &plan)?;
            Some(plan)
        } else {
            None
        };
        let vm_image = uvm_plan.as_ref().map(|p| &p.uvm_image).unwrap_or(&image);

        let overlay = win_images::prepare_kvm_boot_overlay(
            &config.windows_kvm.qemu_img,
            &vm_image.dir,
            &boot_dir,
        )?;
        let (ovmf_code, default_vars) = resolve_ovmf_pair(
            config.windows_kvm.ovmf_code.as_deref(),
            config.windows_kvm.ovmf_vars.as_deref(),
        )?;
        let vars_template = win_images::kvm_ovmf_vars(&vm_image.dir).unwrap_or(default_vars);
        let ovmf_vars = copy_ovmf_vars(&vars_template, &boot_dir)?;

        #[cfg(unix)]
        let cache_disk = cache::prepare_cache_disk(config, slot, &image.meta.image)?;
        #[cfg(unix)]
        let mut hot_attach_disks = Vec::new();
        #[cfg(unix)]
        if let Some(path) = cache_disk {
            hot_attach_disks.push(ScsiDisk {
                node_name: "cachedisk".into(),
                dev_id: "cache0".into(),
                path,
                format: "raw".into(),
                read_only: false,
                lun: 1,
            });
        }
        #[cfg(unix)]
        if let Some(plan) = &uvm_plan {
            hot_attach_disks.extend(uvm::uvm_container_scsi_disks(plan));
        }

        let slot_addr = config.network.subnet.slot(slot.index)?;
        #[cfg(unix)]
        let restore = qemu_version(&config.windows_kvm.qemu)
            .ok()
            .and_then(|qver| {
                let key = snapshot::snapshot_key(&SnapshotKeyInput {
                    image_digest: vm_image.meta.image.clone(),
                    cpus: pool.vcpus(),
                    memory_mib: pool.memory_mib(),
                    mac: slot_addr.guest_mac.clone(),
                    arsonist_version: env!("CARGO_PKG_VERSION").into(),
                    qemu_version: qver,
                });
                let dir = snapshot::snapshot_dir(config, &slot.name, &key);
                snapshot::prepare_restore(&dir, &key, &boot_dir, &config.windows_kvm.qemu_img)
                    .ok()
                    .flatten()
            });
        let dns = if config.network.dns.is_empty() {
            crate::net::host_resolvers().unwrap_or_default()
        } else {
            config.network.dns.clone()
        };
        let network = plan_kvm_network(&NetworkMode::Egress, &slot_addr, &dns)?;
        let uid = config.slot_uid(slot);
        #[cfg(target_os = "linux")]
        network.apply(&slot_addr, uid)?;

        #[cfg(target_os = "linux")]
        let mut files_tar = pack_files_tar(&read_shared_files(&config.files)?)?;
        #[cfg(target_os = "linux")]
        let ssh_agent = self.ensure_ssh_agent_socket(config, slot, &boot_dir)?;
        #[cfg(not(target_os = "linux"))]
        let ssh_agent: Option<(PathBuf, ())> = None;

        #[cfg(target_os = "linux")]
        let mut job = build_kvm_slot_job(
            config,
            slot,
            &image,
            &resolved,
            files_tar.len() as u64,
            ssh_agent.is_some(),
        )?;
        #[cfg(target_os = "linux")]
        if let Some(plan) = &uvm_plan {
            let (mut outer, arrowslit_cfg) = uvm::build_uvm_container_job(
                &job,
                &plan.layer_names,
                pool.vcpus(),
                pool.memory_mib(),
            )?;
            let mut extra_files = vec![(
                uvm::UVM_VM_JSON_PATH.to_string(),
                serde_json::to_vec_pretty(&arrowslit_cfg)?,
            )];
            for f in &config.files {
                if let Ok(data) = fs::read(&f.host) {
                    extra_files.push((f.guest.clone(), data));
                }
            }
            files_tar = pack_files_tar(&extra_files)?;
            outer.files = files_tar.len() as u64;
            job = outer;
        }
        let win_meta = vm_image.meta.windows.clone().unwrap_or_default();
        let vsock_cid = vsock::slot_vsock_cid(slot.index)?;

        let qemu_cfg = QemuConfig {
            qemu_bin: config.windows_kvm.qemu.clone(),
            swtpm_bin: config.windows_kvm.swtpm.clone(),
            boot_dir: boot_dir.clone(),
            qmp_socket: boot_dir.join("qmp.sock"),
            vcpus: pool.vcpus(),
            memory_mib: pool.memory_mib(),
            uid,
            gid: uid,
            boot_disk: overlay,
            ovmf_code,
            ovmf_vars,
            secure_boot: win_meta.secure_boot_template.is_some(),
            enable_vtpm: win_meta.enable_vtpm,
            swtpm_state_dir: None,
            enable_ui: win_meta.enable_ui,
            vsock_cid,
            tap: network.tap_attach(),
            extra_disks: Vec::new(),
            memory_backing: None,
            incoming_defer: false,
            serial_log: Some(boot_dir.join("serial.log")),
        };

        Ok(Some(KvmBoot {
            slot_name: slot.name.clone(),
            boot_dir,
            slot_addr,
            #[cfg(target_os = "linux")]
            network,
            qemu_cfg,
            #[cfg(unix)]
            restore,
            #[cfg(unix)]
            hot_attach_disks,
            #[cfg(target_os = "linux")]
            job,
            #[cfg(target_os = "linux")]
            files_tar,
            instance: None,
            control: None,
            events: None,
            reader_thread: None,
            ssh_stop: Arc::new(AtomicBool::new(false)),
            ssh_thread: None,
            #[cfg(target_os = "linux")]
            ssh_agent,
            #[cfg(not(target_os = "linux"))]
            ssh_agent,
            exit_observed: None,
        }))
    }
}

/// Active single-use `windows-kvm` VM boot supervised by `slot::supervisor`.
// [spec:ars:req:windows-kvm.lifecycle]
pub struct KvmBoot {
    slot_name: String,
    boot_dir: PathBuf,
    slot_addr: SlotAddress,
    #[cfg(target_os = "linux")]
    network: NetworkPlan,
    qemu_cfg: QemuConfig,
    #[cfg(unix)]
    restore: Option<PreparedRestore>,
    #[cfg(unix)]
    hot_attach_disks: Vec<ScsiDisk>,
    #[cfg(target_os = "linux")]
    job: Job,
    #[cfg(target_os = "linux")]
    files_tar: Vec<u8>,
    instance: Option<QemuInstance>,
    control: Option<ControlHandle>,
    events: Option<mpsc::Receiver<HostEvent>>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
    ssh_stop: Arc<AtomicBool>,
    ssh_thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(target_os = "linux")]
    ssh_agent: Option<(PathBuf, bao_ssh_agent::Serving)>,
    #[cfg(not(target_os = "linux"))]
    ssh_agent: Option<(PathBuf, ())>,
    exit_observed: Option<bool>,
}

impl Boot for KvmBoot {
    // [spec:ars:req:windows-kvm.lifecycle]
    fn start(&mut self) -> Result<()> {
        if self.instance.is_some() {
            bail!("KVM boot already started");
        }
        #[cfg(unix)]
        let instance = {
            let (inst, _qmp) = snapshot::launch_with_warm_fallback(
                &self.qemu_cfg,
                self.restore.as_ref(),
                &self.hot_attach_disks,
            )?;
            inst
        };
        #[cfg(not(unix))]
        let instance = QemuInstance::spawn(&self.qemu_cfg)?;
        self.instance = Some(instance);

        #[cfg(target_os = "linux")]
        {
            if let Some((sock_path, _)) = &self.ssh_agent {
                self.ssh_thread = Some(spawn_vsock_ssh_relay(
                    self.qemu_cfg.vsock_cid,
                    sock_path.clone(),
                    self.ssh_stop.clone(),
                )?);
            }
            let stream = vsock::VsockStream::connect_retry(
                self.qemu_cfg.vsock_cid,
                vsock::CONTROL_PORT,
                BOOT_WAIT_TIMEOUT,
            )?;
            let (tx, rx) = mpsc::channel();
            let (handle, reader) = crate::windows::runtime::start_host_control_session(
                stream.clone(),
                stream,
                &self.job,
                &self.files_tar,
                tx,
            )?;
            self.control = Some(handle);
            self.events = Some(rx);
            self.reader_thread = Some(reader);
        }

        info!(
            "{}: windows-kvm VM started (cid={})",
            self.slot_name, self.qemu_cfg.vsock_cid
        );
        Ok(())
    }

    // [spec:ars:req:windows-kvm.lifecycle]
    fn drain(&mut self) -> Result<()> {
        if let Some(ctrl) = &self.control {
            let _ = ctrl.send_drain();
        }
        #[cfg(unix)]
        if let Some(inst) = &self.instance
            && let Ok(mut qmp) = QmpClient::connect_unix(inst.qmp_socket(), Duration::from_secs(2))
        {
            let _ = qmp.system_powerdown();
        }
        Ok(())
    }

    // [spec:ars:req:windows-kvm.lifecycle]
    fn force(&mut self) -> Result<()> {
        #[cfg(unix)]
        if let Some(inst) = &self.instance
            && let Ok(mut qmp) = QmpClient::connect_unix(inst.qmp_socket(), Duration::from_secs(1))
        {
            let _ = qmp.quit();
        }
        if let Some(inst) = &mut self.instance {
            inst.kill();
        }
        Ok(())
    }

    fn poll(&mut self) -> Result<Option<bool>> {
        if let Some(done) = self.exit_observed {
            return Ok(Some(done));
        }
        if let Some(rx) = &self.events {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    HostEvent::Started => {
                        info!("{}: guest workload started", self.slot_name);
                    }
                    HostEvent::Exited { success, code } => {
                        info!(
                            "{}: guest workload exited (success={success}, code={code:?})",
                            self.slot_name
                        );
                        self.exit_observed = Some(success);
                        let _ = self.drain();
                        return Ok(Some(success));
                    }
                    HostEvent::Disconnected(reason) => {
                        warn!(
                            "{}: guest control channel disconnected: {reason}",
                            self.slot_name
                        );
                    }
                }
            }
        }
        if let Some(inst) = &mut self.instance
            && let Some(status) = inst.try_wait()?
        {
            let ok = status.success();
            self.exit_observed = Some(ok);
            return Ok(Some(ok));
        }
        Ok(None)
    }

    fn poll_interval(&self) -> Option<Duration> {
        Some(Duration::from_millis(250))
    }

    // [spec:ars:req:windows-kvm.lifecycle]
    fn dispose(&mut self) -> Result<()> {
        self.ssh_stop.store(true, Ordering::Release);
        if let Some(inst) = &mut self.instance {
            #[cfg(unix)]
            if let Ok(mut qmp) =
                QmpClient::connect_unix(inst.qmp_socket(), Duration::from_millis(500))
            {
                let _ = qmp.quit();
                let deadline = Instant::now() + Duration::from_secs(3);
                while Instant::now() < deadline {
                    if inst.try_wait()?.is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            inst.kill();
        }
        self.instance = None;
        self.control = None;
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.ssh_thread.take() {
            let _ = handle.join();
        }
        self.ssh_agent = None;
        #[cfg(target_os = "linux")]
        self.network.teardown(&self.slot_addr);
        #[cfg(not(target_os = "linux"))]
        let _ = &self.slot_addr;
        let _ = fs::remove_dir_all(&self.boot_dir);
        Ok(())
    }
}

/// Relay guest `AF_VSOCK` port `1022` connections from `expected_cid` to the
/// per-boot host `bao-ssh-agent` Unix socket until `stop` is raised.
#[cfg(target_os = "linux")]
fn spawn_vsock_ssh_relay(
    expected_cid: u32,
    unix_sock: PathBuf,
    stop: Arc<AtomicBool>,
) -> Result<std::thread::JoinHandle<()>> {
    use std::io;
    use std::os::unix::net::UnixStream;

    let listener = vsock::VsockListener::bind(vsock::SSH_AGENT_PORT)?;
    listener.set_nonblocking(true)?;
    Ok(std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut guest, peer_cid)) => {
                    if peer_cid != expected_cid {
                        guest.shutdown_both();
                        continue;
                    }
                    let sock = unix_sock.clone();
                    std::thread::spawn(move || {
                        let Ok(mut host) = UnixStream::connect(&sock) else {
                            guest.shutdown_both();
                            return;
                        };
                        let Ok(mut host_w) = host.try_clone() else {
                            return;
                        };
                        let mut guest_r = guest.clone();
                        let up = std::thread::spawn(move || {
                            let _ = io::copy(&mut guest_r, &mut host_w);
                            let _ = host_w.shutdown(std::net::Shutdown::Write);
                        });
                        let _ = io::copy(&mut host, &mut guest);
                        guest.shutdown_write();
                        let _ = up.join();
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:windows-kvm.isolation.network/test]
    #[test]
    fn kvm_network_plan_enforces_none_egress_and_allowlist() {
        let subnet: crate::net::Subnet = "172.30.0.0/16".parse().unwrap();
        let addr = subnet.slot(0).unwrap();
        let dns = [Ipv4Addr::new(1, 1, 1, 1)];

        let none = plan_kvm_network(&NetworkMode::None, &addr, &dns).unwrap();
        assert_eq!(none, NetworkPlan::None);
        assert!(none.tap_attach().is_none());

        let egress = plan_kvm_network(&NetworkMode::Egress, &addr, &dns).unwrap();
        assert_eq!(egress.tap_name(), Some(addr.tap.as_str()));
        assert!(egress.tap_attach().is_some());

        let allow = plan_kvm_network(
            &NetworkMode::Allowlist {
                cidrs: vec!["203.0.113.0/24".into()],
                hosts: vec![],
            },
            &addr,
            &dns,
        )
        .unwrap();
        match allow {
            NetworkPlan::Allowlist {
                tap, allowed, dns, ..
            } => {
                assert_eq!(tap, addr.tap);
                assert_eq!(allowed.len(), 1);
                assert_eq!(dns, vec![Ipv4Addr::new(1, 1, 1, 1)]);
            }
            other => panic!("expected Allowlist plan, got {other:?}"),
        }
    }

    // [spec:ars:req:windows-kvm.lifecycle/test]
    #[test]
    fn kvm_slot_job_and_ovmf_copy_work() {
        let dir = std::env::temp_dir().join(format!("arsonist-kvm-rt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg = Config::parse(
            include_str!("../../config.windows-kvm.example.toml"),
            Path::new("/etc/arsonist/config.toml"),
            8,
        )
        .unwrap();
        let slot = &cfg.slots[0];
        let image = Version {
            dir: dir.clone(),
            meta: images::Meta {
                image: "ghcr.io/example/win2025@sha256:abc".into(),
                working_dir: Some(r"C:\work".into()),
                ..Default::default()
            },
        };
        let resolved = ResolvedRunner {
            command: vec![r"C:\runner\run.exe".into()],
            env: vec![("CI".into(), "1".into())],
        };
        let job = build_kvm_slot_job(&cfg, slot, &image, &resolved, 128, true).unwrap();
        assert_eq!(job.info.as_ref().unwrap().kernel, "windows-kvm");
        assert_eq!(job.working_dir.as_deref(), Some(r"C:\work"));
        assert_eq!(job.files, 128);
        assert!(job.ssh_agent);
        assert!(job.utc_unix_secs.unwrap() > 0);
        assert!(job.entropy_seed.is_some());
        assert!(job.cache.is_some());
        assert_eq!(
            boot_dir_for_slot(&cfg, &slot.name),
            cfg.state_dir.join("jails").join(&slot.name)
        );

        let job2 = build_kvm_slot_job(&cfg, slot, &image, &resolved, 0, false).unwrap();
        assert!(!job2.ssh_agent);
        assert_ne!(job.entropy_seed, job2.entropy_seed);

        let template = dir.join("OVMF_VARS.fd");
        fs::write(&template, b"vars-template").unwrap();
        let boot_dir = dir.join("boot");
        let copied = copy_ovmf_vars(&template, &boot_dir).unwrap();
        assert_eq!(fs::read(&copied).unwrap(), b"vars-template");
        // Copying again overwrites cleanly without mutating the source template.
        fs::write(&copied, b"mutated").unwrap();
        let copied2 = copy_ovmf_vars(&template, &boot_dir).unwrap();
        assert_eq!(fs::read(&copied2).unwrap(), b"vars-template");
        assert_eq!(fs::read(&template).unwrap(), b"vars-template");
        fs::remove_dir_all(dir).unwrap();
    }
}
