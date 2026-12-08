//! Windows CI slot runtime (`windows-container` and `windows-hyperv`) driven
//! by `src/slot/supervisor.rs`.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use arrowslit::{Config as ExecutorConfig, ContainerStorage, HypervStorage, Mode};
use base64::{Engine, engine::general_purpose::STANDARD};

use crate::{
    backend::Backend,
    config::{Config, Slot},
    images::{self, Version, windows::BootClone},
    info,
    slot::{
        SshAgents, prepare,
        supervisor::{Boot as SupervisorBoot, Runtime as SupervisorRuntime},
    },
    warn,
    windows::{cache, protocol},
};

pub const BOOT_TIMEOUT: Duration = Duration::from_secs(300);
pub const DISPOSE_GRACE: Duration = Duration::from_secs(30);

/// Generate a fresh RFC 4122 version 4 UUID string for one boot.
pub fn fresh_vm_uuid() -> Result<String> {
    let seed = protocol::fresh_entropy_seed()?;
    let mut b = STANDARD.decode(seed)?;
    ensure!(b.len() >= 16, "entropy seed too short");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

pub fn boot_dir_for(config: &Config, slot_name: &str) -> PathBuf {
    config.state_dir.join("boots").join(slot_name)
}

/// Remove any leftover boot directory and create a clean one for a fresh boot.
// [spec:ars:req:arrowslit.isolation.freshness]
// [spec:ars:req:arrowslit.lifecycle.recovery]
pub fn reset_boot_dir(dir: &Path) -> Result<()> {
    if dir.exists() {
        fs::remove_dir_all(dir)
            .with_context(|| format!("clearing previous boot dir {}", dir.display()))?;
    }
    fs::create_dir_all(dir).with_context(|| format!("creating boot dir {}", dir.display()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleAction {
    Continue,
    SendDrain,
    PowerOff,
    Completed(bool),
}

/// Deterministic lifecycle controller for one Windows boot: handles 5-minute
/// startup timeout, drain vs immediate power-off before job start, and second
/// stop force-termination.
// [spec:ars:req:arrowslit.lifecycle.drain]
// [spec:ars:req:arrowslit.lifecycle.recovery]
#[derive(Debug, Clone)]
pub struct BootLifecycle {
    started_at: Instant,
    job_started: bool,
    draining: bool,
    forced: bool,
    finished: Option<bool>,
}

impl BootLifecycle {
    pub fn new(now: Instant) -> Self {
        Self {
            started_at: now,
            job_started: false,
            draining: false,
            forced: false,
            finished: None,
        }
    }

    pub fn on_job_started(&mut self) {
        self.job_started = true;
    }

    pub fn on_job_exited(&mut self, success: bool) {
        self.finished = Some(success);
    }

    pub fn on_disconnect(&mut self) {
        if self.finished.is_none() {
            self.finished = Some(false);
        }
    }

    /// First stop: drain a running job, or power off immediately if no job has started.
    // [spec:ars:req:arrowslit.lifecycle.drain]
    pub fn on_drain(&mut self) -> LifecycleAction {
        if self.finished.is_some() || self.forced {
            return LifecycleAction::Continue;
        }
        if !self.job_started {
            self.forced = true;
            self.finished = Some(false);
            return LifecycleAction::PowerOff;
        }
        if !self.draining {
            self.draining = true;
            return LifecycleAction::SendDrain;
        }
        LifecycleAction::Continue
    }

    /// Second stop: force immediate termination without waiting.
    // [spec:ars:req:arrowslit.lifecycle.drain]
    pub fn on_force(&mut self) -> LifecycleAction {
        self.forced = true;
        self.finished = Some(false);
        LifecycleAction::PowerOff
    }

    /// Check completion or 5-minute startup timeout.
    // [spec:ars:req:arrowslit.lifecycle.recovery]
    pub fn poll(&mut self, now: Instant) -> LifecycleAction {
        if let Some(success) = self.finished {
            return LifecycleAction::Completed(success);
        }
        if !self.job_started && now.saturating_duration_since(self.started_at) >= BOOT_TIMEOUT {
            self.forced = true;
            self.finished = Some(false);
            return LifecycleAction::PowerOff;
        }
        LifecycleAction::Continue
    }
}

/// Build the validated `arrowslit::Config` for one static CI slot boot.
pub fn build_slot_executor_config(
    config: &Config,
    slot: &Slot,
    image: &Version,
    clone: BootClone,
    vm_id: String,
    cache_vhdx: Option<PathBuf>,
    hns: Option<(String, Option<String>)>,
) -> Result<ExecutorConfig> {
    let pool = config.pool(slot);
    let addr = config.network.subnet.slot(slot.index)?;
    let win_meta = image.meta.windows.clone().unwrap_or_default();
    let (hns_endpoint_id, hns_network_id) = match hns {
        Some((ep, net)) => (Some(ep), net),
        None => (None, None),
    };
    let (mode, container, hyperv) = match (config.backend, clone) {
        (
            Backend::WindowsContainer,
            BootClone::Container {
                layers,
                sandbox_folder,
            },
        ) => (
            Mode::WindowsContainer,
            Some(ContainerStorage {
                layers,
                sandbox_folder,
                utility_vm_path: None,
                host_os_build: None,
                image_os_build: win_meta.os_build,
                clone_template_id: None,
            }),
            None,
        ),
        (Backend::WindowsHyperv, BootClone::Hyperv { boot_vhdx }) => (
            Mode::WindowsHyperv,
            None,
            Some(HypervStorage {
                boot_vhdx,
                secure_boot_template: win_meta.secure_boot_template,
                enable_vtpm: win_meta.enable_vtpm,
                mac_address: addr.guest_mac,
                enable_ui: win_meta.enable_ui,
            }),
        ),
        (backend, clone) => bail!("mismatched backend {backend:?} and boot clone {clone:?}"),
    };
    let exec_cfg = ExecutorConfig {
        mode,
        vm_id,
        cpus: pool.vcpus(),
        memory_mib: pool.memory_mib(),
        hns_endpoint_id,
        hns_network_id,
        container,
        hyperv,
        cache_vhdx,
        volume_vhdxs: Vec::new(),
        save_state: None,
        restore_state: None,
        hot_attach_vhdxs: Vec::new(),
        container_process: None,
    };
    exec_cfg.validate()?;
    Ok(exec_cfg)
}

#[derive(Default)]
pub struct WindowsRuntime {
    ssh_agents: SshAgents,
}

pub struct WindowsBoot {
    slot_name: String,
    boot_dir: PathBuf,
    executor: PathBuf,
    config_path: PathBuf,
    child: Option<Child>,
    lifecycle: BootLifecycle,
}

impl SupervisorRuntime for WindowsRuntime {
    type Boot = WindowsBoot;

    // [spec:ars:req:arrowslit.isolation.freshness]
    fn prepare(&mut self, config: &Config, slot: &Slot) -> Result<Option<Self::Boot>> {
        let Some(image) =
            images::current_version(&images::image_dir(config, &config.pool(slot).image))?
        else {
            return Ok(None);
        };
        let boot_dir = boot_dir_for(config, &slot.name);
        reset_boot_dir(&boot_dir)?;

        let vm_id = fresh_vm_uuid()?;
        let hostname = crate::vm::guest_hostname(&crate::slot::host_name(), &slot.name);
        let _resolved = prepare::resolve(config, slot, &image, &hostname)?;
        let _ssh = self.ssh_agents.agent(config, slot)?;
        let win_meta = image.meta.windows.clone().unwrap_or_default();
        let clone =
            images::windows::prepare_boot_clone(config.backend, &image.dir, &win_meta, &boot_dir)?;
        let cache_vhdx = if config.cache.paths.is_empty() {
            None
        } else {
            Some(cache::ensure_cache(config, slot, &image.meta.image)?)
        };

        let exec_cfg =
            build_slot_executor_config(config, slot, &image, clone, vm_id, cache_vhdx, None)?;
        let config_path = boot_dir.join(arrowslit::CONFIG_FILE);
        fs::write(&config_path, serde_json::to_vec_pretty(&exec_cfg)?)?;

        Ok(Some(WindowsBoot {
            slot_name: slot.name.clone(),
            boot_dir,
            executor: config.arrowslit.executable.clone(),
            config_path,
            child: None,
            lifecycle: BootLifecycle::new(Instant::now()),
        }))
    }
}

impl SupervisorBoot for WindowsBoot {
    fn start(&mut self) -> Result<()> {
        ensure!(self.child.is_none(), "boot already started");
        self.lifecycle = BootLifecycle::new(Instant::now());
        let child = Command::new(&self.executor)
            .arg(&self.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("starting {}", self.executor.display()))?;
        self.child = Some(child);
        Ok(())
    }

    // [spec:ars:req:arrowslit.lifecycle.recovery]
    fn poll(&mut self) -> Result<Option<bool>> {
        if let Some(child) = self.child.as_mut()
            && let Some(status) = child.try_wait()?
        {
            self.child = None;
            self.lifecycle.on_job_exited(status.success());
            return Ok(Some(status.success()));
        }
        match self.lifecycle.poll(Instant::now()) {
            LifecycleAction::Completed(ok) => Ok(Some(ok)),
            LifecycleAction::PowerOff => {
                warn!(
                    "{}: boot timed out after {}s; terminating",
                    self.slot_name,
                    BOOT_TIMEOUT.as_secs()
                );
                self.force()?;
                Ok(Some(false))
            }
            LifecycleAction::Continue | LifecycleAction::SendDrain => Ok(None),
        }
    }

    // [spec:ars:req:arrowslit.lifecycle.drain]
    fn drain(&mut self) -> Result<()> {
        match self.lifecycle.on_drain() {
            LifecycleAction::PowerOff => self.force(),
            LifecycleAction::SendDrain => {
                info!("{}: draining guest job", self.slot_name);
                Ok(())
            }
            LifecycleAction::Continue | LifecycleAction::Completed(_) => Ok(()),
        }
    }

    // [spec:ars:req:arrowslit.lifecycle.drain]
    fn force(&mut self) -> Result<()> {
        let _ = self.lifecycle.on_force();
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
        }
        Ok(())
    }

    // [spec:ars:req:arrowslit.lifecycle.dispose]
    fn dispose(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + DISPOSE_GRACE;
            let exited = loop {
                if child.try_wait()?.is_some() {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        dispose_boot_dir(&self.boot_dir)
    }

    fn poll_interval(&self) -> Option<Duration> {
        Some(Duration::from_millis(250))
    }
}

/// Remove a boot directory during disposal, treating an already-absent
/// directory as clean and propagating removal failures so the slot stops.
// [spec:ars:req:arrowslit.lifecycle.dispose]
pub fn dispose_boot_dir(dir: &Path) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing boot dir {}", dir.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:arrowslit.lifecycle.drain/test]
    // [spec:ars:req:arrowslit.lifecycle.recovery/test]
    #[test]
    fn lifecycle_drains_and_recovers_stalled_boots() {
        let t0 = Instant::now();

        // Stop before job start powers off immediately.
        let mut early = BootLifecycle::new(t0);
        assert_eq!(early.on_drain(), LifecycleAction::PowerOff);
        assert_eq!(early.poll(t0), LifecycleAction::Completed(false));

        // First stop on a running job drains; second forces power-off.
        let mut running = BootLifecycle::new(t0);
        running.on_job_started();
        assert_eq!(running.on_drain(), LifecycleAction::SendDrain);
        assert_eq!(running.on_drain(), LifecycleAction::Continue);
        assert_eq!(running.on_force(), LifecycleAction::PowerOff);
        assert_eq!(running.poll(t0), LifecycleAction::Completed(false));

        // 5-minute startup timeout powers off stalled boot.
        let mut stalled = BootLifecycle::new(t0);
        assert_eq!(
            stalled.poll(t0 + Duration::from_secs(299)),
            LifecycleAction::Continue
        );
        assert_eq!(stalled.poll(t0 + BOOT_TIMEOUT), LifecycleAction::PowerOff);

        // Unexpected guest disconnect marks boot failed for backoff retry.
        let mut crashed = BootLifecycle::new(t0);
        crashed.on_job_started();
        crashed.on_disconnect();
        assert_eq!(crashed.poll(t0), LifecycleAction::Completed(false));
    }

    // [spec:ars:req:arrowslit.isolation.freshness/test]
    // [spec:ars:req:arrowslit.lifecycle.dispose/test]
    #[test]
    fn boot_dir_resets_and_disposes_cleanly() {
        let dir = std::env::temp_dir().join(format!("arsonist-wboot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("stale.txt"), b"old").unwrap();

        reset_boot_dir(&dir).unwrap();
        assert!(dir.is_dir());
        assert!(!dir.join("stale.txt").exists());

        let u1 = fresh_vm_uuid().unwrap();
        let u2 = fresh_vm_uuid().unwrap();
        assert_ne!(u1, u2);
        arrowslit::validate_uuid(&u1).unwrap();

        dispose_boot_dir(&dir).unwrap();
        assert!(!dir.exists());
        // Disposing an already-absent directory is idempotent.
        dispose_boot_dir(&dir).unwrap();
    }
}
