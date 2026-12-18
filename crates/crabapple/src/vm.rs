use std::{
    cell::RefCell,
    fs,
    path::{Path, PathBuf},
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use block2::{DynBlock, RcBlock};
use crabapple::{Config, MacosConfig, NETWORK_FD, machine_id_path};
use objc2::{AnyThread, rc::Retained, runtime::ProtocolObject};
use objc2_foundation::{
    NSArray, NSData, NSDate, NSError, NSFileHandle, NSRunLoop, NSString, NSURL,
};
use objc2_virtualization::*;

pub(crate) static STOP: AtomicBool = AtomicBool::new(false);
static SAVE: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

extern "C" fn save_signal(_: libc::c_int) {
    SAVE.store(true, Ordering::Relaxed);
}

pub(crate) fn install_stop_signals() {
    // SAFETY: handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
}

// [spec:ars:req:crabapple.executor.process]
/// Boot or restore the VM and return once it has stopped, saved its state on
/// SIGUSR1, or been terminated by SIGTERM.
pub fn run(config: &Config) -> Result<()> {
    match config {
        Config::Macos(macos) => run_macos(macos),
        Config::Linux(linux) => crate::linux::run(linux),
    }
}

fn run_macos(config: &MacosConfig) -> Result<()> {
    config.validate_snapshot_fields()?;

    install_stop_signals();
    // SAFETY: handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(
            libc::SIGUSR1,
            save_signal as *const () as libc::sighandler_t,
        );
    }
    let (vm, machine_id_b64) = machine(config)?;
    // SAFETY: the VM is created, driven and dropped on this, the main thread,
    // whose run loop delivers its callbacks.
    unsafe {
        if let Some(restore_path) = &config.restore_state {
            let restore_url = url(restore_path)?;
            completion(|done| vm.restoreMachineStateFromURL_completionHandler(&restore_url, done))
                .context("restoring VM state")?;
            completion(|done| vm.resumeWithCompletionHandler(done))
                .context("resuming restored VM")?;
            let hotplug: Vec<&PathBuf> = config.cache.iter().chain(config.volumes.iter()).collect();
            if !hotplug.is_empty() {
                attach_usb_disks(&vm, &hotplug)?;
            }
        } else {
            completion(|done| vm.startWithCompletionHandler(done)).context("starting the VM")?;
        }
        loop {
            if SAVE.load(Ordering::Relaxed)
                && let Some(save_path) = &config.save_state
            {
                completion(|done| vm.pauseWithCompletionHandler(done))
                    .context("pausing VM for snapshot")?;
                let save_url = url(save_path)?;
                completion(|done| vm.saveMachineStateToURL_completionHandler(&save_url, done))
                    .context("saving VM state")?;
                fs::write(machine_id_path(save_path), format!("{machine_id_b64}\n"))
                    .context("writing snapshot machine_id")?;
                if vm.canStop() {
                    completion(|done| vm.stopWithCompletionHandler(done))
                        .context("stopping snapshotted VM")?;
                }
                return Ok(());
            }
            if STOP.load(Ordering::Relaxed) {
                if vm.canStop() {
                    completion(|done| vm.stopWithCompletionHandler(done))
                        .context("stopping the VM")?;
                }
                return Ok(());
            }
            match vm.state() {
                VZVirtualMachineState::Stopped => return Ok(()),
                VZVirtualMachineState::Error => bail!("the VM failed"),
                _ => pump(Duration::from_millis(25)),
            }
        }
    }
}

unsafe fn attach_usb_disks(vm: &VZVirtualMachine, paths: &[&PathBuf]) -> Result<()> {
    let controllers = unsafe { vm.usbControllers() };
    ensure!(
        !controllers.is_empty(),
        "restored VM has no USB controller for hot-attached disks"
    );
    let controller = controllers.objectAtIndex(0);
    for path in paths {
        let attachment = unsafe {
            VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                VZDiskImageStorageDeviceAttachment::alloc(),
                &*url(path)?,
                false,
            )
        }
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
        let device_cfg = unsafe {
            VZUSBMassStorageDeviceConfiguration::initWithAttachment(
                VZUSBMassStorageDeviceConfiguration::alloc(),
                &attachment,
            )
        };
        let device = unsafe {
            VZUSBMassStorageDevice::initWithConfiguration(
                VZUSBMassStorageDevice::alloc(),
                &device_cfg,
            )
        };
        let usb_dev: &ProtocolObject<dyn VZUSBDevice> = ProtocolObject::from_ref(&*device);
        completion(|done| unsafe {
            controller.attachDevice_completionHandler(usb_dev, done);
        })
        .with_context(|| format!("hot-attaching USB disk {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn url(path: &Path) -> Result<Retained<NSURL>> {
    let path = path.to_str().context("non-UTF-8 path")?;
    Ok(NSURL::fileURLWithPath(&NSString::from_str(path)))
}

// [spec:ars:req:crabapple.host.compatibility]
fn machine(config: &MacosConfig) -> Result<(Retained<VZVirtualMachine>, String)> {
    // SAFETY: F_SETFD on the descriptor Arsonist passed. Virtualization's
    // helpers are XPC services rather than children, but nothing else that
    // this process might start has any business with the guest's network.
    ensure!(
        unsafe { libc::fcntl(NETWORK_FD, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
        "no network socket on fd {NETWORK_FD}: {}",
        std::io::Error::last_os_error()
    );
    let network = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
        NSFileHandle::alloc(),
        NETWORK_FD,
        true,
    );
    let snapshot_mode = config.save_state.is_some() || config.restore_state.is_some();
    // SAFETY: all of it on the main thread; every setter retains what it is given.
    unsafe {
        ensure!(
            VZVirtualMachine::isSupported(),
            "this Mac cannot run virtual machines"
        );
        let platform = VZMacPlatformConfiguration::new();
        let model = VZMacHardwareModel::initWithDataRepresentation(
            VZMacHardwareModel::alloc(),
            &NSData::with_bytes(&STANDARD.decode(&config.hardware_model)?),
        )
        .context("the image's hardware model is unreadable")?;
        ensure!(
            model.isSupported(),
            "this Mac does not support the image's hardware model; it needs a newer macOS"
        );
        platform.setHardwareModel(&model);
        let machine_id = match &config.machine_id {
            Some(b64) => {
                let bytes = STANDARD
                    .decode(b64.trim())
                    .context("decoding machine_id base64")?;
                VZMacMachineIdentifier::initWithDataRepresentation(
                    VZMacMachineIdentifier::alloc(),
                    &NSData::with_bytes(&bytes),
                )
                .context("invalid machine_id data representation")?
            }
            None => VZMacMachineIdentifier::new(),
        };
        let machine_id_b64 = STANDARD.encode(machine_id.dataRepresentation().to_vec());
        platform.setMachineIdentifier(&machine_id);
        platform.setAuxiliaryStorage(Some(&VZMacAuxiliaryStorage::initWithURL(
            VZMacAuxiliaryStorage::alloc(),
            &*url(&config.nvram)?,
        )));

        let vm = VZVirtualMachineConfiguration::new();
        vm.setPlatform(&platform);
        vm.setBootLoader(Some(&VZMacOSBootLoader::new()));
        vm.setCPUCount(config.cpus);
        vm.setMemorySize(config.memory_mib * 1024 * 1024);

        // macOS wants a display even with nobody watching.
        let graphics = VZMacGraphicsDeviceConfiguration::new();
        let display =
            VZMacGraphicsDisplayConfiguration::initWithWidthInPixels_heightInPixels_pixelsPerInch(
                VZMacGraphicsDisplayConfiguration::alloc(),
                1024,
                768,
                80,
            );
        graphics.setDisplays(&NSArray::from_slice(&[&*display]));
        vm.setGraphicsDevices(&NSArray::<VZGraphicsDeviceConfiguration>::from_slice(&[
            &graphics,
        ]));
        vm.setKeyboards(&NSArray::<VZKeyboardConfiguration>::from_slice(&[
            &VZUSBKeyboardConfiguration::new(),
        ]));
        vm.setPointingDevices(&NSArray::<VZPointingDeviceConfiguration>::from_slice(&[
            &VZUSBScreenCoordinatePointingDeviceConfiguration::new(),
        ]));
        vm.setEntropyDevices(&NSArray::<VZEntropyDeviceConfiguration>::from_slice(&[
            &VZVirtioEntropyDeviceConfiguration::new(),
        ]));

        // [spec:ars:req:crabapple.isolation.network]
        let nic = VZVirtioNetworkDeviceConfiguration::new();
        nic.setMACAddress(
            &*VZMACAddress::initWithString(
                VZMACAddress::alloc(),
                &NSString::from_str(&config.mac_address),
            )
            .context("invalid MAC address")?,
        );
        nic.setAttachment(Some(
            &VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
                VZFileHandleNetworkDeviceAttachment::alloc(),
                &network,
            ),
        ));
        vm.setNetworkDevices(&NSArray::<VZNetworkDeviceConfiguration>::from_slice(&[
            &nic,
        ]));

        let mut disks = vec![];
        if snapshot_mode {
            // Snapshot save and restore must share identical virtio storage
            // topology; cache and tenant volumes are hot-attached over USB.
            let xhci = VZXHCIControllerConfiguration::new();
            vm.setUsbControllers(&NSArray::<VZUSBControllerConfiguration>::from_slice(&[
                &xhci,
            ]));
            let attachment = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                VZDiskImageStorageDeviceAttachment::alloc(),
                &*url(&config.disk)?,
                false,
            )
            .map_err(|e| anyhow!("{}: {e}", config.disk.display()))?;
            disks.push(VZVirtioBlockDeviceConfiguration::initWithAttachment(
                VZVirtioBlockDeviceConfiguration::alloc(),
                &attachment,
            ));
        } else {
            for path in std::iter::once(&config.disk)
                .chain(&config.cache)
                .chain(&config.volumes)
            {
                let attachment = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                    VZDiskImageStorageDeviceAttachment::alloc(),
                    &*url(path)?,
                    false,
                )
                .map_err(|e| anyhow!("{}: {e}", path.display()))?;
                disks.push(VZVirtioBlockDeviceConfiguration::initWithAttachment(
                    VZVirtioBlockDeviceConfiguration::alloc(),
                    &attachment,
                ));
            }
        }
        let disks: Vec<&VZStorageDeviceConfiguration> = disks.iter().map(|d| &***d).collect();
        vm.setStorageDevices(&NSArray::from_slice(&disks));

        vm.validateWithError().map_err(|e| anyhow!("{e}"))?;
        if snapshot_mode {
            vm.validateSaveRestoreSupportWithError()
                .map_err(|e| anyhow!("save/restore unsupported: {e}"))?;
        }
        Ok((
            VZVirtualMachine::initWithConfiguration(VZVirtualMachine::alloc(), &vm),
            machine_id_b64,
        ))
    }
}

pub(crate) fn pump(duration: Duration) {
    NSRunLoop::mainRunLoop().runUntilDate(&NSDate::dateWithTimeIntervalSinceNow(
        duration.as_secs_f64(),
    ));
}

/// Call a framework method that reports through a completion handler, and
/// run the main run loop until it does.
pub(crate) fn completion(call: impl FnOnce(&DynBlock<dyn Fn(*mut NSError)>)) -> Result<()> {
    let result = Rc::new(RefCell::new(None));
    let set = result.clone();
    let done = RcBlock::new(move |error: *mut NSError| {
        // SAFETY: the framework owns the error, if any, for this call.
        *set.borrow_mut() = Some(unsafe { error.as_ref() }.map(ToString::to_string));
    });
    call(&done);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(error) = result.borrow_mut().take() {
            return error.map_or(Ok(()), |e| Err(anyhow!(e)));
        }
        ensure!(
            Instant::now() < deadline,
            "Virtualization.framework did not answer"
        );
        pump(Duration::from_millis(10));
    }
}
