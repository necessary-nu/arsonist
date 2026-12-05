use std::{
    cell::RefCell,
    path::Path,
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use block2::{DynBlock, RcBlock};
use crabapple::{Config, NETWORK_FD};
use objc2::{AnyThread, rc::Retained};
use objc2_foundation::{
    NSArray, NSData, NSDate, NSError, NSFileHandle, NSRunLoop, NSString, NSURL,
};
use objc2_virtualization::*;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

// [spec:ars:req:crabapple.executor.process]
/// Boot the VM and return once it has stopped: when the guest shuts down, or
/// when SIGTERM pulls the plug.
pub fn run(config: &Config) -> Result<()> {
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let vm = machine(config)?;
    // SAFETY: the VM is created, driven and dropped on this, the main thread,
    // whose run loop delivers its callbacks.
    unsafe {
        completion(|done| vm.startWithCompletionHandler(done)).context("starting the VM")?;
        loop {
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
                _ => pump(Duration::from_millis(100)),
            }
        }
    }
}

fn url(path: &Path) -> Result<Retained<NSURL>> {
    let path = path.to_str().context("non-UTF-8 path")?;
    Ok(NSURL::fileURLWithPath(&NSString::from_str(path)))
}

// [spec:ars:req:crabapple.host.compatibility]
fn machine(config: &Config) -> Result<Retained<VZVirtualMachine>> {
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
        // A fresh machine for every boot, as the boot is fresh.
        platform.setMachineIdentifier(&VZMacMachineIdentifier::new());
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
        let disks: Vec<&VZStorageDeviceConfiguration> = disks.iter().map(|d| &***d).collect();
        vm.setStorageDevices(&NSArray::from_slice(&disks));

        vm.validateWithError().map_err(|e| anyhow!("{e}"))?;
        Ok(VZVirtualMachine::initWithConfiguration(
            VZVirtualMachine::alloc(),
            &vm,
        ))
    }
}

fn pump(duration: Duration) {
    NSRunLoop::mainRunLoop().runUntilDate(&NSDate::dateWithTimeIntervalSinceNow(
        duration.as_secs_f64(),
    ));
}

/// Call a framework method that reports through a completion handler, and
/// run the main run loop until it does.
fn completion(call: impl FnOnce(&DynBlock<dyn Fn(*mut NSError)>)) -> Result<()> {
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
