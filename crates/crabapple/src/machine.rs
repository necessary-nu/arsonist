use crate::protocol::{Launch, State};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use block2::{DynBlock, RcBlock};
use objc2::{AnyThread, rc::Retained};
use objc2_foundation::{
    NSArray, NSData, NSDate, NSError, NSFileHandle, NSRunLoop, NSString, NSURL,
};
use objc2_virtualization::*;
use std::{
    cell::RefCell,
    os::{
        fd::{IntoRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    rc::Rc,
    time::{Duration, Instant},
};

pub struct Machine {
    vm: Retained<VZVirtualMachine>,
    #[cfg(feature = "vm-tests")]
    test_directory: std::path::PathBuf,
}

impl Machine {
    // [spec:ars:req:crabapple.host.compatibility]
    pub fn new(launch: &Launch, network: OwnedFd) -> Result<Self> {
        launch.validate()?;
        let directory = std::fs::symlink_metadata(&launch.directory)?;
        // SAFETY: Read-only thread and identity queries; all VZ calls below stay on this thread.
        let (main_thread, uid) = unsafe { (libc::pthread_main_np(), libc::geteuid()) };
        ensure!(
            main_thread != 0,
            "Virtualization.framework requires the main thread"
        );
        ensure!(
            directory.is_dir() && directory.uid() == uid && directory.mode() & 0o077 == 0,
            "boot directory must be private and owned by the executor"
        );
        for name in ["disk.img", "nvram.bin"] {
            let file = std::fs::symlink_metadata(launch.directory.join(name))?;
            ensure!(
                file.is_file()
                    && file.uid() == uid
                    && file.mode() & 0o077 == 0
                    && file.nlink() == 1
                    && file.len() > 0,
                "{name} must be a private, nonempty regular file without hard links"
            );
        }
        #[cfg(feature = "vm-tests")]
        crate::confinement_test::record(&launch.directory, "before_vm")?;
        let handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
            NSFileHandle::alloc(),
            network.into_raw_fd(),
            true,
        );
        // SAFETY: The main thread owns configuration and VM access. Setters retain their inputs;
        // the attachment retains its file handle. Arsonist owns and pins the supplied boot files.
        unsafe {
            ensure!(
                VZVirtualMachine::isSupported(),
                "hardware virtualization is unavailable"
            );
            let platform = VZMacPlatformConfiguration::new();
            let model = VZMacHardwareModel::initWithDataRepresentation(
                VZMacHardwareModel::alloc(),
                &NSData::with_bytes(&STANDARD.decode(&launch.hardware_model)?),
            )
            .context("invalid hardware model")?;
            ensure!(
                model.isSupported(),
                "hardware model is unsupported on this host"
            );
            platform.setHardwareModel(&model);
            let identity = VZMacMachineIdentifier::initWithDataRepresentation(
                VZMacMachineIdentifier::alloc(),
                &NSData::with_bytes(&STANDARD.decode(&launch.machine_identifier)?),
            )
            .context("invalid machine identifier")?;
            platform.setMachineIdentifier(&identity);
            let nvram = NSURL::fileURLWithPath(&NSString::from_str(
                launch
                    .directory
                    .join("nvram.bin")
                    .to_str()
                    .context("non-UTF8 NVRAM path")?,
            ));
            platform.setAuxiliaryStorage(Some(&VZMacAuxiliaryStorage::initWithURL(
                VZMacAuxiliaryStorage::alloc(),
                &nvram,
            )));
            let config = VZVirtualMachineConfiguration::new();
            config.setPlatform(&platform);
            config.setBootLoader(Some(&VZMacOSBootLoader::new()));
            config.setCPUCount(launch.cpu_count.into());
            config.setMemorySize(launch.memory_mib * 1024 * 1024);
            let disk_url = NSURL::fileURLWithPath(&NSString::from_str(
                launch
                    .directory
                    .join("disk.img")
                    .to_str()
                    .context("non-UTF8 disk path")?,
            ));
            let disk = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_cachingMode_synchronizationMode_error(
                VZDiskImageStorageDeviceAttachment::alloc(), &disk_url, false, VZDiskImageCachingMode::Uncached, VZDiskImageSynchronizationMode::Full).map_err(|e| anyhow!(e.to_string()))?;
            let storage = VZVirtioBlockDeviceConfiguration::initWithAttachment(
                VZVirtioBlockDeviceConfiguration::alloc(),
                &disk,
            );
            config.setStorageDevices(&NSArray::<VZStorageDeviceConfiguration>::from_slice(&[
                &storage,
            ]));
            let graphics = VZMacGraphicsDeviceConfiguration::new();
            let display = VZMacGraphicsDisplayConfiguration::initWithWidthInPixels_heightInPixels_pixelsPerInch(VZMacGraphicsDisplayConfiguration::alloc(), 1024, 768, 80);
            graphics.setDisplays(&NSArray::from_slice(&[&*display]));
            config.setGraphicsDevices(&NSArray::<VZGraphicsDeviceConfiguration>::from_slice(&[
                &graphics,
            ]));
            config.setKeyboards(&NSArray::<VZKeyboardConfiguration>::from_slice(&[
                &VZUSBKeyboardConfiguration::new(),
            ]));
            config.setPointingDevices(&NSArray::<VZPointingDeviceConfiguration>::from_slice(&[
                &VZUSBScreenCoordinatePointingDeviceConfiguration::new(),
            ]));
            let ethernet = VZVirtioNetworkDeviceConfiguration::new();
            let mac = VZMACAddress::initWithString(
                VZMACAddress::alloc(),
                &NSString::from_str(&launch.mac_address),
            )
            .context("invalid MAC address")?;
            ethernet.setMACAddress(&mac);
            ethernet.setAttachment(Some(
                &VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
                    VZFileHandleNetworkDeviceAttachment::alloc(),
                    &handle,
                ),
            ));
            config.setNetworkDevices(&NSArray::<VZNetworkDeviceConfiguration>::from_slice(&[
                &ethernet,
            ]));
            config
                .validateWithError()
                .map_err(|e| anyhow!(e.to_string()))?;
            #[cfg(feature = "vm-tests")]
            crate::confinement_test::network(&launch.directory, &config)?;
            Ok(Self {
                vm: VZVirtualMachine::initWithConfiguration(VZVirtualMachine::alloc(), &config),
                #[cfg(feature = "vm-tests")]
                test_directory: launch.directory.clone(),
            })
        }
    }

    pub fn start(&mut self) -> Result<()> {
        // SAFETY: Machine is created and used exclusively on the main thread/queue.
        completion(|block| unsafe { self.vm.startWithCompletionHandler(block) })?;
        #[cfg(feature = "vm-tests")]
        crate::confinement_test::record(&self.test_directory, "running")?;
        Ok(())
    }

    pub fn stop(&mut self) -> Result<()> {
        // SAFETY: Main-thread-only VM access, with its callback pumped on the same queue.
        unsafe {
            if self.vm.canStop() {
                completion(|block| self.vm.stopWithCompletionHandler(block))?;
            }
            ensure!(
                matches!(
                    self.vm.state(),
                    VZVirtualMachineState::Stopped | VZVirtualMachineState::Error
                ),
                "VM stop did not reach a terminal state"
            );
        }
        Ok(())
    }

    pub fn state(&self) -> State {
        // SAFETY: The caller owns this main-thread-only machine.
        match unsafe { self.vm.state() } {
            VZVirtualMachineState::Stopped => State::Stopped,
            VZVirtualMachineState::Starting => State::Starting,
            VZVirtualMachineState::Running => State::Running,
            VZVirtualMachineState::Stopping => State::Stopping,
            _ => State::Failed,
        }
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

pub fn pump() {
    NSRunLoop::mainRunLoop().runUntilDate(&NSDate::dateWithTimeIntervalSinceNow(0.01));
}

pub(super) fn completion(action: impl FnOnce(&DynBlock<dyn Fn(*mut NSError)>)) -> Result<()> {
    let result = Rc::new(RefCell::new(None));
    let captured = result.clone();
    let callback = RcBlock::new(move |error: *mut NSError| {
        // SAFETY: The nullable NSError is owned by Virtualization.framework during this callback.
        *captured.borrow_mut() = Some(unsafe { error.as_ref() }.map(ToString::to_string));
    });
    action(&callback);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(error) = result.borrow_mut().take() {
            return error.map_or(Ok(()), |error| Err(anyhow!(error)));
        }
        ensure!(
            Instant::now() < deadline,
            "Virtualization.framework operation timed out"
        );
        pump();
    }
}
