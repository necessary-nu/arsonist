use std::{
    fs::OpenOptions,
    os::{
        fd::IntoRawFd,
        unix::{fs::OpenOptionsExt, net::UnixDatagram},
    },
    path::Path,
};

use anyhow::{Context, Result, anyhow, ensure};
use objc2::AnyThread;
use objc2_foundation::{NSArray, NSCopying, NSFileHandle, NSString, NSURL};
use objc2_virtualization::*;

use crate::machine::completion;

pub fn record(directory: &Path, config: &VZVirtualMachineConfiguration) -> Result<()> {
    if !directory.join("confinement-test.json").try_exists()? {
        return Ok(());
    }
    let (_peer, endpoint) = UnixDatagram::pair()?;
    let handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
        NSFileHandle::alloc(),
        endpoint.into_raw_fd(),
        true,
    );
    // SAFETY: All configuration and VM calls remain on the main thread. Each diskless VM
    // is stopped before the next attempt; none can boot the operator's guest disk.
    let result = unsafe {
        let config = config.copy();
        config.setStorageDevices(&NSArray::new());
        let original = config
            .platform()
            .downcast::<VZMacPlatformConfiguration>()
            .map_err(|_| anyhow!("expected a Mac platform"))?;
        let platform = VZMacPlatformConfiguration::new();
        let model = original.hardwareModel();
        platform.setHardwareModel(&model);
        platform.setMachineIdentifier(&VZMacMachineIdentifier::new());
        let path = directory.join("confinement-network.nvram");
        let storage = VZMacAuxiliaryStorage::initCreatingStorageAtURL_hardwareModel_options_error(
            VZMacAuxiliaryStorage::alloc(),
            &NSURL::fileURLWithPath(&NSString::from_str(
                path.to_str().context("non-UTF8 fixture path")?,
            )),
            &model,
            VZMacAuxiliaryStorageInitializationOptions::empty(),
        )
        .map_err(|error| anyhow!(error.to_string()))?;
        platform.setAuxiliaryStorage(Some(&storage));
        config.setPlatform(&platform);
        let device = VZVirtioNetworkDeviceConfiguration::new();
        device.setAttachment(Some(
            &VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
                VZFileHandleNetworkDeviceAttachment::alloc(),
                &handle,
            ),
        ));
        config.setNetworkDevices(&NSArray::<VZNetworkDeviceConfiguration>::from_slice(&[
            &device,
        ]));
        config
            .validateWithError()
            .map_err(|e| anyhow!(e.to_string()))?;
        let file_handle = attempt(&config)?;
        device.setAttachment(Some(&VZNATNetworkDeviceAttachment::new()));
        config.setNetworkDevices(&NSArray::<VZNetworkDeviceConfiguration>::from_slice(&[
            &device,
        ]));
        let validation = config.validateWithError();
        let nat = if validation.is_ok() {
            Some(attempt(&config)?)
        } else {
            None
        };
        serde_json::json!({
            "file_handle": file_handle,
            "nat_valid": validation.is_ok(),
            "validation_error": validation.err().map(|e| e.to_string()),
            "nat": nat,
        })
    };
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join("confinement-network.json"))?;
    serde_json::to_writer(&output, &result)?;
    output.sync_all()?;
    Ok(())
}

fn attempt(config: &VZVirtualMachineConfiguration) -> Result<serde_json::Value> {
    // SAFETY: The caller uses the main thread and has stopped every preceding test VM.
    unsafe {
        let vm = VZVirtualMachine::initWithConfiguration(VZVirtualMachine::alloc(), config);
        let start = completion(|block| vm.startWithCompletionHandler(block));
        let state = vm.state();
        if vm.canStop() {
            completion(|block| vm.stopWithCompletionHandler(block))?;
        }
        ensure!(
            matches!(
                vm.state(),
                VZVirtualMachineState::Stopped | VZVirtualMachineState::Error
            ),
            "network fixture failed to stop"
        );
        Ok(serde_json::json!({
            "started": start.is_ok(), "state": state.0,
            "error": start.err().map(|e| e.to_string()),
        }))
    }
}
