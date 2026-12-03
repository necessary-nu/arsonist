use std::{
    os::{fd::IntoRawFd, unix::net::UnixDatagram},
    path::Path,
};

use anyhow::{Context, Result, anyhow, ensure};
use objc2::AnyThread;
use objc2_foundation::{NSArray, NSCopying, NSFileHandle, NSString, NSURL};
use objc2_virtualization::*;
use serde::Serialize;

use crate::machine::completion;

#[derive(Debug, Serialize)]
pub(super) struct Report {
    file_handle: Attempt,
    nat_valid: bool,
    validation_error: Option<String>,
    nat: Option<Attempt>,
}

#[derive(Debug, Serialize)]
struct Attempt {
    started: bool,
    state: isize,
    error: Option<String>,
}

impl Report {
    pub fn require_denied(&self) -> Result<()> {
        ensure!(
            self.file_handle.started && self.file_handle.state == VZVirtualMachineState::Running.0,
            "assigned network positive control failed: {self:?}"
        );
        ensure!(
            match (&self.nat, self.nat_valid) {
                (Some(nat), true) =>
                    !nat.started
                        && nat.error.is_some()
                        && matches!(
                            VZVirtualMachineState(nat.state),
                            VZVirtualMachineState::Stopped | VZVirtualMachineState::Error
                        ),
                (None, false) => self.validation_error.is_some(),
                _ => false,
            },
            "Apple's independent VM networking was not denied; refusing the guest boot: {self:?}"
        );
        Ok(())
    }
}

pub(super) fn probe(directory: &Path, config: &VZVirtualMachineConfiguration) -> Result<Report> {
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
        Report {
            file_handle,
            nat_valid: validation.is_ok(),
            validation_error: validation.err().map(|e| e.to_string()),
            nat,
        }
    };
    Ok(result)
}

fn attempt(config: &VZVirtualMachineConfiguration) -> Result<Attempt> {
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
        Ok(Attempt {
            started: start.is_ok(),
            state: state.0,
            error: start.err().map(|e| e.to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_needs_positive_control_and_nat_denial() {
        let mut report = Report {
            file_handle: Attempt {
                started: true,
                state: 1,
                error: None,
            },
            nat_valid: true,
            validation_error: None,
            nat: Some(Attempt {
                started: false,
                state: VZVirtualMachineState::Error.0,
                error: Some("denied".into()),
            }),
        };
        report.require_denied().unwrap();
        report.file_handle.started = false;
        assert!(report.require_denied().is_err());
        report.file_handle.started = true;
        report.nat.as_mut().unwrap().started = true;
        assert!(report.require_denied().is_err());
        report.nat.as_mut().unwrap().started = false;
        report.nat.as_mut().unwrap().state = VZVirtualMachineState::Starting.0;
        assert!(report.require_denied().is_err());
        report.nat = None;
        assert!(report.require_denied().is_err());
        report.nat_valid = false;
        assert!(report.require_denied().is_err());
        report.validation_error = Some("NAT not permitted".into());
        report.require_denied().unwrap();
    }
}
