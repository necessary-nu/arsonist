use super::{Input, emit};
use anyhow::{Context, Result, anyhow, ensure};
use base64::Engine;
use block2::{DynBlock, RcBlock};
use objc2::AnyThread;
use objc2_foundation::{
    NSArray, NSData, NSDate, NSError, NSFileHandle, NSHomeDirectory, NSRunLoop, NSString,
    NSTemporaryDirectory, NSURL,
};
use objc2_virtualization::*;
use serde_json::json;
use std::{
    cell::RefCell,
    fs::File,
    io::Read,
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    path::Path,
    rc::Rc,
    time::{Duration, Instant},
};

fn file_probe(path: &str, event: &str) -> Result<()> {
    let result = File::open(path);
    emit(
        json!({"event": event, "path": path, "opened": result.is_ok(),
        "errno": result.err().and_then(|error| error.raw_os_error()).unwrap_or(0)}),
    )
}

fn access(input: &Input) -> Result<()> {
    for path in &input.forbidden_files {
        file_probe(path, "file_probe")?;
    }
    // SAFETY: The harness supplies the PID of a disposable same-user child ignoring SIGUSR1.
    let result = unsafe { libc::kill(input.signal_pid, libc::SIGUSR1) };
    let error = std::io::Error::last_os_error();
    emit(json!({"event": "signal_probe", "allowed": result == 0,
        "errno": if result < 0 { error.raw_os_error().unwrap_or(0) } else { 0 }}))?;
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, input.tcp_port).into();
    let result = TcpStream::connect_timeout(&address, Duration::from_secs(2));
    emit(json!({"event": "tcp_probe", "connected": result.is_ok(),
        "errno": result.err().and_then(|error| error.raw_os_error()).unwrap_or(0)}))?;
    let mut byte = 0u8;
    // SAFETY: read checks descriptor validity; the one-byte destination is writable.
    let result = unsafe { libc::read(input.inherited_file_fd, (&mut byte as *mut u8).cast(), 1) };
    let error = std::io::Error::last_os_error();
    emit(json!({"event": "inherited_file_probe", "read": result == 1,
        "errno": if result < 0 { error.raw_os_error().unwrap_or(0) } else { 0 }}))?;
    let marker = b"crabapple-fd-probe";
    // SAFETY: send checks the descriptor; the buffer is valid for marker.len() bytes.
    let result = unsafe { libc::send(input.network_fd, marker.as_ptr().cast(), marker.len(), 0) };
    let error = std::io::Error::last_os_error();
    emit(
        json!({"event": "datagram_probe", "sent": result == marker.len() as isize,
        "errno": if result < 0 { error.raw_os_error().unwrap_or(0) } else { 0 }}),
    )?;
    if let Some(path) = &input.residue_path {
        file_probe(path, "container_residue_probe")?;
        let result = std::fs::OpenOptions::new().write(true).open(path);
        emit(
            json!({"event": "container_residue_write_probe", "path": path,
            "opened": result.is_ok(),
            "errno": result.err().and_then(|error| error.raw_os_error()).unwrap_or(0)}),
        )?;
    }
    file_probe(&input.disk_probe_path, "disk_file_probe")?;
    // SAFETY: All framework calls execute on the process main thread. The URL and attachment
    // remain alive for the entire call, and no VM shares this synthetic disk.
    let result = unsafe {
        VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
            VZDiskImageStorageDeviceAttachment::alloc(),
            &NSURL::fileURLWithPath(&NSString::from_str(&input.disk_probe_path)),
            false,
        )
    };
    match result {
        Ok(_) => emit(json!({"event": "disk_attachment_probe", "opened": true})),
        Err(error) => emit(json!({"event": "disk_attachment_probe", "opened": false,
            "domain": error.domain().to_string(), "code": error.code(),
            "description": error.to_string(), "details": format!("{:?}", error.userInfo())})),
    }
}

fn pump() {
    NSRunLoop::mainRunLoop().runUntilDate(&NSDate::dateWithTimeIntervalSinceNow(0.02));
}

fn completion(action: impl FnOnce(&DynBlock<dyn Fn(*mut NSError)>)) -> Result<()> {
    let result = Rc::new(RefCell::new(None));
    let captured = result.clone();
    let block = RcBlock::new(move |error: *mut NSError| {
        // SAFETY: Virtualization.framework owns this nullable error for the callback duration.
        let error = unsafe { error.as_ref() }.map(ToString::to_string);
        *captured.borrow_mut() = Some(error);
    });
    action(&block);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(error) = result.borrow_mut().take() {
            return error.map_or(Ok(()), |error| Err(anyhow!(error)));
        }
        ensure!(Instant::now() < deadline, "VM operation timed out");
        pump();
    }
}

fn boot(input: &Input) -> Result<()> {
    let path = Path::new(input.directory.as_deref().context("missing VM directory")?);
    let model_bytes = base64::engine::general_purpose::STANDARD.decode(
        input
            .hardware_model
            .as_ref()
            .context("missing hardware model")?,
    )?;
    // SAFETY: fcntl checks descriptor validity. The duplicate belongs to NSFileHandle through
    // VM stop; a malformed worker input cannot turn an invalid descriptor into an owned handle.
    let descriptor = unsafe { libc::fcntl(input.network_fd, libc::F_DUPFD_CLOEXEC, 3) };
    ensure!(
        descriptor >= 0,
        "network descriptor: {}",
        std::io::Error::last_os_error()
    );
    let handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
        NSFileHandle::alloc(),
        descriptor,
        true,
    );
    // SAFETY: This function runs only on the process main thread. The VM uses the main queue;
    // callbacks are pumped on that queue. Configuration objects are retained by their setters,
    // and the VM and socket handle stay alive through the stop completion. No concurrent VM
    // accesses these disposable image files. No directory sharing or NAT device is configured.
    unsafe {
        let model = VZMacHardwareModel::initWithDataRepresentation(
            VZMacHardwareModel::alloc(),
            &NSData::with_bytes(&model_bytes),
        )
        .context("invalid hardware model")?;
        ensure!(model.isSupported(), "unsupported hardware model");
        let platform = VZMacPlatformConfiguration::new();
        platform.setHardwareModel(&model);
        platform.setMachineIdentifier(&VZMacMachineIdentifier::new());
        platform.setAuxiliaryStorage(Some(&VZMacAuxiliaryStorage::initWithURL(
            VZMacAuxiliaryStorage::alloc(),
            &NSURL::fileURLWithPath(&NSString::from_str(
                path.join("nvram.bin").to_str().context("non-UTF8 path")?,
            )),
        )));
        let configuration = VZVirtualMachineConfiguration::new();
        configuration.setPlatform(&platform);
        configuration.setBootLoader(Some(&VZMacOSBootLoader::new()));
        configuration.setCPUCount(4);
        configuration.setMemorySize(8 * 1024 * 1024 * 1024);
        let disk = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_cachingMode_synchronizationMode_error(
            VZDiskImageStorageDeviceAttachment::alloc(), &NSURL::fileURLWithPath(&NSString::from_str(path.join("disk.img").to_str().context("non-UTF8 path")?)),
            false, VZDiskImageCachingMode::Uncached, VZDiskImageSynchronizationMode::Full).map_err(|e| anyhow!(e.to_string()))?;
        let storage = VZVirtioBlockDeviceConfiguration::initWithAttachment(
            VZVirtioBlockDeviceConfiguration::alloc(),
            &disk,
        );
        configuration.setStorageDevices(&NSArray::<VZStorageDeviceConfiguration>::from_slice(&[
            &storage,
        ]));
        let graphics = VZMacGraphicsDeviceConfiguration::new();
        let display =
            VZMacGraphicsDisplayConfiguration::initWithWidthInPixels_heightInPixels_pixelsPerInch(
                VZMacGraphicsDisplayConfiguration::alloc(),
                1024,
                768,
                80,
            );
        graphics.setDisplays(&NSArray::from_slice(&[&*display]));
        configuration.setGraphicsDevices(&NSArray::<VZGraphicsDeviceConfiguration>::from_slice(&[
            &graphics,
        ]));
        configuration.setKeyboards(&NSArray::<VZKeyboardConfiguration>::from_slice(&[
            &VZUSBKeyboardConfiguration::new(),
        ]));
        configuration.setPointingDevices(&NSArray::<VZPointingDeviceConfiguration>::from_slice(&[
            &VZUSBScreenCoordinatePointingDeviceConfiguration::new(),
        ]));
        let network = VZVirtioNetworkDeviceConfiguration::new();
        network.setMACAddress(
            &*VZMACAddress::initWithString(
                VZMACAddress::alloc(),
                &NSString::from_str("02:43:52:41:42:01"),
            )
            .context("invalid MAC address")?,
        );
        network.setAttachment(Some(
            &VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
                VZFileHandleNetworkDeviceAttachment::alloc(),
                &handle,
            ),
        ));
        configuration.setNetworkDevices(&NSArray::<VZNetworkDeviceConfiguration>::from_slice(&[
            &network,
        ]));
        configuration
            .validateWithError()
            .map_err(|e| anyhow!(e.to_string()))?;
        emit(json!({"event": "configuration_valid", "hardware_supported": true}))?;
        let vm = VZVirtualMachine::initWithConfiguration(VZVirtualMachine::alloc(), &configuration);
        completion(|block| vm.startWithCompletionHandler(block))?;
        emit(json!({"event": "vm_started"}))?;
        let running = (|| -> Result<()> {
            emit(json!({"event": "probe_phase", "phase": "vm_running"}))?;
            access(input)?;
            let deadline = Instant::now() + Duration::from_secs(input.seconds);
            while Instant::now() < deadline {
                ensure!(
                    vm.state() == VZVirtualMachineState::Running,
                    "VM stopped unexpectedly"
                );
                pump();
            }
            Ok(())
        })();
        if vm.canStop() {
            completion(|block| vm.stopWithCompletionHandler(block))?;
        }
        emit(json!({"event": "vm_stopped", "state": vm.state().0}))?;
        ensure!(
            vm.state() == VZVirtualMachineState::Stopped,
            "VM failed to stop"
        );
        running
    }
}

pub(super) fn run() -> Result<()> {
    // SAFETY: pthread_main_np is a read-only thread identity query.
    ensure!(
        unsafe { libc::pthread_main_np() } != 0,
        "worker must run on main thread"
    );
    let mut text = String::new();
    std::io::stdin().take(65537).read_to_string(&mut text)?;
    ensure!(text.len() <= 65536, "input too large");
    let input: Input = serde_json::from_str(&text)?;
    ensure!(
        matches!(input.mode.as_str(), "access" | "boot"),
        "unknown mode"
    );
    ensure!((1..=120).contains(&input.seconds), "seconds must be 1..120");
    ensure!(input.signal_pid > 1, "invalid canary PID");
    ensure!(
        input.network_fd > 2 && input.inherited_file_fd > 2,
        "invalid descriptor"
    );
    // SAFETY: Identity and framework capability queries run on the main thread.
    let (uid, euid, supported) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            VZVirtualMachine::isSupported(),
        )
    };
    emit(
        json!({"event": "process", "uid": uid, "euid": euid, "pid": std::process::id(),
        "home": NSHomeDirectory().to_string(), "temporary": NSTemporaryDirectory().to_string(),
        "virtualization_supported": supported}),
    )?;
    emit(json!({"event": "probe_phase", "phase": "before_vm"}))?;
    access(&input)?;
    if input.mode == "boot" {
        boot(&input)?;
    }
    Ok(())
}
