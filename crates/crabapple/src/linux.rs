use std::{
    cell::RefCell,
    collections::VecDeque,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use block2::RcBlock;
use crabapple::{
    CONSOLE_FD, HostMessage, LinuxConfig, NETWORK_FD, VSOCK_FD, send_vsock_fd, send_vsock_started,
    try_recv_host_message,
};
use objc2::{
    AnyThread, MainThreadOnly, Message, define_class, msg_send, rc::Retained,
    runtime::ProtocolObject,
};
use objc2_foundation::{
    MainThreadMarker, NSArray, NSError, NSFileHandle, NSObject, NSObjectProtocol, NSString,
};
use objc2_virtualization::*;

use crate::vm::{STOP, completion, install_stop_signals, pump, url};

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    struct VsockListenerDelegate;

    unsafe impl NSObjectProtocol for VsockListenerDelegate {}

    // [spec:ars:req:macos-linux.executor.vsock-fd+1]
    unsafe impl VZVirtioSocketListenerDelegate for VsockListenerDelegate {
        #[unsafe(method(listener:shouldAcceptNewConnection:fromSocketDevice:))]
        fn should_accept(
            &self,
            _listener: &VZVirtioSocketListener,
            connection: &VZVirtioSocketConnection,
            _socket_device: &VZVirtioSocketDevice,
        ) -> bool {
            // SAFETY: Virtualization invokes this delegate on the main thread
            // with a valid connection; we forward its fd via SCM_RIGHTS.
            let (port, fd) = unsafe { (connection.destinationPort(), connection.fileDescriptor()) };
            match send_vsock_fd(VSOCK_FD, port, fd) {
                Ok(()) => {
                    hold(port, connection);
                    true
                }
                Err(err) => {
                    eprintln!("crabapple: vsock handoff on port {port} failed: {err}");
                    false
                }
            }
        }
    }
);

impl VsockListenerDelegate {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        // SAFETY: standard NSObject init on main thread.
        unsafe { msg_send![Self::alloc(mtm), init] }
    }
}

/// Whether Arsonist acknowledges each descriptor it is handed.
static ACKNOWLEDGED_BY_ARSONIST: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// The connections handed to Arsonist that it has not acknowledged yet,
    /// oldest first. Releasing one closes this process's copy of its
    /// descriptor, which macOS can turn into a dead socket while the
    /// descriptor is still in flight, so each waits for its acknowledgement.
    static UNACKNOWLEDGED: RefCell<VecDeque<(u32, Retained<VZVirtioSocketConnection>)>> =
        const { RefCell::new(VecDeque::new()) };
}

/// Keeps `connection`, just handed to Arsonist, until Arsonist acknowledges
/// it, when it does. Otherwise the caller's release of it closes the
/// descriptor at once.
// [spec:ars:req:macos-linux.executor.vsock-fd+1]
fn hold(port: u32, connection: &VZVirtioSocketConnection) {
    if ACKNOWLEDGED_BY_ARSONIST.load(Ordering::Relaxed) {
        UNACKNOWLEDGED.with_borrow_mut(|held| held.push_back((port, connection.retain())));
    }
}

/// Releases the oldest connection Arsonist has not acknowledged, which it
/// just acknowledged for `port`.
// [spec:ars:req:macos-linux.executor.vsock-fd+1]
fn release(port: u32) {
    match UNACKNOWLEDGED.with_borrow_mut(VecDeque::pop_front) {
        Some((held, _)) if held == port => {}
        Some((held, _)) => {
            eprintln!("crabapple: Arsonist acknowledged port {port} for a connection on {held}");
        }
        None => eprintln!("crabapple: Arsonist acknowledged port {port} with nothing held"),
    }
}

// [spec:ars:req:macos-linux.executor.linux-config]
// [spec:ars:req:macos-linux.executor.vsock-fd+1]
pub fn run(config: &LinuxConfig) -> Result<()> {
    config.validate()?;
    install_stop_signals();
    ACKNOWLEDGED_BY_ARSONIST.store(config.acknowledge_vsock, Ordering::Relaxed);

    let mtm = MainThreadMarker::new().context("crabapple must run on the main thread")?;
    let vm = linux_machine(config)?;

    // SAFETY: Virtualization APIs are driven exclusively on the main thread.
    unsafe {
        let socket_devices = vm.socketDevices();
        ensure!(!socket_devices.is_empty(), "Linux VM has no vsock device");
        let base = socket_devices.objectAtIndex(0);
        // The only configured socket device is VZVirtioSocketDeviceConfiguration.
        let socket_device: &VZVirtioSocketDevice =
            &*(Retained::as_ptr(&base) as *const VZVirtioSocketDevice);

        // Keep `delegate` alive for the full run loop: VZVirtioSocketListener
        // holds a weak reference to its delegate.
        let delegate = VsockListenerDelegate::new(mtm);
        let listener = VZVirtioSocketListener::new();
        let delegate_proto: &ProtocolObject<dyn VZVirtioSocketListenerDelegate> =
            ProtocolObject::from_ref(&*delegate);
        listener.setDelegate(Some(delegate_proto));
        for &port in &config.vsock_ports {
            socket_device.setSocketListener_forPort(&listener, port);
        }

        completion(|done| vm.startWithCompletionHandler(done)).context("starting the Linux VM")?;
        send_vsock_started(VSOCK_FD).context("notifying host that Linux VM started")?;

        let mut ctrl_open = true;
        loop {
            while ctrl_open {
                match try_recv_host_message(VSOCK_FD) {
                    Ok(Some(HostMessage::Connect(port))) => start_host_connect(socket_device, port),
                    Ok(Some(HostMessage::Received(port))) => release(port),
                    Ok(None) => break,
                    Err(_) => ctrl_open = false,
                }
            }
            if STOP.load(Ordering::Relaxed) {
                if vm.canStop() {
                    completion(|done| vm.stopWithCompletionHandler(done))
                        .context("stopping the Linux VM")?;
                }
                return Ok(());
            }
            match vm.state() {
                VZVirtualMachineState::Stopped => return Ok(()),
                VZVirtualMachineState::Error => bail!("the Linux VM failed"),
                _ => pump(Duration::from_millis(10)),
            }
        }
    }
}

unsafe fn start_host_connect(socket_device: &VZVirtioSocketDevice, port: u32) {
    let block = RcBlock::new(
        move |conn: *mut VZVirtioSocketConnection, err: *mut NSError| {
            if !err.is_null() {
                // SAFETY: framework owns `err` for the duration of the callback.
                eprintln!(
                    "crabapple: vsock connect to port {port} failed: {}",
                    unsafe { &*err }
                );
                return;
            }
            if conn.is_null() {
                return;
            }
            // SAFETY: framework owns `conn` for the duration of the callback.
            let conn = unsafe { &*conn };
            let fd = unsafe { conn.fileDescriptor() };
            match send_vsock_fd(VSOCK_FD, port, fd) {
                Ok(()) => hold(port, conn),
                Err(err) => {
                    eprintln!("crabapple: vsock connect handoff on port {port} failed: {err}")
                }
            }
        },
    );
    unsafe {
        socket_device.connectToPort_completionHandler(port, &block);
    }
}

fn mark_cloexec(fd: i32, label: &str) -> Result<()> {
    // SAFETY: F_SETFD on an inherited descriptor passed by Arsonist.
    ensure!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
        "no {label} descriptor on fd {fd}: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

// [spec:ars:req:macos-linux.executor.linux-config]
fn linux_machine(config: &LinuxConfig) -> Result<Retained<VZVirtualMachine>> {
    mark_cloexec(VSOCK_FD, "vsock control")?;
    mark_cloexec(CONSOLE_FD, "console")?;
    let network = match config.mac_address.as_deref() {
        Some(mac) => {
            mark_cloexec(NETWORK_FD, "network")?;
            let handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                NSFileHandle::alloc(),
                NETWORK_FD,
                true,
            );
            Some((mac, handle))
        }
        None => None,
    };
    let console_write = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
        NSFileHandle::alloc(),
        CONSOLE_FD,
        true,
    );

    // SAFETY: main-thread configuration; every setter retains what it is given.
    unsafe {
        ensure!(
            VZVirtualMachine::isSupported(),
            "this Mac cannot run virtual machines"
        );
        let platform = VZGenericPlatformConfiguration::new();
        let boot = VZLinuxBootLoader::initWithKernelURL(
            VZLinuxBootLoader::alloc(),
            &*url(&config.kernel)?,
        );
        boot.setInitialRamdiskURL(Some(&*url(&config.initrd)?));
        boot.setCommandLine(&NSString::from_str(&config.cmdline));

        let vm = VZVirtualMachineConfiguration::new();
        vm.setPlatform(&platform);
        vm.setBootLoader(Some(&boot));
        vm.setCPUCount(config.cpus);
        vm.setMemorySize(config.memory_mib * 1024 * 1024);

        let mut disks = Vec::new();
        let disk_specs = std::iter::once((&config.rootfs, true))
            .chain(std::iter::once((&config.scratch, false)))
            .chain(config.cache.iter().map(|p| (p, false)))
            .chain(config.volumes.iter().map(|p| (p, false)));
        for (path, read_only) in disk_specs {
            let attachment = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                VZDiskImageStorageDeviceAttachment::alloc(),
                &*url(path)?,
                read_only,
            )
            .map_err(|e| anyhow!("{}: {e}", path.display()))?;
            disks.push(VZVirtioBlockDeviceConfiguration::initWithAttachment(
                VZVirtioBlockDeviceConfiguration::alloc(),
                &attachment,
            ));
        }
        let disk_refs: Vec<&VZStorageDeviceConfiguration> = disks.iter().map(|d| &***d).collect();
        vm.setStorageDevices(&NSArray::from_slice(&disk_refs));

        vm.setEntropyDevices(&NSArray::<VZEntropyDeviceConfiguration>::from_slice(&[
            &VZVirtioEntropyDeviceConfiguration::new(),
        ]));

        let serial_attach =
            VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
                VZFileHandleSerialPortAttachment::alloc(),
                None,
                Some(&console_write),
            );
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration::new();
        serial.setAttachment(Some(&serial_attach));
        vm.setSerialPorts(&NSArray::<VZSerialPortConfiguration>::from_slice(&[
            &serial,
        ]));

        let vsock = VZVirtioSocketDeviceConfiguration::new();
        vm.setSocketDevices(&NSArray::<VZSocketDeviceConfiguration>::from_slice(&[
            &vsock,
        ]));

        if let Some((mac, net_handle)) = network {
            let nic = VZVirtioNetworkDeviceConfiguration::new();
            nic.setMACAddress(
                &*VZMACAddress::initWithString(VZMACAddress::alloc(), &NSString::from_str(mac))
                    .context("invalid MAC address")?,
            );
            nic.setAttachment(Some(
                &VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
                    VZFileHandleNetworkDeviceAttachment::alloc(),
                    &net_handle,
                ),
            ));
            vm.setNetworkDevices(&NSArray::<VZNetworkDeviceConfiguration>::from_slice(&[
                &nic,
            ]));
        }

        vm.validateWithError().map_err(|e| anyhow!("{e}"))?;
        Ok(VZVirtualMachine::initWithConfiguration(
            VZVirtualMachine::alloc(),
            &vm,
        ))
    }
}
