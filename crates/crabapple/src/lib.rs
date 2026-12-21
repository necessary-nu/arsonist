//! Crabapple boots one macOS or Linux VM with Virtualization.framework and
//! exits when it stops, as Firecracker does on Linux hosts. Arsonist writes the
//! VM's [`Config`] into the boot directory and starts `crabapple <vm.json>` as
//! the slot's user, passing inherited descriptors for the guest's Ethernet link
//! ([`NETWORK_FD`]), Linux vsock handoff ([`VSOCK_FD`]), and Linux console
//! ([`CONSOLE_FD`]).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const CONFIG_FILE: &str = "vm.json";

/// A connected Unix datagram socket, one Ethernet frame per datagram.
pub const NETWORK_FD: i32 = 3;

/// Connected Unix stream carrying Linux guest vsock startup notifications,
/// host-to-guest connect requests, and `SCM_RIGHTS` vsock file descriptors.
pub const VSOCK_FD: i32 = 4;

/// Write end of the pipe receiving Linux `hvc0` virtio-console output.
pub const CONSOLE_FD: i32 = 5;

/// What `crabapple --init` is for: macOS makes an App Sandbox container the
/// first time a user runs the app, and Arsonist puts boots in it.
pub const BUNDLE_ID: &str = "nu.necessary.arsonist.crabapple";

// [spec:ars:req:crabapple.executor.config]
// [spec:ars:req:macos-linux.executor.linux-config]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "guest", rename_all = "snake_case", deny_unknown_fields)]
pub enum Config {
    Macos(MacosConfig),
    Linux(LinuxConfig),
}

// [spec:ars:req:crabapple.executor.config]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacosConfig {
    pub cpus: usize,
    pub memory_mib: u64,
    /// `VZMacHardwareModel.dataRepresentation`, base64, from the image.
    pub hardware_model: String,
    pub mac_address: String,
    pub disk: PathBuf,
    /// The image's auxiliary storage.
    pub nvram: PathBuf,
    /// A second disk that outlives the boot.
    pub cache: Option<PathBuf>,
    /// Additional per-tenant persistent volume disks attached as virtio block devices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<PathBuf>,
    /// Base64 `VZMacMachineIdentifier.dataRepresentation` for snapshot restore.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    /// On SIGUSR1, pause and save VM state here (plus sibling `.machine-id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_state: Option<PathBuf>,
    /// Restore VM state from this file and hot-attach cache/volumes over USB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_state: Option<PathBuf>,
}

// [spec:ars:req:macos-linux.executor.linux-config]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxConfig {
    pub cpus: usize,
    pub memory_mib: u64,
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub cmdline: String,
    /// Read-only EROFS rootfs (`/dev/vda`).
    pub rootfs: PathBuf,
    /// Writable ext4 scratch disk (`/dev/vdb`).
    pub scratch: PathBuf,
    /// Optional writable ext4 cache disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<PathBuf>,
    /// Optional writable ext4 volume disks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<PathBuf>,
    /// Guest NIC MAC address; omitted when running with no network device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    /// Guest-initiated vsock ports to accept and forward over [`VSOCK_FD`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vsock_ports: Vec<u32>,
    /// Arsonist acknowledges each descriptor passed over [`VSOCK_FD`], and
    /// Crabapple holds its connection until then. A Crabapple that predates
    /// the field refuses the configuration rather than reading the
    /// acknowledgements as connect requests.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acknowledge_vsock: bool,
}

pub fn machine_id_path(state_path: &Path) -> PathBuf {
    state_path.with_extension("machine-id")
}

impl MacosConfig {
    pub fn validate_snapshot_fields(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !(self.save_state.is_some() && self.restore_state.is_some()),
            "cannot set both save_state and restore_state"
        );
        if self.save_state.is_some() {
            anyhow::ensure!(
                self.cache.is_none() && self.volumes.is_empty(),
                "snapshot save must run with no cache or volume disks attached"
            );
        }
        if self.restore_state.is_some() {
            anyhow::ensure!(
                self.machine_id.is_some(),
                "restore_state requires machine_id"
            );
        }
        Ok(())
    }
}

impl LinuxConfig {
    // [spec:ars:req:macos-linux.executor.linux-config]
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.cpus >= 1, "Linux guest requires at least 1 vCPU");
        anyhow::ensure!(
            self.memory_mib >= 128,
            "Linux guest requires at least 128 MiB of memory"
        );
        let tokens: Vec<&str> = self.cmdline.split_whitespace().collect();
        anyhow::ensure!(
            tokens.contains(&"console=hvc0"),
            "Linux guest cmdline must enable console=hvc0"
        );
        anyhow::ensure!(
            !tokens.contains(&"pci=off"),
            "Linux guest cmdline must not set pci=off under Virtualization.framework"
        );
        let mut seen = std::collections::HashSet::with_capacity(self.vsock_ports.len());
        for &port in &self.vsock_ports {
            anyhow::ensure!(port != 0, "vsock port 0 is reserved");
            // The top bit marks an acknowledgement on the control socket.
            anyhow::ensure!(port < 0x8000_0000, "vsock port {port} is out of range");
            anyhow::ensure!(seen.insert(port), "duplicate vsock port {port}");
        }
        Ok(())
    }
}

#[cfg(unix)]
mod vsock_ipc {
    use std::{
        io, mem,
        os::fd::{FromRawFd, OwnedFd, RawFd},
    };

    /// Events sent by Crabapple to Arsonist over [`super::VSOCK_FD`].
    // [spec:ars:req:macos-linux.executor.vsock-fd+1]
    #[derive(Debug)]
    pub enum VsockEvent {
        /// Emitted once `VZVirtualMachine::startWithCompletionHandler:` succeeds
        /// so Arsonist can unlink the private initramfs immediately.
        Started,
        /// A guest-initiated or host-requested vsock connection handed over via
        /// `SCM_RIGHTS`.
        Connection { port: u32, fd: OwnedFd },
        /// Crabapple closed [`super::VSOCK_FD`].
        Closed,
    }

    /// Set in a word Arsonist sends over [`super::VSOCK_FD`] when it
    /// acknowledges the descriptor for the port in the other bits, and clear
    /// in a connect request.
    const ACKNOWLEDGED: u32 = 0x8000_0000;

    /// What Arsonist sends Crabapple over [`super::VSOCK_FD`].
    // [spec:ars:req:macos-linux.executor.vsock-fd+1]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HostMessage {
        /// Connect to this guest port and hand the connection over.
        Connect(u32),
        /// The descriptor for this port, the oldest not yet acknowledged,
        /// has arrived.
        Received(u32),
    }

    #[repr(C)]
    union CmsgBuf {
        _align: libc::cmsghdr,
        bytes: [u8; 64],
    }

    /// Notify Arsonist that the Linux VM has started.
    // [spec:ars:req:macos-linux.executor.vsock-fd+1]
    pub fn send_vsock_started(sock: RawFd) -> io::Result<()> {
        let mut payload = 0u32.to_le_bytes();
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        // SAFETY: zeroed msghdr with valid 4-byte iovec and no control buffer.
        unsafe {
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            let n = libc::sendmsg(sock, &msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n as usize != payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short vsock start message",
                ));
            }
        }
        Ok(())
    }

    /// Hand a vsock connection's descriptor and port to Arsonist over `sock`
    /// using `SCM_RIGHTS`.
    // [spec:ars:req:macos-linux.executor.vsock-fd+1]
    pub fn send_vsock_fd(sock: RawFd, port: u32, fd: RawFd) -> io::Result<()> {
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "vsock port 0 is reserved",
            ));
        }
        let mut payload = port.to_le_bytes();
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        let mut cmsg_buf = CmsgBuf { bytes: [0u8; 64] };
        // SAFETY: CMSG_SPACE/CMSG_LEN compute sizes for one RawFd; buffer is 64
        // bytes and aligned to cmsghdr.
        unsafe {
            let space = libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) as usize;
            assert!(space <= mem::size_of::<CmsgBuf>());
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.bytes.as_mut_ptr().cast();
            msg.msg_controllen = space as _;

            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                (&fd as *const RawFd).cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                mem::size_of::<RawFd>(),
            );

            let n = libc::sendmsg(sock, &msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n as usize != payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short vsock fd message",
                ));
            }
        }
        Ok(())
    }

    /// Receive the next [`VsockEvent`] from Crabapple on `sock`.
    // [spec:ars:req:macos-linux.executor.vsock-fd+1]
    pub fn recv_vsock_event(sock: RawFd) -> io::Result<VsockEvent> {
        let mut payload = [0u8; 4];
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        let mut cmsg_buf = CmsgBuf { bytes: [0u8; 64] };
        // SAFETY: valid 4-byte iovec and aligned control buffer for SCM_RIGHTS.
        unsafe {
            let space = libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) as usize;
            assert!(space <= mem::size_of::<CmsgBuf>());
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.bytes.as_mut_ptr().cast();
            msg.msg_controllen = space as _;

            let n = libc::recvmsg(sock, &mut msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n == 0 {
                return Ok(VsockEvent::Closed);
            }
            if n as usize != payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("short vsock event ({n} bytes)"),
                ));
            }
            let mut got_fd: Option<OwnedFd> = None;
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let mut raw: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cmsg),
                        (&mut raw as *mut RawFd).cast::<u8>(),
                        mem::size_of::<RawFd>(),
                    );
                    if raw >= 0 {
                        let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                        got_fd = Some(OwnedFd::from_raw_fd(raw));
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
            let port = u32::from_le_bytes(payload);
            match (port, got_fd) {
                (0, None) => Ok(VsockEvent::Started),
                (0, Some(_)) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected descriptor attached to start event",
                )),
                (port, Some(fd)) => Ok(VsockEvent::Connection { port, fd }),
                (port, None) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("missing descriptor for vsock port {port}"),
                )),
            }
        }
    }

    /// Ask Crabapple to initiate a host-to-guest `connectToPort:` on `port`.
    // [spec:ars:req:macos-linux.executor.vsock-fd+1]
    pub fn send_connect_request(sock: RawFd, port: u32) -> io::Result<()> {
        if port == 0 || port & ACKNOWLEDGED != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("vsock port {port} cannot be requested"),
            ));
        }
        send_host_word(sock, port)
    }

    /// Acknowledge to Crabapple, from Arsonist, the descriptor just received
    /// for `port`.
    // [spec:ars:req:macos-linux.executor.vsock-fd+1]
    pub fn send_vsock_ack(sock: RawFd, port: u32) -> io::Result<()> {
        send_host_word(sock, port | ACKNOWLEDGED)
    }

    fn send_host_word(sock: RawFd, word: u32) -> io::Result<()> {
        let buf = word.to_le_bytes();
        // SAFETY: sending 4-byte stack buffer on connected Unix socket.
        let n = unsafe { libc::send(sock, buf.as_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short message to Crabapple",
            ));
        }
        Ok(())
    }

    /// Non-blocking poll in Crabapple for Arsonist's next message.
    // [spec:ars:req:macos-linux.executor.vsock-fd+1]
    pub fn try_recv_host_message(sock: RawFd) -> io::Result<Option<HostMessage>> {
        let mut buf = [0u8; 4];
        // SAFETY: non-blocking 4-byte recv into stack buffer.
        let n = unsafe { libc::recv(sock, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "vsock control socket closed",
            ));
        }
        if n as usize != buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("short vsock connect request ({n} bytes)"),
            ));
        }
        let word = u32::from_le_bytes(buf);
        let port = word & !ACKNOWLEDGED;
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid vsock port 0",
            ));
        }
        Ok(Some(if word & ACKNOWLEDGED != 0 {
            HostMessage::Received(port)
        } else {
            HostMessage::Connect(port)
        }))
    }
}

#[cfg(unix)]
pub use vsock_ipc::{
    HostMessage, VsockEvent, recv_vsock_event, send_connect_request, send_vsock_ack, send_vsock_fd,
    send_vsock_started, try_recv_host_message,
};

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:crabapple.executor.config/test]
    #[test]
    fn macos_config_round_trips_and_validates_snapshots() -> Result<(), String> {
        struct Observed {
            round_tripped: bool,
            has_macos_tag: bool,
            machine_id_sibling: PathBuf,
            unknown_field_rejected: bool,
            untagged_rejected: bool,
            restore_valid: bool,
            both_rejected: bool,
            missing_id_rejected: bool,
            save_with_vol_rejected: bool,
            save_clean_valid: bool,
            save_with_cache_rejected: bool,
            cold_valid: bool,
        }
        fn produce() -> Observed {
            let inner = MacosConfig {
                cpus: 4,
                memory_mib: 4096,
                hardware_model: "AQ==".into(),
                mac_address: "06:00:ac:1e:00:02".into(),
                disk: PathBuf::from("/tmp/disk.img"),
                nvram: PathBuf::from("/tmp/nvram.bin"),
                cache: None,
                volumes: vec![PathBuf::from("/tmp/vol.img")],
                machine_id: Some("AQID".into()),
                save_state: None,
                restore_state: Some(PathBuf::from("/tmp/state.vzvmsave")),
            };
            let cfg = Config::Macos(inner.clone());
            let json = serde_json::to_string(&cfg).unwrap();
            let parsed: Config = serde_json::from_str(&json).unwrap();

            let mut both = inner.clone();
            both.save_state = Some(PathBuf::from("/tmp/save.vzvmsave"));

            let mut missing_id = inner.clone();
            missing_id.machine_id = None;

            let mut save_with_vol = inner.clone();
            save_with_vol.restore_state = None;
            save_with_vol.save_state = Some(PathBuf::from("/tmp/save.vzvmsave"));
            let save_with_vol_rejected = save_with_vol.validate_snapshot_fields().is_err();

            save_with_vol.volumes.clear();
            let save_clean_valid = save_with_vol.validate_snapshot_fields().is_ok();

            let mut save_with_cache = save_with_vol;
            save_with_cache.cache = Some(PathBuf::from("/tmp/cache.img"));

            let mut cold = inner.clone();
            cold.restore_state = None;
            cold.machine_id = None;

            Observed {
                round_tripped: parsed == cfg,
                has_macos_tag: json.contains(r#""guest":"macos""#),
                machine_id_sibling: machine_id_path(Path::new("/tmp/state.vzvmsave")),
                unknown_field_rejected: serde_json::from_str::<Config>(
                    r#"{"guest":"macos","unknown":1}"#,
                )
                .is_err(),
                untagged_rejected: serde_json::from_str::<Config>(r#"{"cpus":4}"#).is_err(),
                restore_valid: inner.validate_snapshot_fields().is_ok(),
                both_rejected: both.validate_snapshot_fields().is_err(),
                missing_id_rejected: missing_id.validate_snapshot_fields().is_err(),
                save_with_vol_rejected,
                save_clean_valid,
                save_with_cache_rejected: save_with_cache.validate_snapshot_fields().is_err(),
                cold_valid: cold.validate_snapshot_fields().is_ok(),
            }
        }
        fn check(
            Observed {
                round_tripped,
                has_macos_tag,
                machine_id_sibling,
                unknown_field_rejected,
                untagged_rejected,
                restore_valid,
                both_rejected,
                missing_id_rejected,
                save_with_vol_rejected,
                save_clean_valid,
                save_with_cache_rejected,
                cold_valid,
            }: Observed,
        ) -> Result<(), String> {
            if !round_tripped || !has_macos_tag {
                return Err("macos config did not round-trip with guest tag".into());
            }
            if machine_id_sibling != Path::new("/tmp/state.machine-id") {
                return Err(format!("unexpected sibling path: {machine_id_sibling:?}"));
            }
            if !unknown_field_rejected || !untagged_rejected {
                return Err("malformed configs must be rejected".into());
            }
            if !restore_valid || !save_clean_valid || !cold_valid {
                return Err("valid snapshot configs were rejected".into());
            }
            if !both_rejected
                || !missing_id_rejected
                || !save_with_vol_rejected
                || !save_with_cache_rejected
            {
                return Err("invalid snapshot configs were accepted".into());
            }
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:macos-linux.executor.linux-config/test]
    #[test]
    fn linux_config_round_trips_and_validates_fields() -> Result<(), String> {
        struct Observed {
            round_tripped: bool,
            has_linux_tag: bool,
            valid_ok: bool,
            no_net_ok: bool,
            zero_cpu_rejected: bool,
            low_mem_rejected: bool,
            missing_hvc0_rejected: bool,
            pci_off_rejected: bool,
            zero_port_rejected: bool,
            high_port_rejected: bool,
            dup_port_rejected: bool,
            unknown_field_rejected: bool,
            fd_numbers: (i32, i32, i32),
        }
        fn produce() -> Observed {
            let base = LinuxConfig {
                cpus: 1,
                memory_mib: 128,
                kernel: PathBuf::from("/tmp/Image"),
                initrd: PathBuf::from("/tmp/initrd.cpio"),
                cmdline: "console=hvc0 root=/dev/vda ro".into(),
                rootfs: PathBuf::from("/tmp/rootfs.erofs"),
                scratch: PathBuf::from("/tmp/scratch.ext4"),
                cache: Some(PathBuf::from("/tmp/cache.ext4")),
                volumes: vec![PathBuf::from("/tmp/vol0.ext4")],
                mac_address: Some("06:00:ac:1e:00:02".into()),
                vsock_ports: vec![1021, 1022, 1023],
                acknowledge_vsock: true,
            };
            let cfg = Config::Linux(base.clone());
            let json = serde_json::to_string(&cfg).unwrap();
            let parsed: Config = serde_json::from_str(&json).unwrap();

            let mut no_net = base.clone();
            no_net.mac_address = None;

            let mut zero_cpu = base.clone();
            zero_cpu.cpus = 0;

            let mut low_mem = base.clone();
            low_mem.memory_mib = 64;

            let mut no_hvc0 = base.clone();
            no_hvc0.cmdline = "console=ttyS0".into();

            let mut pci_off = base.clone();
            pci_off.cmdline = "console=hvc0 pci=off".into();

            let mut zero_port = base.clone();
            zero_port.vsock_ports = vec![0, 1023];

            let mut high_port = base.clone();
            high_port.vsock_ports = vec![1023, 0x8000_0400];

            let mut dup_port = base.clone();
            dup_port.vsock_ports = vec![1023, 1023];

            Observed {
                round_tripped: parsed == cfg,
                has_linux_tag: json.contains(r#""guest":"linux""#),
                valid_ok: base.validate().is_ok(),
                no_net_ok: no_net.validate().is_ok(),
                zero_cpu_rejected: zero_cpu.validate().is_err(),
                low_mem_rejected: low_mem.validate().is_err(),
                missing_hvc0_rejected: no_hvc0.validate().is_err(),
                pci_off_rejected: pci_off.validate().is_err(),
                zero_port_rejected: zero_port.validate().is_err(),
                high_port_rejected: high_port.validate().is_err(),
                dup_port_rejected: dup_port.validate().is_err(),
                unknown_field_rejected: serde_json::from_str::<Config>(
                    r#"{"guest":"linux","extra":1}"#,
                )
                .is_err(),
                fd_numbers: (NETWORK_FD, VSOCK_FD, CONSOLE_FD),
            }
        }
        fn check(
            Observed {
                round_tripped,
                has_linux_tag,
                valid_ok,
                no_net_ok,
                zero_cpu_rejected,
                low_mem_rejected,
                missing_hvc0_rejected,
                pci_off_rejected,
                zero_port_rejected,
                high_port_rejected,
                dup_port_rejected,
                unknown_field_rejected,
                fd_numbers,
            }: Observed,
        ) -> Result<(), String> {
            if !round_tripped || !has_linux_tag {
                return Err("linux config did not round-trip with guest tag".into());
            }
            if !valid_ok || !no_net_ok {
                return Err("valid linux configs were rejected".into());
            }
            if !zero_cpu_rejected
                || !low_mem_rejected
                || !missing_hvc0_rejected
                || !pci_off_rejected
                || !zero_port_rejected
                || !high_port_rejected
                || !dup_port_rejected
                || !unknown_field_rejected
            {
                return Err("invalid linux configs were accepted".into());
            }
            if fd_numbers != (3, 4, 5) {
                return Err(format!("unexpected fd numbers: {fd_numbers:?}"));
            }
            Ok(())
        }
        check(produce())
    }

    #[cfg(unix)]
    // [spec:ars:req:macos-linux.executor.vsock-fd+1/test]
    #[test]
    fn vsock_ipc_passes_start_fds_and_connect_requests() -> Result<(), String> {
        use std::{
            io::{Read, Write},
            os::{
                fd::{AsRawFd, FromRawFd},
                unix::net::UnixStream,
            },
        };

        struct Observed {
            saw_started: bool,
            received_port: u32,
            received_payload: Vec<u8>,
            reply_payload: Vec<u8>,
            peer_saw_eof: bool,
            empty_poll_none: bool,
            /// A connect request, an acknowledgement, and whether a port
            /// carrying the acknowledgement bit could be requested.
            host_messages: (Option<HostMessage>, Option<HostMessage>, bool),
            saw_closed: bool,
        }
        fn produce() -> Observed {
            let (parent, child) = UnixStream::pair().unwrap();
            let (guest_peer, child_conn) = UnixStream::pair().unwrap();

            // Send Started and a connection back-to-back before parent reads either,
            // then drop child_conn immediately (matching VZVirtioSocketConnection release).
            send_vsock_started(child.as_raw_fd()).unwrap();
            send_vsock_fd(child.as_raw_fd(), 1023, child_conn.as_raw_fd()).unwrap();
            drop(child_conn);

            let saw_started = matches!(
                recv_vsock_event(parent.as_raw_fd()).unwrap(),
                VsockEvent::Started
            );
            let (received_port, received_fd) = match recv_vsock_event(parent.as_raw_fd()).unwrap() {
                VsockEvent::Connection { port, fd } => (port, fd),
                other => panic!("expected Connection, got {other:?}"),
            };

            let mut host_stream = unsafe { UnixStream::from_raw_fd(received_fd.into_raw_fd()) };
            let mut guest_stream = guest_peer;
            guest_stream.write_all(b"ping").unwrap();
            let mut received_payload = [0u8; 4];
            host_stream.read_exact(&mut received_payload).unwrap();
            host_stream.write_all(b"pong").unwrap();
            let mut reply_payload = [0u8; 4];
            guest_stream.read_exact(&mut reply_payload).unwrap();

            // Closing the host fd delivers immediate EOF to the peer because
            // child_conn was dropped immediately after send_vsock_fd.
            drop(host_stream);
            let mut eof_buf = [0u8; 1];
            let peer_saw_eof = guest_stream.read(&mut eof_buf).unwrap() == 0;

            let empty_poll_none = try_recv_host_message(child.as_raw_fd()).unwrap().is_none();
            send_connect_request(parent.as_raw_fd(), 1020).unwrap();
            let connect = try_recv_host_message(child.as_raw_fd()).unwrap();
            send_vsock_ack(parent.as_raw_fd(), 1023).unwrap();
            let ack = try_recv_host_message(child.as_raw_fd()).unwrap();
            let high_requested = send_connect_request(parent.as_raw_fd(), 0x8000_0400).is_ok();
            let host_messages = (connect, ack, high_requested);

            drop(child);
            let saw_closed = matches!(
                recv_vsock_event(parent.as_raw_fd()).unwrap(),
                VsockEvent::Closed
            );

            Observed {
                saw_started,
                received_port,
                received_payload: received_payload.to_vec(),
                reply_payload: reply_payload.to_vec(),
                peer_saw_eof,
                empty_poll_none,
                host_messages,
                saw_closed,
            }
        }
        fn check(
            Observed {
                saw_started,
                received_port,
                received_payload,
                reply_payload,
                peer_saw_eof,
                empty_poll_none,
                host_messages,
                saw_closed,
            }: Observed,
        ) -> Result<(), String> {
            if !saw_started {
                return Err("did not receive Started event".into());
            }
            if received_port != 1023 || received_payload != b"ping" || reply_payload != b"pong" {
                return Err(format!(
                    "unexpected vsock handoff: port={received_port}, rx={received_payload:?}, tx={reply_payload:?}"
                ));
            }
            if !peer_saw_eof {
                return Err("closing parent fd did not deliver immediate EOF to peer".into());
            }
            let expected = (
                Some(HostMessage::Connect(1020)),
                Some(HostMessage::Received(1023)),
                false,
            );
            if !empty_poll_none || host_messages != expected {
                return Err(format!(
                    "unexpected messages from the host: {host_messages:?}"
                ));
            }
            if !saw_closed {
                return Err("did not observe Closed after child exited".into());
            }
            Ok(())
        }
        use std::os::fd::IntoRawFd;
        check(produce())
    }
}
