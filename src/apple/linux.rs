//! Single-VM Linux (`linux/arm64`) guest execution under Crabapple
//! (`Virtualization.framework`), supporting both ephemeral sandboxes and
//! pooled slots using the same `GuestConfig` initramfs, `arsonist-init`,
//! EROFS rootfs, ext4 disks, and vsock channels as Firecracker.

use std::{
    fs::{self, File},
    io::{self, Read},
    net::{Ipv4Addr, Shutdown, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::{UnixDatagram, UnixStream},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use arsonist_boot::{
    BRIDGE_VSOCK_BASE, BUILD_OUTPUT_VSOCK_PORT, CACHE_LABEL, CLOCK_VSOCK_PORT, DRAIN_VSOCK_PORT,
    GuestConfig, GuestFile, GuestVolume, READY_VSOCK_PORT, SCRATCH_LABEL, SSH_AGENT_PORT,
    SSH_AUTH_SOCK, STDIO_VSOCK_PORT, StdioFrame, VmInfo, answer_clock, read_frame, write_frame,
};
use bao_ssh_agent::Serving;

use crate::{
    apple::{
        STARTUP, STOP, SlotUser, bind_agent_socket, flush_lines, inheritable_fds_above, link,
        network, remove, terminate,
    },
    cmd::Cmd,
    config::{Config, Slot},
    console, elf, error,
    images::{
        self, KERNEL_FILE_ARM64, ROOTFS_FILE,
        tools::{self, HostTool},
    },
    info, initramfs, log,
    net::SlotAddress,
    registry::Platform,
    sandbox::{
        io::HostEndpoint,
        network::ResolvedNetwork,
        request::ValidatedRun,
        runtime::{
            CancelToken, RunIo, RunOutcome, SlotLease, StdinInput, StopAction, StopController,
        },
        volumes::VolumeLease,
    },
    slot::{self, SshAgents},
    vm, warn,
};

const DRAIN_GRACE: Duration = Duration::from_secs(30);
const STDIO_FLUSH_GRACE: Duration = Duration::from_secs(2);

/// Kernel command line for `linux/arm64` under Virtualization.framework:
/// virtio-console (`hvc0`), PCI enabled (no `pci=off`), and optional static
/// IPv4 configuration when a NIC is attached.
// [spec:ars:req:macos-linux.runtime.boot]
pub(crate) fn linux_boot_args(
    addr: Option<&SlotAddress>,
    hostname: &str,
    dns: &[Ipv4Addr],
    extra: &str,
) -> String {
    let ip = addr.map(|addr| {
        let dns0 = dns.first().map(|d| d.to_string()).unwrap_or_default();
        let dns1 = dns.get(1).map(|d| d.to_string()).unwrap_or_default();
        format!(
            "ip={}::{}:{}:{hostname}:eth0:off:{dns0}:{dns1}",
            addr.guest_ip, addr.host_ip, addr.netmask
        )
    });
    ["console=hvc0", ip.as_deref().unwrap_or(""), extra]
        .into_iter()
        .filter(|a| !a.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Relocate `fd` to a fresh descriptor `>= 10` with `FD_CLOEXEC` so `pre_exec`
/// `dup2` into `{3, 4, 5}` can never clobber another inherited source fd.
fn dup_high(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fd` is an open descriptor owned by the caller; F_DUPFD_CLOEXEC
    // returns a new independent descriptor >= 10 or -1 on error.
    let high = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
    if high < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `high` was just allocated by fcntl.
    Ok(unsafe { OwnedFd::from_raw_fd(high) })
}

pub(crate) struct SpawnedLinuxVm {
    pub(crate) child: Child,
    pub(crate) vsock_ctrl: UnixStream,
    pub(crate) console_rx: File,
}

/// Start Crabapple for a Linux guest with inherited `VSOCK_FD` (4),
/// `CONSOLE_FD` (5), and optional `NETWORK_FD` (3).
// [spec:ars:req:macos-linux.runtime.boot]
pub(crate) fn spawn_linux_crabapple(
    user: &SlotUser,
    executable: &Path,
    config_path: &Path,
    network_worker: Option<UnixDatagram>,
) -> Result<SpawnedLinuxVm> {
    let (host_vsock, child_vsock) = UnixStream::pair().context("creating vsock control socket")?;
    let (console_rx, console_tx) = nix::unistd::pipe().context("creating hvc0 console pipe")?;

    let net_high = network_worker
        .as_ref()
        .map(|w| dup_high(w.as_raw_fd()))
        .transpose()
        .context("duplicating network fd")?;
    let vsock_high = dup_high(child_vsock.as_raw_fd()).context("duplicating vsock fd")?;
    let console_high = dup_high(console_tx.as_raw_fd()).context("duplicating console fd")?;

    let net_fd = net_high.as_ref().map(|f| f.as_raw_fd());
    let vsock_fd = vsock_high.as_raw_fd();
    let console_fd = console_high.as_raw_fd();
    let extra = inheritable_fds_above(crabapple::CONSOLE_FD);

    let mut cmd = user.command(executable);
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    // SAFETY: dup2 and fcntl are async-signal-safe; all source fds are >= 10
    // and therefore disjoint from targets {3, 4, 5}.
    unsafe {
        cmd.pre_exec(move || {
            if let Some(src) = net_fd {
                if libc::dup2(src, crabapple::NETWORK_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
            } else {
                let _ = libc::fcntl(crabapple::NETWORK_FD, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            if libc::dup2(vsock_fd, crabapple::VSOCK_FD) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::dup2(console_fd, crabapple::CONSOLE_FD) < 0 {
                return Err(io::Error::last_os_error());
            }
            for &other in &extra {
                let _ = libc::fcntl(other, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }
    cmd.arg(config_path);
    let child = cmd
        .spawn()
        .with_context(|| format!("starting {}", executable.display()))?;

    // Drop child ends in parent so EOF propagates cleanly on child exit.
    drop(net_high);
    drop(vsock_high);
    drop(console_high);
    drop(network_worker);
    drop(child_vsock);
    drop(console_tx);

    Ok(SpawnedLinuxVm {
        child,
        vsock_ctrl: host_vsock,
        console_rx: File::from(console_rx),
    })
}

/// Hard-link `from` into the Crabapple sandbox container, falling back to an
/// APFS clone/copy when cross-filesystem.
pub(crate) fn stage_readonly_file(from: &Path, to: &Path, user: &SlotUser) -> Result<()> {
    if fs::hard_link(from, to).is_ok() {
        return Ok(());
    }
    fs::copy(from, to)
        .with_context(|| format!("staging {} to {}", from.display(), to.display()))?;
    fs::set_permissions(to, fs::Permissions::from_mode(0o644))?;
    user.own(to)?;
    Ok(())
}

/// Copy `hvc0` console output through `console::Lines` into `on_line`
/// so guests cannot inject NULs, unbounded lines, or log prefixes.
// [spec:ars:req:macos-linux.runtime.boot]
pub(crate) fn spawn_console_sink(
    mut console_rx: File,
    mut on_line: impl FnMut(&str) + Send + 'static,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut lines = console::Lines::new(b"");
        let mut chunk = vec![0u8; 4096];
        let mut out = Vec::new();
        let mut emit = |buf: &mut Vec<u8>| {
            if buf.is_empty() {
                return;
            }
            let text = String::from_utf8_lossy(buf);
            for line in text.lines() {
                on_line(line);
            }
            buf.clear();
        };
        loop {
            match console_rx.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    lines.push(&chunk[..n], &mut out);
                    emit(&mut out);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        lines.finish(&mut out);
        emit(&mut out);
    })
}

pub(crate) type ByteCallback = Box<dyn FnMut(&[u8]) + Send>;
pub(crate) type LineCallback = Box<dyn FnMut(bool, &str) + Send>;

pub(crate) enum StdioHandler {
    Sandbox {
        forward_stdio: bool,
        stdin_rx: Option<std::sync::mpsc::Receiver<StdinInput>>,
        on_stdout: ByteCallback,
        on_stderr: ByteCallback,
    },
    SlotLog,
    LineSink(LineCallback),
}

pub(crate) type BuildOutputHandler = Box<dyn FnOnce(File) + Send>;

pub(crate) struct VsockRelayConfig {
    pub(crate) initrd_path: Option<PathBuf>,
    pub(crate) stdio: Option<StdioHandler>,
    pub(crate) ssh_agent_socket: Option<PathBuf>,
    pub(crate) bridges: Vec<HostEndpoint>,
    pub(crate) on_ready: Option<Box<dyn FnMut() + Send>>,
    pub(crate) build_output: Option<BuildOutputHandler>,
}

/// Host side of Crabapple's `VSOCK_FD` (fd 4) channel: unlinks `initrd.cpio`
/// on `Started`, dispatches accepted vsock fds to stdio / SSH agent / bridges /
/// build capture / readiness / the clock, and sends host-initiated drain
/// requests on `DRAIN_VSOCK_PORT`.
// [spec:ars:req:macos-linux.runtime.boot]
// [spec:ars:req:sandbox.run.secrets-at-rest+1]
// [spec:ars:req:sandbox.stdio+1]
// [spec:ars:req:sandbox.bridges+1]
// [spec:ars:req:stack.clock]
pub(crate) struct VsockRelay {
    ctrl_tx: UnixStream,
    /// Held for each message to Crabapple, which the relay's thread and its
    /// owner both send on the control socket.
    ctrl_sends: Arc<Mutex<()>>,
    started: Arc<AtomicBool>,
    revoked: Arc<AtomicBool>,
    stdio_done: Arc<AtomicBool>,
    capture_done: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    exit_code: Arc<Mutex<Option<i32>>>,
    active_fds: Arc<Mutex<Vec<File>>>,
    thread: Option<JoinHandle<()>>,
}

impl VsockRelay {
    pub(crate) fn spawn(vsock_ctrl: UnixStream, cfg: VsockRelayConfig) -> Result<Self> {
        let ctrl_rx = vsock_ctrl
            .try_clone()
            .context("cloning vsock control socket")?;
        let started = Arc::new(AtomicBool::new(false));
        let revoked = Arc::new(AtomicBool::new(false));
        let has_stdio = cfg.stdio.is_some();
        let stdio_done = Arc::new(AtomicBool::new(!has_stdio));
        let has_capture = cfg.build_output.is_some();
        let capture_done = Arc::new(AtomicBool::new(!has_capture));
        let finished = Arc::new(AtomicBool::new(false));
        let exit_code = Arc::new(Mutex::new(None::<i32>));
        let active_fds: Arc<Mutex<Vec<File>>> = Arc::new(Mutex::new(Vec::new()));
        let ctrl_sends = Arc::new(Mutex::new(()));

        let ctrl_sends_bg = ctrl_sends.clone();
        let started_bg = started.clone();
        let revoked_bg = revoked.clone();
        let stdio_done_bg = stdio_done.clone();
        let capture_done_bg = capture_done.clone();
        let finished_bg = finished.clone();
        let exit_code_bg = exit_code.clone();
        let active_fds_bg = active_fds.clone();

        let thread = thread::spawn(move || {
            let mut initrd_path = cfg.initrd_path;
            let mut stdio_handler = cfg.stdio;
            let mut on_ready = cfg.on_ready;
            let mut build_output = cfg.build_output;
            let mut sub_threads: Vec<JoinHandle<()>> = Vec::new();

            loop {
                match crabapple::recv_vsock_event(ctrl_rx.as_raw_fd()) {
                    Ok(crabapple::VsockEvent::Started) => {
                        if let Some(path) = initrd_path.take()
                            && let Err(e) = fs::remove_file(&path)
                            && e.kind() != io::ErrorKind::NotFound
                        {
                            warn!("removing private initramfs {}: {e}", path.display());
                        }
                        // Set after the unlink: whoever sees the VM started
                        // may count on its private initramfs being gone.
                        started_bg.store(true, Ordering::Release);
                    }
                    Ok(crabapple::VsockEvent::Connection { port, fd }) => {
                        // [spec:ars:req:macos-linux.executor.vsock-fd+1]
                        // Crabapple holds its copy of the descriptor until this.
                        let sent = {
                            let _send = ctrl_sends_bg.lock().unwrap_or_else(|e| e.into_inner());
                            crabapple::send_vsock_ack(ctrl_rx.as_raw_fd(), port)
                        };
                        if let Err(e) = sent {
                            warn!("acknowledging the vsock descriptor for port {port}: {e}");
                        }
                        if revoked_bg.load(Ordering::Acquire) {
                            drop(fd);
                            continue;
                        }
                        // A unit's init connects every minute for as long as
                        // the unit runs, and a thread that has ended keeps its
                        // stack until its handle goes.
                        sub_threads.retain(|t| !t.is_finished());
                        if port == STDIO_VSOCK_PORT {
                            if let Some(handler) = stdio_handler.take() {
                                let exit_bg = exit_code_bg.clone();
                                let done_bg = stdio_done_bg.clone();
                                let stream = File::from(fd);
                                track_fd(&active_fds_bg, &stream);
                                sub_threads.push(thread::spawn(move || {
                                    run_stdio_connection(stream, handler, &exit_bg, &done_bg);
                                }));
                            }
                        } else if port == BUILD_OUTPUT_VSOCK_PORT
                            && let Some(sink) = build_output.take()
                        {
                            let done_bg = capture_done_bg.clone();
                            let stream = File::from(fd);
                            track_fd(&active_fds_bg, &stream);
                            sub_threads.push(thread::spawn(move || {
                                sink(stream);
                                done_bg.store(true, Ordering::Release);
                            }));
                        } else if port == SSH_AGENT_PORT {
                            if let Some(ref agent_sock) = cfg.ssh_agent_socket {
                                let sock = agent_sock.clone();
                                let active = active_fds_bg.clone();
                                sub_threads.push(thread::spawn(move || {
                                    relay_vsock_to_unix(File::from(fd), &sock, &active);
                                }));
                            }
                        } else if port == READY_VSOCK_PORT {
                            if let Some(cb) = on_ready.as_mut() {
                                cb();
                            }
                            drop(fd);
                        } else if port == CLOCK_VSOCK_PORT {
                            // [spec:ars:req:stack.clock]
                            sub_threads.push(thread::spawn(move || {
                                let _ = answer_clock(File::from(fd));
                            }));
                        } else if port == DRAIN_VSOCK_PORT {
                            // Consume the guest's drain ack briefly so the guest sees clean close.
                            sub_threads.push(thread::spawn(move || {
                                let mut stream = File::from(fd);
                                let mut ack = [0u8; 16];
                                let _ = stream.read(&mut ack);
                            }));
                        } else if port >= BRIDGE_VSOCK_BASE {
                            let idx = (port - BRIDGE_VSOCK_BASE) as usize;
                            if let Some(target) = cfg.bridges.get(idx).cloned() {
                                let active = active_fds_bg.clone();
                                sub_threads.push(thread::spawn(move || {
                                    relay_vsock_to_bridge(File::from(fd), &target, &active);
                                }));
                            }
                        }
                    }
                    Ok(crabapple::VsockEvent::Closed) | Err(_) => break,
                }
            }
            for handle in sub_threads {
                let _ = handle.join();
            }
            finished_bg.store(true, Ordering::Release);
        });

        Ok(Self {
            ctrl_tx: vsock_ctrl,
            ctrl_sends,
            started,
            revoked,
            stdio_done,
            capture_done,
            finished,
            exit_code,
            active_fds,
            thread: Some(thread),
        })
    }

    pub(crate) fn has_started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    pub(crate) fn stdio_done(&self) -> bool {
        self.stdio_done.load(Ordering::Acquire)
    }

    pub(crate) fn capture_done(&self) -> bool {
        self.capture_done.load(Ordering::Acquire)
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }

    pub(crate) fn exit_code(&self) -> Option<i32> {
        *self.exit_code.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn send_drain(&self) -> io::Result<()> {
        let _send = self.ctrl_sends.lock().unwrap_or_else(|e| e.into_inner());
        crabapple::send_connect_request(self.ctrl_tx.as_raw_fd(), DRAIN_VSOCK_PORT)
    }

    pub(crate) fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        for fd in self
            .active_fds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            // SAFETY: shutdown on an owned socket descriptor wakes blocked readers/writers.
            unsafe {
                libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR);
            }
        }
        let _ = self.ctrl_tx.shutdown(Shutdown::Both);
    }

    pub(crate) fn join(&mut self) {
        self.revoke();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for VsockRelay {
    fn drop(&mut self) {
        self.revoke();
    }
}

fn track_fd(active: &Mutex<Vec<File>>, fd: &File) {
    if let Ok(dup) = fd.try_clone() {
        active.lock().unwrap_or_else(|e| e.into_inner()).push(dup);
    }
}

fn run_stdio_connection(
    mut reader: File,
    handler: StdioHandler,
    exit_code: &Mutex<Option<i32>>,
    stdio_done: &AtomicBool,
) {
    let Ok(mut writer) = reader.try_clone() else {
        stdio_done.store(true, Ordering::Release);
        return;
    };
    match handler {
        StdioHandler::Sandbox {
            forward_stdio,
            stdin_rx,
            mut on_stdout,
            mut on_stderr,
        } => {
            let stdin_thread = thread::spawn(move || {
                if forward_stdio && let Some(rx) = stdin_rx {
                    while let Ok(input) = rx.recv() {
                        let frame = match input {
                            StdinInput::Data(bytes) => StdioFrame::Stdin(bytes),
                            StdinInput::Eof => StdioFrame::StdinEof,
                        };
                        let is_eof = matches!(frame, StdioFrame::StdinEof);
                        if write_frame(&mut writer, &frame).is_err() || is_eof {
                            return;
                        }
                    }
                }
                let _ = write_frame(&mut writer, &StdioFrame::StdinEof);
            });
            while let Ok(Some(frame)) = read_frame(&mut reader) {
                match frame {
                    StdioFrame::Stdout(bytes) if forward_stdio => on_stdout(&bytes),
                    StdioFrame::Stderr(bytes) if forward_stdio => on_stderr(&bytes),
                    StdioFrame::Exit(code) => {
                        *exit_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
                        break;
                    }
                    _ => {}
                }
            }
            drop(stdin_thread);
        }
        StdioHandler::SlotLog => {
            let _ = write_frame(&mut writer, &StdioFrame::StdinEof);
            let mut out_buf = Vec::new();
            let mut err_buf = Vec::new();
            while let Ok(Some(frame)) = read_frame(&mut reader) {
                match frame {
                    StdioFrame::Stdout(bytes) => {
                        out_buf.extend_from_slice(&bytes);
                        flush_lines(&mut out_buf, false, false);
                    }
                    StdioFrame::Stderr(bytes) => {
                        err_buf.extend_from_slice(&bytes);
                        flush_lines(&mut err_buf, true, false);
                    }
                    StdioFrame::Exit(code) => {
                        *exit_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
                        break;
                    }
                    StdioFrame::Stdin(_) | StdioFrame::StdinEof => {}
                }
            }
            flush_lines(&mut out_buf, false, true);
            flush_lines(&mut err_buf, true, true);
        }
        StdioHandler::LineSink(mut on_line) => {
            let _ = write_frame(&mut writer, &StdioFrame::StdinEof);
            let mut out_lines = console::Lines::new(b"");
            let mut err_lines = console::Lines::new(b"");
            let mut buf = Vec::new();
            let mut emit = |is_err: bool, data: &mut Vec<u8>| {
                if !data.is_empty() {
                    let text = String::from_utf8_lossy(data);
                    for line in text.lines() {
                        on_line(is_err, line);
                    }
                    data.clear();
                }
            };
            while let Ok(Some(frame)) = read_frame(&mut reader) {
                match frame {
                    StdioFrame::Stdout(bytes) => {
                        out_lines.push(&bytes, &mut buf);
                        emit(false, &mut buf);
                    }
                    StdioFrame::Stderr(bytes) => {
                        err_lines.push(&bytes, &mut buf);
                        emit(true, &mut buf);
                    }
                    StdioFrame::Exit(code) => {
                        *exit_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
                        break;
                    }
                    StdioFrame::Stdin(_) | StdioFrame::StdinEof => {}
                }
            }
            out_lines.finish(&mut buf);
            emit(false, &mut buf);
            err_lines.finish(&mut buf);
            emit(true, &mut buf);
        }
    }
    stdio_done.store(true, Ordering::Release);
}

fn relay_vsock_to_unix(vsock: File, target_socket: &Path, active: &Mutex<Vec<File>>) {
    let Ok(upstream) = UnixStream::connect(target_socket) else {
        return;
    };
    let upstream_file = File::from(OwnedFd::from(upstream));
    relay_bidirectional_files(vsock, upstream_file, active);
}

fn relay_vsock_to_bridge(vsock: File, target: &HostEndpoint, active: &Mutex<Vec<File>>) {
    match target {
        HostEndpoint::Unix { path } => relay_vsock_to_unix(vsock, path, active),
        HostEndpoint::Tcp { port } => {
            let Ok(upstream) = TcpStream::connect((Ipv4Addr::LOCALHOST, *port)) else {
                return;
            };
            let upstream_file = File::from(OwnedFd::from(upstream));
            relay_bidirectional_files(vsock, upstream_file, active);
        }
    }
}

fn relay_bidirectional_files(mut a_rx: File, mut b_rx: File, active: &Mutex<Vec<File>>) {
    track_fd(active, &a_rx);
    track_fd(active, &b_rx);
    let (Ok(mut a_tx), Ok(mut b_tx)) = (a_rx.try_clone(), b_rx.try_clone()) else {
        return;
    };
    let a_to_b = thread::spawn(move || {
        let _ = io::copy(&mut a_rx, &mut b_tx);
        // SAFETY: half-close upstream write side on EOF from guest.
        unsafe {
            libc::shutdown(b_tx.as_raw_fd(), libc::SHUT_WR);
        }
    });
    let _ = io::copy(&mut b_rx, &mut a_tx);
    // SAFETY: half-close guest write side on EOF from upstream.
    unsafe {
        libc::shutdown(a_tx.as_raw_fd(), libc::SHUT_WR);
    }
    let _ = a_to_b.join();
}

pub(crate) struct StagedLinuxBoot {
    pub(crate) config_path: PathBuf,
    pub(crate) initrd_path: PathBuf,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_linux_boot(
    dir: &Path,
    user: &SlotUser,
    config: &Config,
    cpus: usize,
    memory_mib: u64,
    kernel_src: &Path,
    rootfs_src: &Path,
    scratch_bytes: u64,
    cache_disk: Option<PathBuf>,
    volumes: &[PathBuf],
    mac_address: Option<String>,
    cmdline: String,
    vsock_ports: Vec<u32>,
    init: &[u8],
    guest: &GuestConfig,
    file_sources: &[initramfs::FileSource<'_>],
) -> Result<StagedLinuxBoot> {
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    user.own(dir)?;

    let kernel = dir.join(KERNEL_FILE_ARM64);
    let rootfs = dir.join(ROOTFS_FILE);
    stage_readonly_file(kernel_src, &kernel, user)?;
    stage_readonly_file(rootfs_src, &rootfs, user)?;

    let scratch = dir.join(vm::jail::SCRATCH);
    tools::prepare_scratch_ext4(
        &config.state_dir,
        &config.tools,
        &scratch,
        scratch_bytes,
        SCRATCH_LABEL,
    )?;
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o600))?;
    user.own(&scratch)?;

    let initrd_path = dir.join(vm::jail::INITRD);
    // [spec:ars:req:sandbox.run.secrets-at-rest+1]
    initramfs::write_private(&initrd_path, user.uid(), |out| {
        initramfs::write(out, init, guest, file_sources)
    })?;

    let linux_cfg = crabapple::LinuxConfig {
        cpus,
        memory_mib,
        kernel,
        initrd: initrd_path.clone(),
        cmdline,
        rootfs,
        scratch,
        cache: cache_disk,
        volumes: volumes.to_vec(),
        mac_address,
        vsock_ports,
        acknowledge_vsock: true,
    };
    linux_cfg.validate()?;

    let config_path = dir.join(crabapple::CONFIG_FILE);
    fs::write(
        &config_path,
        serde_json::to_vec_pretty(&crabapple::Config::Linux(linux_cfg))?,
    )?;
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))?;
    user.own(&config_path)?;

    Ok(StagedLinuxBoot {
        config_path,
        initrd_path,
    })
}

pub(crate) fn collect_vsock_ports(
    ssh_agent: bool,
    bridge_count: usize,
    include_ready: bool,
) -> Vec<u32> {
    let mut ports = vec![STDIO_VSOCK_PORT];
    if include_ready {
        ports.push(READY_VSOCK_PORT);
    }
    if ssh_agent {
        ports.push(SSH_AGENT_PORT);
    }
    for i in 0..bridge_count {
        ports.push(BRIDGE_VSOCK_BASE + i as u32);
    }
    ports
}

fn inject_ssh_agent_env(env: &mut Vec<(String, String)>, enabled: bool) {
    if !enabled {
        return;
    }
    env.retain(|(k, _)| k != "SSH_AUTH_SOCK");
    env.push(("SSH_AUTH_SOCK".into(), SSH_AUTH_SOCK.into()));
}

struct LinuxSandboxCleanup {
    slot: String,
    dir: PathBuf,
    child: Option<Child>,
    relay: Option<VsockRelay>,
    link: Option<link::Link>,
    ssh_agent: Option<(Serving, PathBuf)>,
}

impl LinuxSandboxCleanup {
    fn dispose(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            let _ = terminate(&mut child);
            let deadline = Instant::now() + STOP;
            while child.try_wait()?.is_none() {
                if Instant::now() >= deadline {
                    warn!("{}: Crabapple did not stop; killing it", self.slot);
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        if let Some(mut relay) = self.relay.take() {
            relay.join();
        }
        drop(self.link.take());
        if let Some((serving, sock)) = self.ssh_agent.take() {
            drop(serving);
            let _ = fs::remove_file(sock);
        }
        remove(&self.dir)
    }
}

impl Drop for LinuxSandboxCleanup {
    fn drop(&mut self) {
        let _ = self.dispose();
    }
}

/// Execute one ephemeral `linux/arm64` sandbox run on Crabapple.
// [spec:ars:req:macos-linux.runtime.boot]
// [spec:ars:req:sandbox.run]
// [spec:ars:req:sandbox.stdio+1]
// [spec:ars:req:sandbox.bridges+1]
// [spec:ars:req:sandbox.run.secrets-at-rest+1]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_sandbox(
    config: &Config,
    slot: &SlotLease,
    validated: &ValidatedRun,
    volumes: &[(VolumeLease, String)],
    init: &[u8],
    ssh_agents: &Mutex<SshAgents>,
    mut io: RunIo,
    cancel: &CancelToken,
) -> Result<RunOutcome> {
    let kernel = validated
        .boot_kernel
        .as_ref()
        .context("no arm64 Linux kernel generation was resolved for the run")?;
    let image = validated.image_version()?;
    let command = match &validated.command {
        Some(cmd) => cmd.clone(),
        None => {
            let mut oci = image.meta.entrypoint.clone();
            oci.extend(image.meta.cmd.iter().cloned());
            ensure!(
                !oci.is_empty(),
                "no command in run request and image {} defines neither ENTRYPOINT nor CMD",
                image.meta.image
            );
            oci
        }
    };

    let uid = config.uid_base + slot.index;
    let user = SlotUser::for_uid(uid, &slot.name)?;
    let data = user.container(&config.crabapple.executable)?;
    let dir = data.join(format!("boot-{}", slot.name));
    remove(&dir)?;

    let mut cleanup = LinuxSandboxCleanup {
        slot: slot.name.clone(),
        dir: dir.clone(),
        child: None,
        relay: None,
        link: None,
        ssh_agent: None,
    };

    let address = config.network.subnet.slot(slot.index)?;
    let hostname = vm::guest_hostname(&slot::host_name(), &slot.name);

    // Omit both NIC and Link completely when `network = "none"`.
    let (nic_addr, dns, link_pair) = match &validated.network {
        ResolvedNetwork::None => (None, vec![], None),
        ResolvedNetwork::Egress => {
            let uplink = network::Uplink::new(&config.network)?;
            let dns = uplink.resolvers(&config.network.dns)?;
            let (link, worker) = link::Link::new(address.clone(), Some(uplink), dns.clone(), None)?;
            (Some(address.clone()), dns, Some((link, worker)))
        }
        ResolvedNetwork::Allowlist(cidrs) => {
            let mut uplink = network::Uplink::new(&config.network)?;
            let dns = uplink.resolvers(&config.network.dns)?;
            uplink.set_allowlist(cidrs.clone(), &dns);
            let (link, worker) = link::Link::new(address.clone(), Some(uplink), dns.clone(), None)?;
            (Some(address.clone()), dns, Some((link, worker)))
        }
    };
    let worker = if let Some((link, worker)) = link_pair {
        cleanup.link = Some(link);
        Some(worker)
    } else {
        None
    };

    let ssh_agent = if config.ssh_agent.is_some() && validated.ssh_agent {
        let mut agents = ssh_agents.lock().unwrap_or_else(|e| e.into_inner());
        match agents.agent_for_name(config, &slot.name)? {
            Some((background, agent)) => {
                let socket = slot::ssh_agent_socket(config, &slot.name);
                let listener = bind_agent_socket(&socket)?;
                Some((background.serve(listener, agent)?, socket))
            }
            None => None,
        }
    } else {
        None
    };
    let ssh_agent_socket = ssh_agent.as_ref().map(|(_, s)| s.clone());
    let ssh_agent_enabled = ssh_agent.is_some();
    cleanup.ssh_agent = ssh_agent;

    let mut env = image.meta.env.clone();
    env.extend(validated.env.iter().cloned());
    inject_ssh_agent_env(&mut env, ssh_agent_enabled);

    let mut guest_files: Vec<GuestFile> = config
        .files
        .iter()
        .map(|f| f.guest.clone().into())
        .collect();
    let mut file_sources: Vec<initramfs::FileSource<'_>> = config
        .files
        .iter()
        .map(|f| initramfs::FileSource::Host(f.host.as_path()))
        .collect();
    for f in &validated.files {
        guest_files.push(f.guest_path.clone().into());
        file_sources.push(initramfs::FileSource::Inline {
            data: &f.data,
            mode: f.mode,
        });
    }

    let mut staged_volumes = Vec::with_capacity(volumes.len());
    let mut guest_volumes = Vec::with_capacity(volumes.len());
    for (i, (lease, guest_path)) in volumes.iter().enumerate() {
        let vol_link = dir.join(format!("vol-{i:02}.img"));
        staged_volumes.push((lease.path.clone(), vol_link));
        guest_volumes.push(GuestVolume {
            label: lease.label.clone(),
            guest_path: guest_path.clone(),
            root: None,
        });
    }

    let guest = GuestConfig {
        hostname: hostname.clone(),
        dns: dns.clone(),
        env,
        agent: command,
        cache_paths: vec![],
        cache_drive: false,
        files: guest_files,
        discard: false,
        ssh_agent: ssh_agent_enabled,
        user: image.meta.user.clone(),
        working_dir: image.meta.working_dir.clone(),
        stdio: true,
        bridges: validated.bridges.iter().map(|b| b.guest.clone()).collect(),
        volumes: guest_volumes,
        info: VmInfo {
            slot: slot.name.clone(),
            host: slot::host_name(),
            image: image.meta.image.clone(),
            kernel: kernel.meta.image.clone(),
            arsonist: env!("CARGO_PKG_VERSION").into(),
        },
        unit: None,
        power_off: true,
        step_capture: None,
    };

    let cmdline = linux_boot_args(nic_addr.as_ref(), &hostname, &dns, &config.kernel.args);
    let vsock_ports = collect_vsock_ports(ssh_agent_enabled, validated.bridges.len(), false);

    // Pre-create boot dir and hard-link volume leases inside it before writing vm.json.
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    user.own(&dir)?;
    let mut vm_volumes = Vec::with_capacity(staged_volumes.len());
    for (src, dst) in &staged_volumes {
        fs::hard_link(src, dst)
            .with_context(|| format!("linking volume {} into {}", src.display(), dir.display()))?;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o600))?;
        user.own(dst)?;
        vm_volumes.push(dst.clone());
    }
    // Remove dir so stage_linux_boot creates it cleanly? Instead stage directly into existing dir.
    let kernel_path = dir.join(KERNEL_FILE_ARM64);
    let rootfs_path = dir.join(ROOTFS_FILE);
    stage_readonly_file(&kernel.dir.join(KERNEL_FILE_ARM64), &kernel_path, &user)?;
    stage_readonly_file(&image.dir.join(ROOTFS_FILE), &rootfs_path, &user)?;
    let scratch_path = dir.join(vm::jail::SCRATCH);
    tools::prepare_scratch_ext4(
        &config.state_dir,
        &config.tools,
        &scratch_path,
        validated.scratch_bytes,
        SCRATCH_LABEL,
    )?;
    fs::set_permissions(&scratch_path, fs::Permissions::from_mode(0o600))?;
    user.own(&scratch_path)?;

    let initrd_path = dir.join(vm::jail::INITRD);
    // [spec:ars:req:sandbox.run.secrets-at-rest+1]
    initramfs::write_private(&initrd_path, user.uid(), |out| {
        initramfs::write(out, init, &guest, &file_sources)
    })?;

    let linux_cfg = crabapple::LinuxConfig {
        cpus: validated.vcpus.try_into()?,
        memory_mib: validated.memory_mib,
        kernel: kernel_path,
        initrd: initrd_path.clone(),
        cmdline,
        rootfs: rootfs_path,
        scratch: scratch_path,
        cache: None,
        volumes: vm_volumes,
        mac_address: nic_addr.as_ref().map(|a| a.guest_mac.clone()),
        vsock_ports,
        acknowledge_vsock: true,
    };
    linux_cfg.validate()?;
    let config_path = dir.join(crabapple::CONFIG_FILE);
    fs::write(
        &config_path,
        serde_json::to_vec_pretty(&crabapple::Config::Linux(linux_cfg))?,
    )?;
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))?;
    user.own(&config_path)?;

    let mut spawned =
        spawn_linux_crabapple(&user, &config.crabapple.executable, &config_path, worker)?;
    let stderr_tail = spawned.child.stderr.take().map(console::tail);
    let console_tail = console::tail(spawned.console_rx);
    cleanup.child = Some(spawned.child);

    let host_bridges: Vec<HostEndpoint> =
        validated.bridges.iter().map(|b| b.host.clone()).collect();
    let relay = VsockRelay::spawn(
        spawned.vsock_ctrl,
        VsockRelayConfig {
            initrd_path: Some(initrd_path),
            stdio: Some(StdioHandler::Sandbox {
                forward_stdio: validated.stdio,
                stdin_rx: io.stdin.take(),
                on_stdout: std::mem::replace(&mut io.on_stdout, Box::new(|_| {})),
                on_stderr: std::mem::replace(&mut io.on_stderr, Box::new(|_| {})),
            }),
            ssh_agent_socket,
            bridges: host_bridges,
            on_ready: None,
            build_output: None,
        },
    )?;
    cleanup.relay = Some(relay);

    info!(
        "sandbox {}: booted linux/arm64 {}",
        slot.name, image.meta.image
    );

    let mut stop_ctrl = StopController::new(Instant::now() + validated.timeout, DRAIN_GRACE);
    let mut drain_pending = false;
    let mut stopped_at: Option<Instant> = None;

    let vm_status = loop {
        if let Some(child) = cleanup.child.as_mut()
            && let Some(status) = child.try_wait()?
        {
            break status;
        }
        if stopped_at.is_some_and(|at| at.elapsed() >= STOP)
            && let Some(child) = cleanup.child.as_mut()
        {
            let _ = child.kill();
        }
        let relay = cleanup.relay.as_ref().expect("relay alive while running");
        match stop_ctrl.step(Instant::now(), cancel) {
            StopAction::Drain => {
                if relay.has_started() {
                    if relay.send_drain().is_err() {
                        drain_pending = true;
                    }
                } else {
                    drain_pending = true;
                }
            }
            StopAction::Force => {
                if stopped_at.is_none()
                    && let Some(child) = cleanup.child.as_mut()
                {
                    stopped_at = Some(Instant::now());
                    let _ = terminate(child);
                }
            }
            StopAction::None => {
                if drain_pending && relay.has_started() && relay.send_drain().is_ok() {
                    drain_pending = false;
                }
            }
        }
        if let Some(link) = cleanup.link.as_mut() {
            let mut moved = false;
            for _ in 0..16 {
                match link.poll() {
                    Ok(true) => moved = true,
                    Ok(false) => break,
                    Err(e) => {
                        warn!("sandbox {}: link poll error: {e:#}", slot.name);
                        break;
                    }
                }
            }
            if !moved {
                thread::sleep(Duration::from_millis(2));
            }
        } else {
            thread::sleep(Duration::from_millis(5));
        }
    };

    // Allow vsock stdio a brief window to flush final stdout/stderr/Exit frames.
    if let Some(relay) = cleanup.relay.as_ref() {
        let flush_deadline = Instant::now() + STDIO_FLUSH_GRACE;
        while !relay.stdio_done() && Instant::now() < flush_deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }
    let exit_from_stdio = cleanup.relay.as_ref().and_then(VsockRelay::exit_code);
    cleanup.dispose()?;

    let stderr_msg = stderr_tail.and_then(|h| h.join().ok()).unwrap_or_default();
    let console_msg = console_tail.join().unwrap_or_default();

    let timed_out = stop_ctrl.timed_out();
    let cancelled = stop_ctrl.cancelled();
    let exit_code = if let Some(code) = exit_from_stdio {
        code
    } else if timed_out || cancelled {
        124
    } else if !vm_status.success() {
        let detail = [stderr_msg.as_str(), console_msg.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" | ");
        if detail.is_empty() {
            bail!("Crabapple exited with {vm_status} before guest reported an exit code");
        }
        bail!("Crabapple exited with {vm_status}: {detail}");
    } else {
        0
    };

    Ok(RunOutcome {
        exit_code,
        timed_out,
        cancelled,
    })
}

/// Prepare or check a slot's persistent ext4 cache disk inside its container.
fn prepare_linux_slot_cache(
    config: &Config,
    slot: &Slot,
    data: &Path,
    image: &images::Version,
    user: &SlotUser,
) -> Result<Option<PathBuf>> {
    if config.cache.paths.is_empty() {
        return Ok(None);
    }
    let disk = data.join(vm::jail::CACHE);
    let marker = data.join("cache.image");
    let policy = slot::cache::Policy::new(config, slot, &image.meta.image);
    let existing_bytes = fs::metadata(&disk).ok().map(|m| m.len());
    let made_for = if existing_bytes == Some(policy.bytes) && config.cache.reset_on_image_change {
        fs::read_to_string(&marker).unwrap_or_default()
    } else {
        String::new()
    };
    let mut reason = policy.identity(existing_bytes, &made_for);
    if reason.is_none() {
        let e2fsck = HostTool::E2fsck.resolve(&config.tools)?;
        let fsck = Cmd::new(e2fsck)
            .arg("-p")
            .arg(&disk)
            .ok_codes(&[1, 2, 4, 8])
            .run()?;
        if fsck.code >= 4 {
            reason = Some(format!(
                "e2fsck could not repair it: {}",
                fsck.stdout.trim()
            ));
        } else {
            let dumpe2fs = HostTool::Dumpe2fs.resolve(&config.tools)?;
            let out = Cmd::new(dumpe2fs).arg("-h").arg(&disk).run()?.stdout;
            let field = |name: &str| -> Result<u64> {
                out.lines()
                    .find_map(|l| l.strip_prefix(name)?.strip_prefix(':').map(str::trim))
                    .and_then(|v| v.parse().ok())
                    .with_context(|| format!("dumpe2fs -h {} has no {name:?}", disk.display()))
            };
            let block_size = field("Block size")?;
            let total = field("Block count")?;
            let free = field("Free blocks")?;
            reason = policy.usage((total - free) * block_size, total * block_size);
        }
    }
    if let Some(why) = reason {
        info!("making a new ext4 cache disk for {}: {why}", slot.name);
        let _ = fs::remove_file(&disk);
        tools::format_ext4(&config.tools, &disk, policy.bytes, CACHE_LABEL)?;
        fs::write(&marker, format!("{}\n", image.meta.image))?;
    }
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o600))?;
    user.own(&disk)?;
    Ok(Some(disk))
}

/// One pooled `linux/arm64` slot boot on Crabapple.
// [spec:ars:req:macos-linux.runtime.boot]
pub struct LinuxSlotBoot {
    slot: String,
    dir: PathBuf,
    executable: PathBuf,
    user: SlotUser,
    config_path: PathBuf,
    initrd_path: PathBuf,
    link: link::Link,
    worker: Option<UnixDatagram>,
    ssh_agent: Option<(Serving, PathBuf)>,
    child: Option<Child>,
    relay: Option<VsockRelay>,
    console_thread: Option<JoinHandle<()>>,
    drained: bool,
    stopped: Option<Instant>,
    deadline: Instant,
}

impl LinuxSlotBoot {
    // [spec:ars:req:macos-linux.runtime.boot]
    pub(crate) fn prepare(
        config: &Config,
        slot: &Slot,
        image: &images::Version,
        ssh_agents: &mut SshAgents,
    ) -> Result<Option<Self>> {
        let Some(kernel) = images::current_kernel(config, Platform::LinuxArm64)? else {
            return Ok(None);
        };
        let init = elf::load_init(config.linux_init_path(), Platform::LinuxArm64)?;

        let user = SlotUser::for_uid(config.slot_uid(slot), &slot.name)?;
        let data = user.container(&config.crabapple.executable)?;
        let dir = data.join("boot");
        remove(&dir)?;

        let result = (|| {
            let pool = config.pool(slot);
            let address = config.network.subnet.slot(slot.index)?;
            let uplink = network::Uplink::new(&config.network)?;
            let dns = uplink.resolvers(&config.network.dns)?;
            let hostname = vm::guest_hostname(&slot::host_name(), &slot.name);

            let ssh_agent = match ssh_agents.agent(config, slot)? {
                Some((background, agent)) => {
                    let socket = slot::ssh_agent_socket(config, &slot.name);
                    let listener = bind_agent_socket(&socket)?;
                    Some((background.serve(listener, agent)?, socket))
                }
                None => None,
            };
            let ssh_agent_enabled = ssh_agent.is_some();

            let cache_disk = prepare_linux_slot_cache(config, slot, &data, image, &user)?;
            let resolved = slot::prepare::resolve(config, slot, image, &hostname)?;
            let mut env = resolved.env;
            inject_ssh_agent_env(&mut env, ssh_agent_enabled);

            let guest_files: Vec<GuestFile> = config
                .files
                .iter()
                .map(|f| f.guest.clone().into())
                .collect();
            let file_sources: Vec<initramfs::FileSource<'_>> = config
                .files
                .iter()
                .map(|f| initramfs::FileSource::Host(f.host.as_path()))
                .collect();

            let guest = GuestConfig {
                hostname: hostname.clone(),
                dns: dns.clone(),
                env,
                agent: resolved.command,
                cache_paths: config.cache.paths.clone(),
                cache_drive: cache_disk.is_some(),
                files: guest_files,
                discard: false,
                ssh_agent: ssh_agent_enabled,
                user: image.meta.user.clone(),
                working_dir: image.meta.working_dir.clone(),
                stdio: true,
                bridges: vec![],
                volumes: vec![],
                info: VmInfo {
                    slot: slot.name.clone(),
                    host: slot::host_name(),
                    image: image.meta.image.clone(),
                    kernel: kernel.meta.image.clone(),
                    arsonist: env!("CARGO_PKG_VERSION").into(),
                },
                unit: None,
                power_off: true,
                step_capture: None,
            };

            let cmdline = linux_boot_args(Some(&address), &hostname, &dns, &config.kernel.args);
            let vsock_ports = collect_vsock_ports(ssh_agent_enabled, 0, false);
            let staged = stage_linux_boot(
                &dir,
                &user,
                config,
                pool.vcpus().try_into()?,
                pool.memory_mib(),
                &kernel.dir.join(KERNEL_FILE_ARM64),
                &image.dir.join(ROOTFS_FILE),
                pool.scratch.0,
                cache_disk,
                &[],
                Some(address.guest_mac.clone()),
                cmdline,
                vsock_ports,
                &init,
                &guest,
                &file_sources,
            )?;

            let (link, worker) = link::Link::new(address, Some(uplink), dns, None)?;
            info!(
                "booting {} (linux/arm64) as {hostname}: {}",
                slot.name, image.meta.image
            );
            Ok(LinuxSlotBoot {
                slot: slot.name.clone(),
                dir: dir.clone(),
                executable: config.crabapple.executable.clone(),
                user,
                config_path: staged.config_path,
                initrd_path: staged.initrd_path,
                link,
                worker: Some(worker),
                ssh_agent,
                child: None,
                relay: None,
                console_thread: None,
                drained: false,
                stopped: None,
                deadline: Instant::now() + STARTUP,
            })
        })();
        if result.is_err() {
            let _ = remove(&dir);
        }
        result.map(Some)
    }

    pub(crate) fn start(&mut self) -> Result<()> {
        let worker = self.worker.take().context("boot already started")?;
        let spawned = spawn_linux_crabapple(
            &self.user,
            &self.executable,
            &self.config_path,
            Some(worker),
        )?;
        self.console_thread = Some(spawn_console_sink(spawned.console_rx, |line| {
            log::write_guest_line(false, line);
        }));
        let ssh_agent_socket = self.ssh_agent.as_ref().map(|(_, s)| s.clone());
        let relay = VsockRelay::spawn(
            spawned.vsock_ctrl,
            VsockRelayConfig {
                initrd_path: Some(self.initrd_path.clone()),
                stdio: Some(StdioHandler::SlotLog),
                ssh_agent_socket,
                bridges: vec![],
                on_ready: None,
                build_output: None,
            },
        )?;
        self.child = Some(spawned.child);
        self.relay = Some(relay);
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        if self.stopped.is_none()
            && let Some(child) = self.child.as_mut()
        {
            self.stopped = Some(Instant::now());
            terminate(child)?;
        }
        Ok(())
    }

    pub(crate) fn poll(&mut self) -> Result<Option<bool>> {
        let child = self.child.as_mut().context("boot has not started")?;
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                warn!("{}: Crabapple exited {status}", self.slot);
            }
            let exit = self.relay.as_ref().and_then(VsockRelay::exit_code);
            return Ok(Some(status.success() && exit == Some(0)));
        }
        if self.stopped.is_some_and(|at| at.elapsed() >= STOP) {
            warn!("{}: Crabapple did not exit after SIGTERM", self.slot);
            return Ok(Some(false));
        }
        if let Some(relay) = self.relay.as_ref()
            && !relay.has_started()
            && Instant::now() >= self.deadline
        {
            error!("{}: Linux VM did not start within {:?}", self.slot, STARTUP);
            self.stop()?;
        }
        if self.stopped.is_none() {
            for _ in 0..16 {
                match self.link.poll() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        error!("{}: link error: {e:#}", self.slot);
                        self.stop()?;
                        break;
                    }
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn drain(&mut self) -> Result<()> {
        let started = self.relay.as_ref().is_some_and(VsockRelay::has_started);
        if !started {
            info!(
                "{}: the Linux VM has not started yet; stopping it",
                self.slot
            );
            return self.stop();
        }
        if !self.drained {
            self.drained = true;
            if let Some(relay) = self.relay.as_ref()
                && let Err(e) = relay.send_drain()
            {
                warn!("{}: vsock drain failed ({e}); stopping VM", self.slot);
                return self.stop();
            }
        }
        Ok(())
    }

    pub(crate) fn force(&mut self) -> Result<()> {
        self.stop()
    }

    pub(crate) fn dispose(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            terminate(&mut child)?;
            let deadline = Instant::now() + STOP;
            while child.try_wait()?.is_none() {
                if Instant::now() >= deadline {
                    warn!("{}: Crabapple did not stop; killing it", self.slot);
                    child.kill()?;
                    child.wait()?;
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
        if let Some(mut relay) = self.relay.take() {
            relay.join();
        }
        if let Some(handle) = self.console_thread.take() {
            let _ = handle.join();
        }
        if let Some((serving, socket)) = self.ssh_agent.take() {
            drop(serving);
            let _ = fs::remove_file(socket);
        }
        remove(&self.dir)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    use super::*;

    // [spec:ars:req:macos-linux.runtime.boot/test]
    // [spec:ars:req:stack.clock/test]
    #[test]
    fn apple_linux_runtime_args_staging_and_vsock_channels() -> Result<(), String> {
        struct Observed {
            none_args: String,
            net_args: String,
            initrd_unlinked_on_start: bool,
            stdio_stdout: Vec<u8>,
            stdio_stderr: Vec<u8>,
            stdio_stdin_seen: Vec<u8>,
            stdio_exit: Option<i32>,
            ssh_agent_reply: Vec<u8>,
            bridge_reply: Vec<u8>,
            clock: arsonist_boot::ClockOffset,
            /// Each message Crabapple got from the relay: an acknowledgement
            /// for each descriptor, in order, then the drain request.
            host_messages: Vec<crabapple::HostMessage>,
            vsock_ports_full: Vec<u32>,
            staged_no_net_mac: Option<String>,
            staged_initrd_mode: u32,
        }
        fn produce() -> Observed {
            let addr = "172.30.0.0/16"
                .parse::<crate::net::Subnet>()
                .unwrap()
                .slot(0)
                .unwrap();
            let dns = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
            let none_args = linux_boot_args(None, "host-slot1", &[], "quiet");
            let net_args = linux_boot_args(Some(&addr), "host-slot1", &dns, "quiet");

            let root = std::env::temp_dir()
                .join(format!("arsonist-apple-linux-test-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();

            // 1. Verify private initrd staging & vm.json with network = none.
            let fake_initrd = root.join("initrd.cpio");
            let uid = nix::unistd::geteuid().as_raw();
            let guest = GuestConfig {
                hostname: "h".into(),
                dns: vec![],
                env: vec![],
                agent: vec!["/bin/true".into()],
                cache_paths: vec![],
                cache_drive: false,
                files: vec![],
                discard: false,
                ssh_agent: false,
                user: None,
                working_dir: None,
                stdio: true,
                bridges: vec![],
                volumes: vec![],
                info: VmInfo {
                    slot: "s".into(),
                    host: "h".into(),
                    image: "i".into(),
                    kernel: "k".into(),
                    arsonist: "0".into(),
                },
                unit: None,
                power_off: true,
                step_capture: None,
            };
            initramfs::write_private(&fake_initrd, uid, |out| {
                initramfs::write(out, b"INIT", &guest, &[])
            })
            .unwrap();
            let staged_initrd_mode =
                fs::metadata(&fake_initrd).unwrap().permissions().mode() & 0o777;

            let linux_cfg = crabapple::LinuxConfig {
                cpus: 1,
                memory_mib: 256,
                kernel: root.join("Image"),
                initrd: fake_initrd.clone(),
                cmdline: none_args.clone(),
                rootfs: root.join("rootfs.erofs"),
                scratch: root.join("scratch.ext4"),
                cache: None,
                volumes: vec![],
                mac_address: None,
                vsock_ports: collect_vsock_ports(false, 0, false),
                acknowledge_vsock: true,
            };
            linux_cfg.validate().unwrap();
            let staged_no_net_mac = linux_cfg.mac_address.clone();

            // 2. Spin up mock SSH agent Unix listener and TCP bridge listener.
            let agent_sock = root.join("agent.sock");
            let agent_listener = UnixListener::bind(&agent_sock).unwrap();
            let agent_server = thread::spawn(move || {
                let (mut s, _) = agent_listener.accept().unwrap();
                let mut buf = [0u8; 5];
                s.read_exact(&mut buf).unwrap();
                s.write_all(&buf).unwrap();
            });

            let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let tcp_port = tcp_listener.local_addr().unwrap().port();
            let tcp_server = thread::spawn(move || {
                let (mut s, _) = tcp_listener.accept().unwrap();
                let mut buf = [0u8; 6];
                s.read_exact(&mut buf).unwrap();
                s.write_all(&buf).unwrap();
            });

            // 3. Drive VsockRelay over a real UnixStream::pair simulating Crabapple fd 4.
            let (host_ctrl, child_ctrl) = UnixStream::pair().unwrap();
            let (stdin_tx, stdin_rx) = mpsc::channel();
            let captured_out = Arc::new(Mutex::new(Vec::<u8>::new()));
            let captured_err = Arc::new(Mutex::new(Vec::<u8>::new()));
            let out_cb = captured_out.clone();
            let err_cb = captured_err.clone();

            let mut relay = VsockRelay::spawn(
                host_ctrl,
                VsockRelayConfig {
                    initrd_path: Some(fake_initrd.clone()),
                    stdio: Some(StdioHandler::Sandbox {
                        forward_stdio: true,
                        stdin_rx: Some(stdin_rx),
                        on_stdout: Box::new(move |b| out_cb.lock().unwrap().extend_from_slice(b)),
                        on_stderr: Box::new(move |b| err_cb.lock().unwrap().extend_from_slice(b)),
                    }),
                    ssh_agent_socket: Some(agent_sock),
                    bridges: vec![HostEndpoint::Tcp { port: tcp_port }],
                    on_ready: None,
                    build_output: None,
                },
            )
            .unwrap();

            // Started event must unlink private initrd immediately.
            crabapple::send_vsock_started(child_ctrl.as_raw_fd()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while !relay.has_started() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            let initrd_unlinked_on_start = !fake_initrd.exists();

            // Stdio channel (port 1023). Each channel keeps the sender's copy
            // of its descriptor until the relay has answered on it: macOS can
            // hand the receiver a dead socket, one that reads EOF at once,
            // when the sender closes its copy while the descriptor is in
            // flight and the receiver is just reaching recvmsg.
            let (mut guest_stdio, child_stdio) = UnixStream::pair().unwrap();
            crabapple::send_vsock_fd(
                child_ctrl.as_raw_fd(),
                STDIO_VSOCK_PORT,
                child_stdio.as_raw_fd(),
            )
            .unwrap();
            stdin_tx.send(StdinInput::Data(b"hello".to_vec())).unwrap();
            stdin_tx.send(StdinInput::Eof).unwrap();
            let stdin_frame = read_frame(&mut guest_stdio).unwrap().unwrap();
            let stdio_stdin_seen = match stdin_frame {
                StdioFrame::Stdin(b) => b,
                other => panic!("expected Stdin, got {other:?}"),
            };
            assert!(matches!(
                read_frame(&mut guest_stdio).unwrap(),
                Some(StdioFrame::StdinEof)
            ));
            write_frame(&mut guest_stdio, &StdioFrame::Stdout(b"out-ok".to_vec())).unwrap();
            write_frame(&mut guest_stdio, &StdioFrame::Stderr(b"err-ok".to_vec())).unwrap();
            write_frame(&mut guest_stdio, &StdioFrame::Exit(42)).unwrap();
            drop(guest_stdio);
            while !relay.stdio_done() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            drop(child_stdio);

            // SSH agent channel (port 1022).
            let (mut guest_agent, child_agent) = UnixStream::pair().unwrap();
            crabapple::send_vsock_fd(
                child_ctrl.as_raw_fd(),
                SSH_AGENT_PORT,
                child_agent.as_raw_fd(),
            )
            .unwrap();
            guest_agent.write_all(b"agent").unwrap();
            let mut ssh_agent_reply = [0u8; 5];
            guest_agent.read_exact(&mut ssh_agent_reply).unwrap();
            drop(child_agent);
            drop(guest_agent);

            // Bridge channel (port 1024).
            let (mut guest_bridge, child_bridge) = UnixStream::pair().unwrap();
            crabapple::send_vsock_fd(
                child_ctrl.as_raw_fd(),
                BRIDGE_VSOCK_BASE,
                child_bridge.as_raw_fd(),
            )
            .unwrap();
            guest_bridge.write_all(b"bridge").unwrap();
            let mut bridge_reply = [0u8; 6];
            guest_bridge.read_exact(&mut bridge_reply).unwrap();
            drop(child_bridge);
            drop(guest_bridge);

            // The clock (port 1019).
            let (guest_clock, child_clock) = UnixStream::pair().unwrap();
            crabapple::send_vsock_fd(
                child_ctrl.as_raw_fd(),
                CLOCK_VSOCK_PORT,
                child_clock.as_raw_fd(),
            )
            .unwrap();
            let clock = arsonist_boot::ask_clock(&guest_clock).unwrap();
            drop(child_clock);
            drop(guest_clock);

            // Graceful drain request -> port 1020.
            relay.send_drain().unwrap();
            let mut host_messages = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(2);
            while host_messages.len() < 5 && Instant::now() < deadline {
                match crabapple::try_recv_host_message(child_ctrl.as_raw_fd()).unwrap() {
                    Some(message) => host_messages.push(message),
                    None => thread::sleep(Duration::from_millis(5)),
                }
            }

            let stdio_exit = relay.exit_code();
            drop(child_ctrl);
            relay.join();
            agent_server.join().unwrap();
            tcp_server.join().unwrap();

            let stdio_stdout = captured_out.lock().unwrap().clone();
            let stdio_stderr = captured_err.lock().unwrap().clone();
            let vsock_ports_full = collect_vsock_ports(true, 2, true);
            let _ = fs::remove_dir_all(&root);

            Observed {
                none_args,
                net_args,
                initrd_unlinked_on_start,
                stdio_stdout,
                stdio_stderr,
                stdio_stdin_seen,
                stdio_exit,
                ssh_agent_reply: ssh_agent_reply.to_vec(),
                bridge_reply: bridge_reply.to_vec(),
                clock,
                host_messages,
                vsock_ports_full,
                staged_no_net_mac,
                staged_initrd_mode,
            }
        }
        fn check(
            Observed {
                none_args,
                net_args,
                initrd_unlinked_on_start,
                stdio_stdout,
                stdio_stderr,
                stdio_stdin_seen,
                stdio_exit,
                ssh_agent_reply,
                bridge_reply,
                clock,
                host_messages,
                vsock_ports_full,
                staged_no_net_mac,
                staged_initrd_mode,
            }: Observed,
        ) -> Result<(), String> {
            if !none_args.contains("console=hvc0")
                || none_args.contains("pci=off")
                || none_args.contains("ip=")
            {
                return Err(format!("unexpected none_args: {none_args}"));
            }
            if !net_args.contains("console=hvc0")
                || !net_args.contains(
                    "ip=172.30.0.2::172.30.0.1:255.255.255.252:host-slot1:eth0:off:1.1.1.1:8.8.8.8",
                )
                || net_args.contains("pci=off")
            {
                return Err(format!("unexpected net_args: {net_args}"));
            }
            if staged_no_net_mac.is_some() || staged_initrd_mode != 0o400 {
                return Err(format!(
                    "unexpected staging: mac={staged_no_net_mac:?} mode={staged_initrd_mode:o}"
                ));
            }
            if !initrd_unlinked_on_start {
                return Err("initrd.cpio was not unlinked on Started event".into());
            }
            if stdio_stdin_seen != b"hello"
                || stdio_stdout != b"out-ok"
                || stdio_stderr != b"err-ok"
                || stdio_exit != Some(42)
            {
                return Err(format!(
                    "stdio relay mismatch: in={stdio_stdin_seen:?} out={stdio_stdout:?} err={stdio_stderr:?} exit={stdio_exit:?}"
                ));
            }
            if ssh_agent_reply != b"agent" || bridge_reply != b"bridge" {
                return Err("ssh agent or bridge vsock relay failed".into());
            }
            if clock.ahead_nanos.abs() > clock.within_nanos + 1_000 {
                return Err(format!("one clock measured apart from itself: {clock:?}"));
            }
            use crabapple::HostMessage::{Connect, Received};
            let expected = [
                Received(STDIO_VSOCK_PORT),
                Received(SSH_AGENT_PORT),
                Received(BRIDGE_VSOCK_BASE),
                Received(CLOCK_VSOCK_PORT),
                Connect(DRAIN_VSOCK_PORT),
            ];
            if host_messages != expected {
                return Err(format!(
                    "unexpected messages to Crabapple: {host_messages:?}"
                ));
            }
            if vsock_ports_full != vec![1023, 1021, 1022, 1024, 1025] {
                return Err(format!("unexpected vsock ports: {vsock_ports_full:?}"));
            }
            Ok(())
        }
        check(produce())
    }
}
