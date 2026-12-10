//! Windows guest bootstrap (`arsonist windows-guest`) for `windows-hyperv`
//! VMs: `AF_HYPERV` control protocol, async drain, framed stdio, OpenSSH
//! named-pipe signing relay, scoped TCP bridges, and cache/volume mounting.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};

#[cfg(any(windows, test))]
use crate::windows::protocol::VM_INFO_PATH;
use crate::{
    protocol::VmInfo,
    sandbox::{
        io::{GuestEndpoint, relay_child_stdio, status_code},
        volumes::GuestVolume,
    },
    windows::protocol::{CACHE_LABEL, Cache, Job, SSH_AGENT_PIPE, ToGuest, ToHost},
};

use unstarted::{report_unstarted, start, unstarted_status};

mod unstarted;

type DuplexStream = (Box<dyn Read + Send>, Box<dyn Write + Send>);

/// Transport and storage hooks for a guest control session. Windows production
/// boots plug in `AF_HYPERV` sockets and VHDX mounting; unit tests plug in
/// loopback streams and temporary directories.
pub trait GuestHooks: Send + Sync + 'static {
    fn prepare_storage(&self, _job: &Job) -> Result<()> {
        Ok(())
    }

    fn connect_stdio(&self) -> Result<DuplexStream> {
        bail!("stdio stream requested without a configured transport")
    }

    fn connect_ssh_agent(&self) -> Result<DuplexStream> {
        bail!("ssh-agent stream requested without a configured transport")
    }

    fn connect_bridge(&self, _index: usize) -> Result<DuplexStream> {
        bail!("bridge stream requested without a configured transport")
    }

    fn sync_clock_utc(&self, _unix_secs: u64) -> Result<()> {
        Ok(())
    }

    fn prepare_snapshot(&self) {}
}

/// Guest-side control/stdio/bridge transport selected at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestTransport {
    HyperV,
    VioSock,
}

/// Auto-detect the guest transport: prefer `AF_HYPERV` when running on Hyper-V,
/// falling back to `virtio-vsock` (`viosock`) when running under Linux KVM.
// [spec:ars:req:windows-kvm.guest.viosock]
pub fn select_guest_transport(
    hv_available: bool,
    viosock_available: bool,
) -> Result<GuestTransport> {
    if hv_available {
        Ok(GuestTransport::HyperV)
    } else if viosock_available {
        Ok(GuestTransport::VioSock)
    } else {
        bail!("neither AF_HYPERV nor virtio-vsock (viosock) transport is available")
    }
}

struct NoopHooks;
impl GuestHooks for NoopHooks {}

/// Resolve the final environment map for a guest workload: ordered entries
/// with later entries overriding earlier ones, plus `ARSONIST_VM_INFO` and
/// `SSH_AUTH_SOCK` (when SSH signing is enabled).
// [spec:ars:req:arrowslit.guest.job]
// [spec:ars:req:arrowslit.isolation.signing]
pub fn resolve_guest_env(job: &Job, vm_info_path: &Path) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (k, v) in &job.env {
        env.insert(k.clone(), v.clone());
    }
    if job.info.is_some() {
        env.insert(
            "ARSONIST_VM_INFO".into(),
            vm_info_path.to_string_lossy().into_owned(),
        );
    }
    if job.ssh_agent {
        env.insert("SSH_AUTH_SOCK".into(), SSH_AGENT_PIPE.into());
    }
    env
}

/// Persist `VmInfo` to `dest` (`vm.json`) inside the guest.
// [spec:ars:req:arrowslit.guest.job]
pub fn write_vm_info(info: &VmInfo, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(info)?;
    fs::write(dest, bytes).with_context(|| format!("writing {}", dest.display()))
}

/// Extract a bounded tar payload sent over the control channel into guest paths,
/// always consuming all `tar_bytes` so subsequent `ToGuest` lines stay aligned.
pub fn unpack_job_files<R: Read>(reader: R, tar_bytes: u64, root: &Path) -> Result<()> {
    if tar_bytes == 0 {
        return Ok(());
    }
    let mut limited = reader.take(tar_bytes);
    {
        let mut archive = tar::Archive::new(&mut limited);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let rel = entry.path()?.into_owned();
            let target = map_guest_target(root, &rel)?;
            if entry.header().entry_type().is_dir() {
                fs::create_dir_all(&target)?;
            } else if entry.header().entry_type().is_file() {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut out = fs::File::create(&target)?;
                io::copy(&mut entry, &mut out)?;
            }
        }
    }
    io::copy(&mut limited, &mut io::sink())?;
    Ok(())
}

fn map_guest_target(root: &Path, entry_path: &Path) -> Result<PathBuf> {
    let mut out = root.to_path_buf();
    for comp in entry_path.components() {
        match comp {
            std::path::Component::Normal(p) => out.push(p),
            std::path::Component::CurDir | std::path::Component::RootDir => {}
            std::path::Component::Prefix(_) => {}
            std::path::Component::ParentDir => {
                bail!("job file path {:?} escapes guest root", entry_path)
            }
        }
    }
    Ok(out)
}

/// Clear all entries under `cache_root` when its occupancy meets or exceeds
/// `reset_usage`.
pub fn prune_cache_if_over_usage(
    cache_root: &Path,
    used_fraction: f64,
    reset_usage: f64,
) -> Result<bool> {
    if used_fraction < reset_usage || !cache_root.exists() {
        return Ok(false);
    }
    for entry in fs::read_dir(cache_root)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(true)
}

/// Build a PowerShell script that onlines attached virtual SCSI disks,
/// initializes/formats unformatted disks with NTFS and their expected labels,
/// clears the cache volume if it exceeds `reset_usage`, and binds NTFS
/// directory junctions for `cache.paths` and `volumes`.
pub fn build_volume_mount_script(cache: Option<&Cache>, volumes: &[GuestVolume]) -> String {
    let mut lines = vec![
        "$ErrorActionPreference = 'Stop'".to_string(),
        "Get-Disk | Where-Object { $_.IsOffline } | Set-Disk -IsOffline $false".to_string(),
        "Get-Disk | Where-Object { $_.IsReadOnly } | Set-Disk -IsReadOnly $false".to_string(),
    ];

    let mut label_targets: Vec<(String, u8)> = Vec::new();
    if cache.is_some() {
        label_targets.push((CACHE_LABEL.to_string(), 1));
    }
    for (idx, vol) in volumes.iter().enumerate() {
        label_targets.push((vol.label.clone(), 2 + idx as u8));
    }

    for (label, disk_num) in &label_targets {
        let q_label = ps_quote(label);
        lines.push(format!(
            "$d = Get-Disk -Number {disk_num} -ErrorAction SilentlyContinue; \
             if ($d -and $d.PartitionStyle -eq 'RAW') {{ \
               Initialize-Disk -Number {disk_num} -PartitionStyle GPT; \
               New-Partition -DiskNumber {disk_num} -UseMaximumSize -AssignDriveLetter | \
                 Format-Volume -FileSystem NTFS -NewFileSystemLabel {q_label} -Confirm:$false | Out-Null \
             }}"
        ));
    }

    if let Some(cache) = cache {
        let q_cache = ps_quote(CACHE_LABEL);
        lines.push(format!(
            "$cv = Get-Volume | Where-Object {{ $_.FileSystemLabel -eq {q_cache} }} | Select-Object -First 1; \
             if ($cv -and $cv.DriveLetter) {{ \
               $root = \"$($cv.DriveLetter):\\\"; \
               if ($cv.Size -gt 0 -and ((($cv.Size - $cv.SizeRemaining) / $cv.Size) -ge {reset})) {{ \
                 Get-ChildItem -LiteralPath $root -Force | Remove-Item -Recurse -Force \
               }} \
             }}",
            reset = cache.reset_usage,
        ));
        for (idx, target) in cache.paths.iter().enumerate() {
            let q_target = ps_quote(target);
            lines.push(format!(
                "if ($cv -and $cv.DriveLetter) {{ \
                   $sub = Join-Path \"$($cv.DriveLetter):\\\" 'p{idx}'; \
                   New-Item -ItemType Directory -Force -Path $sub | Out-Null; \
                   $parent = Split-Path -Parent {q_target}; \
                   if ($parent) {{ New-Item -ItemType Directory -Force -Path $parent | Out-Null }}; \
                   if (Test-Path -LiteralPath {q_target}) {{ Remove-Item -LiteralPath {q_target} -Recurse -Force }}; \
                   New-Item -ItemType Junction -Path {q_target} -Target $sub | Out-Null \
                 }}"
            ));
        }
    }

    for vol in volumes {
        let q_label = ps_quote(&vol.label);
        let q_target = ps_quote(&vol.guest_path);
        lines.push(format!(
            "$vv = Get-Volume | Where-Object {{ $_.FileSystemLabel -eq {q_label} }} | Select-Object -First 1; \
             if (-not $vv -or -not $vv.DriveLetter) {{ throw ('missing volume ' + {q_label}) }}; \
             $vroot = \"$($vv.DriveLetter):\\\"; \
             $vparent = Split-Path -Parent {q_target}; \
             if ($vparent) {{ New-Item -ItemType Directory -Force -Path $vparent | Out-Null }}; \
             if (Test-Path -LiteralPath {q_target}) {{ Remove-Item -LiteralPath {q_target} -Recurse -Force }}; \
             New-Item -ItemType Junction -Path {q_target} -Target $vroot | Out-Null"
        ));
    }

    lines.join("\n")
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Read one JSON control message (`ToGuest`) line from `reader`.
pub fn read_control_message<R: BufRead>(reader: &mut R) -> Result<Option<ToGuest>> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let msg: ToGuest = serde_json::from_str(line.trim()).context("parsing ToGuest message")?;
    Ok(Some(msg))
}

/// Write one JSON control message (`ToHost`) line to `writer`.
pub fn write_control_message<W: Write>(writer: &mut W, msg: &ToHost) -> Result<()> {
    let line = serde_json::to_string(msg)?;
    writeln!(writer, "{line}")?;
    writer.flush().context("flushing ToHost message")
}

fn write_shared_control<W: Write>(writer: &Arc<Mutex<W>>, msg: &ToHost) -> Result<()> {
    let mut guard = writer.lock().unwrap_or_else(|e| e.into_inner());
    write_control_message(&mut *guard, msg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOutcome {
    Snapshot,
    DrainedBeforeJob,
    Disconnected,
    Completed { exit_code: i32 },
}

/// Run a guest control session with default no-op transport hooks (suitable for
/// non-stdio/non-bridge unit tests).
pub fn run_control_session<R: Read + Send + 'static, W: Write + Send + 'static>(
    reader: R,
    writer: W,
    file_root: &Path,
    vm_info_path: &Path,
) -> Result<SessionOutcome> {
    run_control_session_with_hooks(reader, writer, file_root, vm_info_path, Arc::new(NoopHooks))
}

/// Spawn the workload configured by `job`, wire framed stdio, SSH agent pipe,
/// scoped TCP bridges, and concurrent `ToGuest::Drain` handling, and emit
/// `ToHost::Started` / `ToHost::Exited`. A job whose process never starts
/// still ends with `ToHost::Exited`, its status saying why.
// [spec:ars:req:arrowslit.guest.job]
// [spec:ars:req:arrowslit.guest.protocol]
// [spec:ars:req:arrowslit.isolation.signing]
// [spec:ars:req:sandbox.run.unreported-exit]
pub fn run_control_session_with_hooks<R: Read + Send + 'static, W: Write + Send + 'static>(
    reader: R,
    writer: W,
    file_root: &Path,
    vm_info_path: &Path,
    hooks: Arc<dyn GuestHooks>,
) -> Result<SessionOutcome> {
    let mut buf = BufReader::new(reader);
    let Some(msg) = read_control_message(&mut buf)? else {
        return Ok(SessionOutcome::Disconnected);
    };
    match msg {
        ToGuest::Snapshot => {
            hooks.prepare_snapshot();
            Ok(SessionOutcome::Snapshot)
        }
        ToGuest::Drain => Ok(SessionOutcome::DrainedBeforeJob),
        ToGuest::Job(job) => {
            let writer = Arc::new(Mutex::new(writer));
            let done = Arc::new(AtomicBool::new(false));
            let mut helpers: Vec<thread::JoinHandle<()>> = Vec::new();

            let started = (|| {
                ensure!(!job.command.is_empty(), "job command must be nonempty");
                if let Some(utc_secs) = job.utc_unix_secs {
                    let _ = hooks.sync_clock_utc(utc_secs);
                }
                hooks.prepare_storage(&job)?;
                unpack_job_files(&mut buf, job.files, file_root)?;
                if let Some(info) = &job.info {
                    write_vm_info(info, vm_info_path)?;
                }

                for (index, endpoint) in job.bridges.iter().enumerate() {
                    helpers.push(spawn_bridge_listener(
                        index,
                        endpoint,
                        writer.clone(),
                        hooks.clone(),
                        done.clone(),
                    )?);
                }

                #[cfg(windows)]
                if job.ssh_agent {
                    helpers.push(spawn_ssh_agent_pipe(
                        writer.clone(),
                        hooks.clone(),
                        done.clone(),
                    ));
                }

                let env = resolve_guest_env(&job, vm_info_path);
                let mut cmd = Command::new(&job.command[0]);
                cmd.args(&job.command[1..]).env_clear().envs(&env);
                if job.stdio {
                    cmd.stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                } else {
                    cmd.stdin(Stdio::null())
                        .stdout(Stdio::inherit())
                        .stderr(Stdio::inherit());
                }
                if let Some(wd) = &job.working_dir {
                    cmd.current_dir(wd);
                }
                spawn_confined(cmd)
            })();
            let (mut child, handle) = match started {
                Ok(started) => started,
                Err(e) => {
                    // The helpers wind down on their own; one may be
                    // waiting on a client that never comes.
                    done.store(true, Ordering::Release);
                    let status = unstarted_status(&e);
                    report_unstarted(&*hooks, job.stdio, &writer, &format!("{e:#}"), status)?;
                    return Ok(SessionOutcome::Completed { exit_code: status });
                }
            };
            let child_pid = child.id();

            write_shared_control(&writer, &ToHost::Started)?;

            let drain_done = done.clone();
            let drain_handle = handle.clone();
            let drain_thread = thread::spawn(move || {
                let mut drain_count = 0u8;
                while !drain_done.load(Ordering::Acquire) {
                    match read_control_message(&mut buf) {
                        Ok(Some(ToGuest::Drain)) => {
                            drain_count = drain_count.saturating_add(1);
                            signal_child_drain(child_pid, &drain_handle, drain_count > 1);
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    }
                }
            });

            let status: ExitStatus = if job.stdio {
                let (from_host, to_host) = hooks.connect_stdio()?;
                relay_child_stdio(&mut child, from_host, to_host)?
            } else {
                child.wait().context("waiting for guest workload")?
            };

            done.store(true, Ordering::Release);
            drop(handle);
            let code = status_code(status);
            write_shared_control(
                &writer,
                &ToHost::Exited {
                    success: status.success(),
                    code: Some(code),
                },
            )?;
            for h in helpers {
                let _ = h.join();
            }
            drop(drain_thread);
            Ok(SessionOutcome::Completed { exit_code: code })
        }
    }
}

fn spawn_bridge_listener<W: Write + Send + 'static>(
    index: usize,
    endpoint: &GuestEndpoint,
    writer: Arc<Mutex<W>>,
    hooks: Arc<dyn GuestHooks>,
    done: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>> {
    let port = match endpoint {
        GuestEndpoint::Tcp { port } => *port,
        GuestEndpoint::Unix { path } => {
            bail!("Windows guest bridge {path:?} requires TCP endpoint")
        }
    };
    let listener = TcpListener::bind(("127.0.0.1", port))
        .with_context(|| format!("binding guest bridge TCP port {port}"))?;
    listener.set_nonblocking(true)?;
    Ok(thread::spawn(move || {
        while !done.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((client, _)) => {
                    let _ = client.set_nonblocking(false);
                    if write_shared_control(&writer, &ToHost::Bridge { index }).is_err() {
                        break;
                    }
                    let Ok((mut host_r, mut host_w)) = hooks.connect_bridge(index) else {
                        continue;
                    };
                    let Ok(mut client_r) = client.try_clone() else {
                        continue;
                    };
                    let mut client_w = client;
                    thread::spawn(move || {
                        let up = thread::spawn(move || {
                            let _ = io::copy(&mut client_r, &mut host_w);
                        });
                        let _ = io::copy(&mut host_r, &mut client_w);
                        let _ = client_w.shutdown(Shutdown::Both);
                        let _ = up.join();
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    }))
}

#[cfg(windows)]
fn spawn_ssh_agent_pipe<W: Write + Send + 'static>(
    writer: Arc<Mutex<W>>,
    hooks: Arc<dyn GuestHooks>,
    done: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    // Authenticated Users inside this single-use VM may use the signing pipe.
    const GUEST_AGENT_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";
    thread::spawn(move || {
        while !done.load(Ordering::Acquire) {
            let Ok(mut conn) = arsonist_client::pipe::accept_secure_pipe(
                Path::new(SSH_AGENT_PIPE),
                GUEST_AGENT_SDDL,
            ) else {
                thread::sleep(Duration::from_millis(100));
                continue;
            };
            if done.load(Ordering::Acquire) {
                break;
            }
            if write_shared_control(&writer, &ToHost::SshAgent).is_err() {
                break;
            }
            let Ok((mut host_r, mut host_w)) = hooks.connect_ssh_agent() else {
                continue;
            };
            let Ok(mut pipe_w) = conn.try_clone() else {
                continue;
            };
            thread::spawn(move || {
                let down = thread::spawn(move || {
                    let _ = io::copy(&mut host_r, &mut pipe_w);
                });
                let _ = io::copy(conn.file_mut(), &mut host_w);
                let _ = down.join();
            });
        }
    })
}

#[cfg(windows)]
type ConfinedHandle = Arc<Mutex<Option<arrowslit::job::JobObject>>>;
#[cfg(not(windows))]
type ConfinedHandle = Arc<()>;

/// Starts the workload in a job object that kills it once the guest lets
/// go. The job object comes first, so that failing to make one leaves no
/// process running unconfined.
fn spawn_confined(mut cmd: Command) -> Result<(Child, ConfinedHandle)> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP lets CTRL_BREAK_EVENT target the workload cleanly.
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
        let job = arrowslit::job::JobObject::create_kill_on_close()?;
        let mut child = start(&mut cmd)?;
        if let Err(e) = job.assign(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e.context("confining the guest workload"));
        }
        Ok((child, Arc::new(Mutex::new(Some(job)))))
    }
    #[cfg(not(windows))]
    {
        let child = start(&mut cmd)?;
        Ok((child, Arc::new(())))
    }
}

fn signal_child_drain(pid: u32, handle: &ConfinedHandle, force: bool) {
    #[cfg(windows)]
    {
        if !force && arrowslit::job::send_ctrl_break(pid) {
            return;
        }
        if let Ok(guard) = handle.lock()
            && let Some(job) = guard.as_ref()
        {
            let _ = job.terminate(137);
        }
    }
    #[cfg(unix)]
    {
        let _ = handle;
        let sig = if force {
            nix::sys::signal::Signal::SIGKILL
        } else {
            nix::sys::signal::Signal::SIGTERM
        };
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), sig);
    }
}

#[cfg(windows)]
fn prepare_windows_storage(job: &Job) -> Result<()> {
    if job.cache.is_none() && job.volumes.is_empty() {
        return Ok(());
    }
    let script = build_volume_mount_script(job.cache.as_ref(), &job.volumes);
    let status = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .status()
        .context("running Windows guest volume mount script")?;
    ensure!(status.success(), "volume mount script failed ({status})");
    Ok(())
}

#[cfg(windows)]
struct HvGuestHooks;

#[cfg(windows)]
impl GuestHooks for HvGuestHooks {
    fn prepare_storage(&self, job: &Job) -> Result<()> {
        prepare_windows_storage(job)
    }

    fn connect_stdio(&self) -> Result<DuplexStream> {
        let s =
            crate::windows::hv_socket::HvStream::connect(&crate::windows::hv_socket::HvAddr::new(
                crate::windows::hv_socket::HV_GUID_PARENT,
                crate::windows::protocol::STDIO_PORT,
            )?)?;
        Ok((Box::new(s.clone()), Box::new(s)))
    }

    fn connect_ssh_agent(&self) -> Result<DuplexStream> {
        let s =
            crate::windows::hv_socket::HvStream::connect(&crate::windows::hv_socket::HvAddr::new(
                crate::windows::hv_socket::HV_GUID_PARENT,
                crate::windows::protocol::SSH_AGENT_PORT,
            )?)?;
        Ok((Box::new(s.clone()), Box::new(s)))
    }

    fn connect_bridge(&self, index: usize) -> Result<DuplexStream> {
        let port = crate::windows::protocol::BRIDGE_PORT_BASE
            .checked_add(index as u32)
            .context("bridge port overflow")?;
        let s =
            crate::windows::hv_socket::HvStream::connect(&crate::windows::hv_socket::HvAddr::new(
                crate::windows::hv_socket::HV_GUID_PARENT,
                port,
            )?)?;
        Ok((Box::new(s.clone()), Box::new(s)))
    }

    fn sync_clock_utc(&self, unix_secs: u64) -> Result<()> {
        arrowslit::viosock::set_system_time_utc(unix_secs)
    }

    fn prepare_snapshot(&self) {
        flush_windows_memory_for_snapshot();
    }
}

#[cfg(windows)]
struct VioSockGuestHooks;

#[cfg(windows)]
impl GuestHooks for VioSockGuestHooks {
    fn prepare_storage(&self, job: &Job) -> Result<()> {
        prepare_windows_storage(job)
    }

    fn connect_stdio(&self) -> Result<DuplexStream> {
        let s = arrowslit::viosock::VioSockStream::connect(arrowslit::viosock::VioSockAddr::new(
            arrowslit::viosock::VMADDR_CID_HOST,
            crate::windows::protocol::STDIO_PORT,
        )?)?;
        Ok((Box::new(s.clone()), Box::new(s)))
    }

    fn connect_ssh_agent(&self) -> Result<DuplexStream> {
        let s = arrowslit::viosock::VioSockStream::connect(arrowslit::viosock::VioSockAddr::new(
            arrowslit::viosock::VMADDR_CID_HOST,
            crate::windows::protocol::SSH_AGENT_PORT,
        )?)?;
        Ok((Box::new(s.clone()), Box::new(s)))
    }

    fn connect_bridge(&self, index: usize) -> Result<DuplexStream> {
        let port = crate::windows::protocol::BRIDGE_PORT_BASE
            .checked_add(index as u32)
            .context("bridge port overflow")?;
        let s = arrowslit::viosock::VioSockStream::connect(arrowslit::viosock::VioSockAddr::new(
            arrowslit::viosock::VMADDR_CID_HOST,
            port,
        )?)?;
        Ok((Box::new(s.clone()), Box::new(s)))
    }

    fn sync_clock_utc(&self, unix_secs: u64) -> Result<()> {
        arrowslit::viosock::set_system_time_utc(unix_secs)
    }

    fn prepare_snapshot(&self) {
        flush_windows_memory_for_snapshot();
    }
}

/// Best-effort flush of modified pages and purge of the Windows Standby Cache
/// right before a warm snapshot so `snapshot.mem` stays lean and clones do not
/// inherit stale boot file cache.
#[cfg(windows)]
fn flush_windows_memory_for_snapshot() {
    use std::ffi::{CString, c_void};

    const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
    const TOKEN_QUERY: u32 = 0x0008;
    const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
    const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
    const MEMORY_FLUSH_MODIFIED_LIST: i32 = 3;
    const MEMORY_PURGE_STANDBY_LIST: i32 = 4;

    #[repr(C)]
    struct Luid {
        low_part: u32,
        high_part: i32,
    }

    #[repr(C)]
    struct LuidAndAttributes {
        luid: Luid,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenPrivileges {
        privilege_count: u32,
        privileges: [LuidAndAttributes; 1],
    }

    type NtSetSystemInformationFn = unsafe extern "system" fn(u32, *mut c_void, u32) -> i32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetModuleHandleA(module_name: *const i8) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, proc_name: *const i8) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn LookupPrivilegeValueA(system_name: *const i8, name: *const i8, luid: *mut Luid) -> i32;
        fn AdjustTokenPrivileges(
            token_handle: *mut c_void,
            disable_all: i32,
            new_state: *const TokenPrivileges,
            buffer_length: u32,
            previous_state: *mut c_void,
            return_length: *mut u32,
        ) -> i32;
    }

    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) != 0
            && !token.is_null()
        {
            if let Ok(priv_name) = CString::new("SeProfileSingleProcessPrivilege") {
                let mut luid = Luid {
                    low_part: 0,
                    high_part: 0,
                };
                if LookupPrivilegeValueA(std::ptr::null(), priv_name.as_ptr(), &mut luid) != 0 {
                    let tp = TokenPrivileges {
                        privilege_count: 1,
                        privileges: [LuidAndAttributes {
                            luid,
                            attributes: SE_PRIVILEGE_ENABLED,
                        }],
                    };
                    let _ = AdjustTokenPrivileges(
                        token,
                        0,
                        &tp,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                }
            }
            let _ = CloseHandle(token);
        }

        let (Ok(dll), Ok(sym)) = (
            CString::new("ntdll.dll"),
            CString::new("NtSetSystemInformation"),
        ) else {
            return;
        };
        let ntdll = GetModuleHandleA(dll.as_ptr());
        if ntdll.is_null() {
            return;
        }
        let proc = GetProcAddress(ntdll, sym.as_ptr());
        if proc.is_null() {
            return;
        }
        let nt_set: NtSetSystemInformationFn = std::mem::transmute(proc);
        for mut cmd in [MEMORY_FLUSH_MODIFIED_LIST, MEMORY_PURGE_STANDBY_LIST] {
            let _ = nt_set(
                SYSTEM_MEMORY_LIST_INFORMATION,
                (&mut cmd as *mut i32).cast::<c_void>(),
                std::mem::size_of::<i32>() as u32,
            );
        }
    }
}

/// Guest entrypoint for `arsonist windows-guest` inside `windows-hyperv` and
/// `windows-kvm` VMs; auto-detects `AF_HYPERV` vs `virtio-vsock` (`viosock`).
// [spec:ars:req:arrowslit.guest.protocol]
// [spec:ars:req:arrowslit.isolation.signing]
// [spec:ars:req:windows-kvm.guest.viosock]
#[cfg(windows)]
pub fn run() -> Result<()> {
    use arrowslit::viosock::{VMADDR_CID_ANY, VioSockAddr, VioSockListener};

    use crate::windows::hv_socket::{HV_GUID_WILDCARD, HvAddr, HvListener};
    use crate::windows::protocol::CONTROL_PORT;

    if let Ok(listener) = HvListener::bind(&HvAddr::new(HV_GUID_WILDCARD, CONTROL_PORT)?) {
        let hooks: Arc<dyn GuestHooks> = Arc::new(HvGuestHooks);
        loop {
            let stream = listener.accept()?;
            let outcome = run_control_session_with_hooks(
                stream.clone(),
                stream,
                Path::new(r"C:\"),
                Path::new(VM_INFO_PATH),
                hooks.clone(),
            )?;
            if outcome != SessionOutcome::Snapshot {
                return Ok(());
            }
        }
    }

    let listener = VioSockListener::bind(VioSockAddr::new(VMADDR_CID_ANY, CONTROL_PORT)?)
        .context("binding AF_HYPERV and viosock control listeners failed")?;
    let hooks: Arc<dyn GuestHooks> = Arc::new(VioSockGuestHooks);
    loop {
        let stream = listener.accept()?;
        let outcome = run_control_session_with_hooks(
            stream.clone(),
            stream,
            Path::new(r"C:\"),
            Path::new(VM_INFO_PATH),
            hooks.clone(),
        )?;
        if outcome != SessionOutcome::Snapshot {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::TcpStream;

    use super::*;
    use crate::sandbox::io::{StdioFrame, read_frame, write_frame};

    // [spec:ars:req:arrowslit.guest.job/test]
    // [spec:ars:req:arrowslit.isolation.signing/test]
    #[test]
    fn guest_env_sets_vm_info_and_ssh_pipe() {
        let job = Job {
            env: vec![("K".into(), "first".into()), ("K".into(), "second".into())],
            command: vec!["echo".into()],
            working_dir: None,
            cache: None,
            files: 0,
            ssh_agent: true,
            stdio: false,
            bridges: vec![],
            volumes: vec![],
            info: Some(VmInfo {
                slot: "win-1".into(),
                host: "h".into(),
                image: "img@sha256:0".into(),
                kernel: "hyperv".into(),
                arsonist: "0.1.0".into(),
            }),
            entropy_seed: None,
            utc_unix_secs: None,
        };
        let env = resolve_guest_env(&job, Path::new(VM_INFO_PATH));
        assert_eq!(env.get("K").map(String::as_str), Some("second"));
        assert_eq!(
            env.get("ARSONIST_VM_INFO").map(String::as_str),
            Some(VM_INFO_PATH)
        );
        assert_eq!(
            env.get("SSH_AUTH_SOCK").map(String::as_str),
            Some(SSH_AGENT_PIPE)
        );
    }

    // [spec:ars:req:arrowslit.guest.protocol/test]
    #[test]
    fn control_session_handles_snapshot_and_job_exit() {
        struct SnapshotHook(Arc<AtomicBool>);
        impl GuestHooks for SnapshotHook {
            fn prepare_snapshot(&self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let snap_called = Arc::new(AtomicBool::new(false));
        let snap_wire = format!("{}\n", serde_json::to_string(&ToGuest::Snapshot).unwrap());
        let outcome = run_control_session_with_hooks(
            Cursor::new(snap_wire.into_bytes()),
            Vec::new(),
            &std::env::temp_dir(),
            &std::env::temp_dir().join("arsonist-unused-vm.json"),
            Arc::new(SnapshotHook(snap_called.clone())),
        )
        .unwrap();
        assert_eq!(outcome, SessionOutcome::Snapshot);
        assert!(snap_called.load(Ordering::SeqCst));

        let dir = std::env::temp_dir().join(format!("arsonist-wguest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vm_json = dir.join("vm.json");

        #[cfg(unix)]
        let command = vec!["/bin/sh".into(), "-c".into(), "exit 0".into()];
        #[cfg(windows)]
        let command = vec!["cmd.exe".into(), "/C".into(), "exit 0".into()];

        let job = Job {
            env: vec![],
            command,
            working_dir: None,
            cache: None,
            files: 0,
            ssh_agent: false,
            stdio: false,
            bridges: vec![],
            volumes: vec![],
            info: Some(VmInfo {
                slot: "win-1".into(),
                host: "h".into(),
                image: "img@sha256:0".into(),
                kernel: "hyperv".into(),
                arsonist: "0.1.0".into(),
            }),
            entropy_seed: None,
            utc_unix_secs: None,
        };
        let wire = format!(
            "{}\n",
            serde_json::to_string(&ToGuest::Job(Box::new(job))).unwrap()
        );
        let shared = Arc::new(Mutex::new(Vec::<u8>::new()));
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let outcome = run_control_session(
            Cursor::new(wire.into_bytes()),
            BufWriter(shared.clone()),
            &dir,
            &vm_json,
        )
        .unwrap();
        assert_eq!(outcome, SessionOutcome::Completed { exit_code: 0 });
        assert!(vm_json.is_file());
        let responses = shared.lock().unwrap().clone();
        let lines: Vec<ToHost> = String::from_utf8(responses)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            lines,
            vec![
                ToHost::Started,
                ToHost::Exited {
                    success: true,
                    code: Some(0),
                },
            ]
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn guest_session_relays_stdio_and_async_drain() {
        // Loopback TCP pair serves as the full-duplex control stream.
        let ctrl_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let ctrl_addr = ctrl_srv.local_addr().unwrap();
        let stdio_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let stdio_addr = stdio_srv.local_addr().unwrap();

        struct LoopbackHooks(std::net::SocketAddr);
        impl GuestHooks for LoopbackHooks {
            fn connect_stdio(&self) -> Result<DuplexStream> {
                let s = TcpStream::connect(self.0)?;
                Ok((Box::new(s.try_clone()?), Box::new(s)))
            }
        }

        let dir = std::env::temp_dir().join(format!("arsonist-wstdio-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir_c = dir.clone();

        let guest = thread::spawn(move || {
            let (conn, _) = ctrl_srv.accept().unwrap();
            let reader = conn.try_clone().unwrap();
            run_control_session_with_hooks(
                reader,
                conn,
                &dir_c,
                &dir_c.join("vm.json"),
                Arc::new(LoopbackHooks(stdio_addr)),
            )
            .unwrap()
        });

        let mut host = TcpStream::connect(ctrl_addr).unwrap();
        let mut host_in = BufReader::new(host.try_clone().unwrap());

        #[cfg(unix)]
        let (env, command) = (
            vec![],
            vec!["/bin/sh".into(), "-c".into(), "cat; exec sleep 30".into()],
        );
        #[cfg(windows)]
        let (env, command) = (
            vec![(
                "SystemRoot".into(),
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
            )],
            vec![
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                "$s=[Console]::In.ReadToEnd(); [Console]::Out.Write($s); [Console]::Out.Flush(); Start-Sleep 30".into(),
            ],
        );

        let job = Job {
            env,
            command,
            working_dir: None,
            cache: None,
            files: 0,
            ssh_agent: false,
            stdio: true,
            bridges: vec![],
            volumes: vec![],
            info: None,
            entropy_seed: None,
            utc_unix_secs: None,
        };
        writeln!(
            host,
            "{}",
            serde_json::to_string(&ToGuest::Job(Box::new(job))).unwrap()
        )
        .unwrap();
        host.flush().unwrap();

        let mut started_line = String::new();
        host_in.read_line(&mut started_line).unwrap();
        assert_eq!(
            serde_json::from_str::<ToHost>(started_line.trim()).unwrap(),
            ToHost::Started
        );

        let (mut stdio_stream, _) = stdio_srv.accept().unwrap();
        write_frame(&mut stdio_stream, &StdioFrame::Stdin(b"hello".to_vec())).unwrap();
        write_frame(&mut stdio_stream, &StdioFrame::StdinEof).unwrap();

        let frame = read_frame(&mut stdio_stream).unwrap();
        assert_eq!(frame, Some(StdioFrame::Stdout(b"hello".to_vec())));

        // Send async Drain while the child is sleeping; it should terminate promptly.
        writeln!(host, "{}", serde_json::to_string(&ToGuest::Drain).unwrap()).unwrap();
        host.flush().unwrap();

        let mut exited_line = String::new();
        host_in.read_line(&mut exited_line).unwrap();
        assert!(matches!(
            serde_json::from_str::<ToHost>(exited_line.trim()).unwrap(),
            ToHost::Exited { .. }
        ));
        let _ = guest.join().unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn volume_mount_script_and_cache_prune_work() {
        let dir =
            std::env::temp_dir().join(format!("arsonist-wguest-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/file.txt"), b"x").unwrap();

        assert!(!prune_cache_if_over_usage(&dir, 0.5, 0.9).unwrap());
        assert!(dir.join("sub/file.txt").is_file());
        assert!(prune_cache_if_over_usage(&dir, 0.95, 0.9).unwrap());
        assert!(fs::read_dir(&dir).unwrap().next().is_none());
        fs::remove_dir_all(dir).unwrap();

        let script = build_volume_mount_script(
            Some(&Cache {
                paths: vec![r"C:\cache\cargo".into()],
                reset_usage: 0.9,
            }),
            &[GuestVolume {
                label: "av-0001".into(),
                guest_path: r"C:\tenant".into(),
                root: None,
            }],
        );
        assert!(script.contains(CACHE_LABEL));
        assert!(script.contains("av-0001"));
        assert!(script.contains(r"C:\cache\cargo"));
        assert!(script.contains(r"C:\tenant"));
        assert!(script.contains("Junction"));
    }

    #[test]
    fn guest_bridge_listener_relays_tcp_and_notifies_host() {
        let host_backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let host_addr = host_backend.local_addr().unwrap();
        let backend_thread = thread::spawn(move || {
            let (mut s, _) = host_backend.accept().unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            s.write_all(b"pong").unwrap();
        });

        struct BridgeHooks(std::net::SocketAddr);
        impl GuestHooks for BridgeHooks {
            fn connect_bridge(&self, index: usize) -> Result<DuplexStream> {
                assert_eq!(index, 0);
                let s = TcpStream::connect(self.0)?;
                Ok((Box::new(s.try_clone()?), Box::new(s)))
            }
        }

        let writer = Arc::new(Mutex::new(Vec::<u8>::new()));
        let done = Arc::new(AtomicBool::new(false));
        let (guest_port, handle) = (0..5)
            .find_map(|_| {
                let probe = TcpListener::bind("127.0.0.1:0").ok()?;
                let port = probe.local_addr().ok()?.port();
                drop(probe);
                spawn_bridge_listener(
                    0,
                    &GuestEndpoint::Tcp { port },
                    writer.clone(),
                    Arc::new(BridgeHooks(host_addr)),
                    done.clone(),
                )
                .ok()
                .map(|h| (port, h))
            })
            .expect("binding ephemeral guest bridge listener");

        let mut client = TcpStream::connect(("127.0.0.1", guest_port)).unwrap();
        client.write_all(b"ping").unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");
        drop(client);

        done.store(true, Ordering::Release);
        handle.join().unwrap();
        backend_thread.join().unwrap();

        let notices = String::from_utf8(writer.lock().unwrap().clone()).unwrap();
        assert_eq!(
            serde_json::from_str::<ToHost>(notices.trim()).unwrap(),
            ToHost::Bridge { index: 0 }
        );
    }

    // [spec:ars:req:windows-kvm.guest.viosock/test]
    #[test]
    fn guest_transport_autodetects_and_syncs_utc_clock() {
        assert_eq!(
            select_guest_transport(true, true).unwrap(),
            GuestTransport::HyperV
        );
        assert_eq!(
            select_guest_transport(false, true).unwrap(),
            GuestTransport::VioSock
        );
        assert!(select_guest_transport(false, false).is_err());

        struct ClockHooks(Arc<Mutex<Option<u64>>>);
        impl GuestHooks for ClockHooks {
            fn sync_clock_utc(&self, unix_secs: u64) -> Result<()> {
                *self.0.lock().unwrap() = Some(unix_secs);
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("arsonist-wclock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let synced = Arc::new(Mutex::new(None));

        #[cfg(unix)]
        let command = vec!["/bin/sh".into(), "-c".into(), "exit 0".into()];
        #[cfg(windows)]
        let command = vec!["cmd.exe".into(), "/C".into(), "exit 0".into()];

        let job = Job {
            env: vec![],
            command,
            working_dir: None,
            cache: None,
            files: 0,
            ssh_agent: false,
            stdio: false,
            bridges: vec![],
            volumes: vec![],
            info: None,
            entropy_seed: None,
            utc_unix_secs: Some(1_796_759_100),
        };
        let wire = format!(
            "{}\n",
            serde_json::to_string(&ToGuest::Job(Box::new(job))).unwrap()
        );
        let outcome = run_control_session_with_hooks(
            Cursor::new(wire.into_bytes()),
            Vec::<u8>::new(),
            &dir,
            &dir.join("vm.json"),
            Arc::new(ClockHooks(synced.clone())),
        )
        .unwrap();
        assert_eq!(outcome, SessionOutcome::Completed { exit_code: 0 });
        assert_eq!(*synced.lock().unwrap(), Some(1_796_759_100));
        fs::remove_dir_all(dir).unwrap();
    }
}
