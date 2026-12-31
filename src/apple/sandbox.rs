//! On-demand ephemeral macOS runs executed via Crabapple and the guest Link.

use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::UnixStream,
        process::CommandExt,
    },
    path::PathBuf,
    process::Child,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use bao_ssh_agent::Serving;

use super::{
    STARTUP, STOP, SlotUser, bind_agent_socket, inheritable_fds_above, link, network,
    protocol::{Job, ToGuest, ToHost},
    remove, snapshot, terminate,
};
use crate::{
    config::{Config, HostEndpoint, SharedFile},
    images, info,
    sandbox::{
        io::{StdioFrame, read_frame, write_frame},
        network::ResolvedNetwork,
        runtime::{
            CancelToken, DecodedFile, RunIo, RunOutcome, SlotLease, StdinInput, StopAction,
            StopController, ValidatedRun,
        },
        volumes::{GuestVolume, VolumeLease},
    },
    warn,
};

const STDIO_FLUSH_GRACE: Duration = Duration::from_secs(2);
const DRAIN_GRACE: Duration = Duration::from_secs(15);

struct BootCleanup {
    slot: String,
    dir: PathBuf,
    child: Option<Child>,
    control: Option<UnixStream>,
    link: Option<link::Link>,
    ssh_agent: Option<(Serving, PathBuf)>,
}

impl BootCleanup {
    fn dispose(&mut self) -> Result<()> {
        if let Some((serving, socket)) = self.ssh_agent.take() {
            drop(serving);
            let _ = fs::remove_file(socket);
        }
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
        self.control = None;
        self.link = None;
        remove(&self.dir)
    }
}

impl Drop for BootCleanup {
    fn drop(&mut self) {
        let _ = self.dispose();
    }
}

struct StagedBoot {
    config_path: PathBuf,
    guest_volumes: Vec<GuestVolume>,
}

#[allow(clippy::too_many_arguments)]
fn stage_boot_dir(
    dir: &PathBuf,
    image: &images::Version,
    hardware_model: &str,
    user: &SlotUser,
    validated: &ValidatedRun,
    volumes: &[(VolumeLease, String)],
    mac_address: &str,
    snap: Option<&snapshot::Snapshot>,
) -> Result<StagedBoot> {
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let disk = dir.join("disk.img");
    let nvram = dir.join("nvram.bin");
    let (src_disk, src_nvram) = match snap {
        Some(s) => (s.disk.clone(), s.nvram.clone()),
        None => (image.dir.join("disk.img"), image.dir.join("nvram.bin")),
    };
    for (from, to) in [(&src_disk, &disk), (&src_nvram, &nvram)] {
        fs::copy(from, to).with_context(|| format!("cloning {}", from.display()))?;
        fs::set_permissions(to, fs::Permissions::from_mode(0o600))?;
    }
    let (machine_id, restore_state) = match snap {
        Some(s) => {
            let state_link = dir.join("state.vzvmsave");
            fs::hard_link(&s.state, &state_link)
                .with_context(|| format!("linking {}", s.state.display()))?;
            user.own(&state_link)?;
            (Some(s.machine_id.clone()), Some(state_link))
        }
        None => (None, None),
    };

    let mut vm_volumes = Vec::with_capacity(volumes.len());
    let mut guest_volumes = Vec::with_capacity(volumes.len());
    for (i, (lease, guest_path)) in volumes.iter().enumerate() {
        let vol_link = dir.join(format!("vol-{i:02}.img"));
        fs::hard_link(&lease.path, &vol_link).with_context(|| {
            format!(
                "could not hard-link volume {} into Crabapple container {}; state_dir must be on the same APFS volume",
                lease.path.display(),
                dir.display()
            )
        })?;
        user.own(&vol_link)?;
        vm_volumes.push(vol_link);
        guest_volumes.push(GuestVolume {
            label: lease.label.clone(),
            guest_path: guest_path.clone(),
            root: None,
        });
    }

    let vm = crabapple::MacosConfig {
        cpus: validated.vcpus.try_into()?,
        memory_mib: validated.memory_mib,
        hardware_model: hardware_model.to_owned(),
        mac_address: mac_address.to_owned(),
        disk,
        nvram,
        cache: None,
        volumes: vm_volumes,
        machine_id,
        save_state: None,
        restore_state,
    };
    let config_path = dir.join(crabapple::CONFIG_FILE);
    fs::write(
        &config_path,
        serde_json::to_vec_pretty(&crabapple::Config::Macos(vm.clone()))?,
    )?;
    for path in [dir, &vm.disk, &vm.nvram, &config_path] {
        user.own(path)?;
    }
    Ok(StagedBoot {
        config_path,
        guest_volumes,
    })
}

fn build_uplink(
    config: &Config,
    net_mode: &ResolvedNetwork,
) -> Result<(Option<network::Uplink>, Vec<std::net::Ipv4Addr>)> {
    match net_mode {
        ResolvedNetwork::None => Ok((None, vec![])),
        ResolvedNetwork::Egress => {
            let uplink = network::Uplink::new(&config.network)?;
            let dns = uplink.resolvers(&config.network.dns)?;
            Ok((Some(uplink), dns))
        }
        ResolvedNetwork::Allowlist(cidrs) => {
            let mut uplink = network::Uplink::new(&config.network)?;
            let dns = uplink.resolvers(&config.network.dns)?;
            uplink.set_allowlist(cidrs.clone(), &dns);
            Ok((Some(uplink), dns))
        }
    }
}

// [spec:ars:req:sandbox.run]
// [spec:ars:req:crabapple.snapshot]
// [spec:ars:req:macos-linux.runtime.boot]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    config: &Config,
    slot: &SlotLease,
    validated: &ValidatedRun,
    volumes: &[(VolumeLease, String)],
    init: Option<&[u8]>,
    ssh_agents: &Mutex<crate::ssh_agent::SshAgents>,
    mut io: RunIo,
    cancel: &CancelToken,
) -> Result<RunOutcome> {
    if validated.platform.is_linux() {
        let init = init.context("missing arm64 arsonist-init for Linux sandbox on Crabapple")?;
        return super::linux::run_sandbox(
            config, slot, validated, volumes, init, ssh_agents, io, cancel,
        );
    }
    let image = validated.image_version()?.clone();
    let macos = image
        .meta
        .macos
        .as_ref()
        .with_context(|| format!("{} is not a macOS image", image.meta.image))?;
    let command = validated
        .command
        .as_ref()
        .context("macOS sandbox runs require an explicit command")?;

    let uid = config.uid_base + slot.index;
    let user = SlotUser::for_uid(uid, &slot.name)?;
    let data = user.container(&config.crabapple.executable)?;
    let address = config.network.subnet.slot(slot.index)?;

    // Always resolve host DNS for snapshot key alignment so one warm snapshot
    // serves none, egress, and allowlist runs (Link drops egress for none).
    let snap_dns = network::Uplink::new(&config.network)
        .and_then(|u| u.resolvers(&config.network.dns))
        .unwrap_or_default();
    let snap = snapshot::ensure(&snapshot::SnapshotSpec {
        config,
        user: &user,
        data: &data,
        image: &image,
        hardware_model: &macos.hardware_model,
        address: &address,
        dns: &snap_dns,
        cpus: validated.vcpus,
        memory_mib: validated.memory_mib,
    });

    if let Some(ref s) = snap {
        match run_once(
            config,
            slot,
            &user,
            &data,
            &image,
            &macos.hardware_model,
            command,
            validated,
            volumes,
            ssh_agents,
            &mut io,
            cancel,
            Some(s),
        ) {
            Ok(outcome) => return Ok(outcome),
            Err(BootError::BeforeStart(err)) => {
                warn!(
                    "sandbox {}: warm snapshot restore failed ({err:#}); retrying cold boot",
                    slot.name
                );
                snapshot::invalidate(&data, &s.key);
            }
            Err(BootError::AfterStart(err)) => return Err(err),
        }
    }

    run_once(
        config,
        slot,
        &user,
        &data,
        &image,
        &macos.hardware_model,
        command,
        validated,
        volumes,
        ssh_agents,
        &mut io,
        cancel,
        None,
    )
    .map_err(|e| match e {
        BootError::BeforeStart(err) | BootError::AfterStart(err) => err,
    })
}

enum BootError {
    BeforeStart(anyhow::Error),
    AfterStart(anyhow::Error),
}

fn spawn_crabapple_child(
    user: &SlotUser,
    executable: &std::path::Path,
    config_path: &std::path::Path,
    worker: std::os::unix::net::UnixDatagram,
) -> Result<Child> {
    let mut cmd = user.command(executable);
    let fd = std::os::fd::AsRawFd::as_raw_fd(&worker);
    let extra = inheritable_fds_above(crabapple::NETWORK_FD);
    // SAFETY: dup2 and fcntl are async-signal-safe, and `extra` is allocated
    // before fork.
    unsafe {
        cmd.pre_exec(move || {
            let moved = if fd == crabapple::NETWORK_FD {
                libc::fcntl(fd, libc::F_SETFD, 0)
            } else {
                libc::dup2(fd, crabapple::NETWORK_FD)
            };
            if moved < 0 {
                return Err(io::Error::last_os_error());
            }
            for &other in &extra {
                libc::fcntl(other, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }
    cmd.arg(config_path);
    cmd.spawn()
        .with_context(|| format!("starting {}", executable.display()))
}

#[allow(clippy::too_many_arguments)]
fn run_once(
    config: &Config,
    slot: &SlotLease,
    user: &SlotUser,
    data: &std::path::Path,
    image: &images::Version,
    hardware_model: &str,
    command: &[String],
    validated: &ValidatedRun,
    volumes: &[(VolumeLease, String)],
    ssh_agents: &Mutex<crate::ssh_agent::SshAgents>,
    io: &mut RunIo,
    cancel: &CancelToken,
    snap: Option<&snapshot::Snapshot>,
) -> std::result::Result<RunOutcome, BootError> {
    let dir = data.join(format!("boot-{}", slot.name));
    remove(&dir).map_err(BootError::BeforeStart)?;

    let mut cleanup = BootCleanup {
        slot: slot.name.clone(),
        dir: dir.clone(),
        child: None,
        control: None,
        link: None,
        ssh_agent: None,
    };

    let address = config
        .network
        .subnet
        .slot(slot.index)
        .map_err(BootError::BeforeStart)?;
    let staged = stage_boot_dir(
        &dir,
        image,
        hardware_model,
        user,
        validated,
        volumes,
        &address.guest_mac,
        snap,
    )
    .map_err(BootError::BeforeStart)?;
    let (uplink, dns) = build_uplink(config, &validated.network).map_err(BootError::BeforeStart)?;

    let ssh_agent = if validated.ssh_agent {
        serve_ssh_agent(config, slot, ssh_agents).map_err(BootError::BeforeStart)?
    } else {
        None
    };
    let ssh_agent_socket = ssh_agent.as_ref().map(|(_, s)| s.clone());
    let ssh_agent_enabled = ssh_agent.is_some();
    cleanup.ssh_agent = ssh_agent;

    let (link, worker) =
        link::Link::new(address, uplink, dns, ssh_agent_socket).map_err(BootError::BeforeStart)?;
    cleanup.link = Some(link);

    let host_bridges: Vec<HostEndpoint> =
        validated.bridges.iter().map(|b| b.host.clone()).collect();
    let guest_bridges = validated.bridges.iter().map(|b| b.guest.clone()).collect();
    let mut outgoing = pack_job_payload(
        command,
        &validated.env,
        &config.files,
        &validated.files,
        validated.stdio,
        ssh_agent_enabled,
        guest_bridges,
        staged.guest_volumes,
        Some(crate::protocol::VmInfo {
            slot: slot.name.clone(),
            host: crate::vm::host_name(),
            image: image.meta.image.clone(),
            kernel: "darwin".into(),
            arsonist: env!("CARGO_PKG_VERSION").into(),
        }),
    )
    .map_err(BootError::BeforeStart)?;

    cleanup.child = Some(
        spawn_crabapple_child(
            user,
            &config.crabapple.executable,
            &staged.config_path,
            worker,
        )
        .map_err(BootError::BeforeStart)?,
    );
    let mode = if snap.is_some() { "warm" } else { "cold" };
    info!(
        "sandbox {}: booted ({mode}) {}",
        slot.name, image.meta.image
    );

    let mut incoming = Vec::new();
    let mut started = false;
    let mut control_exit: Option<i32> = None;
    let mut exited_at: Option<Instant> = None;
    let mut drained = false;
    let mut stopped: Option<Instant> = None;
    let startup_deadline = Instant::now() + STARTUP;
    let mut stop_ctrl = StopController::new(Instant::now() + validated.timeout, DRAIN_GRACE);

    let stdio_exit = Arc::new(Mutex::new(None::<i32>));
    let stdio_done = Arc::new(AtomicBool::new(!validated.stdio));
    let mut stdio_threads: Vec<JoinHandle<()>> = Vec::new();

    let request_stop = |child: &mut Option<Child>, stopped: &mut Option<Instant>| -> Result<()> {
        if stopped.is_none()
            && let Some(child) = child.as_mut()
        {
            *stopped = Some(Instant::now());
            terminate(child)?;
        }
        Ok(())
    };

    let map_err = |started: bool, e: anyhow::Error| {
        if started {
            BootError::AfterStart(e)
        } else {
            BootError::BeforeStart(e)
        }
    };

    loop {
        if let Some(child) = cleanup.child.as_mut()
            && let Some(status) = child.try_wait().map_err(|e| map_err(started, e.into()))?
        {
            if !started && !status.success() {
                return Err(BootError::BeforeStart(anyhow::anyhow!(
                    "Crabapple exited {status} before guest started"
                )));
            }
            break;
        }
        if stopped.is_some_and(|at| at.elapsed() >= STOP) {
            warn!("{}: Crabapple did not exit after SIGTERM", slot.name);
            break;
        }

        match stop_ctrl.step(Instant::now(), cancel) {
            StopAction::Drain => {
                if cleanup.control.is_some() && !drained {
                    drained = true;
                    outgoing.extend(
                        serde_json::to_vec(&ToGuest::Drain)
                            .map_err(|e| map_err(started, e.into()))?,
                    );
                    outgoing.push(b'\n');
                } else {
                    request_stop(&mut cleanup.child, &mut stopped)
                        .map_err(|e| map_err(started, e))?;
                }
            }
            StopAction::Force => {
                request_stop(&mut cleanup.child, &mut stopped).map_err(|e| map_err(started, e))?;
            }
            StopAction::None => {}
        }

        if let Some(at) = exited_at
            && (stdio_done.load(Ordering::Acquire) || at.elapsed() >= STDIO_FLUSH_GRACE)
        {
            request_stop(&mut cleanup.child, &mut stopped).map_err(|e| map_err(started, e))?;
        }

        if stopped.is_none() {
            if !started && Instant::now() >= startup_deadline {
                return Err(BootError::BeforeStart(anyhow::anyhow!(
                    "sandbox {}: guest did not start within {}s",
                    slot.name,
                    STARTUP.as_secs()
                )));
            }
            let link = cleanup.link.as_mut().expect("link alive while running");
            let mut moved = false;
            for _ in 0..16 {
                if !link.poll().map_err(|e| map_err(started, e))? {
                    break;
                }
                moved = true;
            }
            if cleanup.control.is_none() {
                cleanup.control = link.take_control();
            }
            if let Some(control) = cleanup.control.as_mut() {
                while !outgoing.is_empty() {
                    match control.write(&outgoing) {
                        Ok(n) => drop(outgoing.drain(..n)),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => {
                            return Err(map_err(
                                started,
                                anyhow::Error::new(e).context("writing to macOS guest"),
                            ));
                        }
                    }
                }
                let mut buf = [0u8; 4096];
                let hung_up = loop {
                    match control.read(&mut buf) {
                        Ok(0) => break true,
                        Ok(n) => incoming.extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break false,
                        Err(e) => {
                            return Err(map_err(
                                started,
                                anyhow::Error::new(e).context("reading from macOS guest"),
                            ));
                        }
                    }
                };
                while let Some(end) = incoming.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = incoming.drain(..=end).collect();
                    let msg: ToHost = serde_json::from_slice(&line)
                        .context("message from macOS guest")
                        .map_err(|e| map_err(started, e))?;
                    match msg {
                        ToHost::SshAgent => {
                            link.dial_ssh_agent().map_err(|e| map_err(started, e))?;
                        }
                        ToHost::Bridge { index } => {
                            let target = host_bridges
                                .get(index)
                                .with_context(|| format!("unknown bridge index {index}"))
                                .map_err(|e| map_err(started, e))?;
                            link.dial_bridge(target).map_err(|e| map_err(started, e))?;
                        }
                        ToHost::Started => {
                            started = true;
                            info!("sandbox {}: guest command started", slot.name);
                            if validated.stdio {
                                let stream = link.dial_stdio().map_err(BootError::AfterStart)?;
                                spawn_stdio_relay(
                                    stream,
                                    io,
                                    stdio_exit.clone(),
                                    stdio_done.clone(),
                                    &mut stdio_threads,
                                )
                                .map_err(BootError::AfterStart)?;
                            }
                        }
                        ToHost::Exited { success, code } => {
                            control_exit = Some(code.unwrap_or(if success { 0 } else { 1 }));
                            exited_at = Some(Instant::now());
                            info!(
                                "sandbox {}: guest command exited (code {:?})",
                                slot.name, control_exit
                            );
                            if !validated.stdio {
                                request_stop(&mut cleanup.child, &mut stopped)
                                    .map_err(BootError::AfterStart)?;
                            }
                        }
                    }
                }
                if hung_up && control_exit.is_none() {
                    return Err(map_err(
                        started,
                        anyhow::anyhow!(
                            "sandbox {}: guest control connection closed unexpectedly",
                            slot.name
                        ),
                    ));
                }
            }
            if !moved {
                thread::sleep(Duration::from_millis(5));
            }
        } else {
            thread::sleep(Duration::from_millis(10));
        }
    }

    cleanup.dispose().map_err(|e| map_err(started, e))?;
    for handle in stdio_threads {
        let _ = handle.join();
    }

    let exit_code = resolve_exit_code(
        *stdio_exit.lock().unwrap_or_else(|e| e.into_inner()),
        control_exit,
        stop_ctrl.forced(),
        stop_ctrl.cancelled() || stop_ctrl.timed_out(),
    );
    Ok(RunOutcome {
        exit_code,
        timed_out: stop_ctrl.timed_out(),
        cancelled: stop_ctrl.cancelled(),
    })
}

fn spawn_stdio_relay(
    stream: UnixStream,
    io: &mut RunIo,
    exit_slot: Arc<Mutex<Option<i32>>>,
    done: Arc<AtomicBool>,
    threads: &mut Vec<JoinHandle<()>>,
) -> Result<()> {
    let mut writer = stream.try_clone()?;
    let mut reader = stream;
    let stdin_rx = io.stdin.take();
    let mut on_stdout = std::mem::replace(&mut io.on_stdout, Box::new(|_| {}));
    let mut on_stderr = std::mem::replace(&mut io.on_stderr, Box::new(|_| {}));

    threads.push(thread::spawn(move || {
        if let Some(rx) = stdin_rx {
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
    }));

    threads.push(thread::spawn(move || {
        while let Ok(Some(frame)) = read_frame(&mut reader) {
            match frame {
                StdioFrame::Stdout(bytes) => on_stdout(&bytes),
                StdioFrame::Stderr(bytes) => on_stderr(&bytes),
                StdioFrame::Exit(code) => {
                    *exit_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
                    break;
                }
                StdioFrame::Stdin(_) | StdioFrame::StdinEof => {}
            }
        }
        done.store(true, Ordering::Release);
    }));
    Ok(())
}

/// The host's SSH agent on the run's socket, for a run whose peer may
/// sign with it; none when the host has no `[ssh_agent]`.
// [spec:ars:req:sandbox.run.ssh-agent-grant]
fn serve_ssh_agent(
    config: &Config,
    slot: &SlotLease,
    ssh_agents: &Mutex<crate::ssh_agent::SshAgents>,
) -> Result<Option<(Serving, PathBuf)>> {
    let mut agents = ssh_agents.lock().unwrap_or_else(|e| e.into_inner());
    let Some((background, agent)) = agents.agent_for_name(config, &slot.name)? else {
        return Ok(None);
    };
    let socket = slot.ssh_agent_socket(config);
    let listener = bind_agent_socket(&socket)?;
    Ok(Some((background.serve(listener, agent)?, socket)))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pack_job_payload(
    command: &[String],
    env: &[(String, String)],
    shared_files: &[SharedFile],
    inline_files: &[DecodedFile],
    stdio: bool,
    ssh_agent: bool,
    bridges: Vec<crate::sandbox::io::GuestEndpoint>,
    volumes: Vec<GuestVolume>,
    info: Option<crate::protocol::VmInfo>,
) -> Result<Vec<u8>> {
    let files = if shared_files.is_empty() && inline_files.is_empty() {
        vec![]
    } else {
        let mut tar = tar::Builder::new(vec![]);
        tar.follow_symlinks(false);
        for file in shared_files {
            let name = file.guest.trim_start_matches('/');
            if fs::symlink_metadata(&file.host)
                .with_context(|| format!("{}", file.host.display()))?
                .is_dir()
            {
                tar.append_dir_all(name, &file.host)?;
            } else {
                tar.append_path_with_name(&file.host, name)?;
            }
        }
        for file in inline_files {
            let trimmed = file.guest_path.trim_start_matches('/');
            let name = if trimmed.starts_with("tmp/")
                || trimmed.starts_with("var/")
                || trimmed.starts_with("etc/")
            {
                format!("private/{trimmed}")
            } else {
                trimmed.to_owned()
            };
            let mut header = tar::Header::new_gnu();
            header.set_size(file.data.len() as u64);
            header.set_mode(file.mode & 0o7777);
            header.set_cksum();
            tar.append_data(&mut header, &name, file.data.as_slice())?;
        }
        tar.into_inner()?
    };

    let job = Job {
        env: env.to_vec(),
        agent: command.to_vec(),
        cache: None,
        files: files.len() as u64,
        ssh_agent,
        stdio,
        bridges,
        volumes,
        info,
        entropy_seed: Some(super::protocol::fresh_entropy_seed()?),
    };
    let mut bytes = serde_json::to_vec(&ToGuest::Job(Box::new(job)))?;
    bytes.push(b'\n');
    bytes.extend(files);
    Ok(bytes)
}

fn resolve_exit_code(
    stdio_exit: Option<i32>,
    control_exit: Option<i32>,
    forced: bool,
    stopped: bool,
) -> i32 {
    stdio_exit.or(control_exit).unwrap_or(if forced {
        137
    } else if stopped {
        143
    } else {
        1
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::sandbox::io::GuestEndpoint;

    // [spec:ars:req:sandbox.run/test]
    #[test]
    fn job_payload_packs_inline_files_bridges_and_volumes() {
        let payload = pack_job_payload(
            &["/bin/sh".into(), "-c".into(), "true".into()],
            &[("FOO".into(), "bar".into())],
            &[],
            &[DecodedFile {
                guest_path: "/tmp/inline.txt".into(),
                data: b"hello".to_vec(),
                mode: 0o640,
            }],
            true,
            false,
            vec![GuestEndpoint::Tcp { port: 4400 }],
            vec![GuestVolume {
                label: "av-0123456789abc".into(),
                guest_path: "/Users/admin/profile".into(),
                root: None,
            }],
            Some(crate::protocol::VmInfo {
                slot: "sandbox-1".into(),
                host: "mac01".into(),
                image: "img@sha256:1".into(),
                kernel: "darwin".into(),
                arsonist: "0.1.0".into(),
            }),
        )
        .unwrap();

        let dir = nix::unistd::mkdtemp("/tmp/arsonist-apple-sb-XXXXXX").unwrap();
        let mut cursor = Cursor::new(payload);
        let job = super::super::guest::receive(&mut cursor, &dir).unwrap();
        assert_eq!(job.agent, ["/bin/sh", "-c", "true"]);
        assert!(job.stdio);
        assert_eq!(job.bridges, [GuestEndpoint::Tcp { port: 4400 }]);
        assert_eq!(job.volumes.len(), 1);
        assert_eq!(job.info.as_ref().unwrap().slot, "sandbox-1");
        assert!(job.entropy_seed.as_ref().is_some_and(|s| !s.is_empty()));
        assert_eq!(
            fs::read(dir.join("private/tmp/inline.txt")).unwrap(),
            b"hello"
        );
        fs::remove_dir_all(dir).unwrap();

        assert_eq!(resolve_exit_code(Some(7), Some(1), false, false), 7);
        assert_eq!(resolve_exit_code(None, Some(3), false, false), 3);
        assert_eq!(resolve_exit_code(None, None, true, true), 137);
        assert_eq!(resolve_exit_code(None, None, false, true), 143);
        assert_eq!(resolve_exit_code(None, None, false, false), 1);
    }

    // [spec:ars:req:sandbox.run/test]
    #[test]
    fn boot_cleanup_removes_dir_and_packs_files() {
        let dir = nix::unistd::mkdtemp("/tmp/arsonist-apple-clean-XXXXXX").unwrap();
        let boot_dir = dir.join("boot-sandbox-1");
        fs::create_dir_all(&boot_dir).unwrap();
        let shared_dir = dir.join("shared");
        fs::create_dir_all(&shared_dir).unwrap();
        fs::write(shared_dir.join("note.txt"), b"from-host").unwrap();
        let shared_file = dir.join("single.conf");
        fs::write(&shared_file, b"k=v").unwrap();

        let payload = pack_job_payload(
            &["/bin/echo".into(), "ok".into()],
            &[],
            &[
                SharedFile {
                    host: shared_dir,
                    guest: "/etc/shared".into(),
                },
                SharedFile {
                    host: shared_file,
                    guest: "/etc/single.conf".into(),
                },
            ],
            &[DecodedFile {
                guest_path: "/tmp/script.sh".into(),
                data: b"#!/bin/sh\necho hi\n".to_vec(),
                mode: 0o755,
            }],
            false,
            false,
            vec![],
            vec![],
            None,
        )
        .unwrap();

        let unpacked = dir.join("out");
        fs::create_dir_all(&unpacked).unwrap();
        let mut cursor = Cursor::new(payload);
        let job = super::super::guest::receive(&mut cursor, &unpacked).unwrap();
        assert!(!job.stdio);
        assert_eq!(
            fs::read(unpacked.join("etc/shared/note.txt")).unwrap(),
            b"from-host"
        );
        assert_eq!(fs::read(unpacked.join("etc/single.conf")).unwrap(), b"k=v");
        let mode = fs::metadata(unpacked.join("private/tmp/script.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);

        {
            let _guard = BootCleanup {
                slot: "sandbox-1".into(),
                dir: boot_dir.clone(),
                child: None,
                control: None,
                link: None,
                ssh_agent: None,
            };
            assert!(boot_dir.exists());
        }
        assert!(!boot_dir.exists());

        let (uplink, dns) = build_uplink(
            &Config::parse(
                "[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n",
                std::path::Path::new("c.toml"),
                2,
            )
            .unwrap(),
            &ResolvedNetwork::None,
        )
        .unwrap();
        assert!(uplink.is_none());
        assert!(dns.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:sandbox.stdio+1/test]
    #[test]
    fn stdio_relay_forwards_input_output_and_exit_code() {
        let (host_end, mut guest_end) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let stdout = Arc::new(Mutex::new(Vec::new()));
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let out_clone = stdout.clone();
        let err_clone = stderr.clone();
        let mut io = RunIo {
            stdin: Some(rx),
            on_stdout: Box::new(move |b| out_clone.lock().unwrap().extend_from_slice(b)),
            on_stderr: Box::new(move |b| err_clone.lock().unwrap().extend_from_slice(b)),
        };
        let exit_slot = Arc::new(Mutex::new(None));
        let done = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        spawn_stdio_relay(
            host_end,
            &mut io,
            exit_slot.clone(),
            done.clone(),
            &mut threads,
        )
        .unwrap();

        tx.send(StdinInput::Data(b"req".to_vec())).unwrap();
        tx.send(StdinInput::Eof).unwrap();
        assert_eq!(
            read_frame(&mut guest_end).unwrap(),
            Some(StdioFrame::Stdin(b"req".to_vec()))
        );
        assert_eq!(
            read_frame(&mut guest_end).unwrap(),
            Some(StdioFrame::StdinEof)
        );
        write_frame(&mut guest_end, &StdioFrame::Stdout(b"resp".to_vec())).unwrap();
        write_frame(&mut guest_end, &StdioFrame::Stderr(b"log".to_vec())).unwrap();
        write_frame(&mut guest_end, &StdioFrame::Exit(9)).unwrap();
        drop(guest_end);

        for h in threads {
            h.join().unwrap();
        }
        assert!(done.load(Ordering::Acquire));
        assert_eq!(*exit_slot.lock().unwrap(), Some(9));
        assert_eq!(*stdout.lock().unwrap(), b"resp");
        assert_eq!(*stderr.lock().unwrap(), b"log");
    }
}
