use std::{
    io,
    os::{
        fd::AsRawFd,
        unix::{
            net::{UnixDatagram, UnixStream},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use crabapple::{
    channel::{Channel, Frame, connected_socket},
    protocol::{self, Action, Event, EventKind, Launch, State, VERSION},
};

mod logs;
pub(super) mod signature;
pub(super) use logs::Logs;

pub struct Executor {
    child: Child,
    logs: Logs,
    channel: Channel,
    boot: String,
    command_sequence: u64,
    event_sequence: u64,
    state: Option<State>,
}

impl Executor {
    pub fn check_admission() -> Result<()> {
        let uid = nix::unistd::getuid();
        ensure!(
            uid == nix::unistd::geteuid(),
            "supervision rejects setuid execution"
        );
        if cfg!(feature = "macos-vm-tests") {
            ensure!(
                !uid.is_root(),
                "Crabapple VM-test builds require the current unprivileged identity"
            );
            return Ok(());
        }
        ensure!(
            uid.is_root(),
            "ordinary Crabapple builds require a root supervisor and dedicated unprivileged slot accounts"
        );
        super::network_policy::verify()
    }

    pub fn spawn(
        executable: &Path,
        launch: &Launch,
        network: UnixDatagram,
        uid: u32,
    ) -> Result<Self> {
        Self::check_admission()?;
        launch.validate()?;
        ensure!(uid > 0, "the executor identity must be unprivileged");
        let current = nix::unistd::geteuid();
        let signature = signature::Signature::inspect_as(
            executable,
            &super::sandbox::identifier(&launch.boot_id)?,
        )?;
        let _validated = connected_socket(network.as_raw_fd(), libc::SOCK_DGRAM)?;
        let (control, worker_control) = UnixStream::pair()?;
        let control_fd = worker_control.as_raw_fd();
        let network_fd = network.as_raw_fd();
        let (mut command, gid, logs) = command(
            executable,
            &launch.directory,
            uid,
            &[control_fd, network_fd],
        )?;
        command.args([
            "--control-fd",
            &control_fd.to_string(),
            "--network-fd",
            &network_fd.to_string(),
            "--supervisor-uid",
            &current.as_raw().to_string(),
        ]);
        let channel = Channel::inherited(control.as_raw_fd(), current.as_raw())?;
        let child = command
            .spawn()
            .with_context(|| format!("launching {}", executable.display()))?;
        drop(command);
        drop(worker_control);
        drop(network);
        let mut executor = Self {
            child,
            logs,
            channel,
            boot: launch.boot_id.clone(),
            command_sequence: 1,
            event_sequence: 1,
            state: None,
        };
        signature.check_process(&executor.child, uid, gid)?;
        executor.channel.send(launch)?;
        executor.wait_for(State::Configured, Duration::from_secs(30))?;
        Ok(executor)
    }

    pub fn command(&mut self, action: Action) -> Result<()> {
        ensure!(
            !matches!(self.state, Some(State::Stopped | State::Failed)),
            "boot is terminal"
        );
        let sequence = self.command_sequence;
        self.command_sequence = sequence
            .checked_add(1)
            .context("command sequence exhausted")?;
        self.channel.send(&protocol::Command {
            version: VERSION,
            boot_id: self.boot.clone(),
            sequence,
            action,
        })
    }

    pub fn poll(&mut self) -> Result<Option<Event>> {
        self.logs.relay()?;
        match self.channel.poll()? {
            Frame::Pending => Ok(None),
            Frame::Closed => bail!("executor control connection closed"),
            Frame::Message(bytes) => {
                let event: Event =
                    serde_json::from_slice(&bytes).context("invalid executor event")?;
                accept_event(
                    &self.boot,
                    &mut self.event_sequence,
                    &mut self.state,
                    &event,
                )?;
                Ok(Some(event))
            }
        }
    }

    pub fn wait_for(&mut self, expected: State, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(event) = self.poll()? {
                ensure!(
                    event.kind == EventKind::VmState && event.state != State::Failed,
                    "executor rejected boot operation: {}",
                    event.message.as_deref().unwrap_or("no error detail")
                );
                if event.state == expected {
                    return Ok(());
                }
                ensure!(
                    event.state != State::Stopped,
                    "executor stopped before reaching {expected:?}"
                );
            }
            ensure!(
                Instant::now() < deadline,
                "executor did not reach {expected:?} before timeout"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn exited(&mut self) -> Result<Option<ExitStatus>> {
        self.logs.relay()?;
        let status = self.child.try_wait().context("waiting for Crabapple")?;
        if status.is_some() {
            self.logs.relay()?;
        }
        Ok(status)
    }

    pub fn finish(&mut self, timeout: Duration) -> Result<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.exited()? {
                return Ok(status);
            }
            ensure!(
                Instant::now() < deadline,
                "executor did not exit after VM termination"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

pub(super) fn command(
    executable: &Path,
    directory: &Path,
    uid: u32,
    inherited: &[i32],
) -> Result<(Command, u32, Logs)> {
    ensure!(uid > 0, "executor identity must be unprivileged");
    let current = nix::unistd::geteuid();
    ensure!(
        current == nix::unistd::getuid(),
        "supervision rejects setuid execution"
    );
    ensure!(
        current.is_root() || current.as_raw() == uid,
        "cannot launch another slot identity without host authority"
    );
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))?
        .context("executor identity has no account record")?;
    let gid = user.gid.as_raw();
    ensure!(
        gid > 0,
        "executor account must have an unprivileged primary group"
    );
    let privileged = current.is_root();
    let inherited = inherited.to_vec();
    let (logs, writer) = Logs::pipe()?;
    let descriptor_limit = descriptor_limit()?;
    let mut command = Command::new(executable);
    command
        .env_clear()
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(writer);
    crate::signals::unblocked(&mut command);
    // SAFETY: Post-fork setup uses only credential syscalls and fcntl.
    // CLOEXEC preserves Rust's exec-error pipe until exec.
    unsafe {
        command.pre_exec(move || {
            // Command::uid ignores EPERM from setgroups; a privileged launcher must not
            // continue with its host groups after a failed group drop.
            if privileged && libc::setgroups(1, &gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgid(gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            for descriptor in 3..descriptor_limit as i32 {
                let flags = libc::fcntl(descriptor, libc::F_GETFD);
                if flags < 0 {
                    if io::Error::last_os_error().raw_os_error() == Some(libc::EBADF) {
                        continue;
                    }
                    return Err(io::Error::last_os_error());
                }
                let flags = if inherited.contains(&descriptor) {
                    flags & !libc::FD_CLOEXEC
                } else {
                    flags | libc::FD_CLOEXEC
                };
                if libc::fcntl(descriptor, libc::F_SETFD, flags) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok((command, gid, logs))
}

impl Drop for Executor {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        let _ = self.logs.relay();
    }
}

fn accept_event(
    boot: &str,
    sequence: &mut u64,
    state: &mut Option<State>,
    event: &Event,
) -> Result<()> {
    ensure!(
        event.version == VERSION,
        "unsupported executor event version"
    );
    ensure!(
        event.boot_id == boot,
        "executor event belongs to another boot"
    );
    ensure!(
        event.sequence == *sequence,
        "out-of-order or replayed executor event"
    );
    ensure!(
        !matches!(state, Some(State::Stopped | State::Failed)),
        "event follows a terminal boot"
    );
    ensure!(
        matches!(
            (*state, event.state),
            (None, State::Configured | State::Failed)
                | (
                    Some(State::Configured),
                    State::Configured | State::Starting | State::Stopped | State::Failed
                )
                | (
                    Some(State::Starting),
                    State::Starting | State::Running | State::Failed
                )
                | (
                    Some(State::Running),
                    State::Running | State::Stopping | State::Stopped | State::Failed
                )
                | (
                    Some(State::Stopping),
                    State::Stopping | State::Stopped | State::Failed
                )
        ),
        "invalid executor state transition"
    );
    ensure!(
        event.kind != EventKind::CommandRejected || *state == Some(event.state),
        "a rejected command cannot change VM state"
    );
    *sequence = sequence
        .checked_add(1)
        .context("event sequence exhausted")?;
    *state = Some(event.state);
    Ok(())
}

fn descriptor_limit() -> Result<u64> {
    let (soft_limit, _) =
        nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)?;
    let entry_size = std::mem::size_of::<libc::proc_fdinfo>();
    // Existing descriptors can outlive a lowered limit. New descriptors remain below the soft limit;
    // the supervisor must not change its process-wide limits concurrently with launching a child.
    // SAFETY: proc_pidinfo reads this process; null storage queries the required buffer size.
    let bytes = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDLISTFDS,
            0,
            std::ptr::null_mut(),
            0,
        )
    };
    ensure!(
        bytes > 0,
        "cannot enumerate inherited descriptors: {}",
        io::Error::last_os_error()
    );
    let capacity = bytes as usize / entry_size + 64;
    let mut descriptors = Vec::with_capacity(capacity);
    // SAFETY: Zero initializes every scalar field in proc_fdinfo.
    descriptors.resize_with(capacity, || unsafe {
        std::mem::zeroed::<libc::proc_fdinfo>()
    });
    let buffer_bytes: i32 = (capacity * entry_size).try_into()?;
    // SAFETY: The allocated array contains buffer_bytes writable bytes and lives through this call.
    let written = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDLISTFDS,
            0,
            descriptors.as_mut_ptr().cast(),
            buffer_bytes,
        )
    };
    ensure!(
        written > 0 && written < buffer_bytes && (written as usize).is_multiple_of(entry_size),
        "descriptor enumeration changed or failed; refusing launch"
    );
    let descriptors = &descriptors[..written as usize / entry_size];
    ensure!(
        descriptors.iter().all(|entry| entry.proc_fd >= 0),
        "invalid descriptor enumeration"
    );
    let limit = descriptors
        .iter()
        .map(|entry| entry.proc_fd as u64 + 1)
        .max()
        .unwrap_or(3)
        .max(soft_limit);
    ensure!(
        limit <= i32::MAX as u64,
        "descriptor limit cannot be allowlisted"
    );
    Ok(limit)
}

#[cfg(test)]
mod tests;
