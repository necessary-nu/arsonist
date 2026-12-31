//! Interactive PTY exec sessions inside a running stack unit over
//! [`EXEC_VSOCK_PORT`], isolated from the unit's primary service process and
//! serial/stdio log stream.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use arsonist_boot::{
    EXEC_VSOCK_PORT, ExecStart, ExecWireFrame, MAX_FRAME, read_exec_frame, status_code,
    write_exec_frame,
};
use nix::sys::signal::{Signal, killpg};
use nix::sys::socket::{
    AddressFamily, Backlog, Shutdown, SockFlag, SockType, VsockAddr, accept4, bind, listen,
    shutdown, socket,
};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;

use super::{exit_status, find_on_path, run_as};
use crate::signals;
use crate::user::GuestIdentity;
use crate::warn;

const HUP_TO_TERM_GRACE: Duration = Duration::from_millis(200);
const TERM_TO_KILL_GRACE: Duration = Duration::from_millis(300);

/// Tracks active exec sessions so PID 1 can forward reaped children and close
/// every active session cleanly when the unit stops or drains.
// [spec:ars:req:stack.exec.lifecycle]
#[derive(Default)]
pub(super) struct ExecRegistry {
    closed: AtomicBool,
    sessions: Mutex<HashMap<Pid, SessionEntry>>,
}

struct SessionEntry {
    exit_tx: mpsc::Sender<WaitStatus>,
    peer_fd: Option<i32>,
}

impl ExecRegistry {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn register(&self, pid: Pid, peer_fd: i32) -> Option<mpsc::Receiver<WaitStatus>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let (tx, rx) = mpsc::channel();
        self.sessions.lock().unwrap().insert(
            pid,
            SessionEntry {
                exit_tx: tx,
                peer_fd: Some(peer_fd),
            },
        );
        Some(rx)
    }

    fn unregister(&self, pid: Pid) {
        self.sessions.lock().unwrap().remove(&pid);
    }

    /// Delivers a `WaitStatus` reaped by PID 1's `waitpid(-1)` loop to the
    /// owning exec session. Returns `true` if `pid` belonged to an exec session.
    pub(super) fn deliver_reap(&self, pid: Pid, status: WaitStatus) -> bool {
        if let Some(entry) = self.sessions.lock().unwrap().remove(&pid) {
            let _ = entry.exit_tx.send(status);
            true
        } else {
            false
        }
    }

    /// Signals every active exec session's process group (`SIGHUP` then
    /// `SIGTERM`) and shuts down their streams cleanly when the unit stops or
    /// its overlap slot drains.
    // [spec:ars:req:stack.exec.lifecycle]
    pub(super) fn close_all(&self) {
        self.closed.store(true, Ordering::Release);
        let active: Vec<(Pid, Option<i32>)> = {
            let mut guard = self.sessions.lock().unwrap();
            guard
                .iter_mut()
                .map(|(pid, entry)| (*pid, entry.peer_fd.take()))
                .collect()
        };
        for (pid, peer_fd) in &active {
            let _ = killpg(*pid, Signal::SIGHUP);
            if let Some(fd) = peer_fd {
                let _ = shutdown(*fd, Shutdown::Both);
            }
        }
        if !active.is_empty() {
            thread::sleep(HUP_TO_TERM_GRACE);
            for (pid, _) in &active {
                let _ = killpg(*pid, Signal::SIGTERM);
            }
        }
    }
}

/// Allocates a Linux PTY pair via `/dev/ptmx` without requiring `libutil`.
fn open_pty(cols: u16, rows: u16) -> Result<(File, OwnedFd)> {
    let master = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
        .open("/dev/ptmx")
        .context("opening /dev/ptmx")?;
    let mut unlock: libc::c_int = 0;
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK as _, &mut unlock) } != 0 {
        return Err(io::Error::last_os_error()).context("unlocking PTY slave");
    }
    let mut pty_num: libc::c_uint = 0;
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN as _, &mut pty_num) } != 0 {
        return Err(io::Error::last_os_error()).context("querying PTY slave number");
    }
    let slave_path = format!("/dev/pts/{pty_num}");
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(&slave_path)
        .with_context(|| format!("opening PTY slave {slave_path}"))?;
    set_winsize(master.as_raw_fd(), cols, rows);
    let slave_fd = unsafe { OwnedFd::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(slave)) };
    Ok((master, slave_fd))
}

fn set_winsize(fd: i32, cols: u16, rows: u16) {
    let ws = libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws);
    }
}

/// Terminates an exec session's process group with `SIGHUP`, then `SIGTERM`
/// after a short grace period, never signalling PID 1 or the unit's main
/// process.
// [spec:ars:req:stack.exec.lifecycle]
fn terminate_session_pgid(pgid: Pid) {
    let _ = killpg(pgid, Signal::SIGHUP);
    thread::sleep(HUP_TO_TERM_GRACE);
    if killpg(pgid, None).is_ok() {
        let _ = killpg(pgid, Signal::SIGTERM);
        thread::sleep(TERM_TO_KILL_GRACE);
        if killpg(pgid, None).is_ok() {
            let _ = killpg(pgid, Signal::SIGKILL);
        }
    }
}

/// Spawns the `AF_VSOCK` exec listener on [`EXEC_VSOCK_PORT`].
// [spec:ars:req:stack.exec.pty]
pub(super) fn start_vsock_exec(
    env: HashMap<String, String>,
    workdir: String,
    identity: Option<GuestIdentity>,
    registry: Arc<ExecRegistry>,
) -> Result<()> {
    let listener = socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .context("creating vsock exec socket")?;
    bind(
        listener.as_raw_fd(),
        &VsockAddr::new(libc::VMADDR_CID_ANY, EXEC_VSOCK_PORT),
    )
    .with_context(|| format!("binding vsock exec port {EXEC_VSOCK_PORT}"))?;
    listen(&listener, Backlog::new(8).expect("valid backlog"))
        .context("listening on vsock exec port")?;
    thread::spawn(move || {
        while !registry.closed.load(Ordering::Acquire) {
            match accept4(&listener, SockFlag::SOCK_CLOEXEC) {
                Ok(fd) => {
                    let stream = File::from(fd);
                    let env = env.clone();
                    let workdir = workdir.clone();
                    let identity = identity.clone();
                    let registry = Arc::clone(&registry);
                    thread::spawn(move || {
                        if let Err(err) =
                            serve_exec_stream(stream, &env, &workdir, identity.as_ref(), &registry)
                        {
                            warn!("exec session ended with error: {err:#}");
                        }
                    });
                }
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => {
                    warn!("vsock exec accept: {e}");
                    break;
                }
            }
        }
    });
    Ok(())
}

/// Serves one framed interactive PTY exec session over `stream`.
// [spec:ars:req:stack.exec.pty]
// [spec:ars:req:stack.exec.lifecycle]
fn serve_exec_stream(
    mut stream: File,
    env: &HashMap<String, String>,
    workdir: &str,
    identity: Option<&GuestIdentity>,
    registry: &Arc<ExecRegistry>,
) -> Result<()> {
    let start = match read_exec_frame(&mut stream)? {
        Some(ExecWireFrame::Start(req)) => req,
        Some(_) => {
            let _ = write_exec_frame(
                &mut stream,
                &ExecWireFrame::Error("expected start frame".into()),
            );
            return Ok(());
        }
        None => return Ok(()),
    };
    if start.command.is_empty() {
        let _ = write_exec_frame(
            &mut stream,
            &ExecWireFrame::Error("exec command must not be empty".into()),
        );
        return Ok(());
    }

    let (master, slave_fd) = match open_pty(start.cols, start.rows) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = write_exec_frame(&mut stream, &ExecWireFrame::Error(format!("{err:#}")));
            return Err(err);
        }
    };

    let mut child = match spawn_pty_child(&start, slave_fd, env, workdir, identity) {
        Ok(child) => child,
        Err(err) => {
            let _ = write_exec_frame(&mut stream, &ExecWireFrame::Error(format!("{err:#}")));
            return Err(err);
        }
    };
    let pid = Pid::from_raw(child.id() as i32);
    let Some(reaped_rx) = registry.register(pid, stream.as_raw_fd()) else {
        terminate_session_pgid(pid);
        let _ = child.wait();
        let _ = write_exec_frame(
            &mut stream,
            &ExecWireFrame::Error("unit is stopping".into()),
        );
        return Ok(());
    };

    let stream_out = Arc::new(Mutex::new(stream.try_clone()?));
    let mut master_read = master.try_clone()?;
    let mut master_write = master;
    let out_sink = Arc::clone(&stream_out);
    let output_thread = thread::spawn(move || {
        let mut buf = vec![0u8; MAX_FRAME];
        loop {
            match master_read.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut guard = out_sink.lock().unwrap();
                    if write_exec_frame(&mut *guard, &ExecWireFrame::Output(buf[..n].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    let input_done = Arc::new(AtomicBool::new(false));
    let input_done_bg = Arc::clone(&input_done);
    let master_fd = master_write.as_raw_fd();
    let input_thread = thread::spawn(move || {
        loop {
            match read_exec_frame(&mut stream) {
                Ok(Some(ExecWireFrame::Input(bytes))) => {
                    if master_write.write_all(&bytes).is_err() {
                        break;
                    }
                }
                Ok(Some(ExecWireFrame::Resize { cols, rows })) => {
                    set_winsize(master_fd, cols, rows);
                    let _ = killpg(pid, Signal::SIGWINCH);
                }
                Ok(Some(ExecWireFrame::Close)) | Ok(None) | Err(_) => {
                    input_done_bg.store(true, Ordering::Release);
                    terminate_session_pgid(pid);
                    break;
                }
                Ok(Some(_)) => {}
            }
        }
    });

    let status = wait_for_exec_exit(&mut child, pid, &reaped_rx);
    registry.unregister(pid);
    // Let the PTY output thread flush remaining buffered bytes before sending Exit.
    let drain_deadline = Instant::now() + Duration::from_millis(250);
    while !output_thread.is_finished() && Instant::now() < drain_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    if !input_done.load(Ordering::Acquire) {
        let code = status.map(status_code).unwrap_or(1);
        let mut guard = stream_out.lock().unwrap();
        let _ = write_exec_frame(&mut *guard, &ExecWireFrame::Exit(code));
        let _ = shutdown(guard.as_raw_fd(), Shutdown::Both);
    }
    let _ = output_thread.join();
    let _ = input_thread.join();
    Ok(())
}

fn spawn_pty_child(
    start: &ExecStart,
    slave_fd: OwnedFd,
    env: &HashMap<String, String>,
    workdir: &str,
    identity: Option<&GuestIdentity>,
) -> Result<Child> {
    let program = find_on_path(&start.command[0], env)
        .with_context(|| format!("{} is not on the unit's PATH", start.command[0]))?;
    let mut cmd = Command::new(program);
    signals::unblocked(&mut cmd);
    cmd.args(&start.command[1..])
        .env_clear()
        .envs(env)
        .env("TERM", start.term.as_deref().unwrap_or("xterm-256color"))
        .current_dir(workdir);
    if let Some(id) = identity {
        run_as(&mut cmd, id.clone());
    }
    let raw_slave = slave_fd.as_raw_fd();
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(raw_slave, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            for target in [0, 1, 2] {
                if libc::dup2(raw_slave, target) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }
            if raw_slave > 2 {
                libc::close(raw_slave);
            }
            Ok(())
        });
    }
    let child = cmd
        .spawn()
        .with_context(|| format!("spawning exec command {}", start.command[0]))?;
    drop(slave_fd);
    Ok(child)
}

fn wait_for_exec_exit(
    child: &mut Child,
    pid: Pid,
    reaped_rx: &mpsc::Receiver<WaitStatus>,
) -> Result<std::process::ExitStatus> {
    loop {
        if let Ok(wait) = reaped_rx.try_recv() {
            return Ok(exit_status(wait));
        }
        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {}
            Ok(status) => return Ok(exit_status(status)),
            Err(nix::errno::Errno::ECHILD) => {
                // Reaped by PID 1's loop; wait briefly for delivery.
                if let Ok(wait) = reaped_rx.recv_timeout(Duration::from_secs(2)) {
                    return Ok(exit_status(wait));
                }
                if let Ok(Some(st)) = child.try_wait() {
                    return Ok(st);
                }
                bail!("exec child {pid} exited without status");
            }
            Err(_) => {}
        }
        if let Ok(wait) = reaped_rx.recv_timeout(Duration::from_millis(25)) {
            return Ok(exit_status(wait));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;

    fn test_env() -> HashMap<String, String> {
        HashMap::from([(
            "PATH".into(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        )])
    }

    // [spec:ars:req:stack.exec.pty/test]
    // [spec:ars:req:stack.exec.lifecycle/test]
    #[test]
    fn pty_exec_handles_io_resize_close_and_drain() -> Result<(), String> {
        struct Facts {
            echoed_output: String,
            exit_code: Option<i32>,
            resize_observed: bool,
            caller_close_ended_session: bool,
            drain_close_ended_session: bool,
        }
        fn produce() -> Facts {
            let env = test_env();
            let registry = ExecRegistry::new();

            // 1. Bidirectional PTY I/O + Resize + Exit status.
            let (mut host, guest) = UnixStream::pair().unwrap();
            let guest_file = File::from(OwnedFd::from(guest));
            let env_bg = env.clone();
            let reg_bg = Arc::clone(&registry);
            let server = thread::spawn(move || {
                serve_exec_stream(guest_file, &env_bg, "/tmp", None, &reg_bg).unwrap();
            });
            write_exec_frame(
                &mut host,
                &ExecWireFrame::Start(ExecStart {
                    command: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "read line; echo GOT:$line; stty size; exit 7".into(),
                    ],
                    cols: 80,
                    rows: 24,
                    term: Some("xterm-256color".into()),
                }),
            )
            .unwrap();
            write_exec_frame(
                &mut host,
                &ExecWireFrame::Resize {
                    cols: 111,
                    rows: 37,
                },
            )
            .unwrap();
            thread::sleep(Duration::from_millis(80));
            write_exec_frame(&mut host, &ExecWireFrame::Input(b"hello-pty\n".to_vec())).unwrap();

            let mut echoed = Vec::new();
            let mut exit_code = None;
            while let Ok(Some(frame)) = read_exec_frame(&mut host) {
                match frame {
                    ExecWireFrame::Output(b) => echoed.extend_from_slice(&b),
                    ExecWireFrame::Exit(code) => {
                        exit_code = Some(code);
                        break;
                    }
                    _ => {}
                }
            }
            server.join().unwrap();
            let echoed_output = String::from_utf8_lossy(&echoed).into_owned();
            let resize_observed = echoed_output.contains("37 111");

            // 2. Closing caller stream terminates session process group via SIGHUP/SIGTERM.
            let (mut host2, guest2) = UnixStream::pair().unwrap();
            let guest_file2 = File::from(OwnedFd::from(guest2));
            let env_bg2 = env.clone();
            let reg_bg2 = Arc::clone(&registry);
            let t0 = Instant::now();
            let server2 = thread::spawn(move || {
                serve_exec_stream(guest_file2, &env_bg2, "/tmp", None, &reg_bg2).unwrap();
            });
            write_exec_frame(
                &mut host2,
                &ExecWireFrame::Start(ExecStart {
                    command: vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
                    cols: 80,
                    rows: 24,
                    term: None,
                }),
            )
            .unwrap();
            thread::sleep(Duration::from_millis(80));
            drop(host2);
            server2.join().unwrap();
            let caller_close_ended_session = t0.elapsed() < Duration::from_secs(5);

            // 3. Unit stop / overlap slot drain calls close_all() to end active sessions.
            let (mut host3, guest3) = UnixStream::pair().unwrap();
            let guest_file3 = File::from(OwnedFd::from(guest3));
            let reg_bg3 = Arc::clone(&registry);
            let t1 = Instant::now();
            let server3 = thread::spawn(move || {
                serve_exec_stream(guest_file3, &env, "/tmp", None, &reg_bg3).unwrap();
            });
            write_exec_frame(
                &mut host3,
                &ExecWireFrame::Start(ExecStart {
                    command: vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
                    cols: 80,
                    rows: 24,
                    term: None,
                }),
            )
            .unwrap();
            thread::sleep(Duration::from_millis(80));
            registry.close_all();
            server3.join().unwrap();
            let drain_close_ended_session = t1.elapsed() < Duration::from_secs(5);

            Facts {
                echoed_output,
                exit_code,
                resize_observed,
                caller_close_ended_session,
                drain_close_ended_session,
            }
        }
        fn check(
            Facts {
                echoed_output,
                exit_code,
                resize_observed,
                caller_close_ended_session,
                drain_close_ended_session,
            }: Facts,
        ) -> Result<(), String> {
            if !echoed_output.contains("GOT:hello-pty") {
                return Err(format!("missing PTY echo in {echoed_output:?}"));
            }
            if exit_code != Some(7) {
                return Err(format!("expected exit code 7, got {exit_code:?}"));
            }
            if !resize_observed {
                return Err(format!("expected 37 111 winsize in {echoed_output:?}"));
            }
            if !caller_close_ended_session {
                return Err("closing caller stream did not terminate exec session".into());
            }
            if !drain_close_ended_session {
                return Err("registry.close_all did not terminate active exec session".into());
            }
            Ok(())
        }
        check(produce())
    }
}
