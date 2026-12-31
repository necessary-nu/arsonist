//! Reloading the publish proxy without cutting a connection.
//!
//! arsonist-publish.service's ExecReload runs `stack publish reload
//! $MAINPID`, which tells systemd the service is reloading and sends the
//! proxy SIGUSR2. The proxy then starts its successor: the binary at the
//! path the proxy was itself started from, which an upgrade replaces, with
//! the proxy's arguments, its listening sockets and the write end of a
//! pipe. The successor takes the sockets, listens on them, and writes its
//! process ID and then `ready` to the pipe. The proxy makes it systemd's
//! main process, closes its own copies of the sockets, and carries the
//! connections it holds until they close.
//!
//! The successor gets the sockets themselves rather than binding its own
//! beside them with SO_REUSEPORT. Closing one socket of a SO_REUSEPORT
//! group resets the connections still waiting in its accept queue, unless
//! net.ipv4.tcp_migrate_req is set (Linux 5.14 on): a loop of clients lost
//! about one connection in a hundred to it across twenty handoffs. A socket
//! passed on loses none, on any kernel.
//!
//! The successor is forked twice, so that systemd rather than the proxy is
//! its parent by the time it becomes the main process, and sees it exit.
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, PipeReader, PipeWriter, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use arsonist_base::warn;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use tokio::io::AsyncReadExt;
use tokio::net::unix::pipe;

use super::supervisor::notify::{NOTIFY_SOCKET, barrier, notify};

/// The listening sockets a proxy hands its successor, as descriptor
/// numbers separated by commas.
pub const LISTENERS_ENV: &str = "ARSONIST_PUBLISH_LISTENERS";
/// The descriptor of the pipe the successor reports on.
pub const READY_ENV: &str = "ARSONIST_PUBLISH_READY";
/// How long the successor has to listen before the proxy kills it and
/// goes on serving.
pub const READY_TIMEOUT: Duration = Duration::from_secs(30);
const BARRIER_TIMEOUT: Duration = Duration::from_secs(5);
/// What the successor writes once it listens.
const READY_LINE: &str = "ready";

/// Sends `message` to systemd, when the process runs under it.
pub fn tell_systemd(message: &str) -> Result<bool> {
    notify(
        std::env::var_os(NOTIFY_SOCKET).as_deref(),
        message.as_bytes(),
    )
}

/// RELOADING=1, with the monotonic time systemd checks a reload against.
// [spec:ars:req:stack.network.tls.reload]
pub fn reloading() -> String {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid timespec for the call to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    let usec = now.tv_sec as u64 * 1_000_000 + now.tv_nsec as u64 / 1_000;
    format!("RELOADING=1\nMONOTONIC_USEC={usec}\n")
}

/// Ends `stack publish reload` as a success at SIGTERM, which a stop that
/// cancels the reload sends it, so that the unit stops clean rather than
/// failed by a killed reload command.
extern "C" fn cancelled(_: libc::c_int) {
    // SAFETY: _exit is async-signal-safe and ends the process at once.
    unsafe { libc::_exit(0) }
}

/// `stack publish reload PID`, the service's ExecReload: tells systemd the
/// service is reloading, waits until systemd has taken that in, so that
/// the reload lasts until the proxy says it is done rather than until this
/// command exits, then asks the proxy, process PID, to hand over.
/// Type=notify-reload would have systemd signal the proxy itself, with no
/// command for a stop to kill, but it needs systemd 253, and an older one
/// would run the proxy as Type=simple, with no reload at all.
// [spec:ars:req:stack.network.tls.reload]
pub fn reload(pid: u32) -> Result<()> {
    let handler = cancelled as extern "C" fn(libc::c_int) as *const () as libc::sighandler_t;
    // SAFETY: the handler only calls _exit; no other thread runs yet.
    unsafe { libc::signal(libc::SIGTERM, handler) };
    let target = i32::try_from(pid)
        .ok()
        .filter(|p| *p > 1)
        .with_context(|| format!("{pid} is not the publish proxy's process ID"))?;
    let socket = std::env::var_os(NOTIFY_SOCKET);
    notify(socket.as_deref(), reloading().as_bytes())?;
    if let Err(e) = barrier(socket.as_deref(), BARRIER_TIMEOUT) {
        warn!("publish: {e:#}; asking the proxy to reload all the same");
    }
    kill(Pid::from_raw(target), Signal::SIGUSR2)
        .with_context(|| format!("signalling the publish proxy, process {pid}"))
}

/// Makes `pid` systemd's main process and ends the reload, returning once
/// systemd has taken that in.
// [spec:ars:req:stack.network.tls.reload]
pub fn hand_to(pid: u32) -> Result<()> {
    let socket = std::env::var_os(NOTIFY_SOCKET);
    notify(
        socket.as_deref(),
        format!("MAINPID={pid}\nREADY=1\n").as_bytes(),
    )?;
    barrier(socket.as_deref(), BARRIER_TIMEOUT).map(drop)
}

fn fd_list(fds: &[RawFd]) -> String {
    let fds: Vec<String> = fds.iter().map(RawFd::to_string).collect();
    fds.join(",")
}

/// Starts the proxy's successor: `argv[0]`, with the rest of `argv`, with
/// the listening sockets `listeners` open in it and the write end of a pipe
/// whose read end is returned. Returns once the successor has started that
/// binary.
// [spec:ars:req:stack.network.tls.reload]
pub fn start_successor(argv: &[OsString], listeners: &[RawFd]) -> Result<PipeReader> {
    let Some((exe, args)) = argv.split_first() else {
        bail!("the proxy has no path it was started from");
    };
    let (reader, writer) = io::pipe()?;
    let mut keep = listeners.to_vec();
    keep.push(writer.as_raw_fd());
    let mut command = Command::new(exe);
    command
        .args(args)
        .env(LISTENERS_ENV, fd_list(listeners))
        .env(READY_ENV, writer.as_raw_fd().to_string());
    // SAFETY: between fork and exec the closure calls only fcntl, fork and
    // _exit, which are async-signal-safe, and allocates nothing. The first
    // child exits at once, so that the successor's parent is systemd.
    unsafe {
        command.pre_exec(move || {
            for &fd in &keep {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            match libc::fork() {
                -1 => Err(io::Error::last_os_error()),
                0 => Ok(()),
                _ => libc::_exit(0),
            }
        });
    }
    let status = command
        .spawn()
        .with_context(|| format!("starting {}", Path::new(exe).display()))?
        .wait()?;
    ensure!(
        status.success(),
        "the process that starts {} failed: {status}",
        Path::new(exe).display()
    );
    drop(writer);
    Ok(reader)
}

/// What the successor has written: its process ID once it has started, and
/// whether it listens. Only whole lines count.
fn successor_said(said: &[u8]) -> (Option<u32>, bool) {
    let whole = said
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(&said[..0], |end| &said[..end]);
    let text = String::from_utf8_lossy(whole);
    let mut lines = text.split('\n');
    let pid = lines.next().and_then(|l| l.parse().ok());
    (pid, pid.is_some() && lines.next() == Some(READY_LINE))
}

/// Waits for the successor to say it listens, and returns its process ID.
/// A successor that does not within `timeout` is killed.
// [spec:ars:req:stack.network.tls.reload]
pub async fn await_successor(reader: PipeReader, timeout: Duration) -> Result<u32> {
    let mut pipe = pipe::Receiver::from_owned_fd(OwnedFd::from(reader))?;
    let mut said = Vec::new();
    let reading = async {
        let mut chunk = [0u8; 64];
        loop {
            let n = pipe.read(&mut chunk).await?;
            said.extend_from_slice(&chunk[..n]);
            if n == 0 || said.len() > 64 || successor_said(&said).1 {
                return io::Result::Ok(());
            }
        }
    };
    let timed_out = tokio::time::timeout(timeout, reading).await.is_err();
    match successor_said(&said) {
        (Some(pid), true) => Ok(pid),
        (Some(pid), false) if timed_out => {
            let _ = kill(Pid::from_raw(pid as i32), Signal::SIGKILL);
            bail!("the new process, {pid}, did not listen within {timeout:?}, and was killed")
        }
        (None, _) if timed_out => bail!("the new process did not start within {timeout:?}"),
        _ => bail!("the new process exited before it listened; the journal says why"),
    }
}

/// What the process before this one handed it in a reload: its listening
/// sockets, by port, and the pipe to report on. Empty for a proxy systemd
/// started.
#[derive(Default)]
pub struct Handover {
    pub listeners: BTreeMap<u16, TcpListener>,
    ready: Option<PipeWriter>,
}

impl Handover {
    /// Takes what the environment names, and tells the process before this
    /// one which process this is.
    // [spec:ars:req:stack.network.tls.reload]
    pub fn take() -> Result<Handover> {
        let var = |name| std::env::var(name).ok();
        Handover::from_vars(var(LISTENERS_ENV), var(READY_ENV))
    }

    fn from_vars(listeners: Option<String>, ready: Option<String>) -> Result<Handover> {
        let Some(ready) = ready else {
            return Ok(Handover::default());
        };
        let mut writer = PipeWriter::from(owned(&ready, is_pipe, "a pipe")?);
        writeln!(writer, "{}", std::process::id()).context("reporting to the process before")?;
        let mut taken = BTreeMap::new();
        for fd in listeners
            .iter()
            .flat_map(|l| l.split(','))
            .filter(|f| !f.is_empty())
        {
            let listener = TcpListener::from(owned(fd, is_listening, "a listening TCP socket")?);
            match listener.local_addr()? {
                SocketAddr::V4(addr) => taken.insert(addr.port(), listener),
                other => bail!("the listener handed over is on {other}, not IPv4"),
            };
        }
        Ok(Handover {
            listeners: taken,
            ready: Some(writer),
        })
    }

    /// Whether the process before this one waits for it to listen.
    pub fn awaited(&self) -> bool {
        self.ready.is_some()
    }

    /// Tells the process before this one that this one listens. It fails
    /// when that process has gone, as when the service stopped.
    // [spec:ars:req:stack.network.tls.reload]
    pub fn report_ready(&mut self) -> Result<()> {
        if let Some(mut writer) = self.ready.take() {
            writeln!(writer, "{READY_LINE}")
                .context("the process that started this one has gone")?;
        }
        Ok(())
    }
}

fn is_pipe(fd: RawFd) -> bool {
    // SAFETY: `stat` is a valid buffer for fstat to fill.
    unsafe {
        let mut stat: libc::stat = std::mem::zeroed();
        libc::fstat(fd, &mut stat) == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFIFO
    }
}

fn is_listening(fd: RawFd) -> bool {
    let option = |name| {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `value` and `len` are valid for getsockopt to fill.
        let ok = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                name,
                (&raw mut value).cast(),
                &mut len,
            )
        } == 0;
        ok.then_some(value)
    };
    option(libc::SO_ACCEPTCONN) == Some(1)
        && option(libc::SO_DOMAIN) == Some(libc::AF_INET)
        && option(libc::SO_TYPE) == Some(libc::SOCK_STREAM)
}

/// Takes ownership of descriptor `number`, once `check` shows it is what
/// it should be, closed when this process starts another.
fn owned(number: &str, check: fn(RawFd) -> bool, what: &str) -> Result<OwnedFd> {
    let fd: RawFd = number
        .parse()
        .ok()
        .filter(|fd| *fd > 2)
        .with_context(|| format!("{number:?} is not a descriptor"))?;
    ensure!(check(fd), "descriptor {fd} is not {what}");
    // SAFETY: the descriptor is open and of the kind checked, and was
    // handed to this process alone, which nothing else in it owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: fcntl on a descriptor this process owns.
    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    Ok(fd)
}

/// What it takes for the running proxy to run a given binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyChange {
    /// It runs that binary already.
    Keep,
    /// A reload, which starts the binary at the proxy's path.
    Reload,
    /// A restart, which cuts its connections, for the reason given.
    Restart(&'static str),
}

/// The running proxy, as `/proc` shows it to root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProxy {
    /// The path it was started from, which a reload starts again.
    pub path: PathBuf,
    /// Its binary's device and inode, which a file put in its place does
    /// not have.
    pub binary: (u64, u64),
    /// Whether it catches SIGUSR2. A proxy from before reloads does not,
    /// and dies of it.
    pub reloads: bool,
}

impl RunningProxy {
    /// Process `pid`, while it runs.
    pub fn read(pid: u32) -> Option<RunningProxy> {
        let dir = PathBuf::from(format!("/proc/{pid}"));
        let binary = fs::metadata(dir.join("exe")).ok()?;
        let cmdline = fs::read(dir.join("cmdline")).ok()?;
        let argv0 = cmdline.split(|b| *b == 0).next()?;
        let status = fs::read_to_string(dir.join("status")).ok()?;
        Some(RunningProxy {
            path: PathBuf::from(OsStr::from_bytes(argv0)),
            binary: (binary.dev(), binary.ino()),
            reloads: catches(&status, libc::SIGUSR2),
        })
    }

    /// What it takes for it to run the binary at `exe`, whose device and
    /// inode are `binary`.
    // [spec:ars:req:stack.network.tls.reload]
    pub fn change(&self, exe: &Path, binary: (u64, u64)) -> ProxyChange {
        if self.binary == binary {
            ProxyChange::Keep
        } else if !self.reloads {
            ProxyChange::Restart("predates reloading")
        } else if self.path != exe {
            ProxyChange::Restart("was started from another path")
        } else {
            ProxyChange::Reload
        }
    }
}

/// Whether `/proc/PID/status` shows the process catching `signal`.
fn catches(status: &str, signal: libc::c_int) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("SigCgt:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & (1 << (signal - 1)) != 0)
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::{Ipv4Addr, TcpStream};
    use std::os::fd::IntoRawFd;

    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn sh(script: &str) -> Vec<OsString> {
        ["/bin/sh", "-c", script].map(OsString::from).to_vec()
    }

    /// Why a handover failed, or that it did not.
    fn failure(outcome: Result<u32>) -> String {
        match outcome {
            Ok(pid) => format!("process {pid} listened"),
            Err(e) => format!("{e:#}"),
        }
    }

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn only_whole_lines_of_the_report_count() -> Result<()> {
        struct Reports {
            empty: (Option<u32>, bool),
            unfinished: (Option<u32>, bool),
            started: (Option<u32>, bool),
            half_ready: (Option<u32>, bool),
            ready: (Option<u32>, bool),
            garbled: (Option<u32>, bool),
            reloading: String,
        }
        fn read() -> Reports {
            Reports {
                empty: successor_said(b""),
                unfinished: successor_said(b"123"),
                started: successor_said(b"123\n"),
                half_ready: successor_said(b"123\nrea"),
                ready: successor_said(b"123\nready\n"),
                garbled: successor_said(b"x\nready\n"),
                reloading: reloading(),
            }
        }
        fn check(
            Reports {
                empty,
                unfinished,
                started,
                half_ready,
                ready,
                garbled,
                reloading,
            }: Reports,
        ) -> Result<()> {
            let nothing = (None, false);
            ensure!(
                empty == nothing && unfinished == nothing,
                "{empty:?} {unfinished:?}"
            );
            ensure!(started == (Some(123), false), "{started:?}");
            ensure!(half_ready == (Some(123), false), "{half_ready:?}");
            ensure!(ready == (Some(123), true), "{ready:?}");
            ensure!(garbled == nothing, "{garbled:?}");
            let usec = reloading
                .strip_prefix("RELOADING=1\nMONOTONIC_USEC=")
                .and_then(|rest| rest.strip_suffix('\n'));
            ensure!(
                usec.is_some_and(|u| u.bytes().all(|b| b.is_ascii_digit())),
                "{reloading:?}"
            );
            Ok(())
        }
        check(read())
    }

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn the_successor_gets_the_listeners_and_reports() -> Result<()> {
        struct Started {
            handover: String,
            pid: Option<u32>,
            cloexec_kept: bool,
        }
        fn start() -> Started {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
            let fd = listener.as_raw_fd();
            let script = format!(
                "readlink /proc/self/fd/${LISTENERS_ENV} | grep -q '^socket:' || exit 3; \
                 r=/proc/self/fd/${READY_ENV}; echo $$ >$r; echo {READY_LINE} >$r"
            );
            let reader = start_successor(&sh(&script), &[fd]).expect("the successor");
            let outcome = runtime().block_on(await_successor(reader, Duration::from_secs(10)));
            let pid = outcome.as_ref().ok().copied();
            // SAFETY: fcntl on a descriptor the listener owns.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            Started {
                handover: failure(outcome),
                pid,
                cloexec_kept: flags & libc::FD_CLOEXEC == libc::FD_CLOEXEC,
            }
        }
        fn check(
            Started {
                handover,
                pid,
                cloexec_kept,
            }: Started,
        ) -> Result<()> {
            let pid = pid.with_context(|| handover.clone())?;
            ensure!(pid > 1 && pid != std::process::id(), "{handover}");
            ensure!(cloexec_kept, "the listener is kept from other processes");
            Ok(())
        }
        check(start())
    }

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn a_successor_that_never_listens_fails_the_handover() -> Result<()> {
        struct Failures {
            exited: String,
            hung: String,
            hung_left: bool,
            missing: bool,
        }
        fn fail() -> Failures {
            let ready = "echo $$ >/proc/self/fd/$ARSONIST_PUBLISH_READY";
            let exits = start_successor(&sh(&format!("{ready}; exit 1")), &[]).expect("exits");
            let exited =
                failure(runtime().block_on(await_successor(exits, Duration::from_secs(10))));
            let hangs =
                start_successor(&sh(&format!("{ready}; exec sleep 60")), &[]).expect("hangs");
            let hung =
                failure(runtime().block_on(await_successor(hangs, Duration::from_millis(500))));
            std::thread::sleep(Duration::from_millis(200));
            let pid = hung.split(", ").nth(1).unwrap_or("0");
            let hung_left = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|stat| stat.split(") ").nth(1).is_some_and(|s| !s.starts_with('Z')));
            let missing = start_successor(&[OsString::from("/nonexistent/arsonist")], &[]).is_err();
            Failures {
                exited,
                hung,
                hung_left,
                missing,
            }
        }
        fn check(
            Failures {
                exited,
                hung,
                hung_left,
                missing,
            }: Failures,
        ) -> Result<()> {
            ensure!(exited.contains("exited before it listened"), "{exited}");
            ensure!(
                hung.contains("did not listen within 500ms, and was killed"),
                "{hung}"
            );
            ensure!(!hung_left, "the hung successor was killed: {hung}");
            ensure!(missing, "a binary that is not there does not start");
            Ok(())
        }
        check(fail())
    }

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn a_handover_takes_only_listening_sockets() -> Result<()> {
        struct Taken {
            without: bool,
            awaited: bool,
            accepted: bool,
            reported: String,
            datagram: String,
            file: String,
            stdout: bool,
        }
        fn take() -> Taken {
            let reason =
                |taken: Result<Handover>| taken.err().map_or("taken".into(), |e| format!("{e:#}"));
            let without = Handover::from_vars(None, None).is_ok_and(|h| !h.awaited());
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
            let port = listener.local_addr().expect("its address").port();
            let (mut reader, writer) = io::pipe().expect("a pipe");
            let (fd, ready) = (listener.into_raw_fd(), writer.into_raw_fd());
            let mut taken = Handover::from_vars(Some(format!("{fd}")), Some(format!("{ready}")))
                .expect("the handover");
            let awaited = taken.awaited();
            let accepted = taken.listeners.remove(&port).is_some_and(|listener| {
                let addr = listener.local_addr().expect("its address");
                let client = TcpStream::connect(addr).expect("a client");
                listener.accept().is_ok() && client.peer_addr().is_ok()
            });
            taken.report_ready().expect("reported");
            drop(taken);
            let mut reported = String::new();
            reader.read_to_string(&mut reported).expect("the report");
            let unbound = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
            let (_reader, writer) = io::pipe().expect("a pipe");
            let ready = writer.into_raw_fd().to_string();
            let datagram = reason(Handover::from_vars(
                Some(unbound.as_raw_fd().to_string()),
                Some(ready),
            ));
            let status = std::fs::File::open("/proc/self/status").expect("a file");
            let file = reason(Handover::from_vars(
                None,
                Some(status.as_raw_fd().to_string()),
            ));
            let stdout = Handover::from_vars(None, Some("1".into())).is_err();
            Taken {
                without,
                awaited,
                accepted,
                reported,
                datagram,
                file,
                stdout,
            }
        }
        fn check(
            Taken {
                without,
                awaited,
                accepted,
                reported,
                datagram,
                file,
                stdout,
            }: Taken,
        ) -> Result<()> {
            ensure!(
                without && awaited,
                "a handover only where the environment names one"
            );
            ensure!(accepted, "the listener taken, by its port, accepts");
            ensure!(
                reported == format!("{}\nready\n", std::process::id()),
                "{reported:?}"
            );
            ensure!(
                datagram.contains("not a listening TCP socket"),
                "{datagram}"
            );
            ensure!(file.contains("is not a pipe"), "{file}");
            ensure!(stdout, "the standard streams are never taken");
            Ok(())
        }
        check(take())
    }

    // [spec:ars:req:stack.network.tls.reload/test]
    #[test]
    fn a_replaced_binary_reloads_unless_it_cannot() -> Result<()> {
        struct Changes {
            current: ProxyChange,
            replaced: ProxyChange,
            moved: ProxyChange,
            old_replaced: ProxyChange,
            old_current: ProxyChange,
            old_catches: [bool; 3],
            new_catches: bool,
            me: Option<RunningProxy>,
            my_path: PathBuf,
            my_binary: (u64, u64),
        }
        fn decide() -> Changes {
            let exe = Path::new("/usr/local/bin/arsonist");
            let running = RunningProxy {
                path: exe.into(),
                binary: (1, 10),
                reloads: true,
            };
            let old = RunningProxy {
                reloads: false,
                ..running.clone()
            };
            let before = "Name:\tarsonist\nSigCgt:\t0000000000004002\n";
            let binary = fs::metadata("/proc/self/exe").expect("this binary");
            Changes {
                current: running.change(exe, (1, 10)),
                replaced: running.change(exe, (1, 11)),
                moved: running.change(Path::new("/opt/arsonist/arsonist"), (1, 11)),
                old_replaced: old.change(exe, (1, 11)),
                old_current: old.change(exe, (1, 10)),
                old_catches: [libc::SIGTERM, libc::SIGINT, libc::SIGUSR2]
                    .map(|s| catches(before, s)),
                new_catches: catches("SigCgt:\t0000000000004802\n", libc::SIGUSR2),
                me: RunningProxy::read(std::process::id()),
                my_path: PathBuf::from(std::env::args_os().next().unwrap_or_default()),
                my_binary: (binary.dev(), binary.ino()),
            }
        }
        fn check(
            Changes {
                current,
                replaced,
                moved,
                old_replaced,
                old_current,
                old_catches,
                new_catches,
                me,
                my_path,
                my_binary,
            }: Changes,
        ) -> Result<()> {
            ensure!(current == ProxyChange::Keep && old_current == ProxyChange::Keep);
            ensure!(replaced == ProxyChange::Reload, "{replaced:?}");
            ensure!(
                moved == ProxyChange::Restart("was started from another path"),
                "{moved:?}"
            );
            ensure!(
                old_replaced == ProxyChange::Restart("predates reloading"),
                "{old_replaced:?}"
            );
            ensure!(
                old_catches == [true, true, false] && new_catches,
                "{old_catches:?}"
            );
            let me = me.context("this process, as /proc shows it")?;
            ensure!(me.path == my_path && me.binary == my_binary, "{me:?}");
            Ok(())
        }
        check(decide())
    }
}
