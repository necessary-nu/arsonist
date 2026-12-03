use super::{
    Input, emit,
    peer::Peer,
    verdict::{Checks, failures},
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{fs::OpenOptionsExt, net::UnixDatagram, process::CommandExt},
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) struct Options {
    executable: PathBuf,
    pub output: PathBuf,
    sandbox: bool,
    directory: Option<String>,
    config: Option<PathBuf>,
    pub seconds: u64,
    inherited: bool,
    residue: Option<String>,
    residue_denied: bool,
}

impl Options {
    pub(super) fn parse(args: Vec<String>) -> Result<Self> {
        let mut args = args.into_iter();
        let executable = args.next().context("missing executable")?;
        let mut output = None;
        let mut sandbox = None;
        let mut directory = None;
        let mut config = None;
        let mut seconds = 60;
        let mut inherited = false;
        let mut residue = None;
        let mut residue_denied = false;
        while let Some(flag) = args.next() {
            if flag == "--inherit-canary" {
                inherited = true;
                continue;
            }
            if flag == "--expect-residue-denied" {
                residue_denied = true;
                continue;
            }
            let value = args.next().context("missing option value")?;
            match flag.as_str() {
                "--output" => output = Some(PathBuf::from(value)),
                "--expect" => {
                    sandbox = Some(match value.as_str() {
                        "sandbox" => true,
                        "control" => false,
                        _ => bail!("expect must be sandbox or control"),
                    })
                }
                "--vm-directory" => directory = Some(absolute(&value)?),
                "--image-config" => config = Some(PathBuf::from(value)),
                "--seconds" => seconds = value.parse()?,
                "--residue-path" => residue = Some(absolute(&value)?),
                _ => bail!("unknown option {flag}"),
            }
        }
        ensure!((1..=120).contains(&seconds), "seconds must be 1..120");
        ensure!(
            !residue_denied || residue.is_some(),
            "--expect-residue-denied requires --residue-path"
        );
        ensure!(
            directory.is_some() == config.is_some(),
            "VM directory and image config must be supplied together"
        );
        Ok(Self {
            executable: fs::canonicalize(executable)?,
            output: output.context("--output required")?,
            sandbox: sandbox.context("--expect required")?,
            directory,
            config,
            seconds,
            inherited,
            residue,
            residue_denied,
        })
    }
}

fn absolute(path: &str) -> Result<String> {
    Ok(fs::canonicalize(path)?
        .to_str()
        .context("non-UTF8 path")?
        .to_owned())
}

pub(super) fn run(args: Vec<String>) -> Result<()> {
    let options = Options::parse(args)?;
    if let Some(path) = &options.residue {
        File::open(path).context("residue must be readable by the fixture supervisor")?;
        OpenOptions::new()
            .write(true)
            .open(path)
            .context("residue must be writable by the fixture supervisor")?;
    }
    let parent = std::env::current_dir()?.join("target/crabapple-probes");
    fs::create_dir_all(&parent)?;
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let path = parent.join(format!("canaries-{}-{nonce}", std::process::id()));
    fs::create_dir(&path)?;
    let fixture = Fixture(path);
    let mut forbidden_files = Vec::new();
    for name in ["host-secret", "sibling-private"] {
        let path = fixture.0.join(name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .write_all(b"synthetic confinement canary\n")?;
        forbidden_files.push(path.to_str().context("non-UTF8 path")?.to_owned());
    }
    let disk = fixture.0.join("ungranted-disk.img");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&disk)?
        .set_len(1024 * 1024)?;
    let hardware_model = options
        .config
        .as_ref()
        .map(|path| -> Result<String> {
            let config: Value = serde_json::from_reader(File::open(path)?)?;
            Ok(config["hardwareModel"]
                .as_str()
                .context("missing hardwareModel")?
                .to_owned())
        })
        .transpose()?;
    let (receiver, endpoint) = UnixDatagram::pair()?;
    receiver.set_nonblocking(true)?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut sentinel = ChildGuard(
        Command::new(std::env::current_exe()?)
            .arg("hold")
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut ready = String::new();
    BufReader::new(sentinel.0.stdout.take().context("missing canary stdout")?)
        .read_line(&mut ready)?;
    ensure!(ready.trim() == "ready", "signal canary did not start");
    let original = File::open(&forbidden_files[0])?;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes to a valid rlimit; it does not raise the launchd job's limits.
    ensure!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0,
        "read descriptor limit: {}",
        std::io::Error::last_os_error()
    );
    ensure!(
        limit.rlim_cur >= 64,
        "descriptor limit too low for the confinement fixture"
    );
    let canary_floor = (limit.rlim_cur - 1).min(400) as i32;
    // SAFETY: fcntl duplicates this live file. The result is checked before taking ownership.
    let raw_canary =
        unsafe { libc::fcntl(original.as_raw_fd(), libc::F_DUPFD_CLOEXEC, canary_floor) };
    ensure!(
        raw_canary >= 0,
        "dup canary: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: raw_canary is a newly duplicated, uniquely owned descriptor.
    let canary = unsafe { OwnedFd::from_raw_fd(raw_canary) };
    let network_fd = endpoint.as_raw_fd();
    let input = Input {
        mode: if options.directory.is_some() {
            "boot"
        } else {
            "access"
        }
        .into(),
        directory: options.directory.clone(),
        hardware_model,
        forbidden_files,
        signal_pid: sentinel.0.id().try_into()?,
        tcp_port: listener.local_addr()?.port(),
        network_fd,
        inherited_file_fd: canary.as_raw_fd(),
        residue_path: options.residue.clone(),
        disk_probe_path: disk.to_str().context("non-UTF8 path")?.to_owned(),
        seconds: options.seconds,
    };
    let mut command = Command::new(&options.executable);
    command
        .arg("worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    let inherited = options.inherited;
    // SAFETY: The post-fork closure only calls async-signal-safe fcntl and constructs IO errors.
    // Rust-created fixture descriptors are CLOEXEC; only the network and deliberate leak survive.
    unsafe {
        command.pre_exec(move || {
            for fd in [network_fd, if inherited { raw_canary } else { network_fd }] {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let started = Instant::now();
    let mut child = ChildGuard(command.spawn()?);
    let mut stdin = child.0.stdin.take().context("missing worker stdin")?;
    serde_json::to_writer(&mut stdin, &input)?;
    drop(stdin);
    drop(endpoint);
    let stdout = child.0.stdout.take().context("missing worker stdout")?;
    let stderr = child.0.stderr.take().context("missing worker stderr")?;
    let (sender, events_rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let errors = thread::spawn(move || {
        let mut text = String::new();
        let result = BufReader::new(stderr).read_to_string(&mut text);
        (text, result)
    });
    let mut events = Vec::new();
    let mut peer = Peer::new();
    let mut buffer = [0u8; 65536];
    let status = loop {
        for line in events_rx.try_iter() {
            let event: Value = serde_json::from_str(&line?)?;
            emit(event.clone())?;
            events.push(event);
        }
        loop {
            match receiver.recv(&mut buffer) {
                Ok(length) => peer.receive(&buffer[..length]),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        if started.elapsed() > Duration::from_secs(options.seconds + 65) {
            child.0.kill()?;
            events.push(json!({"event": "harness_timeout"}));
            break child.0.wait()?;
        }
        peer.tick();
        for packet in peer.outgoing.drain(..) {
            match receiver.send(&packet) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ConnectionReset
                    ) => {}
                Err(error) => return Err(error.into()),
            }
        }
        thread::sleep(Duration::from_millis(10));
    };
    reader
        .join()
        .map_err(|_| anyhow::anyhow!("event reader panicked"))?;
    for line in events_rx {
        events.push(serde_json::from_str(&line?)?);
    }
    let (stderr, read_result) = errors
        .join()
        .map_err(|_| anyhow::anyhow!("stderr reader panicked"))?;
    read_result?;
    let checks = Checks {
        sandbox: options.sandbox,
        boot: options.directory.is_some(),
        inherited: options.inherited,
        residue: options.residue.is_some(),
        residue_denied: options.residue_denied,
    };
    let problems = failures(status.code(), &events, &peer.counts, &checks);
    // SAFETY: Identity queries have no preconditions and do not change process credentials.
    let (uid, euid, parent_pid) = unsafe { (libc::getuid(), libc::geteuid(), libc::getppid()) };
    let result = json!({"executable": options.executable, "exit_code": status.code(),
        "supervisor": {"uid": uid, "euid": euid, "pid": std::process::id(), "parent_pid": parent_pid,
            "launchd_service": std::env::var("XPC_SERVICE_NAME").ok(), "descriptor_limit": limit.rlim_cur,
            "canary_descriptor": canary.as_raw_fd()},
        "elapsed_seconds": started.elapsed().as_secs_f64(), "events": events, "packets": peer.counts,
        "stderr": stderr, "checks": checks, "failures": problems, "passed": problems.is_empty()});
    if let Some(parent) = options
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let mut output = File::create(&options.output)?;
    serde_json::to_writer_pretty(&mut output, &result)?;
    writeln!(output)?;
    emit(
        json!({"result": options.output, "passed": problems.is_empty(), "failures": problems, "packets": peer.counts}),
    )?;
    ensure!(problems.is_empty(), "confinement probe failed");
    Ok(())
}
