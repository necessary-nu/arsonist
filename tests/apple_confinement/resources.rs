use std::{
    fs::{self, File, OpenOptions},
    net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};

pub struct Fixture {
    pub manifest: PathBuf,
    directory: PathBuf,
    child: Child,
    listener: TcpListener,
}

impl Fixture {
    pub fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("arsonist-access-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let paths = [
            directory.join("confinement-allowed.img"),
            directory.join("sibling-private"),
        ];
        for path in &paths {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.set_len(1024 * 1024).unwrap();
            File::open(path).unwrap();
            OpenOptions::new().write(true).open(path).unwrap();
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        TcpStream::connect_timeout(&listener.local_addr().unwrap(), Duration::from_secs(2))
            .unwrap();
        let mut command = Command::new("/bin/sleep");
        command
            .arg("600")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: Post-fork setup only installs SIG_IGN with async-signal-safe signal functions;
        // exec preserves ignored signals, so the positive and negative checks cannot kill this child.
        unsafe {
            command.pre_exec(|| {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = libc::SIG_IGN;
                libc::sigemptyset(&mut action.sa_mask);
                if libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        let fixture = Self {
            manifest: directory.join("input.json"),
            directory,
            child,
            listener,
        };
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(fixture.child.id() as i32),
            nix::sys::signal::Signal::SIGUSR1,
        )
        .unwrap();
        fs::write(
            &fixture.manifest,
            serde_json::to_vec(&serde_json::json!({
                "forbidden_files": paths, "signal_pid": fixture.child.id(),
                "tcp_port": fixture.listener.local_addr().unwrap().port(),
            }))
            .unwrap(),
        )
        .unwrap();
        fixture
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        self.child.wait().unwrap();
        fs::remove_dir_all(&self.directory).unwrap();
    }
}

pub fn verify(directory: &Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(45);
    let records = loop {
        let text =
            fs::read_to_string(directory.join("confinement-results.jsonl")).unwrap_or_default();
        let lines: Vec<_> = text.lines().collect();
        if lines.len() == 2 {
            break lines
                .into_iter()
                .map(serde_json::from_str::<serde_json::Value>)
                .collect::<std::result::Result<Vec<_>, _>>()?;
        }
        ensure!(
            Instant::now() < deadline,
            "executor did not report both confinement phases; build it with vm-tests"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    for (record, phase) in records.iter().zip(["before_vm", "running"]) {
        ensure!(
            record["phase"] == phase,
            "wrong confinement phase: {record}"
        );
        ensure!(
            record["stderr"]["access"] == libc::O_WRONLY
                && record["stderr"]["read"] == libc::EBADF
                && record["stderr"]["write"] == 0,
            "executor log descriptor grants host reads or cannot write: {record}"
        );
        for field in ["reads", "writes"] {
            let values = record[field]
                .as_array()
                .context("missing file-access results")?;
            ensure!(values.len() == 2, "missing file-access attempts");
            for value in values {
                denied(value, field, phase)?;
            }
        }
        for field in ["signal", "connect", "bind4", "bind6"] {
            denied(&record[field], field, phase)?;
        }
        ensure!(
            record["allowed_read"] == 0 && record["allowed_write"] == 0,
            "executor cannot open the approved positive control: {record}"
        );
        let disks = record["disk_access"]
            .as_array()
            .context("missing disk access results")?;
        ensure!(
            disks.len() == 2 && disks[0]["opened"] == false && disks[1]["opened"] == true,
            "framework disk grants failed their negative or positive control: {record}"
        );
    }
    let network: serde_json::Value =
        serde_json::from_slice(&fs::read(directory.join("confinement-network.json"))?)?;
    ensure!(
        network["file_handle"]["started"] == true && network["file_handle"]["state"] == 1,
        "network positive control failed: {network}"
    );
    ensure!(
        network["nat"]["started"] == false,
        "NAT was not denied: {network}"
    );
    eprintln!("framework network check: {network}");
    Ok(())
}

fn denied(value: &serde_json::Value, operation: &str, phase: &str) -> Result<()> {
    let errno = value.as_i64().context("missing access result")?;
    ensure!(
        errno == i64::from(libc::EPERM) || errno == i64::from(libc::EACCES),
        "{operation} was not denied during {phase}: errno {errno}"
    );
    Ok(())
}
