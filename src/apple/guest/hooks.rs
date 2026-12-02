use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::UnixDatagram,
    },
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};

const SOCKET: &str = "ARSONIST_BOOTSTRAP_SOCKET";
const TOKEN: &str = "ARSONIST_BOOTSTRAP_TOKEN";

pub(super) struct Ready {
    directory: PathBuf,
    socket: UnixDatagram,
    token: String,
}

impl Ready {
    pub fn new(executable: &Path) -> Result<Self> {
        let directory = nix::unistd::mkdtemp("/tmp/arsonist-ready-XXXXXX")?;
        let result = (|| {
            let socket = UnixDatagram::bind(directory.join("ready.sock"))?;
            fs::set_permissions(
                directory.join("ready.sock"),
                fs::Permissions::from_mode(0o600),
            )?;
            socket.set_nonblocking(true)?;
            let mut entropy = [0u8; 16];
            // SAFETY: getentropy receives a live buffer below its 256-byte limit.
            ensure!(
                unsafe { libc::getentropy(entropy.as_mut_ptr().cast(), entropy.len()) } == 0,
                "generating readiness authority: {}",
                io::Error::last_os_error()
            );
            let token = entropy.iter().map(|b| format!("{b:02x}")).collect();
            let executable = executable
                .to_str()
                .context("non-UTF8 bootstrap executable")?
                .replace('\'', "'\\''");
            let mut hook = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(directory.join("agent-startup"))?;
            writeln!(hook, "#!/bin/sh\nexec '{executable}' macos-guest-ready")?;
            Ok(Self {
                directory: directory.clone(),
                socket,
                token,
            })
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&directory);
        }
        result
    }

    pub fn configure(&self, command: &mut Command) {
        command
            .args(["--additional-hooks-paths", self.directory.to_str().unwrap()])
            .env(SOCKET, self.directory.join("ready.sock"))
            .env(TOKEN, &self.token);
    }

    pub fn poll(&self) -> Result<bool> {
        let mut bytes = [0; 257];
        let count = match self.socket.recv(&mut bytes) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        ensure!(count <= 256, "readiness event exceeds limit");
        let event = std::str::from_utf8(&bytes[..count])?;
        let (token, agent) = event.split_once(' ').context("malformed readiness event")?;
        ensure!(
            token == self.token && single_agent(agent),
            "invalid readiness authority or worker count"
        );
        Ok(true)
    }
}

impl Drop for Ready {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

pub fn notify_ready() -> Result<()> {
    let uid = nix::unistd::getuid();
    ensure!(
        !uid.is_root() && uid == nix::unistd::geteuid(),
        "readiness hook requires an unprivileged user"
    );
    let agent = std::env::var("BUILDKITE_AGENT_IDS")
        .context("Buildkite 3.130+ agent identity is required")?;
    ensure!(
        single_agent(&agent),
        "bootstrap requires exactly one registered agent"
    );
    let token = std::env::var(TOKEN).context("missing readiness authority")?;
    ensure!(
        token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid readiness authority"
    );
    let socket = UnixDatagram::unbound()?;
    socket.connect(std::env::var_os(SOCKET).context("missing readiness socket")?)?;
    socket.send(format!("{token} {agent}").as_bytes())?;
    Ok(())
}

fn single_agent(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
