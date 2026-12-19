//! `arsonist macos-guest`, which the guest image's launch agent runs at
//! login: take the job from the host, run its one Buildkite agent, say when
//! it is done. The host powers the VM off after that.
//!
//! The guest listens and the host connects: macOS's local network privacy
//! would stop this launch agent connecting to the gateway.

use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, TcpListener, TcpStream},
    os::unix::{
        fs::{DirBuilderExt, symlink},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};

use super::protocol::{
    BRIDGE_PORT, CACHE_DATA, CACHE_VOLUME, CONTROL_PORT, Cache, Job, SPOTLIGHT_OPT_OUT,
    SSH_AGENT_PORT, STDIO_PORT, ToGuest, ToHost,
};
use crate::{
    cmd::Cmd,
    info,
    protocol::cache_subdir,
    sandbox::{
        io::{
            GuestEndpoint, copy_duplex_tcp, copy_duplex_unix_tcp, relay_child_stdio,
            serve_guest_endpoint, status_code,
        },
        volumes::GuestVolume,
    },
    warn,
};

/// Before the image's and the job's, which can change it.
const DEFAULT_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

// [spec:ars:req:crabapple.guest.protocol]
// [spec:ars:req:crabapple.guest.job+1]
pub fn run(interface: &str) -> Result<()> {
    let ipconfig = |args: &[&str]| {
        let out = Cmd::new("/usr/sbin/ipconfig").args(args).run().ok()?;
        out.stdout.trim().parse::<Ipv4Addr>().ok()
    };
    let (address, gateway) = within(Duration::from_secs(300), "DHCP lease", || {
        Some((
            ipconfig(&["getifaddr", interface])?,
            ipconfig(&["getoption", interface, "router"])?,
        ))
    })?;
    let listener = TcpListener::bind((address, CONTROL_PORT))
        .with_context(|| format!("listening on {address}:{CONTROL_PORT}"))?;
    let (control, from_host, job) = loop {
        let control = accept(&listener, gateway)?;
        let mut from_host = BufReader::new(control.try_clone()?);
        if let Some(job) = receive_or_snapshot(&mut from_host, Path::new("/"))? {
            break (control, from_host, job);
        }
        drop(from_host);
        drop(control);
        nix::unistd::sync();
    };
    drop(listener);
    if let Some(seed) = &job.entropy_seed {
        reseed_entropy(seed, Path::new("/dev/random"))?;
    }
    if let Some(cache) = &job.cache {
        mount_cache(cache)?;
    }
    if !job.volumes.is_empty() {
        mount_volumes(&job.volumes)?;
    }
    let mut agent = Command::new(&job.agent[0]);
    agent.args(&job.agent[1..]).env("PATH", DEFAULT_PATH);
    if let Some(info) = &job.info {
        let dir = std::env::temp_dir().join("arsonist");
        fs::create_dir_all(&dir)?;
        let path = dir.join("vm.json");
        fs::write(&path, serde_json::to_vec_pretty(info)?)?;
        agent.env("ARSONIST_VM_INFO", &path);
    }
    agent.envs(job.env.iter().map(|(k, v)| (k, v)));
    let to_host = Arc::new(Mutex::new(control));
    if job.ssh_agent {
        let socket = bridge_ssh_agent(address, gateway, to_host.clone())?;
        agent.env("SSH_AUTH_SOCK", socket);
    }
    if !job.bridges.is_empty() {
        start_bridges(address, gateway, &job.bridges, to_host.clone())?;
    }
    let stdio_listener = if job.stdio {
        agent
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Some(
            TcpListener::bind((address, STDIO_PORT))
                .with_context(|| format!("listening on {address}:{STDIO_PORT}"))?,
        )
    } else {
        None
    };
    let mut agent = agent
        .spawn()
        .with_context(|| format!("starting {}", job.agent[0]))?;
    say(&to_host, ToHost::Started)?;

    // The host may ask for a drain at any time; the agent finishes its job
    // and exits on SIGTERM.
    let pid = Pid::from_raw(agent.id() as i32);
    thread::spawn(move || {
        for line in from_host.lines() {
            match line.map(|l| serde_json::from_str(&l)) {
                Ok(Ok(ToGuest::Drain)) => {
                    info!("draining: the agent stops after its job");
                    let _ = kill(pid, Signal::SIGTERM);
                }
                Ok(_) => warn!("the host sent something unexpected"),
                Err(_) => break,
            }
        }
    });
    let status = if let Some(listener) = stdio_listener {
        let stdio = accept(&listener, gateway)?;
        drop(listener);
        let from_host_stdio = stdio.try_clone()?;
        relay_child_stdio(&mut agent, from_host_stdio, stdio)?
    } else {
        agent.wait()?
    };
    nix::unistd::sync();
    say(
        &to_host,
        ToHost::Exited {
            success: status.success(),
            code: Some(status_code(status)),
        },
    )?;
    info!("the agent exited {status}");
    Ok(())
}

/// Read either a warm-snapshot probe (`Ok(None)`) or a real job with its files
/// unpacked under `root` (`Ok(Some(job))`).
// [spec:ars:req:crabapple.snapshot]
pub(super) fn receive_or_snapshot(
    from_host: &mut impl BufRead,
    root: &Path,
) -> Result<Option<Job>> {
    let mut line = String::new();
    from_host.read_line(&mut line)?;
    match serde_json::from_str(&line).context("reading the job")? {
        ToGuest::Snapshot => Ok(None),
        ToGuest::Job(job) => {
            let job = *job;
            // The archive ends before its padding does; what follows is the host's.
            let mut files = from_host.take(job.files);
            if job.files > 0 {
                tar::Archive::new(&mut files)
                    .unpack(root)
                    .context("unpacking the job's files")?;
            }
            io::copy(&mut files, &mut io::sink())?;
            Ok(Some(job))
        }
        ToGuest::Drain => bail!("the host sent drain before the job"),
    }
}

/// The job, with its files unpacked under `root`.
#[cfg(test)]
pub(super) fn receive(from_host: &mut impl BufRead, root: &Path) -> Result<Job> {
    receive_or_snapshot(from_host, root)?.context("expected job, received snapshot probe")
}

fn say(to_host: &Mutex<TcpStream>, message: ToHost) -> Result<()> {
    let mut line = serde_json::to_vec(&message)?;
    line.push(b'\n');
    let mut to_host = to_host.lock().unwrap_or_else(|e| e.into_inner());
    to_host.write_all(&line).context("telling the host")
}

/// Mix host-provided randomness into `device` (`/dev/random`) so guests
/// restored from a shared snapshot diverge before the workload runs.
// [spec:ars:req:crabapple.snapshot]
fn reseed_entropy(seed_b64: &str, device: &Path) -> Result<()> {
    let bytes = STANDARD
        .decode(seed_b64.trim())
        .context("decoding host entropy seed")?;
    ensure!(!bytes.is_empty(), "empty host entropy seed");
    let mut rng = fs::OpenOptions::new()
        .write(true)
        .open(device)
        .with_context(|| format!("opening {}", device.display()))?;
    rng.write_all(&bytes)
        .with_context(|| format!("writing entropy seed to {}", device.display()))?;
    Ok(())
}

/// The next connection from the gateway, the only peer that is the host.
fn accept(listener: &TcpListener, gateway: Ipv4Addr) -> Result<TcpStream> {
    loop {
        let (stream, peer) = listener.accept()?;
        if peer.ip() == IpAddr::V4(gateway) {
            return Ok(stream);
        }
        warn!("ignoring a connection from {peer}");
    }
}

fn within<T>(limit: Duration, what: &str, mut attempt: impl FnMut() -> Option<T>) -> Result<T> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(found) = attempt() {
            return Ok(found);
        }
        if Instant::now() >= deadline {
            bail!("no {what} after {}s", limit.as_secs());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Point each cache path at its place on the cache volume, as Linux binds
/// them. Whatever the image had there is gone for this boot either way.
// [spec:ars:req:crabapple.isolation.cache]
// [spec:ars:sem:runtime.slots.cache]
fn mount_cache(cache: &Cache) -> Result<()> {
    let volume = Path::new("/Volumes").join(CACHE_VOLUME);
    let data = volume.join(CACHE_DATA);
    within(Duration::from_secs(60), "cache volume", || {
        data.is_dir().then_some(())
    })?;
    let _ = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(volume.join(SPOTLIGHT_OPT_OUT));
    let stat = nix::sys::statvfs::statvfs(&volume)?;
    let total = stat.blocks() as f64;
    let used = total - stat.blocks_available() as f64;
    if total > 0.0 && used / total >= cache.reset_usage {
        info!(
            "the cache is {:.0}% full; emptying it",
            used / total * 100.0
        );
        for entry in fs::read_dir(&data)? {
            let path = entry?.path();
            if path.is_dir() && !path.is_symlink() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
    }
    for path in &cache.paths {
        let target = data.join(cache_subdir(path));
        fs::create_dir_all(&target)?;
        let link = Path::new(path);
        match fs::symlink_metadata(link) {
            Ok(meta) if meta.is_dir() => fs::remove_dir_all(link)?,
            Ok(_) => fs::remove_file(link)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(link.parent().unwrap_or(Path::new("/")))?;
            }
            Err(e) => return Err(e).with_context(|| path.clone()),
        }
        symlink(&target, link).with_context(|| format!("linking {path} to the cache"))?;
    }
    Ok(())
}

// [spec:ars:req:sandbox.volumes+1]
fn mount_volumes(volumes: &[GuestVolume]) -> Result<()> {
    for vol in volumes {
        let volume = Path::new("/Volumes").join(&vol.label);
        let data = volume.join(CACHE_DATA);
        within(
            Duration::from_secs(60),
            &format!("volume {}", vol.label),
            || data.is_dir().then_some(()),
        )?;
        let _ = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(volume.join(SPOTLIGHT_OPT_OUT));
        let link = Path::new(&vol.guest_path);
        match fs::symlink_metadata(link) {
            Ok(meta) if meta.is_dir() => fs::remove_dir_all(link)?,
            Ok(_) => fs::remove_file(link)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(link.parent().unwrap_or(Path::new("/")))?;
            }
            Err(e) => return Err(e).with_context(|| vol.guest_path.clone()),
        }
        symlink(&data, link)
            .with_context(|| format!("linking {} to volume {}", vol.guest_path, vol.label))?;
    }
    Ok(())
}

/// Listen where the agent's jobs will look for an ssh agent, and have the
/// host connect for each client to carry it to the host's.
// [spec:ars:req:crabapple.isolation.signing]
// [spec:ars:req:runtime.guest.ssh-agent]
fn bridge_ssh_agent(
    address: Ipv4Addr,
    gateway: Ipv4Addr,
    to_host: Arc<Mutex<TcpStream>>,
) -> Result<PathBuf> {
    let from_host = TcpListener::bind((address, SSH_AGENT_PORT))
        .with_context(|| format!("listening on {address}:{SSH_AGENT_PORT}"))?;
    let dir = std::env::temp_dir().join("arsonist");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let socket = dir.join("ssh-agent.sock");
    let _ = fs::remove_file(&socket);
    let clients = UnixListener::bind(&socket)
        .with_context(|| format!("listening at {}", socket.display()))?;
    thread::spawn(move || {
        for client in clients.incoming() {
            let carried = client
                .map_err(anyhow::Error::from)
                .and_then(|client| {
                    say(&to_host, ToHost::SshAgent)?;
                    Ok((client, accept(&from_host, gateway)?))
                })
                .map(|(client, host)| thread::spawn(move || copy_duplex_unix_tcp(client, host)));
            if let Err(e) = carried {
                warn!("ssh agent: {e:#}");
            }
        }
    });
    Ok(socket)
}

// [spec:ars:req:sandbox.bridges+1]
fn start_bridges(
    address: Ipv4Addr,
    gateway: Ipv4Addr,
    bridges: &[GuestEndpoint],
    to_host: Arc<Mutex<TcpStream>>,
) -> Result<()> {
    let from_host = Arc::new(Mutex::new(
        TcpListener::bind((address, BRIDGE_PORT))
            .with_context(|| format!("listening on {address}:{BRIDGE_PORT}"))?,
    ));
    for (index, endpoint) in bridges.iter().enumerate() {
        let host_listener = from_host.clone();
        let control = to_host.clone();
        let host_listener_tcp = from_host.clone();
        let control_tcp = to_host.clone();
        serve_guest_endpoint(
            endpoint,
            move |client| {
                let conn = {
                    let listener = host_listener.lock().unwrap_or_else(|e| e.into_inner());
                    say(&control, ToHost::Bridge { index })
                        .and_then(|()| accept(&listener, gateway))
                };
                match conn {
                    Ok(host) => copy_duplex_unix_tcp(client, host),
                    Err(e) => warn!("bridge {index}: {e:#}"),
                }
            },
            move |client| {
                let conn = {
                    let listener = host_listener_tcp.lock().unwrap_or_else(|e| e.into_inner());
                    say(&control_tcp, ToHost::Bridge { index })
                        .and_then(|()| accept(&listener, gateway))
                };
                match conn {
                    Ok(host) => copy_duplex_tcp(client, host),
                    Err(e) => warn!("bridge {index}: {e:#}"),
                }
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:crabapple.snapshot/test]
    #[test]
    fn reseed_entropy_writes_bytes_and_rejects_bad_seeds() {
        let dir = nix::unistd::mkdtemp("/tmp/arsonist-entropy-XXXXXX").unwrap();
        let dev = dir.join("random");
        fs::write(&dev, b"").unwrap();
        let seed = super::super::protocol::fresh_entropy_seed().unwrap();
        reseed_entropy(&seed, &dev).unwrap();
        assert_eq!(fs::read(&dev).unwrap(), STANDARD.decode(&seed).unwrap());
        assert!(reseed_entropy("", &dev).is_err());
        assert!(reseed_entropy("!!!not-base64!!!", &dev).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
