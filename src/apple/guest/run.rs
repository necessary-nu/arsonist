use std::{
    net::{IpAddr, Ipv4Addr, TcpListener},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use nix::sys::signal::Signal;

use super::{
    Bootstrap, CacheStatus, Phase, Request,
    agent::{Agent, Event},
    cache::Cache,
    inputs::Inputs,
};

pub fn run(
    interface: &str,
    address: Option<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
    state: &Path,
) -> Result<()> {
    let uid = nix::unistd::getuid();
    ensure!(
        !uid.is_root() && uid == nix::unistd::geteuid(),
        "guest bootstrap requires an unprivileged user"
    );
    let signals =
        crate::signals::Signals::block(&[Signal::SIGTERM, Signal::SIGINT, Signal::SIGCHLD])?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut listener = None;
    let mut bootstrap = loop {
        ensure!(
            !matches!(
                signals.wait(Some(Duration::ZERO))?,
                Some(Signal::SIGINT | Signal::SIGTERM)
            ),
            "bootstrap stopped before connecting"
        );
        if listener.is_none() {
            let address = address
                .map(Ok)
                .unwrap_or_else(|| interface_address(&["getifaddr", interface]));
            let gateway = gateway
                .map(Ok)
                .unwrap_or_else(|| interface_address(&["getoption", interface, "router"]));
            if let (Ok(address), Ok(gateway)) = (address, gateway) {
                for ip in [address, gateway] {
                    ensure!(
                        !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
                        "invalid bootstrap address"
                    );
                }
                let socket = TcpListener::bind((address, crate::apple::link::CONTROL_PORT))
                    .context("binding the guest control listener")?;
                socket.set_nonblocking(true)?;
                listener = Some((socket, gateway));
            }
        }
        if let Some((listener, gateway)) = &listener {
            match listener.accept() {
                Ok((stream, peer)) if peer.ip() == IpAddr::V4(*gateway) => {
                    break Bootstrap::accept(stream, *gateway, state)?;
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error).context("accepting the guest control connection"),
            }
        }
        ensure!(
            Instant::now() < deadline,
            "guest control endpoint did not become available"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    drop(listener);
    let result = supervise(&mut bootstrap, &signals, deadline);
    if let Err(error) = &result {
        let message = format!("{error:#}").chars().take(500).collect();
        let _ = bootstrap.failed(message);
    }
    result
}

fn supervise(
    bootstrap: &mut Bootstrap,
    signals: &crate::signals::Signals,
    deadline: Instant,
) -> Result<()> {
    let mut agent: Option<Agent> = None;
    let mut pending = None;
    let mut cache = None;
    let mut signing = None;
    let executable = std::env::current_exe()?;
    loop {
        if let Some(Signal::SIGINT | Signal::SIGTERM) = signals.wait(Some(Duration::ZERO))? {
            agent
                .as_mut()
                .context("bootstrap stopped before agent launch")?
                .drain()?;
        }
        match bootstrap.poll()? {
            Some(Request::InspectCache(uuid)) => {
                let inspected = Cache::inspect(&uuid, &bootstrap.state)
                    .and_then(|cache| Ok((cache.usage()?, cache)));
                match inspected {
                    Ok((status, inspected)) => {
                        bootstrap.cache_status(status)?;
                        cache = Some(inspected);
                    }
                    Err(error) => {
                        bootstrap.cache_status(CacheStatus::Unusable {
                            message: format!("{error:#}").chars().take(500).collect(),
                        })?;
                        return Ok(());
                    }
                }
            }
            Some(Request::Configure(job)) => {
                let mut job = *job;
                ensure!(agent.is_none(), "agent was already launched");
                if job.signing {
                    let channel = super::signing::Signing::new(&bootstrap.state)?;
                    job.env.insert(
                        "SSH_AUTH_SOCK".into(),
                        channel
                            .path()
                            .to_str()
                            .context("non-UTF8 signing path")?
                            .into(),
                    );
                    signing = Some(channel);
                }
                if let Some(manifest) = job.cache.take() {
                    cache.as_ref().context("cache was not inspected")?.bind(
                        &manifest,
                        &bootstrap.state,
                        &executable,
                    )?;
                }
                if let Some(manifest) = job.inputs.take() {
                    pending = Some((job, Inputs::new(&bootstrap.state, manifest)?));
                } else {
                    agent = Some(Agent::start(job, &executable)?);
                }
            }
            Some(Request::InputChunk { offset, data }) => pending
                .as_mut()
                .context("input chunk without configuration")?
                .1
                .chunk(offset, &data)?,
            Some(Request::InputsDone) => {
                let (job, inputs) = pending
                    .take()
                    .context("input completion without configuration")?;
                inputs.install()?;
                agent = Some(Agent::start(job, &executable)?);
            }
            Some(Request::Drain) => agent.as_mut().context("drain without an agent")?.drain()?,
            Some(Request::SigningReply { channel, data }) => {
                signing
                    .as_mut()
                    .context("signing is not configured")?
                    .reply(channel, &data)?;
            }
            Some(Request::SigningClose(channel)) => {
                signing
                    .as_mut()
                    .context("signing is not configured")?
                    .close(channel)?;
            }
            None => {}
        }
        if agent.is_some()
            && let Some(signing) = &mut signing
        {
            signing.poll(bootstrap)?;
        }
        if let Some(agent) = agent.as_mut() {
            match agent.poll()? {
                Event::Ready => bootstrap.agent_ready()?,
                Event::Exited(status) => {
                    ensure!(
                        bootstrap.phase == Phase::Running,
                        "Buildkite agent exited before registration readiness: {status}"
                    );
                    if let Some(cache) = &cache {
                        cache.sync()?;
                    }
                    bootstrap.completed(status.success())?;
                    return Ok(());
                }
                Event::Pending => {}
            }
        }
        ensure!(
            bootstrap.phase == Phase::Running || Instant::now() < deadline,
            "guest startup timed out before agent readiness"
        );
    }
}

fn interface_address(args: &[&str]) -> Result<Ipv4Addr> {
    let interface = args[1];
    ensure!(
        !interface.is_empty()
            && interface.len() <= 16
            && interface.bytes().all(|b| b.is_ascii_alphanumeric()),
        "invalid guest interface"
    );
    let output = Command::new("/usr/sbin/ipconfig").args(args).output()?;
    if !output.status.success() {
        bail!("guest DHCP address is not available");
    }
    let address = std::str::from_utf8(&output.stdout)?.trim().parse()?;
    Ok(address)
}
