use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use nix::sys::signal::Signal;

use super::{
    Bootstrap, Phase, Request,
    agent::{Agent, Event},
};

pub fn run(interface: &str, gateway: Option<Ipv4Addr>, state: &Path) -> Result<()> {
    let uid = nix::unistd::getuid();
    ensure!(
        !uid.is_root() && uid == nix::unistd::geteuid(),
        "guest bootstrap requires an unprivileged user"
    );
    let signals =
        crate::signals::Signals::block(&[Signal::SIGTERM, Signal::SIGINT, Signal::SIGCHLD])?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut bootstrap = loop {
        ensure!(
            !matches!(
                signals.wait(Some(Duration::ZERO))?,
                Some(Signal::SIGINT | Signal::SIGTERM)
            ),
            "bootstrap stopped before connecting"
        );
        let address = gateway.map(Ok).unwrap_or_else(|| router(interface));
        if let Ok(address) = address
            && let Ok(client) = Bootstrap::connect(SocketAddrV4::new(address, 27222), state)
        {
            break client;
        }
        ensure!(
            Instant::now() < deadline,
            "guest control endpoint did not become available"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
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
    let executable = std::env::current_exe()?;
    loop {
        if let Some(Signal::SIGINT | Signal::SIGTERM) = signals.wait(Some(Duration::ZERO))? {
            agent
                .as_mut()
                .context("bootstrap stopped before agent launch")?
                .drain()?;
        }
        match bootstrap.poll()? {
            Some(Request::Configure(job)) => {
                ensure!(agent.is_none(), "agent was already launched");
                agent = Some(Agent::start(job, &executable)?);
            }
            Some(Request::Drain) => agent.as_mut().context("drain without an agent")?.drain()?,
            None => {}
        }
        if let Some(agent) = agent.as_mut() {
            match agent.poll()? {
                Event::Ready => bootstrap.agent_ready()?,
                Event::Exited(status) => {
                    ensure!(
                        bootstrap.phase == Phase::Running,
                        "Buildkite agent exited before registration readiness: {status}"
                    );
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

fn router(interface: &str) -> Result<Ipv4Addr> {
    ensure!(
        !interface.is_empty()
            && interface.len() <= 16
            && interface.bytes().all(|b| b.is_ascii_alphanumeric()),
        "invalid guest interface"
    );
    let output = Command::new("/usr/sbin/ipconfig")
        .args(["getoption", interface, "router"])
        .output()?;
    if !output.status.success() {
        bail!("guest DHCP router is not available");
    }
    let address = std::str::from_utf8(&output.stdout)?.trim().parse()?;
    Ok(address)
}
