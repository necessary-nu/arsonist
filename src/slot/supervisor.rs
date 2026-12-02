use std::{
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use nix::sys::signal::Signal;

use crate::{
    config::{Config, Slot},
    error, info,
    signals::Signals,
    warn,
};

use super::executable::Executable;

const WAIT_FOR_IMAGES: Duration = Duration::from_secs(30);
const DRAIN_RETRY: Duration = Duration::from_secs(10);
const BACKOFF_MIN: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(300);

pub trait Runtime {
    type Boot: Boot;

    /// None means the configured image is not ready. An error must leave no live boot behind.
    fn prepare(&mut self, config: &Config, slot: &Slot) -> Result<Option<Self::Boot>>;
}

pub trait Boot {
    fn start(&mut self) -> Result<()>;
    fn poll(&mut self) -> Result<Option<bool>>;
    fn drain(&mut self) -> Result<()>;
    fn force(&mut self) -> Result<()>;
    /// Terminate and dispose even after a failed start. Failure prevents the next boot.
    fn dispose(&mut self) -> Result<()>;
    /// None requires child exit to wake the supervisor through SIGCHLD.
    fn poll_interval(&self) -> Option<Duration> {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    Stopped,
    Replaced,
}

trait Control {
    fn load(&mut self) -> Result<Config>;
    fn replaced(&self) -> bool;
    fn wait(&mut self, timeout: Option<Duration>) -> Result<Option<Signal>>;
    fn now(&self) -> Instant;
}

struct Host<'a> {
    path: &'a Path,
    signals: Signals,
    executable: Executable,
}

impl Control for Host<'_> {
    fn load(&mut self) -> Result<Config> {
        Config::load(self.path)
    }
    fn replaced(&self) -> bool {
        self.executable.replaced()
    }
    fn wait(&mut self, timeout: Option<Duration>) -> Result<Option<Signal>> {
        self.signals.wait(timeout)
    }
    fn now(&self) -> Instant {
        Instant::now()
    }
}

pub fn run(config_path: &Path, slot: &str, runtime: &mut impl Runtime) -> Result<Exit> {
    let signals = Signals::block(&[
        Signal::SIGTERM,
        Signal::SIGINT,
        Signal::SIGCHLD,
        Signal::SIGUSR1,
    ])?;
    let executable = Executable::current()?;
    run_with(
        &mut Host {
            path: config_path,
            signals,
            executable,
        },
        slot,
        runtime,
    )
}

// [spec:ars:sem:runtime.slots.reload]
// [spec:ars:sem:runtime.slots.retry]
// [spec:ars:req:runtime.slots.stop]
// [spec:ars:req:crabapple.host.service]
fn run_with(control: &mut impl Control, name: &str, runtime: &mut impl Runtime) -> Result<Exit> {
    let mut config = control.load()?;
    let backend = config.backend;
    let mut stopping = false;
    let mut backoff = BACKOFF_MIN;
    let mut waiting = false;
    loop {
        take_stop(control, &mut stopping)?;
        if stopping {
            info!("{name}: stopped");
            return Ok(Exit::Stopped);
        }
        if control.replaced() {
            info!("{name}: arsonist was upgraded; restarting into the new one");
            return Ok(Exit::Replaced);
        }
        match control.load().and_then(|next| {
            ensure!(
                next.backend == backend,
                "backend cannot change in a running supervisor"
            );
            Ok(next)
        }) {
            Ok(next) => config = next,
            Err(error) => error!("{name}: {error:#}; keeping the last valid configuration"),
        }
        let Some(slot) = config.slots.iter().find(|slot| slot.name == name) else {
            if !waiting {
                info!("{name}: no longer configured; waiting for service reconciliation");
            }
            waiting = true;
            sleep(control, WAIT_FOR_IMAGES, &mut stopping)?;
            continue;
        };
        let mut boot = match runtime.prepare(&config, slot) {
            Ok(Some(boot)) => boot,
            Ok(None) => {
                if !waiting {
                    info!("{name}: waiting for its prepared image");
                }
                waiting = true;
                sleep(control, WAIT_FOR_IMAGES, &mut stopping)?;
                continue;
            }
            Err(error) => {
                error!("{name}: preparation failed: {error:#}");
                retry(control, &mut backoff, &mut stopping, name)?;
                continue;
            }
        };
        waiting = false;
        // A stop can arrive while image preparation is blocking.
        let result = (|| {
            take_stop(control, &mut stopping)?;
            if stopping {
                return Ok(None);
            }
            if let Err(error) = boot.start() {
                error!("{name}: launch failed: {error:#}");
                return Ok(Some(false));
            }
            supervise(control, &mut boot, &mut stopping, name).map(Some)
        })();
        boot.dispose()
            .context("disposing the previous boot; slot cannot be reused")?;
        match result? {
            Some(true) => backoff = BACKOFF_MIN,
            Some(false) => retry(control, &mut backoff, &mut stopping, name)?,
            None => {}
        }
    }
}

fn supervise(
    control: &mut impl Control,
    boot: &mut impl Boot,
    stopping: &mut bool,
    name: &str,
) -> Result<bool> {
    let mut next_drain = None;
    let mut forced = false;
    loop {
        if *stopping && !forced && next_drain.is_none_or(|next| control.now() >= next) {
            boot.drain()?;
            next_drain = Some(control.now() + DRAIN_RETRY);
        }
        if let Some(success) = boot.poll()? {
            return Ok(success);
        }
        let retry = next_drain.map(|next: Instant| next.saturating_duration_since(control.now()));
        let timeout = match (boot.poll_interval(), retry) {
            (Some(poll), Some(retry)) => Some(poll.min(retry)),
            (poll, retry) => poll.or(retry),
        };
        match control.wait(timeout)? {
            Some(Signal::SIGTERM | Signal::SIGINT | Signal::SIGUSR1) if !*stopping => {
                info!("{name}: stopping once the running job finishes");
                *stopping = true;
            }
            // Reconciliation retries SIGUSR1; only repeated interactive stop signals force a boot.
            Some(Signal::SIGTERM | Signal::SIGINT) => {
                warn!("{name}: second stop signal, terminating the VM");
                boot.force()?;
                forced = true;
                next_drain = None;
            }
            _ => {}
        }
    }
}

fn take_stop(control: &mut impl Control, stopping: &mut bool) -> Result<()> {
    while let Some(signal) = control.wait(Some(Duration::ZERO))? {
        if matches!(signal, Signal::SIGTERM | Signal::SIGINT | Signal::SIGUSR1) {
            *stopping = true;
        }
    }
    Ok(())
}

fn retry(
    control: &mut impl Control,
    backoff: &mut Duration,
    stopping: &mut bool,
    name: &str,
) -> Result<()> {
    if !*stopping {
        error!("{name}: trying again in {}s", backoff.as_secs());
        sleep(control, *backoff, stopping)?;
        *backoff = (*backoff * 2).min(BACKOFF_MAX);
    }
    Ok(())
}

fn sleep(control: &mut impl Control, duration: Duration, stopping: &mut bool) -> Result<()> {
    let deadline = control.now() + duration;
    while !*stopping {
        let left = deadline.saturating_duration_since(control.now());
        if left.is_zero() {
            break;
        }
        if let Some(Signal::SIGTERM | Signal::SIGINT | Signal::SIGUSR1) =
            control.wait(Some(left))?
        {
            *stopping = true;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
