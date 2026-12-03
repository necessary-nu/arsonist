use std::{
    os::unix::net::UnixDatagram,
    path::PathBuf,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use crabapple::protocol::{Action, EventKind, State};

use crate::{
    config::{Config, Slot},
    images, info,
    slot::supervisor,
};

use super::{
    cache::{lease::Lease, store::Store},
    executor::Executor,
    image::{Generation, Prepared},
    link::Link,
    session::{Session, settings::Settings},
};
use ownership::Ownership;

mod ownership;

const STOP_TIMEOUT: Duration = Duration::from_secs(40);

pub struct AppleRuntime;

impl supervisor::Runtime for AppleRuntime {
    type Boot = Boot;

    // [spec:ars:req:crabapple.boundary]
    fn prepare(&mut self, config: &Config, slot: &Slot) -> Result<Option<Boot>> {
        Executor::check_admission()?;
        let apple = config
            .crabapple
            .as_ref()
            .context("missing Crabapple configuration")?;
        Ownership::reconcile(&config.state_dir, &slot.name, config.slot_uid(slot))?;
        let Some(version) =
            images::current_version(&images::image_dir(config, &config.pool(slot).image))?
        else {
            return Ok(None);
        };
        let generation = Generation::open(&version)?;
        let cached = if config.cache.paths.is_empty() {
            None
        } else {
            let mut store = Store::open(&config.state_dir, &slot.name)?;
            let policy = crate::slot::cache::Policy::new(config, slot, &generation.metadata.image);
            let cache = store.prepare(&policy)?;
            Some((store, cache))
        };
        let settings = Settings::new(
            config,
            slot,
            &generation.metadata,
            cached.as_ref().map(|(_, cache)| cache.volume_uuid.as_str()),
        )?;
        let (link, worker) =
            Link::with_network(config.network.subnet.slot(slot.index)?, &config.network)?;
        let mut ownership = Ownership::reserve(&config.state_dir, &slot.name)?;
        let mut prepared = Prepared::for_slot(config, slot, &generation)
            .context("boot preparation failed; retained ownership requires reconciliation")?;
        if let Err(error) = ownership.bind(&prepared.launch.boot_id, &prepared.launch.directory) {
            prepared.discard()?;
            ownership.release()?;
            return Err(error);
        }
        let cache = if let Some((store, cache)) = cached {
            let lease = Lease::acquire(
                &cache.directory,
                &prepared.launch.boot_id,
                &prepared.launch.directory,
                prepared.uid,
            )
            .context("cache handoff failed; retained boot ownership requires reconciliation")?;
            prepared.launch.cache = true;
            Some(Cached { store, lease })
        } else {
            None
        };
        let session = Session::new(prepared.launch.boot_id.clone(), settings.cache_inspection());
        let executable = prepared.executable.clone();
        Ok(Some(Boot {
            prepared: Some(prepared),
            ownership,
            cache,
            link: Some(link),
            worker: Some(worker),
            settings,
            session,
            executable,
            executor: None,
            attempted: false,
            stopped: false,
            reaped: false,
            stopping: false,
            disposed: false,
            startup_timeout: Duration::from_secs(apple.startup_timeout_secs),
            startup_deadline: None,
            stop_deadline: None,
        }))
    }
}

pub struct Boot {
    prepared: Option<Prepared>,
    ownership: Ownership,
    cache: Option<Cached>,
    link: Option<Link>,
    worker: Option<UnixDatagram>,
    settings: Settings,
    session: Session,
    executable: PathBuf,
    executor: Option<Executor>,
    attempted: bool,
    stopped: bool,
    reaped: bool,
    stopping: bool,
    disposed: bool,
    startup_timeout: Duration,
    startup_deadline: Option<Instant>,
    stop_deadline: Option<Instant>,
}

struct Cached {
    store: Store,
    lease: Lease,
}

impl Boot {
    fn revoke(&mut self) -> Result<()> {
        self.link.take();
        self.worker.take();
        self.session.revoke()
    }

    // [spec:ars:req:crabapple.isolation.signing]
    fn require_ownership(&mut self) -> Result<()> {
        if let Err(error) = self.ownership.verify() {
            self.revoke()?;
            return Err(error);
        }
        Ok(())
    }

    // [spec:ars:req:crabapple.isolation.signing]
    fn stop_vm(&mut self) -> Result<()> {
        self.stopping = true;
        self.revoke()?;
        if !self.stopped
            && self.stop_deadline.is_none()
            && let Some(executor) = &mut self.executor
        {
            executor.command(Action::Stop)?;
            self.stop_deadline = Some(Instant::now() + STOP_TIMEOUT);
        }
        Ok(())
    }

    fn poll_executor(&mut self) -> Result<()> {
        let executor = self
            .executor
            .as_mut()
            .context("Apple boot has no executor")?;
        let exited = executor.exited()?.is_some();
        for _ in 0..16 {
            let Some(event) = executor.poll()? else {
                break;
            };
            ensure!(
                event.kind == EventKind::VmState && event.state != State::Failed,
                "executor rejected boot operation: {}",
                event.message.as_deref().unwrap_or("no error detail")
            );
            if event.state == State::Stopped {
                self.stopped = true;
                return Ok(());
            }
        }
        ensure!(!exited, "executor exited without proving VM termination");
        Ok(())
    }
}

#[cfg(test)]
mod tests;

impl supervisor::Boot for Boot {
    fn start(&mut self) -> Result<()> {
        let result = self.start_boot();
        if result.is_err() {
            self.revoke()?;
        }
        result
    }

    fn poll(&mut self) -> Result<Option<bool>> {
        let result = self.poll_boot();
        if result.is_err() {
            self.revoke()?;
        }
        result
    }

    fn drain(&mut self) -> Result<()> {
        self.require_ownership()?;
        if !self.stopping {
            match self.session.drain() {
                Ok(true) => {}
                Ok(false) => self.stop_vm()?,
                Err(error) => {
                    self.revoke()?;
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn force(&mut self) -> Result<()> {
        self.stop_vm()
    }

    fn dispose(&mut self) -> Result<()> {
        self.revoke()?;
        self.dispose_boot()
    }

    fn poll_interval(&self) -> Option<Duration> {
        Some(Duration::from_millis(5))
    }
}

impl Boot {
    fn start_boot(&mut self) -> Result<()> {
        self.require_ownership()?;
        ensure!(
            !self.attempted && !self.disposed && !self.stopping,
            "Apple boot can only launch once"
        );
        let prepared = self
            .prepared
            .as_ref()
            .context("Apple boot has no prepared image")?;
        let worker = self
            .worker
            .take()
            .context("Apple boot has no network endpoint")?;
        // A failed spawn may have launched a child before configuration failed; retain ownership.
        self.attempted = true;
        self.startup_deadline = Some(Instant::now() + self.startup_timeout);
        self.executor = Some(Executor::spawn(
            &self.executable,
            &prepared.launch,
            worker,
            prepared.uid,
        )?);
        self.executor
            .as_mut()
            .expect("spawn succeeded")
            .command(Action::Start)?;
        info!("{}: starting macOS guest", prepared.launch.boot_id);
        Ok(())
    }

    fn poll_boot(&mut self) -> Result<Option<bool>> {
        ensure!(!self.disposed, "Apple boot is disposed");
        self.require_ownership()?;
        if !self.stopped {
            self.poll_executor()?;
        }
        if self.stopped {
            self.revoke()?;
            return Ok(Some(self.session.completed().unwrap_or(false)));
        }
        if !self.stopping {
            let link = self
                .link
                .as_mut()
                .context("boot communication grants have been revoked")?;
            link.poll()?;
            let was_ready = self.session.ready();
            self.session.poll(link, &self.settings)?;
            if self.session.ready() && !was_ready {
                info!(
                    "{}: guest agent ready",
                    self.prepared.as_ref().expect("live boot").launch.boot_id
                );
            }
            if let Some(reason) = self.session.cache_reset() {
                self.cache
                    .as_ref()
                    .context("cache reset without a cache lease")?
                    .store
                    .request_reset()?;
                info!("requesting cache replacement before the next boot: {reason}");
                self.stop_vm()?;
            } else if self.session.completed().is_some() {
                self.stop_vm()?;
            }
        }
        let now = Instant::now();
        ensure!(
            self.stopping
                || self.session.ready()
                || self.startup_deadline.is_some_and(|deadline| now < deadline),
            "macOS guest did not become ready before startup timeout"
        );
        ensure!(
            self.stop_deadline.is_none_or(|deadline| now < deadline),
            "macOS VM stop timed out"
        );
        Ok(None)
    }

    fn dispose_boot(&mut self) -> Result<()> {
        if self.disposed {
            return Ok(());
        }
        if self.attempted && !self.reaped {
            ensure!(
                self.executor.is_some(),
                "executor termination is uncertain; slot remains quarantined"
            );
            self.stop_vm()?;
            if !self.stopped {
                self.executor
                    .as_mut()
                    .expect("checked executor")
                    .wait_for(State::Stopped, STOP_TIMEOUT)?;
                self.stopped = true;
            }
            let status = self
                .executor
                .as_mut()
                .expect("checked executor")
                .finish(Duration::from_secs(10))?;
            ensure!(
                status.success(),
                "executor did not exit cleanly; slot remains quarantined"
            );
            self.reaped = true;
            self.executor.take();
        }
        if let Some(prepared) = &self.prepared {
            self.ownership
                .dispose(prepared, self.cache.as_ref().map(|cache| &cache.lease))?;
        }
        self.prepared.take();
        self.cache.take();
        self.ownership.release()?;
        self.disposed = true;
        Ok(())
    }
}
