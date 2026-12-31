//! Following a service that a balanced name lists: from its ready check,
//! which goes on for as long as it runs, to the state the mesh reads. See
//! [`crate::stack::live`].

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::stack::live::{MemberState, clear, write};
use crate::stack::members::MemberName;
use crate::stack::{Ready, ReadyCheck, Stack, UnitKind};
use crate::{info, warn};

/// Failed checks in a row that make a member no longer live.
// [spec:ars:def:network.balanced.live-member]
const FAILURES: u32 = 3;
/// How long after a ready command's attempt should have ended its report
/// may take. Init that reports nothing for that long counts as a failure.
const REPORT_GRACE: Duration = Duration::from_secs(1);

/// Whether a balanced name of a network that `unit` joins lists it. A job
/// never is: it is done, not live, once it succeeds.
// [spec:ars:req:network.balanced.live]
pub(super) fn listed(config: &Config, stack: &Stack, unit: &str) -> bool {
    let Some(mesh) = &config.mesh else {
        return false;
    };
    if !matches!(stack.unit(unit), Some((UnitKind::Service, _))) {
        return false;
    }
    stack.memberships().filter(|j| j.unit == unit).any(|j| {
        let member = MemberName {
            member: j.member().to_string(),
            host: mesh.name.clone(),
        };
        let network = config.networks.get(j.network);
        network.is_some_and(|network| network.balances(&member))
    })
}

/// One followed service, from its boot to its VM's exit.
#[derive(Debug)]
pub(super) struct Following {
    name: String,
    path: PathBuf,
    written: Option<MemberState>,
    /// The last write failed, and was logged.
    failed: bool,
    ready: bool,
    stopping: bool,
    failures: u32,
    /// How long init may go without a report, for a ready command.
    silence: Option<Duration>,
    heard: Instant,
}

impl Following {
    pub(super) fn new(
        name: String,
        path: PathBuf,
        ready: Option<&Ready>,
        now: Instant,
    ) -> Following {
        let silence = ready.and_then(|ready| match ready.check() {
            ReadyCheck::Command(_) => {
                let secs = ready.interval_secs.max(1) + ready.attempt_secs();
                Some(Duration::from_secs(secs) + REPORT_GRACE)
            }
            ReadyCheck::Tcp(_) => None,
        });
        let mut following = Following {
            name,
            path,
            written: None,
            failed: false,
            ready: false,
            stopping: false,
            failures: 0,
            silence,
            heard: now,
        };
        following.write();
        following
    }

    fn state(&self) -> MemberState {
        match self {
            Following { stopping: true, .. } => MemberState::Stopping,
            Following { ready: false, .. } => MemberState::Starting,
            Following { failures, .. } if *failures >= FAILURES => MemberState::Failing,
            _ => MemberState::Live,
        }
    }

    /// Leaves the state for the mesh if it changed. One that cannot be
    /// written is tried again on the next tick.
    // [spec:ars:req:network.balanced.live]
    fn write(&mut self) {
        let state = self.state();
        if self.written == Some(state) {
            return;
        }
        match write(state, &self.path) {
            Ok(()) => {
                self.written = Some(state);
                self.failed = false;
            }
            Err(e) if !self.failed => {
                self.failed = true;
                warn!("{}: {e:#}; the mesh does not see it {state}", self.name);
            }
            Err(_) => {}
        }
    }

    pub(super) fn became_ready(&mut self, now: Instant) {
        self.ready = true;
        self.failures = 0;
        self.heard = now;
        self.write();
    }

    // [spec:ars:def:network.balanced.live-member]
    pub(super) fn checked(&mut self, passed: bool, now: Instant) {
        self.heard = now;
        if !self.ready {
            return;
        }
        let was_live = self.failures < FAILURES;
        self.failures = if passed {
            0
        } else {
            self.failures.saturating_add(1)
        };
        if self.stopping {
            return;
        }
        match (was_live, self.failures < FAILURES) {
            (true, false) => warn!(
                "{}: its ready check failed {FAILURES} times in a row; it gets no new connections by a balanced name until it passes",
                self.name
            ),
            (false, true) => info!("{}: its ready check passes again", self.name),
            _ => {}
        }
        self.write();
    }

    /// Counts a report that is overdue as a failed attempt.
    pub(super) fn tick(&mut self, now: Instant) {
        if let Some(silence) = self.silence
            && self.ready
            && now.saturating_duration_since(self.heard) >= silence
        {
            self.checked(false, now);
        }
        self.write();
    }

    /// The service is asked to stop. Returns whether it was one that the
    /// mesh may still be sending connections to.
    // [spec:ars:req:network.balanced.live]
    pub(super) fn stop(&mut self) -> bool {
        let known = matches!(self.state(), MemberState::Live | MemberState::Failing);
        self.stopping = true;
        self.write();
        known
    }

    pub(super) fn gone(self) {
        if let Err(e) = clear(&self.path) {
            warn!("{}: {e:#}", self.name);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use anyhow::{Result, ensure};

    use super::*;
    use crate::stack::testing::{DIGEST, network_host, temp_dir};

    // [spec:ars:req:network.balanced.live/test]
    #[test]
    fn only_listed_services_are_followed() -> Result<()> {
        struct Listed {
            followed: Vec<&'static str>,
        }
        fn find() -> Listed {
            let find = || -> Result<Listed> {
                let config = network_host(
                    "[networks.fdb.names]\nstore = [\"store.arson-1\", \"far.arson-2\", \"task.arson-1\"]\none = \"single.arson-1\"\n\
                 [networks.spare.names]\nstore = [\"plain.arson-3\"]\n",
                );
                let unit = |table: &str, unit: &str, network: &str| {
                    format!("[{table}.{unit}]\nimage = \"x@{DIGEST}\"\n{network}")
                };
                let text = [
                    "name = \"s\"\n".to_string(),
                    unit("services", "db", "networks.fdb = { name = \"store\" }\n"),
                    unit("services", "single", "networks.fdb = {}\n"),
                    unit("services", "far", "networks.fdb = {}\n"),
                    unit("services", "store", "networks.spare = {}\n"),
                    unit("services", "plain", "networks.spare = {}\n"),
                    unit("services", "none", ""),
                    unit("jobs", "task", "networks.fdb = {}\n"),
                ]
                .concat();
                let stack = Stack::parse(&text, Path::new("/srv/stack.toml"))?;
                let names = [
                    "db", "single", "far", "store", "plain", "none", "task", "gone",
                ];
                Ok(Listed {
                    followed: names
                        .into_iter()
                        .filter(|unit| listed(&config, &stack, unit))
                        .collect(),
                })
            };
            find().expect("the set-up")
        }
        fn check(Listed { followed }: Listed) -> Result<()> {
            ensure!(followed == ["db"], "{followed:?}");
            Ok(())
        }
        check(find())
    }

    // [spec:ars:req:network.balanced.live/test]
    // [spec:ars:def:network.balanced.live-member/test]
    #[test]
    fn three_failures_in_a_row_stop_being_live() -> Result<()> {
        struct Run {
            states: Vec<(&'static str, String)>,
            known_when_stopped: bool,
            second_stop: bool,
            left_behind: bool,
        }
        fn run() -> Run {
            let run = || -> Result<Run> {
                let dir = temp_dir("following");
                let path = dir.join("live");
                let t0 = Instant::now();
                let secs = |n| t0 + Duration::from_secs(n);
                // 2 s between attempts of 10 s at most, and 1 s of grace.
                let ready = Ready {
                    tcp: None,
                    command: Some(vec!["true".into()]),
                    interval_secs: 2,
                    timeout_secs: 300,
                    attempt_secs: None,
                };
                let mut unit = Following::new("s:db".into(), path.clone(), Some(&ready), t0);
                let mut states = vec![];
                let mut note = |what| {
                    let state = std::fs::read_to_string(&path).unwrap_or_default();
                    states.push((what, state.trim_end().to_string()));
                };
                note("booted");
                (0..4).for_each(|n| unit.checked(false, secs(n)));
                note("failing before it is ready");
                unit.became_ready(secs(5));
                note("ready");
                unit.checked(false, secs(7));
                unit.checked(false, secs(9));
                unit.checked(true, secs(11));
                unit.checked(false, secs(13));
                unit.checked(false, secs(15));
                note("two failures, twice");
                unit.checked(false, secs(17));
                note("three failures");
                unit.checked(true, secs(19));
                note("one pass");
                unit.tick(secs(31));
                unit.tick(secs(32));
                unit.tick(secs(45));
                note("two reports overdue");
                unit.tick(secs(58));
                note("three reports overdue");
                unit.checked(true, secs(59));
                let known_when_stopped = unit.stop();
                note("asked to stop");
                unit.checked(true, secs(60));
                note("still passing");
                let second_stop = unit.stop();
                unit.gone();
                Ok(Run {
                    states,
                    known_when_stopped,
                    second_stop,
                    left_behind: path.exists(),
                })
            };
            run().expect("the set-up")
        }
        fn check(
            Run {
                states,
                known_when_stopped,
                second_stop,
                left_behind,
            }: Run,
        ) -> Result<()> {
            let expected = [
                ("booted", "starting"),
                ("failing before it is ready", "starting"),
                ("ready", "live"),
                ("two failures, twice", "live"),
                ("three failures", "failing"),
                ("one pass", "live"),
                ("two reports overdue", "live"),
                ("three reports overdue", "failing"),
                ("asked to stop", "stopping"),
                ("still passing", "stopping"),
            ];
            let expected = expected.map(|(what, state)| (what, state.to_string()));
            ensure!(states == expected, "{states:#?}");
            ensure!(known_when_stopped, "the mesh had it as live");
            ensure!(!second_stop, "withdrawn already");
            ensure!(!left_behind);
            Ok(())
        }
        check(run())
    }
}
