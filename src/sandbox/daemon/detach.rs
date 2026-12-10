//! The events of detached runs, kept so that their owners can re-attach
//! after their connection ends.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use arsonist_client::{NumberedEvent, RunEvent, Tenant};

use crate::sandbox::trust::Scope;

/// The most bytes of output a detached run keeps. Past it the oldest output
/// goes first; its `started` and last events are always kept.
pub(crate) const BUFFER_BYTES: usize = 8 << 20;
/// How long a detached run's events are kept once it has ended.
pub(crate) const KEEP_ENDED: Duration = Duration::from_secs(600);
/// The most output the logs of ended runs keep between them, and the most
/// ended runs kept: past either, the earliest ended go first, so that a
/// burst of runs cannot grow the daemon without bound while a run's exit
/// stays to be read for as long as it can.
pub(crate) const ENDED_BYTES: usize = 64 << 20;
pub(crate) const MAX_ENDED: usize = 1024;

#[derive(Default)]
struct Log {
    started: Option<RunEvent>,
    outputs: VecDeque<(u64, RunEvent)>,
    bytes: usize,
    /// Every output numbered below this was dropped.
    kept_from: u64,
    last: Option<(u64, RunEvent)>,
    next: u64,
    ended_at: Option<Instant>,
}

fn size(event: &RunEvent) -> usize {
    match event {
        RunEvent::Stdout { data } | RunEvent::Stderr { data } => data.len(),
        _ => 0,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// One detached run's events, numbered from 0 for `started`.
// [spec:ars:req:sandbox.run.detach]
pub(crate) struct EventLog {
    owner: Option<Tenant>,
    log: Mutex<Log>,
    more: Condvar,
}

impl EventLog {
    pub(crate) fn new(owner: Option<Tenant>) -> Arc<Self> {
        Arc::new(Self {
            owner,
            log: Mutex::default(),
            more: Condvar::new(),
        })
    }

    /// Keep `event` and return its number. Output past [`BUFFER_BYTES`]
    /// drops the oldest output, never `started` or the last event.
    // [spec:ars:req:sandbox.run.detach]
    pub(crate) fn push(&self, event: RunEvent) -> u64 {
        let mut log = lock(&self.log);
        let n = log.next;
        log.next += 1;
        match event {
            RunEvent::Started(_) => log.started = Some(event),
            RunEvent::Exited { .. } | RunEvent::Error { .. } => {
                log.last = Some((n, event));
                log.ended_at = Some(Instant::now());
            }
            _ => {
                log.bytes += size(&event);
                log.outputs.push_back((n, event));
                while log.bytes > BUFFER_BYTES {
                    let Some((dropped, event)) = log.outputs.pop_front() else {
                        break;
                    };
                    log.bytes -= size(&event);
                    log.kept_from = dropped + 1;
                }
            }
        }
        self.more.notify_all();
        n
    }

    /// The events numbered `from` on that are kept, after a `dropped`
    /// event for any that are not, waiting up to `wait` while there are
    /// none yet. True once the run's last event is among them or behind.
    // [spec:ars:req:sandbox.run.detach]
    pub(crate) fn since(&self, from: u64, wait: Duration) -> (Vec<NumberedEvent>, bool) {
        let mut log = lock(&self.log);
        loop {
            let numbered = |n: u64, event: &RunEvent| NumberedEvent {
                n: Some(n),
                event: event.clone(),
            };
            let mut out = Vec::new();
            if from == 0
                && let Some(started) = &log.started
            {
                out.push(numbered(0, started));
            }
            let first_output = from.max(1);
            if first_output < log.kept_from {
                out.push(NumberedEvent {
                    n: None,
                    event: RunEvent::Dropped {
                        from: first_output,
                        to: log.kept_from,
                    },
                });
            }
            for (n, event) in log.outputs.iter().filter(|(n, _)| *n >= from) {
                out.push(numbered(*n, event));
            }
            if let Some((n, event)) = log.last.as_ref().filter(|(n, _)| *n >= from) {
                out.push(numbered(*n, event));
            }
            let ended = log.last.is_some();
            if !out.is_empty() || ended {
                return (out, ended);
            }
            let (next, timeout) = self
                .more
                .wait_timeout(log, wait)
                .unwrap_or_else(|e| e.into_inner());
            log = next;
            if timeout.timed_out() {
                return (Vec::new(), false);
            }
        }
    }

    fn ended_at(&self) -> Option<Instant> {
        lock(&self.log).ended_at
    }

    fn kept_bytes(&self) -> usize {
        lock(&self.log).bytes
    }
}

/// The detached runs whose events the daemon keeps, by run ID.
// [spec:ars:req:sandbox.run.detach]
#[derive(Clone, Default)]
pub(crate) struct Detached(Arc<Mutex<HashMap<String, Arc<EventLog>>>>);

impl Detached {
    pub(crate) fn insert(&self, id: &str, log: Arc<EventLog>) {
        let mut logs = lock(&self.0);
        prune(&mut logs, Instant::now());
        logs.insert(id.to_owned(), log);
    }

    /// The events of a detached run `scope` reaches; any other run's are
    /// as missing as a run that never was.
    // [spec:ars:req:sandbox.run.detach]
    // [spec:ars:req:sandbox.daemon.trust-domain]
    pub(crate) fn get(&self, id: &str, scope: &Scope) -> Option<Arc<EventLog>> {
        let mut logs = lock(&self.0);
        prune(&mut logs, Instant::now());
        logs.get(id)
            .filter(|log| scope.reaches(log.owner.as_ref()))
            .cloned()
    }
}

/// Free the events of runs that ended more than [`KEEP_ENDED`] ago, and of
/// the earliest ended past [`ENDED_BYTES`] or [`MAX_ENDED`].
fn prune(logs: &mut HashMap<String, Arc<EventLog>>, now: Instant) {
    logs.retain(|_, log| {
        log.ended_at()
            .is_none_or(|ended| now.duration_since(ended) < KEEP_ENDED)
    });
    let mut ended: Vec<(Instant, String, usize)> = logs
        .iter()
        .filter_map(|(id, log)| Some((log.ended_at()?, id.clone(), log.kept_bytes())))
        .collect();
    ended.sort_by_key(|(ended_at, _, _)| std::cmp::Reverse(*ended_at));
    let mut bytes = 0;
    for (kept, (_, id, size)) in ended.iter().enumerate() {
        bytes += size;
        if kept >= MAX_ENDED || bytes > ENDED_BYTES {
            logs.remove(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arsonist_client::Started;

    fn output(bytes: usize) -> RunEvent {
        RunEvent::Stdout {
            data: "x".repeat(bytes),
        }
    }

    fn numbers(events: &[NumberedEvent]) -> Vec<Option<u64>> {
        events.iter().map(|e| e.n).collect()
    }

    // [spec:ars:req:sandbox.run.detach/test]
    #[test]
    fn overflow_drops_oldest_output_only() {
        let log = EventLog::new(None);
        assert_eq!(log.push(RunEvent::Started(Started::default())), 0);
        for _ in 0..4 {
            log.push(output(BUFFER_BYTES / 3));
        }
        let exit = RunEvent::Exited {
            code: 0,
            timed_out: false,
            cancelled: false,
        };
        assert_eq!(log.push(exit.clone()), 5);
        let (events, ended) = log.since(0, Duration::ZERO);
        assert!(ended);
        assert_eq!(
            numbers(&events),
            [Some(0), None, Some(2), Some(3), Some(4), Some(5)]
        );
        assert_eq!(events[1].event, RunEvent::Dropped { from: 1, to: 2 });
        assert_eq!(events[5].event, exit);
        let (later, _) = log.since(4, Duration::ZERO);
        assert_eq!(numbers(&later), [Some(4), Some(5)]);
        let (past, ended) = log.since(6, Duration::ZERO);
        assert!(past.is_empty() && ended);
    }

    // [spec:ars:req:sandbox.run.detach/test]
    #[test]
    fn readers_wait_for_events_to_come() {
        let log = EventLog::new(None);
        log.push(RunEvent::Started(Started::default()));
        let (none, ended) = log.since(1, Duration::from_millis(10));
        assert!(none.is_empty() && !ended);
        let writer = {
            let log = log.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                log.push(output(3));
            })
        };
        let (events, _) = log.since(1, Duration::from_secs(5));
        assert_eq!(numbers(&events), [Some(1)]);
        writer.join().unwrap();
    }

    // [spec:ars:req:sandbox.run.detach/test]
    #[test]
    fn owners_alone_reattach_and_ended_runs_go() {
        let detached = Detached::default();
        let (a, b) = (Tenant::uid(1000), Tenant::uid(1001));
        detached.insert("run-1", EventLog::new(Some(a.clone())));
        assert!(detached.get("run-1", &Scope::Tenant(a.clone())).is_some());
        assert!(detached.get("run-1", &Scope::Tenant(b)).is_none());
        assert!(detached.get("run-1", &Scope::All).is_some());

        let mut logs = HashMap::new();
        for i in 0..MAX_ENDED + 2 {
            let log = EventLog::new(Some(a.clone()));
            log.push(RunEvent::Error {
                message: String::new(),
            });
            logs.insert(format!("run-{i}"), log);
        }
        let running = EventLog::new(None);
        running.push(output(BUFFER_BYTES));
        logs.insert("running".into(), running);
        let now = Instant::now();
        prune(&mut logs, now);
        assert_eq!(logs.len(), MAX_ENDED + 1, "the earliest ended went");
        assert!(logs.contains_key("running") && !logs.contains_key("run-0"));

        let mut big = HashMap::new();
        for i in 0..ENDED_BYTES / BUFFER_BYTES + 1 {
            let log = EventLog::new(None);
            log.push(output(BUFFER_BYTES));
            log.push(RunEvent::Error {
                message: String::new(),
            });
            big.insert(format!("run-{i}"), log);
        }
        prune(&mut big, Instant::now());
        assert_eq!(
            big.len(),
            ENDED_BYTES / BUFFER_BYTES,
            "ended output stays bounded"
        );
        prune(&mut logs, now + KEEP_ENDED + Duration::from_secs(1));
        assert_eq!(logs.keys().collect::<Vec<_>>(), ["running"]);
    }
}
