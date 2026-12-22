//! Stopping a unit's VM: Ctrl-Alt-Del, which init turns into one SIGTERM
//! to the unit's process, then Firecracker killed once the unit's stop
//! timeout passes or a second stop signal arrives.

use std::time::{Duration, Instant};

/// Firecracker refused the request, so its API is not up yet.
const CAD_RETRY: Duration = Duration::from_millis(250);
/// Firecracker took the request, but a guest still booting may have
/// missed it. Init signals the process only once, so repeating is safe.
const CAD_REPEAT: Duration = Duration::from_secs(10);
/// How long a stopping member of a balanced name goes on running before
/// its guest is asked to stop, so that the mesh has told every host by
/// then, and a planned restart costs none of their units a new connection.
// [spec:ars:req:network.balanced.live]
const WITHDRAWAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StopAction {
    None,
    CtrlAltDel,
    Kill,
}

// [spec:ars:req:stack.lifecycle]
#[derive(Debug)]
pub(super) struct StopController {
    timeout: Duration,
    since: Option<Instant>,
    /// The guest is not asked to stop before this.
    not_before: Option<Instant>,
    signals: u32,
    next_cad: Option<Instant>,
    forced: bool,
}

impl StopController {
    pub(super) fn new(timeout: Duration) -> StopController {
        StopController {
            timeout,
            since: None,
            not_before: None,
            signals: 0,
            next_cad: None,
            forced: false,
        }
    }

    /// SIGTERM or SIGINT. The second forces the VM off at once.
    pub(super) fn signal(&mut self, now: Instant) {
        self.signals += 1;
        self.since.get_or_insert(now);
    }

    /// Holds the first Ctrl-Alt-Del back by [`WITHDRAWAL`], or by half the
    /// stop timeout if that is shorter. Neither the timeout nor a second
    /// signal waits for it.
    // [spec:ars:req:network.balanced.live]
    pub(super) fn withdraw_first(&mut self, now: Instant) {
        self.not_before = Some(now + WITHDRAWAL.min(self.timeout / 2));
    }

    /// A service that did not become ready in time stops as a failed start,
    /// as gracefully as on a signal.
    pub(super) fn fail_start(&mut self, now: Instant) {
        self.since.get_or_insert(now);
    }

    // [spec:ars:req:stack.lifecycle]
    pub(super) fn step(&mut self, now: Instant) -> StopAction {
        let Some(since) = self.since else {
            return StopAction::None;
        };
        if self.forced {
            return StopAction::None;
        }
        if self.signals >= 2 || now.saturating_duration_since(since) >= self.timeout {
            self.forced = true;
            return StopAction::Kill;
        }
        if self.not_before.is_some_and(|first| now < first) {
            return StopAction::None;
        }
        if self.next_cad.is_none_or(|next| now >= next) {
            self.next_cad = Some(now + CAD_RETRY);
            return StopAction::CtrlAltDel;
        }
        StopAction::None
    }

    /// Whether Firecracker took the Ctrl-Alt-Del [`Self::step`] asked for.
    pub(super) fn delivered(&mut self, now: Instant, accepted: bool) {
        self.next_cad = Some(now + if accepted { CAD_REPEAT } else { CAD_RETRY });
    }

    pub(super) fn stopping(&self) -> bool {
        self.since.is_some()
    }

    pub(super) fn forced(&self) -> bool {
        self.forced
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Result, ensure};

    use super::*;

    fn at(t0: Instant, millis: u64) -> Instant {
        t0 + Duration::from_millis(millis)
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn stops_ask_first_and_force_at_the_timeout() {
        let t0 = Instant::now();
        let mut stop = StopController::new(Duration::from_secs(30));
        assert_eq!(stop.step(t0), StopAction::None, "nothing until asked");
        assert!(!stop.stopping());
        stop.signal(t0);
        assert_eq!(stop.step(t0), StopAction::CtrlAltDel);
        stop.delivered(t0, false);
        assert_eq!(stop.step(at(t0, 100)), StopAction::None);
        assert_eq!(stop.step(at(t0, 250)), StopAction::CtrlAltDel, "retried");
        stop.delivered(at(t0, 250), true);
        assert_eq!(stop.step(at(t0, 5_000)), StopAction::None);
        assert_eq!(
            stop.step(at(t0, 10_250)),
            StopAction::CtrlAltDel,
            "repeated"
        );
        stop.delivered(at(t0, 10_250), true);
        assert_eq!(stop.step(at(t0, 20_000)), StopAction::None);
        assert_eq!(stop.step(at(t0, 29_999)), StopAction::CtrlAltDel);
        assert!(!stop.forced());
        assert_eq!(stop.step(at(t0, 30_000)), StopAction::Kill);
        assert!(stop.forced() && stop.stopping());
        assert_eq!(stop.step(at(t0, 60_000)), StopAction::None, "killed once");
    }

    // [spec:ars:req:stack.lifecycle/test]
    #[test]
    fn a_second_signal_forces_at_once() {
        let t0 = Instant::now();
        let mut stop = StopController::new(Duration::from_secs(30));
        stop.signal(t0);
        assert_eq!(stop.step(t0), StopAction::CtrlAltDel);
        stop.delivered(t0, true);
        stop.signal(at(t0, 1_000));
        assert_eq!(stop.step(at(t0, 1_000)), StopAction::Kill);
        assert_eq!(stop.step(at(t0, 1_001)), StopAction::None);
    }

    // [spec:ars:req:network.balanced.live/test]
    #[test]
    fn a_listed_member_is_withdrawn_before_it_stops() -> Result<()> {
        struct Steps {
            held: Vec<StopAction>,
            short_timeout: StopAction,
            second_signal: StopAction,
        }
        fn stopping(timeout_secs: u64, t0: Instant) -> StopController {
            let mut stop = StopController::new(Duration::from_secs(timeout_secs));
            stop.signal(t0);
            stop.withdraw_first(t0);
            stop
        }
        fn step() -> Steps {
            let t0 = Instant::now();
            let mut stop = stopping(30, t0);
            let mut impatient = stopping(30, t0);
            impatient.signal(at(t0, 100));
            Steps {
                held: [0, 999, 1_000].map(|ms| stop.step(at(t0, ms))).into(),
                short_timeout: stopping(1, t0).step(at(t0, 500)),
                second_signal: impatient.step(at(t0, 100)),
            }
        }
        fn check(
            Steps {
                held,
                short_timeout,
                second_signal,
            }: Steps,
        ) -> Result<()> {
            let (none, ask) = (StopAction::None, StopAction::CtrlAltDel);
            ensure!(held == [none, none, ask], "{held:?}");
            ensure!(short_timeout == ask, "{short_timeout:?}");
            ensure!(second_signal == StopAction::Kill, "{second_signal:?}");
            Ok(())
        }
        check(step())
    }

    // [spec:ars:req:stack.ready/test]
    #[test]
    fn a_failed_start_stops_gracefully_first() {
        let t0 = Instant::now();
        let mut stop = StopController::new(Duration::from_secs(60));
        stop.fail_start(t0);
        assert_eq!(stop.step(t0), StopAction::CtrlAltDel);
        stop.delivered(t0, true);
        // The timeout runs from the failed start, and the first signal
        // after it is still only the first.
        stop.signal(at(t0, 20_000));
        assert_eq!(stop.step(at(t0, 20_000)), StopAction::CtrlAltDel);
        stop.delivered(at(t0, 20_000), true);
        assert_eq!(stop.step(at(t0, 59_999)), StopAction::CtrlAltDel);
        stop.delivered(at(t0, 59_999), true);
        assert_eq!(stop.step(at(t0, 60_000)), StopAction::Kill);
    }
}
