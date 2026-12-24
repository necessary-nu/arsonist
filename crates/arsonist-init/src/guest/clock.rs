//! A unit's clock, kept in step with its host's. A unit runs for weeks, and
//! a guest's clock by itself falls a second or two behind each day.

use std::io;
use std::mem;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use arsonist_boot::{CLOCK_VSOCK_PORT, ClockOffset, ask_clock};

use super::connect_vsock;
use crate::{info, warn};

const EVERY: Duration = Duration::from_secs(60);
/// The question answered fastest says the most about the host's clock.
const QUESTIONS: usize = 5;
const ANSWER_WAIT: Duration = Duration::from_secs(1);
/// A larger offset than this is set at once. The kernel slews by at most
/// 0.5 ms a second, which takes over four minutes for this much, and hours
/// after a Mac has slept. ntpd steps from the same offset.
const STEP: Duration = Duration::from_millis(128);

/// In nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Correction {
    /// Made up gradually, so that the clock never runs backwards.
    Slew(i64),
    Step(i64),
}

/// How to correct a clock this far off, if it can be told to be off at all.
/// Before the unit's process runs, `starting`, nothing minds a step.
// [spec:ars:req:stack.clock]
fn correction(offset: ClockOffset, starting: bool) -> Option<Correction> {
    let ahead = offset.ahead_nanos;
    if ahead.unsigned_abs() <= offset.within_nanos.unsigned_abs() {
        return None;
    }
    if starting || u128::from(ahead.unsigned_abs()) >= STEP.as_nanos() {
        return Some(Correction::Step(ahead));
    }
    Some(Correction::Slew(ahead))
}

// [spec:ars:req:stack.clock]
fn timex(correction: Correction) -> libc::timex {
    // SAFETY: timex holds only integers, for which zero is a value.
    let mut tx: libc::timex = unsafe { mem::zeroed() };
    match correction {
        Correction::Slew(nanos) => {
            tx.modes = libc::ADJ_OFFSET_SINGLESHOT;
            tx.offset = nanos / 1_000;
        }
        Correction::Step(nanos) => {
            // With ADJ_NANO, tv_usec holds nanoseconds, never negative.
            tx.modes = libc::ADJ_SETOFFSET | libc::ADJ_NANO;
            tx.time.tv_sec = nanos.div_euclid(1_000_000_000);
            tx.time.tv_usec = nanos.rem_euclid(1_000_000_000);
        }
    }
    tx
}

fn correct(correction: Correction) -> Result<()> {
    let mut tx = timex(correction);
    // SAFETY: `tx` is a valid timex for the whole call.
    if unsafe { libc::clock_adjtime(libc::CLOCK_REALTIME, &mut tx) } < 0 {
        return Err(io::Error::last_os_error()).context("adjusting the clock");
    }
    Ok(())
}

fn measure() -> Result<ClockOffset> {
    // Only for its timeouts, which every socket has.
    let host = UnixStream::from(OwnedFd::from(connect_vsock(CLOCK_VSOCK_PORT)?));
    host.set_read_timeout(Some(ANSWER_WAIT))?;
    host.set_write_timeout(Some(ANSWER_WAIT))?;
    let mut best: Option<ClockOffset> = None;
    for _ in 0..QUESTIONS {
        let offset = ask_clock(&host).context("asking the host for the time")?;
        if best.is_none_or(|b| offset.within_nanos < b.within_nanos) {
            best = Some(offset);
        }
    }
    best.context("no question asked")
}

fn compare(starting: bool) -> Result<()> {
    let Some(correction) = correction(measure()?, starting) else {
        return Ok(());
    };
    correct(correction)?;
    if let Correction::Step(nanos) = correction
        && !starting
    {
        info!(
            "moved the clock by {:.3} s, to the host's",
            nanos as f64 / 1e9
        );
    }
    Ok(())
}

/// Sets the clock from the host's, then compares the two every minute for
/// as long as the VM runs. A unit runs on without its host's time.
// [spec:ars:req:stack.clock]
pub(super) fn follow_host() {
    let mut following = true;
    let mut round = move |starting: bool| match compare(starting) {
        Ok(()) if !following => {
            info!("the clock follows the host's again");
            following = true;
        }
        Err(e) if following => {
            warn!("the clock does not follow the host's: {e:#}");
            following = false;
        }
        _ => {}
    };
    round(true);
    thread::spawn(move || {
        loop {
            thread::sleep(EVERY);
            round(false);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: i64 = 1_000_000;
    const S: i64 = 1_000 * MS;

    // [spec:ars:req:stack.clock/test]
    #[test]
    fn small_offsets_slew_and_large_ones_step() -> Result<(), String> {
        struct Observed {
            running: Vec<(i64, Option<Correction>)>,
            starting: Vec<(i64, Option<Correction>)>,
        }
        fn produce() -> Observed {
            let with = |starting| {
                [0, MS / 2, -MS / 2, 2 * MS, -127 * MS, 128 * MS, -5 * S]
                    .map(|ahead_nanos| {
                        let offset = ClockOffset {
                            ahead_nanos,
                            within_nanos: MS / 2,
                        };
                        (ahead_nanos, correction(offset, starting))
                    })
                    .to_vec()
            };
            Observed {
                running: with(false),
                starting: with(true),
            }
        }
        fn check(Observed { running, starting }: Observed) -> Result<(), String> {
            for (ahead, got) in running {
                let expected = match ahead.abs() {
                    a if a <= MS / 2 => None,
                    a if a < 128 * MS => Some(Correction::Slew(ahead)),
                    _ => Some(Correction::Step(ahead)),
                };
                if got != expected {
                    return Err(format!("running, {ahead} ns ahead: {got:?}"));
                }
            }
            for (ahead, got) in starting {
                let expected = (ahead.abs() > MS / 2).then_some(Correction::Step(ahead));
                if got != expected {
                    return Err(format!("starting, {ahead} ns ahead: {got:?}"));
                }
            }
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:stack.clock/test]
    #[test]
    fn the_kernel_gets_exactly_the_correction() -> Result<(), String> {
        struct Observed {
            /// modes, offset, seconds and the rest of the second.
            asked: Vec<(libc::c_uint, i64, i64, i64)>,
        }
        fn produce() -> Observed {
            let asked = [
                Correction::Slew(-3 * MS),
                Correction::Step(5 * S + 7),
                Correction::Step(-MS),
            ]
            .map(|c| {
                let tx = timex(c);
                (tx.modes, tx.offset, tx.time.tv_sec, tx.time.tv_usec)
            })
            .to_vec();
            Observed { asked }
        }
        fn check(Observed { asked }: Observed) -> Result<(), String> {
            let slew = libc::ADJ_OFFSET_SINGLESHOT;
            let step = libc::ADJ_SETOFFSET | libc::ADJ_NANO;
            let expected = vec![(slew, -3_000, 0, 0), (step, 0, 5, 7), (step, 0, -1, S - MS)];
            if asked != expected {
                return Err(format!("{asked:?}"));
            }
            Ok(())
        }
        check(produce())
    }
}
