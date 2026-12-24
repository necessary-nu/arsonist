//! The host's time for a unit's init, which keeps the guest's clock in step
//! with it.

use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::ready::accept_until;
use crate::protocol::answer_clock;

/// Init asks its questions one after another. A guest that falls silent
/// holds up only its own next connection.
const QUESTION_WAIT: Duration = Duration::from_secs(1);

// [spec:ars:req:stack.clock]
pub(super) fn answer(listener: UnixListener, done: Arc<AtomicBool>) -> JoinHandle<()> {
    thread::spawn(move || {
        while let Some(guest) = accept_until(&listener, &done) {
            let _ = guest.set_read_timeout(Some(QUESTION_WAIT));
            let _ = guest.set_write_timeout(Some(QUESTION_WAIT));
            let _ = answer_clock(guest);
        }
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    use arsonist_boot::{ClockOffset, ask_clock};

    use super::*;
    use crate::stack::testing::temp_dir;

    // [spec:ars:req:stack.clock/test]
    #[test]
    fn connections_are_answered_until_done() -> Result<(), String> {
        struct Observed {
            offsets: Vec<ClockOffset>,
            /// How long a silent guest held up the next connection.
            held_up: Duration,
            ended: bool,
        }
        fn produce() -> Observed {
            let dir = temp_dir("clock");
            let path = dir.join("v.sock_1019");
            let done = Arc::new(AtomicBool::new(false));
            let answers = answer(UnixListener::bind(&path).unwrap(), done.clone());
            let ask = || ask_clock(&UnixStream::connect(&path).unwrap()).unwrap();
            let mut offsets = vec![ask(), ask()];
            let silent = UnixStream::connect(&path).unwrap();
            let waited = Instant::now();
            offsets.push(ask());
            let held_up = waited.elapsed();
            drop(silent);
            done.store(true, Ordering::Release);
            let ended = answers.join().is_ok();
            let _ = std::fs::remove_dir_all(&dir);
            Observed {
                offsets,
                held_up,
                ended,
            }
        }
        fn check(
            Observed {
                offsets,
                held_up,
                ended,
            }: Observed,
        ) -> Result<(), String> {
            for offset in offsets {
                if offset.ahead_nanos.abs() > offset.within_nanos + 1_000 {
                    return Err(format!("one clock measured apart from itself: {offset:?}"));
                }
            }
            if held_up > QUESTION_WAIT * 3 {
                return Err(format!("a silent guest held the port for {held_up:?}"));
            }
            if !ended {
                return Err("the thread did not end cleanly".into());
            }
            Ok(())
        }
        check(produce())
    }
}
