//! How init learns the host's time. It connects to [`CLOCK_VSOCK_PORT`] and
//! writes a byte for each question, and the host answers each with its wall
//! clock: nanoseconds since the Unix epoch, a little-endian `i64`.
//!
//! The guest's kernel reads the host's clock once, at boot. After that it
//! counts by itself, at a rate that NTP corrects only on the host.

use std::io::{self, Read, Write};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const CLOCK_VSOCK_PORT: u32 = 1019;

/// Answers on one connection. Init asks only a few times, and the host does
/// not trust the guest to stop.
const MOST_ANSWERS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockOffset {
    /// How far the host's clock is ahead of the guest's.
    pub ahead_nanos: i64,
    /// How far off `ahead_nanos` can be: the host read its clock somewhere
    /// between the question and the answer.
    pub within_nanos: i64,
}

fn wall_nanos() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

// [spec:ars:req:stack.clock]
pub fn answer_clock(guest: impl Read + Write) -> io::Result<()> {
    answer_with(guest, wall_nanos)
}

fn answer_with(mut guest: impl Read + Write, now: impl Fn() -> i64) -> io::Result<()> {
    let mut question = [0u8; 1];
    for _ in 0..MOST_ANSWERS {
        if guest.read(&mut question)? == 0 {
            break;
        }
        guest.write_all(&now().to_le_bytes())?;
    }
    Ok(())
}

// [spec:ars:req:stack.clock]
pub fn ask_clock(mut host: impl Read + Write) -> io::Result<ClockOffset> {
    let mut answer = [0u8; 8];
    let asked_at = wall_nanos();
    let asked = Instant::now();
    host.write_all(&[0])?;
    host.read_exact(&mut answer)?;
    let took = i64::try_from(asked.elapsed().as_nanos()).unwrap_or(i64::MAX);
    let halfway = asked_at.saturating_add(took / 2);
    Ok(ClockOffset {
        ahead_nanos: i64::from_le_bytes(answer).saturating_sub(halfway),
        within_nanos: took / 2,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use super::*;

    fn connection() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (near, listener.accept().unwrap().0)
    }

    // [spec:ars:req:stack.clock/test]
    #[test]
    fn guests_measure_the_hosts_lead() -> Result<(), String> {
        const HOUR: i64 = 3_600_000_000_000;
        struct Observed {
            /// The host's true lead, and what the guest measured.
            measured: Vec<(i64, ClockOffset)>,
            /// Whether the host's end finished once the guest closed.
            ended: bool,
        }
        fn produce() -> Observed {
            let mut measured = vec![];
            let mut ended = true;
            for lead in [0, 5_000_000, -HOUR, HOUR] {
                let (guest, host) = connection();
                let answers = thread::spawn(move || answer_with(host, || wall_nanos() + lead));
                for _ in 0..3 {
                    measured.push((lead, ask_clock(&guest).unwrap()));
                }
                drop(guest);
                ended &= answers.join().unwrap().is_ok();
            }
            Observed { measured, ended }
        }
        fn check(Observed { measured, ended }: Observed) -> Result<(), String> {
            for (lead, offset) in measured {
                let wrong = (offset.ahead_nanos - lead).abs();
                // The two ends read one clock here, up to its own granularity.
                if wrong > offset.within_nanos + 1_000 {
                    return Err(format!("a lead of {lead} ns measured as {offset:?}"));
                }
            }
            if !ended {
                return Err("the host went on after the guest closed".into());
            }
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:stack.clock/test]
    #[test]
    fn endless_questions_are_cut_off() -> Result<(), String> {
        struct Observed {
            answers: usize,
        }
        fn produce() -> Observed {
            let (guest, host) = connection();
            let host = thread::spawn(move || answer_clock(host));
            let answers = (0..MOST_ANSWERS * 2)
                .take_while(|_| ask_clock(&guest).is_ok())
                .count();
            host.join().unwrap().unwrap();
            Observed { answers }
        }
        fn check(Observed { answers }: Observed) -> Result<(), String> {
            if answers != MOST_ANSWERS {
                return Err(format!("the host gave {answers} answers"));
            }
            Ok(())
        }
        check(produce())
    }
}
