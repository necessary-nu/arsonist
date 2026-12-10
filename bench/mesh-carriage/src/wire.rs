//! A WAN link emulator in userspace: two TAP devices, one in each host's
//! network namespace, with frames carried between them after a fixed
//! one-way delay and dropped at random with a fixed probability.
//!
//! It stands in for netem, whose module (sch_netem) is not loaded on the
//! benchmark host; loading a module needs root. Unlike netem's default
//! 1000-packet limit, the queue holds `limit` frames, so the queue itself
//! never caps a 50 ms path's throughput.

use std::{
    collections::VecDeque,
    fs::File,
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use anyhow::Result;

use crate::tun;

#[derive(clap::Args, Debug)]
pub struct Args {
    /// Network namespace files of the two ends, e.g. /proc/PID/ns/net.
    #[arg(long)]
    pub netns_a: String,
    #[arg(long)]
    pub netns_b: String,
    #[arg(long, default_value = "up0")]
    pub name: String,
    /// One-way delay in milliseconds, each direction.
    #[arg(long, default_value_t = 25.0)]
    pub delay_ms: f64,
    /// Drop probability per frame, each direction.
    #[arg(long, default_value_t = 0.005)]
    pub loss: f64,
    #[arg(long, default_value_t = 100_000)]
    pub limit: usize,
    #[arg(long)]
    pub ready_file: Option<String>,
}

#[derive(Default)]
struct Counters {
    frames: AtomicU64,
    lost: AtomicU64,
    overflow: AtomicU64,
}

struct Rng(u64);

impl Rng {
    fn next_f64(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn pump(
    from: File,
    to: File,
    delay: Duration,
    loss: f64,
    limit: usize,
    seed: u64,
    c: Arc<Counters>,
) -> Result<()> {
    let mut rng = Rng(seed);
    let mut queue: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let now = Instant::now();
        let timeout = queue.front().map(|(t, _)| t.saturating_duration_since(now));
        tun::wait_readable(&from, timeout)?;
        for _ in 0..256 {
            match tun::read(&from, &mut buf) {
                Ok(n) => {
                    c.frames.fetch_add(1, Relaxed);
                    if loss > 0.0 && rng.next_f64() < loss {
                        c.lost.fetch_add(1, Relaxed);
                    } else if queue.len() >= limit {
                        c.overflow.fetch_add(1, Relaxed);
                    } else {
                        queue.push_back((Instant::now() + delay, buf[..n].to_vec()));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        let now = Instant::now();
        while queue.front().is_some_and(|(t, _)| *t <= now) {
            let (_, frame) = queue.pop_front().unwrap();
            // A full TAP queue on the far side is ordinary loss.
            let _ = tun::write(&to, &frame);
        }
    }
}

fn nonblocking(f: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    let fd = f.as_raw_fd();
    unsafe {
        libc::fcntl(
            fd,
            libc::F_SETFL,
            libc::fcntl(fd, libc::F_GETFL) | libc::O_NONBLOCK,
        )
    };
    Ok(())
}

pub fn run(args: Args) -> Result<()> {
    // Timer slack would add up to 50 us to every delivery.
    unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1, 0, 0, 0) };
    let a = tun::open_tap_in(&args.netns_a, &args.name)?;
    let b = tun::open_tap_in(&args.netns_b, &args.name)?;
    nonblocking(&a)?;
    nonblocking(&b)?;
    let delay = Duration::from_secs_f64(args.delay_ms / 1000.0);
    let c = Arc::new(Counters::default());
    let mut threads = Vec::new();
    for (name, from, to, seed) in [
        (
            "wire-ab",
            a.try_clone()?,
            b.try_clone()?,
            0x9e37_79b9_7f4a_7c15u64,
        ),
        ("wire-ba", b, a, 0xd1b5_4a32_d192_ed03u64),
    ] {
        let c = c.clone();
        let (loss, limit) = (args.loss, args.limit);
        threads.push(
            std::thread::Builder::new()
                .name(name.into())
                .spawn(move || pump(from, to, delay, loss, limit, seed, c))?,
        );
    }
    if let Some(path) = &args.ready_file {
        File::create(path)?.write_all(b"ready\n")?;
    }
    loop {
        std::thread::sleep(Duration::from_secs(5));
        eprintln!(
            "wire: frames {} lost {} overflow {}",
            c.frames.load(Relaxed),
            c.lost.load(Relaxed),
            c.overflow.load(Relaxed)
        );
        if threads.iter().any(|t| t.is_finished()) {
            for t in threads {
                if t.is_finished() {
                    t.join().unwrap()?;
                }
            }
            anyhow::bail!("a wire thread stopped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_are_uniform_enough_for_a_loss_rate() {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15);
        let n = 1_000_000;
        let (mut sum, mut lost) = (0.0, 0);
        for _ in 0..n {
            let x = r.next_f64();
            assert!((0.0..1.0).contains(&x));
            sum += x;
            if x < 0.005 {
                lost += 1;
            }
        }
        assert!((sum / n as f64 - 0.5).abs() < 0.002);
        // 5000 expected; three standard deviations is about 210.
        assert!((4790..5210).contains(&lost), "{lost}");
    }

    #[test]
    fn the_two_directions_draw_different_sequences() {
        let mut a = Rng(0x9e37_79b9_7f4a_7c15);
        let mut b = Rng(0xd1b5_4a32_d192_ed03);
        let same = (0..1000)
            .filter(|_| (a.next_f64() < 0.5) == (b.next_f64() < 0.5))
            .count();
        assert!((400..600).contains(&same), "{same}");
    }
}
