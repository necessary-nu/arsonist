use super::*;

fn controller(now: Instant) -> Permissive {
    Permissive {
        config: Arc::new(PermissiveConfig::default()),
        srtt: Duration::from_millis(50),
        acked: 0,
        interval_start: now,
        samples: [0; SAMPLES],
        next: 0,
    }
}

/// Feeds `rate` bytes per second of acknowledgements for `rounds` RTTs.
fn deliver(c: &mut Permissive, start: Instant, rate: u64, rounds: u32) -> Instant {
    let mut now = start;
    for _ in 0..rounds {
        now += c.srtt;
        c.acked += (rate as f64 * c.srtt.as_secs_f64()) as u64;
        c.on_end_acks(now, 0, true, None);
    }
    now
}

#[test]
fn starts_at_the_floors() {
    let c = controller(Instant::now());
    assert_eq!(c.window(), 8 << 20);
    assert_eq!(c.initial_window(), 8 << 20);
    assert_eq!(c.metrics().pacing_rate, Some(125_000_000));
}

// [spec:ars:req:network.throughput/test]
#[test]
fn window_and_pacing_follow_the_delivered_rate() {
    let start = Instant::now();
    let mut c = controller(start);
    // 500 MB/s at 50 ms: a 25 MB bandwidth-delay product.
    deliver(&mut c, start, 500_000_000, 3);
    let rate = c.peak_rate();
    assert!((490_000_000..=510_000_000).contains(&rate), "{rate}");
    let bdp = rate as f64 * 0.05;
    assert_eq!(c.window(), (bdp * 4.0) as u64);
    assert_eq!(c.metrics().pacing_rate, Some(rate * 2));
}

// [spec:ars:req:network.throughput/test]
#[test]
fn loss_changes_nothing() {
    let start = Instant::now();
    let mut c = controller(start);
    let now = deliver(&mut c, start, 500_000_000, 3);
    let (window, pacing) = (c.window(), c.metrics().pacing_rate);
    for _ in 0..100 {
        c.on_congestion_event(now, now, true, false, 1 << 20, 1);
    }
    assert_eq!(c.window(), window);
    assert_eq!(c.metrics().pacing_rate, pacing);
}

#[test]
fn the_peak_ages_out_after_ten_samples() {
    let start = Instant::now();
    let mut c = controller(start);
    let now = deliver(&mut c, start, 500_000_000, 1);
    let high = c.peak_rate();
    let now = deliver(&mut c, now, 10_000_000, 9);
    assert_eq!(c.peak_rate(), high);
    deliver(&mut c, now, 10_000_000, 1);
    assert!(c.peak_rate() < high / 10);
    assert_eq!(c.window(), 8 << 20);
}

#[test]
fn samples_wait_for_a_whole_rtt() {
    let start = Instant::now();
    let mut c = controller(start);
    c.acked = 1_000_000;
    c.on_end_acks(start + Duration::from_millis(10), 0, true, None);
    assert_eq!(c.peak_rate(), 0);
    c.on_end_acks(start + Duration::from_millis(50), 0, true, None);
    assert_eq!(c.peak_rate(), 20_000_000);
}
