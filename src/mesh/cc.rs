//! A permissive congestion controller for the connection between two
//! hosts, which carries the units' own connections.
//!
//! The units' own TCP decides the rate, as it would over WireGuard. This
//! controller never shrinks its window on loss; it keeps the window a few
//! times the delivered bandwidth-delay product so that it never limits the
//! inner flows, and paces at a multiple of the delivered rate so that bursts
//! (a 64 KiB TSO super-packet becomes ~45 datagrams) are spread out rather
//! than sent back to back. With noq's default CUBIC underneath, the
//! benchmark's lossy path carried 0-1% of WireGuard's goodput.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::{Controller, ControllerFactory, ControllerMetrics, RttEstimator};

#[derive(Debug, Clone)]
pub struct PermissiveConfig {
    /// The window never falls below this many bytes.
    pub min_window: u64,
    /// The window is this many times delivered rate x smoothed RTT.
    pub window_gain: f64,
    /// Pacing runs at this many times the delivered rate...
    pub pacing_gain: f64,
    /// ...and never below this many bytes per second.
    pub min_pacing_rate: u64,
}

impl Default for PermissiveConfig {
    fn default() -> Self {
        Self {
            min_window: 8 << 20,
            window_gain: 4.0,
            pacing_gain: 2.0,
            min_pacing_rate: 125_000_000,
        }
    }
}

const SAMPLES: usize = 10;

#[derive(Debug, Clone)]
pub struct Permissive {
    config: Arc<PermissiveConfig>,
    srtt: Duration,
    acked: u64,
    interval_start: Instant,
    samples: [u64; SAMPLES],
    next: usize,
}

impl Permissive {
    /// The largest delivered rate of the last ten samples, in bytes per
    /// second.
    fn peak_rate(&self) -> u64 {
        self.samples.iter().copied().max().unwrap_or(0)
    }
}

// [spec:ars:req:network.throughput]
impl Controller for Permissive {
    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        bytes: u64,
        _pn: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.srtt = rtt.get();
        self.acked += bytes;
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        // One rate sample per smoothed RTT (at least 1 ms), keeping the
        // largest of the last ten: the inner flows are always
        // application-limited from this controller's point of view, so the
        // peak delivered rate is the best estimate of what they want.
        let interval = self.srtt.max(Duration::from_millis(1));
        let elapsed = now.saturating_duration_since(self.interval_start);
        if elapsed >= interval {
            let rate = (self.acked as f64 / elapsed.as_secs_f64()) as u64;
            self.samples[self.next] = rate;
            self.next = (self.next + 1) % SAMPLES;
            self.acked = 0;
            self.interval_start = now;
        }
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _is_ecn: bool,
        _lost_bytes: u64,
        _largest_lost_pn: u64,
    ) {
    }

    fn on_mtu_update(&mut self, _new_mtu: u16) {}

    fn window(&self) -> u64 {
        let bdp = self.peak_rate() as f64 * self.srtt.as_secs_f64() * self.config.window_gain;
        self.config.min_window.max(bdp as u64)
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window();
        m.pacing_rate = Some(
            self.config
                .min_pacing_rate
                .max((self.peak_rate() as f64 * self.config.pacing_gain) as u64),
        );
        m.bandwidth_estimate = Some(self.peak_rate() * 8);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.min_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

impl ControllerFactory for PermissiveConfig {
    fn build(self: Arc<Self>, now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Permissive {
            config: self,
            srtt: Duration::from_millis(1),
            acked: 0,
            interval_start: now,
            samples: [0; SAMPLES],
            next: 0,
        })
    }
}

#[cfg(test)]
mod tests;
