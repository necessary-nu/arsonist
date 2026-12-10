//! The QUIC transport the mesh's connections use: tuned to carry other
//! connections' packets as datagrams rather than for its own streams.

use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{IdleTimeout, MtuDiscoveryConfig, QuicTransportConfig, VarInt};

use super::cc::PermissiveConfig;
use crate::stack::mtu::UDP_OVERHEAD;

/// QUIC's smallest UDP payload, which every path carries.
const QUIC_MIN_UDP_PAYLOAD: u32 = 1200;

/// The largest UDP payload iroh 1.6 lets either end of a connection
/// receive: its endpoint keeps noq's default, which it does not expose.
const IROH_MAX_UDP_PAYLOAD: u32 = 1472;

/// Bytes of datagrams a connection buffers for sending. When it is full,
/// sending one more drops the oldest rather than waiting, which the
/// units' TCP sees as ordinary loss. On a LAN this queue adds 2-4 ms;
/// keeping less waiting cost bulk TCP goodput in the netns harness (2.5
/// Gbit/s with at most a round trip's worth, 4.1 with this), so it is
/// the benchmark's size.
// [spec:ars:req:network.throughput]
pub const SEND_BUFFER: usize = 2 << 20;

const RECEIVE_BUFFER: usize = 16 << 20;

/// Keep-alives that let a host notice a vanished peer within
/// [`IDLE_TIMEOUT`] and answer its units at once from then on.
const KEEP_ALIVE: Duration = Duration::from_secs(1);
const IDLE_TIMEOUT: Duration = Duration::from_secs(6);

/// Where MTU discovery stops: the uplink's MTU less an IPv6 and a UDP
/// header, as the network route's MTU assumes, within what QUIC and iroh
/// allow.
// [spec:ars:req:network.mtu]
pub fn udp_ceiling(uplink_mtu: u32) -> u16 {
    uplink_mtu
        .saturating_sub(UDP_OVERHEAD)
        .clamp(QUIC_MIN_UDP_PAYLOAD, IROH_MAX_UDP_PAYLOAD) as u16
}

/// MTU discovery that keeps a lossy path's MTU.
///
/// noq judges a path a black hole after four bursts of lost packets that
/// were all larger than anything acknowledged since, and then drops it to
/// 1200 bytes for `black_hole_cooldown`, a minute by default. On a path
/// with random loss under a burst of large datagrams that happens by
/// chance, in a quarter to a half of 10 s runs of 500 Mbit/s on a 50 ms,
/// 0.5% loss path, however loss is declared (later packet and time
/// thresholds made no difference). The threshold is fixed, so the mesh
/// shortens the cooldown to a second: a false alarm then costs 1.35 s, the
/// cooldown and a search of a few round trips, and a real black hole only
/// three lost probes a second, since probes carry no data and the MTU
/// rises only when one is acknowledged. Searches also repeat every minute
/// rather than every ten, so that a path that grows is used sooner.
// [spec:ars:req:network.mtu]
pub fn mtu_discovery(ceiling: u16) -> MtuDiscoveryConfig {
    let mut config = MtuDiscoveryConfig::default();
    config
        .upper_bound(ceiling)
        .black_hole_cooldown(Duration::from_secs(1))
        .interval(Duration::from_secs(60))
        .minimum_change(8);
    config
}

/// The connections' transport, for an uplink of `uplink_mtu`: with
/// [`mtu_discovery`], or, for comparison, noq's MTU discovery.
// [spec:ars:req:network.throughput]
// [spec:ars:req:network.mtu]
pub fn config(uplink_mtu: u32, tuned_discovery: bool) -> QuicTransportConfig {
    let ceiling = udp_ceiling(uplink_mtu);
    let mtud = if tuned_discovery {
        mtu_discovery(ceiling)
    } else {
        let mut defaults = MtuDiscoveryConfig::default();
        defaults.upper_bound(ceiling);
        defaults
    };
    QuicTransportConfig::builder()
        .congestion_controller_factory(Arc::new(PermissiveConfig::default()))
        .datagram_send_buffer_size(SEND_BUFFER)
        .datagram_receive_buffer_size(Some(RECEIVE_BUFFER))
        .enable_segmentation_offload(true)
        .keep_alive_interval(KEEP_ALIVE)
        .max_idle_timeout(Some(
            IdleTimeout::try_from(IDLE_TIMEOUT).expect("a few seconds fit a QUIC idle timeout"),
        ))
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(4))
        .mtu_discovery_config(Some(mtud))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:ars:req:network.mtu/test]
    #[test]
    fn discovery_stops_where_the_route_mtu_assumes() {
        assert_eq!(udp_ceiling(1500), 1452);
        // What one datagram then carries is the network route's MTU.
        let datagram_overhead = crate::stack::mtu::DATAGRAM_OVERHEAD as u16;
        assert_eq!(
            u32::from(udp_ceiling(1500) - datagram_overhead),
            crate::stack::mtu::network_mtu(1500)
        );
        assert_eq!(udp_ceiling(1280), 1232);
        assert_eq!(udp_ceiling(576), 1200);
        assert_eq!(udp_ceiling(9000), 1472, "iroh 1.6 receives no more");
    }
}
