//! The QUIC transport the mesh's connections use: tuned to carry other
//! connections' packets as datagrams rather than for its own streams.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{IdleTimeout, MtuDiscoveryConfig, QuicTransportConfig, VarInt};

use super::cc::PermissiveConfig;
use crate::stack::mtu::UDP_OVERHEAD;

/// QUIC's smallest UDP payload, which every path carries.
const QUIC_MIN_UDP_PAYLOAD: u32 = 1200;

/// QUIC's largest UDP payload: IPv6's, without jumbograms.
const QUIC_MAX_UDP_PAYLOAD: u32 = 65_527;

/// What an IPv4 packet adds around its UDP payload: the IPv4 header (20)
/// and UDP's (8).
const IPV4_UDP_OVERHEAD: u32 = 20 + 8;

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
/// header, as the network route's MTU assumes, within what QUIC allows.
// [spec:ars:req:network.mtu]
// [spec:ars:req:network.datagrams]
pub fn udp_ceiling(uplink_mtu: u32) -> u16 {
    uplink_mtu
        .saturating_sub(UDP_OVERHEAD)
        .clamp(QUIC_MIN_UDP_PAYLOAD, QUIC_MAX_UDP_PAYLOAD) as u16
}

/// The largest UDP payload the endpoint bound at `bind` takes from a peer:
/// what a packet of the uplink's MTU carries after its IP and UDP headers.
/// Bound to IPv6 as well, it may be reached either way, so it assumes
/// IPv6's header, 20 bytes longer than IPv4's. Peers' MTU discovery never
/// goes past it, so it must be at least [`udp_ceiling`].
// [spec:ars:req:network.datagrams]
pub fn max_udp_payload(uplink_mtu: u32, bind: &[SocketAddr]) -> u16 {
    let overhead = if bind.iter().any(SocketAddr::is_ipv6) {
        UDP_OVERHEAD
    } else {
        IPV4_UDP_OVERHEAD
    };
    uplink_mtu
        .saturating_sub(overhead)
        .clamp(QUIC_MIN_UDP_PAYLOAD, QUIC_MAX_UDP_PAYLOAD) as u16
}

/// MTU discovery that keeps a lossy path's MTU.
///
/// noq's own black-hole detection drops a path to 1200 bytes after four
/// bursts of lost packets larger than the one size it remembers as
/// acknowledged. A busy path's packets vary by a few bytes, so random loss
/// trips it: with the mesh's datagrams on a 50 ms, 0.5% loss path, in a
/// quarter to a half of 10 s runs. The mesh counts only size-selective
/// loss instead: large datagrams lost while base-size ones sent around them
/// arrive. That leaves noq's cooldown of a minute for a real black hole.
/// Searches repeat every minute rather than every ten, so that a path that
/// grows is used sooner.
// [spec:ars:req:network.mtu]
// [spec:ars:req:network.datagrams]
pub fn mtu_discovery(ceiling: u16) -> MtuDiscoveryConfig {
    let mut config = MtuDiscoveryConfig::default();
    config
        .upper_bound(ceiling)
        .size_selective_black_holes(true)
        .interval(Duration::from_secs(60))
        .minimum_change(8);
    config
}

/// The connections' transport, for an uplink of `uplink_mtu`: with
/// [`mtu_discovery`], or, for comparison, noq's MTU discovery. Each UDP
/// send carries as many datagrams as fit in 64 KiB, which arsonist's noq
/// does wherever the socket can segment.
///
/// Datagrams queued while one path carried them are dropped, not sent, if
/// the connection switches path before they leave: noq drops them when it
/// first schedules datagrams on the new path, so none queued while the
/// path was direct leave on a relay. Until iroh's path event reaches the
/// mesh a moment later, the carriage still queues for a `direct` network
/// as if the path were direct. Any switch drops the queue; for an `any`
/// network that is a burst of loss the units' transports recover from.
// [spec:ars:req:network.throughput]
// [spec:ars:req:network.mtu]
// [spec:ars:req:network.datagrams]
// [spec:ars:req:network.transport]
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
        .drop_datagrams_on_path_switch(true)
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
    // [spec:ars:req:network.datagrams/test]
    #[test]
    fn discovery_stops_where_the_route_mtu_assumes() {
        assert_eq!(udp_ceiling(1500), 1452);
        // What one datagram then carries is the network route's MTU.
        let datagram_overhead = crate::stack::mtu::DATAGRAM_OVERHEAD as u16;
        for uplink in [1500, 9000] {
            assert_eq!(
                u32::from(udp_ceiling(uplink) - datagram_overhead),
                crate::stack::mtu::network_mtu(uplink)
            );
        }
        assert_eq!(udp_ceiling(1280), 1232);
        assert_eq!(udp_ceiling(576), 1200);
        assert_eq!(udp_ceiling(9000), 8952);
        assert_eq!(udp_ceiling(65_536), 65_488);
    }

    // [spec:ars:req:network.datagrams/test]
    #[test]
    fn endpoint_takes_what_the_uplink_carries() {
        let v4: SocketAddr = "0.0.0.0:7843".parse().unwrap();
        let v6: SocketAddr = "[::]:7843".parse().unwrap();
        assert_eq!(max_udp_payload(1500, &[v4]), 1472);
        assert_eq!(max_udp_payload(1500, &[v4, v6]), 1452);
        assert_eq!(max_udp_payload(9000, &[v4]), 8972);
        assert_eq!(max_udp_payload(9000, &[v4, v6]), 8952);
        assert_eq!(max_udp_payload(576, &[v4]), 1200);
        assert_eq!(max_udp_payload(65_536, &[v4]), 65_508);
        assert_eq!(max_udp_payload(u32::MAX, &[v4]), 65_527);
        for uplink in [576, 1280, 1500, 9000, 65_536] {
            assert!(max_udp_payload(uplink, &[v4, v6]) >= udp_ceiling(uplink));
        }
    }
}
