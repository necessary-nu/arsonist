//! What carrying a packet between hosts adds to it, and so the MTU of a
//! network's routes.

/// What the uplink adds around each UDP payload the mesh sends: an IPv6
/// header (40), the larger of the two a path may use, and UDP's (8).
pub const UDP_OVERHEAD: u32 = 40 + 8;

/// What a QUIC datagram adds around the packet it carries, counted as the
/// mesh's QUIC stack counts it when it reports the largest datagram a path
/// takes: a short header of one flags byte, the 8-byte connection ID iroh
/// issues and up to 4 bytes of packet number (13); the AEAD tag (16); and
/// the DATAGRAM frame's type and length, bounded at 9 bytes.
pub const DATAGRAM_OVERHEAD: u32 = 13 + 16 + 9;

/// QUIC's smallest UDP payload, which every path it uses carries.
const QUIC_MIN_UDP_PAYLOAD: u32 = 1200;

/// A network route's MTU on a host whose uplink's MTU is `uplink_mtu`:
/// `uplink_mtu - UDP_OVERHEAD - DATAGRAM_OVERHEAD`, 1414 on a 1500-byte
/// uplink, so that a member's packet of that size crosses to another host
/// in one datagram on a path as wide as the uplink. A path that carries
/// less answers with fragmentation-needed. An uplink too narrow for QUIC
/// gives what QUIC's smallest datagram carries, 1162.
// [spec:ars:req:network.guest+1]
pub fn network_mtu(uplink_mtu: u32) -> u32 {
    uplink_mtu.max(QUIC_MIN_UDP_PAYLOAD + UDP_OVERHEAD) - UDP_OVERHEAD - DATAGRAM_OVERHEAD
}
