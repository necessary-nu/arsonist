//! The devices that carry networks between hosts, as the firewall, the
//! routes and the kernel's settings name them.

/// The mesh's TUN device. Routes to other hosts' blocks go through it, as
/// routes to this host's members go to their stack taps.
pub const MESH_DEVICE: &str = "arsmesh0";

/// The mesh's kernel WireGuard device, which carries the pairs of hosts
/// on jumbo-frame direct paths. Everything that confines the mesh's device
/// confines it alike.
pub const WIREGUARD_DEVICE: &str = "arswg0";

/// The devices that carry networks between hosts.
pub const MESH_DEVICES: [&str; 2] = [MESH_DEVICE, WIREGUARD_DEVICE];

pub fn is_mesh_device(dev: &str) -> bool {
    MESH_DEVICES.contains(&dev)
}

/// The metric of a route that sends a peer's block to [`WIREGUARD_DEVICE`],
/// less than that of the one to [`MESH_DEVICE`] it overrides.
// [spec:ars:req:network.wireguard]
pub const WIREGUARD_ROUTE_METRIC: u32 = 10;

/// Where `arsonist install` keeps the mesh devices' kernel settings. A
/// file in /etc replaces one of the same name under /run or /usr/lib, and
/// among files that set the same key the one whose name sorts last wins:
/// 90 sorts after the vendors' files, 50-default.conf among them.
pub const SYSCTL_DIR: &str = "/etc/sysctl.d";
pub const MESH_SYSCTL: &str = "90-arsonist-mesh.conf";
