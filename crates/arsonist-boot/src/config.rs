//! What the host tells a guest, written as JSON at
//! [`INITRAMFS_CONFIG`](crate::INITRAMFS_CONFIG) in each boot's initramfs.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::owner::{GuestFile, VolumeRoot};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuestConfig {
    pub hostname: String,
    pub dns: Vec<Ipv4Addr>,
    /// In order; a later entry overrides an earlier one with the same name.
    pub env: Vec<(String, String)>,
    /// The agent's whole argv.
    pub agent: Vec<String>,
    /// Guest paths bound from the cache disk.
    pub cache_paths: Vec<String>,
    /// Whether a cache block device is attached to this VM.
    #[serde(default = "default_true")]
    pub cache_drive: bool,
    /// File `i` is at `arsonist/files/<i>` in the initramfs.
    pub files: Vec<GuestFile>,
    /// Mount the scratch and cache disks with `discard`.
    pub discard: bool,
    /// The host answers as an ssh agent on vsock port
    /// [`SSH_AGENT_PORT`](crate::SSH_AGENT_PORT).
    pub ssh_agent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub stdio: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridges: Vec<GuestEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<GuestVolume>,
    pub info: VmInfo,
    /// Set only for a stack unit, which init then runs as one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<UnitGuest>,
    /// Terminate the VM with `RB_POWER_OFF` instead of `RB_AUTOBOOT` and
    /// listen on [`DRAIN_VSOCK_PORT`](crate::DRAIN_VSOCK_PORT) for graceful
    /// drain requests (needed on VMMs such as Apple Virtualization.framework
    /// where reboot restarts the VM and x86 i8042 Ctrl-Alt-Del does not exist).
    // [spec:ars:req:macos-linux.guest-init.poweroff]
    // [spec:ars:req:macos-linux.guest-init.vsock-drain]
    #[serde(default, skip_serializing_if = "is_false")]
    pub power_off: bool,
    /// When set, this VM runs a single image build step and streams either
    /// `/out` (`Out`) or the overlay's upper directory (`Upper`) back to the
    /// host on [`BUILD_OUTPUT_VSOCK_PORT`](crate::BUILD_OUTPUT_VSOCK_PORT).
    // [spec:ars:req:build.step.isolation]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_capture: Option<StepCapture>,
}

/// Which tree a build step VM captures and streams back to the host.
// [spec:ars:req:build.step.isolation]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepCapture {
    /// `@run` step: capture `/out` only.
    Out,
    /// `@system` step: capture the root overlay's upper directory.
    Upper,
}

fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Which stack unit a boot is, and the names that resolve in it.
// [spec:ars:def:stack.identity]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitGuest {
    pub stack: String,
    pub unit: String,
    /// The unit's own guest address, which its hostname resolves to.
    pub address: Ipv4Addr,
    pub links: Vec<HostsEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<ReadyCommand>,
    /// The networks it joins as a member.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NetworkGuest>,
    /// `eth0`'s MTU, set only when one of `networks` carries more than the
    /// tap does by default. Init first gives every route already through
    /// `eth0` the MTU `eth0` booted with, so that only the networks'
    /// routes carry more.
    // [spec:ars:req:network.guest+1]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Whether the host's stack grant permits interactive PTY exec over
    /// [`EXEC_VSOCK_PORT`](crate::EXEC_VSOCK_PORT).
    // [spec:ars:req:stack.exec.grant+1]
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_exec: bool,
}

/// One network a unit joins: a second address on `eth0`, a route for the
/// network's subnet through the tap's gateway from that address, and the
/// names it resolves on the network.
// [spec:ars:req:network.guest+1]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkGuest {
    /// The network's name, for messages.
    pub network: String,
    /// The member's address, added to `eth0` as a /32.
    pub address: Ipv4Addr,
    /// The network's subnet, `subnet/prefix`.
    pub subnet: Ipv4Addr,
    pub prefix: u8,
    /// The host's address on the unit's tap, which `eth0`'s own address
    /// reaches on its link.
    pub gateway: Ipv4Addr,
    pub mtu: u32,
    /// The member's own name and each link target's, as `/etc/hosts` lines
    /// written after the unit's own.
    pub hosts: Vec<HostsEntry>,
}

/// What init runs, as the unit's user, every `interval_secs` until it
/// exits zero, killing an attempt still running after `attempt_secs`.
// [spec:ars:req:stack.ready]
// [spec:ars:req:stack.ready.attempt]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyCommand {
    pub command: Vec<String>,
    pub interval_secs: u64,
    pub attempt_secs: u64,
    /// Go on after the first success, and tell the host how each attempt
    /// ended.
    // [spec:ars:req:network.balanced.live]
    #[serde(default, skip_serializing_if = "is_false")]
    pub keep_running: bool,
}

/// An `/etc/hosts` line: names that resolve to `address`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsEntry {
    pub address: Ipv4Addr,
    pub names: Vec<String>,
}

/// Guest listener exposed inside the VM for one scoped host-service bridge.
// [spec:ars:req:sandbox.bridges+1]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestEndpoint {
    Unix { path: String },
    Tcp { port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestVolume {
    pub label: String,
    pub guest_path: String,
    /// Set for stack volumes, which Linux guests alone attach. Unset, init
    /// leaves the root world-writable and sticky.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<VolumeRoot>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VmInfo {
    pub slot: String,
    pub host: String,
    /// The pinned image ref the root filesystem is.
    pub image: String,
    pub kernel: String,
    pub arsonist: String,
}

/// `/a/b` → `a/b`, the place a guest path's data lives on the cache disk.
pub fn cache_subdir(guest_path: &str) -> &str {
    guest_path.trim_start_matches('/')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner::{FileOwner, VolumeOwner};

    // [spec:ars:def:stack.identity/test]
    #[test]
    fn slot_configs_serialize_without_a_unit() {
        let json = r#"{"hostname":"h","dns":[],"env":[],"agent":["a"],"cache_paths":[],"files":[],"discard":false,"ssh_agent":false,"info":{"slot":"s","host":"h","image":"i","kernel":"k","arsonist":"0"}}"#;
        let slot: GuestConfig = serde_json::from_str(json).unwrap();
        assert_eq!(slot.unit, None);
        assert!(!serde_json::to_string(&slot).unwrap().contains(r#""unit""#));

        let unit = GuestConfig {
            unit: Some(UnitGuest {
                stack: "cicada".into(),
                unit: "ui".into(),
                address: Ipv4Addr::new(172, 31, 0, 14),
                links: vec![HostsEntry {
                    address: Ipv4Addr::new(172, 31, 0, 10),
                    names: vec!["server".into(), "ci.example.org".into()],
                }],
                ready: None,
                networks: vec![],
                mtu: None,
                allow_exec: false,
            }),
            ..slot
        };
        let json = serde_json::to_string(&unit).unwrap();
        assert!(json.contains(r#""unit":{"stack":"cicada","unit":"ui","address":"172.31.0.14","links":[{"address":"172.31.0.10","names":["server","ci.example.org"]}]}"#), "{json}");
        assert_eq!(serde_json::from_str::<GuestConfig>(&json).unwrap(), unit);
    }

    // [spec:ars:req:network.guest+1/test]
    #[test]
    fn a_member_carries_its_networks() {
        let member = UnitGuest {
            stack: "cicada".into(),
            unit: "server".into(),
            address: Ipv4Addr::new(172, 31, 0, 10),
            links: vec![],
            ready: None,
            networks: vec![NetworkGuest {
                network: "fdb".into(),
                address: Ipv4Addr::new(10, 77, 0, 2),
                subnet: Ipv4Addr::new(10, 77, 0, 0),
                prefix: 24,
                gateway: Ipv4Addr::new(172, 31, 0, 9),
                mtu: 1414,
                hosts: vec![HostsEntry {
                    address: Ipv4Addr::new(10, 77, 0, 2),
                    names: vec!["server.arson-1".into()],
                }],
            }],
            mtu: None,
            allow_exec: false,
        };
        let json = serde_json::to_string(&member).unwrap();
        assert!(
            json.ends_with(r#""networks":[{"network":"fdb","address":"10.77.0.2","subnet":"10.77.0.0","prefix":24,"gateway":"172.31.0.9","mtu":1414,"hosts":[{"address":"10.77.0.2","names":["server.arson-1"]}]}]}"#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<UnitGuest>(&json).unwrap(), member);
        let unit = r#"{"stack":"cicada","unit":"ui","address":"172.31.0.14","links":[]}"#;
        let unit = serde_json::from_str::<UnitGuest>(unit).unwrap();
        assert_eq!((unit.networks, unit.mtu), (vec![], None));

        let mut jumbo = member;
        jumbo.networks[0].mtu = 8914;
        jumbo.mtu = Some(8914);
        let json = serde_json::to_string(&jumbo).unwrap();
        assert!(json.ends_with(r#"]}],"mtu":8914}"#), "{json}");
        assert_eq!(serde_json::from_str::<UnitGuest>(&json).unwrap(), jumbo);
    }

    // [spec:ars:req:stack.volumes/test]
    #[test]
    fn sandbox_volumes_serialize_without_a_root() {
        let volume = GuestVolume {
            label: "av-0123456789abc".into(),
            guest_path: "/var/lib/cicada".into(),
            root: None,
        };
        let json = serde_json::to_string(&volume).unwrap();
        assert_eq!(
            json,
            r#"{"label":"av-0123456789abc","guest_path":"/var/lib/cicada"}"#
        );
        assert_eq!(serde_json::from_str::<GuestVolume>(&json).unwrap(), volume);
        let app = VolumeOwner::Id(FileOwner {
            uid: 10001,
            gid: 10002,
        });
        for (owner, text) in [(VolumeOwner::ImageUser, "image"), (app, "10001:10002")] {
            let volume = GuestVolume {
                root: Some(VolumeRoot { owner, mode: 0o700 }),
                ..volume.clone()
            };
            let json = serde_json::to_string(&volume).unwrap();
            assert!(json.ends_with(&format!(r#""root":{{"owner":"{text}","mode":448}}}}"#)));
            assert_eq!(serde_json::from_str::<GuestVolume>(&json).unwrap(), volume);
        }
    }

    // [spec:ars:req:sandbox.bridges+1/test]
    #[test]
    fn guest_endpoints_are_tagged_by_kind() {
        let unix = GuestEndpoint::Unix {
            path: "/run/mcp.sock".into(),
        };
        let json = serde_json::to_string(&unix).unwrap();
        assert_eq!(json, r#"{"kind":"unix","path":"/run/mcp.sock"}"#);
        assert_eq!(serde_json::from_str::<GuestEndpoint>(&json).unwrap(), unix);
        assert_eq!(
            serde_json::from_str::<GuestEndpoint>(r#"{"kind":"tcp","port":4400}"#).unwrap(),
            GuestEndpoint::Tcp { port: 4400 }
        );
        assert!(
            serde_json::from_str::<GuestEndpoint>(r#"{"kind":"tcp","port":1,"host":"x"}"#).is_err()
        );
    }

    // [spec:ars:req:macos-linux.guest-init.poweroff/test]
    // [spec:ars:req:macos-linux.guest-init.vsock-drain/test]
    #[test]
    fn power_off_defaults_false_and_round_trips() -> Result<(), String> {
        struct Observed {
            default_power_off: bool,
            default_omits_key: bool,
            enabled_power_off: bool,
            enabled_has_key: bool,
            drain_port: u32,
            drain_ack: &'static [u8],
        }
        fn produce() -> Observed {
            let json = r#"{"hostname":"h","dns":[],"env":[],"agent":["a"],"cache_paths":[],"files":[],"discard":false,"ssh_agent":false,"info":{"slot":"s","host":"h","image":"i","kernel":"k","arsonist":"0"}}"#;
            let default_cfg: GuestConfig = serde_json::from_str(json).unwrap();
            let default_json = serde_json::to_string(&default_cfg).unwrap();
            let mut enabled = default_cfg.clone();
            enabled.power_off = true;
            let enabled_json = serde_json::to_string(&enabled).unwrap();
            let reparsed: GuestConfig = serde_json::from_str(&enabled_json).unwrap();
            Observed {
                default_power_off: default_cfg.power_off,
                default_omits_key: !default_json.contains(r#""power_off""#),
                enabled_power_off: reparsed.power_off,
                enabled_has_key: enabled_json.contains(r#""power_off":true"#),
                drain_port: crate::DRAIN_VSOCK_PORT,
                drain_ack: crate::DRAIN_ACK,
            }
        }
        fn check(
            Observed {
                default_power_off,
                default_omits_key,
                enabled_power_off,
                enabled_has_key,
                drain_port,
                drain_ack,
            }: Observed,
        ) -> Result<(), String> {
            if default_power_off {
                return Err("default power_off must be false".into());
            }
            if !default_omits_key {
                return Err("default serialization must omit power_off".into());
            }
            if !enabled_power_off || !enabled_has_key {
                return Err("enabled power_off did not round-trip".into());
            }
            if drain_port != 1020 || drain_ack != b"ok\n" {
                return Err(format!("unexpected drain port/ack: {drain_port}"));
            }
            Ok(())
        }
        check(produce())
    }
}
