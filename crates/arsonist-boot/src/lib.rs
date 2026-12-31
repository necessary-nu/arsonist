//! The boot protocol between arsonist and its Linux guest init: the guest
//! configuration the host writes into each boot's initramfs, where it
//! writes it, and the vsock ports and stdio framing the two talk over once
//! the guest runs, with the guest's end of that framing and both ends of
//! the clock's.
//!
//! Host and init are separate programs and can be built apart, so the
//! protocol carries [`BOOT_PROTOCOL_VERSION`].

mod clock;
mod config;
mod exec;
mod note;
mod owner;
mod relay;
mod stdio;

pub use clock::{CLOCK_VSOCK_PORT, ClockOffset, answer_clock, ask_clock};
pub use config::{
    GuestConfig, GuestEndpoint, GuestVolume, HostsEntry, NetworkGuest, ReadyCommand, StepCapture,
    UnitGuest, VmInfo, cache_subdir,
};
pub use exec::{EXEC_VSOCK_PORT, ExecStart, ExecWireFrame, read_exec_frame, write_exec_frame};
pub use note::{BootNote, NT_BOOT_PROTOCOL, boot_protocol_of};
pub use owner::{FileOwner, GuestFile, OwnerError, VolumeOwner, VolumeRoot};
pub use relay::{relay_child_stdio, status_code};
pub use stdio::{MAX_FRAME, StdioFrame, read_frame, write_frame};

/// Host and init MUST agree on this before a boot; the init carries it as a
/// [`BootNote`]. Bump it whenever either side would misread what the other
/// writes: the guest configuration, the initramfs layout, the vsock ports
/// or the stdio framing. An init that ignores a field the host writes
/// misreads it too: one that ignored a unit's networks would boot the
/// member without them. 2 added a unit's networks; 3 a member's `eth0`
/// MTU; 4 `power_off` and `DRAIN_VSOCK_PORT` for non-Firecracker VMMs; 5 a
/// ready command that keeps running and [`FAILED_MESSAGE`]; 6
/// [`CLOCK_VSOCK_PORT`]; 7 [`StepCapture`], [`BUILD_OUTPUT_VSOCK_PORT`], and
/// [`BUILD_SCRATCH_DIR`]; 8 [`EXEC_VSOCK_PORT`] and interactive PTY exec.
pub const BOOT_PROTOCOL_VERSION: u32 = 8;

/// Where the initramfs holds the config and the shared files.
pub const INITRAMFS_DIR: &str = "arsonist";
pub const INITRAMFS_CONFIG: &str = "arsonist/config.json";

/// The ext4 labels the guest finds its writable drives by. The image is the
/// one erofs drive. Labels rather than /dev/vdX, so nothing depends on the
/// order Firecracker attaches drives in.
pub const SCRATCH_LABEL: &str = "arsonist-scratch";
pub const CACHE_LABEL: &str = "arsonist-cache";

/// Where the guest leaves [`VmInfo`] for jobs to read.
pub const VM_INFO_PATH: &str = "/run/arsonist/vm.json";

/// The ssh agent's socket in the guest, which init bridges to the host's
/// agent on vsock port [`SSH_AGENT_PORT`].
pub const SSH_AUTH_SOCK: &str = "/run/arsonist/ssh-agent.sock";
pub const SSH_AGENT_PORT: u32 = 1022;

/// Non-overlay ext4 folder provided inside every Linux guest for in-place
/// image build steps that need an overlayfs upperdir.
pub const BUILD_SCRATCH_DIR: &str = "/run/arsonist/build-scratch";

/// Host vsock port where init streams a build step's output tar (`/out` or
/// overlay upperdir) when [`GuestConfig::step_capture`] is set.
pub const BUILD_OUTPUT_VSOCK_PORT: u32 = 1019;

/// Host connects here when `power_off` is set to request a graceful drain
/// without x86 Ctrl-Alt-Del; init writes [`DRAIN_ACK`] and delivers one
/// `SIGTERM` to the guest process.
// [spec:ars:req:macos-linux.guest-init.vsock-drain]
pub const DRAIN_VSOCK_PORT: u32 = 1020;
pub const DRAIN_ACK: &[u8] = b"ok\n";

/// Init connects here and writes [`READY_MESSAGE`] once a unit's ready
/// command has exited zero. Readiness travels over vsock so that the
/// command needs no network path to the host.
pub const READY_VSOCK_PORT: u32 = 1021;
pub const READY_MESSAGE: &[u8] = b"ready\n";
/// What init writes there instead for each attempt that failed, once the
/// command has exited zero, when [`ReadyCommand::keep_running`] is set.
/// Every attempt then gets a connection of its own.
// [spec:ars:req:network.balanced.live]
pub const FAILED_MESSAGE: &[u8] = b"failed\n";

/// The guest's stdio, framed as [`StdioFrame`]s.
pub const STDIO_VSOCK_PORT: u32 = 1023;
/// First vsock port for scoped host-service bridges (`1024 + index`).
pub const BRIDGE_VSOCK_BASE: u32 = 1024;
