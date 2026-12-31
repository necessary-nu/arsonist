//! What the host tells a guest: the boot protocol it shares with the
//! separate guest init, `arsonist-init`, which is the `arsonist-boot`
//! crate, re-exported here.

pub use arsonist_boot::{
    BOOT_PROTOCOL_VERSION, CACHE_LABEL, CLOCK_VSOCK_PORT, EXEC_VSOCK_PORT, ExecStart,
    ExecWireFrame, FAILED_MESSAGE, FileOwner, GuestConfig, GuestFile, HostsEntry, INITRAMFS_CONFIG,
    INITRAMFS_DIR, NetworkGuest, OwnerError, READY_MESSAGE, READY_VSOCK_PORT, ReadyCommand,
    SCRATCH_LABEL, SSH_AGENT_PORT, SSH_AUTH_SOCK, UnitGuest, VM_INFO_PATH, VmInfo, VolumeOwner,
    VolumeRoot, answer_clock, cache_subdir, read_exec_frame, write_exec_frame,
};
