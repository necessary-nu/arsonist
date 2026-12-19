//! Connections to the host over vsock: the ssh agent's socket and the
//! scoped host-service bridges, each guest client carried to its host port.
//! Init's threads outlive the agent's processes, which the wind-down kills,
//! and end with the VM.

use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::thread;

use anyhow::{Context, Result};
use arsonist_boot::{
    BRIDGE_VSOCK_BASE, DRAIN_ACK, DRAIN_VSOCK_PORT, GuestEndpoint, SSH_AGENT_PORT, SSH_AUTH_SOCK,
};
use nix::sys::signal::{Signal, kill};
use nix::sys::socket::{
    AddressFamily, Backlog, Shutdown, SockFlag, SockType, VsockAddr, accept4, bind, connect,
    listen, shutdown, socket,
};
use nix::unistd::Pid;

use crate::warn;

/// Listen at [`SSH_AUTH_SOCK`] and carry each connection to the host's
/// agent over vsock.
// [spec:ars:req:runtime.guest.ssh-agent]
pub(super) fn bridge_ssh_agent() -> Result<()> {
    let listener = UnixListener::bind(SSH_AUTH_SOCK)
        .with_context(|| format!("listening at {SSH_AUTH_SOCK}"))?;
    // Allow non-root OCI users inside the guest to connect to the bridged agent.
    fs::set_permissions(SSH_AUTH_SOCK, fs::Permissions::from_mode(0o666))?;
    thread::spawn(move || {
        for client in listener.incoming() {
            match client {
                Ok(client) => {
                    thread::spawn(move || {
                        if let Err(e) = carry_to_vsock(client.into(), SSH_AGENT_PORT) {
                            warn!("ssh agent: {e:#}");
                        }
                    });
                }
                Err(e) => warn!("ssh agent: {e}"),
            }
        }
    });
    Ok(())
}

/// Listen on [`DRAIN_VSOCK_PORT`] and deliver `SIGTERM` to PID 1 on each
/// host connection so VMMs without x86 Ctrl-Alt-Del trigger the same
/// single-SIGTERM drain path.
// [spec:ars:req:macos-linux.guest-init.vsock-drain]
pub(super) fn start_vsock_drain() -> Result<()> {
    let listener = socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .context("creating vsock drain socket")?;
    bind(
        listener.as_raw_fd(),
        &VsockAddr::new(libc::VMADDR_CID_ANY, DRAIN_VSOCK_PORT),
    )
    .with_context(|| format!("binding vsock drain port {DRAIN_VSOCK_PORT}"))?;
    listen(&listener, Backlog::new(4).expect("valid backlog"))
        .context("listening on vsock drain port")?;
    thread::spawn(move || {
        loop {
            match accept4(&listener, SockFlag::SOCK_CLOEXEC) {
                Ok(fd) => {
                    let mut conn = File::from(fd);
                    let _ = conn.write_all(DRAIN_ACK);
                    drop(conn);
                    let _ = kill(Pid::this(), Signal::SIGTERM);
                }
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => {
                    warn!("vsock drain accept: {e}");
                    break;
                }
            }
        }
    });
    Ok(())
}

pub(super) fn connect_vsock(port: u32) -> Result<File> {
    let host = socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    connect(
        host.as_raw_fd(),
        &VsockAddr::new(libc::VMADDR_CID_HOST, port),
    )
    .with_context(|| format!("connecting to host vsock port {port}"))?;
    Ok(File::from(host))
}

/// Copy both ways between a guest client's socket and a new connection to
/// the host's vsock `port`, half-closing each side as the other ends.
fn carry_to_vsock(client: OwnedFd, port: u32) -> Result<()> {
    let host = connect_vsock(port)?;
    let client = File::from(client);
    let (mut from_client, mut to_client) = (client.try_clone()?, client);
    let (mut from_host, mut to_host) = (host.try_clone()?, host);
    let upstream = thread::spawn(move || {
        let _ = io::copy(&mut from_client, &mut to_host);
        let _ = shutdown(to_host.as_raw_fd(), Shutdown::Write);
    });
    let _ = io::copy(&mut from_host, &mut to_client);
    let _ = shutdown(to_client.as_raw_fd(), Shutdown::Write);
    let _ = upstream.join();
    Ok(())
}

/// Listen at each bridge's guest endpoint, a mode-0666 Unix socket or
/// `127.0.0.1:port`, and carry its clients to vsock port
/// `BRIDGE_VSOCK_BASE + index`.
// [spec:ars:req:sandbox.bridges+1]
pub(super) fn start_vsock_bridges(bridges: &[GuestEndpoint]) -> Result<()> {
    for (index, endpoint) in bridges.iter().enumerate() {
        let port = BRIDGE_VSOCK_BASE + index as u32;
        match endpoint {
            GuestEndpoint::Unix { path } => {
                let p = Path::new(path);
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent)?;
                }
                let _ = fs::remove_file(p);
                let listener = UnixListener::bind(p)
                    .with_context(|| format!("binding guest bridge socket {path}"))?;
                // Allow non-root OCI users inside the guest to connect.
                fs::set_permissions(p, fs::Permissions::from_mode(0o666))?;
                thread::spawn(move || carry_each(listener.incoming(), index, port));
            }
            GuestEndpoint::Tcp { port: guest_port } => {
                let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, *guest_port);
                let listener = TcpListener::bind(address)
                    .with_context(|| format!("binding guest bridge port {address}"))?;
                thread::spawn(move || carry_each(listener.incoming(), index, port));
            }
        }
    }
    Ok(())
}

fn carry_each<S: Into<OwnedFd> + Send + 'static>(
    clients: impl Iterator<Item = io::Result<S>>,
    index: usize,
    port: u32,
) {
    for client in clients.flatten() {
        thread::spawn(move || {
            if let Err(e) = carry_to_vsock(client.into(), port) {
                warn!("bridge {index}: {e:#}");
            }
        });
    }
}
