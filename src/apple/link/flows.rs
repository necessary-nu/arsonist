//! TCP connections with the guest, each ended in the host's stack and
//! carried on to a socket of the host's own: the guest's out through the
//! uplink, and the host's in to the guest's control and ssh agent ports.

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream},
    os::{fd::AsFd, unix::net::UnixStream},
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use nix::poll::{PollFd, PollFlags, poll};
use smoltcp::{
    iface::{Interface, SocketHandle, SocketSet},
    socket::tcp,
    time::Duration as StackDuration,
};

use super::policy::TcpRoute;

const MAX_FLOWS: usize = 128;
const BUFFER: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Where a flow's bytes go on the host. Both are nonblocking; the TCP one
/// may still be connecting. `Probe` only verifies the TCP handshake.
pub(super) enum Upstream {
    Tcp(TcpStream),
    Unix(UnixStream),
    Probe,
}

impl Upstream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(bytes),
            Self::Unix(stream) => stream.read(bytes),
            Self::Probe => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(bytes),
            Self::Unix(stream) => stream.write(bytes),
            Self::Probe => Ok(bytes.len()),
        }
    }

    fn shutdown_write(&self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.shutdown(Shutdown::Write),
            Self::Unix(stream) => stream.shutdown(Shutdown::Write),
            Self::Probe => Ok(()),
        }
    }

    fn connected(&self) -> Result<bool> {
        let Self::Tcp(stream) = self else {
            return Ok(true);
        };
        if poll(&mut [PollFd::new(stream.as_fd(), PollFlags::POLLOUT)], 0u8)? == 0 {
            return Ok(false);
        }
        if let Some(error) = stream.take_error()? {
            return Err(error.into());
        }
        stream.peer_addr()?;
        Ok(true)
    }
}

#[derive(Default)]
pub(super) struct Flows {
    flows: Vec<Flow>,
    limit: Option<usize>,
}

impl Flows {
    pub(super) fn set_limit(&mut self, limit: usize) {
        self.limit = Some(limit);
    }

    fn limit(&self) -> usize {
        self.limit.unwrap_or(MAX_FLOWS)
    }
}

struct Flow {
    destination: SocketAddrV4,
    handle: SocketHandle,
    upstream: Option<Upstream>,
    connected: bool,
    started: Instant,
    upstream_eof: bool,
    guest_eof: bool,
}

impl Flows {
    /// Whether the frame `route` came from belongs to a flow, making one
    /// for a SYN that `connect` finds somewhere to go.
    pub fn admit(
        &mut self,
        route: TcpRoute,
        guest: Ipv4Addr,
        sockets: &mut SocketSet<'static>,
        connect: impl FnOnce(SocketAddrV4) -> Result<Upstream>,
    ) -> bool {
        if self.flows.iter().any(|flow| {
            let socket = sockets.get::<tcp::Socket>(flow.handle);
            flow.destination == route.destination
                && (socket.remote_endpoint() == Some((guest, route.source_port).into())
                    || socket.is_listening())
        }) {
            return true;
        }
        if !route.syn || self.flows.len() >= self.limit() {
            return false;
        }
        let upstream = match connect(route.destination) {
            Ok(upstream) => upstream,
            Err(error) => {
                log::debug!("guest TCP to {} refused: {error:#}", route.destination);
                return false;
            }
        };
        let mut socket = socket();
        if socket
            .listen((*route.destination.ip(), route.destination.port()))
            .is_err()
        {
            return false;
        }
        self.push(route.destination, sockets.add(socket), upstream);
        true
    }

    /// Connect from `local`, the gateway's side, to the guest's `remote`,
    /// carrying it to `upstream`. A refused or unanswered connection's flow
    /// is gone from [`Flows::contains`].
    pub fn dial(
        &mut self,
        interface: &mut Interface,
        sockets: &mut SocketSet<'static>,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        upstream: Upstream,
    ) -> Result<SocketHandle> {
        ensure!(
            self.flows.len() < self.limit(),
            "too many connections with the guest"
        );
        let mut socket = socket();
        socket.connect(interface.context(), remote, local)?;
        let handle = sockets.add(socket);
        self.push(local, handle, upstream);
        Ok(handle)
    }

    pub fn contains(&self, handle: SocketHandle) -> bool {
        self.flows.iter().any(|flow| flow.handle == handle)
    }

    pub fn abort(&mut self, handle: SocketHandle, sockets: &mut SocketSet<'static>) {
        if let Some(pos) = self.flows.iter().position(|flow| flow.handle == handle) {
            self.flows.remove(pos);
            sockets.get_mut::<tcp::Socket>(handle).abort();
            sockets.remove(handle);
        }
    }

    fn push(&mut self, destination: SocketAddrV4, handle: SocketHandle, upstream: Upstream) {
        self.flows.push(Flow {
            destination,
            handle,
            upstream: Some(upstream),
            connected: false,
            started: Instant::now(),
            upstream_eof: false,
            guest_eof: false,
        });
    }

    pub fn poll(&mut self, sockets: &mut SocketSet<'static>) {
        self.flows.retain_mut(|flow| {
            let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
            if let Err(error) = flow.forward(socket) {
                log::debug!("closing guest TCP to {}: {error:#}", flow.destination);
                socket.abort();
                flow.upstream = None;
            }
            if socket.state() == tcp::State::Closed && socket.local_endpoint().is_none() {
                sockets.remove(flow.handle);
                false
            } else {
                true
            }
        });
    }
}

impl Flow {
    fn forward(&mut self, socket: &mut tcp::Socket<'_>) -> Result<()> {
        if matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait) {
            self.upstream = None;
            return Ok(());
        }
        let Some(upstream) = &mut self.upstream else {
            return Ok(());
        };
        if !self.connected {
            ensure!(
                self.started.elapsed() < CONNECT_TIMEOUT,
                "connecting upstream timed out"
            );
            if !upstream.connected()? {
                return Ok(());
            }
            self.connected = true;
        }
        if matches!(
            socket.state(),
            tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent
        ) {
            ensure!(
                self.started.elapsed() < CONNECT_TIMEOUT,
                "the handshake with the guest timed out"
            );
            return Ok(());
        }
        if socket.can_recv() {
            socket.recv(|bytes| match upstream.write(bytes) {
                Ok(0) => (0, Err(io::Error::from(io::ErrorKind::WriteZero))),
                Ok(count) => (count, Ok(())),
                Err(error) if transient(&error) => (0, Ok(())),
                Err(error) => (0, Err(error)),
            })??;
        }
        if !self.guest_eof && !socket.may_recv() {
            upstream.shutdown_write()?;
            self.guest_eof = true;
        }
        if !self.upstream_eof && socket.can_send() {
            self.upstream_eof = socket.send(|bytes| match upstream.read(bytes) {
                Ok(count) => (count, Ok(count == 0)),
                Err(error) if transient(&error) => (0, Ok(false)),
                Err(error) => (0, Err(error)),
            })??;
            if self.upstream_eof {
                socket.close();
            }
        }
        Ok(())
    }
}

fn socket() -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; BUFFER]),
        tcp::SocketBuffer::new(vec![0; BUFFER]),
    );
    socket.set_timeout(Some(StackDuration::from_secs(30)));
    socket.set_keep_alive(Some(StackDuration::from_secs(5)));
    socket
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests;
