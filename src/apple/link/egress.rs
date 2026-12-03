use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream},
    os::fd::AsFd,
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use nix::poll::{PollFd, PollFlags, poll};
use smoltcp::{
    iface::{SocketHandle, SocketSet},
    socket::tcp,
    time::Duration as StackDuration,
};

use super::policy::TcpRoute;

const MAX_FLOWS: usize = 128;
const BUFFER: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Egress {
    flows: Vec<Flow>,
}

struct Flow {
    destination: SocketAddrV4,
    handle: SocketHandle,
    host: Option<TcpStream>,
    connected: bool,
    started: Instant,
    host_eof: bool,
    guest_eof: bool,
}

impl Egress {
    pub fn admit(
        &mut self,
        route: TcpRoute,
        guest: Ipv4Addr,
        sockets: &mut SocketSet<'static>,
        connect: impl FnOnce(SocketAddrV4) -> Result<TcpStream>,
    ) -> bool {
        if self.flows.iter().any(|flow| {
            let socket = sockets.get::<tcp::Socket>(flow.handle);
            flow.destination == route.destination
                && (socket.remote_endpoint() == Some((guest, route.source_port).into())
                    || socket.is_listening())
        }) {
            return true;
        }
        if !route.syn || self.flows.len() >= MAX_FLOWS {
            return false;
        }
        let host = match connect(route.destination) {
            Ok(host) => host,
            Err(error) => {
                log::debug!("guest TCP egress denied or unavailable: {error:#}");
                return false;
            }
        };
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; BUFFER]),
            tcp::SocketBuffer::new(vec![0; BUFFER]),
        );
        socket.set_timeout(Some(StackDuration::from_secs(30)));
        socket.set_keep_alive(Some(StackDuration::from_secs(5)));
        if socket
            .listen((*route.destination.ip(), route.destination.port()))
            .is_err()
        {
            return false;
        }
        self.flows.push(Flow {
            destination: route.destination,
            handle: sockets.add(socket),
            host: Some(host),
            connected: false,
            started: Instant::now(),
            host_eof: false,
            guest_eof: false,
        });
        true
    }

    pub fn poll(&mut self, sockets: &mut SocketSet<'static>) {
        self.flows.retain_mut(|flow| {
            let socket = sockets.get_mut::<tcp::Socket>(flow.handle);
            if let Err(error) = flow.forward(socket) {
                log::debug!("closing guest TCP egress: {error:#}");
                socket.abort();
                flow.host = None;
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
            self.host = None;
            return Ok(());
        }
        let Some(host) = &mut self.host else {
            return Ok(());
        };
        if !self.connected {
            ensure!(
                self.started.elapsed() < CONNECT_TIMEOUT,
                "upstream TCP connect timed out"
            );
            if poll(&mut [PollFd::new(host.as_fd(), PollFlags::POLLOUT)], 0u8)? == 0 {
                return Ok(());
            }
            if let Some(error) = host.take_error()? {
                return Err(error.into());
            }
            host.peer_addr()?;
            self.connected = true;
        }
        if matches!(socket.state(), tcp::State::Listen | tcp::State::SynReceived) {
            ensure!(
                self.started.elapsed() < CONNECT_TIMEOUT,
                "guest TCP handshake timed out"
            );
            return Ok(());
        }
        if socket.can_recv() {
            socket.recv(|bytes| match host.write(bytes) {
                Ok(0) => (0, Err(io::Error::from(io::ErrorKind::WriteZero))),
                Ok(count) => (count, Ok(())),
                Err(error) if transient(&error) => (0, Ok(())),
                Err(error) => (0, Err(error)),
            })??;
        }
        if !self.guest_eof && !socket.may_recv() {
            host.shutdown(Shutdown::Write)?;
            self.guest_eof = true;
        }
        if !self.host_eof && socket.can_send() {
            self.host_eof = socket.send(|bytes| match host.read(bytes) {
                Ok(count) => (count, Ok(count == 0)),
                Err(error) if transient(&error) => (0, Ok(false)),
                Err(error) => (0, Err(error)),
            })??;
            if self.host_eof {
                socket.close();
            }
        }
        Ok(())
    }
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests;
