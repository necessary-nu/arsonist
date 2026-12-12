//! The publish proxy's half of a connection: opening it to the unit from
//! the client's own address, and passing bytes both ways with splice(2),
//! which moves them between the two sockets through a pipe without copying
//! them through the proxy.

use std::io;
use std::net::{Shutdown, SocketAddr, SocketAddrV4, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpSocket;

/// The most one splice call moves: a default pipe's capacity.
const CHUNK: usize = 64 * 1024;

fn check(ret: libc::c_int) -> io::Result<libc::c_int> {
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ret)
}

fn set_option(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `value` outlives the call and its size is passed with it.
    check(unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    })
    .map(drop)
}

/// Whether this process may open sockets from addresses not its own,
/// which takes CAP_NET_ADMIN or CAP_NET_RAW.
// [spec:ars:req:stack.network.tls]
pub fn can_be_transparent() -> io::Result<()> {
    let socket = TcpSocket::new_v4()?;
    set_option(socket.as_raw_fd(), libc::SOL_IP, libc::IP_TRANSPARENT, 1)
}

/// A connection to `target` from `client`, so that the unit sees the
/// client's address and port as a plain publish's translation would show
/// them. The address is never the proxy's own: IP_TRANSPARENT lets the
/// socket bind it, and the unit's answers are routed back to the proxy.
/// Should the client's port be taken, as when one client reaches two of the
/// host's addresses from one port, the kernel picks another.
// [spec:ars:req:stack.network.tls]
pub async fn connect_as(
    client: SocketAddrV4,
    target: SocketAddrV4,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let attempt = |port| async move {
        let socket = TcpSocket::new_v4()?;
        set_option(socket.as_raw_fd(), libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
        socket.set_reuseaddr(true)?;
        socket.set_nodelay(true)?;
        socket.set_keepalive(true)?;
        socket.bind(SocketAddr::V4(SocketAddrV4::new(*client.ip(), port)))?;
        socket.connect(SocketAddr::V4(target)).await
    };
    let connect = async {
        match attempt(client.port()).await {
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EADDRINUSE | libc::EADDRNOTAVAIL)
                ) =>
            {
                attempt(0).await
            }
            other => other,
        }
    };
    let stream = tokio::time::timeout(timeout, connect)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    stream.into_std()
}

/// One direction's pipe, holding what was read from one socket and not
/// yet written to the other.
struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
    held: usize,
}

impl Pipe {
    fn new() -> io::Result<Pipe> {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe2 writes.
        check(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) })?;
        // SAFETY: pipe2 succeeded, so both are open descriptors we own.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        Ok(Pipe {
            read,
            write,
            held: 0,
        })
    }
}

fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    // SAFETY: both are open descriptors; null offsets suit pipes and sockets.
    let n = unsafe {
        libc::splice(
            from,
            std::ptr::null_mut(),
            to,
            std::ptr::null_mut(),
            len,
            flags,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

/// Moves everything `from` sends to `to` until `from` closes its side,
/// then closes `to`'s side for writing, as `from` did.
async fn pump(from: &AsyncFd<TcpStream>, to: &AsyncFd<TcpStream>) -> io::Result<()> {
    let mut pipe = Pipe::new()?;
    loop {
        if pipe.held == 0 {
            let n = from
                .async_io(Interest::READABLE, |s| {
                    splice(s.as_raw_fd(), pipe.write.as_raw_fd(), CHUNK)
                })
                .await?;
            if n == 0 {
                return match to.get_ref().shutdown(Shutdown::Write) {
                    Err(e) if e.kind() != io::ErrorKind::NotConnected => Err(e),
                    _ => Ok(()),
                };
            }
            pipe.held = n;
        }
        let held = pipe.held;
        let n = to
            .async_io(Interest::WRITABLE, |s| {
                splice(pipe.read.as_raw_fd(), s.as_raw_fd(), held)
            })
            .await?;
        pipe.held -= n;
    }
}

fn watch(stream: TcpStream) -> io::Result<AsyncFd<TcpStream>> {
    // SAFETY: a TcpStream owns its descriptor, which stays open and the
    // same until the AsyncFd that owns the stream drops it.
    unsafe { AsyncFd::register(stream) }.map_err(io::Error::from)
}

/// Passes bytes between `client` and `unit` both ways, `first` (what was
/// read from the client to route it) before the rest, until both sides
/// have closed. An error on either side resets both.
// [spec:ars:req:stack.network.tls]
pub async fn relay(client: TcpStream, unit: TcpStream, first: &[u8]) -> io::Result<()> {
    client.set_nodelay(true)?;
    // A client gone without a word would otherwise hold its unit's
    // connection open for as long as the unit lets it.
    set_option(client.as_raw_fd(), libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    let client = watch(client)?;
    let unit = watch(unit)?;
    let mut sent = 0;
    while sent < first.len() {
        sent += unit
            .async_io(Interest::WRITABLE, |mut s| {
                io::Write::write(&mut s, &first[sent..])
            })
            .await?;
    }
    let both = tokio::try_join!(pump(&client, &unit), pump(&unit, &client));
    if both.is_err() {
        for s in [&client, &unit] {
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: `linger` outlives the call and its size is passed with it.
            let _ = check(unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&raw const linger).cast(),
                    size_of::<libc::linger>() as libc::socklen_t,
                )
            });
        }
    }
    both.map(drop)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;

    fn pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (far, _) = listener.accept().unwrap();
        (near, far)
    }

    // [spec:ars:req:stack.network.tls/test]
    #[test]
    fn relay_carries_both_ways_and_half_closes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (mut client, client_side) = pair(&listener);
        let (unit_side, mut unit) = pair(&listener);
        for s in [&client_side, &unit_side] {
            s.set_nonblocking(true).unwrap();
        }
        let relaying = std::thread::spawn(move || {
            runtime.block_on(relay(client_side, unit_side, b"hello first, "))
        });
        let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let sending = big.clone();
        let writer = std::thread::spawn(move || {
            client.write_all(&sending).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut answer = vec![];
            client.read_to_end(&mut answer).unwrap();
            answer
        });
        let mut got = vec![];
        unit.read_to_end(&mut got).unwrap();
        assert_eq!(&got[..13], b"hello first, ");
        assert!(
            got[13..] == big[..],
            "the stream arrives whole and in order"
        );
        unit.write_all(b"and back").unwrap();
        unit.shutdown(Shutdown::Write).unwrap();
        assert_eq!(writer.join().unwrap(), b"and back");
        relaying.join().unwrap().unwrap();
    }
}
