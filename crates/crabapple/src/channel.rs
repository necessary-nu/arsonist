use crate::protocol::MAX_FRAME;
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    io::{Read, Write},
    mem::{offset_of, size_of},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    thread,
    time::{Duration, Instant},
};

pub enum Frame {
    Pending,
    Closed,
    Message(Vec<u8>),
}

pub struct Channel {
    stream: UnixStream,
    buffered: Vec<u8>,
}

pub fn connected_socket(fd: i32, kind: i32) -> Result<OwnedFd> {
    ensure!(fd > 2, "communication descriptors must not be standard IO");
    // SAFETY: fcntl checks the supplied number. Only its new duplicate becomes an OwnedFd.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    ensure!(
        duplicate >= 0,
        "invalid communication descriptor: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: The successful fcntl call returned a new, uniquely owned descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(duplicate) };
    let mut actual_kind = 0i32;
    let mut size = size_of::<i32>() as libc::socklen_t;
    // SAFETY: Both output pointers refer to correctly sized, writable storage.
    ensure!(
        unsafe {
            libc::getsockopt(
                duplicate,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut actual_kind as *mut i32).cast(),
                &mut size,
            )
        } == 0
            && actual_kind == kind,
        "unexpected communication socket type"
    );
    unnamed_endpoint(duplicate, false)?;
    unnamed_endpoint(duplicate, true)?;
    Ok(owned)
}

fn unnamed_endpoint(fd: i32, local: bool) -> Result<()> {
    // SAFETY: Zero is a valid initialized representation for this C address storage.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut size = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: Both queries receive the writable address buffer and its actual size.
    let status = unsafe {
        if local {
            libc::getsockname(
                fd,
                (&mut address as *mut libc::sockaddr_storage).cast(),
                &mut size,
            )
        } else {
            libc::getpeername(
                fd,
                (&mut address as *mut libc::sockaddr_storage).cast(),
                &mut size,
            )
        }
    };
    ensure!(
        status == 0,
        "cannot inspect connected communication socket: {}",
        std::io::Error::last_os_error()
    );
    let path_offset = offset_of!(libc::sockaddr_un, sun_path);
    let unnamed = size as usize == path_offset;
    #[cfg(target_os = "macos")]
    let unnamed = unnamed
        || (size as usize == size_of::<libc::sockaddr>() && {
            // Darwin pads unnamed socketpair addresses to sizeof(sockaddr). The padding must be empty.
            // SAFETY: This exact sockaddr size is within initialized sockaddr_storage.
            let padding = unsafe {
                std::slice::from_raw_parts(
                    (&address as *const libc::sockaddr_storage)
                        .cast::<u8>()
                        .add(path_offset),
                    size as usize - path_offset,
                )
            };
            padding.iter().all(|&byte| byte == 0)
        });
    ensure!(
        address.ss_family as i32 == libc::AF_UNIX && unnamed,
        "communication requires an unnamed Unix socket pair"
    );
    Ok(())
}

impl Channel {
    // [spec:ars:req:crabapple.executor.control]
    pub fn inherited(fd: i32, expected_supervisor: u32) -> Result<Self> {
        let socket = connected_socket(fd, libc::SOCK_STREAM)?;
        #[cfg(target_os = "macos")]
        let uid = {
            let mut uid = 0;
            let mut gid = 0;
            // SAFETY: socket is a connected Unix socket; the outputs are valid uid/gid storage.
            ensure!(
                unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } == 0,
                "cannot authenticate supervisor"
            );
            uid
        };
        #[cfg(target_os = "linux")]
        let uid = {
            let mut credentials = libc::ucred {
                pid: 0,
                uid: 0,
                gid: 0,
            };
            let mut size = size_of::<libc::ucred>() as libc::socklen_t;
            // SAFETY: SO_PEERCRED writes one ucred to the supplied, sized buffer.
            ensure!(
                unsafe {
                    libc::getsockopt(
                        socket.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_PEERCRED,
                        (&mut credentials as *mut libc::ucred).cast(),
                        &mut size,
                    )
                } == 0,
                "cannot authenticate supervisor"
            );
            credentials.uid
        };
        ensure!(
            uid == expected_supervisor,
            "control peer is not the expected supervisor"
        );
        let stream = UnixStream::from(socket);
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            buffered: Vec::new(),
        })
    }

    pub fn poll(&mut self) -> Result<Frame> {
        loop {
            if let Some(end) = self.buffered.iter().position(|&b| b == b'\n') {
                ensure!(end <= MAX_FRAME, "control frame exceeds limit");
                let mut frame: Vec<_> = self.buffered.drain(..=end).collect();
                frame.pop();
                return Ok(Frame::Message(frame));
            }
            ensure!(
                self.buffered.len() <= MAX_FRAME,
                "control frame exceeds limit"
            );
            let mut bytes = [0; 4096];
            match self.stream.read(&mut bytes) {
                Ok(0) if self.buffered.is_empty() => return Ok(Frame::Closed),
                Ok(0) => bail!("truncated control frame"),
                Ok(count) => self.buffered.extend_from_slice(&bytes[..count]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(Frame::Pending),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub fn receive(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.poll()? {
                Frame::Message(bytes) => return Ok(bytes),
                Frame::Closed => bail!("control session closed before configuration"),
                Frame::Pending => {}
            }
            ensure!(Instant::now() < deadline, "configuration timed out");
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn send(&mut self, event: &impl Serialize) -> Result<()> {
        let mut bytes = serde_json::to_vec(event)?;
        ensure!(
            bytes.len() <= MAX_FRAME,
            "event exceeds control frame limit"
        );
        bytes.push(b'\n');
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut remaining = bytes.as_slice();
        while !remaining.is_empty() {
            match self.stream.write(remaining) {
                Ok(0) => bail!("control session cannot accept events"),
                Ok(count) => remaining = &remaining[count..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    ensure!(Instant::now() < deadline, "control event write timed out");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("control session lost"),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Channel, UnixStream) {
        let (worker, parent) = UnixStream::pair().unwrap();
        // SAFETY: getuid is a read-only identity query.
        let channel = Channel::inherited(worker.as_raw_fd(), unsafe { libc::getuid() }).unwrap();
        (channel, parent)
    }

    // [spec:ars:req:crabapple.executor.control/test]
    #[test]
    fn peer_identity_and_socket_type_are_enforced() {
        let (worker, _parent) = UnixStream::pair().unwrap();
        assert!(Channel::inherited(worker.as_raw_fd(), u32::MAX).is_err());
        assert!(connected_socket(worker.as_raw_fd(), libc::SOCK_DGRAM).is_err());
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(Channel::inherited(file.as_raw_fd(), 0).is_err());
    }

    // [spec:ars:req:crabapple.executor.control/test]
    #[test]
    fn named_sockets_cannot_authorize_a_boot() {
        use std::{os::unix::net::UnixListener, time::SystemTime};

        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("crabapple-{}-{nonce}", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        assert!(connected_socket(listener.as_raw_fd(), libc::SOCK_STREAM).is_err());
        let client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        for endpoint in [&client, &server] {
            // SAFETY: getuid is a read-only identity query.
            let failure = Channel::inherited(endpoint.as_raw_fd(), unsafe { libc::getuid() })
                .err()
                .expect("a matching UID must not authenticate either end of a named connection");
            assert!(
                failure.to_string().contains("unnamed Unix socket pair"),
                "{failure:#}"
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn network_endpoint_requires_both_ends_to_be_unnamed() {
        use std::{os::unix::net::UnixDatagram, time::SystemTime};

        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("crabapple-network-{}-{nonce}", std::process::id()));
        let named = UnixDatagram::bind(&path).unwrap();
        let (left, right) = UnixDatagram::pair().unwrap();
        for endpoint in [&left, &right] {
            connected_socket(endpoint.as_raw_fd(), libc::SOCK_DGRAM).unwrap();
        }
        left.connect(&path).unwrap();
        let error = connected_socket(left.as_raw_fd(), libc::SOCK_DGRAM).unwrap_err();
        assert!(
            error.to_string().contains("unnamed Unix socket pair"),
            "{error:#}"
        );
        let second_path = path.with_extension("peer");
        let second = UnixDatagram::bind(&second_path).unwrap();
        named.connect(&second_path).unwrap();
        second.connect(&path).unwrap();
        for endpoint in [&named, &second] {
            let error = connected_socket(endpoint.as_raw_fd(), libc::SOCK_DGRAM).unwrap_err();
            assert!(
                error.to_string().contains("unnamed Unix socket pair"),
                "{error:#}"
            );
        }
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(second_path).unwrap();
    }

    // [spec:ars:req:crabapple.executor.config/test]
    #[test]
    fn framing_bounds_partial_and_coalesced_messages() {
        let (mut channel, mut parent) = pair();
        parent.write_all(b"{\"a\":").unwrap();
        assert!(matches!(channel.poll().unwrap(), Frame::Pending));
        parent.write_all(b"1}\n{}\n").unwrap();
        assert!(matches!(channel.poll().unwrap(), Frame::Message(v) if v == b"{\"a\":1}"));
        assert!(matches!(channel.poll().unwrap(), Frame::Message(v) if v == b"{}"));
        parent.write_all(b"unfinished").unwrap();
        drop(parent);
        assert!(channel.poll().is_err());
        let (mut channel, mut parent) = pair();
        parent.set_nonblocking(true).unwrap();
        let chunk = [b'x'; 4096];
        let mut rejected = false;
        for _ in 0..32 {
            let _ = parent.write(&chunk);
            if channel.poll().is_err() {
                rejected = true;
                break;
            }
        }
        assert!(rejected);
    }
}
