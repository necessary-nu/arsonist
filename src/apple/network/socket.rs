use std::{
    io,
    net::SocketAddrV4,
    os::fd::{AsRawFd, OwnedFd},
};

use anyhow::{Context, Result, ensure};
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, FdFlag, OFlag, fcntl},
    sys::socket::{self, AddressFamily, SockFlag, SockType, SockaddrIn},
};

pub(super) fn connect(index: u32, destination: SocketAddrV4, kind: SockType) -> Result<OwnedFd> {
    ensure!(index != 0, "an unbound egress socket is forbidden");
    ensure!(
        matches!(kind, SockType::Stream | SockType::Datagram),
        "unsupported egress socket type"
    );
    let fd = socket::socket(AddressFamily::Inet, kind, SockFlag::empty(), None)?;
    fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    fcntl(&fd, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
    let size = size_of_val(&index) as libc::socklen_t;
    // SAFETY: fd is live, and the option uses a pointer to a uint of the stated size.
    ensure!(
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                (&index as *const libc::c_uint).cast(),
                size,
            )
        } == 0,
        "binding the egress interface: {}",
        io::Error::last_os_error()
    );
    let mut actual = 0u32;
    let mut actual_size = size;
    // SAFETY: Both output pointers refer to initialized writable values of the specified sizes.
    ensure!(
        unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                (&mut actual as *mut u32).cast(),
                &mut actual_size,
            )
        } == 0,
        "checking the egress interface: {}",
        io::Error::last_os_error()
    );
    ensure!(
        actual_size == size && actual == index,
        "egress interface binding did not hold"
    );
    match socket::connect(fd.as_raw_fd(), &SockaddrIn::from(destination)) {
        Ok(()) | Err(Errno::EINPROGRESS) => Ok(fd),
        Err(error) => Err(error).context("starting the egress connection"),
    }
}
