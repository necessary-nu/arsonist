//! A TUN device opened with a virtio-net header and segmentation offload,
//! so that reads and writes carry super-packets of up to 64 KiB.

use std::{
    fs::{File, OpenOptions},
    io,
    os::fd::AsRawFd,
};

const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const TUN_F_CSUM: libc::c_uint = 0x01;
const TUN_F_TSO4: libc::c_uint = 0x02;
const TUN_F_TSO6: libc::c_uint = 0x04;
const TUN_F_USO4: libc::c_uint = 0x20;
const TUN_F_USO6: libc::c_uint = 0x40;
const IFF_TAP: libc::c_short = 0x0002;

#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct Tun {
    pub file: File,
    pub uso: bool,
}

fn ifreq(name: &str, flags: libc::c_short) -> io::Result<IfReq> {
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags,
        _pad: [0; 22],
    };
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::other("interface name too long"));
    }
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    Ok(req)
}

fn open_dev(name: &str, flags: libc::c_short) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    let mut req = ifreq(name, flags)?;
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

impl Tun {
    /// Opens `name` with TSO4, TSO6 and, when the kernel has it (6.2+),
    /// USO. `uso` asks for USO; the result says whether it was enabled.
    pub fn open(name: &str, uso: bool) -> io::Result<Self> {
        let file = open_dev(name, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR)?;
        let base = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
        let mut with_uso = false;
        if uso
            && unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    TUNSETOFFLOAD,
                    (base | TUN_F_USO4 | TUN_F_USO6) as libc::c_ulong,
                )
            } == 0
        {
            with_uso = true;
        } else if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD, base as libc::c_ulong) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            file,
            uso: with_uso,
        })
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let flags = if on {
            flags | libc::O_NONBLOCK
        } else {
            flags & !libc::O_NONBLOCK
        };
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            uso: self.uso,
        })
    }
}

/// Opens a plain TAP device (no virtio header, no offloads) in the network
/// namespace at `netns`, returning to the caller's namespace afterwards.
pub fn open_tap_in(netns: &str, name: &str) -> io::Result<File> {
    let own = File::open("/proc/thread-self/ns/net")?;
    let target = File::open(netns)?;
    if unsafe { libc::setns(target.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let tap = open_dev(name, IFF_TAP | IFF_NO_PI);
    if unsafe { libc::setns(own.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
        return Err(io::Error::last_os_error());
    }
    tap
}

pub fn read(fd: &File, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

pub fn write(fd: &File, buf: &[u8]) -> io::Result<usize> {
    let n = unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Waits until `fd` is readable or `timeout` passes (None: forever).
pub fn wait_readable(fd: &File, timeout: Option<std::time::Duration>) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ts = timeout.map(|d| libc::timespec {
        tv_sec: d.as_secs() as libc::time_t,
        tv_nsec: d.subsec_nanos() as libc::c_long,
    });
    let tsp = ts.as_ref().map_or(std::ptr::null(), |t| t as *const _);
    let r = unsafe { libc::ppoll(&mut pfd, 1, tsp, std::ptr::null()) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(e);
    }
    Ok(r > 0)
}
