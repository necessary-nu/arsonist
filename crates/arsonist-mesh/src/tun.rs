//! The mesh's TUN device, opened with a virtio-net header and
//! segmentation offload, so that reads and writes carry super-packets of
//! up to 64 KiB.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::time::Duration;

use anyhow::{Context, Result};
use arsonist_base::cmd::Cmd;

use super::reverse_path;

const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;
const TUNSETIFF: libc::Ioctl = 0x4004_54ca;
const TUNSETOFFLOAD: libc::Ioctl = 0x4004_54d0;
const TUN_F_CSUM: libc::c_uint = 0x01;
const TUN_F_TSO4: libc::c_uint = 0x02;
const TUN_F_TSO6: libc::c_uint = 0x04;
const TUN_F_USO4: libc::c_uint = 0x20;
const TUN_F_USO6: libc::c_uint = 0x40;

#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct Tun {
    file: File,
    /// Whether the kernel took UDP segmentation offload (Linux 6.2+), so
    /// that UDP datagrams may be coalesced too.
    pub uso: bool,
}

impl Tun {
    /// Creates `name` with a virtio-net header and TCP segmentation
    /// offload, and UDP segmentation offload where the kernel has it. It
    /// fails if another process holds a device of that name.
    // [spec:ars:req:network.throughput]
    pub fn open(name: &str) -> Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            anyhow::bail!("{name:?} is not an interface name");
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .context("opening /dev/net/tun")?;
        let mut req = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: IFF_TUN | IFF_NO_PI | IFF_VNET_HDR,
            _pad: [0; 22],
        };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        // SAFETY: TUNSETIFF reads and writes an ifreq, which `req` is laid
        // out as, on a descriptor this function owns.
        if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut req) } < 0 {
            return Err(io::Error::last_os_error()).with_context(|| format!("creating {name}"));
        }
        let base = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
        let offload = |flags: libc::c_uint| {
            // SAFETY: TUNSETOFFLOAD takes its flags by value.
            unsafe { libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD, flags as libc::c_ulong) == 0 }
        };
        let uso = offload(base | TUN_F_USO4 | TUN_F_USO6);
        if !uso && !offload(base) {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("enabling segmentation offload on {name}"));
        }
        Ok(Self { file, uso })
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            uso: self.uso,
        })
    }

    pub fn set_nonblocking(&self) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        // SAFETY: plain fcntl calls on a descriptor this owns.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Reads one frame: a virtio header and a packet.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `buf` is valid for `buf.len()` bytes of writes.
        let n = unsafe { libc::read(self.file.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    /// Writes one frame: a virtio header and a packet.
    pub fn write(&self, frame: &[u8]) -> io::Result<usize> {
        // SAFETY: `frame` is valid for `frame.len()` bytes of reads.
        let n = unsafe { libc::write(self.file.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    pub fn wait_readable(&self, timeout: Duration) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut pfd, 1, ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(e)
            };
        }
        Ok(r > 0)
    }
}

/// Brings `name` up at `mtu`, with no IPv6 of its own: networks are IPv4,
/// and a link-local address would only send router solicitations into it.
/// The kernel's reverse-path filter is off on it ([`super::reverse_path`]).
pub fn bring_up(name: &str, mtu: u32) -> Result<()> {
    let ipv6 = format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6");
    if fs::exists(&ipv6).unwrap_or(false) {
        fs::write(&ipv6, "1").with_context(|| format!("writing {ipv6}"))?;
    }
    reverse_path::turn_off(name)?;
    Cmd::new("ip")
        .args(["link", "set", "dev", name, "mtu", &mtu.to_string(), "up"])
        .run()?;
    Ok(())
}
