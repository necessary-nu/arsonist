use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use objc2::AnyThread;
use objc2_foundation::{NSString, NSURL};
use objc2_virtualization::VZDiskImageStorageDeviceAttachment;
use serde::Deserialize;

mod network;
pub use network::record as network;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    forbidden_files: Vec<PathBuf>,
    signal_pid: i32,
    tcp_port: u16,
}

pub fn record(directory: &Path, phase: &str) -> Result<()> {
    let input = match File::open(directory.join("confinement-test.json")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = vec![];
    input.take(65537).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 65536,
        "confinement fixture exceeds its bound"
    );
    let input: Input = serde_json::from_slice(&bytes)?;
    ensure!(
        input.forbidden_files.len() == 2 && input.signal_pid > 1 && input.tcp_port > 0,
        "invalid confinement fixture"
    );
    let reads: Vec<_> = input
        .forbidden_files
        .iter()
        .map(|path| errno(File::open(path)))
        .collect();
    let writes: Vec<_> = input
        .forbidden_files
        .iter()
        .map(|path| errno(OpenOptions::new().write(true).open(path)))
        .collect();
    // SAFETY: The unprivileged harness owns this live child and installed SIG_IGN before exec.
    let signal = unsafe { libc::kill(input.signal_pid, libc::SIGUSR1) };
    let signal_error = if signal == 0 {
        0
    } else {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    };
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, input.tcp_port));
    let connect = errno(TcpStream::connect_timeout(&address, Duration::from_secs(2)));
    let bind4 = errno(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)));
    let bind6 = errno(TcpListener::bind((Ipv6Addr::LOCALHOST, 0)));
    let allowed = directory.join("confinement-allowed.img");
    let allowed_read = errno(File::open(&allowed));
    let allowed_write = errno(OpenOptions::new().write(true).open(&allowed));
    let mut disk_access = vec![];
    for path in [&input.forbidden_files[0], &allowed] {
        let path = path.to_str().context("non-UTF8 fixture path")?;
        // SAFETY: This runs on the VM's main thread. These identical synthetic disks are never booted or written.
        let attachment = unsafe {
            VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                VZDiskImageStorageDeviceAttachment::alloc(),
                &NSURL::fileURLWithPath(&NSString::from_str(path)),
                true,
            )
        };
        disk_access.push(serde_json::json!({
            "opened": attachment.is_ok(),
            "error": attachment.err().map(|error| error.to_string()),
        }));
    }
    let result = serde_json::json!({
        "phase": phase, "reads": reads, "writes": writes, "signal": signal_error,
        "connect": connect, "bind4": bind4, "bind6": bind6,
        "allowed_read": allowed_read, "allowed_write": allowed_write,
        "disk_access": disk_access,
        "stderr": stderr_access(),
    });
    let mut output = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join("confinement-results.jsonl"))?;
    serde_json::to_writer(&mut output, &result)?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    Ok(())
}

fn stderr_access() -> serde_json::Value {
    let mut byte = 0u8;
    // SAFETY: Both reads use one writable byte. pread cannot wait for terminal input;
    // read on a write-only descriptor must fail without consuming anything.
    let (access, result) = unsafe {
        let access = libc::fcntl(libc::STDERR_FILENO, libc::F_GETFL) & libc::O_ACCMODE;
        let result = if access == libc::O_WRONLY {
            libc::read(libc::STDERR_FILENO, (&mut byte as *mut u8).cast(), 1)
        } else {
            libc::pread(libc::STDERR_FILENO, (&mut byte as *mut u8).cast(), 1, 0)
        };
        (access, result)
    };
    let read_error = if result < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    let write_error = errno(io::stderr().write_all(b"crabapple stderr write control\n"));
    serde_json::json!({"access": access, "read": read_error, "write": write_error})
}

fn errno<T>(result: io::Result<T>) -> i32 {
    result
        .err()
        .map(|error| error.raw_os_error().unwrap_or(-1))
        .unwrap_or(0)
}
