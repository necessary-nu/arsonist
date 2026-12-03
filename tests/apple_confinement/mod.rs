#![cfg(all(
    target_os = "macos",
    target_arch = "aarch64",
    feature = "macos-vm-tests"
))]

use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, Write},
    os::fd::{AsRawFd, FromRawFd},
    path::Path,
    process::{Command, ExitStatus},
};

use anyhow::{Context, Result, ensure};

mod resources;
pub use resources::verify;

const CANARY: &str = "inherited-descriptor-canary";
pub(super) const ENV_CANARY: &str = "ARSONIST_EXECUTOR_HOST_ENV_CANARY";
pub(super) const INPUT: &str = "ARSONIST_TEST_CONFINEMENT_INPUT";

pub fn seed_environment() -> Option<ExitStatus> {
    if std::env::var(ENV_CANARY).as_deref() == Ok("synthetic host secret") {
        return None;
    }
    let fixture = resources::Fixture::new();
    let mut stderr = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(fixture.manifest.with_file_name("host-stderr"))
        .unwrap();
    stderr.write_all(b"synthetic host log secret\n").unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(std::env::args_os().skip(1))
        .env(ENV_CANARY, "synthetic host secret")
        .env(INPUT, &fixture.manifest)
        .stderr(stderr.try_clone().unwrap())
        .status()
        .unwrap();
    stderr.rewind().unwrap();
    let mut output = String::new();
    stderr
        .take(1024 * 1024)
        .read_to_string(&mut output)
        .unwrap();
    assert!(output.starts_with("synthetic host log secret\n"));
    eprint!("{output}");
    Some(status)
}

pub fn canary(state: &Path) -> File {
    let path = state.join(CANARY);
    std::fs::write(&path, b"synthetic host descriptor").unwrap();
    let file = File::open(path).unwrap();
    // SAFETY: F_DUPFD creates a fresh descriptor without CLOEXEC; only that duplicate is owned below.
    let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 128) };
    assert!(raw >= 128, "{}", std::io::Error::last_os_error());
    // SAFETY: The successful duplication returned a fresh, valid descriptor.
    let inherited = unsafe { File::from_raw_fd(raw) };
    let control = Command::new("/bin/cat")
        .arg(format!("/dev/fd/{raw}"))
        .output()
        .unwrap();
    assert!(control.status.success());
    assert_eq!(control.stdout, b"synthetic host descriptor");
    inherited
}

pub fn inspect(executable: &Path, supervisor: i32) -> Result<()> {
    let mut children = [0i32; 128];
    let bytes = std::mem::size_of_val(&children) as i32;
    // SAFETY: The output buffer is writable for exactly bytes bytes; only our children are queried.
    let count =
        unsafe { libc::proc_listchildpids(supervisor, children.as_mut_ptr().cast(), bytes) };
    ensure!(
        count > 0 && (count as usize) < children.len(),
        "cannot enumerate executor children"
    );
    let executable = std::fs::canonicalize(executable)?;
    let mut matches = Vec::new();
    for pid in &children[..count as usize] {
        let mut path = [0u8; 4096];
        // SAFETY: proc_pidpath writes at most the provided buffer size.
        let length =
            unsafe { libc::proc_pidpath(*pid, path.as_mut_ptr().cast(), path.len() as u32) };
        if length > 0 {
            let end = path
                .iter()
                .position(|&b| b == 0)
                .context("unterminated process path")?;
            let path = Path::new(std::str::from_utf8(&path[..end])?);
            if std::fs::canonicalize(path)? == executable {
                matches.push(*pid);
            }
        }
    }
    ensure!(
        matches.len() == 1,
        "expected one live executor child, found {matches:?}"
    );
    let pid = matches[0];
    ensure!(
        environment_contains_canary(supervisor)?,
        "host environment canary was not installed"
    );
    ensure!(
        !environment_contains_canary(pid)?,
        "host environment leaked into executor"
    );
    let mut entries = vec![
        libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0
        };
        1024
    ];
    let bytes = std::mem::size_of_val(entries.as_slice()) as i32;
    // SAFETY: proc_pidinfo receives a correctly sized array of proc_fdinfo.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            entries.as_mut_ptr().cast(),
            bytes,
        )
    };
    let entry_size = std::mem::size_of::<libc::proc_fdinfo>();
    ensure!(
        written > 0 && written < bytes && (written as usize).is_multiple_of(entry_size),
        "cannot enumerate executor descriptors"
    );
    let mut sockets = 0;
    for entry in &entries[..written as usize / entry_size] {
        // Darwin's sys/proc_info.h specifies these flavors; both results start with proc_fileinfo.
        let flavor = match entry.proc_fdtype as i32 {
            libc::PROX_FDTYPE_VNODE => 2,
            libc::PROX_FDTYPE_SOCKET => 3,
            _ => continue,
        };
        let mut info = [0u8; 4096];
        // SAFETY: The buffer is writable; its size exceeds both supported kernel result structures.
        let written = unsafe {
            libc::proc_pidfdinfo(
                pid,
                entry.proc_fd,
                flavor,
                info.as_mut_ptr().cast(),
                info.len() as i32,
            )
        };
        ensure!(
            written >= 24 && written < info.len() as i32,
            "cannot inspect executor descriptor {}",
            entry.proc_fd
        );
        let info = &info[..written as usize];
        ensure!(
            !info
                .windows(CANARY.len())
                .any(|bytes| bytes == CANARY.as_bytes()),
            "host descriptor leaked into executor"
        );
        if flavor == 3 {
            sockets += 1;
            // proc_fileinfo.fi_status follows fi_openflags; PROC_FP_CLEXEC is bit 1.
            let status = u32::from_ne_bytes(info[4..8].try_into().unwrap());
            ensure!(
                status & 2 != 0,
                "executor socket {} can leak through helper exec",
                entry.proc_fd
            );
        }
    }
    ensure!(
        sockets >= 2,
        "executor control and network sockets were not observed"
    );
    Ok(())
}

fn environment_contains_canary(pid: i32) -> Result<bool> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size = 0usize;
    // SAFETY: This read-only process query uses null output to obtain the required buffer size.
    let result = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    ensure!(
        result == 0 && size > 0 && size <= 4 * 1024 * 1024,
        "cannot size executor environment: {}",
        std::io::Error::last_os_error()
    );
    let mut data = vec![0u8; size];
    // SAFETY: The output buffer has exactly size writable bytes; no kernel value is changed.
    let result = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            data.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    ensure!(
        result == 0 && size <= data.len(),
        "cannot inspect executor environment"
    );
    Ok(data[..size]
        .windows(ENV_CANARY.len())
        .any(|bytes| bytes == ENV_CANARY.as_bytes()))
}
