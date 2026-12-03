#![cfg(all(
    target_os = "macos",
    target_arch = "aarch64",
    not(feature = "vm-tests")
))]

use std::{
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            net::{UnixDatagram, UnixStream},
            process::CommandExt,
        },
    },
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn ordinary_executor_refuses_before_reading_input() {
    // SAFETY: getuid only reads the current identity; the test never changes credentials.
    for claimed_uid in [unsafe { libc::getuid() }, 0] {
        refuse(claimed_uid);
    }
}

fn refuse(claimed_uid: u32) {
    let (mut control, mut worker_control) = UnixStream::pair().unwrap();
    let (_network, worker_network) = UnixDatagram::pair().unwrap();
    let descriptors = [worker_control.as_raw_fd(), worker_network.as_raw_fd()];
    // SAFETY: Read-only identity queries; this test never changes credentials.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    assert!(uid > 0 && uid == euid);
    let input = b"invalid launch JSON\n";
    control.write_all(input).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_crabapple"));
    command
        .args([
            "--control-fd",
            &descriptors[0].to_string(),
            "--network-fd",
            &descriptors[1].to_string(),
            "--supervisor-uid",
            &claimed_uid.to_string(),
        ])
        .env_clear()
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: The post-fork closure only changes descriptor flags with fcntl.
    unsafe {
        command.pre_exec(move || {
            for descriptor in descriptors {
                if libc::fcntl(descriptor, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the executor did not refuse promptly");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("authenticated root supervisor") || error.contains("expected supervisor"),
        "{error}"
    );
    worker_control.set_nonblocking(true).unwrap();
    let mut unread = vec![0; input.len()];
    worker_control.read_exact(&mut unread).unwrap();
    assert_eq!(unread, input);
}
