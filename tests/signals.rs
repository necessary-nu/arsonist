//! SIGCHLD is process-wide; unrelated child processes must not share this test harness.
#![cfg(target_os = "macos")]

use arsonist::signals::{self, Signals};
use nix::sys::signal::Signal;
use std::{process::Command, time::Duration};

#[test]
fn child_exit_wakes_signal_wait() {
    let signals = Signals::block(&[Signal::SIGCHLD]).unwrap();
    assert_eq!(signals.wait(Some(Duration::ZERO)).unwrap(), None);
    let mut child = signals::unblocked(&mut Command::new("/usr/bin/true"))
        .spawn()
        .unwrap();
    assert_eq!(
        signals.wait(Some(Duration::from_secs(5))).unwrap(),
        Some(Signal::SIGCHLD)
    );
    assert!(child.wait().unwrap().success());
    assert_eq!(signals.wait(Some(Duration::ZERO)).unwrap(), None);

    for _ in 0..2 {
        let mut child = signals::unblocked(&mut Command::new("/usr/bin/true"))
            .spawn()
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
    for _ in 0..2 {
        assert_eq!(
            signals.wait(Some(Duration::from_secs(5))).unwrap(),
            Some(Signal::SIGCHLD)
        );
    }
    assert_eq!(signals.wait(Some(Duration::ZERO)).unwrap(), None);
}
