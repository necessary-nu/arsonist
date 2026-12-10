//! `arsonist-init`, PID 1 of every Linux guest arsonist boots. The host
//! copies this static program into each boot's initramfs as `/init`, with
//! the boot's configuration beside it, and init shares nothing with the
//! host but the boot protocol in `arsonist-boot`.

// [spec:ars:req:runtime.boot.init-scope]
#[cfg(target_os = "linux")]
mod guest;
#[cfg(target_os = "linux")]
mod log;
#[cfg(target_os = "linux")]
mod signals;
#[cfg(target_os = "linux")]
mod user;

use std::process::ExitCode;

/// Anything but PID 1 only answers `--version`: init's first act is to
/// mount over the root it finds, and its last to reboot the machine.
fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 {
        guest::main();
    }
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("{}", version());
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "arsonist-init is the init of arsonist's Linux guests and runs only as their PID 1; \
         arsonist boots it"
    );
    ExitCode::from(2)
}

fn version() -> String {
    format!(
        "arsonist-init {} (boot protocol {})",
        env!("CARGO_PKG_VERSION"),
        arsonist_boot::BOOT_PROTOCOL_VERSION
    )
}
