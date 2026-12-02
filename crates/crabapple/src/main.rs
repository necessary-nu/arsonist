fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("crabapple: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut control = None;
    let mut network = None;
    let mut supervisor = None;
    while let Some(flag) = args.next() {
        if flag == "--help" {
            println!("crabapple --control-fd FD --network-fd FD --supervisor-uid UID");
            return Ok(());
        }
        let value = args
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))?;
        match flag.as_str() {
            "--control-fd" if control.is_none() => control = Some(value.parse::<i32>()?),
            "--network-fd" if network.is_none() => network = Some(value.parse::<i32>()?),
            "--supervisor-uid" if supervisor.is_none() => supervisor = Some(value.parse::<u32>()?),
            _ => anyhow::bail!("unknown or repeated argument {flag}"),
        }
    }
    let endpoints = (
        control.ok_or_else(|| anyhow::anyhow!("--control-fd required"))?,
        network.ok_or_else(|| anyhow::anyhow!("--network-fd required"))?,
        supervisor.ok_or_else(|| anyhow::anyhow!("--supervisor-uid required"))?,
    );
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        use std::os::fd::{FromRawFd, OwnedFd};
        anyhow::ensure!(
            endpoints.0 > 2 && endpoints.1 > 2 && endpoints.0 != endpoints.1,
            "control and network must be distinct inherited descriptors"
        );
        for descriptor in [endpoints.0, endpoints.1] {
            // SAFETY: F_GETFD checks validity without taking ownership or changing the descriptor.
            anyhow::ensure!(
                unsafe { libc::fcntl(descriptor, libc::F_GETFD) } >= 0,
                "invalid inherited descriptor: {}",
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: These distinct valid descriptors were inherited by this fresh process;
        // no Rust owner exists for them until this transfer.
        let (control, network) = unsafe {
            (
                OwnedFd::from_raw_fd(endpoints.0),
                OwnedFd::from_raw_fd(endpoints.1),
            )
        };
        crabapple::executor::run(control, network, endpoints.2)
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let _ = endpoints;
        anyhow::bail!("Crabapple requires macOS on Apple silicon")
    }
}
