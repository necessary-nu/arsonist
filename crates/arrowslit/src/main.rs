//! Standalone `arrowslit` executable: validates one JSON boot config and runs
//! one HCS compute system until it stops.

use std::process::ExitCode;

#[cfg(windows)]
fn run() -> anyhow::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};

    use anyhow::{Context, bail};
    use arrowslit::Config;
    use arrowslit::hcs::{HcsApi, verify_host_ready};
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    };

    static STOP: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn on_ctrl(ctrl_type: u32) -> i32 {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => {
                STOP.store(true, Ordering::Release);
                1
            }
            _ => 0,
        }
    }

    let mut args = std::env::args_os().skip(1);
    let Some(arg) = args.next() else {
        bail!("usage: arrowslit [--check | <vm.json>]");
    };
    if arg == "--check" {
        return verify_host_ready();
    }

    let raw = std::fs::read(&arg)
        .with_context(|| format!("reading {}", std::path::Path::new(&arg).display()))?;
    let cfg: Config = serde_json::from_slice(&raw).context("parsing arrowslit config")?;
    cfg.validate()?;

    // SAFETY: `on_ctrl` matches Win32 `PHANDLER_ROUTINE` and only sets an AtomicBool.
    unsafe {
        SetConsoleCtrlHandler(Some(on_ctrl), 1);
    }

    let api = HcsApi::load()?;
    let system = api.create(&cfg)?;
    system.start()?;

    loop {
        if system.wait_exit(250)? {
            return Ok(());
        }
        if STOP.load(Ordering::Acquire) {
            if let Some(save_path) = &cfg.save_state {
                system.save(save_path)?;
                return Ok(());
            }
            let _ = system.shutdown();
            if !system.wait_exit(30_000)? {
                let _ = system.terminate();
            }
            return Ok(());
        }
    }
}

#[cfg(not(windows))]
fn run() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if let Some(arg) = args.next()
        && arg == "--validate"
        && let Some(path) = args.next()
    {
        let raw = std::fs::read(&path)?;
        let cfg: arrowslit::Config = serde_json::from_slice(&raw)?;
        cfg.validate()?;
        return Ok(());
    }
    anyhow::bail!("arrowslit requires Windows x86_64 with Hyper-V HCS")
}

// [spec:ars:req:arrowslit.executor.process]
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("arrowslit: {err:#}");
            ExitCode::FAILURE
        }
    }
}
