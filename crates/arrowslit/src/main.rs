//! Standalone `arrowslit` executable: validates one JSON boot config, from a
//! file or (`arrowslit -`) the first line of stdin, and runs one HCS compute
//! system until it stops.

use std::process::ExitCode;

#[cfg(windows)]
fn run() -> anyhow::Result<i32> {
    use std::sync::atomic::{AtomicBool, Ordering};

    use anyhow::{Context, bail};
    use arrowslit::confinement::apply_boot_dacl;
    use arrowslit::hcs::{HcsApi, ProcessNotStarted, verify_host_ready};
    use arrowslit::{CONFIG_FROM_STDIN, Config, Mode, read_config_line, read_files};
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
        bail!("usage: arrowslit [--check | <vm.json> | {CONFIG_FROM_STDIN}]");
    };
    if arg == "--check" {
        verify_host_ready()?;
        return Ok(0);
    }

    // Through the global stdin buffer, which keeps what follows the config
    // and files for the container process's stdin relay; a reader of its own
    // would swallow those bytes. Released before the relay locks it.
    let (cfg, files) = {
        let mut stdin = std::io::stdin().lock();
        let cfg: Config = if arg == CONFIG_FROM_STDIN {
            read_config_line(&mut stdin)?
        } else {
            let raw = std::fs::read(&arg)
                .with_context(|| format!("reading {}", std::path::Path::new(&arg).display()))?;
            serde_json::from_slice(&raw).context("parsing arrowslit config")?
        };
        cfg.validate()?;
        let files = read_files(&mut stdin, cfg.files)?;
        (cfg, files)
    };

    // SAFETY: `on_ctrl` matches Win32 `PHANDLER_ROUTINE` and only sets an AtomicBool.
    unsafe {
        SetConsoleCtrlHandler(Some(on_ctrl), 1);
    }

    let api = HcsApi::load()?;
    let system = api.create(&cfg)?;
    system.start()?;

    for disk in &cfg.hot_attach_vhdxs {
        apply_boot_dacl(&disk.path, &cfg.vm_id)?;
        system.hot_attach_vhdx(disk.lun, &disk.path, disk.read_only)?;
    }

    if cfg.mode == Mode::WindowsContainer
        && let Some(proc_params) = &cfg.container_process
    {
        // [spec:ars:req:arrowslit.container.files]
        if !files.is_empty() {
            system.unpack_files(&files, &STOP)?;
        }
        drop(files);
        // A process that never started exits as a shell reports one.
        let code = match system.run_process_with_stdio(&proc_params.to_string(), &STOP) {
            Ok(code) => code,
            Err(err) => match err.downcast_ref::<ProcessNotStarted>() {
                Some(unstarted) => {
                    eprintln!("arrowslit: {err:#}");
                    unstarted.status()
                }
                None => return Err(err),
            },
        };
        let _ = system.shutdown();
        if !system.wait_exit(15_000)? {
            let _ = system.terminate();
        }
        return Ok(code);
    }

    loop {
        if system.wait_exit(250)? {
            return Ok(0);
        }
        if STOP.load(Ordering::Acquire) {
            if let Some(save_path) = &cfg.save_state {
                if let Some(parent) = save_path.parent() {
                    apply_boot_dacl(parent, &cfg.vm_id)?;
                }
                system.pause()?;
                system.save(save_path)?;
                return Ok(0);
            }
            let _ = system.shutdown();
            if !system.wait_exit(30_000)? {
                let _ = system.terminate();
            }
            return Ok(0);
        }
    }
}

#[cfg(not(windows))]
fn run() -> anyhow::Result<i32> {
    let mut args = std::env::args_os().skip(1);
    if let Some(arg) = args.next()
        && arg == "--validate"
        && let Some(path) = args.next()
    {
        let raw = std::fs::read(&path)?;
        let cfg: arrowslit::Config = serde_json::from_slice(&raw)?;
        cfg.validate()?;
        return Ok(0);
    }
    anyhow::bail!("arrowslit requires Windows x86_64 with Hyper-V HCS")
}

// [spec:ars:req:arrowslit.executor.process]
fn main() -> ExitCode {
    match run() {
        Ok(0) => ExitCode::SUCCESS,
        Ok(code) => ExitCode::from((code & 0xff).max(1) as u8),
        Err(err) => {
            eprintln!("arrowslit: {err:#}");
            ExitCode::FAILURE
        }
    }
}
