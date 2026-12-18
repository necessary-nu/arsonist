use std::process::ExitCode;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod linux;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod vm;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("crabapple: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run() -> anyhow::Result<()> {
    use anyhow::{Context, bail, ensure};

    // [spec:ars:req:crabapple.confinement.identity]
    // The App Sandbox is the jail. Without the network.server entitlement it
    // refuses every listening socket, so one that binds means no sandbox.
    ensure!(
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).is_err(),
        "not running in the App Sandbox; package it with package.sh"
    );
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match &args[..] {
        [init] if init == "--init" => Ok(()),
        [path] if !path.to_string_lossy().starts_with('-') => {
            let path = std::path::Path::new(path);
            let config = serde_json::from_slice(
                &std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
            )
            .with_context(|| format!("parsing {}", path.display()))?;
            vm::run(&config)
        }
        _ => bail!(
            "usage: crabapple <{}> | crabapple --init",
            crabapple::CONFIG_FILE
        ),
    }
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn run() -> anyhow::Result<()> {
    anyhow::bail!("Crabapple runs on Apple silicon Macs")
}
