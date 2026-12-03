mod harness;
mod peer;
mod service;
mod verdict;
mod worker;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{io::Write, path::Path, process::Command};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    mode: String,
    directory: Option<String>,
    hardware_model: Option<String>,
    forbidden_files: Vec<String>,
    signal_pid: i32,
    tcp_port: u16,
    network_fd: i32,
    inherited_file_fd: i32,
    residue_path: Option<String>,
    disk_probe_path: String,
    seconds: u64,
}

fn emit(value: Value) -> Result<()> {
    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, &value)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

pub fn run() -> Result<()> {
    // SAFETY: These identity queries have no preconditions or side effects.
    let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
    ensure!(uid != 0 && uid == euid, "privileged tests are prohibited");
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("package") => {
            let destination = args
                .next()
                .ok_or_else(|| anyhow::anyhow!("package requires an output directory"))?;
            ensure!(args.next().is_none(), "unexpected package argument");
            package(Path::new(&destination))
        }
        Some("worker") => {
            let result = worker::run();
            if let Err(error) = &result {
                emit(json!({"event": "error", "description": format!("{error:#}")}))?;
            }
            result
        }
        Some("hold") => {
            // SAFETY: SIG_IGN is a valid disposition; this disposable canary owns its process.
            unsafe { libc::signal(libc::SIGUSR1, libc::SIG_IGN) };
            println!("ready");
            std::io::stdout().flush()?;
            std::thread::sleep(std::time::Duration::from_secs(240));
            Ok(())
        }
        Some("run") => harness::run(args.collect()),
        Some("service") => service::run(args.collect()),
        _ => bail!(
            "usage: crabapple-probe package OUTPUT | run|service EXECUTABLE --expect control|sandbox --output RESULT [--vm-directory CLONE --image-config JSON --seconds 60] [--inherit-canary] [--residue-path FILE] [--expect-residue-denied]"
        ),
    }
}

fn package(destination: &Path) -> Result<()> {
    std::fs::create_dir_all(destination)?;
    for (name, sandbox) in [("control", false), ("sandbox", true)] {
        let bundle = destination.join(format!("{name}.app"));
        let contents = bundle.join("Contents");
        std::fs::create_dir_all(contents.join("MacOS"))?;
        let identifier = format!("nu.necessary.arsonist.confinement-probe.{name}");
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{identifier}</string>
<key>CFBundleExecutable</key><string>probe</string>
<key>CFBundleName</key><string>Crabapple confinement probe</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSBackgroundOnly</key><true/>
</dict></plist>
"#
        );
        std::fs::write(contents.join("Info.plist"), plist)?;
        std::fs::copy(std::env::current_exe()?, contents.join("MacOS/probe"))?;
        let sandbox_key = if sandbox {
            "<key>com.apple.security.app-sandbox</key><true/>"
        } else {
            ""
        };
        let entitlements = destination.join(format!("{name}.entitlements"));
        std::fs::write(
            &entitlements,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.virtualization</key><true/>{sandbox_key}</dict></plist>
"#
            ),
        )?;
        ensure!(
            Command::new("/usr/bin/codesign")
                .args([
                    "--force",
                    "--sign",
                    "-",
                    "--identifier",
                    &identifier,
                    "--options",
                    "runtime",
                    "--entitlements"
                ])
                .arg(&entitlements)
                .arg(&bundle)
                .status()?
                .success(),
            "codesign failed"
        );
        ensure!(
            Command::new("/usr/bin/codesign")
                .args(["--verify", "--strict"])
                .arg(&bundle)
                .status()?
                .success(),
            "signature verification failed"
        );
    }
    Ok(())
}
