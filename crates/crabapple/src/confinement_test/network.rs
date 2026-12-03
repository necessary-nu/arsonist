use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt, path::Path};

use anyhow::Result;
use objc2_virtualization::VZVirtualMachineConfiguration;

pub fn record(directory: &Path, config: &VZVirtualMachineConfiguration) -> Result<()> {
    if !directory.join("confinement-test.json").try_exists()? {
        return Ok(());
    }
    let report = crate::network_admission::probe(directory, config)?;
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join("confinement-network.json"))?;
    serde_json::to_writer(&output, &report)?;
    output.sync_all()?;
    if directory.join("require-network-denial").try_exists()? {
        report.require_denied()?;
    }
    Ok(())
}
