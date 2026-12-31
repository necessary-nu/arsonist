//! Which directories Arsonist trusts on a Windows host, and refusing them
//! when others may enter.

use std::path::Path;

#[cfg(windows)]
use anyhow::Result;

use super::DEFAULT_CONFIG_PATH;

/// Whether `dir` is the default configuration file's directory, which
/// Arsonist owns as it owns its state directory. A configuration elsewhere
/// may sit in a directory that holds anything.
pub fn is_default_config_dir(dir: &Path) -> bool {
    Path::new(DEFAULT_CONFIG_PATH)
        .parent()
        .is_some_and(|default| {
            default
                .to_string_lossy()
                .eq_ignore_ascii_case(&dir.to_string_lossy())
        })
}

pub fn default_config_dir(config_path: &Path) -> Option<&Path> {
    config_path
        .parent()
        .filter(|dir| is_default_config_dir(dir))
}

/// Refuse to run from host directories that let accounts other than SYSTEM
/// and Administrators in: the state directory, and the configuration
/// directory when it is the default one. A missing state directory is made
/// with [`arrowslit::host_dir::HOST_DIR_SDDL`].
// [spec:ars:req:arrowslit.confinement.identity+1]
#[cfg(windows)]
pub fn check_host_dirs(config: &super::Config) -> Result<()> {
    if let Some(dir) = default_config_dir(&config.path) {
        ensure_host_dir(dir)?;
    }
    ensure_host_dir(&config.state_dir)
}

/// Make the host directory `dir` if it is missing, as only SYSTEM and
/// Administrators may enter it, or refuse it if it lets anyone else in.
// [spec:ars:req:arrowslit.confinement.identity+1]
#[cfg(windows)]
pub fn ensure_host_dir(dir: &Path) -> Result<()> {
    use std::io::ErrorKind;

    use anyhow::{Context, bail};
    use arrowslit::host_dir;

    let entry = match host_dir::inspect(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            match host_dir::create(dir) {
                Ok(()) => return Ok(()),
                // Another of Arsonist's services made it first.
                Err(e) if e.kind() == ErrorKind::AlreadyExists => host_dir::inspect(dir),
                Err(e) => Err(e),
            }
        }
        other => other,
    }
    .with_context(|| format!("{}", dir.display()))?;
    if entry.link {
        bail!(
            "{} is a link; configure the directory it leads to",
            dir.display()
        );
    }
    if let Some(why) = entry.host_dir_exposure() {
        bail!(
            "{} lets accounts other than SYSTEM and Administrators in: {why}. Run `arsonist setup` or `arsonist install` from an elevated prompt to secure it",
            dir.display()
        );
    }
    Ok(())
}
