//! Discovery of host EROFS and ext4 tools (`mkfs.erofs`, `fsck.erofs`,
//! `mkfs.ext4`, `e2fsck`, `dumpe2fs`) plus cached APFS-cloned sparse ext4
//! scratch templates on macOS.

use std::{
    ffi::OsStr,
    fs::{self, File},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use arsonist_base::cmd::Cmd;
use arsonist_config::Tools;

#[cfg(target_os = "macos")]
const FALLBACK_DIRS: &[&str] = &["/opt/homebrew/bin", "/opt/homebrew/opt/e2fsprogs/sbin"];

#[cfg(not(target_os = "macos"))]
const FALLBACK_DIRS: &[&str] = &["/usr/sbin", "/sbin"];

// [spec:ars:req:macos-linux.images.host-tools]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostTool {
    MkfsErofs,
    FsckErofs,
    MkfsExt4,
    E2fsck,
    Dumpe2fs,
}

impl HostTool {
    pub fn binary_name(self) -> &'static str {
        match self {
            HostTool::MkfsErofs => "mkfs.erofs",
            HostTool::FsckErofs => "fsck.erofs",
            HostTool::MkfsExt4 => "mkfs.ext4",
            HostTool::E2fsck => "e2fsck",
            HostTool::Dumpe2fs => "dumpe2fs",
        }
    }

    fn config_key(self) -> &'static str {
        match self {
            HostTool::MkfsErofs => "tools.mkfs_erofs",
            HostTool::FsckErofs => "tools.fsck_erofs",
            HostTool::MkfsExt4 => "tools.mkfs_ext4",
            HostTool::E2fsck => "tools.e2fsck",
            HostTool::Dumpe2fs => "tools.dumpe2fs",
        }
    }

    fn install_hint(self) -> &'static str {
        match self {
            HostTool::MkfsErofs | HostTool::FsckErofs => "brew install erofs-utils",
            HostTool::MkfsExt4 | HostTool::E2fsck | HostTool::Dumpe2fs => "brew install e2fsprogs",
        }
    }

    fn configured(self, tools: &Tools) -> Option<&Path> {
        match self {
            HostTool::MkfsErofs => tools.mkfs_erofs.as_deref(),
            HostTool::FsckErofs => tools.fsck_erofs.as_deref(),
            HostTool::MkfsExt4 => tools.mkfs_ext4.as_deref(),
            HostTool::E2fsck => tools.e2fsck.as_deref(),
            HostTool::Dumpe2fs => tools.dumpe2fs.as_deref(),
        }
    }

    // [spec:ars:req:macos-linux.images.host-tools]
    pub fn resolve(self, tools: &Tools) -> Result<PathBuf> {
        let path_env = std::env::var_os("PATH");
        let fallbacks: Vec<&Path> = FALLBACK_DIRS.iter().map(Path::new).collect();
        self.resolve_in(self.configured(tools), path_env.as_deref(), &fallbacks)
    }

    // [spec:ars:req:macos-linux.images.host-tools]
    pub fn resolve_in(
        self,
        override_path: Option<&Path>,
        path_env: Option<&OsStr>,
        fallback_dirs: &[&Path],
    ) -> Result<PathBuf> {
        let bin = self.binary_name();
        if let Some(path) = override_path {
            if is_executable_file(path) {
                return Ok(path.to_path_buf());
            }
            bail!(
                "{} is set to {}, which is not an executable file",
                self.config_key(),
                path.display()
            );
        }
        if let Some(path_var) = path_env {
            for dir in std::env::split_paths(path_var) {
                let candidate = dir.join(bin);
                if is_executable_file(&candidate) {
                    return Ok(candidate);
                }
            }
        }
        for dir in fallback_dirs {
            let candidate = dir.join(bin);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
        let searched = fallback_dirs
            .iter()
            .map(|d| d.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "could not find {bin} on PATH or in [{searched}]; install it (on macOS: `{}`) or set {} in config",
            self.install_hint(),
            self.config_key()
        )
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Format a sparse ext4 filesystem image at `file` using the discovered `mkfs.ext4`.
// [spec:ars:req:macos-linux.images.host-tools]
pub fn format_ext4(tools: &Tools, file: &Path, bytes: u64, label: &str) -> Result<()> {
    let mkfs = HostTool::MkfsExt4.resolve(tools)?;
    let f = File::create(file).with_context(|| format!("{}", file.display()))?;
    f.set_len(bytes)?;
    drop(f);
    Cmd::new(mkfs)
        .args(["-q", "-F", "-m", "0", "-L", label])
        .args(["-E", "lazy_itable_init=1,lazy_journal_init=1,nodiscard"])
        .arg(file)
        .run()?;
    Ok(())
}

/// Create an ephemeral `scratch.ext4` at `dest`. On macOS, caches one sparse
/// pre-formatted ext4 template per `(label, bytes)` under `state_dir` and
/// APFS-clones it (`clonefile`, falling back to `fs::copy`).
// [spec:ars:req:macos-linux.images.host-tools]
pub fn prepare_scratch_ext4(
    state_dir: &Path,
    tools: &Tools,
    dest: &Path,
    bytes: u64,
    label: &str,
) -> Result<()> {
    prepare_scratch_ext4_with(state_dir, dest, bytes, label, |path, len, lbl| {
        format_ext4(tools, path, len, lbl)
    })
}

pub fn prepare_scratch_ext4_with(
    state_dir: &Path,
    dest: &Path,
    bytes: u64,
    label: &str,
    mut format: impl FnMut(&Path, u64, &str) -> Result<()>,
) -> Result<()> {
    let templates = state_dir.join("scratch-templates");
    fs::create_dir_all(&templates).with_context(|| format!("creating {}", templates.display()))?;
    let lock_path = templates.join(".lock");
    let lock =
        File::create(&lock_path).with_context(|| format!("opening {}", lock_path.display()))?;
    lock.lock()
        .with_context(|| format!("locking {}", lock_path.display()))?;

    let safe_label: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let template = templates.join(format!("scratch-{safe_label}-{bytes}.ext4"));
    let valid = fs::metadata(&template)
        .ok()
        .is_some_and(|meta| meta.is_file() && meta.len() == bytes);
    if !valid {
        let tmp = templates.join(format!(
            "scratch-{safe_label}-{bytes}.tmp.{}",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        if let Err(err) = format(&tmp, bytes, label) {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        fs::rename(&tmp, &template)
            .with_context(|| format!("installing scratch template {}", template.display()))?;
    }
    clone_or_copy(&template, dest)
}

fn clone_or_copy(src: &Path, dst: &Path) -> Result<()> {
    let _ = fs::remove_file(dst);
    #[cfg(target_os = "macos")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        if let (Ok(c_src), Ok(c_dst)) = (
            CString::new(src.as_os_str().as_bytes()),
            CString::new(dst.as_os_str().as_bytes()),
        ) {
            // SAFETY: valid NUL-terminated C paths; flags = 0 requests standard APFS CoW clone.
            if unsafe { libc::clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) } == 0 {
                return Ok(());
            }
        }
    }
    fs::copy(src, dst)
        .with_context(|| format!("copying {} to {}", src.display(), dst.display()))?;
    Ok(())
}

// Unix only: the tools are found by their exec bits, which Windows lacks.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn make_fake_bin(dir: &Path, name: &str, executable: bool) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if executable { 0o755 } else { 0o644 };
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }
        path
    }

    // [spec:ars:req:macos-linux.images.host-tools/test]
    #[test]
    fn host_tools_discover_and_clone_scratch_templates() -> Result<(), String> {
        struct Observed {
            override_won: bool,
            bad_override_rejected: bool,
            path_found: bool,
            homebrew_bin_found: bool,
            homebrew_e2fsprogs_found: bool,
            missing_error: String,
            format_calls: usize,
            clones_match_size: bool,
            clone_writes_isolated: bool,
        }
        fn produce() -> Observed {
            let root = std::env::temp_dir()
                .join(format!("arsonist-host-tools-test-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let override_dir = root.join("override");
            let path_dir = root.join("path");
            let brew_bin = root.join("homebrew/bin");
            let brew_e2fs = root.join("homebrew/opt/e2fsprogs/sbin");

            let ov = make_fake_bin(&override_dir, "custom-erofs", true);
            let bad_ov = make_fake_bin(&override_dir, "not-exec", false);
            let path_erofs = make_fake_bin(&path_dir, "mkfs.erofs", true);
            let brew_fsck = make_fake_bin(&brew_bin, "fsck.erofs", true);
            let brew_mkfs_ext4 = make_fake_bin(&brew_e2fs, "mkfs.ext4", true);

            let fallbacks = [brew_bin.as_path(), brew_e2fs.as_path()];
            let path_env = path_dir.as_os_str();

            let override_won = HostTool::MkfsErofs
                .resolve_in(Some(&ov), Some(path_env), &fallbacks)
                .is_ok_and(|p| p == ov);
            let bad_override_rejected = HostTool::MkfsErofs
                .resolve_in(Some(&bad_ov), Some(path_env), &fallbacks)
                .is_err();
            let path_found = HostTool::MkfsErofs
                .resolve_in(None, Some(path_env), &fallbacks)
                .is_ok_and(|p| p == path_erofs);
            let homebrew_bin_found = HostTool::FsckErofs
                .resolve_in(None, Some(path_env), &fallbacks)
                .is_ok_and(|p| p == brew_fsck);
            let homebrew_e2fsprogs_found = HostTool::MkfsExt4
                .resolve_in(None, Some(path_env), &fallbacks)
                .is_ok_and(|p| p == brew_mkfs_ext4);
            let missing_error = HostTool::Dumpe2fs
                .resolve_in(None, Some(path_env), &fallbacks)
                .unwrap_err()
                .to_string();

            let state = root.join("state");
            let dst1 = root.join("boot1.ext4");
            let dst2 = root.join("boot2.ext4");
            let mut format_calls = 0usize;
            let mut fake_fmt = |path: &Path, bytes: u64, label: &str| -> Result<()> {
                format_calls += 1;
                let f = File::create(path)?;
                f.set_len(bytes)?;
                fs::write(path, format!("HEADER:{label}"))?;
                let f = fs::OpenOptions::new().write(true).open(path)?;
                f.set_len(bytes)?;
                Ok(())
            };
            prepare_scratch_ext4_with(&state, &dst1, 4096, "scratch", &mut fake_fmt).unwrap();
            prepare_scratch_ext4_with(&state, &dst2, 4096, "scratch", &mut fake_fmt).unwrap();

            let clones_match_size = fs::metadata(&dst1).unwrap().len() == 4096
                && fs::metadata(&dst2).unwrap().len() == 4096;
            // Writing to dst1 must not mutate dst2.
            fs::write(&dst1, b"MUTATED").unwrap();
            let clone_writes_isolated = fs::read(&dst2).unwrap().starts_with(b"HEADER:scratch");

            let _ = fs::remove_dir_all(&root);
            Observed {
                override_won,
                bad_override_rejected,
                path_found,
                homebrew_bin_found,
                homebrew_e2fsprogs_found,
                missing_error,
                format_calls,
                clones_match_size,
                clone_writes_isolated,
            }
        }
        fn check(
            Observed {
                override_won,
                bad_override_rejected,
                path_found,
                homebrew_bin_found,
                homebrew_e2fsprogs_found,
                missing_error,
                format_calls,
                clones_match_size,
                clone_writes_isolated,
            }: Observed,
        ) -> Result<(), String> {
            if !override_won || !bad_override_rejected {
                return Err("override resolution failed".into());
            }
            if !path_found || !homebrew_bin_found || !homebrew_e2fsprogs_found {
                return Err("PATH / Homebrew tool discovery failed".into());
            }
            if !missing_error.contains("dumpe2fs")
                || !missing_error.contains("brew install e2fsprogs")
                || !missing_error.contains("tools.dumpe2fs")
            {
                return Err(format!(
                    "missing tool error not actionable: {missing_error}"
                ));
            }
            if format_calls != 1 || !clones_match_size || !clone_writes_isolated {
                return Err(format!(
                    "scratch template cloning failed: calls={format_calls} size={clones_match_size} isolated={clone_writes_isolated}"
                ));
            }
            Ok(())
        }
        check(produce())
    }
}
