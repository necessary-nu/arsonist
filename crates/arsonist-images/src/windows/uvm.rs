//! The utility VM of a child container layer.
//!
//! HCS boots a Hyper-V container's utility VM from one folder, so a child
//! layer that changes the utility VM, as Server Core's update layers do,
//! must hold a whole one. As hcsshim's legacy layer writer does
//! (`internal/wclayer/legacy.go`), the parent's `UtilityVM\Files` is cloned
//! into the layer, every regular file hard-linked but the boot
//! configuration `ProcessUtilityImage` rewrites, and the layer's own
//! entries go straight into the layer over the clone. `ImportLayer` leaves
//! that folder alone. A file of the clone shares its data and metadata
//! with the parent's, so an entry replaces what it lands on and nothing of
//! the clone is ever written through.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use arrowslit::staging::{self, EntryKind};

use super::bundle::{WinEntryMeta, apply_win_entry_meta};

pub(super) const UTILITY_VM: &str = "UtilityVM";
const FILES: &str = "Files";

/// The files below `UtilityVM\Files` that `ProcessUtilityImage` rewrites,
/// which a clone therefore copies.
const REWRITTEN: [&str; 4] = [
    r"EFI\Microsoft\Boot\BCD",
    r"EFI\Microsoft\Boot\BCD.LOG",
    r"EFI\Microsoft\Boot\BCD.LOG1",
    r"EFI\Microsoft\Boot\BCD.LOG2",
];

/// What a child layer's archive does to the utility VM, applied in the
/// layer's own folder as the archive is read.
pub(super) struct UtilityVm<'a> {
    layer: &'a Path,
    /// The topmost parent layer that has a utility VM.
    parent: Option<&'a Path>,
    cloned: bool,
    /// Directory entries, whose metadata is applied once the tree is whole.
    dirs: Vec<(Vec<String>, WinEntryMeta)>,
}

/// Whether `components` lies below `UtilityVM\Files`.
pub(super) fn below_files(components: &[String]) -> bool {
    components.len() > 2
        && components[0].eq_ignore_ascii_case(UTILITY_VM)
        && components[1].eq_ignore_ascii_case(FILES)
}

/// Refuses an entry under `UtilityVM` other than that folder, its `Files`
/// folder and what lies below `Files`, which is all `ImportLayer`'s legacy
/// writer takes.
// [spec:ars:req:arrowslit.images.child-utility-vm]
pub(super) fn check_place(name: &str, components: &[String]) -> Result<()> {
    ensure!(
        components.len() == 1 || components[1].eq_ignore_ascii_case(FILES),
        "child layer entry {name:?} changes the utility VM outside {UTILITY_VM}\\{FILES}"
    );
    Ok(())
}

impl<'a> UtilityVm<'a> {
    /// For the layer that `ImportLayer` will make at `layer`, over `parents`
    /// (top first).
    pub(super) fn new(layer: &'a Path, parents: &'a [PathBuf]) -> Self {
        Self {
            layer,
            parent: parents
                .iter()
                .map(PathBuf::as_path)
                .find(|parent| parent.join(UTILITY_VM).is_dir()),
            cloned: false,
            dirs: Vec::new(),
        }
    }

    /// Writes one admitted entry below `UtilityVM` into the layer, but for a
    /// hard link, which is made once the layer is imported.
    pub(super) fn entry<R: Read>(
        &mut self,
        name: &str,
        kind: EntryKind<'_>,
        components: &[String],
        meta: WinEntryMeta,
        entry: &mut tar::Entry<'_, R>,
        link: &str,
    ) -> Result<()> {
        self.clone_parent(name)?;
        if components.len() <= 2 {
            ensure!(
                kind == EntryKind::Directory,
                "child layer entry {name:?} is not a directory"
            );
            return Ok(());
        }
        let (last, parents) = components.split_last().context("empty layer path")?;
        let path = staging::existing_dirs(self.layer, parents)
            .with_context(|| format!("child layer entry {name:?} precedes its directory"))?
            .join(last);
        match kind {
            EntryKind::Directory => {
                if fs::symlink_metadata(&path).is_ok()
                    && staging::existing_dirs(self.layer, components).is_err()
                {
                    remove(&path)?;
                }
                staging::create_dirs(self.layer, components)?;
                self.dirs.push((components.to_vec(), meta));
            }
            EntryKind::File => {
                remove(&path)?;
                io::copy(entry, &mut staging::create_file(&path)?)?;
                apply_win_entry_meta(&path, &meta)?;
            }
            EntryKind::Symlink => {
                remove(&path)?;
                #[cfg(windows)]
                {
                    let is_dir = meta.mount_point || meta.file_attr.is_some_and(|a| a & 0x10 != 0);
                    arrowslit::layer::create_symlink(&path, link, is_dir)?;
                    apply_win_entry_meta(&path, &meta)?;
                }
                #[cfg(not(windows))]
                let _ = link;
            }
            EntryKind::HardLink(_) => {}
            EntryKind::Whiteout => unreachable!("whiteouts are not entries"),
        }
        Ok(())
    }

    /// Deletes `path`, which the whiteout `name` names, from the clone.
    pub(super) fn whiteout(&mut self, name: &str, path: &[String]) -> Result<()> {
        self.clone_parent(name)?;
        ensure!(
            path.len() > 2 && path[1].eq_ignore_ascii_case(FILES),
            "child layer whiteout {name:?} names nothing in {UTILITY_VM}\\{FILES}"
        );
        let (last, parents) = path.split_last().context("empty layer path")?;
        let target = staging::existing_dirs(self.layer, parents)
            .with_context(|| format!("child layer whiteout {name:?} precedes its directory"))?
            .join(last);
        ensure!(
            fs::symlink_metadata(&target).is_ok(),
            "child layer whiteout {name:?} deletes nothing of the parent's utility VM"
        );
        remove_tree(&target)
    }

    /// The directory entries, for [`apply_dir_metadata`] once the layer's
    /// links are made.
    pub(super) fn finish(self) -> Vec<(Vec<String>, WinEntryMeta)> {
        self.dirs
    }

    /// Clones the parent's `UtilityVM\Files` into the layer before the
    /// archive's first change to it, here the entry `name`.
    fn clone_parent(&mut self, name: &str) -> Result<()> {
        if self.cloned {
            return Ok(());
        }
        let parent = self.parent.with_context(|| {
            format!("child layer entry {name:?} changes the utility VM, which no parent layer has")
        })?;
        fs::create_dir_all(self.layer)
            .with_context(|| format!("creating {}", self.layer.display()))?;
        let uvm = staging::create_dirs(self.layer, &[UTILITY_VM.to_owned()])?;
        clone_tree(&parent.join(UTILITY_VM).join(FILES), &uvm.join(FILES))?;
        self.cloned = true;
        Ok(())
    }
}

/// Clones the directory `from` to `to`, which must not exist: directories
/// and reparse points are made anew, the files in [`REWRITTEN`] copied and
/// every other file hard-linked. Nothing below `from` is followed or
/// written.
// [spec:ars:req:arrowslit.images.child-utility-vm]
fn clone_tree(from: &Path, to: &Path) -> Result<()> {
    let mut pending = vec![PathBuf::new()];
    while let Some(dir) = pending.pop() {
        make_dir_like(&from.join(&dir), &to.join(&dir))?;
        let entries =
            fs::read_dir(from.join(&dir)).with_context(|| format!("reading {}", dir.display()))?;
        for entry in entries {
            let rel = dir.join(entry?.file_name());
            let (src, dst) = (from.join(&rel), to.join(&rel));
            let meta = fs::symlink_metadata(&src)
                .with_context(|| format!("inspecting {}", src.display()))?;
            if is_reparse(&meta) {
                copy_reparse(&src, &dst, &meta)?;
            } else if meta.is_dir() {
                pending.push(rel);
            } else if rewritten(&rel) {
                fs::copy(&src, &dst)
                    .with_context(|| format!("copying {} to {}", src.display(), dst.display()))?;
            } else {
                fs::hard_link(&src, &dst)
                    .with_context(|| format!("linking {} to {}", dst.display(), src.display()))?;
            }
        }
    }
    Ok(())
}

fn rewritten(rel: &Path) -> bool {
    let rel: Vec<_> = rel.iter().map(|c| c.to_string_lossy()).collect();
    REWRITTEN.iter().any(|path| {
        let path: Vec<_> = path.split('\\').collect();
        path.len() == rel.len()
            && path
                .iter()
                .zip(&rel)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn make_dir_like(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir(dst).with_context(|| format!("creating {}", dst.display()))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let attributes = fs::symlink_metadata(src)?.file_attributes();
        arrowslit::layer::apply_file_attributes(dst, attributes)?;
    }
    #[cfg(not(windows))]
    let _ = src;
    Ok(())
}

/// Whether `meta` is a reparse point's, which a symbolic link stands for
/// off Windows.
fn is_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Makes at `dst` the reparse point `src` is, holding the same reparse data.
#[cfg(windows)]
fn copy_reparse(src: &Path, dst: &Path, meta: &fs::Metadata) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    let data = arrowslit::layer::read_reparse_point(src)?;
    if meta.file_attributes() & 0x10 != 0 {
        fs::create_dir(dst).with_context(|| format!("creating {}", dst.display()))?;
    } else {
        staging::create_file(dst)?;
    }
    arrowslit::layer::apply_reparse_point(dst, &data)?;
    arrowslit::layer::apply_file_attributes(dst, meta.file_attributes())
}

#[cfg(not(windows))]
fn copy_reparse(src: &Path, dst: &Path, _meta: &fs::Metadata) -> Result<()> {
    std::os::unix::fs::symlink(fs::read_link(src)?, dst)
        .with_context(|| format!("linking {}", dst.display()))
}

/// Gives the utility VM's directories of `layer` their entries' metadata,
/// deepest first, so that no restrictive DACL blocks a deeper one.
#[cfg(windows)]
pub(super) fn apply_dir_metadata(layer: &Path, dirs: &[(Vec<String>, WinEntryMeta)]) -> Result<()> {
    let mut dirs: Vec<_> = dirs.iter().collect();
    dirs.sort_by_key(|(components, _)| std::cmp::Reverse(components.len()));
    for (components, meta) in dirs {
        apply_win_entry_meta(&staging::existing_dirs(layer, components)?, meta)?;
    }
    Ok(())
}

/// Deletes the entry at `path` itself if there is one, never what it links
/// to. A directory must be empty.
pub(super) fn remove(path: &Path) -> Result<()> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    #[cfg(windows)]
    {
        let _ = meta;
        arrowslit::layer::delete_entry(path)
    }
    #[cfg(not(windows))]
    {
        let removed = if meta.is_dir() {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        };
        removed.with_context(|| format!("deleting {}", path.display()))
    }
}

/// Deletes `path` and, when it is a plain directory, everything below it,
/// following no link.
fn remove_tree(path: &Path) -> Result<()> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    if meta.is_dir() && !is_reparse(&meta) {
        for entry in fs::read_dir(path).with_context(|| format!("reading {}", path.display()))? {
            remove_tree(&entry?.path())?;
        }
    }
    remove(path)
}
