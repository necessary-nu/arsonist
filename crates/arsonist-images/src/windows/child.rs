//! Child (delta) layers of a Windows container image.
//!
//! `vmcompute.dll`'s `ImportLayer` reads a child layer in the transport
//! layout hcsshim's legacy layer writer produces (`internal/wclayer/legacy.go`)
//! rather than as extracted files: each directory under `Files\` is described
//! by a sibling `<dir>.$wcidirs$` file, each file under `Files\` holds its
//! Win32 attributes (`u32`) and then its Win32 backup stream, and the hive
//! deltas under `Hives\` are plain files. Import expands the layer over its
//! parents, whose entries it leaves in the layer as placeholders, so the
//! layer's whiteouts delete those placeholders afterwards. Its hard links
//! are made afterwards too, each to a file of the layer or, when the layer
//! does not hold the source, to the parent layer's file at that path, as
//! hcsshim makes them. What a layer changes of the utility VM goes into the
//! layer itself instead ([`super::uvm`]).

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use arrowslit::layer::{
    BACKUP_DATA, BACKUP_EA_DATA, BACKUP_REPARSE_DATA, BACKUP_SECURITY_DATA, backup_stream_header,
    encode_backup_stream, encode_ea_buffer, encode_link_reparse,
};
use arrowslit::staging::{self, EntryKind, StagingTree};
use arsonist_oci::layers;

use super::bundle::{WinEntryMeta, parse_win_pax_meta, utf8_name};
use super::uvm::{self, UtilityVm};

const FILES: &str = "Files";
const HIVES: &str = "Hives";
const DIR_SUFFIX: &str = ".$wcidirs$";
const WHITEOUT_PREFIX: &str = ".wh.";
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// What a child layer still needs once `ImportLayer` has made it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Pending {
    /// Entries of its parents that the layer's whiteouts delete.
    pub(super) whiteouts: Vec<Vec<String>>,
    /// Hard links, each with the regular file it names.
    pub(super) links: Vec<(Vec<String>, LinkSource)>,
    /// The utility VM's directory entries, whose metadata goes on last so
    /// that no directory's DACL stands in the way of a link below it.
    pub(super) uvm_dirs: Vec<(Vec<String>, WinEntryMeta)>,
}

/// The regular file a child layer's hard link names.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum LinkSource {
    /// A file of the layer itself, where it is once imported.
    Layer(Vec<String>),
    /// The file at this path in the parent layer at this folder.
    Parent(PathBuf, Vec<String>),
}

/// Imports the archive [`super::bundle::staged_blob`] left in `layers_root`
/// as the child layer `layers_root\name` over `parents` (top first), then
/// removes the archive and its transport copy.
#[cfg(windows)]
pub(super) fn import(layers_root: &Path, name: &str, parents: &[PathBuf]) -> Result<()> {
    let blob = layers_root.join(super::bundle::staged_blob(name));
    let transport = layers_root.join(format!(".{name}.import"));
    let _ = std::fs::remove_dir_all(&transport);
    std::fs::create_dir(&transport)?;
    let layer = layers_root.join(name);
    let pending = stage(&blob, &transport, &layer, parents)?;
    arrowslit::layer::import_child_layer(layers_root, name, &transport, parents)?;
    pending.apply(&layer)?;
    let utility_vm = layer.join(uvm::UTILITY_VM);
    if utility_vm.is_dir() {
        arrowslit::layer::process_utility_image(&utility_vm)?;
    }
    std::fs::remove_dir_all(&transport)?;
    std::fs::remove_file(&blob)?;
    Ok(())
}

/// Writes the child layer archive `blob` into the empty directory `dir` in
/// `ImportLayer`'s transport layout, and what it changes of the utility VM
/// into `layer`, the folder `ImportLayer` will make the layer in over
/// `parents` (top first). Every entry is admitted to a [`StagingTree`] first
/// and every write goes through the `staging` helpers, as for a base layer.
// [spec:ars:req:arrowslit.images.extraction-confinement]
// [spec:ars:req:arrowslit.images.child-utility-vm]
pub(super) fn stage(blob: &Path, dir: &Path, layer: &Path, parents: &[PathBuf]) -> Result<Pending> {
    #[cfg(windows)]
    let extended = |path: &Path| PathBuf::from(arrowslit::layer::extended_length_path(path));
    #[cfg(windows)]
    let (dir, layer) = (&extended(dir), &extended(layer));
    #[cfg(windows)]
    let parents_extended: Vec<_> = parents.iter().map(|p| extended(p)).collect();
    #[cfg(windows)]
    let parents = &parents_extended[..];
    let mut stager = Stager {
        dir,
        tree: StagingTree::default(),
        pending: Pending::default(),
        links: Vec::new(),
        uvm: UtilityVm::new(layer, parents),
    };
    let mut archive = tar::Archive::new(layers::open_layer(blob)?);
    for entry in archive.entries()? {
        stager.entry(&mut entry?)?;
    }
    for (link, source) in stager.links {
        let source = link_source(&stager.tree, layer, parents, &source)?;
        stager.pending.links.push((link, source));
    }
    stager.pending.uvm_dirs = stager.uvm.finish();
    Ok(stager.pending)
}

/// Resolves a hard link's `source`: a file this archive holds, at the end
/// of its chain, or else the file at that path in the topmost parent layer
/// that has one there or, below `UtilityVM\Files`, in the layer's own
/// utility VM. A source in `Files` or `UtilityVM\Files` serves a link in
/// either.
// [spec:ars:req:arrowslit.images.hard-link-chains]
// [spec:ars:req:arrowslit.images.cross-layer-links]
fn link_source(
    tree: &StagingTree,
    layer: &Path,
    parents: &[PathBuf],
    source: &str,
) -> Result<LinkSource> {
    let in_files = |file: &[String]| {
        (file.len() > 1 && file[0].eq_ignore_ascii_case(FILES)) || uvm::below_files(file)
    };
    if tree.holds(source)? {
        let file = tree.hard_link_source(source)?;
        ensure!(
            in_files(&file),
            "child layer hard link source {source:?} is not under {FILES}"
        );
        return Ok(LinkSource::Layer(file));
    }
    let file = staging::entry_components(source)?;
    ensure!(
        in_files(&file),
        "child layer hard link source {source:?} is not under {FILES}"
    );
    if uvm::below_files(&file) {
        staging::existing_file(layer, &file).with_context(|| {
            format!("child layer hard link source {source:?} is not in the layer's utility VM")
        })?;
        return Ok(LinkSource::Layer(file));
    }
    parents
        .iter()
        .find(|parent| staging::existing_file(parent, &file).is_ok())
        .map(|parent| LinkSource::Parent(parent.clone(), file))
        .with_context(|| {
            format!("child layer hard link source {source:?} is in neither this layer nor a parent")
        })
}

struct Stager<'a> {
    dir: &'a Path,
    tree: StagingTree,
    pending: Pending,
    links: Vec<(Vec<String>, String)>,
    uvm: UtilityVm<'a>,
}

impl Stager<'_> {
    fn entry<R: Read>(&mut self, entry: &mut tar::Entry<'_, R>) -> Result<()> {
        let name = utf8_name(&entry.path_bytes())?;
        let meta = parse_win_pax_meta(entry)?;
        let components = staging::entry_components(&name)?;
        let Some((last, parents)) = components.split_last() else {
            return Ok(());
        };
        let in_uvm = components[0].eq_ignore_ascii_case(uvm::UTILITY_VM);
        if in_uvm {
            uvm::check_place(&name, &components)?;
        } else {
            self.check_place(&name, &components)?;
        }
        if let Some(deleted) = last.strip_prefix(WHITEOUT_PREFIX) {
            return self.whiteout(&name, parents, deleted);
        }
        let entry_type = entry.header().entry_type();
        let link = match entry.link_name_bytes() {
            Some(link) if entry_type.is_hard_link() || entry_type.is_symlink() => utf8_name(&link)?,
            _ => String::new(),
        };
        let Some(kind) = entry_kind(entry_type, &link) else {
            return Ok(());
        };
        ensure!(
            !parents.is_empty() || kind == EntryKind::Directory,
            "child layer entry {name:?} is not a directory"
        );
        let Some(components) = self.tree.admit(&name, kind, meta.reparse.is_some())? else {
            return Ok(());
        };
        if in_uvm {
            self.uvm
                .entry(&name, kind, &components, meta, entry, &link)?;
            if let EntryKind::HardLink(source) = kind {
                self.links.push((components, source.to_owned()));
            }
            return Ok(());
        }
        if components[0].eq_ignore_ascii_case(HIVES) && components.len() > 1 {
            ensure!(
                components.len() == 2 && kind == EntryKind::File,
                "child layer entry {name:?} is not a hive delta"
            );
            return self.hive(entry, &components);
        }
        let attributes = meta.file_attr.unwrap_or(match kind {
            EntryKind::Directory => FILE_ATTRIBUTE_DIRECTORY,
            _ => 0,
        });
        match kind {
            EntryKind::Directory => {
                let streams = metadata_streams(&meta, meta.reparse.as_deref())?;
                self.directory(&components, attributes, &streams)
            }
            EntryKind::File => {
                let streams = metadata_streams(&meta, meta.reparse.as_deref())?;
                self.file(&components, attributes, &streams, entry)
            }
            EntryKind::Symlink => self.symlink(&components, attributes, &meta, &link),
            EntryKind::HardLink(source) => {
                self.links.push((components, source.to_owned()));
                Ok(())
            }
            EntryKind::Whiteout => unreachable!("entry_kind never returns a whiteout"),
        }
    }

    /// Refuses an entry `ImportLayer` would not take where the archive puts it:
    /// outside `Files\` and `Hives\`, posing as directory metadata, or before
    /// the directory holding it.
    fn check_place(&self, name: &str, components: &[String]) -> Result<()> {
        let top = &components[0];
        ensure!(
            top.eq_ignore_ascii_case(FILES) || top.eq_ignore_ascii_case(HIVES),
            "child layer entry {name:?} lies outside {FILES} and {HIVES}"
        );
        let (last, parents) = components.split_last().context("empty layer path")?;
        ensure!(
            !last.to_ascii_lowercase().ends_with(DIR_SUFFIX),
            "child layer entry {name:?} would pose as directory metadata"
        );
        if let Some((dir, above)) = parents.split_last() {
            // ImportLayer makes only the directories it is told about.
            let mut marker = above.to_vec();
            marker.push(format!("{dir}{DIR_SUFFIX}"));
            staging::existing_file(self.dir, &marker)
                .with_context(|| format!("child layer entry {name:?} precedes its directory"))?;
        }
        Ok(())
    }

    fn whiteout(&mut self, name: &str, parents: &[String], deleted: &str) -> Result<()> {
        let top = |want: &str| {
            parents
                .first()
                .is_some_and(|top| top.eq_ignore_ascii_case(want))
        };
        let in_uvm = top(uvm::UTILITY_VM);
        ensure!(
            (in_uvm || top(FILES)) && !deleted.starts_with(WHITEOUT_PREFIX),
            "child layer whiteout {name:?} names nothing a {FILES} entry can delete"
        );
        let mut path = parents.to_vec();
        path.push(deleted.to_owned());
        if let Some(path) = self
            .tree
            .admit(&path.join("/"), EntryKind::Whiteout, false)?
        {
            if in_uvm {
                self.uvm.whiteout(name, &path)?;
            } else {
                self.pending.whiteouts.push(path);
            }
        }
        Ok(())
    }

    fn hive<R: Read>(&self, entry: &mut tar::Entry<'_, R>, components: &[String]) -> Result<()> {
        let path = staging::existing_dirs(self.dir, &components[..1])?.join(&components[1]);
        io::copy(entry, &mut staging::create_file(&path)?)?;
        Ok(())
    }

    fn directory(&self, components: &[String], attributes: u32, streams: &[u8]) -> Result<()> {
        let (name, parents) = components.split_last().context("empty layer path")?;
        let marker = staging::create_dirs(self.dir, parents)?.join(format!("{name}{DIR_SUFFIX}"));
        let mut file = staging::create_file(&marker)?;
        file.write_all(&attributes.to_le_bytes())?;
        file.write_all(streams)?;
        staging::create_dirs(self.dir, components)?;
        Ok(())
    }

    fn file<R: Read>(
        &self,
        components: &[String],
        attributes: u32,
        streams: &[u8],
        entry: &mut tar::Entry<'_, R>,
    ) -> Result<()> {
        let (name, parents) = components.split_last().context("empty layer path")?;
        let path = staging::create_dirs(self.dir, parents)?.join(name);
        let mut file = io::BufWriter::new(staging::create_file(&path)?);
        file.write_all(&attributes.to_le_bytes())?;
        file.write_all(streams)?;
        let size = entry.size();
        file.write_all(&backup_stream_header(BACKUP_DATA, 0, size))?;
        let copied = io::copy(entry, &mut file)?;
        ensure!(
            copied == size,
            "layer entry {} is truncated",
            path.display()
        );
        file.flush()?;
        Ok(())
    }

    fn symlink(
        &self,
        components: &[String],
        attributes: u32,
        meta: &WinEntryMeta,
        target: &str,
    ) -> Result<()> {
        let reparse = match &meta.reparse {
            Some(reparse) => reparse.clone(),
            None => encode_link_reparse(target, meta.mount_point)?,
        };
        let streams = metadata_streams(meta, Some(&reparse))?;
        if meta.mount_point || attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            self.directory(components, attributes, &streams)
        } else {
            let (name, parents) = components.split_last().context("empty layer path")?;
            let path = staging::create_dirs(self.dir, parents)?.join(name);
            let mut file = staging::create_file(&path)?;
            file.write_all(&attributes.to_le_bytes())?;
            file.write_all(&streams)?;
            Ok(())
        }
    }
}

fn entry_kind(entry_type: tar::EntryType, link: &str) -> Option<EntryKind<'_>> {
    if entry_type.is_dir() {
        Some(EntryKind::Directory)
    } else if entry_type.is_file() {
        Some(EntryKind::File)
    } else if entry_type.is_symlink() {
        Some(EntryKind::Symlink)
    } else if entry_type.is_hard_link() {
        Some(EntryKind::HardLink(link))
    } else {
        None
    }
}

/// The backup streams for an entry's security descriptor, extended
/// attributes and reparse data, in the order hcsshim writes them.
fn metadata_streams(meta: &WinEntryMeta, reparse: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut streams = Vec::new();
    let descriptor = match (&meta.raw_sd, &meta.sddl) {
        (Some(raw), _) => Some(raw.clone()),
        #[cfg(windows)]
        (None, Some(sddl)) => Some(arrowslit::layer::sddl_to_security_descriptor(sddl)?),
        #[cfg(not(windows))]
        (None, Some(_)) => anyhow::bail!("an SDDL security descriptor needs Windows to convert"),
        (None, None) => None,
    };
    if let Some(descriptor) = descriptor {
        streams.extend(encode_backup_stream(BACKUP_SECURITY_DATA, 0, &descriptor));
    }
    let eas = encode_ea_buffer(&meta.eas);
    if !eas.is_empty() {
        streams.extend(encode_backup_stream(BACKUP_EA_DATA, 0, &eas));
    }
    if let Some(reparse) = reparse {
        streams.extend(encode_backup_stream(BACKUP_REPARSE_DATA, 0, reparse));
    }
    Ok(streams)
}

#[cfg(windows)]
impl Pending {
    /// Deletes what the whiteouts name and makes the hard links, in the layer
    /// `ImportLayer` made at `layer_dir`, then gives the utility VM's
    /// directories their metadata.
    fn apply(&self, layer_dir: &Path) -> Result<()> {
        let layer_dir = PathBuf::from(arrowslit::layer::extended_length_path(layer_dir));
        for path in &self.whiteouts {
            remove_placeholder(&layer_dir, path)?;
        }
        for (link, source) in &self.links {
            let existing = match source {
                LinkSource::Layer(file) => staging::existing_file(&layer_dir, file)?,
                LinkSource::Parent(parent, file) => staging::existing_file(parent, file)?,
            };
            let target = if uvm::below_files(link) {
                let (name, parents) = link.split_last().context("empty layer path")?;
                let path = staging::existing_dirs(&layer_dir, parents)?.join(name);
                uvm::remove(&path)?;
                path
            } else {
                remove_placeholder(&layer_dir, link)?
            };
            arrowslit::layer::create_hardlink(&target, &existing)?;
        }
        uvm::apply_dir_metadata(&layer_dir, &self.uvm_dirs)
    }
}

/// Deletes the placeholder `ImportLayer` left at `components` for a parent
/// layer's entry, if there is one, and returns the path. The archive listed
/// every directory above it, so those are plain directories of this layer.
#[cfg(windows)]
fn remove_placeholder(layer_dir: &Path, components: &[String]) -> Result<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let (name, parents) = components.split_last().context("empty layer path")?;
    let path = staging::existing_dirs(layer_dir, parents)?.join(name);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
        Ok(meta) => {
            ensure!(
                meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                "{} is not a parent layer's placeholder",
                path.display()
            );
            arrowslit::layer::delete_entry(&path)?;
        }
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn scratch() -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("arsonist-child-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("import")).unwrap();
        dir
    }

    #[derive(Clone, Copy)]
    enum Entry<'a> {
        Dir(&'a str),
        File(&'a str, &'a [u8]),
        Symlink(&'a str, &'a str),
        HardLink(&'a str, &'a str),
        /// A PAX record for the next entry.
        Pax(&'a str, &'a str),
    }

    fn write_layer(path: &Path, entries: &[Entry<'_>]) {
        let mut builder = tar::Builder::new(File::create(path).unwrap());
        let mut records = Vec::new();
        for entry in entries {
            let (kind, name, link, data): (_, &str, &str, &[u8]) = match *entry {
                Entry::Dir(name) => (tar::EntryType::Directory, name, "", &[]),
                Entry::File(name, data) => (tar::EntryType::Regular, name, "", data),
                Entry::Symlink(name, link) => (tar::EntryType::Symlink, name, link, &[]),
                Entry::HardLink(name, link) => (tar::EntryType::Link, name, link, &[]),
                Entry::Pax(key, value) => {
                    records.push((key, value.as_bytes()));
                    continue;
                }
            };
            if !records.is_empty() {
                builder.append_pax_extensions(records.drain(..)).unwrap();
            }
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(kind);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            let old = header.as_old_mut();
            old.name[..name.len()].copy_from_slice(name.as_bytes());
            old.linkname[..link.len()].copy_from_slice(link.as_bytes());
            header.set_cksum();
            builder.append(&header, data).unwrap();
        }
        builder.finish().unwrap();
    }

    /// A transport file: its attributes, then each backup stream's ID and payload.
    fn read_transport(path: &Path) -> (u32, Vec<(u32, Vec<u8>)>) {
        let bytes = fs::read(path).unwrap();
        let attributes = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let (mut streams, mut rest) = (Vec::new(), &bytes[4..]);
        while !rest.is_empty() {
            let id = u32::from_le_bytes(rest[..4].try_into().unwrap());
            let size = u64::from_le_bytes(rest[8..16].try_into().unwrap()) as usize;
            assert_eq!(&rest[16..20], &[0; 4], "unnamed stream");
            streams.push((id, rest[20..20 + size].to_vec()));
            rest = &rest[20 + size..];
        }
        (attributes, streams)
    }

    fn components(path: &str) -> Vec<String> {
        staging::entry_components(path).unwrap()
    }

    fn stage_layer(entries: &[Entry<'_>]) -> (PathBuf, Result<Pending>) {
        stage_over(entries, &[])
    }

    /// Stages `entries` as the layer `layer` over a parent whose utility
    /// VM holds `parent_uvm` (path and contents), when it has one, and
    /// whose `Files` then holds `base.dll`.
    fn stage_over(
        entries: &[Entry<'_>],
        parent_uvm: &[(&str, &[u8])],
    ) -> (PathBuf, Result<Pending>) {
        let root = scratch();
        let mut parents = Vec::new();
        if !parent_uvm.is_empty() {
            let files = root.join("parent/UtilityVM/Files");
            for (path, contents) in parent_uvm {
                let path = files.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, contents).unwrap();
            }
            fs::create_dir_all(root.join("parent/Files")).unwrap();
            fs::write(root.join("parent/Files/base.dll"), b"base").unwrap();
            parents.push(root.join("parent"));
        }
        let blob = root.join("layer.tar");
        write_layer(&blob, entries);
        let staged = stage(&blob, &root.join("import"), &root.join("layer"), &parents);
        (root, staged)
    }

    const PARENT_UVM: [(&str, &[u8]); 5] = [
        ("kept.dll", b"old"),
        ("sub/changed.dll", b"old"),
        ("sub/gone.dll", b"old"),
        ("gonedir/x.dll", b"old"),
        ("EFI/Microsoft/Boot/BCD", b"bcd"),
    ];

    /// Each of a layer's hard links as the file it names: `layer:` and its
    /// path once imported, or `parent:` and its path in the parent.
    fn links(pending: &Pending) -> Vec<(String, String)> {
        let path = |components: &[String]| components.join("/");
        pending
            .links
            .iter()
            .map(|(link, source)| {
                let source = match source {
                    LinkSource::Layer(file) => format!("layer:{}", path(file)),
                    LinkSource::Parent(parent, file) => {
                        assert!(parent.ends_with("parent"), "{}", parent.display());
                        format!("parent:{}", path(file))
                    }
                };
                (path(link), source)
            })
            .collect()
    }

    type Files = Vec<(String, Vec<u8>)>;

    /// The regular files below `dir`, by path, with their contents.
    fn read_files(dir: &Path) -> Files {
        let mut files = Vec::new();
        let mut pending = vec![PathBuf::new()];
        while let Some(rel) = pending.pop() {
            for entry in fs::read_dir(dir.join(&rel)).unwrap() {
                let rel = rel.join(entry.unwrap().file_name());
                if dir.join(&rel).is_dir() {
                    pending.push(rel);
                } else {
                    let name = rel.to_string_lossy().replace('\\', "/");
                    files.push((name, fs::read(dir.join(&rel)).unwrap()));
                }
            }
        }
        files.sort();
        files
    }

    fn owned(files: &[(&str, &[u8])]) -> Files {
        let mut files: Files = files
            .iter()
            .map(|(path, contents)| (path.to_string(), contents.to_vec()))
            .collect();
        files.sort();
        files
    }

    /// A layer that changes the utility VM holds its parent's, linked but
    /// for the boot configuration, with its own entries and whiteouts
    /// applied over it, and the parent's files are left as they were. Its
    /// hard links name its own files, its utility VM's, or its parent's,
    /// across `Files` and `UtilityVM\\Files` alike.
    // [spec:ars:req:arrowslit.images.child-utility-vm/test]
    // [spec:ars:req:arrowslit.images.cross-layer-links/test]
    #[test]
    fn utility_vm_changes_get_a_whole_utility_vm() -> Result<(), String> {
        struct Staged {
            parent: Files,
            layer: Files,
            links: Vec<(String, String)>,
            uvm_dirs: Vec<String>,
            /// Whether `Files` went to the transport copy and the utility
            /// VM did not.
            transport: (bool, bool),
            /// The layer's utility VM once each of the parent's is changed.
            layer_after_parent_writes: Files,
        }
        fn stage_update() -> Staged {
            use Entry::{Dir, File, HardLink};
            let (root, staged) = stage_over(
                &[
                    Dir("Files/"),
                    File("Files/a.dll", b"payload"),
                    HardLink("Files/b.dll", "Files/base.dll"),
                    HardLink("Files/c.dll", "UtilityVM/Files/kept.dll"),
                    Dir("UtilityVM/"),
                    Dir("UtilityVM/Files/"),
                    Dir("UtilityVM/Files/sub/"),
                    File("UtilityVM/Files/sub/changed.dll", b"new"),
                    File("UtilityVM/Files/sub/.wh.gone.dll", b""),
                    File("UtilityVM/Files/.wh.gonedir", b""),
                    Dir("UtilityVM/Files/added/"),
                    HardLink(
                        "UtilityVM/Files/added/again.dll",
                        "UtilityVM/Files/added/new.dll",
                    ),
                    File("UtilityVM/Files/added/new.dll", b"added"),
                    HardLink("UtilityVM/Files/added/kept.dll", "UtilityVM/Files/kept.dll"),
                    HardLink("UtilityVM/Files/added/a.dll", "Files/a.dll"),
                    HardLink("UtilityVM/Files/added/base.dll", "Files/base.dll"),
                ],
                &PARENT_UVM,
            );
            let pending = staged.unwrap();
            let (parent, layer) = (
                root.join("parent/UtilityVM/Files"),
                root.join("layer/UtilityVM/Files"),
            );
            let staged = Staged {
                parent: read_files(&parent),
                layer: read_files(&layer),
                links: links(&pending),
                uvm_dirs: pending.uvm_dirs.iter().map(|(c, _)| c.join("/")).collect(),
                transport: (
                    root.join("import/Files/a.dll").is_file(),
                    root.join("import/UtilityVM").exists(),
                ),
                layer_after_parent_writes: {
                    for (path, contents) in PARENT_UVM {
                        if parent.join(path).exists() {
                            fs::write(parent.join(path), [contents, b"+"].concat()).unwrap();
                        }
                    }
                    read_files(&layer)
                },
            };
            fs::remove_dir_all(root).unwrap();
            staged
        }
        fn clone_holds_the_update(
            Staged {
                parent,
                layer,
                links,
                uvm_dirs,
                transport,
                layer_after_parent_writes,
            }: Staged,
        ) -> Result<(), String> {
            let expect = |what: &str, ok: bool| ok.then_some(()).ok_or(what.to_string());
            expect("the parent is unchanged", parent == owned(&PARENT_UVM))?;
            let cloned = owned(&[
                ("EFI/Microsoft/Boot/BCD", b"bcd"),
                ("added/new.dll", b"added"),
                ("kept.dll", b"old"),
                ("sub/changed.dll", b"new"),
            ]);
            expect(
                &format!("the layer's utility VM is {layer:?}"),
                layer == cloned,
            )?;
            let pair = |link: &str, source: &str| (link.to_string(), source.to_string());
            let expected = [
                pair("Files/b.dll", "parent:Files/base.dll"),
                pair("Files/c.dll", "layer:UtilityVM/Files/kept.dll"),
                pair(
                    "UtilityVM/Files/added/again.dll",
                    "layer:UtilityVM/Files/added/new.dll",
                ),
                pair(
                    "UtilityVM/Files/added/kept.dll",
                    "layer:UtilityVM/Files/kept.dll",
                ),
                pair("UtilityVM/Files/added/a.dll", "layer:Files/a.dll"),
                pair("UtilityVM/Files/added/base.dll", "parent:Files/base.dll"),
            ];
            expect(&format!("the links are {links:?}"), links == expected)?;
            expect(
                &format!("the utility VM's directories are {uvm_dirs:?}"),
                uvm_dirs == ["UtilityVM/Files/sub", "UtilityVM/Files/added"],
            )?;
            expect(
                "only Files goes to the transport copy",
                transport == (true, false),
            )?;
            // A write to the parent's file shows only where the clone links it.
            let shared = owned(&[
                ("EFI/Microsoft/Boot/BCD", b"bcd"),
                ("added/new.dll", b"added"),
                ("kept.dll", b"old+"),
                ("sub/changed.dll", b"new"),
            ]);
            expect(
                &format!("after the parent's writes the layer holds {layer_after_parent_writes:?}"),
                layer_after_parent_writes == shared,
            )
        }
        clone_holds_the_update(stage_update())
    }

    // [spec:ars:req:arrowslit.images.child-utility-vm/test]
    // [spec:ars:req:arrowslit.images.cross-layer-links/test]
    #[test]
    fn misplaced_utility_vm_changes_are_refused() -> Result<(), String> {
        /// Each case's reason, its error, and whether its parent's
        /// utility VM kept its file.
        struct Refusals {
            cases: Vec<(&'static str, String, bool)>,
        }
        fn stage_misplaced() -> Refusals {
            use Entry::{Dir, File, HardLink};
            let uvm = || vec![Dir("UtilityVM/"), Dir("UtilityVM/Files/")];
            let cases: Vec<(&str, bool, Vec<Entry<'_>>)> = vec![
                ("which no parent layer has", false, uvm()),
                (
                    "outside UtilityVM\\Files",
                    true,
                    vec![
                        Dir("UtilityVM/"),
                        File("UtilityVM/SystemTemplate.vhdx", b""),
                    ],
                ),
                (
                    "is not a directory",
                    true,
                    vec![Dir("UtilityVM/"), File("UtilityVM/Files", b"")],
                ),
                (
                    "deletes nothing",
                    true,
                    [uvm(), vec![File("UtilityVM/Files/.wh.absent.dll", b"")]].concat(),
                ),
                (
                    "precedes its directory",
                    true,
                    [uvm(), vec![File("UtilityVM/Files/new/a.dll", b"")]].concat(),
                ),
                (
                    "in neither this layer nor a parent",
                    true,
                    vec![Dir("Files/"), HardLink("Files/b.dll", "Files/absent.dll")],
                ),
                (
                    "in neither this layer nor a parent",
                    false,
                    vec![Dir("Files/"), HardLink("Files/b.dll", "Files/base.dll")],
                ),
                (
                    "is not in the layer's utility VM",
                    true,
                    [
                        uvm(),
                        vec![HardLink(
                            "UtilityVM/Files/a.dll",
                            "UtilityVM/Files/absent.dll",
                        )],
                    ]
                    .concat(),
                ),
                (
                    "is not in the layer's utility VM",
                    true,
                    vec![
                        Dir("Files/"),
                        HardLink("Files/k.dll", "UtilityVM/Files/kept.dll"),
                    ],
                ),
                (
                    "is not under Files",
                    true,
                    vec![Dir("Files/"), HardLink("Files/h.dll", "Hives/Sam_Delta")],
                ),
            ];
            let refusals = cases
                .into_iter()
                .map(|(reason, parent, entries)| {
                    let parent_uvm: &[(&str, &[u8])] = if parent { &PARENT_UVM } else { &[] };
                    let (root, staged) = stage_over(&entries, parent_uvm);
                    let error = staged.err().map_or(String::new(), |e| format!("{e:#}"));
                    let kept = !parent
                        || fs::read(root.join("parent/UtilityVM/Files/kept.dll"))
                            .is_ok_and(|kept| kept == b"old");
                    fs::remove_dir_all(root).unwrap();
                    (reason, error, kept)
                })
                .collect();
            Refusals { cases: refusals }
        }
        fn each_is_refused(Refusals { cases }: Refusals) -> Result<(), String> {
            for (reason, error, kept) in cases {
                if !error.contains(reason) {
                    return Err(format!("{reason}: {error:?}"));
                }
                if !kept {
                    return Err(format!("{reason}: the parent's utility VM changed"));
                }
            }
            Ok(())
        }
        each_is_refused(stage_misplaced())
    }

    #[test]
    fn child_layers_stage_in_the_import_layout() {
        use base64::Engine;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let (sd, ea) = (b64(b"descriptor"), b64(b"hint"));
        let (root, staged) = stage_layer(&[
            Entry::Pax("MSWINDOWS.fileattr", "8208"),
            Entry::Dir("Files/"),
            Entry::Pax("MSWINDOWS.rawsd", &sd),
            Entry::Dir("Files/sub/"),
            Entry::HardLink("Files/sub/c.dll", "Files/sub/b.dll"),
            Entry::Pax("MSWINDOWS.fileattr", "32"),
            Entry::Pax("MSWINDOWS.rawsd", &sd),
            Entry::Pax("MSWINDOWS.xattr.$CI.CATALOGHINT", &ea),
            Entry::File("Files/sub/a.dll", b"payload"),
            Entry::HardLink("Files/sub/b.dll", "Files/sub/a.dll"),
            Entry::Symlink("Files/sub/l", "../a.dll"),
            Entry::File("Files/sub/.wh.gone.dll", b""),
            Entry::Dir("Hives/"),
            Entry::File("Hives/System_Delta", b"regf"),
        ]);
        let pending = staged.unwrap();
        let import = root.join("import");

        assert_eq!(
            read_transport(&import.join("Files.$wcidirs$")),
            (8208, vec![])
        );
        assert_eq!(
            read_transport(&import.join("Files/sub.$wcidirs$")),
            (0x10, vec![(3, b"descriptor".to_vec())])
        );
        assert!(import.join("Files/sub").is_dir());
        let (attributes, streams) = read_transport(&import.join("Files/sub/a.dll"));
        assert_eq!(attributes, 32);
        assert_eq!(
            streams,
            [
                (3, b"descriptor".to_vec()),
                (
                    2,
                    encode_ea_buffer(&[("$CI.CATALOGHINT".into(), b"hint".to_vec())])
                ),
                (1, b"payload".to_vec()),
            ]
        );
        assert_eq!(
            read_transport(&import.join("Files/sub/l")),
            (
                0,
                vec![(8, encode_link_reparse("../a.dll", false).unwrap())]
            )
        );
        assert_eq!(
            fs::read(import.join("Hives/System_Delta")).unwrap(),
            b"regf"
        );
        assert!(import.join("Hives.$wcidirs$").is_file());
        for absent in ["Files/sub/b.dll", "Files/sub/c.dll", "Files/sub/gone.dll"] {
            assert!(!import.join(absent).exists(), "{absent}");
        }
        assert!(!import.join("Files/sub/.wh.gone.dll").exists());

        assert_eq!(pending.whiteouts, [components("Files/sub/gone.dll")]);
        assert_eq!(
            links(&pending),
            [
                (
                    "Files/sub/c.dll".to_string(),
                    "layer:Files/sub/a.dll".to_string()
                ),
                (
                    "Files/sub/b.dll".to_string(),
                    "layer:Files/sub/a.dll".to_string()
                ),
            ]
        );
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:arrowslit.images.extraction-confinement/test]
    #[test]
    fn misplaced_child_layer_entries_are_refused() {
        use Entry::{Dir, File, HardLink, Pax, Symlink};
        let cases: Vec<(&str, Vec<Entry<'_>>)> = vec![
            (
                "outside Files and Hives",
                vec![File("layerchain.json", b"[]")],
            ),
            ("which no parent layer has", vec![Dir("UtilityVM/")]),
            ("not a directory", vec![File("Files", b"")]),
            (
                "precedes its directory",
                vec![Dir("Files/"), File("Files/a/b.dll", b"")],
            ),
            (
                "directory metadata",
                vec![Dir("Files/"), File("Files/a.$WCIDIRS$", b"")],
            ),
            ("hive delta", vec![Dir("Hives/"), Dir("Hives/x/")]),
            (
                "hive delta",
                vec![Dir("Hives/"), Symlink("Hives/x", "C:\\")],
            ),
            (
                "can delete",
                vec![Dir("Hives/"), File("Hives/.wh.Sam_Delta", b"")],
            ),
            (
                "can delete",
                vec![Dir("Files/"), File("Files/.wh..wh..opq", b"")],
            ),
            (
                "repeats a path",
                vec![
                    Dir("Files/"),
                    File("Files/a", b""),
                    File("Files/.wh.a", b""),
                ],
            ),
            (
                "beneath a link",
                vec![
                    Dir("Files/"),
                    Pax("MSWINDOWS.fileattr", "1040"),
                    Symlink("Files/l", "C:\\"),
                    File("Files/l/evil.dll", b""),
                ],
            ),
            (
                "not under Files",
                vec![
                    Dir("Files/"),
                    Dir("Hives/"),
                    File("Hives/Sam_Delta", b""),
                    HardLink("Files/sam", "Hives/Sam_Delta"),
                ],
            ),
            (
                "climbs out",
                vec![Dir("Files/"), HardLink("Files/h", "../outside")],
            ),
        ];
        for (reason, entries) in cases {
            let (root, staged) = stage_layer(&entries);
            let err = format!("{:#}", staged.expect_err(reason));
            assert!(err.contains(reason), "{reason}: {err}");
            fs::remove_dir_all(root).unwrap();
        }
    }
}
