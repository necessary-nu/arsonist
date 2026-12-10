//! Child (delta) layers of a Windows container image.
//!
//! `vmcompute.dll`'s `ImportLayer` reads a child layer in the transport
//! layout hcsshim's legacy layer writer produces (`internal/wclayer/legacy.go`)
//! rather than as extracted files: each directory under `Files\` is described
//! by a sibling `<dir>.$wcidirs$` file, each file under `Files\` holds its
//! Win32 attributes (`u32`) and then its Win32 backup stream, and the hive
//! deltas under `Hives\` are plain files. Import expands the layer over its
//! parents, whose entries it leaves in the layer as placeholders, so the
//! layer's whiteouts delete those placeholders afterwards and its hard links
//! are made afterwards between the imported files.

use std::io::{self, Read, Write};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use arrowslit::layer::{
    BACKUP_DATA, BACKUP_EA_DATA, BACKUP_REPARSE_DATA, BACKUP_SECURITY_DATA, backup_stream_header,
    encode_backup_stream, encode_ea_buffer, encode_link_reparse,
};
use arrowslit::staging::{self, EntryKind, StagingTree};

use super::bundle::{WinEntryMeta, parse_win_pax_meta, utf8_name};
use crate::layers;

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
    /// Hard links, each with the regular file of this layer it names.
    pub(super) links: Vec<(Vec<String>, Vec<String>)>,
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
    let pending = stage(&blob, &transport)?;
    arrowslit::layer::import_child_layer(layers_root, name, &transport, parents)?;
    pending.apply(&layers_root.join(name))?;
    std::fs::remove_dir_all(&transport)?;
    std::fs::remove_file(&blob)?;
    Ok(())
}

/// Writes the child layer archive `blob` into the empty directory `dir` in
/// `ImportLayer`'s transport layout. Every entry is admitted to a
/// [`StagingTree`] first and every write goes through the `staging` helpers,
/// as for a base layer.
// [spec:ars:req:arrowslit.images.extraction-confinement]
pub(super) fn stage(blob: &Path, dir: &Path) -> Result<Pending> {
    #[cfg(windows)]
    let dir = &PathBuf::from(arrowslit::layer::extended_length_path(dir));
    let mut stager = Stager {
        dir,
        tree: StagingTree::default(),
        pending: Pending::default(),
        links: Vec::new(),
    };
    let mut archive = tar::Archive::new(layers::open_layer(blob)?);
    for entry in archive.entries()? {
        stager.entry(&mut entry?)?;
    }
    for (link, source) in stager.links {
        let file = stager.tree.hard_link_source(&source)?;
        ensure!(
            file.first()
                .is_some_and(|top| top.eq_ignore_ascii_case(FILES)),
            "child layer hard link source {source:?} is not under {FILES}"
        );
        stager.pending.links.push((link, file));
    }
    Ok(stager.pending)
}

struct Stager<'a> {
    dir: &'a Path,
    tree: StagingTree,
    pending: Pending,
    links: Vec<(Vec<String>, String)>,
}

impl Stager<'_> {
    fn entry<R: Read>(&mut self, entry: &mut tar::Entry<'_, R>) -> Result<()> {
        let name = utf8_name(&entry.path_bytes())?;
        let meta = parse_win_pax_meta(entry)?;
        let components = staging::entry_components(&name)?;
        let Some((last, parents)) = components.split_last() else {
            return Ok(());
        };
        self.check_place(&name, &components)?;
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
        if top.eq_ignore_ascii_case("UtilityVM") {
            bail!("child layer entry {name:?} changes the utility VM, which is not imported");
        }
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
        ensure!(
            parents
                .first()
                .is_some_and(|top| top.eq_ignore_ascii_case(FILES))
                && !deleted.starts_with(WHITEOUT_PREFIX),
            "child layer whiteout {name:?} names nothing a {FILES} entry can delete"
        );
        let mut path = parents.to_vec();
        path.push(deleted.to_owned());
        if let Some(path) = self
            .tree
            .admit(&path.join("/"), EntryKind::Whiteout, false)?
        {
            self.pending.whiteouts.push(path);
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
        (None, Some(_)) => bail!("an SDDL security descriptor needs Windows to convert"),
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
    /// `ImportLayer` made at `layer_dir`.
    fn apply(&self, layer_dir: &Path) -> Result<()> {
        let layer_dir = PathBuf::from(arrowslit::layer::extended_length_path(layer_dir));
        for path in &self.whiteouts {
            remove_placeholder(&layer_dir, path)?;
        }
        for (link, file) in &self.links {
            let existing = staging::existing_file(&layer_dir, file)?;
            let target = remove_placeholder(&layer_dir, link)?;
            arrowslit::layer::create_hardlink(&target, &existing)?;
        }
        Ok(())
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
        let root = scratch();
        let blob = root.join("layer.tar");
        write_layer(&blob, entries);
        let staged = stage(&blob, &root.join("import"));
        (root, staged)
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
            pending.links,
            [
                (components("Files/sub/c.dll"), components("Files/sub/a.dll")),
                (components("Files/sub/b.dll"), components("Files/sub/a.dll")),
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
            ("utility VM", vec![Dir("UtilityVM/")]),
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
