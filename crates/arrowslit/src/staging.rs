//! Confinement for untrusted Windows container layer archives.
//!
//! Two independent checks keep every entry inside the layer's staging
//! directory. [`StagingTree`] judges each entry against the tree the archive
//! has described so far, before anything touches the disk. The filesystem
//! helpers then walk the staging directory one component at a time and refuse
//! anything that is not a plain directory or file, so the disk can never
//! disagree with the tree in a way that leads outside it (NTFS 8.3 aliases,
//! case-insensitive names, or links planted by something else).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind<'a> {
    Directory,
    File,
    Symlink,
    /// A hard link, by the archive path of its source.
    HardLink(&'a str),
    /// The path a child layer's whiteout deletes from its parents: it holds
    /// nothing, and no other entry of the layer may take it.
    Whiteout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    /// The only node another entry may sit beneath.
    Directory,
    /// The only node a hard link chain may end at.
    File,
    /// A hard link, holding its source's components: that source need not
    /// be in the tree yet.
    HardLink(Vec<String>),
    /// A link, anything carrying reparse data, a whiteout, or a reserved name.
    Opaque,
}

/// NTFS gives a file at most 1024 names, which bounds any chain of hard links
/// that could be created: a walk past it has looped or could never be made.
const MAX_HARD_LINK_HOPS: usize = 1024;

/// The staging tree an archive has described so far, keyed the way NTFS
/// compares names: case-insensitively.
#[derive(Debug, Default)]
pub struct StagingTree {
    nodes: HashMap<String, Node>,
}

impl StagingTree {
    /// Keeps `name` at the staging root for the converter's own files.
    pub fn reserve(&mut self, name: &str) {
        self.nodes.insert(fold(&[name]), Node::Opaque);
    }

    /// Validates one entry against the tree and records it. Returns the
    /// entry's path components, or `None` when it names the staging root.
    /// Only a directory entry may repeat a path, and only an existing plain
    /// directory.
    // [spec:ars:req:arrowslit.images.extraction-confinement]
    pub fn admit(
        &mut self,
        name: &str,
        kind: EntryKind,
        reparse: bool,
    ) -> Result<Option<Vec<String>>> {
        let components = entry_components(name)?;
        if components.is_empty() {
            return Ok(None);
        }
        for depth in 1..components.len() {
            let parent = self.nodes.get(&fold(&components[..depth]));
            if parent.is_some_and(|node| *node != Node::Directory) {
                bail!("layer entry {name:?} lies beneath a link or a non-directory");
            }
        }
        let node = match (kind, reparse) {
            (EntryKind::Directory, false) => Node::Directory,
            (EntryKind::File, false) => Node::File,
            (EntryKind::HardLink(_), true) => {
                bail!("layer hard link {name:?} carries reparse data")
            }
            (EntryKind::HardLink(source), false) => Node::HardLink(entry_components(source)?),
            _ => Node::Opaque,
        };
        let key = fold(&components);
        match self.nodes.get(&key) {
            None => {}
            Some(Node::Directory) if node == Node::Directory => return Ok(Some(components)),
            Some(_) => bail!("layer entry {name:?} repeats a path already in the layer"),
        }
        for depth in 1..components.len() {
            self.nodes
                .entry(fold(&components[..depth]))
                .or_insert(Node::Directory);
        }
        self.nodes.insert(key, node);
        Ok(Some(components))
    }

    /// Whether the archive has described `name`, itself or as a directory
    /// above another entry.
    pub fn holds(&self, name: &str) -> Result<bool> {
        Ok(self.nodes.contains_key(&fold(&entry_components(name)?)))
    }

    /// Resolves a hard link's source to the plain regular file this archive
    /// placed itself at the end of its chain: the source may be another hard
    /// link of the archive, wherever the archive puts it.
    // [spec:ars:req:arrowslit.images.extraction-confinement]
    // [spec:ars:req:arrowslit.images.hard-link-chains]
    pub fn hard_link_source(&self, source: &str) -> Result<Vec<String>> {
        let mut components = entry_components(source)?;
        for _ in 0..MAX_HARD_LINK_HOPS {
            match self.nodes.get(&fold(&components)) {
                Some(Node::File) => return Ok(components),
                Some(Node::HardLink(next)) => components = next.clone(),
                _ => bail!(
                    "layer hard link source {source:?} leads to {:?}, not a regular file in this layer",
                    components.join("/")
                ),
            }
        }
        bail!("layer hard link source {source:?} loops or chains past NTFS's link limit")
    }
}

/// Splits an archive path into components, each naming nothing but a child
/// of the one before. Leading separators are dropped, as tar does; `..` is
/// refused rather than resolved.
// [spec:ars:req:arrowslit.images.extraction-confinement]
pub fn entry_components(name: &str) -> Result<Vec<String>> {
    let mut components = Vec::new();
    for part in name.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => bail!("layer path {name:?} climbs out of its directory"),
            _ => {
                ensure!(
                    is_plain_component(part),
                    "layer path {name:?} has a component Windows would reinterpret: {part:?}"
                );
                components.push(part.to_owned());
            }
        }
    }
    Ok(components)
}

/// Win32 gives these a meaning of their own: `:` (drives and alternate data
/// streams), wildcard and reserved characters, the trailing dots and spaces
/// it strips, and DOS device names.
fn is_plain_component(part: &str) -> bool {
    const RESERVED: &[char] = &['<', '>', ':', '"', '|', '?', '*'];
    if part
        .chars()
        .any(|c| c.is_control() || RESERVED.contains(&c))
        || part.ends_with(['.', ' '])
    {
        return false;
    }
    let stem = part.split('.').next().unwrap_or(part).trim_end_matches(' ');
    !is_dos_device(&stem.to_ascii_uppercase())
}

fn is_dos_device(stem: &str) -> bool {
    if matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let Some(unit) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut chars = unit.chars();
    matches!((chars.next(), chars.next()), (Some(c), None) if "0123456789¹²³".contains(c))
}

/// One code point at a time, as NTFS's upcase table maps names.
fn fold(components: &[impl AsRef<str>]) -> String {
    let mut key = String::new();
    for (idx, component) in components.iter().enumerate() {
        if idx > 0 {
            key.push('/');
        }
        for c in component.as_ref().chars() {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) => key.push(u),
                _ => key.push(c),
            }
        }
    }
    key
}

/// Creates each missing directory of `components` beneath `root` and returns
/// the last. Refuses as soon as a component exists as anything but a plain
/// directory, so no symbolic link, junction, mount point or other reparse
/// point is ever traversed.
// [spec:ars:req:arrowslit.images.extraction-confinement]
pub fn create_dirs(root: &Path, components: &[String]) -> Result<PathBuf> {
    let mut path = root.to_path_buf();
    for component in components {
        path.push(component);
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
        }
        ensure_plain(&path, true)?;
    }
    Ok(path)
}

/// Returns `components` beneath `root` once each is still a plain directory.
// [spec:ars:req:arrowslit.images.extraction-confinement]
pub fn existing_dirs(root: &Path, components: &[String]) -> Result<PathBuf> {
    let mut path = root.to_path_buf();
    for component in components {
        path.push(component);
        ensure_plain(&path, true)?;
    }
    Ok(path)
}

/// Returns `components` beneath `root` once it is a plain regular file under
/// plain directories.
// [spec:ars:req:arrowslit.images.extraction-confinement]
pub fn existing_file(root: &Path, components: &[String]) -> Result<PathBuf> {
    let (name, parents) = components.split_last().context("empty layer path")?;
    let path = existing_dirs(root, parents)?.join(name);
    ensure_plain(&path, false)?;
    Ok(path)
}

/// Creates a regular file at `path`, which must not exist: an entry already
/// there, a dangling link included, is an error and is never opened.
// [spec:ars:req:arrowslit.images.extraction-confinement]
pub fn create_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))
}

fn ensure_plain(path: &Path, directory: bool) -> Result<()> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    let kind = if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    // `is_dir` alone misses reparse points whose tag is not a name surrogate.
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
    };
    #[cfg(not(windows))]
    let reparse = meta.file_type().is_symlink();
    ensure!(
        kind && !reparse,
        "{} is a link, reparse point or not a plain {}",
        path.display(),
        if directory { "directory" } else { "file" }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn admit(tree: &mut StagingTree, name: &str, kind: EntryKind) -> Result<Option<Vec<String>>> {
        tree.admit(name, kind, false)
    }

    // [spec:ars:req:arrowslit.images.extraction-confinement/test]
    #[test]
    fn entry_names_cannot_escape_or_alias() {
        assert_eq!(
            entry_components("./Files//Windows/./win.ini").unwrap(),
            ["Files", "Windows", "win.ini"]
        );
        assert_eq!(entry_components("/Files/a").unwrap(), ["Files", "a"]);
        assert_eq!(entry_components(r"Files\a\b").unwrap(), ["Files", "a", "b"]);
        assert!(entry_components("./").unwrap().is_empty());
        assert_eq!(
            entry_components("Files/console.txt").unwrap(),
            ["Files", "console.txt"]
        );
        assert_eq!(entry_components("Files/COM10").unwrap(), ["Files", "COM10"]);

        for name in [
            "../evil",
            "Files/../../evil",
            r"Files\..\..\evil",
            r"C:\Windows\System32\evil.dll",
            "Files/a.txt:hidden",
            "Files/dir::$INDEX_ALLOCATION/x",
            "Files/a\0b",
            "Files/a?",
            "Files/trailing.",
            "Files/trailing ",
            "Files/CON",
            "Files/nul.txt",
            "Files/com1",
            "Files/LPT²",
            "Files/aux .log",
        ] {
            assert!(entry_components(name).is_err(), "{name:?} was accepted");
        }
    }

    // [spec:ars:req:arrowslit.images.extraction-confinement/test]
    #[test]
    fn entries_beneath_links_are_refused() {
        let mut tree = StagingTree::default();
        admit(&mut tree, "Files/abs", EntryKind::Symlink).unwrap();
        admit(&mut tree, "Files/rel", EntryKind::Symlink).unwrap();
        tree.admit("Files/junction/", EntryKind::Directory, true)
            .unwrap();
        tree.admit("Files/reparse", EntryKind::File, true).unwrap();
        admit(&mut tree, "Files/plain", EntryKind::File).unwrap();
        admit(&mut tree, "Files/hard", EntryKind::HardLink("Files/plain")).unwrap();
        for name in [
            "Files/abs/evil.dll",
            "files/ABS/evil.dll",
            "Files/rel/sub/evil.dll",
            "Files/junction/evil.dll",
            "Files/reparse/evil.dll",
            "Files/plain/evil.dll",
            "Files/hard/evil.dll",
        ] {
            assert!(admit(&mut tree, name, EntryKind::File).is_err(), "{name:?}");
            assert!(
                admit(&mut tree, name, EntryKind::Directory).is_err(),
                "{name:?}"
            );
        }
    }

    // [spec:ars:req:arrowslit.images.extraction-confinement/test]
    #[test]
    fn duplicate_paths_are_refused() {
        let mut tree = StagingTree::default();
        admit(&mut tree, "Files/link", EntryKind::Symlink).unwrap();
        assert!(admit(&mut tree, "Files/link", EntryKind::File).is_err());
        assert!(admit(&mut tree, "Files/LINK", EntryKind::Directory).is_err());
        assert!(admit(&mut tree, "Files/link", EntryKind::Symlink).is_err());

        admit(&mut tree, "Files/a.txt", EntryKind::File).unwrap();
        assert!(admit(&mut tree, "Files/A.TXT", EntryKind::File).is_err());
        assert!(admit(&mut tree, "Files/a.txt", EntryKind::HardLink("Files/b")).is_err());

        admit(&mut tree, "Files/dir/inner", EntryKind::File).unwrap();
        assert_eq!(
            admit(&mut tree, "Files/dir/", EntryKind::Directory).unwrap(),
            Some(vec!["Files".to_owned(), "dir".to_owned()])
        );
        assert!(admit(&mut tree, "Files/dir", EntryKind::File).is_err());
        assert!(tree.admit("Files/dir", EntryKind::Directory, true).is_err());

        tree.reserve("layerchain.json");
        assert!(admit(&mut tree, "LayerChain.json", EntryKind::File).is_err());
        assert!(admit(&mut tree, "layerchain.json/x", EntryKind::File).is_err());
    }

    // [spec:ars:req:arrowslit.images.extraction-confinement/test]
    #[test]
    fn hard_links_name_only_layer_files() {
        let mut tree = StagingTree::default();
        admit(&mut tree, "Files/a.dll", EntryKind::File).unwrap();
        admit(&mut tree, "Files/link", EntryKind::Symlink).unwrap();
        admit(&mut tree, "Files/hard", EntryKind::HardLink("Files/link")).unwrap();
        tree.admit("Files/reparse", EntryKind::File, true).unwrap();
        let reparse_link = EntryKind::HardLink("Files/a.dll");
        assert!(tree.admit("Files/x", reparse_link, true).is_err());
        for source in ["../../outside/secret", r"C:\Windows\win.ini", "Files/a:b"] {
            assert!(admit(&mut tree, "Files/y", EntryKind::HardLink(source)).is_err());
        }

        assert_eq!(
            tree.hard_link_source(r"files\A.DLL").unwrap(),
            ["files", "A.DLL"]
        );
        for source in [
            "../../outside/secret",
            r"C:\Windows\System32\config\SAM",
            "/etc/shadow",
            "Files",
            "Files/link",
            "Files/hard",
            "Files/reparse",
            "Files/missing",
            "",
        ] {
            assert!(tree.hard_link_source(source).is_err(), "{source:?}");
        }
    }

    // [spec:ars:req:arrowslit.images.hard-link-chains/test]
    #[test]
    fn hard_link_chains_resolve_to_their_regular_file() {
        let mut tree = StagingTree::default();
        // C names B and B names A before A itself appears.
        admit(&mut tree, "Files/c.inf", EntryKind::HardLink("files/B.INF")).unwrap();
        admit(
            &mut tree,
            "Files/b.inf",
            EntryKind::HardLink(r"Files\a.inf"),
        )
        .unwrap();
        admit(&mut tree, "Files/a.inf", EntryKind::File).unwrap();
        for source in ["Files/a.inf", "Files/b.inf", "Files/c.inf"] {
            assert_eq!(tree.hard_link_source(source).unwrap(), ["Files", "a.inf"]);
        }
        assert!(admit(&mut tree, "Files/c.inf/x", EntryKind::File).is_err());
        assert!(admit(&mut tree, "Files/b.inf/", EntryKind::Directory).is_err());
    }

    // [spec:ars:req:arrowslit.images.hard-link-chains/test]
    #[test]
    fn hard_link_loops_are_refused() {
        let mut tree = StagingTree::default();
        admit(&mut tree, "Files/self", EntryKind::HardLink("Files/SELF")).unwrap();
        admit(&mut tree, "Files/a", EntryKind::HardLink("Files/b")).unwrap();
        admit(&mut tree, "Files/b", EntryKind::HardLink("Files/c")).unwrap();
        admit(&mut tree, "Files/c", EntryKind::HardLink("Files/a")).unwrap();
        for source in ["Files/self", "Files/a", "Files/b", "Files/c"] {
            let err = tree.hard_link_source(source).unwrap_err().to_string();
            assert!(err.contains("loops"), "{source:?}: {err}");
        }
    }

    // [spec:ars:req:arrowslit.images.hard-link-chains/test]
    #[test]
    fn hard_link_chains_must_end_at_a_file() {
        let mut tree = StagingTree::default();
        tree.reserve("layerchain.json");
        admit(&mut tree, "Files/dir/inner", EntryKind::File).unwrap();
        admit(&mut tree, "Files/link", EntryKind::Symlink).unwrap();
        tree.admit("Files/reparse", EntryKind::File, true).unwrap();
        for (idx, end) in [
            "Files/dir",
            "Files/link",
            "Files/reparse",
            "Files/missing",
            "layerchain.json",
            "",
        ]
        .into_iter()
        .enumerate()
        {
            let (first, second) = (format!("Files/first{idx}"), format!("Files/second{idx}"));
            admit(&mut tree, &second, EntryKind::HardLink(end)).unwrap();
            admit(&mut tree, &first, EntryKind::HardLink(&second)).unwrap();
            assert!(tree.hard_link_source(&first).is_err(), "{end:?}");
        }
    }

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn scratch() -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("arrowslit-staging-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("stage")).unwrap();
        fs::create_dir_all(dir.join("outside")).unwrap();
        dir
    }

    fn parts(path: &str) -> Vec<String> {
        entry_components(path).unwrap()
    }

    // [spec:ars:req:arrowslit.images.extraction-confinement/test]
    #[test]
    fn plain_walk_creates_and_finds_entries() {
        let root = scratch();
        let stage = root.join("stage");
        let dir = create_dirs(&stage, &parts("Files/a/b")).unwrap();
        assert_eq!(create_dirs(&stage, &parts("Files/a/b")).unwrap(), dir);
        let file = dir.join("f.txt");
        io::Write::write_all(&mut create_file(&file).unwrap(), b"x").unwrap();
        assert!(create_file(&file).is_err());
        assert_eq!(
            existing_file(&stage, &parts("Files/a/b/f.txt")).unwrap(),
            file
        );
        assert!(existing_file(&stage, &parts("Files/a/b")).is_err());
        assert!(existing_dirs(&stage, &parts("Files/a/b/f.txt")).is_err());
        assert!(existing_dirs(&stage, &parts("Files/missing")).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:arrowslit.images.extraction-confinement/test]
    #[cfg(unix)]
    #[test]
    fn plain_walk_never_follows_planted_links() {
        use std::os::unix::fs::symlink;
        let root = scratch();
        let (stage, outside) = (root.join("stage"), root.join("outside"));
        fs::write(outside.join("secret"), b"secret").unwrap();
        symlink(&outside, stage.join("Files")).unwrap();
        symlink(outside.join("secret"), stage.join("secret")).unwrap();
        symlink(outside.join("new"), stage.join("dangling")).unwrap();

        assert!(create_dirs(&stage, &parts("Files/sub")).is_err());
        assert!(existing_dirs(&stage, &parts("Files")).is_err());
        assert!(existing_file(&stage, &parts("Files/secret")).is_err());
        assert!(existing_file(&stage, &parts("secret")).is_err());
        assert!(create_file(&stage.join("secret")).is_err());
        assert!(create_file(&stage.join("dangling")).is_err());

        assert!(!outside.join("sub").exists());
        assert!(!outside.join("new").exists());
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret");
        fs::remove_dir_all(root).unwrap();
    }
}
