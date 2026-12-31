//! Deterministic OCI layer writer and order-independent conflict checker
//! ([spec:ars:req:build.layer], [spec:ars:req:build.image.conflicts]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Cursor, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use arsonist_oci::tarball::{self, Header, TarWriter};
use flate2::Compression as GzLevel;
use flate2::GzBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::EntryType;

/// Build date ceiling (`2000-01-01T00:00:00Z`) for reproducible layer timestamps.
// [spec:ars:req:build.layer+1]
pub const BUILD_EPOCH: u64 = 946_684_800;

const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_NAME: &str = ".wh..wh..opq";

/// Normalize an image path to a canonical relative path without leading or
/// trailing slashes (`"/opt/bin/foo"` -> `"opt/bin/foo"`). Returns `None` for
/// root, empty paths, or any path containing `..` or NUL bytes.
pub fn canonical_path(raw: &str) -> Option<String> {
    if raw.bytes().any(|b| b == 0) {
        return None;
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => return None,
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn split_parent(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((dir, name)) => (dir, name),
        None => ("", path),
    }
}

/// Content of a regular file entry in a part's [`Tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileContent {
    Bytes(Vec<u8>),
    File { path: PathBuf, size: u64 },
}

impl FileContent {
    pub fn size(&self) -> u64 {
        match self {
            Self::Bytes(b) => b.len() as u64,
            Self::File { size, .. } => *size,
        }
    }
}

/// Kind of filesystem entry in a part's [`Tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    File(FileContent),
    Dir,
    Symlink(String),
    Hardlink(String),
    CharDevice(u32, u32),
    BlockDevice(u32, u32),
    Fifo,
    /// OCI whiteout deleting a single entry at this path (`dir/.wh.name`).
    Whiteout,
    /// OCI opaque marker hiding lower entries inside this directory (`dir/.wh..wh..opq`).
    OpaqueDir,
}

/// One filesystem entry belonging to a part's layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub kind: EntryKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    /// Extended attributes, emitted as sorted `SCHILY.xattr.<name>` PAX records.
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

impl TreeEntry {
    pub fn file(bytes: Vec<u8>, mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            kind: EntryKind::File(FileContent::Bytes(bytes)),
            mode: mode & 0o7777,
            uid,
            gid,
            mtime: BUILD_EPOCH,
            xattrs: BTreeMap::new(),
        }
    }

    pub fn dir(mode: u32, uid: u32, gid: u32) -> Self {
        Self {
            kind: EntryKind::Dir,
            mode: mode & 0o7777,
            uid,
            gid,
            mtime: BUILD_EPOCH,
            xattrs: BTreeMap::new(),
        }
    }

    pub fn symlink(target: impl Into<String>, uid: u32, gid: u32) -> Self {
        Self {
            kind: EntryKind::Symlink(target.into()),
            mode: 0o777,
            uid,
            gid,
            mtime: BUILD_EPOCH,
            xattrs: BTreeMap::new(),
        }
    }

    pub fn whiteout() -> Self {
        Self {
            kind: EntryKind::Whiteout,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: BUILD_EPOCH,
            xattrs: BTreeMap::new(),
        }
    }

    pub fn opaque_dir() -> Self {
        Self {
            kind: EntryKind::OpaqueDir,
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: BUILD_EPOCH,
            xattrs: BTreeMap::new(),
        }
    }
}

/// The explicit filesystem tree of a single part.
///
/// Ancestor folders are NOT synthesized automatically: only entries explicitly
/// inserted here appear in the emitted layer ([spec:ars:req:build.layer]).
// [spec:ars:req:build.layer+1]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Tree {
    entries: BTreeMap<String, TreeEntry>,
}

impl Tree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn insert(&mut self, raw_path: &str, entry: TreeEntry) -> Result<()> {
        let path = canonical_path(raw_path)
            .with_context(|| format!("invalid layer entry path {raw_path:?}"))?;
        self.entries.insert(path, entry);
        Ok(())
    }

    pub fn entries(&self) -> &BTreeMap<String, TreeEntry> {
        &self.entries
    }

    /// Build the compact [`PathManifest`] describing every path this tree puts
    /// in its layer, for conflict checking and OCI part records.
    pub fn manifest(&self) -> PathManifest {
        let entries = self
            .entries
            .iter()
            .map(|(path, entry)| {
                let kind = match &entry.kind {
                    EntryKind::File(_) | EntryKind::Hardlink(_) => PathKind::File,
                    EntryKind::Dir => PathKind::Dir,
                    EntryKind::Symlink(target) => PathKind::Symlink(target.clone()),
                    EntryKind::CharDevice(_, _)
                    | EntryKind::BlockDevice(_, _)
                    | EntryKind::Fifo => PathKind::Other,
                    EntryKind::Whiteout => PathKind::Whiteout,
                    EntryKind::OpaqueDir => PathKind::OpaqueDir,
                };
                PathEntry {
                    path: path.clone(),
                    kind,
                    mode: entry.mode & 0o7777,
                    uid: entry.uid,
                    gid: entry.gid,
                }
            })
            .collect();
        PathManifest { entries }
    }
}

/// Summary of an uncompressed or compressed layer written from a [`Tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenLayer {
    /// `sha256:<hex>` of the uncompressed tar stream (OCI `diff_id`).
    pub diff_id: String,
    /// `sha256:<hex>` of the emitted blob (equals `diff_id` when uncompressed).
    pub digest: String,
    /// Byte length of the emitted blob.
    pub size: u64,
    /// Byte length of the uncompressed tar stream.
    pub uncompressed_size: u64,
    /// Paths contained in this layer.
    pub manifest: PathManifest,
}

struct HashWriter<W> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W> HashWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    fn finish(self) -> (W, String, u64) {
        let digest = format!(
            "sha256:{}",
            self.hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        (self.inner, digest, self.bytes)
    }
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Re-root hardlink groups onto each group's lexicographically first path so
/// canonical path-sorted tar streams always emit a hardlink's target before any
/// link that points to it (required by containerd/Docker layer unpacking).
fn normalize_hardlink_order(entries: &BTreeMap<String, TreeEntry>) -> BTreeMap<String, TreeEntry> {
    let mut has_forward_link = false;
    for (path, entry) in entries {
        if let EntryKind::Hardlink(target) = &entry.kind
            && path.as_str() < target.as_str()
        {
            has_forward_link = true;
            break;
        }
    }
    if !has_forward_link {
        return entries.clone();
    }

    // Group every hardlink with its resolved non-hardlink target.
    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    for (path, entry) in entries {
        if let EntryKind::Hardlink(mut cur) = entry.kind.clone() {
            let mut seen = HashSet::new();
            seen.insert(path.clone());
            while let Some(target_entry) = entries.get(&cur) {
                if let EntryKind::Hardlink(next) = &target_entry.kind {
                    if !seen.insert(cur.clone()) {
                        break;
                    }
                    cur = next.clone();
                } else {
                    break;
                }
            }
            groups.entry(cur).or_default().push(path.clone());
        }
    }

    let mut out = entries.clone();
    for (orig_root, mut members) in groups {
        let Some(root_entry) = entries.get(&orig_root) else {
            continue;
        };
        if matches!(root_entry.kind, EntryKind::Hardlink(_)) {
            continue;
        }
        members.push(orig_root.clone());
        members.sort();
        members.dedup();
        let new_root = members[0].clone();
        if new_root == orig_root {
            continue;
        }
        out.insert(new_root.clone(), root_entry.clone());
        for member in &members[1..] {
            if let Some(e) = out.get_mut(member) {
                e.kind = EntryKind::Hardlink(new_root.clone());
            }
        }
    }
    out
}

/// Write a deterministic uncompressed OCI tar layer for `tree`.
// [spec:ars:req:build.layer+1]
pub fn write_layer_tar<W: Write>(tree: &Tree, out: W) -> Result<WrittenLayer> {
    let normalized = normalize_hardlink_order(&tree.entries);
    let mut tar = TarWriter::new(HashWriter::new(out));
    for (path, entry) in &normalized {
        write_entry(&mut tar, path, entry)?;
    }
    let hw = tar.finish().context("finishing tar stream")?;
    let (_, diff_id, size) = hw.finish();
    Ok(WrittenLayer {
        digest: diff_id.clone(),
        diff_id,
        size,
        uncompressed_size: size,
        manifest: tree.manifest(),
    })
}

/// Write a deterministic gzip-compressed OCI layer blob for `tree`.
///
/// The gzip header carries mtime 0 and no filename so compressed output is
/// reproducible across builds on the same compressor.
// [spec:ars:req:build.layer+1]
pub fn write_layer_gzip<W: Write>(tree: &Tree, out: W) -> Result<WrittenLayer> {
    let normalized = normalize_hardlink_order(&tree.entries);
    let compressed_hw = HashWriter::new(out);
    let gz = GzBuilder::new()
        .mtime(0)
        .write(compressed_hw, GzLevel::default());
    let mut tar = TarWriter::new(HashWriter::new(gz));
    for (path, entry) in &normalized {
        write_entry(&mut tar, path, entry)?;
    }
    let raw_hw = tar.finish().context("finishing tar stream")?;
    let (gz, diff_id, uncompressed_size) = raw_hw.finish();
    let compressed_hw = gz.finish().context("finishing gzip stream")?;
    let (_, digest, size) = compressed_hw.finish();
    Ok(WrittenLayer {
        diff_id,
        digest,
        size,
        uncompressed_size,
        manifest: tree.manifest(),
    })
}

/// Write a deterministic zstd-compressed OCI layer blob for `tree`.
// [spec:ars:req:build.layer+1]
// [spec:ars:req:build.image.docker]
pub fn write_layer_zstd<W: Write>(tree: &Tree, out: W) -> Result<WrittenLayer> {
    let mut tar_bytes = Vec::new();
    let raw = write_layer_tar(tree, &mut tar_bytes)?;
    let mut compressed_hw = HashWriter::new(out);
    ruzstd::encoding::compress(
        &tar_bytes[..],
        &mut compressed_hw,
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    compressed_hw.flush().context("flushing zstd stream")?;
    let (_, digest, size) = compressed_hw.finish();
    Ok(WrittenLayer {
        diff_id: raw.diff_id,
        digest,
        size,
        uncompressed_size: raw.uncompressed_size,
        manifest: raw.manifest,
    })
}

/// Write a compressed OCI layer blob using the requested compression algorithm.
// [spec:ars:req:build.image.docker]
pub fn write_layer_compressed<W: Write>(
    tree: &Tree,
    compression: super::model::Compression,
    out: W,
) -> Result<WrittenLayer> {
    match compression {
        super::model::Compression::Gzip => write_layer_gzip(tree, out),
        super::model::Compression::Zstd => write_layer_zstd(tree, out),
    }
}

fn write_entry<W: Write>(tar: &mut TarWriter<W>, path: &str, entry: &TreeEntry) -> Result<()> {
    let mtime = entry.mtime.min(BUILD_EPOCH);
    let pax: Vec<(Vec<u8>, Vec<u8>)> = entry
        .xattrs
        .iter()
        .map(|(k, v)| (format!("SCHILY.xattr.{k}").into_bytes(), v.clone()))
        .collect();

    match &entry.kind {
        EntryKind::File(content) => {
            let h = Header {
                path: path.as_bytes(),
                typeflag: tarball::REGULAR,
                mode: entry.mode & 0o7777,
                uid: u64::from(entry.uid),
                gid: u64::from(entry.gid),
                mtime,
                size: content.size(),
                pax: &pax,
                ..Header::default()
            };
            match content {
                FileContent::Bytes(bytes) => {
                    let mut cursor = Cursor::new(bytes);
                    tar.append(&h, &mut cursor)
                        .with_context(|| format!("writing layer file /{path}"))?;
                }
                FileContent::File {
                    path: host_path, ..
                } => {
                    let mut file = File::open(host_path)
                        .with_context(|| format!("opening {}", host_path.display()))?;
                    tar.append(&h, &mut file)
                        .with_context(|| format!("writing layer file /{path}"))?;
                }
            }
        }
        EntryKind::Dir => {
            let h = Header {
                path: path.as_bytes(),
                typeflag: tarball::DIRECTORY,
                mode: entry.mode & 0o7777,
                uid: u64::from(entry.uid),
                gid: u64::from(entry.gid),
                mtime,
                pax: &pax,
                ..Header::default()
            };
            tar.append(&h, &mut io::empty())
                .with_context(|| format!("writing layer dir /{path}"))?;
        }
        EntryKind::Symlink(target) => {
            let h = Header {
                path: path.as_bytes(),
                typeflag: tarball::SYMLINK,
                mode: entry.mode & 0o7777,
                uid: u64::from(entry.uid),
                gid: u64::from(entry.gid),
                mtime,
                link: target.as_bytes(),
                pax: &pax,
                ..Header::default()
            };
            tar.append(&h, &mut io::empty())
                .with_context(|| format!("writing layer symlink /{path}"))?;
        }
        EntryKind::Hardlink(target) => {
            let target_norm = canonical_path(target)
                .with_context(|| format!("invalid hardlink target {target:?} for /{path}"))?;
            let h = Header {
                path: path.as_bytes(),
                typeflag: tarball::HARDLINK,
                mode: entry.mode & 0o7777,
                uid: u64::from(entry.uid),
                gid: u64::from(entry.gid),
                mtime,
                link: target_norm.as_bytes(),
                pax: &pax,
                ..Header::default()
            };
            tar.append(&h, &mut io::empty())
                .with_context(|| format!("writing layer hardlink /{path}"))?;
        }
        EntryKind::CharDevice(major, minor) => {
            let h = Header {
                path: path.as_bytes(),
                typeflag: tarball::CHAR,
                mode: entry.mode & 0o7777,
                uid: u64::from(entry.uid),
                gid: u64::from(entry.gid),
                mtime,
                device: (*major, *minor),
                pax: &pax,
                ..Header::default()
            };
            tar.append(&h, &mut io::empty())
                .with_context(|| format!("writing layer char device /{path}"))?;
        }
        EntryKind::BlockDevice(major, minor) => {
            let h = Header {
                path: path.as_bytes(),
                typeflag: tarball::BLOCK_DEVICE,
                mode: entry.mode & 0o7777,
                uid: u64::from(entry.uid),
                gid: u64::from(entry.gid),
                mtime,
                device: (*major, *minor),
                pax: &pax,
                ..Header::default()
            };
            tar.append(&h, &mut io::empty())
                .with_context(|| format!("writing layer block device /{path}"))?;
        }
        EntryKind::Fifo => {
            let h = Header {
                path: path.as_bytes(),
                typeflag: tarball::FIFO,
                mode: entry.mode & 0o7777,
                uid: u64::from(entry.uid),
                gid: u64::from(entry.gid),
                mtime,
                pax: &pax,
                ..Header::default()
            };
            tar.append(&h, &mut io::empty())
                .with_context(|| format!("writing layer fifo /{path}"))?;
        }
        EntryKind::Whiteout => {
            let (dir, name) = split_parent(path);
            let wh_path = if dir.is_empty() {
                format!("{WHITEOUT_PREFIX}{name}")
            } else {
                format!("{dir}/{WHITEOUT_PREFIX}{name}")
            };
            let h = Header {
                path: wh_path.as_bytes(),
                typeflag: tarball::REGULAR,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: BUILD_EPOCH,
                ..Header::default()
            };
            tar.append(&h, &mut io::empty())
                .with_context(|| format!("writing whiteout for /{path}"))?;
        }
        EntryKind::OpaqueDir => {
            let opq_path = format!("{path}/{OPAQUE_NAME}");
            let h = Header {
                path: opq_path.as_bytes(),
                typeflag: tarball::REGULAR,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: BUILD_EPOCH,
                ..Header::default()
            };
            tar.append(&h, &mut io::empty())
                .with_context(|| format!("writing opaque marker for /{path}"))?;
        }
    }
    Ok(())
}

/// Kind of path recorded in a [`PathManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum PathKind {
    File,
    Dir,
    Symlink(String),
    Other,
    Whiteout,
    OpaqueDir,
}

/// One path's kind, mode, and numeric owner in a part or base manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathEntry {
    pub path: String,
    pub kind: PathKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Compact path inventory of a layer or flattened base image, stored in part
/// records so conflict checking does not need layer blobs.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathManifest {
    pub entries: Vec<PathEntry>,
}

impl PathManifest {
    /// Read a [`PathManifest`] from a single uncompressed OCI tar layer.
    pub fn from_tar(reader: impl Read) -> Result<Self> {
        let mut archive = tar::Archive::new(reader);
        let mut by_path: BTreeMap<String, PathEntry> = BTreeMap::new();
        for item in archive.entries().context("reading layer tar entries")? {
            let entry = item.context("reading layer tar entry")?;
            let etype = entry.header().entry_type();
            if etype == EntryType::XGlobalHeader || etype == EntryType::XHeader {
                continue;
            }
            let raw = entry.path_bytes();
            let raw_str = String::from_utf8_lossy(&raw);
            let Some(norm) = canonical_path(&raw_str) else {
                continue;
            };
            let (dir, name) = split_parent(&norm);
            let mode = entry.header().mode().unwrap_or(0) & 0o7777;
            let uid = entry.header().uid().unwrap_or(0) as u32;
            let gid = entry.header().gid().unwrap_or(0) as u32;

            if name == OPAQUE_NAME {
                if !dir.is_empty() {
                    by_path.insert(
                        dir.to_owned(),
                        PathEntry {
                            path: dir.to_owned(),
                            kind: PathKind::OpaqueDir,
                            mode: 0o755,
                            uid: 0,
                            gid: 0,
                        },
                    );
                }
                continue;
            }
            if let Some(target_name) = name.strip_prefix(WHITEOUT_PREFIX) {
                let target_path = if dir.is_empty() {
                    target_name.to_owned()
                } else {
                    format!("{dir}/{target_name}")
                };
                by_path.insert(
                    target_path.clone(),
                    PathEntry {
                        path: target_path,
                        kind: PathKind::Whiteout,
                        mode: 0o644,
                        uid: 0,
                        gid: 0,
                    },
                );
                continue;
            }

            let kind = match etype {
                EntryType::Directory => PathKind::Dir,
                EntryType::Symlink => {
                    let link = entry
                        .link_name_bytes()
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_default();
                    PathKind::Symlink(link)
                }
                EntryType::Regular | EntryType::Continuous | EntryType::Link => PathKind::File,
                _ => PathKind::Other,
            };
            by_path.insert(
                norm.clone(),
                PathEntry {
                    path: norm,
                    kind,
                    mode,
                    uid,
                    gid,
                },
            );
        }
        Ok(Self {
            entries: by_path.into_values().collect(),
        })
    }

    /// Flatten an ordered stack of base layers (lowest first) into the final
    /// base filesystem manifest, applying whiteouts and opaque directories.
    pub fn flatten_base(layers: &[PathManifest]) -> Self {
        let mut live: BTreeMap<String, PathEntry> = BTreeMap::new();
        for layer in layers {
            // Apply opaque markers before adding entries from this layer.
            for entry in &layer.entries {
                if entry.kind == PathKind::OpaqueDir {
                    let prefix = format!("{}/", entry.path);
                    live.retain(|p, _| !p.starts_with(&prefix));
                }
            }
            for entry in &layer.entries {
                match &entry.kind {
                    PathKind::OpaqueDir => {}
                    PathKind::Whiteout => {
                        let prefix = format!("{}/", entry.path);
                        live.remove(&entry.path);
                        live.retain(|p, _| !p.starts_with(&prefix));
                    }
                    _ => {
                        if !matches!(entry.kind, PathKind::Dir) {
                            let prefix = format!("{}/", entry.path);
                            live.retain(|p, _| !p.starts_with(&prefix));
                        }
                        // Ensure implicit ancestor dirs exist in the base view.
                        for anc in ancestors(&entry.path) {
                            live.entry(anc.clone()).or_insert(PathEntry {
                                path: anc,
                                kind: PathKind::Dir,
                                mode: 0o755,
                                uid: 0,
                                gid: 0,
                            });
                        }
                        live.insert(entry.path.clone(), entry.clone());
                    }
                }
            }
        }
        Self {
            entries: live.into_values().collect(),
        }
    }

    /// Read and flatten base layers from compressed or uncompressed layer files.
    pub fn from_layer_files(paths: &[PathBuf]) -> Result<Self> {
        let mut layers = Vec::with_capacity(paths.len());
        for path in paths {
            let reader = arsonist_oci::layers::open_layer(path)?;
            layers.push(Self::from_tar(reader)?);
        }
        Ok(Self::flatten_base(&layers))
    }
}

/// One added part's paths and declared `replaces`, for conflict checking.
#[derive(Debug, Clone)]
pub struct PartPaths {
    pub name: String,
    pub manifest: PathManifest,
    pub replaces: Vec<String>,
}

/// A conflict between two parts or between a part and the base image.
// [spec:ars:req:build.image.conflicts]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// Image path with a leading `/` (e.g. `"/usr/local/bin/tool"`).
    pub path: String,
    /// First party (part name).
    pub part_a: String,
    /// Second party (part name, or `"base"`).
    pub part_b: String,
    /// Human-readable reason.
    pub reason: String,
}

impl fmt::Display for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "conflict on {} between `{}` and `{}`: {}",
            self.path, self.part_a, self.part_b, self.reason
        )
    }
}

/// Verify that `parts` do not depend on their order and do not illegally
/// overlap each other or `base` ([spec:ars:req:build.image.conflicts]).
// [spec:ars:req:build.image.conflicts]
pub fn check_conflicts(
    base: Option<&PathManifest>,
    parts: &[PartPaths],
) -> std::result::Result<(), Vec<Conflict>> {
    let mut conflicts = Vec::new();
    let base_map: HashMap<&str, &PathEntry> = base
        .map(|b| b.entries.iter().map(|e| (e.path.as_str(), e)).collect())
        .unwrap_or_default();

    // Sort parts by name internally so reported conflicts are deterministic and
    // independent of the order parts were listed in `add`.
    let mut ordered: Vec<&PartPaths> = parts.iter().collect();
    ordered.sort_by(|a, b| a.name.cmp(&b.name));

    // Index explicit entries and implicit ancestor paths for each part.
    let mut path_owners: BTreeMap<&str, Vec<(&str, &PathEntry)>> = BTreeMap::new();
    let mut non_dir_entries: BTreeMap<&str, Vec<(&str, &PathEntry)>> = BTreeMap::new();
    let mut all_part_paths: Vec<(&str, BTreeMap<&str, &PathEntry>, HashSet<String>)> =
        Vec::with_capacity(ordered.len());

    for part in &ordered {
        let mut own_map = BTreeMap::new();
        let mut own_ancestors = HashSet::new();
        for entry in &part.manifest.entries {
            if matches!(entry.kind, PathKind::Whiteout | PathKind::OpaqueDir) {
                continue;
            }
            own_map.insert(entry.path.as_str(), entry);
            path_owners
                .entry(entry.path.as_str())
                .or_default()
                .push((part.name.as_str(), entry));
            if !matches!(entry.kind, PathKind::Dir) {
                non_dir_entries
                    .entry(entry.path.as_str())
                    .or_default()
                    .push((part.name.as_str(), entry));
            }
            for anc in ancestors(&entry.path) {
                own_ancestors.insert(anc);
            }
        }
        all_part_paths.push((part.name.as_str(), own_map, own_ancestors));
    }

    // 1. Same path across two added parts: allowed only if both are folders
    // with the exact same mode and numeric owner.
    for (path, owners) in &path_owners {
        if owners.len() < 2 {
            continue;
        }
        for i in 0..owners.len() {
            for j in (i + 1)..owners.len() {
                let (name_a, a) = owners[i];
                let (name_b, b) = owners[j];
                let both_same_dir = a.kind == PathKind::Dir
                    && b.kind == PathKind::Dir
                    && a.mode == b.mode
                    && a.uid == b.uid
                    && a.gid == b.gid;
                if !both_same_dir {
                    let reason = if a.kind == PathKind::Dir && b.kind == PathKind::Dir {
                        format!(
                            "both define a directory with differing metadata ({:04o} {}:{} vs {:04o} {}:{})",
                            a.mode, a.uid, a.gid, b.mode, b.uid, b.gid
                        )
                    } else {
                        "both parts provide the same path".to_owned()
                    };
                    conflicts.push(Conflict {
                        path: format!("/{path}"),
                        part_a: name_a.to_owned(),
                        part_b: name_b.to_owned(),
                        reason,
                    });
                }
            }
        }
    }

    // 2. One part has a non-directory at `p` while another has a path below `p`.
    for (non_dir_path, owners) in &non_dir_entries {
        for (other_name, other_map, other_ancestors) in &all_part_paths {
            if !other_ancestors.contains(*non_dir_path) {
                continue;
            }
            let prefix = format!("{non_dir_path}/");
            let child = other_map
                .keys()
                .find(|k| k.starts_with(&prefix))
                .copied()
                .unwrap_or(non_dir_path);
            for (owner_name, _) in owners {
                if owner_name == other_name {
                    continue;
                }
                let (a, b) = if owner_name < other_name {
                    (*owner_name, *other_name)
                } else {
                    (*other_name, *owner_name)
                };
                conflicts.push(Conflict {
                    path: format!("/{child}"),
                    part_a: a.to_owned(),
                    part_b: b.to_owned(),
                    reason: format!(
                        "`{owner_name}` has a non-directory at /{non_dir_path} while `{other_name}` places /{child} below it"
                    ),
                });
            }
        }
    }

    // 3. Conflicts against `base`:
    //    - Adding a path strictly below a symbolic link of `base` is always refused.
    //    - Adding a path `base` already has is refused unless both are folders or
    //      the part lists the path (or an ancestor folder) in `replaces`.
    if !base_map.is_empty() {
        for part in &ordered {
            let replaces: Vec<String> = part
                .replaces
                .iter()
                .filter_map(|r| canonical_path(r))
                .collect();
            for entry in &part.manifest.entries {
                if matches!(entry.kind, PathKind::Whiteout | PathKind::OpaqueDir) {
                    continue;
                }
                let mut hit_symlink = false;
                for anc in ancestors(&entry.path) {
                    if let Some(base_anc) = base_map.get(anc.as_str()) {
                        match &base_anc.kind {
                            PathKind::Symlink(target) => {
                                hit_symlink = true;
                                conflicts.push(Conflict {
                                    path: format!("/{}", entry.path),
                                    part_a: part.name.clone(),
                                    part_b: "base".to_owned(),
                                    reason: format!(
                                        "path lies below base symbolic link /{anc} -> {target}"
                                    ),
                                });
                                break;
                            }
                            PathKind::Dir => {}
                            _ if !is_replaced(&anc, &replaces) => {
                                conflicts.push(Conflict {
                                    path: format!("/{}", entry.path),
                                    part_a: part.name.clone(),
                                    part_b: "base".to_owned(),
                                    reason: format!(
                                        "base has a non-directory at /{anc}; list /{anc} in `replaces` if intentional"
                                    ),
                                });
                                break;
                            }
                            _ => {}
                        }
                    }
                }
                if hit_symlink {
                    continue;
                }
                if let Some(base_entry) = base_map.get(entry.path.as_str()) {
                    let both_dirs = entry.kind == PathKind::Dir && base_entry.kind == PathKind::Dir;
                    if !both_dirs && !is_replaced(&entry.path, &replaces) {
                        conflicts.push(Conflict {
                            path: format!("/{}", entry.path),
                            part_a: part.name.clone(),
                            part_b: "base".to_owned(),
                            reason: format!(
                                "path already exists in base; list /{} (or a parent folder) in `replaces` to replace it",
                                entry.path
                            ),
                        });
                    }
                }
            }
        }
    }

    if conflicts.is_empty() {
        Ok(())
    } else {
        Err(conflicts)
    }
}

fn is_replaced(path: &str, replaces: &[String]) -> bool {
    replaces.iter().any(|r| {
        path == r
            || path
                .strip_prefix(r.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn ancestors(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        out.push(parent.to_owned());
        cur = parent;
    }
    out.reverse();
    out
}

/// Fail with a single combined error formatting every conflict.
pub fn format_conflicts(conflicts: &[Conflict]) -> anyhow::Error {
    let body = conflicts
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    anyhow::anyhow!("{body}")
}

/// Validate a layer's paths contain no escaping entries; used by builders.
pub fn ensure_clean_tree(tree: &Tree) -> Result<()> {
    if tree.is_empty() {
        bail!("layer tree is empty");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;

    use super::*;

    // [spec:ars:req:build.layer+1/test]
    #[test]
    fn layer_is_sorted_clamped_minimal_and_reproducible() -> Result<()> {
        struct LayerFacts {
            same_uncompressed_digest: bool,
            same_gzip_digest: bool,
            entry_paths: Vec<String>,
            no_names_or_atime: bool,
            clamped_future_mtime: u64,
            kept_past_mtime: u64,
            xattrs_preserved_and_sorted: bool,
        }
        fn produce() -> LayerFacts {
            let make_tree = |reverse: bool, future_mtime: u64| -> Tree {
                let mut t = Tree::new();
                let mut f1 = TreeEntry::file(b"hello".to_vec(), 0o755, 1000, 1000);
                f1.mtime = future_mtime;
                f1.xattrs.insert("user.b".into(), b"2".to_vec());
                f1.xattrs.insert("user.a".into(), b"1".to_vec());

                let mut f2 = TreeEntry::file(b"old".to_vec(), 0o644, 0, 0);
                f2.mtime = 123_456;

                let d = TreeEntry::dir(0o700, 100, 100);
                let l = TreeEntry::symlink("/usr/bin/true", 0, 0);

                if reverse {
                    t.insert("/var/state", d).unwrap();
                    t.insert("/usr/local/bin/z", l).unwrap();
                    t.insert("/opt/a/old.txt", f2).unwrap();
                    t.insert("/opt/b/hello.sh", f1).unwrap();
                } else {
                    t.insert("/opt/b/hello.sh", f1).unwrap();
                    t.insert("/opt/a/old.txt", f2).unwrap();
                    t.insert("/usr/local/bin/z", l).unwrap();
                    t.insert("/var/state", d).unwrap();
                }
                t
            };

            let t1 = make_tree(false, 1_800_000_000);
            let t2 = make_tree(true, 1_900_000_000);

            let mut tar1 = Vec::new();
            let mut tar2 = Vec::new();
            let w1 = write_layer_tar(&t1, &mut tar1).unwrap();
            let w2 = write_layer_tar(&t2, &mut tar2).unwrap();

            let mut gz1 = Vec::new();
            let mut gz2 = Vec::new();
            let g1 = write_layer_gzip(&t1, &mut gz1).unwrap();
            let g2 = write_layer_gzip(&t2, &mut gz2).unwrap();

            let mut archive = tar::Archive::new(Cursor::new(&tar1));
            let mut entry_paths = Vec::new();
            let mut no_names_or_atime = true;
            let mut clamped_future_mtime = 0;
            let mut kept_past_mtime = 0;
            let mut xattr_keys = Vec::new();
            for item in archive.entries().unwrap() {
                let mut e = item.unwrap();
                let path = e.path().unwrap().to_string_lossy().into_owned();
                let mtime = e.header().mtime().unwrap();
                let uname = e.header().username_bytes().unwrap_or(&[]);
                let gname = e.header().groupname_bytes().unwrap_or(&[]);
                no_names_or_atime &= uname.is_empty() && gname.is_empty();
                if let Ok(Some(exts)) = e.pax_extensions() {
                    for ext in exts {
                        let ext = ext.unwrap();
                        let k = ext.key().unwrap();
                        no_names_or_atime &=
                            k != "atime" && k != "ctime" && k != "uname" && k != "gname";
                        if path == "opt/b/hello.sh" && k.starts_with("SCHILY.xattr.") {
                            xattr_keys.push(k.to_owned());
                        }
                    }
                }
                if path == "opt/b/hello.sh" {
                    clamped_future_mtime = mtime;
                }
                if path == "opt/a/old.txt" {
                    kept_past_mtime = mtime;
                }
                entry_paths.push(path);
            }

            LayerFacts {
                same_uncompressed_digest: w1.diff_id == w2.diff_id && tar1 == tar2,
                same_gzip_digest: g1.digest == g2.digest && g1.diff_id == w1.diff_id,
                entry_paths,
                no_names_or_atime,
                clamped_future_mtime,
                kept_past_mtime,
                xattrs_preserved_and_sorted: xattr_keys
                    == ["SCHILY.xattr.user.a", "SCHILY.xattr.user.b"],
            }
        }
        fn check(
            LayerFacts {
                same_uncompressed_digest,
                same_gzip_digest,
                entry_paths,
                no_names_or_atime,
                clamped_future_mtime,
                kept_past_mtime,
                xattrs_preserved_and_sorted,
            }: LayerFacts,
        ) -> Result<()> {
            ensure!(same_uncompressed_digest);
            ensure!(same_gzip_digest);
            // Implicit parent folders (opt, opt/a, opt/b, usr, usr/local, var)
            // are NOT emitted; only the 4 explicit entries appear, sorted.
            ensure!(
                entry_paths
                    == [
                        "opt/a/old.txt",
                        "opt/b/hello.sh",
                        "usr/local/bin/z",
                        "var/state",
                    ]
            );
            ensure!(no_names_or_atime);
            ensure!(clamped_future_mtime == BUILD_EPOCH);
            ensure!(kept_past_mtime == 123_456);
            ensure!(xattrs_preserved_and_sorted);
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:build.image.conflicts/test]
    #[test]
    fn conflicts_enforce_order_independence_and_base_rules() -> Result<()> {
        struct ConflictFacts {
            disjoint_and_same_dir_ok: bool,
            same_file_refused_naming_both: bool,
            dir_mode_mismatch_refused: bool,
            file_vs_child_refused_both_orders: bool,
            base_symlink_ancestor_refused: bool,
            base_file_refused_without_replaces: bool,
            base_file_allowed_with_replaces: bool,
            base_dir_allowed_without_replaces: bool,
        }
        fn produce() -> ConflictFacts {
            let mut base_tree = Tree::new();
            base_tree
                .insert("/lib", TreeEntry::symlink("usr/lib", 0, 0))
                .unwrap();
            base_tree
                .insert(
                    "/etc/hosts",
                    TreeEntry::file(b"127.0.0.1".to_vec(), 0o644, 0, 0),
                )
                .unwrap();
            base_tree
                .insert("/opt", TreeEntry::dir(0o755, 0, 0))
                .unwrap();
            let base = PathManifest::flatten_base(&[base_tree.manifest()]);

            let part =
                |name: &str, entries: &[(&str, TreeEntry)], replaces: &[&str]| -> PartPaths {
                    let mut t = Tree::new();
                    for (p, e) in entries {
                        t.insert(p, e.clone()).unwrap();
                    }
                    PartPaths {
                        name: name.to_owned(),
                        manifest: t.manifest(),
                        replaces: replaces.iter().map(|s| (*s).to_owned()).collect(),
                    }
                };

            let p_a = part(
                "alpha",
                &[
                    ("/opt/tool", TreeEntry::dir(0o755, 0, 0)),
                    ("/opt/tool/a", TreeEntry::file(b"a".to_vec(), 0o755, 0, 0)),
                ],
                &[],
            );
            let p_b = part(
                "beta",
                &[
                    ("/opt/tool", TreeEntry::dir(0o755, 0, 0)),
                    ("/opt/tool/b", TreeEntry::file(b"b".to_vec(), 0o755, 0, 0)),
                ],
                &[],
            );
            let disjoint_and_same_dir_ok =
                check_conflicts(Some(&base), &[p_a.clone(), p_b.clone()]).is_ok()
                    && check_conflicts(Some(&base), &[p_b, p_a]).is_ok();

            let dup_1 = part(
                "hfst",
                &[(
                    "/etc/installed",
                    TreeEntry::file(b"1".to_vec(), 0o644, 0, 0),
                )],
                &[],
            );
            let dup_2 = part(
                "cg3",
                &[(
                    "/etc/installed",
                    TreeEntry::file(b"2".to_vec(), 0o644, 0, 0),
                )],
                &[],
            );
            let dup_err = check_conflicts(None, &[dup_1, dup_2]).unwrap_err();
            let same_file_refused_naming_both = dup_err.iter().any(|c| {
                let msg = c.to_string();
                msg.contains("/etc/installed") && msg.contains("hfst") && msg.contains("cg3")
            });

            let dir_1 = part("d1", &[("/opt/d", TreeEntry::dir(0o755, 0, 0))], &[]);
            let dir_2 = part("d2", &[("/opt/d", TreeEntry::dir(0o700, 0, 0))], &[]);
            let dir_mode_mismatch_refused = check_conflicts(None, &[dir_1, dir_2]).is_err();

            let file_p = part(
                "fpart",
                &[("/opt/x", TreeEntry::file(b"x".to_vec(), 0o644, 0, 0))],
                &[],
            );
            let child_p = part(
                "cpart",
                &[("/opt/x/y", TreeEntry::file(b"y".to_vec(), 0o644, 0, 0))],
                &[],
            );
            let e_ab = check_conflicts(None, &[file_p.clone(), child_p.clone()]).unwrap_err();
            let e_ba = check_conflicts(None, &[child_p, file_p]).unwrap_err();
            let file_vs_child_refused_both_orders = e_ab == e_ba && !e_ab.is_empty();

            let under_sym = part(
                "badlib",
                &[("/lib/foo.so", TreeEntry::file(b"x".to_vec(), 0o644, 0, 0))],
                &["/lib"],
            );
            let sym_err = check_conflicts(Some(&base), &[under_sym]).unwrap_err();
            let base_symlink_ancestor_refused = sym_err
                .iter()
                .any(|c| c.path == "/lib/foo.so" && c.reason.contains("symbolic link"));

            let overwrite_no = part(
                "ov",
                &[("/etc/hosts", TreeEntry::file(b"x".to_vec(), 0o644, 0, 0))],
                &[],
            );
            let base_file_refused_without_replaces =
                check_conflicts(Some(&base), &[overwrite_no]).is_err();

            let overwrite_yes = part(
                "ov",
                &[("/etc/hosts", TreeEntry::file(b"x".to_vec(), 0o644, 0, 0))],
                &["/etc"],
            );
            let base_file_allowed_with_replaces =
                check_conflicts(Some(&base), &[overwrite_yes]).is_ok();

            let base_dir_part = part("bd", &[("/opt", TreeEntry::dir(0o755, 0, 0))], &[]);
            let base_dir_allowed_without_replaces =
                check_conflicts(Some(&base), &[base_dir_part]).is_ok();

            ConflictFacts {
                disjoint_and_same_dir_ok,
                same_file_refused_naming_both,
                dir_mode_mismatch_refused,
                file_vs_child_refused_both_orders,
                base_symlink_ancestor_refused,
                base_file_refused_without_replaces,
                base_file_allowed_with_replaces,
                base_dir_allowed_without_replaces,
            }
        }
        fn check(
            ConflictFacts {
                disjoint_and_same_dir_ok,
                same_file_refused_naming_both,
                dir_mode_mismatch_refused,
                file_vs_child_refused_both_orders,
                base_symlink_ancestor_refused,
                base_file_refused_without_replaces,
                base_file_allowed_with_replaces,
                base_dir_allowed_without_replaces,
            }: ConflictFacts,
        ) -> Result<()> {
            ensure!(disjoint_and_same_dir_ok);
            ensure!(same_file_refused_naming_both);
            ensure!(dir_mode_mismatch_refused);
            ensure!(file_vs_child_refused_both_orders);
            ensure!(base_symlink_ancestor_refused);
            ensure!(base_file_refused_without_replaces);
            ensure!(base_file_allowed_with_replaces);
            ensure!(base_dir_allowed_without_replaces);
            Ok(())
        }
        check(produce())
    }

    #[test]
    fn hardlink_groups_reroot_onto_first_sorted_path() -> Result<()> {
        let mut t = Tree::new();
        t.insert(
            "etc/terminfo/v/vt220",
            TreeEntry::file(b"ti".to_vec(), 0o644, 0, 0),
        )?;
        t.insert(
            "etc/terminfo/v/vt200",
            TreeEntry {
                kind: EntryKind::Hardlink("etc/terminfo/v/vt220".into()),
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: BUILD_EPOCH,
                xattrs: BTreeMap::new(),
            },
        )?;
        let mut tar_bytes = Vec::new();
        write_layer_tar(&t, &mut tar_bytes)?;

        let mut ar = tar::Archive::new(Cursor::new(&tar_bytes));
        let mut seen = Vec::new();
        for item in ar.entries()? {
            let e = item?;
            let path = e.path()?.to_string_lossy().into_owned();
            let kind = e.header().entry_type();
            let link = e.link_name()?.map(|p| p.to_string_lossy().into_owned());
            seen.push((path, kind, link));
        }
        ensure!(seen.len() == 2);
        ensure!(seen[0].0 == "etc/terminfo/v/vt200" && seen[0].1 == EntryType::Regular);
        ensure!(
            seen[1].0 == "etc/terminfo/v/vt220"
                && seen[1].1 == EntryType::Link
                && seen[1].2.as_deref() == Some("etc/terminfo/v/vt200")
        );
        Ok(())
    }
}
