//! Collecting files from a recipe's `root` (and from archive/image source
//! trees) into deterministic layer [`Tree`]s ([spec:ars:req:build.files],
//! [spec:ars:req:build.files.attributes], [spec:ars:req:build.source]).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};

use super::args::{ResolvedFileSource, ResolvedSourceFiles};
use super::layer::{BUILD_EPOCH, EntryKind, FileContent, Tree, TreeEntry, canonical_path};

/// Whether a [`SourceTree`] came from the recipe's host `root` or from an
/// unpacked archive/image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceOrigin {
    /// Files from the recipe's `root`: modes are normalized (0755/0644, dirs
    /// 0755) and host modification times are ignored.
    HostRoot,
    /// Files from an archive or image: modes and extended attributes are kept.
    ArchiveOrImage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceKind {
    File(FileContent),
    Dir,
    Symlink(String),
    Hardlink(String),
    CharDevice(u32, u32),
    BlockDevice(u32, u32),
    Fifo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEntry {
    pub kind: SourceKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// True when the file is ignored by git in the recipe's checkout; wildcard
    /// patterns skip it while literal patterns may still name it.
    pub git_ignored: bool,
}

/// An in-memory index of files available to map via `files` or `source`.
#[derive(Debug, Clone)]
pub struct SourceTree {
    pub origin: SourceOrigin,
    pub entries: BTreeMap<String, SourceEntry>,
}

impl SourceTree {
    pub fn new(origin: SourceOrigin) -> Self {
        Self {
            origin,
            entries: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, raw_path: &str, entry: SourceEntry) -> Result<()> {
        let path = canonical_path(raw_path)
            .with_context(|| format!("invalid source path {raw_path:?}"))?;
        self.entries.insert(path, entry);
        Ok(())
    }
}

/// Scan a recipe's `root` directory without following symlinks, leaving out
/// `.git`, flagging git-ignored paths, normalizing modes, and ignoring host
/// modification times ([spec:ars:req:build.source],
/// [spec:ars:req:build.files.attributes]).
// [spec:ars:req:build.source]
// [spec:ars:req:build.files.attributes]
pub fn scan_root(root: &Path) -> Result<SourceTree> {
    scan_root_with_literals(root, None)
}

fn scan_root_with_literals(root: &Path, literal_patterns: Option<&[String]>) -> Result<SourceTree> {
    ensure!(
        root.is_dir(),
        "recipe root {} is not a directory",
        root.display()
    );
    let is_git = is_git_checkout(root)?;
    let mut tree = SourceTree::new(SourceOrigin::HostRoot);
    walk_dir(root, root, is_git, literal_patterns, &mut tree)?;

    if is_git {
        let paths: Vec<String> = tree
            .entries
            .iter()
            .filter(|(_, e)| !e.git_ignored)
            .map(|(k, _)| k.clone())
            .collect();
        let ignored = git_ignored_paths(root, &paths)?;
        for p in ignored {
            if let Some(entry) = tree.entries.get_mut(&p) {
                entry.git_ignored = true;
            }
        }
    }
    Ok(tree)
}

fn dir_needed_by_literal(rel_dir: &str, literals: &[String]) -> bool {
    let prefix = format!("{rel_dir}/");
    literals.iter().any(|lit| {
        let clean = lit.trim_start_matches('/').trim_end_matches('/');
        clean == rel_dir || clean.starts_with(&prefix)
    })
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    is_git: bool,
    literal_patterns: Option<&[String]>,
    tree: &mut SourceTree,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("reading directory {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("iterating directory {}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    // Ask `git check-ignore` about immediate child directories once per folder
    // so ignored trees like `target/` are pruned without walking them.
    let mut ignored_dirs: HashSet<String> = HashSet::new();
    if is_git && literal_patterns.is_some() {
        let mut child_dirs = Vec::new();
        for entry in &entries {
            if entry.file_name() == ".git" {
                continue;
            }
            let path = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&path)
                && meta.file_type().is_dir()
                && let Ok(rel) = path.strip_prefix(root)
                && let Some(s) = rel.to_str()
            {
                child_dirs.push(s.replace('\\', "/"));
            }
        }
        if !child_dirs.is_empty() {
            ignored_dirs = git_ignored_paths(root, &child_dirs)?;
        }
    }

    for entry in entries {
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).with_context(|| format!("stat {}", path.display()))?;
        let rel = path
            .strip_prefix(root)
            .with_context(|| format!("{} is outside root {}", path.display(), root.display()))?;
        let rel_str = rel
            .to_str()
            .with_context(|| format!("non-UTF-8 path {}", rel.display()))?
            .replace('\\', "/");
        let ftype = meta.file_type();

        if ftype.is_symlink() {
            let target =
                fs::read_link(&path).with_context(|| format!("readlink {}", path.display()))?;
            let target_str = target
                .to_str()
                .with_context(|| format!("non-UTF-8 symlink target {}", target.display()))?
                .to_owned();
            tree.insert(
                &rel_str,
                SourceEntry {
                    kind: SourceKind::Symlink(target_str),
                    mode: 0o777,
                    uid: 0,
                    gid: 0,
                    mtime: BUILD_EPOCH,
                    xattrs: BTreeMap::new(),
                    git_ignored: false,
                },
            )?;
        } else if ftype.is_dir() {
            let dir_ignored = ignored_dirs.contains(&rel_str);
            tree.insert(
                &rel_str,
                SourceEntry {
                    kind: SourceKind::Dir,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    mtime: BUILD_EPOCH,
                    xattrs: BTreeMap::new(),
                    git_ignored: dir_ignored,
                },
            )?;
            let skip_descent = dir_ignored
                && literal_patterns.is_some_and(|lits| !dir_needed_by_literal(&rel_str, lits));
            if !skip_descent {
                walk_dir(root, &path, is_git, literal_patterns, tree)?;
            }
        } else if ftype.is_file() {
            let mode = normalize_host_file_mode(&meta);
            tree.insert(
                &rel_str,
                SourceEntry {
                    kind: SourceKind::File(FileContent::File {
                        path: path.clone(),
                        size: meta.len(),
                    }),
                    mode,
                    uid: 0,
                    gid: 0,
                    mtime: BUILD_EPOCH,
                    xattrs: BTreeMap::new(),
                    git_ignored: false,
                },
            )?;
        } else {
            #[cfg(unix)]
            let desc = if ftype.is_fifo() {
                "FIFO"
            } else if ftype.is_socket() {
                "socket"
            } else if ftype.is_char_device() || ftype.is_block_device() {
                "device node"
            } else {
                "special file"
            };
            #[cfg(not(unix))]
            let desc = "special file";
            bail!(
                "{} is a {desc}; recipe root may only contain regular files, folders, and symlinks",
                path.display()
            );
        }
    }
    Ok(())
}

fn normalize_host_file_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        if meta.permissions().mode() & 0o100 != 0 {
            0o755
        } else {
            0o644
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o644
    }
}

fn is_git_checkout(root: &Path) -> Result<bool> {
    // A relative root names none of the folders above the current one.
    let root = fs::canonicalize(root).with_context(|| format!("resolving {}", root.display()))?;
    Ok(root.ancestors().any(|dir| dir.join(".git").exists()))
}

fn git_ignored_paths(root: &Path, rel_paths: &[String]) -> Result<HashSet<String>> {
    if rel_paths.is_empty() {
        return Ok(HashSet::new());
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["check-ignore", "--no-index", "-z", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running `git check-ignore`")?;
    // Feed stdin on a background thread while `wait_with_output` drains stdout
    // concurrently so large path lists never deadlock on the OS pipe buffer.
    let writer = child.stdin.take().map(|mut stdin| {
        let mut payload = Vec::new();
        for p in rel_paths {
            payload.extend_from_slice(p.as_bytes());
            payload.push(0);
        }
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        })
    });
    let out = child
        .wait_with_output()
        .context("waiting for `git check-ignore`")?;
    if let Some(t) = writer {
        let _ = t.join();
    }
    // Exit 0 = some paths ignored, 1 = none ignored.
    if !matches!(out.status.code(), Some(0 | 1)) {
        return Ok(HashSet::new());
    }
    let mut ignored = HashSet::new();
    for item in out.stdout.split(|&b| b == 0) {
        if !item.is_empty() {
            let s = String::from_utf8_lossy(item);
            if let Some(norm) = canonical_path(&s) {
                ignored.insert(norm);
            }
        }
    }
    Ok(ignored)
}

/// Match a relative path against a pattern where `*` matches within one name
/// and `**` matches zero or more path segments.
// [spec:ars:req:build.files]
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pattern
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let path_segs: Vec<&str> = path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        if pat.len() == 1 {
            return true;
        }
        for i in 0..=path.len() {
            if match_segments(&pat[1..], &path[i..]) {
                return true;
            }
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    segment_match(pat[0], path[0]) && match_segments(&pat[1..], &path[1..])
}

fn segment_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, ti));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn pattern_has_wildcard(pattern: &str) -> bool {
    pattern.contains('*')
}

/// Leading folders of `pattern` that contain no wildcard.
///
/// For a pattern without a wildcard (like `a/b/file.txt`), returns its parent
/// folder (`"a/b"`) so copying it into `/dst/` lands at `/dst/file.txt`.
fn static_prefix(pattern: &str) -> String {
    let segs: Vec<&str> = pattern
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if !pattern_has_wildcard(pattern) {
        if segs.len() <= 1 {
            return String::new();
        }
        return segs[..segs.len() - 1].join("/");
    }
    let mut prefix = Vec::new();
    for seg in segs {
        if seg.contains('*') {
            break;
        }
        prefix.push(seg);
    }
    prefix.join("/")
}

fn parse_mode(raw: &str) -> Result<u32> {
    u32::from_str_radix(raw, 8).with_context(|| format!("invalid octal mode {raw:?}"))
}

fn parse_owner(raw: &str) -> Result<(u32, u32)> {
    match raw.split_once(':') {
        Some((u, g)) => Ok((
            u.parse()
                .with_context(|| format!("invalid uid in {raw:?}"))?,
            g.parse()
                .with_context(|| format!("invalid gid in {raw:?}"))?,
        )),
        None => Ok((
            raw.parse()
                .with_context(|| format!("invalid uid {raw:?}"))?,
            0,
        )),
    }
}

/// Build a deterministic [`Tree`] from a resolved `files` mapping against
/// `source` ([spec:ars:req:build.files], [spec:ars:req:build.files.attributes]).
// [spec:ars:req:build.files]
// [spec:ars:req:build.files.attributes]
pub fn build_files_tree(
    source: &SourceTree,
    files: &[(String, ResolvedFileSource)],
) -> Result<Tree> {
    let mut out = Tree::new();
    let mut written: HashSet<String> = HashSet::new();

    for (dst_raw, spec) in files {
        let trailing_slash = dst_raw.ends_with('/');
        let dst_norm = canonical_path(dst_raw);
        match spec {
            ResolvedFileSource::Text {
                content,
                mode,
                owner,
            } => {
                ensure!(
                    !trailing_slash,
                    "`@text` destination {dst_raw:?} must not end with `/`"
                );
                let dst =
                    dst_norm.with_context(|| format!("invalid destination path {dst_raw:?}"))?;
                let m = match mode {
                    Some(raw) => parse_mode(raw)?,
                    None => 0o644,
                };
                let (uid, gid) = match owner {
                    Some(raw) => parse_owner(raw)?,
                    None => (0, 0),
                };
                insert_unique(
                    &mut out,
                    &mut written,
                    &dst,
                    TreeEntry::file(content.as_bytes().to_vec(), m, uid, gid),
                )?;
            }
            ResolvedFileSource::Dir { mode, owner } => {
                let dst =
                    dst_norm.with_context(|| format!("invalid destination path {dst_raw:?}"))?;
                let m = match mode {
                    Some(raw) => parse_mode(raw)?,
                    None => 0o755,
                };
                let (uid, gid) = match owner {
                    Some(raw) => parse_owner(raw)?,
                    None => (0, 0),
                };
                insert_unique(&mut out, &mut written, &dst, TreeEntry::dir(m, uid, gid))?;
            }
            ResolvedFileSource::Link(target) => {
                ensure!(
                    !trailing_slash,
                    "`@link` destination {dst_raw:?} must not end with `/`"
                );
                let dst =
                    dst_norm.with_context(|| format!("invalid destination path {dst_raw:?}"))?;
                insert_unique(
                    &mut out,
                    &mut written,
                    &dst,
                    TreeEntry::symlink(target, 0, 0),
                )?;
            }
            ResolvedFileSource::Path(p) => {
                copy_patterns(
                    source,
                    std::slice::from_ref(p),
                    dst_raw,
                    trailing_slash,
                    None,
                    None,
                    &mut out,
                    &mut written,
                )?;
            }
            ResolvedFileSource::Paths(ps) => {
                copy_patterns(
                    source,
                    ps,
                    dst_raw,
                    trailing_slash,
                    None,
                    None,
                    &mut out,
                    &mut written,
                )?;
            }
            ResolvedFileSource::File { from, mode, owner } => {
                let m = match mode {
                    Some(raw) => Some(parse_mode(raw)?),
                    None => None,
                };
                let o = match owner {
                    Some(raw) => Some(parse_owner(raw)?),
                    None => None,
                };
                copy_patterns(
                    source,
                    from,
                    dst_raw,
                    trailing_slash,
                    m,
                    o,
                    &mut out,
                    &mut written,
                )?;
            }
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn copy_patterns(
    source: &SourceTree,
    patterns: &[String],
    dst_raw: &str,
    trailing_slash: bool,
    mode_override: Option<u32>,
    owner_override: Option<(u32, u32)>,
    out: &mut Tree,
    written: &mut HashSet<String>,
) -> Result<()> {
    ensure!(
        !patterns.is_empty(),
        "files destination {dst_raw:?} has no source patterns"
    );
    let dst_base = canonical_path(dst_raw);
    let mut matched_roots: Vec<(String, String)> = Vec::new();

    for pat in patterns {
        validate_pattern(pat, source.origin)?;
        let matches = match_source_pattern(source, pat);
        ensure!(
            !matches.is_empty(),
            "pattern {pat:?} for destination {dst_raw:?} matched nothing"
        );
        let prefix = static_prefix(pat);
        for m in matches {
            matched_roots.push((m, prefix.clone()));
        }
    }

    if !trailing_slash {
        let dst = dst_base.with_context(|| format!("invalid destination path {dst_raw:?}"))?;
        // A destination without `/` takes exactly one file or folder (with all
        // that is inside that folder).
        let top_level = collapse_top_level(&matched_roots);
        ensure!(
            top_level.len() == 1,
            "destination {dst_raw:?} without trailing `/` matched {} entries ({}); add a trailing `/` or narrow the pattern",
            top_level.len(),
            top_level
                .iter()
                .map(|(p, _)| p.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        let (src_path, _) = &top_level[0];
        let entry = &source.entries[src_path];
        let (uid, gid) = owner_override.unwrap_or((0, 0));
        if matches!(entry.kind, SourceKind::Dir) {
            let dir_mode = mode_override.unwrap_or(entry.mode);
            insert_unique(out, written, &dst, TreeEntry::dir(dir_mode, uid, gid))?;
            let dir_prefix = format!("{src_path}/");
            for (child_path, child_entry) in &source.entries {
                if let Some(rel) = child_path.strip_prefix(&dir_prefix) {
                    if child_entry.git_ignored && pattern_has_wildcard(&patterns[0]) {
                        continue;
                    }
                    let target_dst = format!("{dst}/{rel}");
                    let te = source_to_tree_entry(
                        child_entry,
                        source.origin,
                        mode_override,
                        owner_override,
                    );
                    insert_unique(out, written, &target_dst, te)?;
                }
            }
        } else {
            let te = source_to_tree_entry(entry, source.origin, mode_override, owner_override);
            insert_unique(out, written, &dst, te)?;
        }
        return Ok(());
    }

    // Trailing `/` destination: place each match below its pattern's leading
    // wildcard-free folders.
    let mut emitted_sources: HashSet<String> = HashSet::new();
    for (src_path, prefix) in &matched_roots {
        if !emitted_sources.insert(src_path.clone()) {
            continue;
        }
        // A pattern like `app/**` matches `app` itself (via zero segments for
        // `**`) with `prefix == "app"`. Its children are already matched below
        // `prefix/`, so do not nest `app` under `dst_base/app`.
        if !prefix.is_empty() && src_path == prefix {
            if let Some(base) = &dst_base {
                let has_children = source
                    .entries
                    .keys()
                    .any(|k| k.starts_with(&format!("{src_path}/")));
                if !has_children {
                    let te = source_to_tree_entry(
                        &source.entries[src_path],
                        source.origin,
                        mode_override,
                        owner_override,
                    );
                    insert_unique(out, written, base, te)?;
                }
            }
            continue;
        }
        let rel = if prefix.is_empty() {
            src_path.as_str()
        } else {
            src_path
                .strip_prefix(&format!("{prefix}/"))
                .unwrap_or(src_path.as_str())
        };
        let target_dst = match &dst_base {
            Some(base) => format!("{base}/{rel}"),
            None => rel.to_owned(),
        };
        let entry = &source.entries[src_path];
        // For wildcard matches like `**`, skip emitting a directory entry
        // unless it is an explicit empty folder or has non-default metadata,
        // so implicit parent folders aren't forced onto the layer.
        if matches!(entry.kind, SourceKind::Dir) {
            let has_children = source
                .entries
                .keys()
                .any(|k| k.starts_with(&format!("{src_path}/")));
            if !has_children || mode_override.is_some() || owner_override.is_some() {
                let te = source_to_tree_entry(entry, source.origin, mode_override, owner_override);
                insert_unique(out, written, &target_dst, te)?;
            }
            // If the pattern matched a folder by literal name (no wildcard),
            // copy its descendants too.
            let dir_prefix = format!("{src_path}/");
            for (child_path, child_entry) in &source.entries {
                if let Some(child_rel) = child_path.strip_prefix(&dir_prefix)
                    && emitted_sources.insert(child_path.clone())
                {
                    if child_entry.git_ignored && patterns.iter().all(|p| pattern_has_wildcard(p)) {
                        continue;
                    }
                    let child_dst = format!("{target_dst}/{child_rel}");
                    if matches!(child_entry.kind, SourceKind::Dir)
                        && source
                            .entries
                            .keys()
                            .any(|k| k.starts_with(&format!("{child_path}/")))
                        && mode_override.is_none()
                        && owner_override.is_none()
                    {
                        continue;
                    }
                    let te = source_to_tree_entry(
                        child_entry,
                        source.origin,
                        mode_override,
                        owner_override,
                    );
                    insert_unique(out, written, &child_dst, te)?;
                }
            }
        } else {
            let te = source_to_tree_entry(entry, source.origin, mode_override, owner_override);
            insert_unique(out, written, &target_dst, te)?;
        }
    }
    Ok(())
}

fn validate_pattern(pat: &str, origin: SourceOrigin) -> Result<()> {
    if pat.split('/').any(|s| s == "..") {
        bail!("pattern {pat:?} must not contain `..`");
    }
    if origin == SourceOrigin::HostRoot && pat.starts_with('/') {
        bail!("pattern {pat:?} for recipe root must be relative, not absolute");
    }
    Ok(())
}

fn match_source_pattern(source: &SourceTree, pattern: &str) -> Vec<String> {
    let has_wild = pattern_has_wildcard(pattern);
    let clean = pattern.trim_start_matches('/').trim_end_matches('/');
    let mut out = Vec::new();
    for (path, entry) in &source.entries {
        if has_wild && entry.git_ignored {
            continue;
        }
        if glob_match(clean, path) {
            out.push(path.clone());
        }
    }
    out
}

fn collapse_top_level(matches: &[(String, String)]) -> Vec<(String, String)> {
    let mut uniq: Vec<(String, String)> = Vec::new();
    let mut seen = HashSet::new();
    for (p, pref) in matches {
        if seen.insert(p.clone()) {
            uniq.push((p.clone(), pref.clone()));
        }
    }
    uniq.sort_by(|a, b| a.0.cmp(&b.0));
    let mut top: Vec<(String, String)> = Vec::new();
    for (p, pref) in uniq {
        if top
            .iter()
            .any(|(parent, _)| p.starts_with(&format!("{parent}/")))
        {
            continue;
        }
        top.push((p, pref));
    }
    top
}

fn source_to_tree_entry(
    entry: &SourceEntry,
    origin: SourceOrigin,
    mode_override: Option<u32>,
    owner_override: Option<(u32, u32)>,
) -> TreeEntry {
    let (uid, gid) = owner_override.unwrap_or((0, 0));
    let mode = match &entry.kind {
        SourceKind::Symlink(_) => 0o777,
        SourceKind::Dir => mode_override.unwrap_or(match origin {
            SourceOrigin::HostRoot => 0o755,
            SourceOrigin::ArchiveOrImage => entry.mode,
        }),
        _ => mode_override.unwrap_or(entry.mode),
    };
    let kind = match &entry.kind {
        SourceKind::File(c) => EntryKind::File(c.clone()),
        SourceKind::Dir => EntryKind::Dir,
        SourceKind::Symlink(t) => EntryKind::Symlink(t.clone()),
        SourceKind::Hardlink(t) => EntryKind::Hardlink(t.clone()),
        SourceKind::CharDevice(ma, mi) => EntryKind::CharDevice(*ma, *mi),
        SourceKind::BlockDevice(ma, mi) => EntryKind::BlockDevice(*ma, *mi),
        SourceKind::Fifo => EntryKind::Fifo,
    };
    let xattrs = match origin {
        SourceOrigin::HostRoot => BTreeMap::new(),
        SourceOrigin::ArchiveOrImage => entry.xattrs.clone(),
    };
    TreeEntry {
        kind,
        mode: mode & 0o7777,
        uid,
        gid,
        mtime: match origin {
            SourceOrigin::HostRoot => BUILD_EPOCH,
            SourceOrigin::ArchiveOrImage => entry.mtime.min(BUILD_EPOCH),
        },
        xattrs,
    }
}

fn insert_unique(
    out: &mut Tree,
    written: &mut HashSet<String>,
    dst: &str,
    entry: TreeEntry,
) -> Result<()> {
    let norm = canonical_path(dst).with_context(|| format!("invalid destination {dst:?}"))?;
    if !written.insert(norm.clone()) {
        bail!("files writes duplicate destination /{norm}");
    }
    out.insert(&norm, entry)
}

/// Collect a step's `source` files from `root` into a deterministic [`Tree`]
/// (paths relative to `/src`), honoring `.git` and `.gitignore` exclusions
/// ([spec:ars:req:build.source]).
// [spec:ars:req:build.source]
pub fn collect_step_source(root: &Path, spec: &ResolvedSourceFiles) -> Result<Tree> {
    let (includes, excludes): (&[String], &[String]) = match spec {
        ResolvedSourceFiles::Globs(g) => (g.as_slice(), &[]),
        ResolvedSourceFiles::Paths { include, exclude } => (include.as_slice(), exclude.as_slice()),
    };
    let literals: Vec<String> = includes
        .iter()
        .filter(|p| !pattern_has_wildcard(p))
        .cloned()
        .collect();
    let scanned = scan_root_with_literals(root, Some(&literals))?;

    let mut selected: BTreeMap<String, &SourceEntry> = BTreeMap::new();
    for pat in includes {
        validate_pattern(pat, SourceOrigin::HostRoot)?;
        let matches = match_source_pattern(&scanned, pat);
        ensure!(
            !matches.is_empty(),
            "source pattern {pat:?} matched nothing under {}",
            root.display()
        );
        let has_wild = pattern_has_wildcard(pat);
        for m in matches {
            let entry = &scanned.entries[&m];
            selected.insert(m.clone(), entry);
            if matches!(entry.kind, SourceKind::Dir) {
                let prefix = format!("{m}/");
                for (child_path, child_entry) in &scanned.entries {
                    if child_path.starts_with(&prefix) && !(has_wild && child_entry.git_ignored) {
                        selected.insert(child_path.clone(), child_entry);
                    }
                }
            }
        }
    }

    for ex in excludes {
        validate_pattern(ex, SourceOrigin::HostRoot)?;
        selected.retain(|path, _| !glob_match(ex, path));
    }

    let mut out = Tree::new();
    for (path, entry) in selected {
        let te = source_to_tree_entry(entry, SourceOrigin::HostRoot, None, None);
        out.insert(&path, te)?;
    }
    Ok(out)
}

/// Build a `@files` part directly from its `root` directory and resolved
/// `files` mapping.
pub fn build_root_files_part(root: &Path, files: &[(String, ResolvedFileSource)]) -> Result<Tree> {
    let needs_root = files.iter().any(|(_, src)| {
        matches!(
            src,
            ResolvedFileSource::Path(_)
                | ResolvedFileSource::Paths(_)
                | ResolvedFileSource::File { .. }
        )
    });
    let mut literals = Vec::new();
    for (_, src) in files {
        match src {
            ResolvedFileSource::Path(p) if !pattern_has_wildcard(p) => literals.push(p.clone()),
            ResolvedFileSource::Paths(ps) | ResolvedFileSource::File { from: ps, .. } => {
                for p in ps {
                    if !pattern_has_wildcard(p) {
                        literals.push(p.clone());
                    }
                }
            }
            _ => {}
        }
    }
    let scanned = if needs_root {
        scan_root_with_literals(root, Some(&literals))?
    } else {
        SourceTree::new(SourceOrigin::HostRoot)
    };
    build_files_tree(&scanned, files)
}

/// Read the raw bytes of a [`FileContent`] (used for key hashing and export).
pub fn read_file_content(content: &FileContent) -> Result<Vec<u8>> {
    match content {
        FileContent::Bytes(b) => Ok(b.clone()),
        FileContent::File { path, .. } => {
            fs::read(path).with_context(|| format!("reading {}", path.display()))
        }
    }
}

/// The folder `path` is in: `.` for a bare file name, whose parent is the
/// empty path, which nothing can open.
pub(crate) fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use anyhow::ensure;

    use super::*;
    use crate::layer::write_layer_tar;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arsonist-build-files-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // [spec:ars:req:build.files/test]
    #[test]
    fn files_mapping_globs_trailing_slash_and_unmatched_refusal() -> Result<()> {
        struct FilesFacts {
            single_file_ok: bool,
            dir_copy_recursive_ok: bool,
            trailing_slash_strips_static_prefix: bool,
            text_dir_link_ok: bool,
            unmatched_pattern_refused: bool,
            multi_match_without_slash_refused: bool,
        }
        fn produce() -> FilesFacts {
            let root = tmp("mapping");
            fs::create_dir_all(root.join("dist/bin")).unwrap();
            fs::create_dir_all(root.join("pkg/sub")).unwrap();
            fs::write(root.join("dist/bin/a"), b"A").unwrap();
            fs::write(root.join("dist/bin/b"), b"B").unwrap();
            fs::write(root.join("pkg/one"), b"1").unwrap();
            fs::write(root.join("pkg/sub/two"), b"2").unwrap();

            let spec = vec![
                (
                    "/usr/local/bin/only-a".into(),
                    ResolvedFileSource::Path("dist/bin/a".into()),
                ),
                ("/opt/pkg".into(), ResolvedFileSource::Path("pkg".into())),
                (
                    "/opt/tools/".into(),
                    ResolvedFileSource::Path("dist/bin/*".into()),
                ),
                (
                    "/etc/note".into(),
                    ResolvedFileSource::Text {
                        content: "hi".into(),
                        mode: None,
                        owner: None,
                    },
                ),
                (
                    "/var/empty".into(),
                    ResolvedFileSource::Dir {
                        mode: Some("0700".into()),
                        owner: Some("100:200".into()),
                    },
                ),
                (
                    "/usr/local/bin/link".into(),
                    ResolvedFileSource::Link("/usr/local/bin/only-a".into()),
                ),
            ];
            let tree = build_root_files_part(&root, &spec).unwrap();
            let e = tree.entries();

            let unmatched = build_root_files_part(
                &root,
                &[(
                    "/opt/missing".into(),
                    ResolvedFileSource::Path("nope/*.txt".into()),
                )],
            )
            .is_err();
            let multi_no_slash = build_root_files_part(
                &root,
                &[(
                    "/opt/single".into(),
                    ResolvedFileSource::Path("dist/bin/*".into()),
                )],
            )
            .is_err();

            let _ = fs::remove_dir_all(&root);

            FilesFacts {
                single_file_ok: e.contains_key("usr/local/bin/only-a"),
                dir_copy_recursive_ok: e.contains_key("opt/pkg")
                    && e.contains_key("opt/pkg/one")
                    && e.contains_key("opt/pkg/sub/two"),
                trailing_slash_strips_static_prefix: e.contains_key("opt/tools/a")
                    && e.contains_key("opt/tools/b")
                    && !e.contains_key("opt/tools/dist/bin/a"),
                text_dir_link_ok: e.get("etc/note").is_some_and(|n| n.mode == 0o644)
                    && e.get("var/empty")
                        .is_some_and(|n| n.mode == 0o700 && n.uid == 100 && n.gid == 200)
                    && e.get("usr/local/bin/link")
                        .is_some_and(|n| matches!(&n.kind, EntryKind::Symlink(t) if t == "/usr/local/bin/only-a")),
                unmatched_pattern_refused: unmatched,
                multi_match_without_slash_refused: multi_no_slash,
            }
        }
        fn check(
            FilesFacts {
                single_file_ok,
                dir_copy_recursive_ok,
                trailing_slash_strips_static_prefix,
                text_dir_link_ok,
                unmatched_pattern_refused,
                multi_match_without_slash_refused,
            }: FilesFacts,
        ) -> Result<()> {
            ensure!(single_file_ok);
            ensure!(dir_copy_recursive_ok);
            ensure!(trailing_slash_strips_static_prefix);
            ensure!(text_dir_link_ok);
            ensure!(unmatched_pattern_refused);
            ensure!(multi_match_without_slash_refused);
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:build.files.attributes/test]
    #[test]
    fn attributes_normalize_root_and_preserve_archive() -> Result<()> {
        struct AttrFacts {
            root_exec_is_0755: bool,
            root_nonexec_is_0644: bool,
            root_owner_default_zero: bool,
            symlink_not_followed_outside_root: bool,
            archive_mode_and_xattr_preserved: bool,
        }
        fn produce() -> AttrFacts {
            let root = tmp("attrs");
            let outside = tmp("outside");
            fs::write(outside.join("secret"), b"DO-NOT-READ").unwrap();

            let exec_path = root.join("run.sh");
            let data_path = root.join("data.txt");
            fs::write(&exec_path, b"#!/bin/sh\n").unwrap();
            fs::write(&data_path, b"hello").unwrap();
            // Intentionally odd umask bits (0700 / 0660) must normalize to 0755 / 0644.
            #[cfg(unix)]
            {
                fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o700)).unwrap();
                fs::set_permissions(&data_path, fs::Permissions::from_mode(0o660)).unwrap();
                symlink(outside.join("secret"), root.join("escape")).unwrap();
            }
            #[cfg(not(unix))]
            fs::write(root.join("escape"), b"placeholder").unwrap();

            let tree = build_root_files_part(
                &root,
                &[
                    (
                        "/bin/run.sh".into(),
                        ResolvedFileSource::Path("run.sh".into()),
                    ),
                    (
                        "/etc/data".into(),
                        ResolvedFileSource::Path("data.txt".into()),
                    ),
                    (
                        "/etc/escape".into(),
                        ResolvedFileSource::Path("escape".into()),
                    ),
                ],
            )
            .unwrap();
            let e = tree.entries();

            // Archive origin preserves mode 04755 and xattrs.
            let mut archive_src = SourceTree::new(SourceOrigin::ArchiveOrImage);
            let mut xattrs = BTreeMap::new();
            xattrs.insert("security.capability".into(), vec![1, 2, 3]);
            archive_src
                .insert(
                    "bin/ping",
                    SourceEntry {
                        kind: SourceKind::File(FileContent::Bytes(b"elf".to_vec())),
                        mode: 0o4755,
                        uid: 0,
                        gid: 0,
                        mtime: BUILD_EPOCH,
                        xattrs,
                        git_ignored: false,
                    },
                )
                .unwrap();
            let archive_tree = build_files_tree(
                &archive_src,
                &[(
                    "/usr/bin/ping".into(),
                    ResolvedFileSource::Path("bin/ping".into()),
                )],
            )
            .unwrap();
            let ping = &archive_tree.entries()["usr/bin/ping"];

            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir_all(&outside);

            #[cfg(unix)]
            let (root_exec_is_0755, symlink_not_followed_outside_root) = (
                e["bin/run.sh"].mode == 0o755,
                matches!(&e["etc/escape"].kind, EntryKind::Symlink(t) if t.ends_with("secret")),
            );
            #[cfg(not(unix))]
            let (root_exec_is_0755, symlink_not_followed_outside_root) = (true, true);

            AttrFacts {
                root_exec_is_0755,
                root_nonexec_is_0644: e["etc/data"].mode == 0o644,
                root_owner_default_zero: e.values().all(|v| v.uid == 0 && v.gid == 0),
                symlink_not_followed_outside_root,
                archive_mode_and_xattr_preserved: ping.mode == 0o4755
                    && ping.xattrs.get("security.capability").map(Vec::as_slice)
                        == Some(&[1, 2, 3][..]),
            }
        }
        fn check(
            AttrFacts {
                root_exec_is_0755,
                root_nonexec_is_0644,
                root_owner_default_zero,
                symlink_not_followed_outside_root,
                archive_mode_and_xattr_preserved,
            }: AttrFacts,
        ) -> Result<()> {
            ensure!(root_exec_is_0755);
            ensure!(root_nonexec_is_0644);
            ensure!(root_owner_default_zero);
            ensure!(symlink_not_followed_outside_root);
            ensure!(archive_mode_and_xattr_preserved);
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:build.source/test]
    #[test]
    fn source_omits_git_and_ignored_and_ignores_mtime() -> Result<()> {
        struct SourceFacts {
            dot_git_omitted: bool,
            wildcard_skips_ignored: bool,
            literal_includes_ignored: bool,
            exclude_removes_matched: bool,
            mtime_does_not_change_digest: bool,
        }
        fn produce() -> SourceFacts {
            let root = tmp("source");
            let status = Command::new("git")
                .args(["init", "-q"])
                .current_dir(&root)
                .status()
                .unwrap();
            assert!(status.success());
            fs::write(root.join(".gitignore"), "*.log\nbuild/\n").unwrap();
            fs::create_dir_all(root.join("src")).unwrap();
            fs::create_dir_all(root.join("build")).unwrap();
            fs::write(root.join("src/main.rs"), b"fn main() {}\n").unwrap();
            fs::write(root.join("src/README.md"), b"readme\n").unwrap();
            fs::write(root.join("debug.log"), b"ignored\n").unwrap();
            fs::write(root.join("build/out.txt"), b"ignored-dir\n").unwrap();

            let wild_tree = collect_step_source(
                &root,
                &ResolvedSourceFiles::Paths {
                    include: vec!["**".into()],
                    exclude: vec!["**/*.md".into()],
                },
            )
            .unwrap();

            let literal_tree =
                collect_step_source(&root, &ResolvedSourceFiles::Globs(vec!["debug.log".into()]))
                    .unwrap();

            let mut tar_a = Vec::new();
            let d_a = write_layer_tar(&wild_tree, &mut tar_a).unwrap().diff_id;

            // Touch mtime on src/main.rs by rewriting identical content after a tick.
            fs::write(root.join("src/main.rs"), b"fn main() {}\n").unwrap();
            let wild_tree_b = collect_step_source(
                &root,
                &ResolvedSourceFiles::Paths {
                    include: vec!["**".into()],
                    exclude: vec!["**/*.md".into()],
                },
            )
            .unwrap();
            let mut tar_b = Vec::new();
            let d_b = write_layer_tar(&wild_tree_b, &mut tar_b).unwrap().diff_id;

            let _ = fs::remove_dir_all(&root);

            SourceFacts {
                dot_git_omitted: !wild_tree
                    .entries()
                    .keys()
                    .any(|k| k == ".git" || k.starts_with(".git/")),
                wildcard_skips_ignored: !wild_tree.entries().contains_key("debug.log")
                    && !wild_tree.entries().contains_key("build/out.txt")
                    && wild_tree.entries().contains_key("src/main.rs"),
                literal_includes_ignored: literal_tree.entries().contains_key("debug.log"),
                exclude_removes_matched: !wild_tree.entries().contains_key("src/README.md"),
                mtime_does_not_change_digest: d_a == d_b,
            }
        }
        fn check(
            SourceFacts {
                dot_git_omitted,
                wildcard_skips_ignored,
                literal_includes_ignored,
                exclude_removes_matched,
                mtime_does_not_change_digest,
            }: SourceFacts,
        ) -> Result<()> {
            ensure!(dot_git_omitted);
            ensure!(wildcard_skips_ignored);
            ensure!(literal_includes_ignored);
            ensure!(exclude_removes_matched);
            ensure!(mtime_does_not_change_digest);
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:build.source/test]
    #[cfg(unix)]
    #[test]
    fn ignores_hold_where_the_path_hides_the_checkout() -> Result<()> {
        struct Scan {
            files: Vec<String>,
            ignored: Vec<String>,
        }
        fn produce() -> Result<Scan> {
            let base = tmp("hidden-checkout");
            let folder = base.join("checkout/app");
            fs::create_dir_all(&folder)?;
            let init = Command::new("git")
                .args(["init", "-q"])
                .arg(base.join("checkout"))
                .status()?;
            ensure!(init.success(), "git init failed");
            fs::write(base.join("checkout/.gitignore"), "*.log\n")?;
            fs::write(folder.join("app.conf"), "conf")?;
            fs::write(folder.join("app.log"), "log")?;
            symlink(&folder, base.join("root"))?;
            let tree = scan_root(&base.join("root"))?;
            fs::remove_dir_all(&base)?;
            let names = |ignored: bool| {
                let entries = tree.entries.iter();
                entries
                    .filter(|(_, e)| e.git_ignored == ignored)
                    .map(|(name, _)| name.clone())
                    .collect()
            };
            Ok(Scan {
                files: names(false),
                ignored: names(true),
            })
        }
        fn check(scan: Result<Scan>) -> Result<()> {
            let Scan { files, ignored } = scan?;
            ensure!(files == ["app.conf"], "{files:?}");
            ensure!(ignored == ["app.log"], "{ignored:?}");
            Ok(())
        }
        check(produce())
    }

    #[test]
    fn git_ignored_paths_handles_large_output_and_prunes_ignored_dirs() -> Result<()> {
        let root = tmp("large-ignore");
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()?;
        ensure!(status.success(), "git init failed");

        fs::write(root.join(".gitignore"), "target/\n")?;
        fs::create_dir_all(root.join("src"))?;
        fs::write(root.join("src/main.rs"), b"fn main() {}\n")?;
        let nested = root.join("target/nested");
        fs::create_dir_all(&nested)?;
        fs::write(nested.join("keep.txt"), b"literal-ok\n")?;
        // Create >2,500 ignored paths (~100 KiB of NUL-delimited names) so both
        // stdin and stdout exceed the 64 KiB Linux pipe buffer.
        let bulk = root.join("target/bulk-artifacts-directory");
        fs::create_dir_all(&bulk)?;
        for i in 0..2600 {
            fs::write(bulk.join(format!("artifact-{i:05}.bin")), b"x")?;
        }

        let scanned = scan_root(&root)?;
        ensure!(scanned.entries.contains_key("src/main.rs"));
        ensure!(
            scanned
                .entries
                .get("target/bulk-artifacts-directory/artifact-02599.bin")
                .is_some_and(|e| e.git_ignored)
        );

        let wild = build_root_files_part(
            &root,
            &[("/app/".into(), ResolvedFileSource::Path("**".into()))],
        )?;
        ensure!(wild.entries().contains_key("app/src/main.rs"));
        ensure!(!wild.entries().keys().any(|k| k.starts_with("app/target/")));

        let literal = build_root_files_part(
            &root,
            &[(
                "/out/keep.txt".into(),
                ResolvedFileSource::Path("target/nested/keep.txt".into()),
            )],
        )?;
        ensure!(literal.entries().contains_key("out/keep.txt"));

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
