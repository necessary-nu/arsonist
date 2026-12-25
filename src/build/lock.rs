//! Reading, writing, and updating recipe lock files (`NAME.lock.styx`)
//! ([spec:ars:req:build.lock], [spec:ars:req:build.lock.update]).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use styx_tree::{Document, Payload, Value};

use super::args::{
    ResolvedFetchSource, ResolvedImage, ResolvedImageBase, ResolvedOn, ResolvedPart,
    ResolvedPartKind,
};
use super::model::BuildPlatform;
use super::parse::{is_valid_sha256, normalize_path};
use crate::registry::valid_digest;

/// Return `NAME.lock.styx` beside `NAME.styx`.
// [spec:ars:req:build.lock]
pub fn lock_path_for(recipe_path: &Path) -> PathBuf {
    let dir = recipe_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = recipe_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("image");
    normalize_path(&dir.join(format!("{stem}.lock.styx")))
}

/// Format current UTC time as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_utc(secs)
}

pub fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Civil date from Unix epoch days (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// One locked image tag -> digest entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedImage {
    pub digest: String,
    pub at: String,
}

/// One locked `@fetch` input for a `(part, platform)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LockedFetch {
    Url {
        url: String,
        size: u64,
        sha256: String,
        at: String,
    },
    Git {
        git: String,
        git_ref: String,
        commit: String,
        at: String,
    },
}

/// Parsed representation of `NAME.lock.styx`.
// [spec:ars:req:build.lock]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockFile {
    pub version: u32,
    pub images: BTreeMap<String, LockedImage>,
    pub fetches: BTreeMap<String, BTreeMap<BuildPlatform, LockedFetch>>,
    pub rebuilds: BTreeMap<String, String>,
}

impl Default for LockFile {
    fn default() -> Self {
        Self {
            version: 1,
            images: BTreeMap::new(),
            fetches: BTreeMap::new(),
            rebuilds: BTreeMap::new(),
        }
    }
}

impl LockFile {
    /// Load `path`, returning an empty version-1 lock file if it does not exist.
    pub fn load(path: &Path) -> Result<Self> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).with_context(|| format!("reading {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Parse a lock file from Styx text, validating every field against the
    /// lock schema.
    // [spec:ars:req:build.lock]
    pub fn parse(source: &str) -> Result<Self> {
        let doc = Document::parse(source).context("parsing lock file Styx")?;
        let mut lock = Self::default();
        let mut saw_version = false;

        for entry in &doc.root.entries {
            let key = plain_str(&entry.key, "lock root key")?;
            match key {
                "version" => {
                    let raw = plain_str(&entry.value, "`version`")?;
                    let v: u32 = raw
                        .parse()
                        .with_context(|| format!("invalid lock version {raw:?}"))?;
                    ensure!(v == 1, "unsupported lock file version {v}; expected 1");
                    lock.version = v;
                    saw_version = true;
                }
                "images" => {
                    let obj = expect_obj(&entry.value, "`images`")?;
                    for ie in &obj.entries {
                        let name = plain_str(&ie.key, "image name")?.to_owned();
                        let inner = expect_obj(&ie.value, &format!("images.{name}"))?;
                        let mut digest = None;
                        let mut at = None;
                        for f in &inner.entries {
                            match plain_str(&f.key, "locked image field")? {
                                "digest" => {
                                    let d = plain_str(&f.value, "`digest`")?.to_owned();
                                    ensure!(valid_digest(&d), "invalid locked image digest {d:?}");
                                    digest = Some(d);
                                }
                                "at" => {
                                    let t = plain_str(&f.value, "`at`")?.to_owned();
                                    ensure!(is_valid_time(&t), "invalid timestamp {t:?}");
                                    at = Some(t);
                                }
                                other => bail!("unknown field `{other}` in locked image `{name}`"),
                            }
                        }
                        lock.images.insert(
                            name.clone(),
                            LockedImage {
                                digest: digest.with_context(|| {
                                    format!("locked image `{name}` missing `digest`")
                                })?,
                                at: at.with_context(|| {
                                    format!("locked image `{name}` missing `at`")
                                })?,
                            },
                        );
                    }
                }
                "fetches" => {
                    let obj = expect_obj(&entry.value, "`fetches`")?;
                    for pe in &obj.entries {
                        let part = plain_str(&pe.key, "fetch part name")?.to_owned();
                        let plats = expect_obj(&pe.value, &format!("fetches.{part}"))?;
                        let mut by_plat = BTreeMap::new();
                        for ple in &plats.entries {
                            let plat: BuildPlatform = plain_str(&ple.key, "platform")?
                                .parse()
                                .map_err(|e: String| anyhow::anyhow!(e))?;
                            let fobj = expect_obj(&ple.value, &format!("fetches.{part}.{plat}"))?;
                            by_plat.insert(plat, parse_locked_fetch(fobj)?);
                        }
                        lock.fetches.insert(part, by_plat);
                    }
                }
                "rebuilds" => {
                    let obj = expect_obj(&entry.value, "`rebuilds`")?;
                    for re in &obj.entries {
                        let part = plain_str(&re.key, "rebuild part name")?.to_owned();
                        let at = plain_str(&re.value, "rebuild time")?.to_owned();
                        ensure!(is_valid_time(&at), "invalid rebuild timestamp {at:?}");
                        lock.rebuilds.insert(part, at);
                    }
                }
                other => bail!("unknown top-level lock file field `{other}`"),
            }
        }
        ensure!(saw_version, "lock file missing required field `version`");
        Ok(lock)
    }

    /// Render the lock file in one canonical, sorted Styx form.
    // [spec:ars:req:build.lock]
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("// Written by `arsonist build`. Keep it in git; do not edit it.\n");
        out.push_str(&format!("version {}\n", self.version));
        if !self.images.is_empty() {
            out.push_str("images {\n");
            for (name, img) in &self.images {
                out.push_str(&format!(
                    "    {} {{digest {}, at {}}}\n",
                    styx_atom(name),
                    styx_atom(&img.digest),
                    styx_atom(&img.at)
                ));
            }
            out.push_str("}\n");
        }
        if !self.fetches.is_empty() {
            out.push_str("fetches {\n");
            for (part, plats) in &self.fetches {
                if plats.is_empty() {
                    continue;
                }
                out.push_str(&format!("    {} {{\n", styx_atom(part)));
                for (plat, entry) in plats {
                    out.push_str(&format!("        {} {{\n", plat.as_str()));
                    match entry {
                        LockedFetch::Url {
                            url,
                            size,
                            sha256,
                            at,
                        } => {
                            out.push_str(&format!("            url {}\n", styx_quoted(url)));
                            out.push_str(&format!("            size {size}\n"));
                            out.push_str(&format!("            sha256 {sha256}\n"));
                            out.push_str(&format!("            at {at}\n"));
                        }
                        LockedFetch::Git {
                            git,
                            git_ref,
                            commit,
                            at,
                        } => {
                            out.push_str(&format!("            git {}\n", styx_quoted(git)));
                            out.push_str(&format!("            ref {}\n", styx_atom(git_ref)));
                            out.push_str(&format!("            commit {commit}\n"));
                            out.push_str(&format!("            at {at}\n"));
                        }
                    }
                    out.push_str("        }\n");
                }
                out.push_str("    }\n");
            }
            out.push_str("}\n");
        }
        if !self.rebuilds.is_empty() {
            out.push_str("rebuilds {\n");
            for (part, at) in &self.rebuilds {
                out.push_str(&format!("    {} {at}\n", styx_atom(part)));
            }
            out.push_str("}\n");
        }
        out
    }

    /// Write the lock file atomically (temp file beside target, then rename).
    pub fn write(&self, path: &Path) -> Result<()> {
        let rendered = self.render();
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("image.lock.styx");
        let tmp = dir.join(format!(".{file_name}.tmp.{}", std::process::id()));
        fs::write(&tmp, rendered.as_bytes())
            .with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
        Ok(())
    }
}

fn parse_locked_fetch(obj: &styx_tree::Object) -> Result<LockedFetch> {
    let mut url = None;
    let mut size = None;
    let mut sha256 = None;
    let mut git = None;
    let mut git_ref = None;
    let mut commit = None;
    let mut at = None;

    for e in &obj.entries {
        match plain_str(&e.key, "fetch field")? {
            "url" => url = Some(plain_str(&e.value, "`url`")?.to_owned()),
            "size" => {
                let raw = plain_str(&e.value, "`size`")?;
                size = Some(
                    raw.parse::<u64>()
                        .with_context(|| format!("invalid size {raw:?}"))?,
                );
            }
            "sha256" => {
                let h = plain_str(&e.value, "`sha256`")?.to_owned();
                ensure!(is_valid_sha256(&h), "invalid sha256 {h:?}");
                sha256 = Some(h);
            }
            "git" => git = Some(plain_str(&e.value, "`git`")?.to_owned()),
            "ref" => git_ref = Some(plain_str(&e.value, "`ref`")?.to_owned()),
            "commit" => {
                let c = plain_str(&e.value, "`commit`")?.to_owned();
                ensure!(is_valid_commit(&c), "invalid git commit {c:?}");
                commit = Some(c);
            }
            "at" => {
                let t = plain_str(&e.value, "`at`")?.to_owned();
                ensure!(is_valid_time(&t), "invalid timestamp {t:?}");
                at = Some(t);
            }
            other => bail!("unknown field `{other}` in locked fetch entry"),
        }
    }
    let at = at.context("locked fetch entry missing `at`")?;
    if let Some(url) = url {
        ensure!(
            git.is_none() && git_ref.is_none() && commit.is_none(),
            "mixed url and git lock fields"
        );
        Ok(LockedFetch::Url {
            url,
            size: size.context("locked URL fetch missing `size`")?,
            sha256: sha256.context("locked URL fetch missing `sha256`")?,
            at,
        })
    } else if let Some(git) = git {
        ensure!(
            size.is_none() && sha256.is_none(),
            "mixed git and url lock fields"
        );
        Ok(LockedFetch::Git {
            git,
            git_ref: git_ref.context("locked git fetch missing `ref`")?,
            commit: commit.context("locked git fetch missing `commit`")?,
            at,
        })
    } else {
        bail!("locked fetch entry must have either `url` or `git`")
    }
}

fn plain_str<'a>(v: &'a Value, what: &str) -> Result<&'a str> {
    ensure!(v.tag.is_none(), "{what} must not be tagged");
    match &v.payload {
        Some(Payload::Scalar(s)) => Ok(s.text.as_str()),
        _ => bail!("{what} must be a string"),
    }
}

fn expect_obj<'a>(v: &'a Value, what: &str) -> Result<&'a styx_tree::Object> {
    ensure!(v.tag.is_none(), "{what} must not be tagged");
    match &v.payload {
        Some(Payload::Object(o)) => Ok(o),
        _ => bail!("{what} must be an object"),
    }
}

fn is_valid_commit(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| b[i].is_ascii_digit())
}

fn styx_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn styx_atom(s: &str) -> String {
    let bare_ok = !s.is_empty()
        && !s.contains("//")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
        && !s.contains('/');
    if bare_ok {
        s.to_owned()
    } else {
        styx_quoted(s)
    }
}

/// Which entries `--update` should look up again.
// [spec:ars:req:build.lock.update]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpdateMode {
    #[default]
    None,
    All,
    Part(String),
}

/// Network/registry/git lookup callbacks used by [`sync_lock`] so lock
/// reconciliation is testable without external network access.
pub trait LockLookup {
    fn resolve_image(&mut self, reference: &str, platform: BuildPlatform) -> Result<String>;
    fn resolve_url(
        &mut self,
        url: &str,
        expected_sha256: Option<&str>,
        token: Option<&str>,
    ) -> Result<(u64, String)>;
    fn resolve_github(
        &mut self,
        repo: &str,
        release: &str,
        asset_glob: &str,
        expected_sha256: Option<&str>,
        token: Option<&str>,
    ) -> Result<(String, u64, String)>;
    fn resolve_git(&mut self, url: &str, git_ref: &str, token: Option<&str>) -> Result<String>;
}

/// Result of reconciling a lock file against a recipe's resolved targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockSyncResult {
    pub lock: LockFile,
    pub changed: bool,
    pub changes: Vec<String>,
}

/// Reconcile `current` against `images` and `parts`, applying `update` and
/// `rebuilds` and respecting `locked` ([spec:ars:req:build.lock],
/// [spec:ars:req:build.lock.update]).
// [spec:ars:req:build.lock]
// [spec:ars:req:build.lock.update]
#[allow(clippy::too_many_arguments)]
pub fn sync_lock(
    current: &LockFile,
    images: &[ResolvedImage],
    parts: &[ResolvedPart],
    all_part_names: &BTreeSet<String>,
    lookup: &mut dyn LockLookup,
    tokens: &BTreeMap<String, String>,
    locked: bool,
    update: &UpdateMode,
    rebuilds: &[String],
    now: &str,
) -> Result<LockSyncResult> {
    if let UpdateMode::Part(p) = update {
        ensure!(
            all_part_names.contains(p),
            "`--update {p}`: unknown part `{p}`"
        );
    }
    for r in rebuilds {
        ensure!(
            all_part_names.contains(r),
            "`--rebuild {r}`: unknown part `{r}`"
        );
    }

    let mut next = LockFile {
        version: 1,
        images: BTreeMap::new(),
        fetches: BTreeMap::new(),
        rebuilds: BTreeMap::new(),
    };
    let mut changes = Vec::new();

    // Collect every image named by tag (not already digest-pinned), tracking
    // whether any `--update PART` touches it.
    let mut wanted_images: BTreeMap<String, (BuildPlatform, bool)> = BTreeMap::new();
    let mut note_image = |raw: &str, plat: BuildPlatform, force_update: bool| {
        if raw.contains("@sha256:") || raw.starts_with("local/") {
            return;
        }
        wanted_images
            .entry(raw.to_owned())
            .and_modify(|(_, upd)| *upd |= force_update)
            .or_insert((plat, force_update));
    };

    for img in images {
        if let ResolvedImageBase::Image(ref raw) = img.base {
            note_image(raw, img.platform, *update == UpdateMode::All);
        }
    }
    for part in parts {
        let part_updated = match update {
            UpdateMode::None => false,
            UpdateMode::All => true,
            UpdateMode::Part(p) => p == &part.name,
        };
        match &part.kind {
            ResolvedPartKind::Fetch {
                from: ResolvedFetchSource::Image(raw),
                ..
            } => note_image(raw, part.platform, part_updated),
            ResolvedPartKind::Run { step, .. } | ResolvedPartKind::System { step, .. } => {
                if let ResolvedOn::Image(ref raw) = step.on {
                    note_image(raw, part.platform, part_updated);
                }
            }
            _ => {}
        }
    }

    for (raw, (plat, force_update)) in &wanted_images {
        if !force_update && let Some(existing) = current.images.get(raw) {
            next.images.insert(raw.clone(), existing.clone());
            continue;
        }
        let digest = lookup.resolve_image(raw, *plat)?;
        ensure!(
            valid_digest(&digest),
            "resolved invalid digest {digest:?} for {raw}"
        );
        if let Some(prev) = current.images.get(raw) {
            if prev.digest != digest {
                changes.push(format!("image {raw}: {} -> {digest}", prev.digest));
                next.images.insert(
                    raw.clone(),
                    LockedImage {
                        digest,
                        at: now.to_owned(),
                    },
                );
            } else {
                next.images.insert(raw.clone(), prev.clone());
            }
        } else {
            changes.push(format!("image {raw}: added {digest}"));
            next.images.insert(
                raw.clone(),
                LockedImage {
                    digest,
                    at: now.to_owned(),
                },
            );
        }
    }
    for removed in current.images.keys() {
        if !wanted_images.contains_key(removed) {
            changes.push(format!("image {removed}: removed"));
        }
    }

    // Reconcile `@fetch` entries per (part, platform).
    let mut wanted_fetches: BTreeSet<(String, BuildPlatform)> = BTreeSet::new();
    for part in parts {
        let ResolvedPartKind::Fetch {
            from,
            sha256,
            token,
            ..
        } = &part.kind
        else {
            continue;
        };
        if matches!(from, ResolvedFetchSource::Image(_)) {
            continue;
        }
        wanted_fetches.insert((part.name.clone(), part.platform));
        let force_update = match update {
            UpdateMode::None => false,
            UpdateMode::All => true,
            UpdateMode::Part(p) => p == &part.name,
        };
        let existing = current
            .fetches
            .get(&part.name)
            .and_then(|m| m.get(&part.platform));
        let token_val = token
            .as_ref()
            .and_then(|t| tokens.get(t).map(String::as_str));

        let resolved_entry = match from {
            ResolvedFetchSource::Url(url) => {
                let keep = !force_update
                    && matches!(existing, Some(LockedFetch::Url { url: locked_url, .. }) if locked_url == url);
                if keep {
                    existing.unwrap().clone()
                } else {
                    let (size, digest) = lookup.resolve_url(url, sha256.as_deref(), token_val)?;
                    if let Some(LockedFetch::Url {
                        url: prev_url,
                        sha256: prev_sha,
                        ..
                    }) = existing
                    {
                        if prev_url == url && prev_sha == &digest {
                            existing.unwrap().clone()
                        } else {
                            changes.push(format!(
                                "fetch {} ({}): {} -> {digest}",
                                part.name, part.platform, prev_sha
                            ));
                            LockedFetch::Url {
                                url: url.clone(),
                                size,
                                sha256: digest,
                                at: now.to_owned(),
                            }
                        }
                    } else {
                        changes.push(format!(
                            "fetch {} ({}): added {digest} ({size} bytes)",
                            part.name, part.platform
                        ));
                        LockedFetch::Url {
                            url: url.clone(),
                            size,
                            sha256: digest,
                            at: now.to_owned(),
                        }
                    }
                }
            }
            ResolvedFetchSource::Github {
                repo,
                release,
                asset,
            } => {
                let keep = !force_update && matches!(existing, Some(LockedFetch::Url { .. }));
                if keep {
                    existing.unwrap().clone()
                } else {
                    let (url, size, digest) = lookup.resolve_github(
                        repo,
                        release,
                        asset,
                        sha256.as_deref(),
                        token_val,
                    )?;
                    if let Some(LockedFetch::Url {
                        url: prev_url,
                        sha256: prev_sha,
                        ..
                    }) = existing
                    {
                        if prev_url == &url && prev_sha == &digest {
                            existing.unwrap().clone()
                        } else {
                            changes.push(format!(
                                "fetch {} ({}): {} -> {digest} ({url})",
                                part.name, part.platform, prev_sha
                            ));
                            LockedFetch::Url {
                                url,
                                size,
                                sha256: digest,
                                at: now.to_owned(),
                            }
                        }
                    } else {
                        changes.push(format!(
                            "fetch {} ({}): added {digest} ({url})",
                            part.name, part.platform
                        ));
                        LockedFetch::Url {
                            url,
                            size,
                            sha256: digest,
                            at: now.to_owned(),
                        }
                    }
                }
            }
            ResolvedFetchSource::Git { url, git_ref, .. } => {
                let keep = !force_update
                    && matches!(
                        existing,
                        Some(LockedFetch::Git { git: lg, git_ref: lr, .. })
                        if lg == url && lr == git_ref
                    );
                if keep {
                    existing.unwrap().clone()
                } else {
                    let commit = lookup.resolve_git(url, git_ref, token_val)?;
                    ensure!(is_valid_commit(&commit), "invalid git commit {commit:?}");
                    if let Some(LockedFetch::Git {
                        git: prev_g,
                        git_ref: prev_r,
                        commit: prev_c,
                        ..
                    }) = existing
                    {
                        if prev_g == url && prev_r == git_ref && prev_c == &commit {
                            existing.unwrap().clone()
                        } else {
                            changes.push(format!(
                                "fetch {} ({}): {prev_c} -> {commit}",
                                part.name, part.platform
                            ));
                            LockedFetch::Git {
                                git: url.clone(),
                                git_ref: git_ref.clone(),
                                commit,
                                at: now.to_owned(),
                            }
                        }
                    } else {
                        changes.push(format!(
                            "fetch {} ({}): added commit {commit}",
                            part.name, part.platform
                        ));
                        LockedFetch::Git {
                            git: url.clone(),
                            git_ref: git_ref.clone(),
                            commit,
                            at: now.to_owned(),
                        }
                    }
                }
            }
            ResolvedFetchSource::Image(_) => unreachable!(),
        };

        next.fetches
            .entry(part.name.clone())
            .or_default()
            .insert(part.platform, resolved_entry);
    }

    for (part, plats) in &current.fetches {
        for plat in plats.keys() {
            if !wanted_fetches.contains(&(part.clone(), *plat)) {
                changes.push(format!("fetch {part} ({plat}): removed"));
            }
        }
    }

    // Reconcile `rebuilds`: keep existing timestamps for parts still in the
    // recipe, drop removed ones, and stamp any `--rebuild PART` requests.
    for (part, at) in &current.rebuilds {
        if all_part_names.contains(part) {
            next.rebuilds.insert(part.clone(), at.clone());
        } else {
            changes.push(format!("rebuild {part}: removed"));
        }
    }
    for part in rebuilds {
        let prev = next.rebuilds.insert(part.clone(), now.to_owned());
        match prev {
            Some(old) => changes.push(format!("rebuild {part}: {old} -> {now}")),
            None => changes.push(format!("rebuild {part}: set to {now}")),
        }
    }

    let changed = next != *current;
    if changed && locked {
        bail!(
            "lock file needs updates but `--locked` was set:\n  {}",
            changes.join("\n  ")
        );
    }

    Ok(LockSyncResult {
        lock: next,
        changed,
        changes,
    })
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;

    use super::*;
    use crate::build::args::BuildContext;
    use crate::build::parse_recipe_str;
    use crate::build::schema::LOCK_SCHEMA;

    struct FakeLookup {
        image_calls: Vec<String>,
        url_calls: Vec<String>,
        github_calls: Vec<String>,
        git_calls: Vec<String>,
        image_digest: String,
        url_sha: String,
        gh_sha: String,
        git_commit: String,
    }

    impl LockLookup for FakeLookup {
        fn resolve_image(&mut self, reference: &str, _platform: BuildPlatform) -> Result<String> {
            self.image_calls.push(reference.to_owned());
            Ok(self.image_digest.clone())
        }

        fn resolve_url(
            &mut self,
            url: &str,
            _expected_sha256: Option<&str>,
            _token: Option<&str>,
        ) -> Result<(u64, String)> {
            self.url_calls.push(url.to_owned());
            Ok((42, self.url_sha.clone()))
        }

        fn resolve_github(
            &mut self,
            repo: &str,
            release: &str,
            asset_glob: &str,
            _expected_sha256: Option<&str>,
            _token: Option<&str>,
        ) -> Result<(String, u64, String)> {
            self.github_calls
                .push(format!("{repo}@{release}:{asset_glob}"));
            Ok((
                format!("https://github.com/{repo}/releases/download/{release}/tool.tgz"),
                99,
                self.gh_sha.clone(),
            ))
        }

        fn resolve_git(
            &mut self,
            url: &str,
            git_ref: &str,
            _token: Option<&str>,
        ) -> Result<String> {
            self.git_calls.push(format!("{url}#{git_ref}"));
            Ok(self.git_commit.clone())
        }
    }

    // [spec:ars:req:build.lock/test]
    #[test]
    fn lock_file_roundtrips_pins_drops_stale_and_honors_locked() -> Result<()> {
        struct LockFacts {
            lock_path_is_beside_recipe: bool,
            example_roundtrips_and_validates: bool,
            second_sync_makes_zero_lookups: bool,
            stale_entry_dropped: bool,
            locked_refuses_change: bool,
        }
        fn produce() -> LockFacts {
            let lp = lock_path_for(Path::new("/tmp/dir/ci.styx"));
            let lock_path_is_beside_recipe = lp == Path::new("/tmp/dir/ci.lock.styx");

            let ex_path =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/examples/build/ci.lock.styx");
            let parsed_ex = LockFile::load(&ex_path).unwrap();
            let rendered_ex = parsed_ex.render();
            let reparsed_ex = LockFile::parse(&rendered_ex).unwrap();
            let lock_schema: facet_styx::SchemaFile = facet_styx::from_str(LOCK_SCHEMA).unwrap();
            let tree = styx_tree::parse(&rendered_ex).unwrap();
            let example_roundtrips_and_validates =
                parsed_ex == reparsed_ex && facet_styx::validate(&tree, &lock_schema).is_valid();

            let recipe_src = r#"
parts {
    base @system{
        on @image"ubuntu:24.04"
        run "true"
    }
    dl @fetch{
        from "https://example.com/tool.tgz"
        files { /opt/tool tool }
    }
}
images {
    app {
        platforms (linux/amd64)
        base base
        add (dl)
    }
}
"#;
            let report = parse_recipe_str(Path::new("r.styx"), recipe_src).unwrap();
            let ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
            let empty = BTreeMap::new();
            let imgs = vec![report.recipe.resolve_image("app", &ctx, &empty).unwrap()];
            let parts = vec![
                report.recipe.resolve_part("base", &ctx, &empty).unwrap(),
                report.recipe.resolve_part("dl", &ctx, &empty).unwrap(),
            ];
            let names: BTreeSet<String> = report.recipe.parts.keys().cloned().collect();

            let mut lookup = FakeLookup {
                image_calls: Vec::new(),
                url_calls: Vec::new(),
                github_calls: Vec::new(),
                git_calls: Vec::new(),
                image_digest: format!("sha256:{}", "a".repeat(64)),
                url_sha: "b".repeat(64),
                gh_sha: "c".repeat(64),
                git_commit: "d".repeat(40),
            };
            let mut stale = LockFile::default();
            stale.images.insert(
                "removed:tag".into(),
                LockedImage {
                    digest: format!("sha256:{}", "0".repeat(64)),
                    at: "2026-12-01T00:00:00Z".into(),
                },
            );

            // `--locked` refuses when entries are missing or stale.
            let locked_refuses_change = sync_lock(
                &stale,
                &imgs,
                &parts,
                &names,
                &mut lookup,
                &empty,
                true,
                &UpdateMode::None,
                &[],
                "2026-12-25T15:00:00Z",
            )
            .is_err();

            let first = sync_lock(
                &stale,
                &imgs,
                &parts,
                &names,
                &mut lookup,
                &empty,
                false,
                &UpdateMode::None,
                &[],
                "2026-12-25T15:00:00Z",
            )
            .unwrap();
            let stale_entry_dropped = !first.lock.images.contains_key("removed:tag")
                && first.lock.images.contains_key("ubuntu:24.04")
                && first.lock.fetches.contains_key("dl");

            lookup.image_calls.clear();
            lookup.url_calls.clear();
            let second = sync_lock(
                &first.lock,
                &imgs,
                &parts,
                &names,
                &mut lookup,
                &empty,
                true,
                &UpdateMode::None,
                &[],
                "2026-12-25T16:00:00Z",
            )
            .unwrap();
            let second_sync_makes_zero_lookups =
                !second.changed && lookup.image_calls.is_empty() && lookup.url_calls.is_empty();

            LockFacts {
                lock_path_is_beside_recipe,
                example_roundtrips_and_validates,
                second_sync_makes_zero_lookups,
                stale_entry_dropped,
                locked_refuses_change,
            }
        }
        fn check(
            LockFacts {
                lock_path_is_beside_recipe,
                example_roundtrips_and_validates,
                second_sync_makes_zero_lookups,
                stale_entry_dropped,
                locked_refuses_change,
            }: LockFacts,
        ) -> Result<()> {
            ensure!(lock_path_is_beside_recipe);
            ensure!(example_roundtrips_and_validates);
            ensure!(second_sync_makes_zero_lookups);
            ensure!(stale_entry_dropped);
            ensure!(locked_refuses_change);
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:build.lock.update/test]
    #[test]
    fn update_and_rebuild_scope_lookups_and_report_changes() -> Result<()> {
        struct UpdateFacts {
            update_one_part_only_touches_that_part: bool,
            update_all_refreshes_everything: bool,
            rebuild_stamps_time_and_reports_change: bool,
        }
        fn produce() -> UpdateFacts {
            let recipe_src = r#"
parts {
    base @system{
        on @image"ubuntu:24.04"
        run "true"
    }
    a @fetch{
        from "https://example.com/a.tgz"
        files { /opt/a a }
    }
    b @fetch{
        from @git{ url "https://example.com/b.git", ref main }
        files { /opt/b/ ** }
    }
}
images {
    img {
        platforms (linux/amd64)
        base base
        add (a b)
    }
}
"#;
            let report = parse_recipe_str(Path::new("u.styx"), recipe_src).unwrap();
            let ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
            let empty = BTreeMap::new();
            let imgs = vec![report.recipe.resolve_image("img", &ctx, &empty).unwrap()];
            let parts = vec![
                report.recipe.resolve_part("base", &ctx, &empty).unwrap(),
                report.recipe.resolve_part("a", &ctx, &empty).unwrap(),
                report.recipe.resolve_part("b", &ctx, &empty).unwrap(),
            ];
            let names: BTreeSet<String> = report.recipe.parts.keys().cloned().collect();

            let mut lookup = FakeLookup {
                image_calls: Vec::new(),
                url_calls: Vec::new(),
                github_calls: Vec::new(),
                git_calls: Vec::new(),
                image_digest: format!("sha256:{}", "1".repeat(64)),
                url_sha: "2".repeat(64),
                gh_sha: "3".repeat(64),
                git_commit: "4".repeat(40),
            };
            let initial = sync_lock(
                &LockFile::default(),
                &imgs,
                &parts,
                &names,
                &mut lookup,
                &empty,
                false,
                &UpdateMode::None,
                &[],
                "2026-12-25T15:00:00Z",
            )
            .unwrap();

            // Update only part `a` with new digest.
            lookup.image_calls.clear();
            lookup.url_calls.clear();
            lookup.git_calls.clear();
            lookup.url_sha = "5".repeat(64);
            lookup.git_commit = "6".repeat(40);
            let one = sync_lock(
                &initial.lock,
                &imgs,
                &parts,
                &names,
                &mut lookup,
                &empty,
                false,
                &UpdateMode::Part("a".into()),
                &[],
                "2026-12-25T15:10:00Z",
            )
            .unwrap();
            let update_one_part_only_touches_that_part = lookup.url_calls.len() == 1
                && lookup.git_calls.is_empty()
                && lookup.image_calls.is_empty()
                && one.changes.iter().any(|c| c.contains("fetch a"));

            // Update all refreshes image + git too.
            lookup.image_calls.clear();
            lookup.url_calls.clear();
            lookup.git_calls.clear();
            lookup.image_digest = format!("sha256:{}", "9".repeat(64));
            let all = sync_lock(
                &one.lock,
                &imgs,
                &parts,
                &names,
                &mut lookup,
                &empty,
                false,
                &UpdateMode::All,
                &[],
                "2026-12-25T15:20:00Z",
            )
            .unwrap();
            let update_all_refreshes_everything = lookup.image_calls.len() == 1
                && lookup.url_calls.len() == 1
                && lookup.git_calls.len() == 1
                && all.changes.iter().any(|c| c.contains("image ubuntu:24.04"))
                && all.changes.iter().any(|c| c.contains("fetch b"));

            // `--rebuild base` records rebuild timestamp and reports change.
            let reb = sync_lock(
                &all.lock,
                &imgs,
                &parts,
                &names,
                &mut lookup,
                &empty,
                false,
                &UpdateMode::None,
                &["base".into()],
                "2026-12-25T15:30:00Z",
            )
            .unwrap();
            let rebuild_stamps_time_and_reports_change =
                reb.lock.rebuilds.get("base").map(String::as_str) == Some("2026-12-25T15:30:00Z")
                    && reb.changes.iter().any(|c| c.contains("rebuild base"));

            UpdateFacts {
                update_one_part_only_touches_that_part,
                update_all_refreshes_everything,
                rebuild_stamps_time_and_reports_change,
            }
        }
        fn check(
            UpdateFacts {
                update_one_part_only_touches_that_part,
                update_all_refreshes_everything,
                rebuild_stamps_time_and_reports_change,
            }: UpdateFacts,
        ) -> Result<()> {
            ensure!(update_one_part_only_touches_that_part);
            ensure!(update_all_refreshes_everything);
            ensure!(rebuild_stamps_time_and_reports_change);
            Ok(())
        }
        check(produce())
    }
}
