//! Deterministic part keys, change explanations, and parallel DAG execution
//! ([spec:ars:def:build.key], [spec:ars:req:build.explain],
//! [spec:ars:req:build.parallel]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::args::{
    ResolvedCommand, ResolvedFetchSource, ResolvedFileSource, ResolvedNetwork, ResolvedOn,
    ResolvedPart, ResolvedPartKind, ResolvedSourceFiles, ResolvedStep,
};
use super::files::{build_root_files_part, collect_step_source, read_file_content};
use super::layer::{EntryKind, Tree};
use super::lock::{LockFile, LockedFetch};
use super::model::{RunsOn, Secret};
use crate::registry::{Reference, sha256_hex};

/// Current version of the part key hash format.
// [spec:ars:def:build.key]
pub const KEY_FORMAT_VERSION: u32 = 1;

/// Fingerprint of a single entry taken from `root` (path, normalized mode,
/// kind, and content hash or link target; never mtime or host path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootFileFingerprint {
    pub kind: String,
    pub mode: u32,
    pub content: String,
}

/// Fingerprint of a locked `@fetch` source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FetchFingerprint {
    Url {
        url: String,
        size: u64,
        sha256: String,
    },
    Git {
        git: String,
        commit: String,
    },
    Image {
        image: String,
        digest: String,
    },
}

/// Complete, canonical set of inputs that determine a part's key for a
/// platform ([spec:ars:def:build.key]).
///
/// Comments, `platforms`, secret values, fetch auth tokens, and cache contents
/// are deliberately excluded.
// [spec:ars:def:build.key]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInputs {
    pub format_version: u32,
    pub kind: String,
    /// Step execution platform (set for `@run` and `@system` parts only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_platform: Option<String>,
    /// Canonical string representation of each resolved part field, keyed by
    /// field name so [`diff_inputs`] can pinpoint exact field changes.
    pub fields: BTreeMap<String, String>,
    /// Values of the args this part lists.
    pub args: BTreeMap<String, String>,
    /// Referenced image -> pinned digest (`sha256:...`).
    pub images: BTreeMap<String, String>,
    /// Referenced part name -> its computed key.
    pub parts: BTreeMap<String, String>,
    /// Locked fetch checksum/commit/digest when `kind == "fetch"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch: Option<FetchFingerprint>,
    /// Files taken from `root` (for `@files`, `@system.files`, and step `source`).
    pub root_files: BTreeMap<String, RootFileFingerprint>,
    /// Rebuild timestamp from `lock.rebuilds` when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuild_at: Option<String>,
}

impl KeyInputs {
    /// Compute the canonical SHA-256 hex digest for these inputs.
    // [spec:ars:def:build.key]
    pub fn key(&self) -> Result<String> {
        let bytes = serde_json::to_vec(self).context("serializing part key inputs")?;
        Ok(sha256_hex(&bytes))
    }
}

/// Context needed to compute a part's key for one platform.
pub struct KeyContext<'a> {
    pub lock: &'a LockFile,
    /// Already-computed keys of parts this part depends on (`on`, `with`).
    pub part_keys: &'a BTreeMap<String, String>,
    /// Host platform string (`linux/amd64`, etc.) used for `runs_on @builder`.
    pub builder_platform: &'a str,
}

/// Compute [`KeyInputs`] and the 64-hex SHA-256 part key for `part`.
// [spec:ars:def:build.key]
pub fn compute_part_key(part: &ResolvedPart, ctx: &KeyContext<'_>) -> Result<(String, KeyInputs)> {
    let mut fields = BTreeMap::new();
    let mut images = BTreeMap::new();
    let mut parts = BTreeMap::new();
    let mut fetch = None;
    let mut root_files = BTreeMap::new();
    let mut execution_platform = None;

    let kind = match &part.kind {
        ResolvedPartKind::Files { files, replaces } => {
            fields.insert("files".into(), format_files_spec(files));
            if !replaces.is_empty() {
                fields.insert("replaces".into(), format_list(replaces));
            }
            let tree = build_root_files_part(&part.root, files)
                .with_context(|| format!("scanning root files for part `{}`", part.name))?;
            collect_tree_fingerprints(&tree, "", &mut root_files)?;
            "files".to_owned()
        }
        ResolvedPartKind::Fetch {
            from,
            files,
            unpack,
            strip,
            sha256,
            token: _,
            replaces,
        } => {
            fields.insert("from".into(), format_fetch_source(from));
            fields.insert("files".into(), format_files_spec(files));
            fields.insert("unpack".into(), unpack.to_string());
            if *strip > 0 {
                fields.insert("strip".into(), strip.to_string());
            }
            if let Some(h) = sha256 {
                fields.insert("sha256".into(), h.clone());
            }
            if !replaces.is_empty() {
                fields.insert("replaces".into(), format_list(replaces));
            }
            match from {
                ResolvedFetchSource::Image(img_ref) => {
                    let digest = resolve_image_digest(img_ref, part.platform.as_str(), ctx.lock)?;
                    images.insert(img_ref.clone(), digest.clone());
                    fetch = Some(FetchFingerprint::Image {
                        image: img_ref.clone(),
                        digest,
                    });
                }
                ResolvedFetchSource::Url(_)
                | ResolvedFetchSource::Github { .. }
                | ResolvedFetchSource::Git { .. } => {
                    let locked = ctx
                        .lock
                        .fetches
                        .get(&part.name)
                        .and_then(|m| m.get(&part.platform))
                        .with_context(|| {
                            format!(
                                "part `{}` ({}) is missing from lock file",
                                part.name, part.platform
                            )
                        })?;
                    fetch = Some(match locked {
                        LockedFetch::Url {
                            url, size, sha256, ..
                        } => FetchFingerprint::Url {
                            url: url.clone(),
                            size: *size,
                            sha256: sha256.clone(),
                        },
                        LockedFetch::Git { git, commit, .. } => FetchFingerprint::Git {
                            git: git.clone(),
                            commit: commit.clone(),
                        },
                    });
                }
            }
            "fetch".to_owned()
        }
        ResolvedPartKind::Run {
            step,
            run,
            replaces,
        } => {
            execution_platform = Some(step_platform(step, part.platform.as_str(), ctx));
            record_step_fields(
                part,
                step,
                Some(run),
                None,
                ctx,
                &mut fields,
                &mut images,
                &mut parts,
                &mut root_files,
            )?;
            if !replaces.is_empty() {
                fields.insert("replaces".into(), format_list(replaces));
            }
            "run".to_owned()
        }
        ResolvedPartKind::System { step, run, files } => {
            execution_platform = Some(step_platform(step, part.platform.as_str(), ctx));
            record_step_fields(
                part,
                step,
                run.as_ref(),
                files.as_deref(),
                ctx,
                &mut fields,
                &mut images,
                &mut parts,
                &mut root_files,
            )?;
            "system".to_owned()
        }
    };

    let rebuild_at = ctx.lock.rebuilds.get(&part.name).cloned();
    let inputs = KeyInputs {
        format_version: KEY_FORMAT_VERSION,
        kind,
        execution_platform,
        fields,
        args: part.args.clone(),
        images,
        parts,
        fetch,
        root_files,
        rebuild_at,
    };
    let key = inputs.key()?;
    Ok((key, inputs))
}

fn step_platform(step: &ResolvedStep, target_platform: &str, ctx: &KeyContext<'_>) -> String {
    match step.runs_on {
        Some(RunsOn::Builder) => ctx.builder_platform.to_owned(),
        _ => target_platform.to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_step_fields(
    part: &ResolvedPart,
    step: &ResolvedStep,
    run: Option<&ResolvedCommand>,
    system_files: Option<&[(String, ResolvedFileSource)]>,
    ctx: &KeyContext<'_>,
    fields: &mut BTreeMap<String, String>,
    images: &mut BTreeMap<String, String>,
    parts: &mut BTreeMap<String, String>,
    root_files: &mut BTreeMap<String, RootFileFingerprint>,
) -> Result<()> {
    match &step.on {
        ResolvedOn::Part(name) => {
            let dep_key = ctx.part_keys.get(name).with_context(|| {
                format!(
                    "part `{}` depends on `on {name}`, whose key is not computed yet",
                    part.name
                )
            })?;
            fields.insert("on".into(), format!("part:{name}"));
            parts.insert(name.clone(), dep_key.clone());
        }
        ResolvedOn::Image(img_ref) => {
            let digest = resolve_image_digest(img_ref, part.platform.as_str(), ctx.lock)?;
            fields.insert("on".into(), format!("image:{img_ref}"));
            images.insert(img_ref.clone(), digest);
        }
    }

    if let Some(cmd) = run {
        fields.insert("run".into(), format_command(cmd));
    }
    if let Some(shell) = &step.shell {
        fields.insert("shell".into(), format_list(shell));
    }
    if !step.env.is_empty() {
        let mut sorted = step.env.clone();
        sorted.sort();
        fields.insert(
            "env".into(),
            sorted
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    if !step.with.is_empty() {
        fields.insert("with".into(), format_list(&step.with));
        for dep in &step.with {
            let dep_key = ctx.part_keys.get(dep).with_context(|| {
                format!(
                    "part `{}` lists `with {dep}`, whose key is not computed yet",
                    part.name
                )
            })?;
            parts.insert(dep.clone(), dep_key.clone());
        }
    }
    if let Some(src) = &step.source {
        fields.insert("source".into(), format_source_files(src));
        let tree = collect_step_source(&part.root, src)
            .with_context(|| format!("scanning `source` for part `{}`", part.name))?;
        collect_tree_fingerprints(&tree, "source:", root_files)?;
    }
    if let Some(files) = system_files {
        fields.insert("files".into(), format_files_spec(files));
        let tree = build_root_files_part(&part.root, files)
            .with_context(|| format!("scanning `files` for part `{}`", part.name))?;
        collect_tree_fingerprints(&tree, "files:", root_files)?;
    }
    if !step.secrets.is_empty() {
        // Record secret names and optionality only; secret values never enter keys.
        let summary = step
            .secrets
            .iter()
            .map(|s| match s {
                Secret::Required(n) => n.clone(),
                Secret::Optional(n) => format!("optional:{n}"),
            })
            .collect::<Vec<_>>()
            .join(",");
        fields.insert("secrets".into(), summary);
    }
    if step.ssh {
        fields.insert("ssh".into(), "true".into());
    }
    if let Some(net) = &step.network {
        fields.insert("network".into(), format_network(net));
    }
    if let Some(user) = &step.user {
        fields.insert("user".into(), user.clone());
    }
    if let Some(workdir) = &step.workdir {
        fields.insert("workdir".into(), workdir.clone());
    }
    if let Some(runs_on) = step.runs_on {
        fields.insert(
            "runs_on".into(),
            match runs_on {
                RunsOn::Target => "target".into(),
                RunsOn::Builder => "builder".into(),
            },
        );
    }
    Ok(())
}

fn resolve_image_digest(img_ref: &str, _platform: &str, lock: &LockFile) -> Result<String> {
    let parsed = Reference::parse(img_ref)
        .with_context(|| format!("invalid image reference {img_ref:?}"))?;
    if let Some(digest) = parsed.digest {
        return Ok(digest);
    }
    lock.images
        .get(img_ref)
        .map(|entry| entry.digest.clone())
        .with_context(|| format!("image {img_ref:?} is missing from lock file"))
}

fn collect_tree_fingerprints(
    tree: &Tree,
    prefix: &str,
    out: &mut BTreeMap<String, RootFileFingerprint>,
) -> Result<()> {
    for (path, entry) in tree.entries() {
        let (kind, content) = match &entry.kind {
            EntryKind::File(fc) => {
                let bytes = read_file_content(fc)?;
                ("file".to_owned(), format!("sha256:{}", sha256_hex(&bytes)))
            }
            EntryKind::Dir => ("dir".to_owned(), String::new()),
            EntryKind::Symlink(target) => ("symlink".to_owned(), target.clone()),
            EntryKind::Hardlink(target) => ("hardlink".to_owned(), target.clone()),
            EntryKind::CharDevice(maj, min) => ("char".to_owned(), format!("{maj}:{min}")),
            EntryKind::BlockDevice(maj, min) => ("block".to_owned(), format!("{maj}:{min}")),
            EntryKind::Fifo => ("fifo".to_owned(), String::new()),
            EntryKind::Whiteout => ("whiteout".to_owned(), String::new()),
            EntryKind::OpaqueDir => ("opaque".to_owned(), String::new()),
        };
        out.insert(
            format!("{prefix}{path}"),
            RootFileFingerprint {
                kind,
                mode: entry.mode,
                content,
            },
        );
    }
    Ok(())
}

fn format_list(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_default()
}

fn format_command(cmd: &ResolvedCommand) -> String {
    match cmd {
        ResolvedCommand::Script(s) => format!("script:{s}"),
        ResolvedCommand::Exec(argv) => format!("exec:{}", format_list(argv)),
    }
}

fn format_network(net: &ResolvedNetwork) -> String {
    match net {
        ResolvedNetwork::None => "none".into(),
        ResolvedNetwork::Egress => "egress".into(),
        ResolvedNetwork::Allow(hosts) => format!("allow:{}", format_list(hosts)),
    }
}

fn format_source_files(src: &ResolvedSourceFiles) -> String {
    match src {
        ResolvedSourceFiles::Globs(g) => format!("globs:{}", format_list(g)),
        ResolvedSourceFiles::Paths { include, exclude } => format!(
            "include:{};exclude:{}",
            format_list(include),
            format_list(exclude)
        ),
    }
}

fn format_fetch_source(src: &ResolvedFetchSource) -> String {
    match src {
        ResolvedFetchSource::Url(u) => format!("url:{u}"),
        ResolvedFetchSource::Github {
            repo,
            release,
            asset,
        } => format!("github:{repo}@{release}:{asset}"),
        ResolvedFetchSource::Git {
            url,
            git_ref,
            submodules,
        } => format!("git:{url}@{git_ref}:submodules={submodules}"),
        ResolvedFetchSource::Image(img) => format!("image:{img}"),
    }
}

fn format_files_spec(files: &[(String, ResolvedFileSource)]) -> String {
    files
        .iter()
        .map(|(dst, src)| {
            let rhs = match src {
                ResolvedFileSource::Path(p) => format!("path:{p}"),
                ResolvedFileSource::Paths(ps) => format!("paths:{}", format_list(ps)),
                ResolvedFileSource::File { from, mode, owner } => format!(
                    "file:{};mode={};owner={}",
                    format_list(from),
                    mode.as_deref().unwrap_or(""),
                    owner.as_deref().unwrap_or("")
                ),
                ResolvedFileSource::Text {
                    content,
                    mode,
                    owner,
                } => format!(
                    "text:{};mode={};owner={}",
                    sha256_hex(content.as_bytes()),
                    mode.as_deref().unwrap_or(""),
                    owner.as_deref().unwrap_or("")
                ),
                ResolvedFileSource::Dir { mode, owner } => format!(
                    "dir:mode={};owner={}",
                    mode.as_deref().unwrap_or(""),
                    owner.as_deref().unwrap_or("")
                ),
                ResolvedFileSource::Link(t) => format!("link:{t}"),
            };
            format!("{dst}=>{rhs}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Specific reason why a part must be made rather than reused
/// ([spec:ars:req:build.explain]).
// [spec:ars:req:build.explain]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeReason {
    NoPreviousRecord,
    FormatVersion {
        old: u32,
        new: u32,
    },
    Kind {
        old: String,
        new: String,
    },
    ExecutionPlatform {
        old: Option<String>,
        new: Option<String>,
    },
    Field {
        name: String,
    },
    Arg {
        name: String,
    },
    File {
        path: String,
        detail: String,
    },
    Image {
        reference: String,
    },
    Download {
        detail: String,
    },
    Part {
        name: String,
    },
    Rebuild {
        timestamp: String,
    },
}

impl fmt::Display for ChangeReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPreviousRecord => write!(f, "no previous record"),
            Self::FormatVersion { old, new } => {
                write!(f, "key format changed ({old} -> {new})")
            }
            Self::Kind { old, new } => write!(f, "part kind changed ({old} -> {new})"),
            Self::ExecutionPlatform { old, new } => write!(
                f,
                "execution platform changed ({} -> {})",
                old.as_deref().unwrap_or("none"),
                new.as_deref().unwrap_or("none")
            ),
            Self::Field { name } => write!(f, "field `{name}` changed"),
            Self::Arg { name } => write!(f, "arg `{name}` changed"),
            Self::File { path, detail } => write!(f, "file `{path}` {detail}"),
            Self::Image { reference } => write!(f, "image `{reference}` digest changed"),
            Self::Download { detail } => write!(f, "download {detail}"),
            Self::Part { name } => write!(f, "part `{name}` changed"),
            Self::Rebuild { timestamp } => write!(f, "rebuilt at {timestamp}"),
        }
    }
}

/// Compare `previous` known [`KeyInputs`] against `current` and report every
/// field, arg, file, image, download, or part that changed
/// ([spec:ars:req:build.explain]).
// [spec:ars:req:build.explain]
pub fn diff_inputs(previous: Option<&KeyInputs>, current: &KeyInputs) -> Vec<ChangeReason> {
    let Some(prev) = previous else {
        return vec![ChangeReason::NoPreviousRecord];
    };
    let mut reasons = Vec::new();
    if prev.format_version != current.format_version {
        reasons.push(ChangeReason::FormatVersion {
            old: prev.format_version,
            new: current.format_version,
        });
    }
    if prev.kind != current.kind {
        reasons.push(ChangeReason::Kind {
            old: prev.kind.clone(),
            new: current.kind.clone(),
        });
    }
    if prev.execution_platform != current.execution_platform {
        reasons.push(ChangeReason::ExecutionPlatform {
            old: prev.execution_platform.clone(),
            new: current.execution_platform.clone(),
        });
    }

    // Fields
    let field_keys: BTreeSet<&str> = prev
        .fields
        .keys()
        .chain(current.fields.keys())
        .map(String::as_str)
        .collect();
    for k in field_keys {
        if prev.fields.get(k) != current.fields.get(k) {
            reasons.push(ChangeReason::Field { name: k.to_owned() });
        }
    }

    // Args
    let arg_keys: BTreeSet<&str> = prev
        .args
        .keys()
        .chain(current.args.keys())
        .map(String::as_str)
        .collect();
    for k in arg_keys {
        if prev.args.get(k) != current.args.get(k) {
            reasons.push(ChangeReason::Arg { name: k.to_owned() });
        }
    }

    // Images
    let img_keys: BTreeSet<&str> = prev
        .images
        .keys()
        .chain(current.images.keys())
        .map(String::as_str)
        .collect();
    for k in img_keys {
        if prev.images.get(k) != current.images.get(k) {
            reasons.push(ChangeReason::Image {
                reference: k.to_owned(),
            });
        }
    }

    // Dependent parts
    let part_keys: BTreeSet<&str> = prev
        .parts
        .keys()
        .chain(current.parts.keys())
        .map(String::as_str)
        .collect();
    for k in part_keys {
        if prev.parts.get(k) != current.parts.get(k) {
            reasons.push(ChangeReason::Part { name: k.to_owned() });
        }
    }

    // Locked fetch input
    if prev.fetch != current.fetch {
        let detail = match (&prev.fetch, &current.fetch) {
            (
                Some(FetchFingerprint::Url {
                    url: u1,
                    sha256: s1,
                    ..
                }),
                Some(FetchFingerprint::Url {
                    url: u2,
                    sha256: s2,
                    ..
                }),
            ) => {
                if u1 != u2 && s1 != s2 {
                    format!("address and checksum changed ({u1} -> {u2})")
                } else if u1 != u2 {
                    format!("address changed ({u1} -> {u2})")
                } else {
                    "checksum changed".into()
                }
            }
            (
                Some(FetchFingerprint::Git { commit: c1, .. }),
                Some(FetchFingerprint::Git { commit: c2, .. }),
            ) => format!("git commit changed ({c1} -> {c2})"),
            (
                Some(FetchFingerprint::Image { digest: d1, .. }),
                Some(FetchFingerprint::Image { digest: d2, .. }),
            ) => format!("image digest changed ({d1} -> {d2})"),
            _ => "changed".into(),
        };
        reasons.push(ChangeReason::Download { detail });
    }

    // Root files
    let file_keys: BTreeSet<&str> = prev
        .root_files
        .keys()
        .chain(current.root_files.keys())
        .map(String::as_str)
        .collect();
    for k in file_keys {
        let display = k
            .strip_prefix("source:")
            .or_else(|| k.strip_prefix("files:"))
            .unwrap_or(k)
            .to_owned();
        match (prev.root_files.get(k), current.root_files.get(k)) {
            (None, Some(_)) => reasons.push(ChangeReason::File {
                path: display,
                detail: "added".into(),
            }),
            (Some(_), None) => reasons.push(ChangeReason::File {
                path: display,
                detail: "removed".into(),
            }),
            (Some(a), Some(b)) if a != b => {
                let detail = if a.kind != b.kind {
                    format!("kind changed ({} -> {})", a.kind, b.kind)
                } else if a.mode != b.mode && a.content == b.content {
                    format!("mode changed ({:04o} -> {:04o})", a.mode, b.mode)
                } else {
                    "changed".into()
                };
                reasons.push(ChangeReason::File {
                    path: display,
                    detail,
                });
            }
            _ => {}
        }
    }

    // Rebuild timestamp
    if prev.rebuild_at != current.rebuild_at
        && let Some(ts) = &current.rebuild_at
    {
        reasons.push(ChangeReason::Rebuild {
            timestamp: ts.clone(),
        });
    }

    if reasons.is_empty() {
        reasons.push(ChangeReason::NoPreviousRecord);
    }
    reasons
}

/// Default `--jobs` derived from host CPUs and memory
/// ([spec:ars:req:build.parallel]).
// [spec:ars:req:build.parallel]
pub fn default_jobs() -> usize {
    let cpus = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let mem_mib = total_memory_mib();
    default_jobs_for(cpus, mem_mib)
}

/// Pure helper computing default `--jobs` from processor count and total RAM
/// in MiB (allocating ~2 GiB headroom per concurrent job, clamped to `[1, cpus]`).
// [spec:ars:req:build.parallel]
pub fn default_jobs_for(cpus: usize, memory_mib: Option<u64>) -> usize {
    let cpu_cap = cpus.max(1);
    match memory_mib {
        Some(mib) => {
            let mem_cap = (mib / 2048).max(1) as usize;
            cpu_cap.min(mem_cap).max(1)
        }
        None => cpu_cap,
    }
}

fn total_memory_mib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kib / 1024);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// One node in the part build dependency graph.
#[derive(Debug, Clone)]
pub struct DagNode {
    pub id: String,
    pub deps: Vec<String>,
}

/// Result of running a part DAG in parallel.
///
/// Finished parts are preserved even when another part fails so the caller can
/// record them for the next build.
#[derive(Debug)]
pub struct DagOutcome<T> {
    pub completed: BTreeMap<String, T>,
    pub failed: Vec<(String, anyhow::Error)>,
}

/// Execute independent DAG nodes concurrently up to `jobs` threads
/// ([spec:ars:req:build.parallel]).
///
/// If a node fails, no new nodes are started, in-flight nodes are allowed to
/// finish, and all completed outputs plus the failures are returned.
// [spec:ars:req:build.parallel]
pub fn execute_dag<T, F>(nodes: &[DagNode], jobs: usize, run: F) -> Result<DagOutcome<T>>
where
    T: Send,
    F: Fn(&str) -> Result<T> + Sync,
{
    let workers = jobs.max(1).min(nodes.len().max(1));
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();

    let known: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    for node in nodes {
        let mut unique_deps = BTreeSet::new();
        for dep in &node.deps {
            if !known.contains(dep.as_str()) {
                bail!("DAG node `{}` depends on unknown node `{dep}`", node.id);
            }
            if unique_deps.insert(dep.as_str()) {
                dependents
                    .entry(dep.clone())
                    .or_default()
                    .push(node.id.clone());
            }
        }
        in_degree.insert(node.id.clone(), unique_deps.len());
    }

    let mut ready = VecDeque::new();
    for (id, deg) in &in_degree {
        if *deg == 0 {
            ready.push_back(id.clone());
        }
    }

    // Cycle check via Kahn's algorithm up-front before spawning any work.
    {
        let mut deg_check = in_degree.clone();
        let mut q = ready.clone();
        let mut visited = 0usize;
        while let Some(id) = q.pop_front() {
            visited += 1;
            if let Some(children) = dependents.get(&id) {
                for child in children {
                    let d = deg_check.get_mut(child).unwrap();
                    *d -= 1;
                    if *d == 0 {
                        q.push_back(child.clone());
                    }
                }
            }
        }
        if visited != nodes.len() {
            bail!("cycle detected in part dependency graph");
        }
    }

    struct State<T> {
        ready: VecDeque<String>,
        in_degree: BTreeMap<String, usize>,
        in_flight: usize,
        stop_dispatching: bool,
        completed: BTreeMap<String, T>,
        failed: Vec<(String, anyhow::Error)>,
    }

    let shared = Arc::new((
        Mutex::new(State {
            ready,
            in_degree,
            in_flight: 0,
            stop_dispatching: false,
            completed: BTreeMap::new(),
            failed: Vec::new(),
        }),
        Condvar::new(),
    ));

    let run_ref = &run;
    let dependents_ref = &dependents;

    thread::scope(|scope| {
        for _ in 0..workers {
            let shared = Arc::clone(&shared);
            scope.spawn(move || {
                loop {
                    let next_id = {
                        let (lock, cv) = &*shared;
                        let mut st = lock.lock().unwrap();
                        loop {
                            if !st.stop_dispatching
                                && let Some(id) = st.ready.pop_front()
                            {
                                st.in_flight += 1;
                                break Some(id);
                            }
                            if st.in_flight == 0 && (st.stop_dispatching || st.ready.is_empty()) {
                                break None;
                            }
                            st = cv.wait(st).unwrap();
                        }
                    };

                    let Some(id) = next_id else {
                        break;
                    };
                    let outcome = run_ref(&id);

                    let (lock, cv) = &*shared;
                    let mut st = lock.lock().unwrap();
                    st.in_flight -= 1;
                    match outcome {
                        Ok(val) => {
                            st.completed.insert(id.clone(), val);
                            if !st.stop_dispatching
                                && let Some(children) = dependents_ref.get(&id)
                            {
                                for child in children {
                                    let d = st.in_degree.get_mut(child).unwrap();
                                    *d -= 1;
                                    if *d == 0 {
                                        st.ready.push_back(child.clone());
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            st.stop_dispatching = true;
                            st.failed.push((id, err));
                        }
                    }
                    cv.notify_all();
                }
            });
        }
    });

    let st = Arc::try_unwrap(shared)
        .ok()
        .expect("worker threads joined")
        .0
        .into_inner()
        .unwrap();
    Ok(DagOutcome {
        completed: st.completed,
        failed: st.failed,
    })
}

/// Topologically sort DAG nodes (deterministic lexicographical tie-breaking).
pub fn topo_sort(nodes: &[DagNode]) -> Result<Vec<String>> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in nodes {
        let unique: BTreeSet<&str> = node.deps.iter().map(String::as_str).collect();
        for dep in &unique {
            dependents
                .entry((*dep).to_owned())
                .or_default()
                .push(node.id.clone());
        }
        in_degree.insert(node.id.clone(), unique.len());
    }
    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter(|&(_, &v)| v == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order = Vec::with_capacity(nodes.len());
    while let Some(id) = ready.pop_first() {
        order.push(id.clone());
        if let Some(children) = dependents.get(&id) {
            for child in children {
                let d = in_degree.get_mut(child).unwrap();
                *d -= 1;
                if *d == 0 {
                    ready.insert(child.clone());
                }
            }
        }
    }
    if order.len() != nodes.len() {
        bail!("cycle detected in part dependency graph");
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use anyhow::ensure;

    use super::*;
    use crate::build::args::BuildContext;
    use crate::build::lock::LockedImage;
    use crate::build::model::BuildPlatform;
    use crate::build::parse_recipe_str;

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "arsonist-key-test-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_lock() -> LockFile {
        let mut lock = LockFile::default();
        lock.images.insert(
            "ubuntu:24.04".into(),
            LockedImage {
                digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .into(),
                at: "2026-12-25T00:00:00Z".into(),
            },
        );
        lock.fetches.entry("tool".into()).or_default().insert(
            BuildPlatform::LinuxAmd64,
            LockedFetch::Url {
                url: "https://example.test/tool.tgz".into(),
                size: 123,
                sha256: "2222222222222222222222222222222222222222222222222222222222222222".into(),
                at: "2026-12-25T00:00:00Z".into(),
            },
        );
        lock
    }

    // [spec:ars:def:build.key/test]
    #[test]
    fn part_key_tracks_inputs_and_ignores_comments_and_platforms() -> Result<()> {
        struct Facts {
            comment_and_platforms_unchanged: bool,
            unlisted_arg_unchanged: bool,
            listed_arg_changed: bool,
            file_content_changed: bool,
            rebuild_timestamp_changed: bool,
            image_digest_changed: bool,
            dep_part_key_changed: bool,
            fetch_checksum_changed: bool,
            key_is_sha256_hex: bool,
        }

        fn produce() -> Facts {
            let td = TestDir::new("part-key");
            fs::write(td.path().join("hello.txt"), b"v1").unwrap();

            let recipe_a = r#"
args {
  VER "1.0"
  OTHER "x"
}
parts {
  cfg @files{
    args (VER)
    files {
      "/etc/hello" "hello.txt"
      "/etc/ver" @text{ content "{VER}" }
    }
  }
  tool @fetch{
    from "https://example.test/tool.tgz"
    files { "/usr/bin/tool" "tool" }
  }
  base @system{
    on @image"ubuntu:24.04"
    with (cfg)
    run "echo ok"
  }
}
images {
  app {
    platforms (linux/amd64)
    base base
    add (cfg tool)
  }
}
"#;
            let recipe_b = r#"
// added comment
args {
  VER "1.0"
  OTHER "y"
}
parts {
  // comment inside part
  cfg @files{
    platforms (linux/amd64 linux/arm64)
    args (VER)
    files {
      "/etc/hello" "hello.txt"
      "/etc/ver" @text{ content "{VER}" }
    }
  }
  tool @fetch{
    from "https://example.test/tool.tgz"
    files { "/usr/bin/tool" "tool" }
  }
  base @system{
    on @image"ubuntu:24.04"
    with (cfg)
    run "echo ok"
  }
}
images {
  app {
    platforms (linux/amd64)
    base base
    add (cfg tool)
  }
}
"#;
            let lock = make_lock();
            let ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
            let recipe_path = td.path().join("build.styx");
            let r_a = parse_recipe_str(&recipe_path, recipe_a).unwrap().recipe;
            let r_b = parse_recipe_str(&recipe_path, recipe_b).unwrap().recipe;
            let empty_ov = BTreeMap::new();
            let empty_parts = BTreeMap::new();
            let kctx = KeyContext {
                lock: &lock,
                part_keys: &empty_parts,
                builder_platform: "linux/amd64",
            };

            let cfg_a = r_a.resolve_part("cfg", &ctx, &empty_ov).unwrap();
            let cfg_b = r_b.resolve_part("cfg", &ctx, &empty_ov).unwrap();
            let (k_cfg_a, _) = compute_part_key(&cfg_a, &kctx).unwrap();
            let (k_cfg_b, _) = compute_part_key(&cfg_b, &kctx).unwrap();

            let mut ov_other = BTreeMap::new();
            ov_other.insert("OTHER".into(), "changed".into());
            let cfg_other = r_a.resolve_part("cfg", &ctx, &ov_other).unwrap();
            let (k_cfg_other, _) = compute_part_key(&cfg_other, &kctx).unwrap();

            let mut ov_ver = BTreeMap::new();
            ov_ver.insert("VER".into(), "2.0".into());
            let cfg_ver = r_a.resolve_part("cfg", &ctx, &ov_ver).unwrap();
            let (k_cfg_ver, _) = compute_part_key(&cfg_ver, &kctx).unwrap();

            fs::write(td.path().join("hello.txt"), b"v2").unwrap();
            let (k_cfg_file, _) = compute_part_key(&cfg_a, &kctx).unwrap();
            fs::write(td.path().join("hello.txt"), b"v1").unwrap();

            let mut lock_reb = lock.clone();
            lock_reb
                .rebuilds
                .insert("cfg".into(), "2026-12-25T12:00:00Z".into());
            let (k_cfg_reb, _) = compute_part_key(
                &cfg_a,
                &KeyContext {
                    lock: &lock_reb,
                    part_keys: &empty_parts,
                    builder_platform: "linux/amd64",
                },
            )
            .unwrap();

            let mut pkeys_1 = BTreeMap::new();
            pkeys_1.insert("cfg".into(), k_cfg_a.clone());
            let base_p = r_a.resolve_part("base", &ctx, &empty_ov).unwrap();
            let (k_base_1, _) = compute_part_key(
                &base_p,
                &KeyContext {
                    lock: &lock,
                    part_keys: &pkeys_1,
                    builder_platform: "linux/amd64",
                },
            )
            .unwrap();

            let mut lock_img = lock.clone();
            lock_img.images.get_mut("ubuntu:24.04").unwrap().digest =
                "sha256:9999999999999999999999999999999999999999999999999999999999999999".into();
            let (k_base_img, _) = compute_part_key(
                &base_p,
                &KeyContext {
                    lock: &lock_img,
                    part_keys: &pkeys_1,
                    builder_platform: "linux/amd64",
                },
            )
            .unwrap();

            let mut pkeys_2 = BTreeMap::new();
            pkeys_2.insert("cfg".into(), k_cfg_ver.clone());
            let (k_base_dep, _) = compute_part_key(
                &base_p,
                &KeyContext {
                    lock: &lock,
                    part_keys: &pkeys_2,
                    builder_platform: "linux/amd64",
                },
            )
            .unwrap();

            let tool_p = r_a.resolve_part("tool", &ctx, &empty_ov).unwrap();
            let (k_tool_1, _) = compute_part_key(&tool_p, &kctx).unwrap();
            let mut lock_fetch = lock.clone();
            lock_fetch.fetches.get_mut("tool").unwrap().insert(
                BuildPlatform::LinuxAmd64,
                LockedFetch::Url {
                    url: "https://example.test/tool.tgz".into(),
                    size: 123,
                    sha256: "3333333333333333333333333333333333333333333333333333333333333333"
                        .into(),
                    at: "2026-12-25T00:00:00Z".into(),
                },
            );
            let (k_tool_2, _) = compute_part_key(
                &tool_p,
                &KeyContext {
                    lock: &lock_fetch,
                    part_keys: &empty_parts,
                    builder_platform: "linux/amd64",
                },
            )
            .unwrap();

            Facts {
                comment_and_platforms_unchanged: k_cfg_a == k_cfg_b,
                unlisted_arg_unchanged: k_cfg_a == k_cfg_other,
                listed_arg_changed: k_cfg_a != k_cfg_ver,
                file_content_changed: k_cfg_a != k_cfg_file,
                rebuild_timestamp_changed: k_cfg_a != k_cfg_reb,
                image_digest_changed: k_base_1 != k_base_img,
                dep_part_key_changed: k_base_1 != k_base_dep,
                fetch_checksum_changed: k_tool_1 != k_tool_2,
                key_is_sha256_hex: k_cfg_a.len() == 64
                    && k_cfg_a.bytes().all(|b| b.is_ascii_hexdigit()),
            }
        }

        fn check(
            Facts {
                comment_and_platforms_unchanged,
                unlisted_arg_unchanged,
                listed_arg_changed,
                file_content_changed,
                rebuild_timestamp_changed,
                image_digest_changed,
                dep_part_key_changed,
                fetch_checksum_changed,
                key_is_sha256_hex,
            }: Facts,
        ) -> Result<()> {
            ensure!(comment_and_platforms_unchanged);
            ensure!(unlisted_arg_unchanged);
            ensure!(listed_arg_changed);
            ensure!(file_content_changed);
            ensure!(rebuild_timestamp_changed);
            ensure!(image_digest_changed);
            ensure!(dep_part_key_changed);
            ensure!(fetch_checksum_changed);
            ensure!(key_is_sha256_hex);
            Ok(())
        }

        check(produce())
    }

    // [spec:ars:req:build.explain/test]
    #[test]
    fn diff_inputs_explains_every_category_of_change() -> Result<()> {
        struct Facts {
            no_prev_reason: Vec<ChangeReason>,
            field_reason: Vec<ChangeReason>,
            arg_reason: Vec<ChangeReason>,
            file_reason: Vec<ChangeReason>,
            image_reason: Vec<ChangeReason>,
            download_reason: Vec<ChangeReason>,
            part_reason: Vec<ChangeReason>,
            rebuild_reason: Vec<ChangeReason>,
        }

        fn produce() -> Facts {
            let base = KeyInputs {
                format_version: KEY_FORMAT_VERSION,
                kind: "system".into(),
                execution_platform: Some("linux/amd64".into()),
                fields: BTreeMap::from([("run".into(), "script:echo 1".into())]),
                args: BTreeMap::from([("VER".into(), "1".into())]),
                images: BTreeMap::from([("ubuntu:24.04".into(), "sha256:aaa".into())]),
                parts: BTreeMap::from([("cfg".into(), "k1".into())]),
                fetch: Some(FetchFingerprint::Url {
                    url: "https://example.test/a.tgz".into(),
                    size: 10,
                    sha256: "aaa".into(),
                }),
                root_files: BTreeMap::from([(
                    "source:src/app.rs".into(),
                    RootFileFingerprint {
                        kind: "file".into(),
                        mode: 0o644,
                        content: "sha256:111".into(),
                    },
                )]),
                rebuild_at: None,
            };

            let mut f_field = base.clone();
            f_field.fields.insert("run".into(), "script:echo 2".into());

            let mut f_arg = base.clone();
            f_arg.args.insert("VER".into(), "2".into());

            let mut f_file = base.clone();
            f_file
                .root_files
                .get_mut("source:src/app.rs")
                .unwrap()
                .content = "sha256:222".into();

            let mut f_img = base.clone();
            f_img
                .images
                .insert("ubuntu:24.04".into(), "sha256:bbb".into());

            let mut f_dl = base.clone();
            f_dl.fetch = Some(FetchFingerprint::Url {
                url: "https://example.test/a.tgz".into(),
                size: 10,
                sha256: "bbb".into(),
            });

            let mut f_part = base.clone();
            f_part.parts.insert("cfg".into(), "k2".into());

            let mut f_reb = base.clone();
            f_reb.rebuild_at = Some("2026-12-25T10:00:00Z".into());

            Facts {
                no_prev_reason: diff_inputs(None, &base),
                field_reason: diff_inputs(Some(&base), &f_field),
                arg_reason: diff_inputs(Some(&base), &f_arg),
                file_reason: diff_inputs(Some(&base), &f_file),
                image_reason: diff_inputs(Some(&base), &f_img),
                download_reason: diff_inputs(Some(&base), &f_dl),
                part_reason: diff_inputs(Some(&base), &f_part),
                rebuild_reason: diff_inputs(Some(&base), &f_reb),
            }
        }

        fn check(
            Facts {
                no_prev_reason,
                field_reason,
                arg_reason,
                file_reason,
                image_reason,
                download_reason,
                part_reason,
                rebuild_reason,
            }: Facts,
        ) -> Result<()> {
            ensure!(no_prev_reason == vec![ChangeReason::NoPreviousRecord]);
            ensure!(field_reason == vec![ChangeReason::Field { name: "run".into() }]);
            ensure!(arg_reason == vec![ChangeReason::Arg { name: "VER".into() }]);
            ensure!(
                file_reason
                    == vec![ChangeReason::File {
                        path: "src/app.rs".into(),
                        detail: "changed".into()
                    }]
            );
            ensure!(
                image_reason
                    == vec![ChangeReason::Image {
                        reference: "ubuntu:24.04".into()
                    }]
            );
            ensure!(matches!(
                download_reason.as_slice(),
                [ChangeReason::Download { detail }] if detail.contains("checksum")
            ));
            ensure!(part_reason == vec![ChangeReason::Part { name: "cfg".into() }]);
            ensure!(matches!(
                rebuild_reason.as_slice(),
                [ChangeReason::Rebuild { timestamp }] if timestamp == "2026-12-25T10:00:00Z"
            ));
            Ok(())
        }

        check(produce())
    }

    // [spec:ars:req:build.parallel/test]
    #[test]
    fn parallel_dag_runs_independent_parts_concurrently() -> Result<()> {
        struct Facts {
            ran_concurrently: bool,
            peak_respected_jobs: bool,
            dep_ran_after_parents: bool,
            default_jobs_scales_with_cpu_and_mem: bool,
        }

        fn produce() -> Facts {
            // `a` and `b` are independent and meet at a 2-thread barrier; if they
            // did not run concurrently, this test would deadlock. `c` depends on
            // both `a` and `b`.
            let nodes = vec![
                DagNode {
                    id: "a".into(),
                    deps: vec![],
                },
                DagNode {
                    id: "b".into(),
                    deps: vec![],
                },
                DagNode {
                    id: "c".into(),
                    deps: vec!["a".into(), "b".into()],
                },
            ];
            let barrier = Barrier::new(2);
            let active = AtomicUsize::new(0);
            let peak = AtomicUsize::new(0);
            let finished = Mutex::new(Vec::<String>::new());

            let outcome = execute_dag(&nodes, 2, |id| {
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                if id == "a" || id == "b" {
                    barrier.wait();
                }
                finished.lock().unwrap().push(id.to_owned());
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(id.to_owned())
            })
            .unwrap();

            let order = finished.into_inner().unwrap();
            let peak_val = peak.load(Ordering::SeqCst);

            let mem_bounded = default_jobs_for(16, Some(4096)) == 2
                && default_jobs_for(2, Some(65536)) == 2
                && default_jobs_for(8, Some(1024)) == 1;

            Facts {
                ran_concurrently: outcome.failed.is_empty() && peak_val == 2,
                peak_respected_jobs: peak_val <= 2,
                dep_ran_after_parents: order.last().map(String::as_str) == Some("c")
                    && order.len() == 3,
                default_jobs_scales_with_cpu_and_mem: mem_bounded,
            }
        }

        fn check(
            Facts {
                ran_concurrently,
                peak_respected_jobs,
                dep_ran_after_parents,
                default_jobs_scales_with_cpu_and_mem,
            }: Facts,
        ) -> Result<()> {
            ensure!(ran_concurrently);
            ensure!(peak_respected_jobs);
            ensure!(dep_ran_after_parents);
            ensure!(default_jobs_scales_with_cpu_and_mem);
            Ok(())
        }

        check(produce())
    }
}
