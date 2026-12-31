//! Recipe args, BuildKit built-ins, `{NAME}` placeholder expansion, and
//! per-platform resolution ([spec:ars:req:build.args],
//! [spec:ars:syn:build.placeholders], [spec:ars:sem:build.per-platform]).

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use anyhow::{Result, bail};
use arsonist_oci::registry::Reference;

use super::model::{
    ArgDefault, BuildPlatform, Command, Compression, Diagnostic, FetchPart, FetchSource,
    FileSource, FilesPart, GitSource, GithubSource, Image, ImageBase, ImageHealthcheck, Network,
    On, Part, PartKind, PerPlatform, Recipe, RunPart, RunsOn, Secret, SourceFiles, SourceLoc,
    Spanned, StepCommon, SystemPart,
};

/// Built-in BuildKit platform args available to any part or image that lists
/// them.
// [spec:ars:req:build.args]
pub const BUILTIN_ARGS: &[&str] = &["TARGETPLATFORM", "TARGETARCH", "BUILDPLATFORM", "BUILDARCH"];

pub fn is_builtin_arg(name: &str) -> bool {
    BUILTIN_ARGS.contains(&name)
}

/// Platform values for resolving a single build target.
// [spec:ars:req:build.args]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildContext {
    pub target: BuildPlatform,
    pub builder_os: String,
    pub builder_arch: String,
}

impl BuildContext {
    pub fn for_host(target: BuildPlatform) -> Self {
        let builder_os = match std::env::consts::OS {
            "macos" => "darwin",
            other => other,
        };
        let builder_arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        };
        Self {
            target,
            builder_os: builder_os.to_owned(),
            builder_arch: builder_arch.to_owned(),
        }
    }

    pub fn with_builder(target: BuildPlatform, builder_os: &str, builder_arch: &str) -> Self {
        Self {
            target,
            builder_os: builder_os.to_owned(),
            builder_arch: builder_arch.to_owned(),
        }
    }

    pub fn builtin_value(&self, name: &str) -> Option<String> {
        match name {
            "TARGETPLATFORM" => Some(self.target.as_str().to_owned()),
            "TARGETARCH" => Some(self.target.arch().to_owned()),
            "BUILDPLATFORM" => Some(format!("{}/{}", self.builder_os, self.builder_arch)),
            "BUILDARCH" => Some(self.builder_arch.clone()),
            _ => None,
        }
    }
}

/// Parse one `--arg NAME=VALUE` CLI option.
// [spec:ars:req:build.args]
pub fn parse_arg_override(raw: &str) -> Result<(String, String)> {
    let Some((name, value)) = raw.split_once('=') else {
        bail!("--arg {raw:?}: expected NAME=VALUE");
    };
    if !is_valid_arg_name(name) {
        bail!("--arg {raw:?}: {name:?} is not a valid arg name");
    }
    Ok((name.to_owned(), value.to_owned()))
}

pub fn is_valid_arg_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Validate `{NAME}` placeholders and `{{`/`}}` escapes in a template string.
// [spec:ars:syn:build.placeholders]
pub fn validate_placeholders(
    text: &str,
    loc: &SourceLoc,
    listed_args: &HashSet<&str>,
    allow_base_env: bool,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if bytes.get(i + 1) == Some(&b'{') {
                    i += 2;
                    continue;
                }
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'}' && bytes[end] != b'{' {
                    end += 1;
                }
                if end >= bytes.len() || bytes[end] != b'}' {
                    diagnostics.push(Diagnostic::new(
                        loc.clone(),
                        format!("unclosed `{{` in {text:?}; use `{{{{` for a literal brace"),
                    ));
                    return;
                }
                let name = &text[start..end];
                if !is_valid_arg_name(name) {
                    diagnostics.push(Diagnostic::new(
                        loc.clone(),
                        format!("invalid placeholder `{{{name}}}` in {text:?}"),
                    ));
                } else if !listed_args.contains(name) && !allow_base_env {
                    diagnostics.push(Diagnostic::new(
                        loc.clone(),
                        format!("placeholder `{{{name}}}` is not listed in `args`"),
                    ));
                }
                i = end + 1;
            }
            b'}' => {
                if bytes.get(i + 1) == Some(&b'}') {
                    i += 2;
                } else {
                    diagnostics.push(Diagnostic::new(
                        loc.clone(),
                        format!("unmatched `}}` in {text:?}; use `}}}}` for a literal brace"),
                    ));
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
}

/// Expand `{NAME}` placeholders and `{{`/`}}` escapes using only the listed
/// arg values.
// [spec:ars:syn:build.placeholders]
pub fn expand_placeholders(
    text: &str,
    args: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    expand_with_lookup(text, |name| {
        args.get(name)
            .cloned()
            .ok_or_else(|| format!("placeholder `{{{name}}}` is not listed in `args`"))
    })
}

/// Expand an image's `env` value: listed args take precedence, and any other
/// `{NAME}` reads from the base image's environment (or empty string if absent).
// [spec:ars:syn:build.placeholders]
pub fn expand_image_env(
    text: &str,
    listed_args: &BTreeMap<String, String>,
    base_env: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    expand_with_lookup(text, |name| {
        if let Some(v) = listed_args.get(name) {
            Ok(v.clone())
        } else {
            Ok(base_env.get(name).cloned().unwrap_or_default())
        }
    })
}

fn expand_with_lookup<F>(text: &str, lookup: F) -> std::result::Result<String, String>
where
    F: Fn(&str) -> std::result::Result<String, String>,
{
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '{' => {
                if let Some(&(_, '{')) = chars.peek() {
                    chars.next();
                    out.push('{');
                    continue;
                }
                let start = idx + 1;
                let mut end = None;
                for (j, c) in chars.by_ref() {
                    if c == '}' {
                        end = Some(j);
                        break;
                    }
                    if c == '{' {
                        return Err(format!("unclosed `{{` in {text:?}"));
                    }
                }
                let Some(end) = end else {
                    return Err(format!("unclosed `{{` in {text:?}"));
                };
                let name = &text[start..end];
                if !is_valid_arg_name(name) {
                    return Err(format!("invalid placeholder `{{{name}}}` in {text:?}"));
                }
                out.push_str(&lookup(name)?);
            }
            '}' => {
                if let Some(&(_, '}')) = chars.peek() {
                    chars.next();
                    out.push('}');
                } else {
                    return Err(format!("unmatched `}}` in {text:?}"));
                }
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Resolve ONLY the args in `listed` for a single part or image.
///
/// Unlisted recipe args are intentionally ignored so changing them cannot alter
/// the resolved values or rebuild keys of this part/image.
// [spec:ars:req:build.args]
pub fn resolve_listed_args(
    recipe: &Recipe,
    listed: &[Spanned<String>],
    ctx: &BuildContext,
    overrides: &BTreeMap<String, String>,
) -> std::result::Result<BTreeMap<String, String>, Vec<Diagnostic>> {
    let mut resolved = BTreeMap::new();
    let mut errs = Vec::new();
    for item in listed {
        let name = &item.value;
        if let Some(builtin) = ctx.builtin_value(name) {
            resolved.insert(name.clone(), builtin);
            continue;
        }
        if let Some(ov) = overrides.get(name) {
            resolved.insert(name.clone(), ov.clone());
            continue;
        }
        match recipe.args.get(name) {
            Some(Spanned {
                value: ArgDefault::Default(val),
                ..
            }) => {
                resolved.insert(name.clone(), val.clone());
            }
            Some(Spanned {
                value: ArgDefault::Required,
                ..
            }) => {
                errs.push(Diagnostic::new(
                    item.loc.clone(),
                    format!("required arg `{name}` has no value; pass `--arg {name}=VALUE`"),
                ));
            }
            None => {
                errs.push(Diagnostic::new(
                    item.loc.clone(),
                    format!("unknown arg `{name}`"),
                ));
            }
        }
    }
    if errs.is_empty() {
        Ok(resolved)
    } else {
        Err(errs)
    }
}

/// A part resolved for one target platform with its listed args substituted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPart {
    pub name: String,
    pub platform: BuildPlatform,
    pub root: PathBuf,
    pub args: BTreeMap<String, String>,
    pub kind: ResolvedPartKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedPartKind {
    Files {
        files: Vec<(String, ResolvedFileSource)>,
        replaces: Vec<String>,
    },
    Fetch {
        from: ResolvedFetchSource,
        files: Vec<(String, ResolvedFileSource)>,
        unpack: bool,
        strip: u32,
        sha256: Option<String>,
        token: Option<String>,
        replaces: Vec<String>,
    },
    Run {
        step: ResolvedStep,
        run: ResolvedCommand,
        replaces: Vec<String>,
    },
    System {
        step: ResolvedStep,
        run: Option<ResolvedCommand>,
        files: Option<Vec<(String, ResolvedFileSource)>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedFetchSource {
    Url(String),
    Github {
        repo: String,
        release: String,
        asset: String,
    },
    Git {
        url: String,
        git_ref: String,
        submodules: bool,
    },
    Image(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedOn {
    Part(String),
    Image(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedCommand {
    Script(String),
    Exec(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedNetwork {
    None,
    Egress,
    Allow(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedSourceFiles {
    Globs(Vec<String>),
    Paths {
        include: Vec<String>,
        exclude: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedFileSource {
    Path(String),
    Paths(Vec<String>),
    File {
        from: Vec<String>,
        mode: Option<String>,
        owner: Option<String>,
    },
    Text {
        content: String,
        mode: Option<String>,
        owner: Option<String>,
    },
    Dir {
        mode: Option<String>,
        owner: Option<String>,
    },
    Link(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedStep {
    pub on: ResolvedOn,
    pub shell: Option<Vec<String>>,
    pub env: Vec<(String, String)>,
    pub with: Vec<String>,
    pub source: Option<ResolvedSourceFiles>,
    pub cache: Vec<(String, String)>,
    pub secrets: Vec<Secret>,
    pub ssh: bool,
    pub network: Option<ResolvedNetwork>,
    pub user: Option<String>,
    pub workdir: Option<String>,
    pub runs_on: Option<RunsOn>,
    pub vcpus: Option<u32>,
    pub memory: Option<String>,
    pub scratch: Option<String>,
    pub timeout: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedImageBase {
    None,
    Part(String),
    Image(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedImageHealthcheck {
    None,
    Check {
        run: ResolvedCommand,
        interval: Option<String>,
        timeout: Option<String>,
        start_period: Option<String>,
        start_interval: Option<String>,
        retries: Option<u32>,
    },
}

/// An image resolved for one target platform, with platform-incompatible `add`
/// parts omitted and listed args expanded.
// [spec:ars:sem:build.per-platform]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedImage {
    pub name: String,
    pub platform: BuildPlatform,
    pub tags: Vec<String>,
    pub args: BTreeMap<String, String>,
    pub base: ResolvedImageBase,
    /// Parts from `add` that apply to `platform` (in recipe order).
    pub add: Vec<String>,
    /// Raw `env` templates; use [`expand_image_env`] once the base image's
    /// environment is known.
    pub env_templates: Vec<(String, String)>,
    pub user: Option<String>,
    pub workdir: Option<String>,
    pub entrypoint: Option<Vec<String>>,
    pub command: Option<Vec<String>>,
    pub expose: Vec<String>,
    pub volumes: Vec<String>,
    pub labels: Vec<(String, String)>,
    pub annotations: Vec<(String, String)>,
    pub healthcheck: Option<ResolvedImageHealthcheck>,
    pub stop_signal: Option<String>,
    pub shell: Option<Vec<String>>,
    pub check: Option<ResolvedCommand>,
    pub compression: Compression,
}

fn expand_spanned(
    s: &Spanned<String>,
    args: &BTreeMap<String, String>,
    errs: &mut Vec<Diagnostic>,
) -> String {
    match expand_placeholders(&s.value, args) {
        Ok(v) => v,
        Err(msg) => {
            errs.push(Diagnostic::new(s.loc.clone(), msg));
            String::new()
        }
    }
}

fn resolve_files_map(
    files: &[(Spanned<String>, Spanned<FileSource>)],
    args: &BTreeMap<String, String>,
    errs: &mut Vec<Diagnostic>,
) -> Vec<(String, ResolvedFileSource)> {
    files
        .iter()
        .map(|(dst, src)| {
            let dst_val = expand_spanned(dst, args, errs);
            if !dst_val.starts_with('/') {
                errs.push(Diagnostic::new(
                    dst.loc.clone(),
                    format!("destination path {dst_val:?} must start with `/`"),
                ));
            }
            let src_val = match &src.value {
                FileSource::Path(p) => ResolvedFileSource::Path(expand_spanned(
                    &Spanned::new(p.clone(), src.loc.clone()),
                    args,
                    errs,
                )),
                FileSource::Paths(ps) => ResolvedFileSource::Paths(
                    ps.iter().map(|p| expand_spanned(p, args, errs)).collect(),
                ),
                FileSource::File { from, mode, owner } => ResolvedFileSource::File {
                    from: from.iter().map(|p| expand_spanned(p, args, errs)).collect(),
                    mode: mode.as_ref().map(|m| m.value.clone()),
                    owner: owner.as_ref().map(|o| o.value.clone()),
                },
                FileSource::Text {
                    content,
                    mode,
                    owner,
                } => ResolvedFileSource::Text {
                    content: expand_spanned(content, args, errs),
                    mode: mode.as_ref().map(|m| m.value.clone()),
                    owner: owner.as_ref().map(|o| o.value.clone()),
                },
                FileSource::Dir { mode, owner } => ResolvedFileSource::Dir {
                    mode: mode.as_ref().map(|m| m.value.clone()),
                    owner: owner.as_ref().map(|o| o.value.clone()),
                },
                FileSource::Link(target) => ResolvedFileSource::Link(expand_spanned(
                    &Spanned::new(target.clone(), src.loc.clone()),
                    args,
                    errs,
                )),
            };
            (dst_val, src_val)
        })
        .collect()
}

fn resolve_command(
    cmd: &Spanned<Command>,
    args: &BTreeMap<String, String>,
    errs: &mut Vec<Diagnostic>,
) -> ResolvedCommand {
    match &cmd.value {
        // [spec:ars:syn:build.placeholders]
        // A `run` script is never changed: it gets its args as environment variables.
        Command::Script(s) => ResolvedCommand::Script(s.clone()),
        Command::Exec(argv) => {
            ResolvedCommand::Exec(argv.iter().map(|a| expand_spanned(a, args, errs)).collect())
        }
    }
}

// [spec:ars:sem:build.per-platform]
fn resolve_on(
    on: &Spanned<On>,
    platform: BuildPlatform,
    args: &BTreeMap<String, String>,
    errs: &mut Vec<Diagnostic>,
) -> ResolvedOn {
    match &on.value {
        On::Part(name) => ResolvedOn::Part(name.clone()),
        On::Image(raw) => {
            let expanded = expand_spanned(&Spanned::new(raw.clone(), on.loc.clone()), args, errs);
            if let Err(e) = Reference::parse(&expanded) {
                errs.push(Diagnostic::new(
                    on.loc.clone(),
                    format!("invalid image reference {expanded:?}: {e}"),
                ));
            }
            ResolvedOn::Image(expanded)
        }
        On::PerPlatform(map) => match map.get(&platform) {
            Some(branch) => resolve_on(branch, platform, args, errs),
            None => {
                errs.push(Diagnostic::new(
                    on.loc.clone(),
                    format!("`@per-platform` has no entry for platform `{platform}`"),
                ));
                ResolvedOn::Part(String::new())
            }
        },
    }
}

// [spec:ars:sem:build.per-platform]
fn resolve_fetch_source(
    src: &Spanned<FetchSource>,
    platform: BuildPlatform,
    args: &BTreeMap<String, String>,
    errs: &mut Vec<Diagnostic>,
) -> ResolvedFetchSource {
    match &src.value {
        FetchSource::Url(raw) => ResolvedFetchSource::Url(expand_spanned(
            &Spanned::new(raw.clone(), src.loc.clone()),
            args,
            errs,
        )),
        FetchSource::Github(GithubSource {
            repo,
            release,
            asset,
        }) => {
            let repo_val = expand_spanned(repo, args, errs);
            if !is_valid_github_repo(&repo_val) {
                errs.push(Diagnostic::new(
                    repo.loc.clone(),
                    format!("invalid GitHub repo {repo_val:?}; expected `owner/name`"),
                ));
            }
            let release_val = expand_spanned(release, args, errs);
            let asset_val = match &asset.value {
                PerPlatform::Single(s) => {
                    expand_spanned(&Spanned::new(s.clone(), asset.loc.clone()), args, errs)
                }
                PerPlatform::Map(m) => match m.get(&platform) {
                    Some(entry) => expand_spanned(entry, args, errs),
                    None => {
                        errs.push(Diagnostic::new(
                            asset.loc.clone(),
                            format!("`@per-platform` has no entry for platform `{platform}`"),
                        ));
                        String::new()
                    }
                },
            };
            ResolvedFetchSource::Github {
                repo: repo_val,
                release: release_val,
                asset: asset_val,
            }
        }
        FetchSource::Git(GitSource {
            url,
            git_ref,
            submodules,
        }) => ResolvedFetchSource::Git {
            url: expand_spanned(url, args, errs),
            git_ref: expand_spanned(git_ref, args, errs),
            submodules: *submodules,
        },
        FetchSource::Image(raw) => {
            let expanded = expand_spanned(&Spanned::new(raw.clone(), src.loc.clone()), args, errs);
            if let Err(e) = Reference::parse(&expanded) {
                errs.push(Diagnostic::new(
                    src.loc.clone(),
                    format!("invalid image reference {expanded:?}: {e}"),
                ));
            }
            ResolvedFetchSource::Image(expanded)
        }
        FetchSource::PerPlatform(map) => match map.get(&platform) {
            Some(branch) => resolve_fetch_source(branch, platform, args, errs),
            None => {
                errs.push(Diagnostic::new(
                    src.loc.clone(),
                    format!("`@per-platform` has no entry for platform `{platform}`"),
                ));
                ResolvedFetchSource::Url(String::new())
            }
        },
    }
}

pub fn is_valid_github_repo(s: &str) -> bool {
    let Some((owner, name)) = s.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && !s.chars().any(char::is_whitespace)
}

fn resolve_step(
    step: &StepCommon,
    platform: BuildPlatform,
    args: &BTreeMap<String, String>,
    errs: &mut Vec<Diagnostic>,
) -> ResolvedStep {
    let on = resolve_on(&step.on, platform, args, errs);
    let shell = step
        .shell
        .as_ref()
        .map(|list| list.iter().map(|s| expand_spanned(s, args, errs)).collect());
    let env = step
        .env
        .iter()
        .map(|(k, v)| (k.value.clone(), expand_spanned(v, args, errs)))
        .collect();
    let with = step.with.iter().map(|p| p.value.clone()).collect();
    let source = step.source.as_ref().map(|s| match &s.value {
        SourceFiles::Globs(globs) => ResolvedSourceFiles::Globs(
            globs
                .iter()
                .map(|g| expand_spanned(g, args, errs))
                .collect(),
        ),
        SourceFiles::Paths { include, exclude } => ResolvedSourceFiles::Paths {
            include: include
                .iter()
                .map(|g| expand_spanned(g, args, errs))
                .collect(),
            exclude: exclude
                .iter()
                .map(|g| expand_spanned(g, args, errs))
                .collect(),
        },
    });
    let cache = step
        .cache
        .iter()
        .map(|(path, name)| (expand_spanned(path, args, errs), name.value.clone()))
        .collect();
    let secrets = step.secrets.iter().map(|s| s.value.clone()).collect();
    let network = step.network.as_ref().map(|n| match &n.value {
        Network::None => ResolvedNetwork::None,
        Network::Egress => ResolvedNetwork::Egress,
        Network::Allow(hosts) => ResolvedNetwork::Allow(
            hosts
                .iter()
                .map(|h| expand_spanned(h, args, errs))
                .collect(),
        ),
    });
    let user = step.user.as_ref().map(|u| expand_spanned(u, args, errs));
    let workdir = step.workdir.as_ref().map(|w| expand_spanned(w, args, errs));
    ResolvedStep {
        on,
        shell,
        env,
        with,
        source,
        cache,
        secrets,
        ssh: step.ssh,
        network,
        user,
        workdir,
        runs_on: step.runs_on.as_ref().map(|r| r.value),
        vcpus: step.vcpus.as_ref().map(|v| v.value),
        memory: step.memory.as_ref().map(|m| m.value.clone()),
        scratch: step.scratch.as_ref().map(|s| s.value.clone()),
        timeout: step.timeout.as_ref().map(|t| t.value),
    }
}

impl Recipe {
    /// Resolve one part for a single platform and set of `--arg` overrides.
    // [spec:ars:req:build.args]
    // [spec:ars:sem:build.per-platform]
    pub fn resolve_part(
        &self,
        part_name: &str,
        ctx: &BuildContext,
        overrides: &BTreeMap<String, String>,
    ) -> std::result::Result<ResolvedPart, Vec<Diagnostic>> {
        let Some(spanned) = self.parts.get(part_name) else {
            return Err(vec![Diagnostic::new(
                SourceLoc::new(self.path.clone(), 1, 1),
                format!("unknown part `{part_name}`"),
            )]);
        };
        let part: &Part = &spanned.value;
        if !part.allows_platform(ctx.target) {
            return Err(vec![Diagnostic::new(
                spanned.loc.clone(),
                format!(
                    "part `{part_name}` does not support platform `{}`",
                    ctx.target
                ),
            )]);
        }
        let args = resolve_listed_args(self, &part.args, ctx, overrides)?;
        let mut errs = Vec::new();
        let kind = match &part.kind {
            PartKind::Files(FilesPart { files, replaces }) => ResolvedPartKind::Files {
                files: resolve_files_map(files, &args, &mut errs),
                replaces: replaces
                    .iter()
                    .map(|r| expand_spanned(r, &args, &mut errs))
                    .collect(),
            },
            PartKind::Fetch(FetchPart {
                from,
                files,
                unpack,
                strip,
                sha256,
                token,
                replaces,
            }) => {
                let sha = sha256.as_ref().and_then(|sp| match &sp.value {
                    PerPlatform::Single(h) => Some(h.clone()),
                    PerPlatform::Map(m) => match m.get(&ctx.target) {
                        Some(entry) => Some(entry.value.clone()),
                        None => {
                            errs.push(Diagnostic::new(
                                sp.loc.clone(),
                                format!(
                                    "`@per-platform` has no entry for platform `{}`",
                                    ctx.target
                                ),
                            ));
                            None
                        }
                    },
                });
                ResolvedPartKind::Fetch {
                    from: resolve_fetch_source(from, ctx.target, &args, &mut errs),
                    files: resolve_files_map(files, &args, &mut errs),
                    unpack: *unpack,
                    strip: *strip,
                    sha256: sha,
                    token: token.as_ref().map(|t| t.value.clone()),
                    replaces: replaces
                        .iter()
                        .map(|r| expand_spanned(r, &args, &mut errs))
                        .collect(),
                }
            }
            PartKind::Run(RunPart {
                step,
                run,
                replaces,
            }) => ResolvedPartKind::Run {
                step: resolve_step(step, ctx.target, &args, &mut errs),
                run: resolve_command(run, &args, &mut errs),
                replaces: replaces
                    .iter()
                    .map(|r| expand_spanned(r, &args, &mut errs))
                    .collect(),
            },
            PartKind::System(SystemPart { step, run, files }) => ResolvedPartKind::System {
                step: resolve_step(step, ctx.target, &args, &mut errs),
                run: run.as_ref().map(|c| resolve_command(c, &args, &mut errs)),
                files: files
                    .as_ref()
                    .map(|f| resolve_files_map(f, &args, &mut errs)),
            },
        };
        if !errs.is_empty() {
            return Err(errs);
        }
        Ok(ResolvedPart {
            name: part_name.to_owned(),
            platform: ctx.target,
            root: part.root.clone(),
            args,
            kind,
        })
    }

    /// Resolve one image for a single platform and set of `--arg` overrides.
    // [spec:ars:req:build.args]
    // [spec:ars:sem:build.per-platform]
    pub fn resolve_image(
        &self,
        image_name: &str,
        ctx: &BuildContext,
        overrides: &BTreeMap<String, String>,
    ) -> std::result::Result<ResolvedImage, Vec<Diagnostic>> {
        let Some(spanned) = self.images.get(image_name) else {
            return Err(vec![Diagnostic::new(
                SourceLoc::new(self.path.clone(), 1, 1),
                format!("unknown image `{image_name}`"),
            )]);
        };
        let image: &Image = &spanned.value;
        if !image.platforms.iter().any(|p| p.value == ctx.target) {
            return Err(vec![Diagnostic::new(
                spanned.loc.clone(),
                format!(
                    "image `{image_name}` does not build for platform `{}`",
                    ctx.target
                ),
            )]);
        }
        let args = resolve_listed_args(self, &image.args, ctx, overrides)?;
        let mut errs = Vec::new();
        let tags = image
            .name
            .iter()
            .map(|n| {
                let expanded = expand_spanned(n, &args, &mut errs);
                if let Err(e) = Reference::parse(&expanded) {
                    errs.push(Diagnostic::new(
                        n.loc.clone(),
                        format!("invalid image name {expanded:?}: {e}"),
                    ));
                }
                expanded
            })
            .collect();
        let base = match &image.base.value {
            ImageBase::None => ResolvedImageBase::None,
            ImageBase::Part(p) => ResolvedImageBase::Part(p.clone()),
            ImageBase::Image(raw) => {
                let expanded = expand_spanned(
                    &Spanned::new(raw.clone(), image.base.loc.clone()),
                    &args,
                    &mut errs,
                );
                if let Err(e) = Reference::parse(&expanded) {
                    errs.push(Diagnostic::new(
                        image.base.loc.clone(),
                        format!("invalid image reference {expanded:?}: {e}"),
                    ));
                }
                ResolvedImageBase::Image(expanded)
            }
            ImageBase::PerPlatform(map) => match map.get(&ctx.target) {
                Some(branch) => match resolve_on(branch, ctx.target, &args, &mut errs) {
                    ResolvedOn::Part(p) => ResolvedImageBase::Part(p),
                    ResolvedOn::Image(i) => ResolvedImageBase::Image(i),
                },
                None => {
                    errs.push(Diagnostic::new(
                        image.base.loc.clone(),
                        format!("`@per-platform` has no entry for platform `{}`", ctx.target),
                    ));
                    ResolvedImageBase::None
                }
            },
        };
        // Parts whose `platforms` excludes `ctx.target` are omitted for this
        // platform ([spec:ars:sem:build.per-platform]).
        let mut add = Vec::new();
        for part_ref in &image.add {
            if let Some(part) = self.parts.get(&part_ref.value)
                && part.value.allows_platform(ctx.target)
            {
                add.push(part_ref.value.clone());
            }
        }
        let env_templates = image
            .env
            .iter()
            .map(|(k, v)| (k.value.clone(), v.value.clone()))
            .collect();
        let user = image
            .user
            .as_ref()
            .map(|u| expand_spanned(u, &args, &mut errs));
        let workdir = image
            .workdir
            .as_ref()
            .map(|w| expand_spanned(w, &args, &mut errs));
        let entrypoint = image.entrypoint.as_ref().map(|list| {
            list.iter()
                .map(|s| expand_spanned(s, &args, &mut errs))
                .collect()
        });
        let command = image.command.as_ref().map(|list| {
            list.iter()
                .map(|s| expand_spanned(s, &args, &mut errs))
                .collect()
        });
        let expose = image
            .expose
            .iter()
            .map(|e| {
                let val = expand_spanned(e, &args, &mut errs);
                if !super::parse::is_valid_expose(&val) {
                    errs.push(Diagnostic::new(
                        e.loc.clone(),
                        format!("invalid expose port specification {val:?}"),
                    ));
                }
                val
            })
            .collect();
        let volumes = image
            .volumes
            .iter()
            .map(|v| expand_spanned(v, &args, &mut errs))
            .collect();
        let labels = image
            .labels
            .iter()
            .map(|(k, v)| (k.value.clone(), expand_spanned(v, &args, &mut errs)))
            .collect();
        let annotations = image
            .annotations
            .iter()
            .map(|(k, v)| (k.value.clone(), expand_spanned(v, &args, &mut errs)))
            .collect();
        let healthcheck = image.healthcheck.as_ref().map(|hc| match &hc.value {
            ImageHealthcheck::None => ResolvedImageHealthcheck::None,
            ImageHealthcheck::Check(hc) => ResolvedImageHealthcheck::Check {
                run: resolve_command(&hc.run, &args, &mut errs),
                interval: hc.interval.as_ref().map(|s| s.value.clone()),
                timeout: hc.timeout.as_ref().map(|s| s.value.clone()),
                start_period: hc.start_period.as_ref().map(|s| s.value.clone()),
                start_interval: hc.start_interval.as_ref().map(|s| s.value.clone()),
                retries: hc.retries.as_ref().map(|r| r.value),
            },
        });
        let stop_signal = image
            .stop_signal
            .as_ref()
            .map(|s| expand_spanned(s, &args, &mut errs));
        let shell = image.shell.as_ref().map(|list| {
            list.iter()
                .map(|s| expand_spanned(s, &args, &mut errs))
                .collect()
        });
        let check = image
            .check
            .as_ref()
            .map(|c| resolve_command(c, &args, &mut errs));

        if !errs.is_empty() {
            return Err(errs);
        }
        Ok(ResolvedImage {
            name: image_name.to_owned(),
            platform: ctx.target,
            tags,
            args,
            base,
            add,
            env_templates,
            user,
            workdir,
            entrypoint,
            command,
            expose,
            volumes,
            labels,
            annotations,
            healthcheck,
            stop_signal,
            shell,
            check,
            compression: image.compression,
        })
    }
}
