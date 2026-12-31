//! Converting Linux Dockerfiles into Styx recipes and comparing built images
//! for filesystem and configuration equivalence ([spec:ars:req:build.import],
//! [spec:ars:req:build.import.equivalent]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use arsonist_oci::layers;
use arsonist_oci::registry::sha256_hex;
use indexmap::IndexMap;
use tar::EntryType;

use super::args::is_builtin_arg;
use super::image::{OciContainerConfig, OciImageConfig};
use super::layer::canonical_path;

/// Convert a Dockerfile on disk into a Styx recipe string
/// ([spec:ars:req:build.import]).
// [spec:ars:req:build.import]
pub fn import_dockerfile_path(dockerfile: &Path, target: Option<&str>) -> Result<String> {
    let source = fs::read_to_string(dockerfile)
        .with_context(|| format!("reading {}", dockerfile.display()))?;
    import_dockerfile(&source, target)
}

/// Convert Dockerfile text into a valid Styx recipe string, preserving
/// comments beside the instructions they preceded and failing with line number
/// and reason on any unconvertible instruction, flag, custom syntax, or
/// Windows Dockerfile ([spec:ars:req:build.import]).
// [spec:ars:req:build.import]
pub fn import_dockerfile(source: &str, target: Option<&str>) -> Result<String> {
    let parsed = parse_dockerfile(source)?;
    emit_recipe(&parsed, target)
}

#[derive(Debug, Clone)]
struct ParsedDockerfile {
    header_comments: Vec<String>,
    global_args: Vec<GlobalArg>,
    stages: Vec<Stage>,
    trailing_comments: Vec<String>,
}

#[derive(Debug, Clone)]
struct GlobalArg {
    name: String,
    default: Option<String>,
    comments: Vec<String>,
}

#[derive(Debug, Clone)]
struct Stage {
    index: usize,
    alias: Option<String>,
    base_image: String,
    runs_on_builder: bool,
    platform_hint: Option<String>,
    comments: Vec<String>,
    instructions: Vec<StageInstr>,
}

#[derive(Debug, Clone)]
struct StageInstr {
    line: usize,
    comments: Vec<String>,
    kind: InstrKind,
}

#[derive(Debug, Clone)]
enum InstrKind {
    Arg {
        name: String,
        default: Option<String>,
    },
    Run {
        exec: Option<Vec<String>>,
        script: Option<String>,
        caches: Vec<(String, String)>,
        secrets: Vec<(String, bool)>,
        ssh: bool,
        network_none: bool,
    },
    Copy {
        from: Option<String>,
        sources: Vec<String>,
        dest: String,
        chmod: Option<String>,
        chown: Option<String>,
        heredoc: Option<String>,
    },
    Add {
        sources: Vec<String>,
        dest: String,
        chmod: Option<String>,
        chown: Option<String>,
        checksum: Option<String>,
        unpack: bool,
    },
    Env(Vec<(String, String)>),
    Workdir(String),
    User(String),
    Shell(Vec<String>),
    Entrypoint(Vec<String>),
    Cmd(Vec<String>),
    Expose(Vec<String>),
    Volume(Vec<String>),
    Label(Vec<(String, String)>),
    StopSignal(String),
    HealthcheckNone,
    Healthcheck {
        exec: Option<Vec<String>>,
        script: Option<String>,
        interval: Option<String>,
        timeout: Option<String>,
        start_period: Option<String>,
        start_interval: Option<String>,
        retries: Option<u32>,
    },
}

fn is_docker_syntax(value: &str) -> bool {
    let v = value.trim().trim_matches('"');
    let bare = v.strip_prefix("docker.io/").unwrap_or(v);
    bare == "docker/dockerfile"
        || bare.starts_with("docker/dockerfile:")
        || bare.starts_with("docker/dockerfile@")
}

fn is_windows_image_ref(image: &str) -> bool {
    let lower = image.to_ascii_lowercase();
    lower.starts_with("mcr.microsoft.com/windows/")
        || lower.contains("nanoserver")
        || lower.contains("windowsservercore")
}

fn is_windows_path(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') || p.contains('\\')
}

fn parse_dockerfile(source: &str) -> Result<ParsedDockerfile> {
    let raw_lines: Vec<&str> = source.lines().collect();
    let mut i = 0usize;
    let mut header_comments = Vec::new();
    let mut pending_comments = Vec::new();
    let mut in_directives = true;

    let mut global_args = Vec::new();
    let mut stages: Vec<Stage> = Vec::new();

    while i < raw_lines.len() {
        let line_no = i + 1;
        let trimmed = raw_lines[i].trim();

        if trimmed.is_empty() {
            if in_directives {
                in_directives = false;
                header_comments.append(&mut pending_comments);
            }
            i += 1;
            continue;
        }

        if let Some(comment_body) = trimmed.strip_prefix('#') {
            if in_directives && let Some((dir_key, dir_val)) = comment_body.trim().split_once('=') {
                let key = dir_key.trim().to_ascii_lowercase();
                let val = dir_val.trim();
                match key.as_str() {
                    "syntax" => {
                        if !is_docker_syntax(val) {
                            bail!(
                                "line {line_no}: unsupported `# syntax={val}`; only Docker's own dockerfile syntax can be converted"
                            );
                        }
                        i += 1;
                        continue;
                    }
                    "escape" => {
                        if val == "`" {
                            bail!(
                                "line {line_no}: `# escape=\\`` indicates a Windows Dockerfile, which cannot be converted"
                            );
                        }
                        if val != "\\" {
                            bail!("line {line_no}: unsupported `# escape={val}` directive");
                        }
                        i += 1;
                        continue;
                    }
                    "check" => {
                        i += 1;
                        continue;
                    }
                    _ => {}
                }
            }
            pending_comments.push(comment_body.trim_start().to_owned());
            i += 1;
            continue;
        }

        in_directives = false;

        // Collect logical instruction with backslash continuations (dropping
        // comment lines embedded inside a continuation as Docker does).
        let start_line = line_no;
        let mut combined = String::new();
        loop {
            let cur = raw_lines[i];
            let t = cur.trim();
            if t.starts_with('#') && !combined.is_empty() {
                i += 1;
                if i >= raw_lines.len() {
                    break;
                }
                continue;
            }
            if let Some(prefix) = cur.strip_suffix('\\') {
                combined.push_str(prefix);
                combined.push('\n');
                i += 1;
                if i >= raw_lines.len() {
                    break;
                }
            } else {
                combined.push_str(cur);
                i += 1;
                break;
            }
        }

        let (logical, heredoc_body) =
            if let Some((head, marker, strip_tabs)) = detect_heredoc(&combined) {
                let mut body = String::new();
                let mut closed = false;
                while i < raw_lines.len() {
                    let cur = raw_lines[i];
                    i += 1;
                    let cmp = if strip_tabs {
                        cur.trim_start_matches('\t')
                    } else {
                        cur
                    };
                    if cmp == marker {
                        closed = true;
                        break;
                    }
                    if strip_tabs {
                        body.push_str(cur.trim_start_matches('\t'));
                    } else {
                        body.push_str(cur);
                    }
                    body.push('\n');
                }
                ensure!(
                    closed,
                    "line {start_line}: unterminated heredoc `<<{marker}`"
                );
                (head, Some(body))
            } else {
                (combined, None)
            };

        let logical_trimmed = logical.trim();
        let (kw_raw, rest_raw) = split_keyword(logical_trimmed);
        let kw = kw_raw.to_ascii_uppercase();
        let rest = rest_raw.trim();
        let comments = std::mem::take(&mut pending_comments);

        match kw.as_str() {
            "ONBUILD" => {
                bail!(
                    "line {start_line}: `ONBUILD` triggers are unsupported and cannot be converted"
                );
            }
            "FROM" => {
                let stage = parse_from(start_line, rest, stages.len(), comments)?;
                stages.push(stage);
            }
            "ARG" => {
                let (name, default) = parse_arg(start_line, rest)?;
                if let Some(stage) = stages.last_mut() {
                    stage.instructions.push(StageInstr {
                        line: start_line,
                        comments,
                        kind: InstrKind::Arg { name, default },
                    });
                } else {
                    global_args.push(GlobalArg {
                        name,
                        default,
                        comments,
                    });
                }
            }
            _ => {
                let stage = stages.last_mut().with_context(|| {
                    format!("line {start_line}: instruction `{kw}` appears before any `FROM`")
                })?;
                let kind = parse_stage_instruction(start_line, &kw, rest, heredoc_body)?;
                stage.instructions.push(StageInstr {
                    line: start_line,
                    comments,
                    kind,
                });
            }
        }
    }

    ensure!(!stages.is_empty(), "Dockerfile contains no `FROM` stage");
    Ok(ParsedDockerfile {
        header_comments,
        global_args,
        stages,
        trailing_comments: pending_comments,
    })
}

fn split_keyword(line: &str) -> (&str, &str) {
    match line.find(char::is_whitespace) {
        Some(idx) => (&line[..idx], &line[idx..]),
        None => (line, ""),
    }
}

fn detect_heredoc(line: &str) -> Option<(String, String, bool)> {
    // Only consider single-line header for heredocs (e.g. `RUN <<EOF` or `COPY <<EOF /path`).
    let idx = line.find("<<")?;
    let after = &line[idx + 2..];
    let (strip_tabs, after) = match after.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, after),
    };
    let token_end = after.find(char::is_whitespace).unwrap_or(after.len());
    let raw_marker = &after[..token_end];
    if raw_marker.is_empty() {
        return None;
    }
    let marker = raw_marker.trim_matches('"').trim_matches('\'').to_owned();
    if !marker
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let mut head = String::new();
    head.push_str(line[..idx].trim_end());
    let tail = after[token_end..].trim();
    if !tail.is_empty() {
        head.push(' ');
        head.push_str(tail);
    }
    Some((head, marker, strip_tabs))
}

fn parse_from(line: usize, rest: &str, index: usize, comments: Vec<String>) -> Result<Stage> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    ensure!(
        !tokens.is_empty(),
        "line {line}: `FROM` is missing an image"
    );
    let mut pos = 0usize;
    let mut runs_on_builder = false;
    let mut platform_hint = None;

    while pos < tokens.len() && tokens[pos].starts_with("--") {
        let flag = tokens[pos];
        if let Some(plat) = flag.strip_prefix("--platform=") {
            if plat == "$BUILDPLATFORM" || plat == "${BUILDPLATFORM}" {
                runs_on_builder = true;
            } else if plat.to_ascii_lowercase().starts_with("windows/") {
                bail!("line {line}: Windows platform `{plat}` is not supported");
            } else if matches!(plat, "linux/amd64" | "linux/arm64") {
                platform_hint = Some(plat.to_owned());
            } else if plat == "$TARGETPLATFORM" || plat == "${TARGETPLATFORM}" {
            } else {
                bail!("line {line}: unsupported `FROM --platform={plat}`");
            }
        } else {
            bail!("line {line}: unsupported flag `{flag}` in `FROM`");
        }
        pos += 1;
    }

    ensure!(
        pos < tokens.len(),
        "line {line}: `FROM` is missing an image"
    );
    let base_image = tokens[pos].to_owned();
    if is_windows_image_ref(&base_image) {
        bail!("line {line}: Windows base image `{base_image}` is not supported");
    }
    pos += 1;

    let alias = if pos < tokens.len() {
        ensure!(
            tokens[pos].eq_ignore_ascii_case("AS") && pos + 2 == tokens.len(),
            "line {line}: invalid `FROM` syntax `{rest}`"
        );
        Some(tokens[pos + 1].to_owned())
    } else {
        None
    };

    Ok(Stage {
        index,
        alias,
        base_image,
        runs_on_builder,
        platform_hint,
        comments,
        instructions: Vec::new(),
    })
}

fn parse_arg(line: usize, rest: &str) -> Result<(String, Option<String>)> {
    ensure!(!rest.is_empty(), "line {line}: `ARG` requires a name");
    if let Some((name, val)) = rest.split_once('=') {
        let v = unquote_dockerfile_value(val.trim());
        Ok((name.trim().to_owned(), Some(v)))
    } else {
        Ok((rest.trim().to_owned(), None))
    }
}

fn parse_stage_instruction(
    line: usize,
    kw: &str,
    rest: &str,
    heredoc: Option<String>,
) -> Result<InstrKind> {
    match kw {
        "RUN" => parse_run(line, rest, heredoc),
        "COPY" => parse_copy(line, rest, heredoc),
        "ADD" => parse_add(line, rest),
        "ENV" => parse_env(line, rest),
        "WORKDIR" => {
            let p = unquote_dockerfile_value(rest);
            if is_windows_path(&p) {
                bail!("line {line}: Windows path `{p}` in `WORKDIR` is not supported");
            }
            Ok(InstrKind::Workdir(p))
        }
        "USER" => {
            ensure!(!rest.is_empty(), "line {line}: `USER` requires a value");
            Ok(InstrKind::User(rest.to_owned()))
        }
        "SHELL" => {
            let argv = parse_json_string_array(line, "SHELL", rest)?;
            if let Some(first) = argv.first() {
                let lower = first.to_ascii_lowercase();
                if lower.contains("powershell") || lower == "cmd" || lower.ends_with("cmd.exe") {
                    bail!("line {line}: Windows `SHELL` `{first}` is not supported");
                }
            }
            Ok(InstrKind::Shell(argv))
        }
        "ENTRYPOINT" => {
            let argv = if rest.starts_with('[') {
                parse_json_string_array(line, "ENTRYPOINT", rest)?
            } else {
                vec!["/bin/sh".into(), "-c".into(), rest.to_owned()]
            };
            Ok(InstrKind::Entrypoint(argv))
        }
        "CMD" => {
            let argv = if rest.starts_with('[') {
                parse_json_string_array(line, "CMD", rest)?
            } else {
                vec!["/bin/sh".into(), "-c".into(), rest.to_owned()]
            };
            Ok(InstrKind::Cmd(argv))
        }
        "EXPOSE" => {
            let ports: Vec<String> = rest.split_whitespace().map(str::to_owned).collect();
            ensure!(!ports.is_empty(), "line {line}: `EXPOSE` requires a port");
            Ok(InstrKind::Expose(ports))
        }
        "VOLUME" => {
            let vols = if rest.starts_with('[') {
                parse_json_string_array(line, "VOLUME", rest)?
            } else {
                rest.split_whitespace().map(str::to_owned).collect()
            };
            for v in &vols {
                if is_windows_path(v) {
                    bail!("line {line}: Windows path `{v}` in `VOLUME` is not supported");
                }
            }
            Ok(InstrKind::Volume(vols))
        }
        "LABEL" => Ok(InstrKind::Label(parse_kv_pairs(line, "LABEL", rest)?)),
        "MAINTAINER" => Ok(InstrKind::Label(vec![(
            "org.opencontainers.image.authors".to_owned(),
            unquote_dockerfile_value(rest),
        )])),
        "STOPSIGNAL" => {
            ensure!(
                !rest.is_empty(),
                "line {line}: `STOPSIGNAL` requires a signal"
            );
            Ok(InstrKind::StopSignal(rest.to_owned()))
        }
        "HEALTHCHECK" => parse_healthcheck(line, rest),
        other => bail!("line {line}: unsupported Dockerfile instruction `{other}`"),
    }
}

fn parse_run(line: usize, rest: &str, heredoc: Option<String>) -> Result<InstrKind> {
    let mut cur = rest.trim();
    let mut caches = Vec::new();
    let mut secrets = Vec::new();
    let mut ssh = false;
    let mut network_none = false;

    while cur.starts_with("--") {
        let (flag, next) = split_next_token(cur);
        cur = next.trim_start();
        if let Some(spec) = flag.strip_prefix("--mount=") {
            let kv = parse_comma_kv(line, spec)?;
            match kv.get("type").map(String::as_str) {
                Some("cache") => {
                    if let Some(sh) = kv.get("sharing")
                        && sh != "locked"
                    {
                        bail!(
                            "line {line}: `RUN --mount=type=cache,sharing={sh}` is unsupported (arsonist caches are exclusively locked)"
                        );
                    }
                    let target = kv
                        .get("target")
                        .or_else(|| kv.get("dst"))
                        .or_else(|| kv.get("destination"))
                        .with_context(|| format!("line {line}: cache mount missing `target`"))?
                        .clone();
                    let id = kv
                        .get("id")
                        .cloned()
                        .unwrap_or_else(|| sanitize_ident(&target));
                    caches.push((target, sanitize_ident(&id)));
                }
                Some("secret") => {
                    let id = kv
                        .get("id")
                        .with_context(|| format!("line {line}: secret mount missing `id`"))?
                        .clone();
                    let optional = kv.get("required").is_some_and(|v| v == "false");
                    secrets.push((id, optional));
                }
                Some("ssh") => {
                    ssh = true;
                }
                Some("tmpfs") => {
                    // `/tmp` and `/run` are already ephemeral tmpfs/scratch per step.
                }
                Some(other) => {
                    bail!("line {line}: unsupported `RUN --mount=type={other}`");
                }
                None => bail!("line {line}: `RUN --mount` is missing `type`"),
            }
        } else if let Some(net) = flag.strip_prefix("--network=") {
            match net {
                "none" => network_none = true,
                "default" => network_none = false,
                "host" => bail!("line {line}: `RUN --network=host` is unsupported"),
                other => bail!("line {line}: unsupported `RUN --network={other}`"),
            }
        } else if let Some(sec) = flag.strip_prefix("--security=") {
            if sec == "sandbox" {
                continue;
            }
            bail!("line {line}: `RUN --security={sec}` is unsupported");
        } else {
            bail!("line {line}: unsupported flag `{flag}` in `RUN`");
        }
    }

    if let Some(body) = heredoc {
        return Ok(InstrKind::Run {
            exec: None,
            script: Some(body),
            caches,
            secrets,
            ssh,
            network_none,
        });
    }

    if cur.starts_with('[') {
        let argv = parse_json_string_array(line, "RUN", cur)?;
        Ok(InstrKind::Run {
            exec: Some(argv),
            script: None,
            caches,
            secrets,
            ssh,
            network_none,
        })
    } else {
        let cleaned = collapse_continuations(cur);
        Ok(InstrKind::Run {
            exec: None,
            script: Some(cleaned),
            caches,
            secrets,
            ssh,
            network_none,
        })
    }
}

fn parse_copy(line: usize, rest: &str, heredoc: Option<String>) -> Result<InstrKind> {
    let mut cur = rest.trim();
    let mut from = None;
    let mut chmod = None;
    let mut chown = None;

    while cur.starts_with("--") {
        let (flag, next) = split_next_token(cur);
        cur = next.trim_start();
        if let Some(v) = flag.strip_prefix("--from=") {
            from = Some(v.to_owned());
        } else if let Some(v) = flag.strip_prefix("--chmod=") {
            chmod = Some(normalize_mode_flag(line, v)?);
        } else if let Some(v) = flag.strip_prefix("--chown=") {
            chown = Some(v.to_owned());
        } else if flag == "--link" || flag == "--parents" {
            // Every part is order-independent (`--link`); `**` keeps parent dirs.
        } else {
            bail!("line {line}: unsupported flag `{flag}` in `COPY`");
        }
    }

    if let Some(body) = heredoc {
        let dest = cur.trim().to_owned();
        ensure!(
            !dest.is_empty(),
            "line {line}: `COPY` heredoc missing destination"
        );
        if is_windows_path(&dest) {
            bail!("line {line}: Windows path `{dest}` in `COPY` is not supported");
        }
        return Ok(InstrKind::Copy {
            from,
            sources: Vec::new(),
            dest,
            chmod,
            chown,
            heredoc: Some(body),
        });
    }

    let args = if cur.starts_with('[') {
        parse_json_string_array(line, "COPY", cur)?
    } else {
        cur.split_whitespace().map(str::to_owned).collect()
    };
    ensure!(
        args.len() >= 2,
        "line {line}: `COPY` requires source and destination"
    );
    let dest = args.last().unwrap().clone();
    if is_windows_path(&dest) {
        bail!("line {line}: Windows path `{dest}` in `COPY` is not supported");
    }
    let sources = args[..args.len() - 1].to_vec();
    Ok(InstrKind::Copy {
        from,
        sources,
        dest,
        chmod,
        chown,
        heredoc: None,
    })
}

fn parse_add(line: usize, rest: &str) -> Result<InstrKind> {
    let mut cur = rest.trim();
    let mut chmod = None;
    let mut chown = None;
    let mut checksum = None;
    let mut unpack = false;

    while cur.starts_with("--") {
        let (flag, next) = split_next_token(cur);
        cur = next.trim_start();
        if let Some(v) = flag.strip_prefix("--chmod=") {
            chmod = Some(normalize_mode_flag(line, v)?);
        } else if let Some(v) = flag.strip_prefix("--chown=") {
            chown = Some(v.to_owned());
        } else if let Some(v) = flag.strip_prefix("--checksum=") {
            let hex = v.strip_prefix("sha256:").with_context(|| {
                format!("line {line}: unsupported `ADD --checksum={v}` (expected sha256:...)")
            })?;
            checksum = Some(hex.to_owned());
        } else if flag == "--unpack" || flag == "--unpack=true" {
            unpack = true;
        } else if flag == "--unpack=false" || flag == "--link" {
        } else if flag == "--keep-git-dir" || flag.starts_with("--keep-git-dir=") {
            bail!("line {line}: `ADD --keep-git-dir` is unsupported (`.git` is never kept)");
        } else {
            bail!("line {line}: unsupported flag `{flag}` in `ADD`");
        }
    }

    let args = if cur.starts_with('[') {
        parse_json_string_array(line, "ADD", cur)?
    } else {
        cur.split_whitespace().map(str::to_owned).collect()
    };
    ensure!(
        args.len() >= 2,
        "line {line}: `ADD` requires source and destination"
    );
    let dest = args.last().unwrap().clone();
    if is_windows_path(&dest) {
        bail!("line {line}: Windows path `{dest}` in `ADD` is not supported");
    }
    let sources = args[..args.len() - 1].to_vec();
    Ok(InstrKind::Add {
        sources,
        dest,
        chmod,
        chown,
        checksum,
        unpack,
    })
}

fn parse_env(line: usize, rest: &str) -> Result<InstrKind> {
    ensure!(!rest.is_empty(), "line {line}: `ENV` requires KEY=VALUE");
    let collapsed = collapse_continuations(rest);
    if !collapsed.contains('=') {
        // Legacy `ENV KEY VALUE` form.
        let (k, v) = split_keyword(&collapsed);
        ensure!(!k.is_empty(), "line {line}: invalid `ENV` syntax");
        return Ok(InstrKind::Env(vec![(
            k.to_owned(),
            unquote_dockerfile_value(v.trim()),
        )]));
    }
    Ok(InstrKind::Env(parse_kv_pairs(line, "ENV", &collapsed)?))
}

fn parse_healthcheck(line: usize, rest: &str) -> Result<InstrKind> {
    let mut cur = rest.trim();
    if cur.eq_ignore_ascii_case("NONE") {
        return Ok(InstrKind::HealthcheckNone);
    }
    let mut interval = None;
    let mut timeout = None;
    let mut start_period = None;
    let mut start_interval = None;
    let mut retries = None;

    while cur.starts_with("--") {
        let (flag, next) = split_next_token(cur);
        cur = next.trim_start();
        if let Some(v) = flag.strip_prefix("--interval=") {
            interval = Some(v.to_owned());
        } else if let Some(v) = flag.strip_prefix("--timeout=") {
            timeout = Some(v.to_owned());
        } else if let Some(v) = flag.strip_prefix("--start-period=") {
            start_period = Some(v.to_owned());
        } else if let Some(v) = flag.strip_prefix("--start-interval=") {
            start_interval = Some(v.to_owned());
        } else if let Some(v) = flag.strip_prefix("--retries=") {
            let n: u32 = v
                .parse()
                .with_context(|| format!("line {line}: invalid `--retries={v}`"))?;
            retries = Some(n);
        } else {
            bail!("line {line}: unsupported flag `{flag}` in `HEALTHCHECK`");
        }
    }

    let (cmd_kw, cmd_rest) = split_keyword(cur);
    ensure!(
        cmd_kw.eq_ignore_ascii_case("CMD"),
        "line {line}: `HEALTHCHECK` must end with `CMD ...` or `NONE`"
    );
    let cmd_rest = cmd_rest.trim();
    let (exec, script) = if cmd_rest.starts_with('[') {
        (
            Some(parse_json_string_array(line, "HEALTHCHECK CMD", cmd_rest)?),
            None,
        )
    } else {
        (None, Some(cmd_rest.to_owned()))
    };
    Ok(InstrKind::Healthcheck {
        exec,
        script,
        interval,
        timeout,
        start_period,
        start_interval,
        retries,
    })
}

fn parse_json_string_array(line: usize, instr: &str, raw: &str) -> Result<Vec<String>> {
    serde_json::from_str::<Vec<String>>(raw)
        .with_context(|| format!("line {line}: invalid JSON array in `{instr}`: {raw}"))
}

fn parse_comma_kv(line: usize, spec: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for pair in spec.split(',') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(k.trim().to_owned(), v.trim().to_owned());
        } else {
            bail!("line {line}: invalid mount option `{pair}`");
        }
    }
    Ok(out)
}

fn parse_kv_pairs(line: usize, instr: &str, raw: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut chars = raw.chars().peekable();
    while chars.peek().is_some() {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' {
                chars.next();
                break;
            }
            if c == '"' {
                chars.next();
                for ch in chars.by_ref() {
                    if ch == '"' {
                        break;
                    }
                    key.push(ch);
                }
            } else {
                key.push(c);
                chars.next();
            }
        }
        ensure!(!key.is_empty(), "line {line}: malformed `{instr}` entry");
        let mut val = String::new();
        match chars.peek().copied() {
            Some('"') => {
                chars.next();
                while let Some(c) = chars.next() {
                    if c == '\\'
                        && let Some(next) = chars.next()
                    {
                        val.push(next);
                    } else if c == '"' {
                        break;
                    } else {
                        val.push(c);
                    }
                }
            }
            Some('\'') => {
                chars.next();
                for c in chars.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    val.push(c);
                }
            }
            _ => {
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() {
                        break;
                    }
                    chars.next();
                    if c == '\\'
                        && let Some(next) = chars.next()
                    {
                        val.push(next);
                    } else {
                        val.push(c);
                    }
                }
            }
        }
        out.push((key, val));
    }
    Ok(out)
}

fn split_next_token(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], &s[idx..]),
        None => (s, ""),
    }
}

fn unquote_dockerfile_value(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_owned()
    } else {
        t.to_owned()
    }
}

fn collapse_continuations(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn normalize_mode_flag(line: usize, raw: &str) -> Result<String> {
    let digits = raw.trim();
    ensure!(
        (3..=4).contains(&digits.len()) && digits.bytes().all(|b| matches!(b, b'0'..=b'7')),
        "line {line}: `--chmod={raw}` must be an octal mode like `0755`"
    );
    if digits.len() == 3 {
        Ok(format!("0{digits}"))
    } else {
        Ok(digits.to_owned())
    }
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || matches!(lower, '.' | '_' | '-')
        {
            out.push(lower);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if trimmed.is_empty() {
        "stage".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn resolve_dest(workdir: &str, dest: &str) -> String {
    if dest.starts_with('/') {
        dest.to_owned()
    } else if dest == "." || dest == "./" {
        if workdir.ends_with('/') {
            workdir.to_owned()
        } else {
            format!("{workdir}/")
        }
    } else {
        let clean_dest = dest.strip_prefix("./").unwrap_or(dest);
        let base = workdir.trim_end_matches('/');
        format!("{base}/{clean_dest}")
    }
}

fn styx_str(s: &str) -> String {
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

fn escape_placeholders(s: &str) -> String {
    s.replace('{', "{{").replace('}', "}}")
}

/// Convert Dockerfile `$ARG` / `${ARG}` expansions (for declared args or
/// BuildKit built-ins) into Styx `{ARG}` placeholders while escaping literal
/// braces, returning the converted string and the set of referenced arg names.
fn convert_dockerfile_placeholders(
    raw: &str,
    known_args: &BTreeSet<String>,
) -> (String, BTreeSet<String>) {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut used = BTreeSet::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                if let Some(close_rel) = raw[i + 2..].find('}') {
                    let inner = &raw[i + 2..i + 2 + close_rel];
                    if known_args.contains(inner) || is_builtin_arg(inner) {
                        out.push('{');
                        out.push_str(inner);
                        out.push('}');
                        used.insert(inner.to_owned());
                        i = i + 2 + close_rel + 1;
                        continue;
                    }
                }
                out.push('$');
                i += 1;
            }
            b'$' => {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let name = &raw[start..end];
                if !name.is_empty() && (known_args.contains(name) || is_builtin_arg(name)) {
                    out.push('{');
                    out.push_str(name);
                    out.push('}');
                    used.insert(name.to_owned());
                    i = end;
                    continue;
                }
                out.push('$');
                i += 1;
            }
            b'{' => {
                out.push_str("{{");
                i += 1;
            }
            b'}' => {
                out.push_str("}}");
                i += 1;
            }
            _ => {
                let ch = raw[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    (out, used)
}

/// Follow `FROM <stage>` links through donor-only stages (stages with no parts
/// of their own) to find the underlying external OCI image reference, if any.
fn resolve_stage_donor_image(
    df: &ParsedDockerfile,
    stage_by_name: &HashMap<String, usize>,
    mut idx: usize,
) -> Option<String> {
    let mut seen = HashSet::new();
    while seen.insert(idx) {
        let base = &df.stages[idx].base_image;
        if base.eq_ignore_ascii_case("scratch") {
            return None;
        }
        if let Some(&parent) = stage_by_name.get(&base.to_ascii_lowercase())
            && parent < idx
        {
            idx = parent;
        } else {
            return Some(base.clone());
        }
    }
    None
}

fn emit_comments(out: &mut String, indent: &str, comments: &[String]) {
    for c in comments {
        if c.is_empty() {
            out.push_str(&format!("{indent}//\n"));
        } else {
            out.push_str(&format!("{indent}// {c}\n"));
        }
    }
}

fn emit_recipe(df: &ParsedDockerfile, target: Option<&str>) -> Result<String> {
    let mut stage_by_name: HashMap<String, usize> = HashMap::new();
    for st in &df.stages {
        stage_by_name.insert(st.index.to_string(), st.index);
        if let Some(alias) = &st.alias {
            stage_by_name.insert(alias.to_ascii_lowercase(), st.index);
        }
    }

    let mut used_stages: HashSet<usize> = HashSet::new();
    let mut from_base_stages: HashSet<usize> = HashSet::new();
    let mut copy_from_out_stages: HashSet<usize> = HashSet::new();
    let mut deps_of: HashMap<usize, Vec<usize>> = HashMap::new();
    for st in &df.stages {
        if let Some(&src_idx) = stage_by_name.get(&st.base_image.to_ascii_lowercase())
            && src_idx < st.index
        {
            used_stages.insert(src_idx);
            from_base_stages.insert(src_idx);
            deps_of.entry(st.index).or_default().push(src_idx);
        }
        for instr in &st.instructions {
            if let InstrKind::Copy {
                from: Some(ref f),
                ref sources,
                ..
            } = instr.kind
                && let Some(&src_idx) = stage_by_name.get(&f.to_ascii_lowercase())
                && src_idx < st.index
            {
                used_stages.insert(src_idx);
                deps_of.entry(st.index).or_default().push(src_idx);
                if sources
                    .iter()
                    .any(|s| s == "/out" || s.starts_with("/out/"))
                {
                    copy_from_out_stages.insert(src_idx);
                }
            }
        }
    }

    let image_stages: Vec<usize> = if let Some(tgt) = target {
        let &idx = stage_by_name
            .get(&tgt.to_ascii_lowercase())
            .with_context(|| format!("--target `{tgt}`: stage not found in Dockerfile"))?;
        vec![idx]
    } else {
        df.stages
            .iter()
            .filter(|s| !used_stages.contains(&s.index))
            .map(|s| s.index)
            .collect()
    };

    let mut needed_stages: BTreeSet<usize> = BTreeSet::new();
    let mut stack = image_stages.clone();
    while let Some(idx) = stack.pop() {
        if needed_stages.insert(idx)
            && let Some(ds) = deps_of.get(&idx)
        {
            stack.extend(ds.iter().copied());
        }
    }

    let mut recipe_args: IndexMap<String, (Option<String>, Vec<String>)> = IndexMap::new();
    for ga in &df.global_args {
        if !is_builtin_arg(&ga.name) {
            recipe_args.insert(ga.name.clone(), (ga.default.clone(), ga.comments.clone()));
        }
    }
    for &idx in &needed_stages {
        for instr in &df.stages[idx].instructions {
            if let InstrKind::Arg { name, default } = &instr.kind
                && !is_builtin_arg(name)
            {
                recipe_args
                    .entry(name.clone())
                    .or_insert_with(|| (default.clone(), instr.comments.clone()));
            }
        }
    }

    let mut parts_styx: Vec<(String, String)> = Vec::new();
    let mut stage_last_part: HashMap<usize, String> = HashMap::new();
    // Stages whose final `RUN` was emitted as `@run` so `/out` is captured
    // (`@system` excludes `/out` per [spec:ars:req:build.system]).
    let mut stage_out_run: HashMap<usize, (String, String, BTreeSet<String>)> = HashMap::new();
    let mut stage_image_meta: HashMap<usize, StageImageState> = HashMap::new();
    let image_stage_set: HashSet<usize> = image_stages.iter().copied().collect();

    for &idx in &needed_stages {
        let st = &df.stages[idx];
        let emit_last_run_as_out = copy_from_out_stages.contains(&idx)
            && !from_base_stages.contains(&idx)
            && !image_stage_set.contains(&idx);
        let last_run_pos = st
            .instructions
            .iter()
            .rposition(|i| matches!(i.kind, InstrKind::Run { .. }));
        let stage_prefix = st
            .alias
            .as_deref()
            .map(sanitize_ident)
            .unwrap_or_else(|| format!("stage-{}", st.index));

        let mut workdir = "/".to_owned();
        let mut user: Option<String> = None;
        let mut shell: Option<Vec<String>> = None;
        let mut env_list: IndexMap<String, String> = IndexMap::new();
        let mut stage_args: BTreeSet<String> = BTreeSet::new();
        for ga in &df.global_args {
            stage_args.insert(ga.name.clone());
        }
        let all_known_args: BTreeSet<String> = recipe_args.keys().cloned().collect();

        let is_scratch = st.base_image.eq_ignore_ascii_case("scratch");
        let (converted_base_image, base_used_args) =
            convert_dockerfile_placeholders(&st.base_image, &all_known_args);
        let mut init_env = IndexMap::new();
        if is_scratch {
            init_env.insert(
                "PATH".to_owned(),
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
            );
        }

        let mut img_used_args: BTreeSet<String> = BTreeSet::new();
        let mut img_state = if is_scratch {
            StageImageState {
                base: StageBase::None,
                add_parts: Vec::new(),
                used_args: BTreeSet::new(),
                env: init_env,
                user: None,
                workdir: Some("/".to_owned()),
                entrypoint: None,
                cmd: None,
                expose: Vec::new(),
                volumes: Vec::new(),
                labels: IndexMap::new(),
                stop_signal: None,
                shell: None,
                healthcheck: None,
                comments: st.comments.clone(),
                platform_hint: st.platform_hint.clone(),
            }
        } else if let Some(&parent_idx) = stage_by_name.get(&st.base_image.to_ascii_lowercase())
            && parent_idx < st.index
        {
            if let Some(parent_meta) = stage_image_meta.get(&parent_idx) {
                if let Some(w) = &parent_meta.workdir {
                    workdir = w.clone();
                }
                user = parent_meta.user.clone();
                shell = parent_meta.shell.clone();
                env_list = parent_meta.env.clone();
                let base = if let Some(p) = stage_last_part.get(&parent_idx) {
                    StageBase::Part(p.clone())
                } else {
                    match &parent_meta.base {
                        StageBase::Part(p) => StageBase::Part(p.clone()),
                        StageBase::Image(img) => {
                            img_used_args.extend(parent_meta.used_args.iter().cloned());
                            StageBase::Image(img.clone())
                        }
                        StageBase::None => StageBase::None,
                    }
                };
                StageImageState {
                    base,
                    add_parts: parent_meta.add_parts.clone(),
                    used_args: img_used_args.clone(),
                    env: parent_meta.env.clone(),
                    user: parent_meta.user.clone(),
                    workdir: parent_meta.workdir.clone(),
                    entrypoint: parent_meta.entrypoint.clone(),
                    cmd: parent_meta.cmd.clone(),
                    expose: parent_meta.expose.clone(),
                    volumes: parent_meta.volumes.clone(),
                    labels: parent_meta.labels.clone(),
                    stop_signal: parent_meta.stop_signal.clone(),
                    shell: parent_meta.shell.clone(),
                    healthcheck: parent_meta.healthcheck.clone(),
                    comments: st.comments.clone(),
                    platform_hint: st
                        .platform_hint
                        .clone()
                        .or_else(|| parent_meta.platform_hint.clone()),
                }
            } else {
                let base = if let Some(p) = stage_last_part.get(&parent_idx) {
                    StageBase::Part(p.clone())
                } else if let Some(donor) =
                    resolve_stage_donor_image(df, &stage_by_name, parent_idx)
                {
                    let (conv, u) = convert_dockerfile_placeholders(&donor, &all_known_args);
                    img_used_args.extend(u);
                    StageBase::Image(conv)
                } else {
                    StageBase::None
                };
                StageImageState {
                    base,
                    add_parts: Vec::new(),
                    used_args: img_used_args.clone(),
                    env: init_env,
                    user: None,
                    workdir: None,
                    entrypoint: None,
                    cmd: None,
                    expose: Vec::new(),
                    volumes: Vec::new(),
                    labels: IndexMap::new(),
                    stop_signal: None,
                    shell: None,
                    healthcheck: None,
                    comments: st.comments.clone(),
                    platform_hint: st.platform_hint.clone(),
                }
            }
        } else {
            img_used_args.extend(base_used_args.iter().cloned());
            StageImageState {
                base: StageBase::Image(converted_base_image.clone()),
                add_parts: Vec::new(),
                used_args: img_used_args.clone(),
                env: init_env,
                user: None,
                workdir: None,
                entrypoint: None,
                cmd: None,
                expose: Vec::new(),
                volumes: Vec::new(),
                labels: IndexMap::new(),
                stop_signal: None,
                shell: None,
                healthcheck: None,
                comments: st.comments.clone(),
                platform_hint: st.platform_hint.clone(),
            }
        };

        let (initial_base_on, initial_base_args): (String, BTreeSet<String>) = match &img_state.base
        {
            StageBase::Part(p) => (p.clone(), BTreeSet::new()),
            StageBase::Image(img) => (format!("@image{}", styx_str(img)), img_used_args.clone()),
            StageBase::None => (
                format!("@image{}", styx_str(&converted_base_image)),
                base_used_args.clone(),
            ),
        };

        let mut step_counter = 0usize;
        let mut current_system = match &img_state.base {
            StageBase::Part(p) => Some(p.clone()),
            _ => None,
        };
        let mut pending_copy_files: Vec<(String, String, Vec<String>)> = Vec::new();

        for (instr_pos, instr) in st.instructions.iter().enumerate() {
            match &instr.kind {
                InstrKind::Arg { name, .. } => {
                    stage_args.insert(name.clone());
                }
                InstrKind::Workdir(dir) => {
                    workdir = resolve_dest(&workdir, dir);
                    img_state.workdir = Some(workdir.clone());
                }
                InstrKind::User(u) => {
                    user = Some(u.clone());
                    img_state.user = Some(u.clone());
                }
                InstrKind::Shell(sh) => {
                    shell = Some(sh.clone());
                    img_state.shell = Some(sh.clone());
                }
                InstrKind::Env(pairs) => {
                    for (k, v) in pairs {
                        env_list.insert(k.clone(), v.clone());
                        img_state.env.insert(k.clone(), v.clone());
                    }
                }
                InstrKind::Entrypoint(argv) => {
                    img_state.entrypoint = Some(argv.clone());
                    img_state.cmd = None;
                }
                InstrKind::Cmd(argv) => {
                    img_state.cmd = Some(argv.clone());
                }
                InstrKind::Expose(ports) => {
                    img_state.expose.extend(ports.iter().cloned());
                }
                InstrKind::Volume(vols) => {
                    img_state.volumes.extend(vols.iter().cloned());
                }
                InstrKind::Label(pairs) => {
                    for (k, v) in pairs {
                        img_state.labels.insert(k.clone(), v.clone());
                    }
                }
                InstrKind::StopSignal(sig) => {
                    img_state.stop_signal = Some(sig.clone());
                }
                InstrKind::HealthcheckNone => {
                    img_state.healthcheck = Some(HealthcheckEmit::None);
                }
                InstrKind::Healthcheck {
                    exec,
                    script,
                    interval,
                    timeout,
                    start_period,
                    start_interval,
                    retries,
                } => {
                    img_state.healthcheck = Some(HealthcheckEmit::Check {
                        exec: exec.clone(),
                        script: script.clone(),
                        interval: interval.clone(),
                        timeout: timeout.clone(),
                        start_period: start_period.clone(),
                        start_interval: start_interval.clone(),
                        retries: *retries,
                    });
                }
                InstrKind::Copy {
                    from,
                    sources,
                    dest,
                    chmod,
                    chown,
                    heredoc,
                } => {
                    let abs_dest = resolve_dest(&workdir, dest);
                    if let Some(from_ref) = from {
                        if let Some(&src_idx) = stage_by_name.get(&from_ref.to_ascii_lowercase())
                            && src_idx < st.index
                        {
                            let reads_stage_out = sources
                                .iter()
                                .any(|s| s == "/out" || s.starts_with("/out/"));
                            if reads_stage_out
                                && let Some((out_part, extractor_on, ext_args)) =
                                    stage_out_run.get(&src_idx)
                            {
                                let direct_root_copy = sources.len() == 1
                                    && (sources[0] == "/out" || sources[0] == "/out/")
                                    && abs_dest == "/"
                                    && chmod.is_none()
                                    && chown.is_none();
                                if direct_root_copy {
                                    img_state.add_parts.push(out_part.clone());
                                } else {
                                    step_counter += 1;
                                    let part_name = format!("{stage_prefix}-copy-{step_counter}");
                                    let mapped: Vec<String> = sources
                                        .iter()
                                        .map(|s| {
                                            if s == "/out" || s == "/out/" {
                                                "/".to_owned()
                                            } else if let Some(rest) = s.strip_prefix("/out/") {
                                                format!("/{rest}")
                                            } else {
                                                s.clone()
                                            }
                                        })
                                        .collect();
                                    let mut body = String::new();
                                    emit_comments(&mut body, "  ", &instr.comments);
                                    body.push_str(&format!("  {part_name} @run{{\n"));
                                    body.push_str(&format!("    on {extractor_on}\n"));
                                    body.push_str(&format!("    with ({out_part})\n"));
                                    if !ext_args.is_empty() {
                                        let list: Vec<&str> =
                                            ext_args.iter().map(String::as_str).collect();
                                        body.push_str(&format!("    args ({})\n", list.join(" ")));
                                    }
                                    if df.stages[src_idx].runs_on_builder {
                                        body.push_str("    runs_on @builder\n");
                                    }
                                    let cp_cmd = build_stage_copy_script(
                                        &mapped,
                                        &abs_dest,
                                        chmod.as_deref(),
                                        chown.as_deref(),
                                    );
                                    body.push_str(&format!("    run {}\n", styx_str(&cp_cmd)));
                                    body.push_str("  }\n");
                                    parts_styx.push((part_name.clone(), body));
                                    img_state.add_parts.push(part_name);
                                }
                            } else {
                                let src_meta = stage_image_meta.get(&src_idx);
                                let src_add_parts: &[String] =
                                    src_meta.map(|m| m.add_parts.as_slice()).unwrap_or(&[]);
                                let src_on_and_args: Option<(String, BTreeSet<String>)> =
                                    if let Some(src_part) = stage_last_part.get(&src_idx) {
                                        Some((src_part.clone(), BTreeSet::new()))
                                    } else if !src_add_parts.is_empty() {
                                        src_meta.and_then(|m| match &m.base {
                                            StageBase::Part(p) => {
                                                Some((p.clone(), BTreeSet::new()))
                                            }
                                            StageBase::Image(img) => Some((
                                                format!("@image{}", styx_str(img)),
                                                m.used_args.clone(),
                                            )),
                                            StageBase::None => None,
                                        })
                                    } else {
                                        None
                                    };

                                if let Some((src_on, src_args)) = src_on_and_args {
                                    step_counter += 1;
                                    let part_name = format!("{stage_prefix}-copy-{step_counter}");
                                    let mut body = String::new();
                                    emit_comments(&mut body, "  ", &instr.comments);
                                    body.push_str(&format!("  {part_name} @run{{\n"));
                                    body.push_str(&format!("    on {src_on}\n"));
                                    if !src_add_parts.is_empty() {
                                        body.push_str(&format!(
                                            "    with ({})\n",
                                            src_add_parts.join(" ")
                                        ));
                                    }
                                    if !src_args.is_empty() {
                                        let list: Vec<&str> =
                                            src_args.iter().map(String::as_str).collect();
                                        body.push_str(&format!("    args ({})\n", list.join(" ")));
                                    }
                                    if df.stages[src_idx].runs_on_builder {
                                        body.push_str("    runs_on @builder\n");
                                    }
                                    let cp_cmd = build_stage_copy_script(
                                        sources,
                                        &abs_dest,
                                        chmod.as_deref(),
                                        chown.as_deref(),
                                    );
                                    body.push_str(&format!("    run {}\n", styx_str(&cp_cmd)));
                                    body.push_str("  }\n");
                                    parts_styx.push((part_name.clone(), body));
                                    img_state.add_parts.push(part_name);
                                } else if let Some(donor_img) =
                                    resolve_stage_donor_image(df, &stage_by_name, src_idx)
                                {
                                    step_counter += 1;
                                    let part_name = format!("{stage_prefix}-fetch-{step_counter}");
                                    let (conv_img, used_args) = convert_dockerfile_placeholders(
                                        &donor_img,
                                        &all_known_args,
                                    );
                                    let rel_sources: Vec<String> = sources
                                        .iter()
                                        .map(|s| s.trim_start_matches('/').to_owned())
                                        .collect();
                                    let rhs = format_copy_rhs(
                                        &rel_sources,
                                        chmod.as_deref(),
                                        chown.as_deref(),
                                        None,
                                    );
                                    let mut body = String::new();
                                    emit_comments(&mut body, "  ", &instr.comments);
                                    body.push_str(&format!("  {part_name} @fetch{{\n"));
                                    body.push_str(&format!(
                                        "    from @image{}\n",
                                        styx_str(&conv_img)
                                    ));
                                    if !used_args.is_empty() {
                                        let list: Vec<&str> =
                                            used_args.iter().map(String::as_str).collect();
                                        body.push_str(&format!("    args ({})\n", list.join(" ")));
                                    }
                                    body.push_str("    files {\n");
                                    body.push_str(&format!(
                                        "      {} {rhs}\n",
                                        styx_str(&abs_dest)
                                    ));
                                    body.push_str("    }\n");
                                    body.push_str("  }\n");
                                    parts_styx.push((part_name.clone(), body));
                                    img_state.add_parts.push(part_name);
                                } else {
                                    bail!(
                                        "line {}: `COPY --from={from_ref}` references a stage with no parts or base image",
                                        instr.line
                                    );
                                }
                            }
                        } else {
                            // Copy from an external OCI image -> `@fetch{ from @image"..." }`.
                            step_counter += 1;
                            let part_name = format!("{stage_prefix}-fetch-{step_counter}");
                            let (conv_img, used_args) =
                                convert_dockerfile_placeholders(from_ref, &all_known_args);
                            let rel_sources: Vec<String> = sources
                                .iter()
                                .map(|s| s.trim_start_matches('/').to_owned())
                                .collect();
                            let rhs = format_copy_rhs(
                                &rel_sources,
                                chmod.as_deref(),
                                chown.as_deref(),
                                None,
                            );
                            let mut body = String::new();
                            emit_comments(&mut body, "  ", &instr.comments);
                            body.push_str(&format!("  {part_name} @fetch{{\n"));
                            body.push_str(&format!("    from @image{}\n", styx_str(&conv_img)));
                            if !used_args.is_empty() {
                                let list: Vec<&str> =
                                    used_args.iter().map(String::as_str).collect();
                                body.push_str(&format!("    args ({})\n", list.join(" ")));
                            }
                            body.push_str("    files {\n");
                            body.push_str(&format!("      {} {rhs}\n", styx_str(&abs_dest)));
                            body.push_str("    }\n");
                            body.push_str("  }\n");
                            parts_styx.push((part_name.clone(), body));
                            img_state.add_parts.push(part_name);
                        }
                    } else {
                        let rhs = format_copy_rhs(
                            sources,
                            chmod.as_deref(),
                            chown.as_deref(),
                            heredoc.as_deref(),
                        );
                        pending_copy_files.push((abs_dest, rhs, instr.comments.clone()));
                    }
                }
                InstrKind::Add {
                    sources,
                    dest,
                    chmod,
                    chown,
                    checksum,
                    unpack,
                } => {
                    let abs_dest = resolve_dest(&workdir, dest);
                    let is_remote = sources
                        .first()
                        .is_some_and(|s| s.starts_with("http://") || s.starts_with("https://"));
                    if is_remote && sources.len() == 1 {
                        step_counter += 1;
                        let part_name = format!("{stage_prefix}-add-{step_counter}");
                        let url = &sources[0];
                        let mut body = String::new();
                        emit_comments(&mut body, "  ", &instr.comments);
                        body.push_str(&format!("  {part_name} @fetch{{\n"));
                        if url.ends_with(".git") {
                            body.push_str(&format!(
                                "    from @git{{ url {}, ref \"HEAD\" }}\n",
                                styx_str(url)
                            ));
                        } else {
                            body.push_str(&format!("    from {}\n", styx_str(url)));
                        }
                        if let Some(h) = checksum {
                            body.push_str(&format!("    sha256 {}\n", styx_str(h)));
                        }
                        if !*unpack && !url.ends_with(".git") {
                            body.push_str("    unpack false\n");
                        }
                        let filename = url.rsplit('/').next().unwrap_or("file");
                        let rhs = format_copy_rhs(
                            &[filename.to_owned()],
                            chmod.as_deref(),
                            chown.as_deref(),
                            None,
                        );
                        body.push_str("    files {\n");
                        body.push_str(&format!("      {} {rhs}\n", styx_str(&abs_dest)));
                        body.push_str("    }\n");
                        body.push_str("  }\n");
                        parts_styx.push((part_name.clone(), body));
                        img_state.add_parts.push(part_name);
                    } else {
                        let rhs =
                            format_copy_rhs(sources, chmod.as_deref(), chown.as_deref(), None);
                        pending_copy_files.push((abs_dest, rhs, instr.comments.clone()));
                    }
                }
                InstrKind::Run {
                    exec,
                    script,
                    caches,
                    secrets,
                    ssh,
                    network_none,
                } => {
                    let as_run_capture = emit_last_run_as_out && last_run_pos == Some(instr_pos);
                    if as_run_capture && !pending_copy_files.is_empty() {
                        step_counter += 1;
                        let files_part = format!("{stage_prefix}-files-{step_counter}");
                        let mut fbody = String::new();
                        fbody.push_str(&format!("  {files_part} @system{{\n"));
                        match &current_system {
                            Some(prev) => fbody.push_str(&format!("    on {prev}\n")),
                            None => {
                                fbody.push_str(&format!("    on {initial_base_on}\n"));
                                if !initial_base_args.is_empty() {
                                    let list: Vec<&str> =
                                        initial_base_args.iter().map(String::as_str).collect();
                                    fbody.push_str(&format!("    args ({})\n", list.join(" ")));
                                }
                            }
                        }
                        fbody.push_str("    files {\n");
                        for (dst, rhs, fcomments) in pending_copy_files.drain(..) {
                            emit_comments(&mut fbody, "      ", &fcomments);
                            fbody.push_str(&format!("      {} {rhs}\n", styx_str(&dst)));
                        }
                        fbody.push_str("    }\n");
                        fbody.push_str("  }\n");
                        parts_styx.push((files_part.clone(), fbody));
                        current_system = Some(files_part);
                    }
                    step_counter += 1;
                    let part_name = format!("{stage_prefix}-step-{step_counter}");
                    let on_expr = match &current_system {
                        Some(prev) => prev.clone(),
                        None => initial_base_on.clone(),
                    };
                    let mut step_args = stage_args.clone();
                    if current_system.is_none() {
                        step_args.extend(initial_base_args.iter().cloned());
                    }
                    let mut body = String::new();
                    emit_comments(&mut body, "  ", &instr.comments);
                    let tag = if as_run_capture { "@run" } else { "@system" };
                    body.push_str(&format!("  {part_name} {tag}{{\n"));
                    body.push_str(&format!("    on {on_expr}\n"));
                    if !img_state.add_parts.is_empty() {
                        body.push_str(&format!("    with ({})\n", img_state.add_parts.join(" ")));
                    }
                    if !step_args.is_empty() {
                        let list: Vec<&str> = step_args.iter().map(String::as_str).collect();
                        body.push_str(&format!("    args ({})\n", list.join(" ")));
                    }
                    if st.runs_on_builder {
                        body.push_str("    runs_on @builder\n");
                    }
                    if !*network_none {
                        body.push_str("    network @egress\n");
                    }
                    if let Some(u) = &user {
                        body.push_str(&format!("    user {}\n", styx_str(u)));
                    }
                    if workdir != "/" {
                        body.push_str(&format!("    workdir {}\n", styx_str(&workdir)));
                    }
                    if let Some(sh) = &shell {
                        let sh_clean: Vec<String> = sh
                            .iter()
                            .filter(|a| a.as_str() != "-c")
                            .map(|a| styx_str(a))
                            .collect();
                        if !sh_clean.is_empty() {
                            body.push_str(&format!("    shell ({})\n", sh_clean.join(" ")));
                        }
                    } else if script.is_some() {
                        // Docker defaults to `/bin/sh` without `-eu`.
                        body.push_str("    shell (\"/bin/sh\")\n");
                    }
                    if !env_list.is_empty() {
                        body.push_str("    env {\n");
                        for (k, v) in &env_list {
                            body.push_str(&format!(
                                "      {} {}\n",
                                styx_str(k),
                                styx_str(&escape_placeholders(v))
                            ));
                        }
                        body.push_str("    }\n");
                    }
                    if !caches.is_empty() {
                        body.push_str("    cache {\n");
                        for (path, cname) in caches {
                            body.push_str(&format!("      {} {cname}\n", styx_str(path)));
                        }
                        body.push_str("    }\n");
                    }
                    if !secrets.is_empty() {
                        let items: Vec<String> = secrets
                            .iter()
                            .map(|(id, opt)| {
                                if *opt {
                                    format!("@optional{}", styx_str(id))
                                } else {
                                    id.clone()
                                }
                            })
                            .collect();
                        body.push_str(&format!("    secrets ({})\n", items.join(" ")));
                    }
                    if *ssh {
                        body.push_str("    ssh true\n");
                    }
                    if !as_run_capture && !pending_copy_files.is_empty() {
                        body.push_str("    files {\n");
                        for (dst, rhs, fcomments) in pending_copy_files.drain(..) {
                            emit_comments(&mut body, "      ", &fcomments);
                            body.push_str(&format!("      {} {rhs}\n", styx_str(&dst)));
                        }
                        body.push_str("    }\n");
                    }
                    if let Some(argv) = exec {
                        let items: Vec<String> = argv
                            .iter()
                            .map(|a| styx_str(&escape_placeholders(a)))
                            .collect();
                        body.push_str(&format!("    run @exec({})\n", items.join(" ")));
                    } else if let Some(sc) = script {
                        // `@run` pre-mounts `/out`, so a Dockerfile's `mkdir /out`
                        // (without `-p`) would fail with EEXIST.
                        let final_sc = if as_run_capture {
                            sc.replace("mkdir /out ", "mkdir -p /out ")
                                .replace("mkdir /out;", "mkdir -p /out;")
                                .replace("mkdir /out&", "mkdir -p /out&")
                        } else {
                            sc.clone()
                        };
                        body.push_str(&format!("    run {}\n", styx_str(&final_sc)));
                    }
                    body.push_str("  }\n");
                    parts_styx.push((part_name.clone(), body));
                    if as_run_capture {
                        stage_out_run.insert(
                            st.index,
                            (
                                part_name.clone(),
                                initial_base_on.clone(),
                                initial_base_args.clone(),
                            ),
                        );
                    } else {
                        current_system = Some(part_name.clone());
                        img_state.base = StageBase::Part(part_name);
                        img_state.used_args.clear();
                    }
                }
            }
        }

        // Any trailing COPY/ADD files after the last RUN become a `@files` part.
        if !pending_copy_files.is_empty() {
            step_counter += 1;
            let part_name = format!("{stage_prefix}-files-{step_counter}");
            let mut body = String::new();
            body.push_str(&format!("  {part_name} @files{{\n"));
            body.push_str("    files {\n");
            for (dst, rhs, fcomments) in pending_copy_files.drain(..) {
                emit_comments(&mut body, "      ", &fcomments);
                body.push_str(&format!("      {} {rhs}\n", styx_str(&dst)));
            }
            body.push_str("    }\n");
            body.push_str("  }\n");
            parts_styx.push((part_name.clone(), body));
            img_state.add_parts.push(part_name);
        }

        if let Some(sys) = current_system {
            stage_last_part.insert(st.index, sys);
        }
        stage_image_meta.insert(st.index, img_state);
    }

    let mut out = String::new();
    emit_comments(&mut out, "", &df.header_comments);
    if !df.header_comments.is_empty() {
        out.push('\n');
    }

    if !recipe_args.is_empty() {
        out.push_str("args {\n");
        for (name, (default, comments)) in &recipe_args {
            emit_comments(&mut out, "  ", comments);
            match default {
                Some(v) => out.push_str(&format!("  {name} {}\n", styx_str(v))),
                None => out.push_str(&format!("  {name} @required\n")),
            }
        }
        out.push_str("}\n\n");
    }

    if !parts_styx.is_empty() {
        out.push_str("parts {\n");
        for (_, body) in &parts_styx {
            out.push_str(body);
        }
        out.push_str("}\n\n");
    }

    out.push_str("images {\n");
    for &idx in &image_stages {
        let st = &df.stages[idx];
        let meta = &stage_image_meta[&idx];
        let img_name = st.alias.as_deref().map(sanitize_ident).unwrap_or_else(|| {
            if image_stages.len() == 1 {
                "app".to_owned()
            } else {
                format!("image-{}", st.index)
            }
        });
        emit_comments(&mut out, "  ", &meta.comments);
        out.push_str(&format!("  {img_name} {{\n"));
        let plat = meta.platform_hint.as_deref().unwrap_or("linux/amd64");
        out.push_str(&format!("    platforms ({plat})\n"));
        if !meta.used_args.is_empty() {
            let list: Vec<&str> = meta.used_args.iter().map(String::as_str).collect();
            out.push_str(&format!("    args ({})\n", list.join(" ")));
        }
        match &meta.base {
            StageBase::None => out.push_str("    base @none\n"),
            StageBase::Part(p) => out.push_str(&format!("    base {p}\n")),
            StageBase::Image(img) => out.push_str(&format!("    base @image{}\n", styx_str(img))),
        }
        if !meta.add_parts.is_empty() {
            out.push_str(&format!("    add ({})\n", meta.add_parts.join(" ")));
        }
        if !meta.env.is_empty() {
            out.push_str("    env {\n");
            for (k, v) in &meta.env {
                out.push_str(&format!(
                    "      {} {}\n",
                    styx_str(k),
                    styx_str(&escape_placeholders(v))
                ));
            }
            out.push_str("    }\n");
        }
        if let Some(u) = &meta.user {
            out.push_str(&format!("    user {}\n", styx_str(u)));
        }
        if let Some(w) = &meta.workdir {
            out.push_str(&format!("    workdir {}\n", styx_str(w)));
        }
        if let Some(ep) = &meta.entrypoint {
            let items: Vec<String> = ep
                .iter()
                .map(|s| styx_str(&escape_placeholders(s)))
                .collect();
            out.push_str(&format!("    entrypoint ({})\n", items.join(" ")));
        }
        if let Some(cmd) = &meta.cmd {
            let items: Vec<String> = cmd
                .iter()
                .map(|s| styx_str(&escape_placeholders(s)))
                .collect();
            out.push_str(&format!("    command ({})\n", items.join(" ")));
        }
        if !meta.expose.is_empty() {
            let items: Vec<String> = meta.expose.iter().map(|s| styx_str(s)).collect();
            out.push_str(&format!("    expose ({})\n", items.join(" ")));
        }
        if !meta.volumes.is_empty() {
            let items: Vec<String> = meta.volumes.iter().map(|s| styx_str(s)).collect();
            out.push_str(&format!("    volumes ({})\n", items.join(" ")));
        }
        if !meta.labels.is_empty() {
            out.push_str("    labels {\n");
            for (k, v) in &meta.labels {
                out.push_str(&format!(
                    "      {} {}\n",
                    styx_str(k),
                    styx_str(&escape_placeholders(v))
                ));
            }
            out.push_str("    }\n");
        }
        if let Some(sig) = &meta.stop_signal {
            out.push_str(&format!("    stop_signal {}\n", styx_str(sig)));
        }
        if let Some(sh) = &meta.shell {
            let items: Vec<String> = sh.iter().map(|s| styx_str(s)).collect();
            out.push_str(&format!("    shell ({})\n", items.join(" ")));
        }
        if let Some(hc) = &meta.healthcheck {
            match hc {
                HealthcheckEmit::None => out.push_str("    healthcheck @none\n"),
                HealthcheckEmit::Check {
                    exec,
                    script,
                    interval,
                    timeout,
                    start_period,
                    start_interval,
                    retries,
                } => {
                    out.push_str("    healthcheck {\n");
                    if let Some(argv) = exec {
                        let items: Vec<String> = argv
                            .iter()
                            .map(|s| styx_str(&escape_placeholders(s)))
                            .collect();
                        out.push_str(&format!("      run @exec({})\n", items.join(" ")));
                    } else if let Some(sc) = script {
                        out.push_str(&format!("      run {}\n", styx_str(sc)));
                    }
                    if let Some(v) = interval {
                        out.push_str(&format!("      interval {}\n", styx_str(v)));
                    }
                    if let Some(v) = timeout {
                        out.push_str(&format!("      timeout {}\n", styx_str(v)));
                    }
                    if let Some(v) = start_period {
                        out.push_str(&format!("      start_period {}\n", styx_str(v)));
                    }
                    if let Some(v) = start_interval {
                        out.push_str(&format!("      start_interval {}\n", styx_str(v)));
                    }
                    if let Some(r) = retries {
                        out.push_str(&format!("      retries {r}\n"));
                    }
                    out.push_str("    }\n");
                }
            }
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");
    emit_comments(&mut out, "", &df.trailing_comments);
    Ok(out)
}

#[derive(Debug, Clone)]
enum StageBase {
    None,
    Part(String),
    Image(String),
}

#[derive(Debug, Clone)]
enum HealthcheckEmit {
    None,
    Check {
        exec: Option<Vec<String>>,
        script: Option<String>,
        interval: Option<String>,
        timeout: Option<String>,
        start_period: Option<String>,
        start_interval: Option<String>,
        retries: Option<u32>,
    },
}

struct StageImageState {
    base: StageBase,
    add_parts: Vec<String>,
    used_args: BTreeSet<String>,
    env: IndexMap<String, String>,
    user: Option<String>,
    workdir: Option<String>,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    expose: Vec<String>,
    volumes: Vec<String>,
    labels: IndexMap<String, String>,
    stop_signal: Option<String>,
    shell: Option<Vec<String>>,
    healthcheck: Option<HealthcheckEmit>,
    comments: Vec<String>,
    platform_hint: Option<String>,
}

fn format_copy_rhs(
    sources: &[String],
    chmod: Option<&str>,
    chown: Option<&str>,
    heredoc: Option<&str>,
) -> String {
    if let Some(content) = heredoc {
        let mut fields = vec![format!(
            "content {}",
            styx_str(&escape_placeholders(content))
        )];
        if let Some(m) = chmod {
            fields.push(format!("mode {}", styx_str(m)));
        }
        if let Some(o) = chown {
            fields.push(format!("owner {}", styx_str(o)));
        }
        return format!("@text{{ {} }}", fields.join(", "));
    }
    let norm_srcs: Vec<String> = sources
        .iter()
        .map(|s| {
            let trimmed = s.trim_start_matches("./");
            if trimmed.is_empty() || trimmed == "." {
                "**".to_owned()
            } else if trimmed.ends_with('/') {
                format!("{trimmed}**")
            } else {
                trimmed.to_owned()
            }
        })
        .collect();
    if chmod.is_none() && chown.is_none() {
        if norm_srcs.len() == 1 {
            return styx_str(&norm_srcs[0]);
        }
        let seq: Vec<String> = norm_srcs.iter().map(|s| styx_str(s)).collect();
        return format!("({})", seq.join(" "));
    }
    let from_val = if norm_srcs.len() == 1 {
        styx_str(&norm_srcs[0])
    } else {
        let seq: Vec<String> = norm_srcs.iter().map(|s| styx_str(s)).collect();
        format!("({})", seq.join(" "))
    };
    let mut fields = vec![format!("from {from_val}")];
    if let Some(m) = chmod {
        fields.push(format!("mode {}", styx_str(m)));
    }
    if let Some(o) = chown {
        fields.push(format!("owner {}", styx_str(o)));
    }
    format!("@file{{ {} }}", fields.join(", "))
}

fn build_stage_copy_script(
    sources: &[String],
    abs_dest: &str,
    chmod: Option<&str>,
    chown: Option<&str>,
) -> String {
    let trimmed_dest = abs_dest.trim_start_matches('/');
    let target = if trimmed_dest.is_empty() {
        "/out".to_owned()
    } else {
        format!("/out/{trimmed_dest}")
    };
    let mut lines = Vec::new();
    let dest_is_dir = abs_dest.ends_with('/') || sources.len() > 1;
    if dest_is_dir {
        lines.push(format!("mkdir -p '{target}'"));
    } else if let Some(parent) = Path::new(&target).parent() {
        lines.push(format!("mkdir -p '{}'", parent.display()));
    }
    for s in sources {
        if s.ends_with('/') {
            lines.push(format!("cp -a '{s}.' '{target}'"));
        } else {
            lines.push(format!("cp -a '{s}' '{target}'"));
        }
    }
    if let Some(m) = chmod {
        lines.push(format!("chmod -R '{m}' '{target}'"));
    }
    if let Some(o) = chown {
        lines.push(format!("chown -R '{o}' '{target}'"));
    }
    lines.join(" && ")
}

/// Normalized filesystem entry compared across two images, ignoring
/// modification times and layer boundaries
/// ([spec:ars:req:build.import.equivalent]).
// [spec:ars:req:build.import.equivalent]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparableFile {
    pub kind: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub target: Option<String>,
    pub content_sha256: Option<String>,
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

/// Flattened filesystem + configuration snapshot of a built image for
/// equivalence comparison ([spec:ars:req:build.import.equivalent]).
// [spec:ars:req:build.import.equivalent]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageSnapshot {
    pub files: BTreeMap<String, ComparableFile>,
    pub config: OciContainerConfig,
}

impl ImageSnapshot {
    /// Load an [`ImageSnapshot`] from a Docker/OCI image tar (`--oci` or
    /// `docker save`) ([spec:ars:req:build.import.equivalent]).
    // [spec:ars:req:build.import.equivalent]
    pub fn from_oci_tar(tar_path: &Path) -> Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "arsonist-snap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir)?;
        let res = (|| -> Result<Self> {
            let mut ar = tar::Archive::new(fs::File::open(tar_path)?);
            ar.unpack(&dir)?;

            // Read Docker `manifest.json` (present in both `docker save` and `--oci`).
            let manifest_raw = fs::read(dir.join("manifest.json"))
                .with_context(|| format!("missing manifest.json in {}", tar_path.display()))?;
            let entries: Vec<serde_json::Value> = serde_json::from_slice(&manifest_raw)?;
            let first = entries.first().context("empty manifest.json")?;
            let cfg_rel = first["Config"]
                .as_str()
                .context("manifest.json missing Config")?;
            let cfg_bytes = fs::read(dir.join(cfg_rel))?;
            let oci_cfg: OciImageConfig = serde_json::from_slice(&cfg_bytes)?;

            let layer_rels: Vec<std::path::PathBuf> = first["Layers"]
                .as_array()
                .context("manifest.json missing Layers")?
                .iter()
                .filter_map(|v| v.as_str().map(|s| dir.join(s)))
                .collect();

            let files = if layer_rels.is_empty() {
                BTreeMap::new()
            } else {
                let plan = layers::plan(&layer_rels)?;
                let mut flat = Vec::new();
                layers::write_tar(&layer_rels, &plan, &mut flat)?;
                snapshot_from_flat_tar(flat.as_slice())?
            };
            Ok(Self {
                files,
                config: oci_cfg.config,
            })
        })();
        let _ = fs::remove_dir_all(&dir);
        res
    }
}

/// Parse a flattened rootfs tar into a comparable file map (ignoring mtimes).
// [spec:ars:req:build.import.equivalent]
pub fn snapshot_from_flat_tar(reader: impl Read) -> Result<BTreeMap<String, ComparableFile>> {
    let mut ar = tar::Archive::new(reader);
    let mut files = BTreeMap::new();
    for entry in ar.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path()?.to_string_lossy().into_owned();
        let Some(path) = canonical_path(&raw_path) else {
            continue;
        };
        let etype = entry.header().entry_type();
        let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
        let uid = entry.header().uid().unwrap_or(0) as u32;
        let gid = entry.header().gid().unwrap_or(0) as u32;
        let target = entry.link_name()?.map(|p| p.to_string_lossy().into_owned());
        let mut xattrs = BTreeMap::new();
        if let Ok(Some(exts)) = entry.pax_extensions() {
            for ext in exts.flatten() {
                if let Ok(key) = ext.key()
                    && let Some(attr) = key.strip_prefix("SCHILY.xattr.")
                {
                    xattrs.insert(attr.to_owned(), ext.value_bytes().to_vec());
                }
            }
        }
        let (kind, content_sha256) = match etype {
            EntryType::Regular | EntryType::Continuous => {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                ("file".to_owned(), Some(sha256_hex(&buf)))
            }
            EntryType::Directory => ("dir".to_owned(), None),
            EntryType::Symlink => ("symlink".to_owned(), None),
            EntryType::Link => ("hardlink".to_owned(), None),
            EntryType::Char => ("char".to_owned(), None),
            EntryType::Block => ("block".to_owned(), None),
            EntryType::Fifo => ("fifo".to_owned(), None),
            _ => continue,
        };
        files.insert(
            path,
            ComparableFile {
                kind,
                mode,
                uid,
                gid,
                target,
                content_sha256,
                xattrs,
            },
        );
    }
    Ok(files)
}

/// Compare two [`ImageSnapshot`]s for file equivalence (types, modes, owners,
/// link targets, xattrs, content — ignoring mtime and layer splits) and
/// configuration equivalence, optionally ignoring `volatile_paths` that differ
/// between two of Docker's own builds ([spec:ars:req:build.import.equivalent]).
// [spec:ars:req:build.import.equivalent]
pub fn compare_images(
    expected: &ImageSnapshot,
    actual: &ImageSnapshot,
    volatile_paths: &BTreeSet<String>,
) -> Result<()> {
    let mut diffs = Vec::new();
    let all_paths: BTreeSet<&str> = expected
        .files
        .keys()
        .chain(actual.files.keys())
        .map(String::as_str)
        .filter(|p| !volatile_paths.contains(*p))
        .collect();

    for path in all_paths {
        match (expected.files.get(path), actual.files.get(path)) {
            (Some(a), Some(b)) if a != b => {
                diffs.push(format!("file `/{path}` differs: expected {a:?}, got {b:?}"));
            }
            (Some(a), None) => {
                // Ignore auto-synthesized ancestor directories when children match.
                if a.kind == "dir"
                    && a.mode == 0o755
                    && a.uid == 0
                    && a.gid == 0
                    && a.xattrs.is_empty()
                {
                    let prefix = format!("{path}/");
                    if actual.files.keys().any(|k| k.starts_with(&prefix)) {
                        continue;
                    }
                }
                diffs.push(format!("missing file `/{path}` ({:?})", a.kind));
            }
            (None, Some(b)) => {
                if b.kind == "dir"
                    && b.mode == 0o755
                    && b.uid == 0
                    && b.gid == 0
                    && b.xattrs.is_empty()
                {
                    let prefix = format!("{path}/");
                    if expected.files.keys().any(|k| k.starts_with(&prefix)) {
                        continue;
                    }
                }
                diffs.push(format!("unexpected file `/{path}` ({:?})", b.kind));
            }
            _ => {}
        }
    }

    if normalize_config(&expected.config) != normalize_config(&actual.config) {
        diffs.push(format!(
            "image config differs:\n  expected: {:?}\n  actual:   {:?}",
            normalize_config(&expected.config),
            normalize_config(&actual.config)
        ));
    }

    if !diffs.is_empty() {
        bail!("images are not equivalent:\n  {}", diffs.join("\n  "));
    }
    Ok(())
}

fn normalize_config(c: &OciContainerConfig) -> OciContainerConfig {
    let mut out = c.clone();
    out.on_build = None;
    if out.env.as_ref().is_some_and(Vec::is_empty) {
        out.env = None;
    }
    if out.user.as_deref() == Some("") {
        out.user = None;
    }
    if out.working_dir.as_deref() == Some("") || out.working_dir.as_deref() == Some("/") {
        out.working_dir = None;
    }
    if out.exposed_ports.as_ref().is_some_and(BTreeMap::is_empty) {
        out.exposed_ports = None;
    }
    if out.volumes.as_ref().is_some_and(BTreeMap::is_empty) {
        out.volumes = None;
    }
    if out.labels.as_ref().is_some_and(BTreeMap::is_empty) {
        out.labels = None;
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use anyhow::ensure;
    use arsonist_oci::registry::Credentials;

    use super::*;
    use crate::host::BareHost;
    use crate::image::{BuildRequest, run_build};
    use crate::lock::UpdateMode;
    use crate::parse_recipe_str;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    // [spec:ars:req:build.import/test]
    #[test]
    fn import_converts_repo_dockerfiles_and_refuses_bad() -> Result<()> {
        struct Facts {
            kernel_dockerfile_converts_and_parses: bool,
            qemu_dockerfile_converts_and_parses: bool,
            garage_dockerfile_converts_and_parses: bool,
            comments_kept_beside_instructions: bool,
            target_selects_single_stage: bool,
            unused_leaves_emitted_as_images: bool,
            onbuild_refused_with_line: bool,
            custom_syntax_refused_with_line: bool,
            windows_escape_and_from_refused: bool,
            unknown_flag_refused_with_line: bool,
        }

        fn produce() -> Facts {
            let root = repo_root();

            let kernel_styx =
                import_dockerfile_path(&root.join("kernel/Dockerfile"), None).unwrap();
            let kernel_dockerfile_converts_and_parses =
                parse_recipe_str(&root.join("kernel/image.styx"), &kernel_styx).is_ok()
                    && kernel_styx.contains("runs_on @builder")
                    && kernel_styx.contains("base @none");

            let qemu_styx =
                import_dockerfile_path(&root.join("scripts/qemu/Dockerfile"), None).unwrap();
            let qemu_dockerfile_converts_and_parses =
                parse_recipe_str(&root.join("scripts/qemu/image.styx"), &qemu_styx).is_ok()
                    && qemu_styx.contains("IMAGE_VAR");

            let garage_styx =
                import_dockerfile_path(&root.join("crates/garage-setup/Dockerfile"), None).unwrap();
            let garage_dockerfile_converts_and_parses =
                parse_recipe_str(&root.join("crates/garage-setup/image.styx"), &garage_styx)
                    .is_ok()
                    && garage_styx.contains("65532:65532")
                    && garage_styx.contains("/garage-setup");

            let comments_kept_beside_instructions = kernel_styx.contains("// The guests' kernel:")
                && kernel_styx.contains("// Kept equal to firecracker::VERSION");

            let multi = r#"
FROM alpine:3.20 AS base
RUN echo base

FROM base AS leaf_a
ENV WHO=a

FROM base AS leaf_b
ENV WHO=b
"#;
            let all_leaves = import_dockerfile(multi, None).unwrap();
            let parsed_all = parse_recipe_str(Path::new("m.styx"), &all_leaves).unwrap();
            let unused_leaves_emitted_as_images = parsed_all.recipe.images.contains_key("leaf_a")
                && parsed_all.recipe.images.contains_key("leaf_b")
                && !parsed_all.recipe.images.contains_key("base");

            let targeted = import_dockerfile(multi, Some("leaf_a")).unwrap();
            let parsed_tgt = parse_recipe_str(Path::new("m.styx"), &targeted).unwrap();
            let target_selects_single_stage = parsed_tgt.recipe.images.len() == 1
                && parsed_tgt.recipe.images.contains_key("leaf_a");

            let e_onbuild = import_dockerfile("FROM alpine:3.20\nONBUILD RUN echo x\n", None)
                .unwrap_err()
                .to_string();
            let onbuild_refused_with_line =
                e_onbuild.contains("line 2") && e_onbuild.contains("ONBUILD");

            let e_syntax =
                import_dockerfile("# syntax=example.org/weird:1\nFROM alpine:3.20\n", None)
                    .unwrap_err()
                    .to_string();
            let custom_syntax_refused_with_line =
                e_syntax.contains("line 1") && e_syntax.contains("syntax");

            let e_win1 = import_dockerfile("# escape=`\nFROM alpine:3.20\n", None)
                .unwrap_err()
                .to_string();
            let e_win2 =
                import_dockerfile("FROM mcr.microsoft.com/windows/nanoserver:ltsc2022\n", None)
                    .unwrap_err()
                    .to_string();
            let windows_escape_and_from_refused = e_win1.contains("line 1")
                && e_win1.contains("Windows")
                && e_win2.contains("line 1")
                && e_win2.contains("Windows");

            let e_flag = import_dockerfile("FROM alpine:3.20\nCOPY --bogus a /b\n", None)
                .unwrap_err()
                .to_string();
            let unknown_flag_refused_with_line =
                e_flag.contains("line 2") && e_flag.contains("--bogus");

            Facts {
                kernel_dockerfile_converts_and_parses,
                qemu_dockerfile_converts_and_parses,
                garage_dockerfile_converts_and_parses,
                comments_kept_beside_instructions,
                target_selects_single_stage,
                unused_leaves_emitted_as_images,
                onbuild_refused_with_line,
                custom_syntax_refused_with_line,
                windows_escape_and_from_refused,
                unknown_flag_refused_with_line,
            }
        }

        fn check(
            Facts {
                kernel_dockerfile_converts_and_parses,
                qemu_dockerfile_converts_and_parses,
                garage_dockerfile_converts_and_parses,
                comments_kept_beside_instructions,
                target_selects_single_stage,
                unused_leaves_emitted_as_images,
                onbuild_refused_with_line,
                custom_syntax_refused_with_line,
                windows_escape_and_from_refused,
                unknown_flag_refused_with_line,
            }: Facts,
        ) -> Result<()> {
            ensure!(kernel_dockerfile_converts_and_parses);
            ensure!(qemu_dockerfile_converts_and_parses);
            ensure!(garage_dockerfile_converts_and_parses);
            ensure!(comments_kept_beside_instructions);
            ensure!(target_selects_single_stage);
            ensure!(unused_leaves_emitted_as_images);
            ensure!(onbuild_refused_with_line);
            ensure!(custom_syntax_refused_with_line);
            ensure!(windows_escape_and_from_refused);
            ensure!(unknown_flag_refused_with_line);
            Ok(())
        }

        check(produce())
    }

    // [spec:ars:req:build.import.equivalent/test]
    #[test]
    fn imported_images_match_files_and_config_equivalence() -> Result<()> {
        struct Facts {
            all_instructions_convert_and_build: bool,
            built_oci_matches_expected_files_and_config: bool,
            mode_owner_xattr_and_config_diffs_detected: bool,
        }

        fn produce() -> Facts {
            let td =
                std::env::temp_dir().join(format!("arsonist-import-eq-{}", std::process::id()));
            let _ = fs::remove_dir_all(&td);
            fs::create_dir_all(&td).unwrap();
            fs::write(td.join("app.bin"), b"binary-data").unwrap();
            fs::write(td.join("cfg.toml"), b"port = 8080\n").unwrap();

            // Exercises every non-RUN instruction & flag that converts cleanly
            // into a scratch-based OCI image without needing network access.
            let df = r#"# syntax=docker/dockerfile:1
# Comprehensive Dockerfile covering config + file instructions
FROM scratch
WORKDIR /opt/app
COPY --chmod=0755 --chown=1000:1000 app.bin /opt/app/app.bin
COPY cfg.toml ./cfg.toml
COPY <<EOF /etc/greeting
hello-from-heredoc
EOF
ENV APP_ENV=production PORT=8080
LABEL org.example.tier="web"
MAINTAINER team@example.org
EXPOSE 8080/tcp
VOLUME ["/var/data"]
USER 1000:1000
STOPSIGNAL SIGINT
SHELL ["/bin/sh", "-c"]
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/opt/app/app.bin", "--health"]
ENTRYPOINT ["/opt/app/app.bin"]
CMD ["--serve"]
"#;
            let styx = import_dockerfile(df, None).unwrap();
            let recipe_path = td.join("image.styx");
            fs::write(&recipe_path, &styx).unwrap();
            let oci_out = td.join("out.tar");
            let req = BuildRequest {
                recipe_path,
                images: vec![],
                platforms: vec![],
                args: BTreeMap::new(),
                secrets: BTreeMap::new(),
                tags: vec!["local/eq-test:v1".into()],
                locked: false,
                update: UpdateMode::None,
                rebuilds: vec![],
                plan_only: false,
                jobs: Some(2),
                in_place: false,
                push: false,
                load: false,
                oci_out: Some(oci_out.clone()),
                files_out: None,
                local_store_dir: Some(td.join("store")),
            };
            let built = run_build(&req, &BareHost, Credentials::default());
            let all_instructions_convert_and_build = built.is_ok() && oci_out.exists();

            let actual = ImageSnapshot::from_oci_tar(&oci_out).unwrap();
            let expected = ImageSnapshot {
                files: BTreeMap::from([
                    (
                        "opt/app/app.bin".into(),
                        ComparableFile {
                            kind: "file".into(),
                            mode: 0o755,
                            uid: 1000,
                            gid: 1000,
                            target: None,
                            content_sha256: Some(sha256_hex(b"binary-data")),
                            xattrs: BTreeMap::new(),
                        },
                    ),
                    (
                        "opt/app/cfg.toml".into(),
                        ComparableFile {
                            kind: "file".into(),
                            mode: 0o644,
                            uid: 0,
                            gid: 0,
                            target: None,
                            content_sha256: Some(sha256_hex(b"port = 8080\n")),
                            xattrs: BTreeMap::new(),
                        },
                    ),
                    (
                        "etc/greeting".into(),
                        ComparableFile {
                            kind: "file".into(),
                            mode: 0o644,
                            uid: 0,
                            gid: 0,
                            target: None,
                            content_sha256: Some(sha256_hex(b"hello-from-heredoc\n")),
                            xattrs: BTreeMap::new(),
                        },
                    ),
                ]),
                config: actual.config.clone(),
            };
            let built_oci_matches_expected_files_and_config =
                compare_images(&expected, &actual, &BTreeSet::new()).is_ok()
                    && actual.config.user.as_deref() == Some("1000:1000")
                    && actual.config.working_dir.as_deref() == Some("/opt/app")
                    && actual.config.stop_signal.as_deref() == Some("SIGINT")
                    && actual.config.entrypoint == Some(vec!["/opt/app/app.bin".into()])
                    && actual.config.cmd == Some(vec!["--serve".into()])
                    && actual.config.env.as_deref().unwrap_or(&[]).iter().any(|e| {
                        e == "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                    });

            let mut bad_mode = actual.clone();
            bad_mode.files.get_mut("opt/app/app.bin").unwrap().mode = 0o644;
            let mut bad_owner = actual.clone();
            bad_owner.files.get_mut("opt/app/app.bin").unwrap().uid = 0;
            let mut bad_xattr = actual.clone();
            bad_xattr
                .files
                .get_mut("opt/app/app.bin")
                .unwrap()
                .xattrs
                .insert("user.tag".into(), b"1".to_vec());
            let mut bad_cfg = actual.clone();
            bad_cfg.config.stop_signal = Some("SIGTERM".into());

            let mode_owner_xattr_and_config_diffs_detected =
                compare_images(&actual, &bad_mode, &BTreeSet::new()).is_err()
                    && compare_images(&actual, &bad_owner, &BTreeSet::new()).is_err()
                    && compare_images(&actual, &bad_xattr, &BTreeSet::new()).is_err()
                    && compare_images(&actual, &bad_cfg, &BTreeSet::new()).is_err();

            let _ = fs::remove_dir_all(&td);
            Facts {
                all_instructions_convert_and_build,
                built_oci_matches_expected_files_and_config,
                mode_owner_xattr_and_config_diffs_detected,
            }
        }

        fn check(
            Facts {
                all_instructions_convert_and_build,
                built_oci_matches_expected_files_and_config,
                mode_owner_xattr_and_config_diffs_detected,
            }: Facts,
        ) -> Result<()> {
            ensure!(all_instructions_convert_and_build);
            ensure!(built_oci_matches_expected_files_and_config);
            ensure!(mode_owner_xattr_and_config_diffs_detected);
            Ok(())
        }

        check(produce())
    }

    #[test]
    fn import_handles_donor_stages_and_arg_from_placeholders() -> Result<()> {
        let df = r#"# syntax=docker/dockerfile:1
ARG BASE=ubuntu:24.04

FROM foundationdb/foundationdb:7.4.11@sha256:1111111111111111111111111111111111111111111111111111111111111111 AS fdb-client

FROM ${BASE} AS builder
COPY --from=fdb-client /usr/lib/libfdb_c.so /usr/lib/libfdb_c.so
RUN echo built > /usr/local/bin/app

FROM ${BASE}
SHELL ["/bin/sh", "-c"]
COPY --from=fdb-client /usr/lib/libfdb_c.so /usr/lib/libfdb_c.so
COPY --from=builder /usr/local/bin/app /usr/local/bin/app
ENTRYPOINT ["/usr/local/bin/app"]
"#;
        let styx = import_dockerfile(df, None)?;
        ensure!(
            styx.contains("@image\"{BASE}\""),
            "expected {{BASE}} placeholder in:\n{styx}"
        );
        ensure!(
            !styx.contains("${BASE}"),
            "literal ${{BASE}} leaked into:\n{styx}"
        );
        ensure!(
            styx.contains("from @image\"foundationdb/foundationdb:7.4.11@sha256:1111"),
            "expected donor-stage @fetch in:\n{styx}"
        );
        ensure!(
            styx.contains("\"usr/lib/libfdb_c.so\""),
            "expected relative archive path in @fetch:\n{styx}"
        );
        ensure!(
            styx.contains("with (builder-fetch-1)"),
            "expected builder RUN to mount donor fetch via with:\n{styx}"
        );

        let td = std::env::temp_dir().join(format!("arsonist-import-donor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td)?;
        let recipe_path = td.join("image.styx");
        fs::write(&recipe_path, &styx)?;
        let parsed = parse_recipe_str(&recipe_path, &styx)
            .map_err(|d| anyhow::anyhow!("parse failed: {d:?}"))?;
        ensure!(parsed.recipe.args.contains_key("BASE"));
        let check = crate::validate::check_recipe(
            &recipe_path,
            &BTreeMap::new(),
            &[],
            &[],
            "linux",
            "amd64",
        );
        let _ = fs::remove_dir_all(&td);
        ensure!(
            check.is_ok(),
            "imported recipe failed check_recipe: {:?}\n{styx}",
            check.err()
        );
        Ok(())
    }

    #[test]
    fn import_inherits_workdir_env_parts_and_resolves_stage_out_base() -> Result<()> {
        let df = r#"# syntax=docker/dockerfile:1
FROM foundationdb/foundationdb:7.4.11@sha256:1111111111111111111111111111111111111111111111111111111111111111 AS fdb-client
FROM denoland/deno:bin-2.2.0@sha256:2222222222222222222222222222222222222222222222222222222222222222 AS deno

FROM debian:bookworm-slim AS toolchain
ENV CARGO_HOME=/cargo
RUN echo toolchain-setup
WORKDIR /build
COPY --from=fdb-client /usr/lib/libfdb_c.so /usr/local/lib/

FROM toolchain AS build
COPY . .
RUN mkdir -p /out && echo bin > /out/app

FROM debian:bookworm-slim AS agent
RUN echo agent-base
COPY --from=deno /deno /usr/local/bin/deno
COPY --from=build /out/app /usr/local/bin/app

FROM toolchain AS builder
COPY --from=agent /usr/local/bin/deno /usr/local/bin/app /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/app"]
"#;
        let styx = import_dockerfile(df, None)?;
        ensure!(
            styx.contains("\"/build/\" \"**\""),
            "expected inherited WORKDIR /build on COPY . .:\n{styx}"
        );
        ensure!(
            styx.contains("workdir \"/build\""),
            "expected inherited workdir /build on child RUN:\n{styx}"
        );
        ensure!(
            styx.contains("\"CARGO_HOME\" \"/cargo\""),
            "expected inherited ENV CARGO_HOME on child stage:\n{styx}"
        );
        ensure!(
            styx.contains("with (toolchain-fetch-2)"),
            "expected build RUN to inherit toolchain-fetch-2 via with:\n{styx}"
        );
        ensure!(
            !styx.contains("@image\"toolchain\""),
            "local stage name must not become @image\"toolchain\":\n{styx}"
        );
        ensure!(
            styx.contains("on toolchain-step-1\n    with (build-step-2)"),
            "expected agent COPY --from=build /out/app to run on toolchain-step-1 with build-step-2:\n{styx}"
        );
        ensure!(
            styx.contains("on agent-step-1\n    with (agent-fetch-2 agent-copy-3)"),
            "expected builder COPY --from=agent to mount agent's trailing parts via with:\n{styx}"
        );

        let td =
            std::env::temp_dir().join(format!("arsonist-import-multistage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td)?;
        let recipe_path = td.join("image.styx");
        fs::write(&recipe_path, &styx)?;
        let report = crate::validate::check_recipe(
            &recipe_path,
            &BTreeMap::new(),
            &[],
            &[],
            "linux",
            "amd64",
        )
        .map_err(|d| anyhow::anyhow!("check_recipe failed: {d:?}\n{styx}"))?;
        let _ = fs::remove_dir_all(&td);
        ensure!(
            report.warnings.is_empty(),
            "expected zero unused-part warnings, got {:?}\n{styx}",
            report.warnings
        );
        Ok(())
    }
}
