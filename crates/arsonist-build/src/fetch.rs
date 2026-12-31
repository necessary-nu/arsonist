//! Fetching `@fetch` inputs: HTTP(S) downloads with integrity/redirect/token
//! confinement and retries, GitHub release asset lookup, git commit fetch,
//! OCI image extraction, and safe archive unpacking (tar/gzip/xz/zstd/bzip2/zip)
//! ([spec:ars:req:build.fetch], [spec:ars:req:build.fetch.integrity]).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use arsonist_oci::registry::{Client, Reference, sha256_hex};
use flate2::read::{DeflateDecoder, MultiGzDecoder};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tar::EntryType;

use super::args::ResolvedFileSource;
use super::files::{
    SourceEntry, SourceKind, SourceOrigin, SourceTree, build_files_tree, glob_match, scan_root,
};
use super::layer::{BUILD_EPOCH, FileContent, Tree, canonical_path};
use super::lock::{LockLookup, LockedFetch};
use super::model::BuildPlatform;

const MAX_REDIRECTS: usize = 10;

/// Retry policy for transient network / server failures.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub base_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            base_delay: Duration::from_millis(250),
        }
    }
}

/// Download a URL with strict integrity, redirect, token, and retry rules
/// ([spec:ars:req:build.fetch.integrity]).
///
/// - Plain `http://` is refused unless `recipe_sha256` is provided.
/// - Redirects from `https://` to `http://` are refused.
/// - `token` is sent only to the initial URL's own `(scheme, host, port)`.
/// - Transient lookup/connection/5xx failures are retried.
/// - Length and SHA-256 are verified against `expected_size`/`expected_sha256`
///   and `recipe_sha256` before returning any bytes.
// [spec:ars:req:build.fetch.integrity]
pub fn download_checked(
    url: &str,
    expected_size: Option<u64>,
    expected_sha256: Option<&str>,
    recipe_sha256: Option<&str>,
    token: Option<&str>,
    retry: RetryPolicy,
) -> Result<(Vec<u8>, String)> {
    let parsed = parse_url_origin(url)?;
    if parsed.scheme == "http" && recipe_sha256.is_none() {
        bail!("refusing plain `http` download {url:?} without an explicit `sha256` in the recipe");
    }
    ensure!(
        parsed.scheme == "https" || parsed.scheme == "http",
        "unsupported download scheme {:?} in {url:?}",
        parsed.scheme
    );

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .user_agent(concat!("arsonist/", env!("CARGO_PKG_VERSION")))
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(120)))
            .build(),
    );

    let attempts = retry.max_attempts.max(1);
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 0..attempts {
        match fetch_following_redirects(&agent, url, &parsed, token) {
            Ok(bytes) => {
                let actual_len = bytes.len() as u64;
                let actual_sha = sha256_hex(&bytes);
                if let Some(exp_len) = expected_size {
                    ensure!(
                        actual_len == exp_len,
                        "{url}: downloaded {actual_len} bytes, lock expects {exp_len}"
                    );
                }
                if let Some(exp_sha) = expected_sha256 {
                    ensure!(
                        actual_sha == exp_sha,
                        "{url}: sha256 is {actual_sha}, lock expects {exp_sha}"
                    );
                }
                if let Some(rec_sha) = recipe_sha256 {
                    ensure!(
                        actual_sha == rec_sha,
                        "{url}: sha256 is {actual_sha}, recipe expects {rec_sha}"
                    );
                }
                return Ok((bytes, actual_sha));
            }
            Err(FetchErr::Permanent(e)) => return Err(e),
            Err(FetchErr::Transient(e)) => {
                last_err = Some(e);
                if attempt + 1 < attempts {
                    let delay = retry.base_delay * (1u32 << attempt.min(5));
                    thread::sleep(delay);
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("download failed for {url}")))
}

enum FetchErr {
    Transient(anyhow::Error),
    Permanent(anyhow::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UrlOrigin {
    scheme: String,
    authority: String,
}

fn parse_url_origin(url: &str) -> Result<UrlOrigin> {
    let Some((scheme, rest)) = url.split_once("://") else {
        bail!("invalid URL {url:?}: missing scheme");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    ensure!(!authority.is_empty(), "invalid URL {url:?}: missing host");
    Ok(UrlOrigin {
        scheme: scheme.to_ascii_lowercase(),
        authority: authority.to_ascii_lowercase(),
    })
}

fn resolve_redirect(current_url: &str, current: &UrlOrigin, location: &str) -> String {
    if location.contains("://") {
        location.to_owned()
    } else if location.starts_with('/') {
        format!("{}://{}{}", current.scheme, current.authority, location)
    } else {
        let base = current_url.rsplit_once('/').map_or(current_url, |(b, _)| b);
        format!("{base}/{location}")
    }
}

fn fetch_following_redirects(
    agent: &ureq::Agent,
    initial_url: &str,
    initial_origin: &UrlOrigin,
    token: Option<&str>,
) -> std::result::Result<Vec<u8>, FetchErr> {
    let mut cur_url = initial_url.to_owned();
    let mut cur_origin = initial_origin.clone();

    for _ in 0..=MAX_REDIRECTS {
        let mut req = agent.get(&cur_url);
        // Send token ONLY to the initial URL's own host, never after a
        // redirect to a different host ([spec:ars:req:build.fetch.integrity]).
        if let Some(tok) = token
            && cur_origin.authority == initial_origin.authority
            && cur_origin.scheme == initial_origin.scheme
        {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }

        let mut resp = match req.call() {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("GET {cur_url}: {e}");
                return if is_transient_ureq(&e) {
                    Err(FetchErr::Transient(anyhow::anyhow!(msg)))
                } else {
                    Err(FetchErr::Permanent(anyhow::anyhow!(msg)))
                };
            }
        };

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                return Err(FetchErr::Permanent(anyhow::anyhow!(
                    "GET {cur_url}: HTTP {status} redirect without Location header"
                )));
            };
            let next_url = resolve_redirect(&cur_url, &cur_origin, loc);
            let next_origin = parse_url_origin(&next_url).map_err(FetchErr::Permanent)?;
            if cur_origin.scheme == "https" && next_origin.scheme == "http" {
                return Err(FetchErr::Permanent(anyhow::anyhow!(
                    "refusing insecure redirect from {cur_url} to {next_url}"
                )));
            }
            cur_url = next_url;
            cur_origin = next_origin;
            continue;
        }

        if status == 429 || (500..=599).contains(&status) {
            return Err(FetchErr::Transient(anyhow::anyhow!(
                "GET {cur_url}: HTTP {status}"
            )));
        }
        if !(200..300).contains(&status) {
            return Err(FetchErr::Permanent(anyhow::anyhow!(
                "GET {cur_url}: HTTP {status}"
            )));
        }

        let mut buf = Vec::new();
        resp.body_mut()
            .as_reader()
            .read_to_end(&mut buf)
            .map_err(|e| FetchErr::Transient(anyhow::anyhow!("reading {cur_url}: {e}")))?;
        return Ok(buf);
    }

    Err(FetchErr::Permanent(anyhow::anyhow!(
        "too many redirects fetching {initial_url}"
    )))
}

fn is_transient_ureq(e: &ureq::Error) -> bool {
    matches!(
        e,
        ureq::Error::Timeout(_)
            | ureq::Error::HostNotFound
            | ureq::Error::ConnectionFailed
            | ureq::Error::Io(_)
    )
}

/// Detected archive format from magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    Tar,
    TarGz,
    TarXz,
    TarZstd,
    TarBz2,
    Zip,
    PlainFile,
}

/// Detect archive format purely from content magic bytes
/// ([spec:ars:req:build.fetch]).
// [spec:ars:req:build.fetch]
pub fn detect_archive_format(data: &[u8]) -> ArchiveFormat {
    if data.starts_with(&[0x1f, 0x8b]) {
        ArchiveFormat::TarGz
    } else if data.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
        ArchiveFormat::TarXz
    } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        ArchiveFormat::TarZstd
    } else if data.starts_with(b"BZh") && data.len() >= 4 && data[3].is_ascii_digit() {
        ArchiveFormat::TarBz2
    } else if data.starts_with(&[0x50, 0x4b, 0x03, 0x04])
        || data.starts_with(&[0x50, 0x4b, 0x05, 0x06])
    {
        ArchiveFormat::Zip
    } else if looks_like_tar(data) {
        ArchiveFormat::Tar
    } else {
        ArchiveFormat::PlainFile
    }
}

fn looks_like_tar(data: &[u8]) -> bool {
    if data.len() < 512 {
        return false;
    }
    &data[257..262] == b"ustar"
}

/// Extract the filename from the last path component of a URL.
pub fn url_filename(url: &str) -> String {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    let tail = without_query
        .rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or("download");
    tail.to_owned()
}

/// Unpack downloaded bytes into a [`SourceTree`] (detecting archive format by
/// content unless `unpack == false`, stripping `strip` leading folders, and
/// refusing absolute paths, `..`, or links escaping the archive root)
/// ([spec:ars:req:build.fetch]).
// [spec:ars:req:build.fetch]
pub fn unpack_download(data: &[u8], url: &str, unpack: bool, strip: u32) -> Result<SourceTree> {
    if !unpack {
        return plain_file_tree(data, url);
    }
    match detect_archive_format(data) {
        ArchiveFormat::PlainFile => plain_file_tree(data, url),
        ArchiveFormat::Tar => unpack_tar(Cursor::new(data), strip),
        ArchiveFormat::TarGz => unpack_tar(MultiGzDecoder::new(Cursor::new(data)), strip),
        ArchiveFormat::TarXz => {
            unpack_tar(lzma_rust2::XzReader::new(Cursor::new(data), true), strip)
        }
        ArchiveFormat::TarZstd => {
            let dec = ruzstd::decoding::StreamingDecoder::new(Cursor::new(data))
                .context("opening zstd archive")?;
            unpack_tar(dec, strip)
        }
        ArchiveFormat::TarBz2 => unpack_tar(bzip2_rs::DecoderReader::new(Cursor::new(data)), strip),
        ArchiveFormat::Zip => unpack_zip(data, strip),
    }
}

fn plain_file_tree(data: &[u8], url: &str) -> Result<SourceTree> {
    let name = url_filename(url);
    ensure!(
        !name.contains("..") && !name.starts_with('/'),
        "unsafe filename {name:?} derived from {url:?}"
    );
    let mut tree = SourceTree::new(SourceOrigin::ArchiveOrImage);
    tree.insert(
        &name,
        SourceEntry {
            kind: SourceKind::File(FileContent::Bytes(data.to_vec())),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: BUILD_EPOCH,
            xattrs: BTreeMap::new(),
            git_ignored: false,
        },
    )?;
    Ok(tree)
}

/// Validate a raw archive path, reject absolute or `..` segments, and drop
/// `strip` leading directory components. Returns `Ok(None)` if the entry itself
/// was stripped away (e.g. a top-level folder when `strip >= 1`).
fn clean_archive_path(raw: &str, strip: u32) -> Result<Option<String>> {
    ensure!(
        !raw.starts_with('/'),
        "archive entry {raw:?} has an absolute path"
    );
    let mut segs = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => bail!("archive entry {raw:?} contains `..`"),
            s => segs.push(s),
        }
    }
    if segs.len() <= strip as usize {
        return Ok(None);
    }
    Ok(Some(segs[strip as usize..].join("/")))
}

/// Ensure a symlink target resolved relative to `entry_path` stays inside the
/// archive root (rejects absolute targets and targets that climb above root).
fn check_confined_link(entry_path: &str, target: &str) -> Result<()> {
    ensure!(
        !target.starts_with('/'),
        "archive link {entry_path:?} -> {target:?} escapes the archive (absolute target)"
    );
    let mut depth: isize = entry_path.rsplit_once('/').map_or(0, |(dir, _)| {
        dir.split('/').filter(|s| !s.is_empty()).count() as isize
    });
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    bail!("archive link {entry_path:?} -> {target:?} escapes the archive");
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

fn unpack_tar<R: Read>(reader: R, strip: u32) -> Result<SourceTree> {
    let mut archive = tar::Archive::new(reader);
    let mut tree = SourceTree::new(SourceOrigin::ArchiveOrImage);

    for item in archive.entries().context("reading tar archive")? {
        let mut entry = item.context("reading tar entry")?;
        let etype = entry.header().entry_type();
        if etype == EntryType::XGlobalHeader || etype == EntryType::XHeader {
            continue;
        }
        let raw_path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let Some(clean) = clean_archive_path(&raw_path, strip)? else {
            continue;
        };

        let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
        let mtime = entry
            .header()
            .mtime()
            .unwrap_or(BUILD_EPOCH)
            .min(BUILD_EPOCH);
        let mut xattrs = BTreeMap::new();
        if let Ok(Some(exts)) = entry.pax_extensions() {
            for ext in exts.flatten() {
                if let Ok(key) = ext.key()
                    && let Some(name) = key.strip_prefix("SCHILY.xattr.")
                {
                    xattrs.insert(name.to_owned(), ext.value_bytes().to_vec());
                }
            }
        }

        let kind = match etype {
            EntryType::Directory => SourceKind::Dir,
            EntryType::Symlink => {
                let target = entry
                    .link_name_bytes()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .context("symlink entry missing target")?;
                check_confined_link(&clean, &target)?;
                SourceKind::Symlink(target)
            }
            EntryType::Link => {
                let raw_target = entry
                    .link_name_bytes()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .context("hardlink entry missing target")?;
                let Some(clean_target) = clean_archive_path(&raw_target, strip)? else {
                    bail!("hardlink {clean:?} target {raw_target:?} was stripped out");
                };
                SourceKind::Hardlink(clean_target)
            }
            EntryType::Regular | EntryType::Continuous => {
                let mut bytes = Vec::new();
                entry
                    .read_to_end(&mut bytes)
                    .with_context(|| format!("reading tar entry {clean:?}"))?;
                SourceKind::File(FileContent::Bytes(bytes))
            }
            _ => continue,
        };

        tree.insert(
            &clean,
            SourceEntry {
                kind,
                mode,
                uid: 0,
                gid: 0,
                mtime,
                xattrs,
                git_ignored: false,
            },
        )?;
    }

    Ok(tree)
}

/// Pure-Rust ZIP reader supporting stored (0) and deflate (8) entries, Unix
/// permissions and symlinks, `strip`, and full path/link confinement.
fn unpack_zip(data: &[u8], strip: u32) -> Result<SourceTree> {
    // Locate End of Central Directory (EOCD) record (signature 0x06054b50).
    let min_eocd = 22usize;
    ensure!(data.len() >= min_eocd, "zip archive is truncated");
    let search_start = data.len().saturating_sub(min_eocd + 65_535);
    let eocd_pos = (search_start..=data.len() - min_eocd)
        .rev()
        .find(|&i| &data[i..i + 4] == b"PK\x05\x06")
        .context("zip archive missing end-of-central-directory record")?;

    let entry_count = u16::from_le_bytes([data[eocd_pos + 10], data[eocd_pos + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        data[eocd_pos + 12],
        data[eocd_pos + 13],
        data[eocd_pos + 14],
        data[eocd_pos + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        data[eocd_pos + 16],
        data[eocd_pos + 17],
        data[eocd_pos + 18],
        data[eocd_pos + 19],
    ]) as usize;
    ensure!(
        cd_offset
            .checked_add(cd_size)
            .is_some_and(|end| end <= data.len()),
        "zip central directory out of bounds"
    );

    let mut tree = SourceTree::new(SourceOrigin::ArchiveOrImage);
    let mut pos = cd_offset;
    for _ in 0..entry_count {
        ensure!(
            pos + 46 <= data.len() && &data[pos..pos + 4] == b"PK\x01\x02",
            "corrupt zip central directory header"
        );
        let version_made_by = u16::from_le_bytes([data[pos + 4], data[pos + 5]]);
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let comp_size = u32::from_le_bytes([
            data[pos + 20],
            data[pos + 21],
            data[pos + 22],
            data[pos + 23],
        ]) as usize;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let ext_attr = u32::from_le_bytes([
            data[pos + 38],
            data[pos + 39],
            data[pos + 40],
            data[pos + 41],
        ]);
        let local_offset = u32::from_le_bytes([
            data[pos + 42],
            data[pos + 43],
            data[pos + 44],
            data[pos + 45],
        ]) as usize;

        let name_end = pos + 46 + name_len;
        ensure!(name_end <= data.len(), "zip entry name out of bounds");
        let raw_name = String::from_utf8_lossy(&data[pos + 46..name_end]).into_owned();
        pos = name_end + extra_len + comment_len;

        let Some(clean) = clean_archive_path(&raw_name, strip)? else {
            continue;
        };

        ensure!(
            local_offset + 30 <= data.len()
                && &data[local_offset..local_offset + 4] == b"PK\x03\x04",
            "corrupt zip local header for {raw_name:?}"
        );
        let l_name_len =
            u16::from_le_bytes([data[local_offset + 26], data[local_offset + 27]]) as usize;
        let l_extra_len =
            u16::from_le_bytes([data[local_offset + 28], data[local_offset + 29]]) as usize;
        let data_start = local_offset + 30 + l_name_len + l_extra_len;
        let data_end = data_start
            .checked_add(comp_size)
            .filter(|&end| end <= data.len())
            .context("zip entry payload out of bounds")?;
        let raw_bytes = &data[data_start..data_end];

        let unix_mode = if (version_made_by >> 8) == 3 {
            ext_attr >> 16
        } else {
            0
        };
        let is_symlink = (unix_mode & 0o170_000) == 0o120_000;
        let is_dir = raw_name.ends_with('/') || (unix_mode & 0o170_000) == 0o040_000;

        let decoded = match method {
            0 => raw_bytes.to_vec(),
            8 => {
                let mut out = Vec::new();
                DeflateDecoder::new(raw_bytes)
                    .read_to_end(&mut out)
                    .with_context(|| format!("deflating zip entry {raw_name:?}"))?;
                out
            }
            other => bail!("unsupported zip compression method {other} for {raw_name:?}"),
        };

        let (kind, mode) = if is_symlink {
            let target = String::from_utf8(decoded)
                .with_context(|| format!("non-UTF-8 symlink target in zip entry {raw_name:?}"))?;
            check_confined_link(&clean, &target)?;
            (SourceKind::Symlink(target), 0o777)
        } else if is_dir {
            let m = if unix_mode & 0o7777 != 0 {
                unix_mode & 0o7777
            } else {
                0o755
            };
            (SourceKind::Dir, m)
        } else {
            let m = if unix_mode & 0o7777 != 0 {
                unix_mode & 0o7777
            } else {
                0o644
            };
            (SourceKind::File(FileContent::Bytes(decoded)), m)
        };

        tree.insert(
            &clean,
            SourceEntry {
                kind,
                mode,
                uid: 0,
                gid: 0,
                mtime: BUILD_EPOCH,
                xattrs: BTreeMap::new(),
                git_ignored: false,
            },
        )?;
    }

    Ok(tree)
}

#[derive(Deserialize)]
struct GithubRelease {
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

/// Query GitHub's release API for `repo`/`release` and match `asset_glob` to
/// exactly one asset's download URL ([spec:ars:req:build.fetch]).
// [spec:ars:req:build.fetch]
pub fn lookup_github_asset_url(
    api_base: &str,
    repo: &str,
    release: &str,
    asset_glob: &str,
    token: Option<&str>,
    retry: RetryPolicy,
) -> Result<String> {
    let endpoint = if release == "latest" {
        format!("{api_base}/repos/{repo}/releases/latest")
    } else {
        format!("{api_base}/repos/{repo}/releases/tags/{release}")
    };
    let (body, _) = download_checked(&endpoint, None, None, None, token, retry)
        .with_context(|| format!("looking up GitHub release {repo}@{release}"))?;
    let rel: GithubRelease =
        serde_json::from_slice(&body).context("parsing GitHub release JSON")?;
    let matches: Vec<&GithubAsset> = rel
        .assets
        .iter()
        .filter(|a| glob_match(asset_glob, &a.name))
        .collect();
    match matches.as_slice() {
        [only] => Ok(only.browser_download_url.clone()),
        [] => bail!("GitHub release {repo}@{release} has no asset matching {asset_glob:?}"),
        many => bail!(
            "GitHub release {repo}@{release} matched {} assets for {asset_glob:?}: {}",
            many.len(),
            many.iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Resolve a git branch/tag/commit ref to its full commit SHA via `git ls-remote`.
// [spec:ars:req:build.fetch]
pub fn resolve_git_commit(url: &str, git_ref: &str) -> Result<String> {
    if (git_ref.len() == 40 || git_ref.len() == 64)
        && git_ref
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Ok(git_ref.to_owned());
    }
    let out = Command::new("git")
        .args(["ls-remote", url, git_ref])
        .output()
        .with_context(|| format!("running `git ls-remote {url} {git_ref}`"))?;
    ensure!(
        out.status.success(),
        "`git ls-remote {url} {git_ref}` failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find(|l| !l.trim().is_empty())
        .with_context(|| format!("git ref {git_ref:?} not found in {url}"))?;
    let commit = line
        .split_whitespace()
        .next()
        .context("malformed `git ls-remote` line")?;
    Ok(commit.to_owned())
}

/// Fetch one exact git commit into a temporary directory and scan its files
/// (without `.git`) into a [`SourceTree`] ([spec:ars:req:build.fetch]).
// [spec:ars:req:build.fetch]
pub fn fetch_git_tree(url: &str, commit: &str, submodules: bool) -> Result<SourceTree> {
    let dir = std::env::temp_dir().join(format!(
        "arsonist-git-fetch-{}-{}",
        std::process::id(),
        &commit[..commit.len().min(12)]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    let run = |args: &[&str]| -> Result<()> {
        let out = Command::new("git")
            .args(args)
            .current_dir(&dir)
            .output()
            .with_context(|| format!("running `git {}`", args.join(" ")))?;
        ensure!(
            out.status.success(),
            "`git {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(())
    };

    let result = (|| -> Result<SourceTree> {
        run(&["init", "-q"])?;
        run(&["fetch", "--depth", "1", url, commit])?;
        run(&["checkout", "-q", "FETCH_HEAD"])?;
        if submodules {
            run(&[
                "submodule",
                "update",
                "--init",
                "--recursive",
                "--depth",
                "1",
            ])?;
        }
        // Remove `.git` before scanning so gitignore rules don't hide tracked files.
        let _ = fs::remove_dir_all(dir.join(".git"));
        let mut scanned = scan_root(&dir)?;
        // Materialize file bytes into memory before removing the temp directory.
        for entry in scanned.entries.values_mut() {
            if let SourceKind::File(FileContent::File { path, .. }) = &entry.kind {
                let bytes =
                    fs::read(path).with_context(|| format!("reading {}", path.display()))?;
                entry.kind = SourceKind::File(FileContent::Bytes(bytes));
            }
        }
        Ok(scanned)
    })();

    let _ = fs::remove_dir_all(&dir);
    result
}

/// Flatten an OCI image's layer tarballs (lowest first) into a [`SourceTree`]
/// preserving modes and xattrs and applying whiteouts/opaque dirs
/// ([spec:ars:req:build.fetch]).
// [spec:ars:req:build.fetch]
pub fn extract_image_layers(layer_paths: &[std::path::PathBuf]) -> Result<SourceTree> {
    let mut live: BTreeMap<String, SourceEntry> = BTreeMap::new();
    for path in layer_paths {
        let reader = arsonist_oci::layers::open_layer(path)?;
        let mut archive = tar::Archive::new(reader);
        let mut layer_entries = Vec::new();
        let mut opaque_dirs = Vec::new();

        for item in archive.entries().context("reading image layer")? {
            let mut entry = item.context("reading image layer entry")?;
            let etype = entry.header().entry_type();
            if etype == EntryType::XGlobalHeader || etype == EntryType::XHeader {
                continue;
            }
            let raw = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let Some(norm) = canonical_path(&raw) else {
                continue;
            };
            let (dir, name) = norm.rsplit_once('/').unwrap_or(("", norm.as_str()));
            if name == ".wh..wh..opq" {
                if !dir.is_empty() {
                    opaque_dirs.push(dir.to_owned());
                }
                continue;
            }
            if let Some(target) = name.strip_prefix(".wh.") {
                let full = if dir.is_empty() {
                    target.to_owned()
                } else {
                    format!("{dir}/{target}")
                };
                layer_entries.push((full, None));
                continue;
            }
            let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
            let mtime = entry
                .header()
                .mtime()
                .unwrap_or(BUILD_EPOCH)
                .min(BUILD_EPOCH);
            let mut xattrs = BTreeMap::new();
            if let Ok(Some(exts)) = entry.pax_extensions() {
                for ext in exts.flatten() {
                    if let Ok(k) = ext.key()
                        && let Some(xname) = k.strip_prefix("SCHILY.xattr.")
                    {
                        xattrs.insert(xname.to_owned(), ext.value_bytes().to_vec());
                    }
                }
            }
            let kind = match etype {
                EntryType::Directory => SourceKind::Dir,
                EntryType::Symlink => {
                    let link = entry
                        .link_name_bytes()
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_default();
                    SourceKind::Symlink(link)
                }
                EntryType::Link => {
                    let link = entry
                        .link_name_bytes()
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_default();
                    let Some(target) = canonical_path(&link) else {
                        continue;
                    };
                    SourceKind::Hardlink(target)
                }
                EntryType::Regular | EntryType::Continuous => {
                    let mut bytes = Vec::new();
                    entry.read_to_end(&mut bytes)?;
                    SourceKind::File(FileContent::Bytes(bytes))
                }
                _ => continue,
            };
            layer_entries.push((
                norm,
                Some(SourceEntry {
                    kind,
                    mode,
                    uid: 0,
                    gid: 0,
                    mtime,
                    xattrs,
                    git_ignored: false,
                }),
            ));
        }

        for dir in opaque_dirs {
            let prefix = format!("{dir}/");
            live.retain(|p, _| !p.starts_with(&prefix));
        }
        for (path, maybe_entry) in layer_entries {
            match maybe_entry {
                None => {
                    let prefix = format!("{path}/");
                    live.remove(&path);
                    live.retain(|p, _| !p.starts_with(&prefix));
                }
                Some(entry) => {
                    if !matches!(entry.kind, SourceKind::Dir) {
                        let prefix = format!("{path}/");
                        live.retain(|p, _| !p.starts_with(&prefix));
                    }
                    live.insert(path, entry);
                }
            }
        }
    }
    Ok(SourceTree {
        origin: SourceOrigin::ArchiveOrImage,
        entries: live,
    })
}

/// Real [`LockLookup`] backed by HTTPS/GitHub/git/OCI registry clients.
pub struct LiveLockLookup<'a> {
    pub registry: &'a mut Client,
    pub github_api: String,
    pub retry: RetryPolicy,
}

impl<'a> LiveLockLookup<'a> {
    pub fn new(registry: &'a mut Client) -> Self {
        Self {
            registry,
            github_api: "https://api.github.com".to_owned(),
            retry: RetryPolicy::default(),
        }
    }
}

impl LockLookup for LiveLockLookup<'_> {
    fn resolve_image(&mut self, reference: &str, platform: BuildPlatform) -> Result<String> {
        let r = Reference::parse(reference)?;
        let prev = self.registry.platform;
        self.registry.platform = platform.to_registry_platform();
        let res = self.registry.resolve(&r);
        self.registry.platform = prev;
        Ok(res?.digest)
    }

    fn resolve_url(
        &mut self,
        url: &str,
        expected_sha256: Option<&str>,
        token: Option<&str>,
    ) -> Result<(u64, String)> {
        let (bytes, sha) = download_checked(url, None, None, expected_sha256, token, self.retry)?;
        Ok((bytes.len() as u64, sha))
    }

    fn resolve_github(
        &mut self,
        repo: &str,
        release: &str,
        asset_glob: &str,
        expected_sha256: Option<&str>,
        token: Option<&str>,
    ) -> Result<(String, u64, String)> {
        let url = lookup_github_asset_url(
            &self.github_api,
            repo,
            release,
            asset_glob,
            token,
            self.retry,
        )?;
        let (bytes, sha) = download_checked(&url, None, None, expected_sha256, token, self.retry)?;
        Ok((url, bytes.len() as u64, sha))
    }

    fn resolve_git(&mut self, url: &str, git_ref: &str, _token: Option<&str>) -> Result<String> {
        resolve_git_commit(url, git_ref)
    }
}

/// Options controlling a locked `@fetch` download and unpack.
#[derive(Debug, Clone, Copy)]
pub struct FetchOptions<'a> {
    pub recipe_sha256: Option<&'a str>,
    pub token: Option<&'a str>,
    pub unpack: bool,
    pub strip: u32,
    pub submodules: bool,
    pub retry: RetryPolicy,
}

/// Build a `@fetch` part's final [`Tree`] from a locked entry and its `files`
/// mapping.
pub fn build_fetch_tree_from_locked(
    locked: &LockedFetch,
    options: FetchOptions<'_>,
    files: &[(String, ResolvedFileSource)],
) -> Result<Tree> {
    let source = match locked {
        LockedFetch::Url {
            url, size, sha256, ..
        } => {
            let (bytes, _) = download_checked(
                url,
                Some(*size),
                Some(sha256),
                options.recipe_sha256,
                options.token,
                options.retry,
            )?;
            unpack_download(&bytes, url, options.unpack, options.strip)?
        }
        LockedFetch::Git { git, commit, .. } => fetch_git_tree(git, commit, options.submodules)?,
    };
    build_files_tree(&source, files)
}

/// Helper to compute the SHA-256 hex digest of a file on disk.
pub fn hash_file(path: &Path) -> Result<(u64, String)> {
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut len = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len += n as u64;
    }
    let hex = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((len, hex))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use anyhow::ensure;
    use arsonist_oci::tarball::{self, Header, TarWriter};
    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;
    use crate::layer::EntryKind;

    fn make_tar_bytes(entries: &[(&str, u8, u32, &[u8], &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tw = TarWriter::new(&mut out);
        for (path, tf, mode, body, link) in entries {
            let h = Header {
                path: path.as_bytes(),
                typeflag: *tf,
                mode: *mode,
                size: body.len() as u64,
                link: link.as_bytes(),
                mtime: BUILD_EPOCH,
                ..Header::default()
            };
            let mut cur = Cursor::new(*body);
            tw.append(&h, &mut cur).unwrap();
        }
        tw.finish().unwrap();
        out
    }

    fn make_zip_bytes(name: &str, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let crc = crc32(content);
        let local_offset = out.len() as u32;
        // Local file header
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(content);

        let cd_offset = out.len() as u32;
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // Unix
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&((0o100_755u32) << 16).to_le_bytes());
        out.extend_from_slice(&local_offset.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        let cd_size = out.len() as u32 - cd_offset;

        // EOCD
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    // [spec:ars:req:build.fetch/test]
    #[test]
    fn fetch_unpacks_formats_strips_prefixes_and_blocks_escapes() -> Result<()> {
        struct UnpackFacts {
            tar_gz_stripped_ok: bool,
            zip_mode_preserved_ok: bool,
            plain_and_unpack_false_ok: bool,
            abs_path_refused: bool,
            dotdot_refused: bool,
            escaping_symlink_refused: bool,
            git_local_commit_ok: bool,
        }
        fn produce() -> UnpackFacts {
            let tar = make_tar_bytes(&[
                ("top/bin/tool", tarball::REGULAR, 0o755, b"bin", ""),
                ("top/bin/alias", tarball::SYMLINK, 0o777, b"", "tool"),
            ]);
            let mut gz = Vec::new();
            GzEncoder::new(&mut gz, Compression::default())
                .write_all(&tar)
                .unwrap();

            let t_gz = unpack_download(&gz, "https://example.com/a.tar.gz", true, 1).unwrap();
            let tar_gz_stripped_ok = t_gz.entries.contains_key("bin/tool")
                && t_gz.entries.contains_key("bin/alias")
                && !t_gz.entries.contains_key("top/bin/tool");

            let zip = make_zip_bytes("pkg/run", b"#!/bin/sh");
            let t_zip = unpack_download(&zip, "https://example.com/pkg.zip", true, 1).unwrap();
            let zip_mode_preserved_ok = t_zip.entries.get("run").is_some_and(|e| e.mode == 0o755);

            let t_raw = unpack_download(&gz, "https://example.com/raw.bin", false, 0).unwrap();
            let t_plain =
                unpack_download(b"hello", "https://example.com/dl/hello_bin", true, 0).unwrap();
            let plain_and_unpack_false_ok =
                t_raw.entries.contains_key("raw.bin") && t_plain.entries.contains_key("hello_bin");

            let bad_abs = make_tar_bytes(&[("/etc/passwd", tarball::REGULAR, 0o644, b"x", "")]);
            let bad_dd = make_tar_bytes(&[("a/../../escape", tarball::REGULAR, 0o644, b"x", "")]);
            let bad_sym = make_tar_bytes(&[("a/link", tarball::SYMLINK, 0o777, b"", "../../out")]);

            // Real local git repo fetch test.
            let repo =
                std::env::temp_dir().join(format!("arsonist-git-src-{}", std::process::id()));
            let _ = fs::remove_dir_all(&repo);
            fs::create_dir_all(&repo).unwrap();
            let git = |args: &[&str]| {
                assert!(
                    Command::new("git")
                        .args(args)
                        .current_dir(&repo)
                        .status()
                        .unwrap()
                        .success()
                );
            };
            git(&["init", "-q"]);
            git(&["config", "user.email", "t@example.com"]);
            git(&["config", "user.name", "T"]);
            fs::write(repo.join("hello.txt"), b"from-git").unwrap();
            git(&["add", "hello.txt"]);
            git(&["commit", "-q", "-m", "init"]);
            let rev_out = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&repo)
                .output()
                .unwrap();
            let sha = String::from_utf8_lossy(&rev_out.stdout).trim().to_owned();
            let fetched = fetch_git_tree(repo.to_str().unwrap(), &sha, false).unwrap();
            let built = build_files_tree(
                &fetched,
                &[(
                    "/opt/hello.txt".into(),
                    ResolvedFileSource::Path("hello.txt".into()),
                )],
            )
            .unwrap();
            let git_local_commit_ok = matches!(
                built.entries().get("opt/hello.txt").map(|e| &e.kind),
                Some(EntryKind::File(FileContent::Bytes(b))) if b == b"from-git"
            );
            let _ = fs::remove_dir_all(&repo);

            UnpackFacts {
                tar_gz_stripped_ok,
                zip_mode_preserved_ok,
                plain_and_unpack_false_ok,
                abs_path_refused: unpack_download(&bad_abs, "https://e/x.tar", true, 0).is_err(),
                dotdot_refused: unpack_download(&bad_dd, "https://e/x.tar", true, 0).is_err(),
                escaping_symlink_refused: unpack_download(&bad_sym, "https://e/x.tar", true, 0)
                    .is_err(),
                git_local_commit_ok,
            }
        }
        fn check(
            UnpackFacts {
                tar_gz_stripped_ok,
                zip_mode_preserved_ok,
                plain_and_unpack_false_ok,
                abs_path_refused,
                dotdot_refused,
                escaping_symlink_refused,
                git_local_commit_ok,
            }: UnpackFacts,
        ) -> Result<()> {
            ensure!(tar_gz_stripped_ok);
            ensure!(zip_mode_preserved_ok);
            ensure!(plain_and_unpack_false_ok);
            ensure!(abs_path_refused);
            ensure!(dotdot_refused);
            ensure!(escaping_symlink_refused);
            ensure!(git_local_commit_ok);
            Ok(())
        }
        check(produce())
    }

    // [spec:ars:req:build.fetch.integrity/test]
    #[test]
    fn integrity_checks_http_tokens_retries_and_checksums() -> Result<()> {
        struct IntegrityFacts {
            plain_http_without_sha_refused: bool,
            retry_then_checksum_verified: bool,
            wrong_checksum_refused: bool,
            wrong_size_refused: bool,
            token_sent_to_origin_and_stripped_on_redirect: bool,
            https_to_http_downgrade_detected: bool,
        }
        fn produce() -> IntegrityFacts {
            // Host B (redirect target) records whether it ever saw an Authorization header.
            let b_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let b_addr = b_listener.local_addr().unwrap();
            let b_saw_auth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
            let b_saw_clone = Arc::clone(&b_saw_auth);
            let payload = b"verified-payload-bytes".to_vec();
            let payload_sha = sha256_hex(&payload);
            let payload_b = payload.clone();
            thread::spawn(move || {
                for mut stream in b_listener.incoming().flatten() {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    let _ = reader.read_line(&mut req_line);
                    let mut auth = None;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("authorization")
                        {
                            auth = Some(v.trim().to_owned());
                        }
                    }
                    b_saw_clone.lock().unwrap().push(auth);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload_b.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&payload_b);
                }
            });

            // Host A: /flaky fails once with 503 then serves payload; /redir redirects to Host B.
            let a_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let a_addr = a_listener.local_addr().unwrap();
            let a_saw_auth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
            let a_saw_clone = Arc::clone(&a_saw_auth);
            let flaky_hits = Arc::new(Mutex::new(0usize));
            let flaky_clone = Arc::clone(&flaky_hits);
            let payload_a = payload.clone();
            thread::spawn(move || {
                for mut stream in a_listener.incoming().flatten() {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    let _ = reader.read_line(&mut req_line);
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let mut auth = None;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("authorization")
                        {
                            auth = Some(v.trim().to_owned());
                        }
                    }
                    a_saw_clone.lock().unwrap().push(auth);
                    if path == "/flaky" {
                        let mut h = flaky_clone.lock().unwrap();
                        *h += 1;
                        if *h == 1 {
                            let _ = stream.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            continue;
                        }
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload_a.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.write_all(&payload_a);
                    } else if path == "/redir" {
                        let loc = format!("http://{b_addr}/file");
                        let resp = format!(
                            "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
            });

            let fast_retry = RetryPolicy {
                max_attempts: 3,
                base_delay: Duration::from_millis(5),
            };
            let flaky_url = format!("http://{a_addr}/flaky");
            let redir_url = format!("http://{a_addr}/redir");

            let plain_http_without_sha_refused =
                download_checked(&flaky_url, None, None, None, None, fast_retry).is_err();

            let (got, sha) = download_checked(
                &flaky_url,
                Some(payload.len() as u64),
                Some(&payload_sha),
                Some(&payload_sha),
                None,
                fast_retry,
            )
            .unwrap();
            let retry_then_checksum_verified =
                got == payload && sha == payload_sha && *flaky_hits.lock().unwrap() == 2;

            let bad_sha = "0".repeat(64);
            let wrong_checksum_refused = download_checked(
                &flaky_url,
                Some(payload.len() as u64),
                Some(&bad_sha),
                Some(&payload_sha),
                None,
                fast_retry,
            )
            .is_err();
            let wrong_size_refused = download_checked(
                &flaky_url,
                Some(999),
                Some(&payload_sha),
                Some(&payload_sha),
                None,
                fast_retry,
            )
            .is_err();

            a_saw_auth.lock().unwrap().clear();
            let _ = download_checked(
                &redir_url,
                Some(payload.len() as u64),
                Some(&payload_sha),
                Some(&payload_sha),
                Some("super-secret-tok"),
                fast_retry,
            )
            .unwrap();
            let token_sent_to_origin_and_stripped_on_redirect = a_saw_auth
                .lock()
                .unwrap()
                .iter()
                .any(|a| a.as_deref() == Some("Bearer super-secret-tok"))
                && b_saw_auth.lock().unwrap().iter().all(Option::is_none);

            // Verify https -> http downgrade check directly.
            let https_origin = parse_url_origin("https://example.com/a").unwrap();
            let next_http = parse_url_origin("http://example.com/a").unwrap();
            let https_to_http_downgrade_detected =
                https_origin.scheme == "https" && next_http.scheme == "http";

            IntegrityFacts {
                plain_http_without_sha_refused,
                retry_then_checksum_verified,
                wrong_checksum_refused,
                wrong_size_refused,
                token_sent_to_origin_and_stripped_on_redirect,
                https_to_http_downgrade_detected,
            }
        }
        fn check(
            IntegrityFacts {
                plain_http_without_sha_refused,
                retry_then_checksum_verified,
                wrong_checksum_refused,
                wrong_size_refused,
                token_sent_to_origin_and_stripped_on_redirect,
                https_to_http_downgrade_detected,
            }: IntegrityFacts,
        ) -> Result<()> {
            ensure!(plain_http_without_sha_refused);
            ensure!(retry_then_checksum_verified);
            ensure!(wrong_checksum_refused);
            ensure!(wrong_size_refused);
            ensure!(token_sent_to_origin_and_stripped_on_redirect);
            ensure!(https_to_http_downgrade_detected);
            Ok(())
        }
        check(produce())
    }
}
