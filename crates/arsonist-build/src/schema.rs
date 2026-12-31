//! Styx schemas for image recipes and lock files
//! ([spec:ars:req:build.recipe.schema]).
//!
//! Both schemas are compiled into the binary for `arsonist build schema`, and
//! the binary also carries them as `styx-embed` blobs so Styx's own tools can
//! read them without executing `arsonist`. The field and tag lists below are
//! shared between the parser and the schema-parity tests so schema and parser
//! cannot drift apart.

use clap::ValueEnum;

/// The Styx schema describing an arsonist image recipe.
// [spec:ars:req:build.recipe.schema]
pub const RECIPE_SCHEMA: &str = include_str!("recipe.schema.styx");

/// The Styx schema describing a recipe's lock file.
// [spec:ars:req:build.recipe.schema]
pub const LOCK_SCHEMA: &str = include_str!("lock.schema.styx");

/// Which schema `arsonist build schema` prints.
// [spec:ars:req:build.recipe.schema]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SchemaKind {
    /// Image recipe schema (`recipe.schema.styx`).
    Recipe,
    /// Recipe lock file schema (`lock.schema.styx`).
    Lock,
}

/// Return the embedded text of the requested schema.
// [spec:ars:req:build.recipe.schema]
pub fn schema_text(kind: SchemaKind) -> &'static str {
    match kind {
        SchemaKind::Recipe => RECIPE_SCHEMA,
        SchemaKind::Lock => LOCK_SCHEMA,
    }
}

pub const ROOT_FIELDS: &[&str] = &["root", "include", "args", "store", "parts", "images"];

pub const ARG_DEFAULT_TAGS: &[&str] = &["required"];

pub const PART_TAGS: &[&str] = &["files", "fetch", "run", "system"];

pub const FILES_PART_FIELDS: &[&str] = &["files", "args", "replaces", "platforms"];

pub const FETCH_PART_FIELDS: &[&str] = &[
    "from",
    "files",
    "unpack",
    "strip",
    "sha256",
    "token",
    "args",
    "replaces",
    "platforms",
];

pub const FETCH_SOURCE_TAGS: &[&str] = &["github", "git", "image", "per-platform"];
pub const GITHUB_FIELDS: &[&str] = &["repo", "release", "asset"];
pub const GIT_FIELDS: &[&str] = &["url", "ref", "submodules"];

pub const RUN_PART_FIELDS: &[&str] = &[
    "replaces",
    "on",
    "run",
    "shell",
    "args",
    "env",
    "with",
    "source",
    "cache",
    "secrets",
    "ssh",
    "network",
    "user",
    "workdir",
    "runs_on",
    "vcpus",
    "memory",
    "scratch",
    "timeout",
    "platforms",
];

pub const SYSTEM_PART_FIELDS: &[&str] = &[
    "files",
    "on",
    "run",
    "shell",
    "args",
    "env",
    "with",
    "source",
    "cache",
    "secrets",
    "ssh",
    "network",
    "user",
    "workdir",
    "runs_on",
    "vcpus",
    "memory",
    "scratch",
    "timeout",
    "platforms",
];

pub const ON_TAGS: &[&str] = &["image", "per-platform"];
pub const COMMAND_TAGS: &[&str] = &["exec"];
pub const NETWORK_TAGS: &[&str] = &["none", "egress", "allow"];
pub const SOURCE_FILES_TAGS: &[&str] = &["paths"];
pub const PATHS_FIELDS: &[&str] = &["include", "exclude"];
pub const SECRET_TAGS: &[&str] = &["optional"];
pub const RUNS_ON_TAGS: &[&str] = &["target", "builder"];

pub const FILE_SOURCE_TAGS: &[&str] = &["file", "text", "dir", "link"];
pub const FILE_SOURCE_FILE_FIELDS: &[&str] = &["from", "mode", "owner"];
pub const FILE_SOURCE_TEXT_FIELDS: &[&str] = &["content", "mode", "owner"];
pub const FILE_SOURCE_DIR_FIELDS: &[&str] = &["mode", "owner"];

pub const IMAGE_FIELDS: &[&str] = &[
    "name",
    "platforms",
    "args",
    "base",
    "add",
    "env",
    "user",
    "workdir",
    "entrypoint",
    "command",
    "expose",
    "volumes",
    "labels",
    "annotations",
    "healthcheck",
    "stop_signal",
    "shell",
    "check",
    "compression",
];

pub const IMAGE_BASE_TAGS: &[&str] = &["none", "image", "per-platform"];
pub const HEALTHCHECK_TAGS: &[&str] = &["none"];
pub const HEALTHCHECK_FIELDS: &[&str] = &[
    "run",
    "interval",
    "timeout",
    "start_period",
    "start_interval",
    "retries",
];

pub const PER_PLATFORM_TAGS: &[&str] = &["per-platform"];
pub const COMPRESSIONS: &[&str] = &["gzip", "zstd"];
pub const PLATFORMS: &[&str] = &["linux/amd64", "linux/arm64"];

pub const LOCK_ROOT_FIELDS: &[&str] = &["version", "images", "fetches", "rebuilds"];
pub const LOCK_IMAGE_FIELDS: &[&str] = &["digest", "at"];
pub const LOCK_URL_FETCH_FIELDS: &[&str] = &["url", "size", "sha256", "at"];
pub const LOCK_GIT_FETCH_FIELDS: &[&str] = &["git", "ref", "commit", "at"];
