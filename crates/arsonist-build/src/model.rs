//! Data model for image build recipes ([spec:ars:def:build.recipe]).

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use indexmap::IndexMap;

use arsonist_oci::registry::Platform;

/// Default recipe filename when the command line does not name one.
// [spec:ars:syn:build.recipe.syntax]
pub const DEFAULT_RECIPE_FILE: &str = "image.styx";

/// Linux target platforms supported by `arsonist build`.
// [spec:ars:def:build.recipe]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BuildPlatform {
    LinuxAmd64,
    LinuxArm64,
}

impl BuildPlatform {
    pub const ALL: [Self; 2] = [Self::LinuxAmd64, Self::LinuxArm64];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "linux/amd64",
            Self::LinuxArm64 => "linux/arm64",
        }
    }

    pub fn os(self) -> &'static str {
        "linux"
    }

    pub fn arch(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "amd64",
            Self::LinuxArm64 => "arm64",
        }
    }

    pub fn to_registry_platform(self) -> Platform {
        match self {
            Self::LinuxAmd64 => Platform::LinuxAmd64,
            Self::LinuxArm64 => Platform::LinuxArm64,
        }
    }
}

impl fmt::Display for BuildPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BuildPlatform {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "linux/amd64" => Ok(Self::LinuxAmd64),
            "linux/arm64" => Ok(Self::LinuxArm64),
            _ => Err(format!(
                "unsupported build platform {s:?}; expected linux/amd64 or linux/arm64"
            )),
        }
    }
}

/// 1-based file, line, and column location in a recipe or included file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLoc {
    pub file: PathBuf,
    pub line: usize,
    pub column: usize,
}

impl SourceLoc {
    pub fn new(file: PathBuf, line: usize, column: usize) -> Self {
        Self { file, line, column }
    }
}

impl fmt::Display for SourceLoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file.display(), self.line, self.column)
    }
}

/// A parsed value paired with its source location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spanned<T> {
    pub value: T,
    pub loc: SourceLoc,
}

impl<T> Spanned<T> {
    pub fn new(value: T, loc: SourceLoc) -> Self {
        Self { value, loc }
    }
}

/// A recipe validation error with its exact source location.
// [spec:ars:req:build.recipe.validate]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub loc: SourceLoc,
    pub message: String,
}

impl Diagnostic {
    pub fn new(loc: SourceLoc, message: impl Into<String>) -> Self {
        Self {
            loc,
            message: message.into(),
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.loc, self.message)
    }
}

/// A non-fatal recipe validation warning (such as an unused part).
// [spec:ars:req:build.recipe.validate]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub loc: SourceLoc,
    pub message: String,
}

impl Warning {
    pub fn new(loc: SourceLoc, message: impl Into<String>) -> Self {
        Self {
            loc,
            message: message.into(),
        }
    }
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: warning: {}", self.loc, self.message)
    }
}

/// A parsed, merged, and validated image build recipe.
// [spec:ars:def:build.recipe]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    /// Path to the top-level recipe file.
    pub path: PathBuf,
    /// Resolved root directory of the top-level recipe file.
    pub root: PathBuf,
    /// Optional explicit store repository reference.
    pub store: Option<Spanned<String>>,
    /// Declared build args from the recipe and all included files.
    pub args: IndexMap<String, Spanned<ArgDefault>>,
    /// Named parts from the recipe and all included files.
    pub parts: IndexMap<String, Spanned<Part>>,
    /// Named images from the top-level recipe.
    pub images: IndexMap<String, Spanned<Image>>,
}

/// Output of loading and validating a recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadReport {
    pub recipe: Recipe,
    pub warnings: Vec<Warning>,
}

/// Default value or `@required` marker for a recipe arg.
// [spec:ars:req:build.args]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgDefault {
    Default(String),
    Required,
}

/// A field value that is either uniform or varies by platform.
// [spec:ars:sem:build.per-platform]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PerPlatform<T> {
    Single(T),
    Map(IndexMap<BuildPlatform, Spanned<T>>),
}

impl<T> PerPlatform<T> {
    pub fn for_platform(&self, platform: BuildPlatform) -> Option<&T> {
        match self {
            Self::Single(v) => Some(v),
            Self::Map(m) => m.get(&platform).map(|s| &s.value),
        }
    }
}

/// A named part of a recipe that produces one tree of files per platform.
// [spec:ars:def:build.recipe]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// Resolved `root` directory of the file that declared this part.
    pub root: PathBuf,
    pub args: Vec<Spanned<String>>,
    pub platforms: Option<Vec<Spanned<BuildPlatform>>>,
    pub kind: PartKind,
}

impl Part {
    pub fn allows_platform(&self, platform: BuildPlatform) -> bool {
        match &self.platforms {
            None => true,
            Some(list) => list.iter().any(|p| p.value == platform),
        }
    }

    pub fn is_system(&self) -> bool {
        matches!(self.kind, PartKind::System(_))
    }

    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            PartKind::Files(_) => "@files",
            PartKind::Fetch(_) => "@fetch",
            PartKind::Run(_) => "@run",
            PartKind::System(_) => "@system",
        }
    }
}

/// The four part kinds in a recipe.
// [spec:ars:syn:build.recipe.syntax]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartKind {
    Files(FilesPart),
    Fetch(FetchPart),
    Run(RunPart),
    System(SystemPart),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesPart {
    pub files: Vec<(Spanned<String>, Spanned<FileSource>)>,
    pub replaces: Vec<Spanned<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchPart {
    pub from: Spanned<FetchSource>,
    pub files: Vec<(Spanned<String>, Spanned<FileSource>)>,
    pub unpack: bool,
    pub strip: u32,
    pub sha256: Option<Spanned<PerPlatform<String>>>,
    pub token: Option<Spanned<String>>,
    pub replaces: Vec<Spanned<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchSource {
    Url(String),
    Github(GithubSource),
    Git(GitSource),
    Image(String),
    PerPlatform(IndexMap<BuildPlatform, Spanned<FetchSource>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubSource {
    pub repo: Spanned<String>,
    pub release: Spanned<String>,
    pub asset: Spanned<PerPlatform<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSource {
    pub url: Spanned<String>,
    pub git_ref: Spanned<String>,
    pub submodules: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepCommon {
    pub on: Spanned<On>,
    pub shell: Option<Vec<Spanned<String>>>,
    pub env: Vec<(Spanned<String>, Spanned<String>)>,
    pub with: Vec<Spanned<String>>,
    pub source: Option<Spanned<SourceFiles>>,
    pub cache: Vec<(Spanned<String>, Spanned<String>)>,
    pub secrets: Vec<Spanned<Secret>>,
    pub ssh: bool,
    pub network: Option<Spanned<Network>>,
    pub user: Option<Spanned<String>>,
    pub workdir: Option<Spanned<String>>,
    pub runs_on: Option<Spanned<RunsOn>>,
    pub vcpus: Option<Spanned<u32>>,
    pub memory: Option<Spanned<String>>,
    pub scratch: Option<Spanned<String>>,
    pub timeout: Option<Spanned<u64>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPart {
    pub step: StepCommon,
    pub run: Spanned<Command>,
    pub replaces: Vec<Spanned<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemPart {
    pub step: StepCommon,
    pub run: Option<Spanned<Command>>,
    pub files: Option<Vec<(Spanned<String>, Spanned<FileSource>)>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum On {
    Part(String),
    Image(String),
    PerPlatform(IndexMap<BuildPlatform, Spanned<On>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Script(String),
    Exec(Vec<Spanned<String>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    None,
    Egress,
    Allow(Vec<Spanned<String>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceFiles {
    Globs(Vec<Spanned<String>>),
    Paths {
        include: Vec<Spanned<String>>,
        exclude: Vec<Spanned<String>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Secret {
    Required(String),
    Optional(String),
}

impl Secret {
    pub fn name(&self) -> &str {
        match self {
            Self::Required(n) | Self::Optional(n) => n,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileSource {
    Path(String),
    Paths(Vec<Spanned<String>>),
    File {
        from: Vec<Spanned<String>>,
        mode: Option<Spanned<String>>,
        owner: Option<Spanned<String>>,
    },
    Text {
        content: Spanned<String>,
        mode: Option<Spanned<String>>,
        owner: Option<Spanned<String>>,
    },
    Dir {
        mode: Option<Spanned<String>>,
        owner: Option<Spanned<String>>,
    },
    Link(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunsOn {
    Target,
    Builder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Compression {
    #[default]
    Gzip,
    Zstd,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageBase {
    None,
    Part(String),
    Image(String),
    PerPlatform(IndexMap<BuildPlatform, Spanned<On>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageHealthcheck {
    None,
    Check(Box<Healthcheck>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Healthcheck {
    pub run: Spanned<Command>,
    pub interval: Option<Spanned<String>>,
    pub timeout: Option<Spanned<String>>,
    pub start_period: Option<Spanned<String>>,
    pub start_interval: Option<Spanned<String>>,
    pub retries: Option<Spanned<u32>>,
}

/// An image defined in a recipe.
// [spec:ars:def:build.recipe]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub name: Vec<Spanned<String>>,
    pub platforms: Vec<Spanned<BuildPlatform>>,
    pub args: Vec<Spanned<String>>,
    pub base: Spanned<ImageBase>,
    pub add: Vec<Spanned<String>>,
    pub env: Vec<(Spanned<String>, Spanned<String>)>,
    pub user: Option<Spanned<String>>,
    pub workdir: Option<Spanned<String>>,
    pub entrypoint: Option<Vec<Spanned<String>>>,
    pub command: Option<Vec<Spanned<String>>>,
    pub expose: Vec<Spanned<String>>,
    pub volumes: Vec<Spanned<String>>,
    pub labels: Vec<(Spanned<String>, Spanned<String>)>,
    pub annotations: Vec<(Spanned<String>, Spanned<String>)>,
    pub healthcheck: Option<Spanned<ImageHealthcheck>>,
    pub stop_signal: Option<Spanned<String>>,
    pub shell: Option<Vec<Spanned<String>>>,
    pub check: Option<Spanned<Command>>,
    pub compression: Compression,
}
