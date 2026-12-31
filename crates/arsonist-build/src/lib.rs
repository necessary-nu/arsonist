//! Building OCI images from Styx recipes ([spec:ars:def:build.recipe]).
//!
//! The machine a build runs on gives it step VMs and an image store through
//! [`BuildHost`].

pub mod args;
pub mod fetch;
pub mod files;
pub mod host;
pub mod image;
pub mod import;
pub mod key;
pub mod layer;
pub mod lock;
pub mod model;
pub mod parse;
pub mod schema;
pub mod step;
pub mod store;
#[cfg(test)]
mod tests;
pub mod validate;

pub use args::{
    BUILTIN_ARGS, BuildContext, ResolvedCommand, ResolvedFetchSource, ResolvedFileSource,
    ResolvedImage, ResolvedImageBase, ResolvedImageHealthcheck, ResolvedNetwork, ResolvedOn,
    ResolvedPart, ResolvedPartKind, ResolvedSourceFiles, ResolvedStep, expand_image_env,
    expand_placeholders, parse_arg_override,
};
pub use host::{BuildHost, LoadedImage};
pub use model::{
    ArgDefault, BuildPlatform, Command, Compression, DEFAULT_RECIPE_FILE, Diagnostic, FetchPart,
    FetchSource, FileSource, FilesPart, GitSource, GithubSource, Healthcheck, Image, ImageBase,
    ImageHealthcheck, LoadReport, Network, On, Part, PartKind, PerPlatform, Recipe, RunPart,
    RunsOn, Secret, SourceFiles, SourceLoc, Spanned, StepCommon, SystemPart, Warning,
};
pub use schema::{LOCK_SCHEMA, RECIPE_SCHEMA, SchemaKind, schema_text};
pub use validate::{CheckReport, check_recipe, load_recipe, parse_recipe_str};
