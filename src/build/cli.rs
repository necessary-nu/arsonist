//! The `build` command group (`check`, `schema`, and later full image builds).

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{Args, Subcommand};

use super::args::{BuildContext, parse_arg_override};
use super::model::{BuildPlatform, DEFAULT_RECIPE_FILE};
use super::schema::{SchemaKind, schema_text};
use super::validate::check_recipe;

#[derive(Debug, Args)]
pub struct BuildArgs {
    #[command(subcommand)]
    pub command: Option<BuildSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum BuildSubcommand {
    /// Read and validate a recipe and its included files without building.
    Check {
        /// Recipe file to check (defaults to `image.styx`).
        #[arg(default_value = DEFAULT_RECIPE_FILE)]
        file: PathBuf,
        /// Override a recipe arg (`NAME=VALUE`). Repeatable.
        #[arg(long = "arg", value_name = "NAME=VALUE")]
        args: Vec<String>,
        /// Check only these images. Repeatable.
        #[arg(long = "image", value_name = "IMAGE")]
        images: Vec<String>,
        /// Check only these platforms (`linux/amd64`, `linux/arm64`). Repeatable.
        #[arg(long = "platform", value_name = "PLATFORM")]
        platforms: Vec<String>,
    },
    /// Print the Styx schema for recipes or lock files.
    Schema {
        /// Which schema to print: `recipe` (default) or `lock`.
        #[arg(value_enum, default_value_t = SchemaKind::Recipe)]
        which: SchemaKind,
    },
}

// [spec:ars:req:build.recipe.schema]
// [spec:ars:syn:build.recipe.syntax]
pub fn run(args: BuildArgs) -> Result<ExitCode> {
    let Some(command) = args.command else {
        bail!(
            "building images is not implemented yet; use `arsonist build check` or `arsonist build schema`"
        );
    };
    match command {
        BuildSubcommand::Schema { which } => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(schema_text(which).as_bytes())?;
            Ok(ExitCode::SUCCESS)
        }
        BuildSubcommand::Check {
            file,
            args: raw_args,
            images,
            platforms: raw_platforms,
        } => {
            let mut overrides = BTreeMap::new();
            for raw in &raw_args {
                let (k, v) = parse_arg_override(raw)?;
                overrides.insert(k, v);
            }
            let mut platforms = Vec::with_capacity(raw_platforms.len());
            for raw in &raw_platforms {
                match raw.parse::<BuildPlatform>() {
                    Ok(p) => platforms.push(p),
                    Err(msg) => bail!("{msg}"),
                }
            }
            let host = BuildContext::for_host(BuildPlatform::LinuxAmd64);
            match check_recipe(
                &file,
                &overrides,
                &images,
                &platforms,
                &host.builder_os,
                &host.builder_arch,
            ) {
                Ok(report) => {
                    for warning in &report.warnings {
                        eprintln!("{warning}");
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(diagnostics) => {
                    for diag in &diagnostics {
                        eprintln!("{diag}");
                    }
                    Ok(ExitCode::FAILURE)
                }
            }
        }
    }
}
