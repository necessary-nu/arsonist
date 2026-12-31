//! The `arsonist build` command and its subcommands (`check`, `schema`,
//! `shell`, `import`) ([spec:ars:syn:build.command]).

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail};
use arsonist_build::args::{BuildContext, parse_arg_override};
use arsonist_build::image::{BuildRequest, ShellRequest, run_build, run_build_shell};
use arsonist_build::import::import_dockerfile_path;
use arsonist_build::lock::UpdateMode;
use arsonist_build::model::{BuildPlatform, DEFAULT_RECIPE_FILE};
use arsonist_build::schema::{SchemaKind, schema_text};
use arsonist_build::step::{load_secret_values, parse_secret_flag};
use arsonist_build::validate::check_recipe;
use clap::{Args, Subcommand};

use super::host::ConfiguredHost;
use crate::config::{Config, Images};
use crate::registry::Credentials;

/// CLI arguments for `arsonist build [FILE]` and its subcommands.
// [spec:ars:syn:build.command]
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct BuildArgs {
    #[command(subcommand)]
    pub command: Option<BuildSubcommand>,

    /// Recipe file to build (defaults to `image.styx`).
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// Build only these images. Repeatable.
    #[arg(long = "image", value_name = "IMAGE")]
    pub images: Vec<String>,

    /// Build only these platforms (`linux/amd64`, `linux/arm64`). Repeatable.
    #[arg(long = "platform", value_name = "PLATFORM")]
    pub platforms: Vec<String>,

    /// Override a recipe arg (`NAME=VALUE`). Repeatable.
    #[arg(long = "arg", value_name = "NAME=VALUE")]
    pub args: Vec<String>,

    /// Pass a secret (`NAME=FILE` or `NAME=env:VARIABLE`). Repeatable.
    #[arg(long = "secret", value_name = "NAME=SOURCE")]
    pub secrets: Vec<String>,

    /// Extra registry tag(s) to push the built image(s) under. Repeatable.
    #[arg(long = "tag", value_name = "REF")]
    pub tags: Vec<String>,

    /// Fail instead of changing the lock file.
    #[arg(long)]
    pub locked: bool,

    /// Look up everything in the lock file again, or only PART when given.
    #[arg(long, num_args = 0..=1, default_missing_value = "*", value_name = "PART")]
    pub update: Vec<String>,

    /// Force PART to be made again by stamping its time in `rebuilds`.
    #[arg(long = "rebuild", value_name = "PART")]
    pub rebuilds: Vec<String>,

    /// Print what would be reused or made (and why) without making anything.
    #[arg(long)]
    pub plan: bool,

    /// Maximum number of independent parts to make at the same time.
    #[arg(long, value_name = "N")]
    pub jobs: Option<usize>,

    /// Allow running steps in place on the building machine without a VM.
    #[arg(long)]
    pub in_place: bool,

    /// Upload parts, records, and finished images to registries.
    #[arg(long)]
    pub push: bool,

    /// Publish the host platform's image as `local/<image>`.
    #[arg(long)]
    pub load: bool,

    /// Write the image as a tar of an OCI layout (readable by `docker load`).
    #[arg(long, value_name = "FILE")]
    pub oci: Option<PathBuf>,

    /// Write the image's added parts as plain files into DIR (without base).
    #[arg(long, value_name = "DIR")]
    pub files: Option<PathBuf>,
}

// [spec:ars:syn:build.command]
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
    /// Open an interactive shell in a part's step system.
    Shell {
        /// Name of the part whose step system to open.
        part: String,
        /// Recipe file (defaults to `image.styx`).
        #[arg(long, default_value = DEFAULT_RECIPE_FILE)]
        file: PathBuf,
        /// Override a recipe arg (`NAME=VALUE`). Repeatable.
        #[arg(long = "arg", value_name = "NAME=VALUE")]
        args: Vec<String>,
        /// Pass a secret (`NAME=FILE` or `NAME=env:VARIABLE`). Repeatable.
        #[arg(long = "secret", value_name = "NAME=SOURCE")]
        secrets: Vec<String>,
        /// Target platform (`linux/amd64` or `linux/arm64`).
        #[arg(long)]
        platform: Option<String>,
        /// Allow running in place without a VM.
        #[arg(long)]
        in_place: bool,
    },
    /// Convert a Linux Dockerfile into a Styx recipe.
    Import {
        /// Dockerfile to convert.
        dockerfile: PathBuf,
        /// Convert only up to this stage target.
        #[arg(long)]
        target: Option<String>,
        /// Write the recipe to this file (stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn parse_update_mode(raw: &[String]) -> UpdateMode {
    if raw.is_empty() {
        UpdateMode::None
    } else if raw.iter().any(|s| s == "*" || s.is_empty()) || raw.len() > 1 {
        UpdateMode::All
    } else {
        UpdateMode::Part(raw[0].clone())
    }
}

fn parse_platforms(raw: &[String]) -> Result<Vec<BuildPlatform>> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        match s.parse::<BuildPlatform>() {
            Ok(p) => out.push(p),
            Err(msg) => bail!("{msg}"),
        }
    }
    Ok(out)
}

fn parse_args_map(raw: &[String]) -> Result<BTreeMap<String, String>> {
    let mut overrides = BTreeMap::new();
    for item in raw {
        let (k, v) = parse_arg_override(item)?;
        overrides.insert(k, v);
    }
    Ok(overrides)
}

fn load_build_credentials(loaded_config: Option<&Config>) -> Credentials {
    let auth_path = loaded_config
        .as_ref()
        .map(|c| c.images.auth_file.clone())
        .unwrap_or_else(|| Images::default().auth_file);
    if auth_path.exists() {
        return Credentials::load(&auth_path).unwrap_or_default();
    }
    let docker_cfg = std::env::var_os("DOCKER_CONFIG")
        .map(|d| PathBuf::from(d).join("config.json"))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".docker/config.json")));
    if let Some(p) = docker_cfg
        && p.exists()
    {
        return Credentials::load(&p).unwrap_or_default();
    }
    Credentials::default()
}

// [spec:ars:syn:build.command]
// [spec:ars:req:build.recipe.schema]
// [spec:ars:syn:build.recipe.syntax]
pub fn run(config_path: &Path, args: BuildArgs) -> Result<ExitCode> {
    if let Some(command) = args.command {
        return match command {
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
                let overrides = parse_args_map(&raw_args)?;
                let platforms = parse_platforms(&raw_platforms)?;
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
            BuildSubcommand::Shell {
                part,
                file,
                args: raw_args,
                secrets: raw_secrets,
                platform,
                in_place,
            } => {
                let overrides = parse_args_map(&raw_args)?;
                let parsed_secrets = raw_secrets
                    .iter()
                    .map(|s| parse_secret_flag(s))
                    .collect::<Result<Vec<_>>>()?;
                let secrets = load_secret_values(&parsed_secrets)?;
                let plat = match platform {
                    Some(raw) => match raw.parse::<BuildPlatform>() {
                        Ok(p) => Some(p),
                        Err(msg) => bail!("{msg}"),
                    },
                    None => None,
                };
                let loaded_config = if config_path.exists() {
                    Config::load(config_path).ok()
                } else {
                    None
                };
                let creds = load_build_credentials(loaded_config.as_ref());
                let req = ShellRequest {
                    recipe_path: file,
                    part,
                    platform: plat,
                    args: overrides,
                    secrets,
                    in_place,
                    local_store_dir: None,
                };
                let code = run_build_shell(&req, &ConfiguredHost(loaded_config.as_ref()), creds)?;
                Ok(ExitCode::from(code.clamp(0, 255) as u8))
            }
            BuildSubcommand::Import {
                dockerfile,
                target,
                output,
            } => {
                let styx = import_dockerfile_path(&dockerfile, target.as_deref())?;
                match output {
                    Some(out_path) => {
                        std::fs::write(&out_path, styx.as_bytes())?;
                    }
                    None => {
                        let mut stdout = io::stdout().lock();
                        stdout.write_all(styx.as_bytes())?;
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
        };
    }

    let recipe_path = args
        .file
        .unwrap_or_else(|| PathBuf::from(DEFAULT_RECIPE_FILE));
    let overrides = parse_args_map(&args.args)?;
    let parsed_secrets = args
        .secrets
        .iter()
        .map(|s| parse_secret_flag(s))
        .collect::<Result<Vec<_>>>()?;
    let secrets = load_secret_values(&parsed_secrets)?;
    let platforms = parse_platforms(&args.platforms)?;
    let update = parse_update_mode(&args.update);

    let loaded_config = if args.load || config_path.exists() {
        Config::load(config_path).ok()
    } else {
        None
    };
    let creds = load_build_credentials(loaded_config.as_ref());

    let req = BuildRequest {
        recipe_path,
        images: args.images,
        platforms,
        args: overrides,
        secrets,
        tags: args.tags,
        locked: args.locked,
        update,
        rebuilds: args.rebuilds,
        plan_only: args.plan,
        jobs: args.jobs,
        in_place: args.in_place,
        push: args.push,
        load: args.load,
        oci_out: args.oci,
        files_out: args.files,
        local_store_dir: None,
    };

    let outcome = run_build(&req, &ConfiguredHost(loaded_config.as_ref()), creds)?;
    for change in &outcome.lock_changes {
        eprintln!("lock: {change}");
    }
    for line in &outcome.plan_lines {
        println!("{line}");
    }
    for loaded in &outcome.loaded {
        let name = &loaded.name;
        if let Some((_, hex)) = loaded.image.rsplit_once("@import:") {
            println!("loaded {name} ({name}@sha256:{hex})");
        } else {
            println!("loaded {name} ({})", loaded.image);
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use anyhow::ensure;
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        build: BuildArgs,
    }

    // [spec:ars:syn:build.command/test]
    #[test]
    fn build_cli_parses_all_flags_and_subcommands() -> Result<()> {
        struct Facts {
            default_flags_parsed: bool,
            update_all_parsed: bool,
            update_part_parsed: bool,
            check_subcommand_parsed: bool,
            schema_subcommand_parsed: bool,
            shell_subcommand_parsed: bool,
            import_subcommand_parsed: bool,
        }

        fn produce() -> Facts {
            let full = TestCli::try_parse_from([
                "build",
                "ci.styx",
                "--image",
                "ci",
                "--platform",
                "linux/amd64",
                "--arg",
                "VER=1.0",
                "--secret",
                "TOKEN=env:MY_TOK",
                "--tag",
                "ghcr.io/org/ci:v1",
                "--locked",
                "--rebuild",
                "ubuntu",
                "--plan",
                "--jobs",
                "4",
                "--in-place",
                "--push",
                "--load",
                "--oci",
                "out.tar",
                "--files",
                "out-dir",
            ])
            .unwrap()
            .build;
            let default_flags_parsed = full.file == Some(PathBuf::from("ci.styx"))
                && full.images == vec!["ci"]
                && full.platforms == vec!["linux/amd64"]
                && full.args == vec!["VER=1.0"]
                && full.secrets == vec!["TOKEN=env:MY_TOK"]
                && full.tags == vec!["ghcr.io/org/ci:v1"]
                && full.locked
                && full.rebuilds == vec!["ubuntu"]
                && full.plan
                && full.jobs == Some(4)
                && full.in_place
                && full.push
                && full.load
                && full.oci == Some(PathBuf::from("out.tar"))
                && full.files == Some(PathBuf::from("out-dir"));

            let upd_all = TestCli::try_parse_from(["build", "ci.styx", "--update"])
                .unwrap()
                .build;
            let update_all_parsed = parse_update_mode(&upd_all.update) == UpdateMode::All;

            let upd_part = TestCli::try_parse_from(["build", "ci.styx", "--update", "hfst"])
                .unwrap()
                .build;
            let update_part_parsed =
                parse_update_mode(&upd_part.update) == UpdateMode::Part("hfst".into());

            let check = TestCli::try_parse_from(["build", "check", "ci.styx"])
                .unwrap()
                .build;
            let check_subcommand_parsed =
                matches!(check.command, Some(BuildSubcommand::Check { .. }));

            let schema = TestCli::try_parse_from(["build", "schema", "lock"])
                .unwrap()
                .build;
            let schema_subcommand_parsed = matches!(
                schema.command,
                Some(BuildSubcommand::Schema {
                    which: SchemaKind::Lock
                })
            );

            let shell = TestCli::try_parse_from(["build", "shell", "builder", "--in-place"])
                .unwrap()
                .build;
            let shell_subcommand_parsed = matches!(
                shell.command,
                Some(BuildSubcommand::Shell {
                    ref part,
                    in_place: true,
                    ..
                }) if part == "builder"
            );

            let import =
                TestCli::try_parse_from(["build", "import", "Dockerfile", "--target", "runtime"])
                    .unwrap()
                    .build;
            let import_subcommand_parsed = matches!(
                import.command,
                Some(BuildSubcommand::Import {
                    ref target,
                    ..
                }) if target.as_deref() == Some("runtime")
            );

            Facts {
                default_flags_parsed,
                update_all_parsed,
                update_part_parsed,
                check_subcommand_parsed,
                schema_subcommand_parsed,
                shell_subcommand_parsed,
                import_subcommand_parsed,
            }
        }

        fn check(
            Facts {
                default_flags_parsed,
                update_all_parsed,
                update_part_parsed,
                check_subcommand_parsed,
                schema_subcommand_parsed,
                shell_subcommand_parsed,
                import_subcommand_parsed,
            }: Facts,
        ) -> Result<()> {
            ensure!(default_flags_parsed);
            ensure!(update_all_parsed);
            ensure!(update_part_parsed);
            ensure!(check_subcommand_parsed);
            ensure!(schema_subcommand_parsed);
            ensure!(shell_subcommand_parsed);
            ensure!(import_subcommand_parsed);
            Ok(())
        }

        check(produce())
    }
}
