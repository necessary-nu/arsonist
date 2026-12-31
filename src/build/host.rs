//! This host as [`BuildHost`], from its configuration.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use arsonist_build::image::{
    AssembledPlatformImage, build_platform_to_registry, host_build_platform,
};
use arsonist_build::step::StepRunner;
use arsonist_build::{BuildHost, LoadedImage};

use super::vm_runner::VmStepRunner;
use crate::config::Config;
use crate::images::{Local, Meta, ensure_kernel, publish_built_local};

/// This host. Without a configuration it boots no VM and has no store.
pub struct ConfiguredHost<'a>(pub Option<&'a Config>);

impl BuildHost for ConfiguredHost<'_> {
    fn vm_runner(
        &self,
        store_key: &str,
        cache_root: &Path,
        pull_kernel: bool,
    ) -> Result<Option<Box<dyn StepRunner>>> {
        let runner = || {
            VmStepRunner::try_from_config(self.0, store_key.to_owned(), cache_root.to_path_buf())
                .map(|vm| Box::new(vm) as Box<dyn StepRunner>)
        };
        if let Some(vm) = runner() {
            return Ok(Some(vm));
        }
        match self.0 {
            Some(config) if pull_kernel && VmStepRunner::can_pull_kernel(config) => {
                ensure_kernel(config, build_platform_to_registry(host_build_platform()))?;
                Ok(runner())
            }
            _ => Ok(None),
        }
    }

    fn load_image(
        &self,
        image_name: &str,
        assembled: &AssembledPlatformImage,
        layer_blobs: &[PathBuf],
        source_path: &Path,
    ) -> Result<LoadedImage> {
        let config = self.0.context("--load requires an arsonist config file")?;
        load_local_image(config, image_name, assembled, layer_blobs, source_path)
    }
}

/// Publish a built platform image as `local/<image>` into arsonist's local
/// image store ([spec:ars:req:build.load]).
// [spec:ars:req:build.load]
fn load_local_image(
    config: &Config,
    image_name: &str,
    assembled: &AssembledPlatformImage,
    layer_blobs: &[PathBuf],
    source_path: &Path,
) -> Result<LoadedImage> {
    let platform = build_platform_to_registry(assembled.platform);
    let env: Vec<(String, String)> = assembled
        .config
        .config
        .env
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let meta = Meta {
        image: String::new(),
        reference: None,
        platform: Some(platform),
        env,
        entrypoint: assembled
            .config
            .config
            .entrypoint
            .clone()
            .unwrap_or_default(),
        cmd: assembled.config.config.cmd.clone().unwrap_or_default(),
        user: assembled.config.config.user.clone(),
        working_dir: assembled.config.config.working_dir.clone(),
        macos: None,
        windows: None,
        local: Some(Local {
            source: source_path.to_path_buf(),
            imported_at: now,
        }),
    };
    let published = publish_built_local(
        config,
        image_name,
        platform,
        &assembled.manifest_digest,
        layer_blobs,
        meta,
    )?;
    let image = published.meta.image;
    Ok(LoadedImage {
        name: published.meta.reference.unwrap_or_else(|| image.clone()),
        image,
    })
}

// Only these hosts have a backend that runs Linux images.
#[cfg(all(
    test,
    any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
mod tests {
    use std::collections::BTreeMap;

    use anyhow::ensure;
    use arsonist_build::args::BuildContext;
    use arsonist_build::image::assemble_platform_image;
    use arsonist_build::layer::PathManifest;
    use arsonist_build::parse_recipe_str;

    use super::*;
    use crate::images::current_image;
    use crate::stack::testing::temp_dir;

    // [spec:ars:req:build.load/test]
    #[test]
    fn load_publishes_local_image_generation_with_retention() -> Result<()> {
        struct Facts {
            published_under_local_name: bool,
            current_points_to_newest_generation: bool,
            config_metadata_preserved: bool,
        }

        fn produce() -> Facts {
            let td = temp_dir("build-load");
            let state_dir = td.join("state");
            let backend_cfg = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                "backend = \"crabapple\"\nplatform = \"linux/arm64\"\n"
            } else {
                ""
            };
            let config = Config::parse(
                &format!(
                    "{backend_cfg}state_dir = '{}'\n[pools.a]\nimage = \"x\"\ncount = 0\nmemory = \"1G\"\n",
                    state_dir.display()
                ),
                Path::new("config.toml"),
                8,
            )
            .unwrap();

            let host_plat = host_build_platform();
            let recipe_path = td.join("build.styx");
            let load = |mode: &str| {
                let recipe = format!(
                    r#"
images {{
  myapp {{
    platforms (linux/amd64 linux/arm64)
    base @none
    env {{ APP_MODE "{mode}" }}
    workdir "/opt"
  }}
}}
"#
                );
                let recipe = parse_recipe_str(&recipe_path, &recipe).unwrap().recipe;
                let ctx = BuildContext::for_host(host_plat);
                let image = recipe
                    .resolve_image("myapp", &ctx, &BTreeMap::new())
                    .unwrap();
                let built =
                    assemble_platform_image(&image, None, &PathManifest::default(), vec![], vec![])
                        .unwrap();
                ConfiguredHost(Some(&config))
                    .load_image("myapp", &built, &[], &recipe_path)
                    .unwrap()
            };
            let v1 = load("dev");
            let v2 = load("prod");

            let reg_plat = build_platform_to_registry(host_plat);
            let cur = current_image(&config, "local/myapp", reg_plat)
                .unwrap()
                .unwrap();

            Facts {
                published_under_local_name: v1.name == "local/myapp" && v2.name == "local/myapp",
                current_points_to_newest_generation: cur.meta.image == v2.image
                    && v1.image != v2.image,
                config_metadata_preserved: cur.meta.working_dir.as_deref() == Some("/opt")
                    && cur
                        .meta
                        .env
                        .contains(&("APP_MODE".to_owned(), "prod".to_owned())),
            }
        }

        fn check(
            Facts {
                published_under_local_name,
                current_points_to_newest_generation,
                config_metadata_preserved,
            }: Facts,
        ) -> Result<()> {
            ensure!(published_under_local_name);
            ensure!(current_points_to_newest_generation);
            ensure!(config_metadata_preserved);
            Ok(())
        }

        check(produce())
    }
}
