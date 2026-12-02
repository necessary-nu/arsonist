use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use arsonist::{
    apple::runtime::AppleRuntime,
    config::Config,
    slot::supervisor::{Boot, Runtime},
};

pub(super) fn exercise(config: &mut Config, executable: &Path) -> Result<()> {
    config.crabapple.as_mut().unwrap().executable = executable.into();
    config.pools[0].env.swap_remove("FIXTURE_CACHE_UUID");
    config.pools[0]
        .env
        .insert("FIXTURE_AUTO_COMPLETE".into(), "yes".into());
    let cache = config
        .state_dir
        .join("macos-cache")
        .join(&config.slots[0].name);
    let mut previous = None;
    for (index, stage) in ["write", "full", "write", "read", "write"]
        .into_iter()
        .enumerate()
    {
        config.cache.reset_usage = if stage == "full" { f64::EPSILON } else { 0.9 };
        config.buildkite.token_file = config.state_dir.join(if stage == "full" {
            "unavailable-token"
        } else {
            "synthetic-token"
        });
        config.pools[0]
            .env
            .insert("FIXTURE_CACHE_STAGE".into(), stage.into());
        let mut boot = AppleRuntime
            .prepare(config, &config.slots[0])?
            .context("runtime did not prepare a boot")?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(cache.join("current/manifest.json"))?)?;
        let uuid = manifest["volume_uuid"]
            .as_str()
            .context("missing cache UUID")?
            .to_owned();
        if let Some(previous) = &previous {
            ensure!(
                (&uuid != previous) == matches!(index, 2 | 4),
                "runtime did not apply the expected cache replacement"
            );
        }
        let lease: serde_json::Value =
            serde_json::from_slice(&fs::read(cache.join("current/lease.json"))?)?;
        let private = PathBuf::from(
            lease["directory"]
                .as_str()
                .context("missing boot directory")?,
        );
        ensure!(
            !cache.join("current/cache.img").exists() && private.join("cache.img").exists(),
            "runtime did not hand off the cache"
        );
        eprintln!(
            "supervisor cache scenario {index} ({stage}): {}",
            private.display()
        );
        boot.start()?;
        if index == 3 {
            arsonist::slot::reset_cache(config, &config.slots[0])?;
            ensure!(
                fs::read_dir(cache.join("requests"))?.next().is_some(),
                "active-boot manual reset was not recorded"
            );
            ensure!(
                private.join("cache.img").exists(),
                "manual reset removed the active cache"
            );
        }
        let result = (|| -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(240);
            loop {
                if let Some(success) = boot.poll()? {
                    ensure!(
                        success == (stage != "full"),
                        "unexpected runtime job result for {stage}"
                    );
                    break;
                }
                ensure!(
                    Instant::now() < deadline,
                    "supervisor cache exercise timed out"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        })();
        boot.dispose()?;
        result?;
        ensure!(
            !private.exists(),
            "supervisor retained a disposed boot directory"
        );
        ensure!(
            !cache.join("current/lease.json").exists() && cache.join("current/cache.img").exists(),
            "supervisor did not reclaim the cache lease"
        );
        ensure!(
            !config
                .state_dir
                .join("slots")
                .join(&config.slots[0].name)
                .join("active.json")
                .exists(),
            "supervisor retained disposed slot ownership"
        );
        let pending = fs::read_dir(cache.join("requests"))?.next().is_some();
        ensure!(
            pending == matches!(index, 1 | 3),
            "reset request was lost or consumed too early"
        );
        previous = Some(uuid);
    }
    Ok(())
}
