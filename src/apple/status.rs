use std::fmt::Write;

use anyhow::{Context, Result};

use crate::{
    config::Config,
    images,
    launchd::{self, Services},
};

use super::image::Generation;

pub fn show(config: &Config) -> Result<()> {
    let uid = nix::unistd::getuid();
    let user = nix::unistd::User::from_uid(uid)?.context("host user has no account record")?;
    let services = Services::new(config, &std::env::current_exe()?, uid.as_raw(), &user.dir)?;
    print!("{}", report(config, &services, launchd::loaded)?);
    Ok(())
}

fn report(
    config: &Config,
    services: &Services,
    loaded: impl Fn(&str) -> Result<bool>,
) -> Result<String> {
    let mut output = String::from("backend crabapple\n");
    for pool in config.pools.values() {
        writeln!(
            output,
            "pool    {}: {} x {} vCPU, {} GiB, tags {}",
            pool.name,
            pool.count,
            pool.vcpus(),
            pool.memory_mib() / 1024,
            pool.tags.join(",")
        )?;
        let image =
            images::current_version(&images::image_dir(config, &pool.image)).and_then(|version| {
                let Some(version) = version else {
                    return Ok(format!("{}, not published yet", pool.image));
                };
                let generation = Generation::open(&version)?;
                generation.check_host()?;
                Ok(format!(
                    "{}, compatible with this host",
                    generation.metadata.image
                ))
            });
        match image {
            Ok(image) => writeln!(output, "        image {image}")?,
            Err(error) => writeln!(output, "        image unavailable: {error:#}")?,
        }
    }
    writeln!(output)?;
    for job in &services.jobs {
        let target = format!("{}/{}", services.domain, job.label);
        let state = if loaded(&target)? {
            "loaded"
        } else {
            "not loaded"
        };
        let name = job
            .label
            .strip_prefix(&services.prefix)
            .unwrap_or(&job.label)
            .trim_start_matches('.');
        writeln!(output, "{name:<24} service {state}")?;
        let log = job.plist["StandardOutPath"]
            .as_str()
            .context("service log path is missing")?;
        writeln!(output, "        log {log}")?;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, path::Path};

    #[test]
    fn reports_image_readiness_services_and_logs() {
        let config = Config::parse(
            r#"
backend = "crabapple"
state_dir = "/nonexistent-arsonist-status-fixture"
[crabapple]
executable = "/Applications/Crabapple.app/Contents/MacOS/crabapple"
service_domain = "user"
[pools.macos]
image = "macos-test"
count = 1
vcpus = 4
memory = "8G"
tags = ["queue=macos"]
"#,
            Path::new("/test/config.toml"),
            4,
        )
        .unwrap();
        let services = Services::new(
            &config,
            Path::new("/test/arsonist"),
            501,
            Path::new("/Users/test"),
        )
        .unwrap();
        let queried = RefCell::new(vec![]);
        let output = report(&config, &services, |target| {
            queried.borrow_mut().push(target.to_owned());
            Ok(target.ends_with("slot.macos-1"))
        })
        .unwrap();
        assert!(output.contains("macos-test, not published yet"));
        assert!(output.lines().any(|line| line.split_whitespace().eq([
            "slot.macos-1",
            "service",
            "loaded"
        ])));
        assert!(output.lines().any(|line| {
            line.split_whitespace()
                .eq(["images", "service", "not", "loaded"])
        }));
        assert!(output.contains("log /nonexistent-arsonist-status-fixture/logs/slot.macos-1.log"));
        assert_eq!(queried.borrow().len(), 2);
        assert!(
            queried
                .borrow()
                .iter()
                .all(|target| target.starts_with("user/501/"))
        );
        assert!(
            report(&config, &services, |_| anyhow::bail!(
                "launchd query denied"
            ))
            .is_err()
        );
    }
}
