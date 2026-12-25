//! The images a sandbox daemon pulls and runs: which references
//! `[sandbox] images` admits, pulls on a peer's behalf with the host's
//! registry credentials, and the generations a run boots.

use std::fmt;

use anyhow::{Context, Result, ensure};
use arsonist_client::{ImageInfo, PulledImage};

use crate::{
    config::Config,
    images::{self, Version},
    sandbox::{
        runtime::SandboxManager,
        trust::{Peer, Scope},
    },
};

/// A request the daemon turns down for who asked or what for, answered
/// `403` rather than as a failure.
#[derive(Debug)]
pub struct Refused(pub String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// Patterns are canonical references in which `*` stands for any run of
/// characters, `/` and `:` included.
// [spec:ars:req:sandbox.daemon.images]
pub fn validate_patterns(patterns: &[String]) -> Result<()> {
    for pattern in patterns {
        ensure!(
            !pattern.is_empty() && !pattern.chars().any(|c| c.is_control() || c.is_whitespace()),
            "sandbox.images: {pattern:?} is not a reference pattern"
        );
    }
    Ok(())
}

/// Whether `pattern` matches all of `text`, `*` matching any run of
/// characters.
fn matches(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

/// Refuse an image `[sandbox] images` does not admit: when it lists
/// patterns, an image whose canonical reference none of them matches.
// [spec:ars:req:sandbox.daemon.images]
pub fn check_admitted(config: &Config, image: &str) -> Result<()> {
    let patterns = config.sandbox.as_ref().map_or(&[][..], |s| &s.images[..]);
    if patterns.is_empty() {
        return Ok(());
    }
    let canonical = images::canonical_reference(image)?;
    if patterns.iter().any(|p| matches(p, &canonical)) {
        return Ok(());
    }
    Err(Refused(format!(
        "{canonical} is not among the images [sandbox] images admits"
    ))
    .into())
}

/// What a run boots, resolved once before it starts, so that the
/// generations its `started` event names are the ones it boots.
// [spec:ars:req:sandbox.daemon.images]
// [spec:ars:req:macos-linux.platform.validation]
pub fn resolve(
    config: &Config,
    image: &str,
    platform: crate::registry::Platform,
) -> Result<(Version, Option<Version>)> {
    let version = images::current_image(config, image, platform)?.with_context(|| {
        format!("image {image} is not installed for {platform}: pull it with POST /v1/images/pull")
    })?;
    let kernel = if platform.is_linux() {
        Some(
            images::current_kernel(config, platform)?
                .with_context(|| format!("kernel image is not installed for {platform}"))?,
        )
    } else {
        None
    };
    Ok((version, kernel))
}

impl SandboxManager {
    /// Pull and convert `reference` for `peer`, with the host's registry
    /// credentials. A peer in its own trust domain may pull only once
    /// `[sandbox] images` names what, since the credentials are the host's.
    /// Pulls queue on the host's images lock; one that moves a tag moves it
    /// for every peer that runs it.
    // [spec:ars:req:sandbox.daemon.images]
    pub fn pull_image_as(&self, peer: &Peer, reference: &str) -> Result<PulledImage> {
        let config = self.config();
        let patterns = config.sandbox.as_ref().map_or(&[][..], |s| &s.images[..]);
        if patterns.is_empty() && peer.scope != Scope::All {
            let why = "this daemon lets peers pull only once [sandbox] images lists what they may";
            return Err(Refused(why.into()).into());
        }
        check_admitted(config, reference)?;
        let canonical = images::canonical_reference(reference)?;
        let platform = config.sandbox_platform();
        let changed = images::pull_one(config, reference, platform)?;
        let (version, kernel) = resolve(config, reference, platform)?;
        Ok(PulledImage {
            reference: canonical,
            pinned: version.meta.image,
            changed,
            kernel: kernel.map(|k| k.meta.image),
        })
    }

    /// The installed images; a peer in its own trust domain sees only those
    /// `[sandbox] images` admits, when it lists any.
    // [spec:ars:req:sandbox.daemon.images]
    pub fn list_images_in(&self, scope: &Scope) -> Result<Vec<ImageInfo>> {
        let config = self.config();
        let mut listed = Vec::new();
        for (_, meta) in images::list_installed(config)? {
            let name = meta.reference.as_deref().unwrap_or(&meta.image);
            if *scope != Scope::All && check_admitted(config, name).is_err() {
                continue;
            }
            listed.push(ImageInfo {
                reference: meta.reference.clone(),
                pinned: meta.image.clone(),
                local: meta.local.is_some(),
            });
        }
        Ok(listed)
    }
}

/// Install a generation of `reference` pinned to the hex digest `hex` in
/// `dir`, as a pull would, and return its pinned reference.
#[cfg(test)]
pub(crate) fn plant(dir: &std::path::Path, reference: &str, hex: &str) -> String {
    let canonical = images::canonical_reference(reference).unwrap();
    let repository = canonical.rsplit_once(':').unwrap().0;
    let pinned = format!("{repository}@sha256:{hex}");
    let meta = images::Meta {
        image: pinned.clone(),
        ..images::Meta::default()
    };
    images::publish(dir, hex, &pinned, &canonical, &mut |_| Ok(meta.clone())).unwrap();
    pinned
}

/// Install `reference` and the configured kernel, so that a run of it
/// starts before it finds what else it lacks.
#[cfg(test)]
pub(crate) fn plant_run(config: &Config, reference: &str) -> (String, String) {
    let hex = |c: char| c.to_string().repeat(64);
    let image = plant(
        &images::image_dir(config, reference, config.sandbox_platform()),
        reference,
        &hex('a'),
    );
    let kernel = plant(
        &images::kernel_dir(config, config.sandbox_platform()),
        &config.kernel.image,
        &hex('b'),
    );
    (image, kernel)
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use arsonist_client::{RunIo, RunRequest, Tenant};

    use super::*;

    const HEX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HEX_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn config(state_dir: &Path, images: &str) -> Config {
        let text = format!(
            "state_dir = {:?}\n\n[runner]\ncommand = [\"/bin/true\"]\n\n[firecracker]\ninit = \"/nonexistent/arsonist-init\"\n\n[pools.a]\nimage = \"x\"\ncount = 1\nmemory = \"1G\"\n\n[sandbox]\nmax_concurrent = 1\nimages = {images}\n",
            state_dir.display().to_string()
        );
        Config::parse(&text, Path::new("c.toml"), 8).unwrap()
    }

    fn tenant() -> Peer {
        Peer {
            scope: Scope::Tenant(Tenant::uid(1000)),
            ssh_agent: false,
            build: false,
        }
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("arsonist-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // [spec:ars:req:sandbox.daemon.images/test]
    #[test]
    fn started_names_the_generations_it_boots() {
        let dir = scratch("started");
        let config = config(&dir, r#"["ghcr.io/example/*"]"#);
        let image = plant(
            &images::image_dir(&config, "ghcr.io/example/ci:1", config.sandbox_platform()),
            "ghcr.io/example/ci:1",
            HEX_A,
        );
        let kernel = plant(
            &images::kernel_dir(&config, config.sandbox_platform()),
            &config.kernel.image,
            HEX_B,
        );
        let manager = SandboxManager::new(config.into()).unwrap();
        let ask = |image: &str| RunRequest {
            command: Some(vec!["/bin/true".into()]),
            ..RunRequest::new(image)
        };

        let mut started = None;
        // The run starts, then fails: this host has no guest init for it.
        let run = manager.run_as(
            &Peer::in_process(),
            &ask("ghcr.io/example/ci:1"),
            RunIo::discard(),
            |s| started = Some(s.clone()),
        );
        assert!(run.is_err());
        let started = started.expect("the run started");
        assert_eq!(started.image, Some(image));
        assert_eq!(started.kernel, Some(kernel));

        let mut heard = false;
        let other = manager.run_as(
            &Peer::in_process(),
            &ask("ghcr.io/other/x:1"),
            RunIo::discard(),
            |_| heard = true,
        );
        assert!(other.unwrap_err().downcast_ref::<Refused>().is_some());
        let missing = manager.run_as(
            &Peer::in_process(),
            &ask("ghcr.io/example/missing:1"),
            RunIo::discard(),
            |_| heard = true,
        );
        assert!(missing.is_err());
        assert!(!heard, "a run refused or not installed never starts");
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:sandbox.daemon.images/test]
    #[test]
    fn peers_pull_and_see_only_listed_images() {
        let dir = scratch("pulls");
        let open = SandboxManager::new(config(&dir, "[]").into()).unwrap();
        let refused = open
            .pull_image_as(&tenant(), "ghcr.io/example/ci:1")
            .unwrap_err();
        assert!(refused.downcast_ref::<Refused>().is_some(), "{refused:#}");

        let config = config(&dir, r#"["ghcr.io/example/*"]"#);
        plant(
            &images::image_dir(&config, "ghcr.io/example/ci:1", config.sandbox_platform()),
            "ghcr.io/example/ci:1",
            HEX_A,
        );
        plant(
            &images::image_dir(&config, "ghcr.io/other/z:1", config.sandbox_platform()),
            "ghcr.io/other/z:1",
            HEX_C,
        );
        let listed = SandboxManager::new(config.into()).unwrap();
        let refused = listed
            .pull_image_as(&tenant(), "ghcr.io/other/z:1")
            .unwrap_err();
        assert!(refused.downcast_ref::<Refused>().is_some(), "{refused:#}");

        let names = |scope: &Scope| -> Vec<String> {
            let images = listed.list_images_in(scope).unwrap();
            images.into_iter().filter_map(|i| i.reference).collect()
        };
        assert_eq!(names(&tenant().scope), ["ghcr.io/example/ci:1"]);
        let mut all = names(&Scope::All);
        all.sort();
        assert_eq!(all, ["ghcr.io/example/ci:1", "ghcr.io/other/z:1"]);
        fs::remove_dir_all(dir).unwrap();
    }

    // [spec:ars:req:sandbox.daemon.images/test]
    #[test]
    fn patterns_match_whole_references() {
        let yes = [
            ("ghcr.io/necessary-nu/*", "ghcr.io/necessary-nu/ci:latest"),
            (
                "ghcr.io/necessary-nu/*",
                "ghcr.io/necessary-nu/a/b@sha256:00",
            ),
            (
                "docker.io/library/alpine:*",
                "docker.io/library/alpine:3.20",
            ),
            ("ghcr.io/x/y:1", "ghcr.io/x/y:1"),
            ("*", "anything/at:all"),
            ("ghcr.io/*/ci:*", "ghcr.io/org/ci:main"),
        ];
        for (pattern, text) in yes {
            assert!(matches(pattern, text), "{pattern} {text}");
        }
        let no = [
            ("ghcr.io/necessary-nu/*", "ghcr.io/necessary-nu-evil/ci:1"),
            ("ghcr.io/x/y:1", "ghcr.io/x/y:10"),
            ("ghcr.io/x/y:1", "evil/ghcr.io/x/y:1"),
            (
                "docker.io/library/alpine:*",
                "docker.io/library/alpine-evil:1",
            ),
            ("a*b*c", "abca"),
        ];
        for (pattern, text) in no {
            assert!(!matches(pattern, text), "{pattern} {text}");
        }
        assert!(validate_patterns(&["ghcr.io/x/*".into()]).is_ok());
        for bad in ["", "ghcr.io/x y", "a\nb"] {
            assert!(validate_patterns(&[bad.into()]).is_err(), "{bad:?}");
        }
    }

    // [spec:ars:req:sandbox.daemon.images/test]
    #[cfg(unix)]
    #[test]
    fn the_daemon_pulls_lists_and_names_generations() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        use arsonist_client::{Client, DaemonError, RunEvent};

        use crate::{
            config::DaemonTrust,
            sandbox::{daemon::Limits, trust::Access},
        };

        let dir = nix::unistd::mkdtemp("/tmp/arsonist-images-XXXXXX").unwrap();
        let config = config(&dir, r#"["ghcr.io/example/*"]"#);
        let image = plant(
            &images::image_dir(&config, "ghcr.io/example/ci:1", config.sandbox_platform()),
            "ghcr.io/example/ci:1",
            HEX_A,
        );
        let kernel = plant(
            &images::kernel_dir(&config, config.sandbox_platform()),
            &config.kernel.image,
            HEX_B,
        );
        plant(
            &images::image_dir(&config, "ghcr.io/other/z:1", config.sandbox_platform()),
            "ghcr.io/other/z:1",
            HEX_C,
        );
        let manager = Arc::new(SandboxManager::new(config.into()).unwrap());
        let me = nix::unistd::geteuid().as_raw();
        // This process is a peer in its own trust domain, not the daemon.
        let access = Access {
            allowed_uids: vec![me],
            system_uid: me.wrapping_add(1),
            ssh_agent_peers: vec![],
            build_peers: vec![],
            trust: DaemonTrust::PerPeer,
        };
        let limits = Limits {
            requests: 4,
            streams: 4,
            request_timeout: std::time::Duration::from_secs(5),
        };
        let sock = dir.join("daemon.sock");
        let shutdown = Arc::new(AtomicBool::new(false));
        let server = {
            let (sock, shutdown) = (sock.clone(), shutdown.clone());
            std::thread::spawn(move || {
                crate::sandbox::daemon::serve_until(&sock, manager, access, limits, shutdown)
                    .unwrap()
            })
        };
        while !sock.exists() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let client = Client::new(&sock).served_by(me);

        let listed = client.list_images().unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].pinned, image);
        let err = client.pull_image("ghcr.io/other/z:1").unwrap_err();
        assert_eq!(
            err.downcast_ref::<DaemonError>().map(|e| e.status),
            Some(403),
            "{err:#}"
        );

        let request = RunRequest {
            command: Some(vec!["/bin/true".into()]),
            ..RunRequest::new("ghcr.io/example/ci:1")
        };
        let mut events = Vec::new();
        assert!(client.run_ndjson(&request, |e| events.push(e)).is_err());
        let RunEvent::Started(started) = &events[0] else {
            panic!("the run did not start: {events:?}");
        };
        assert_eq!(
            (&started.image, &started.kernel),
            (&Some(image.clone()), &Some(kernel.clone()))
        );
        let mut framed = None;
        let _ = client.run_framed_started(&request, RunIo::discard(), |s| framed = Some(s.clone()));
        assert_eq!(framed.unwrap().image, Some(image));

        shutdown.store(true, Ordering::Release);
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
