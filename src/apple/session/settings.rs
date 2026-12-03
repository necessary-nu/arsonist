use std::{collections::BTreeMap, fs::File, io::Read, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, ensure};

use crate::{
    config::{Config, SharedFile, Slot},
    images::Meta,
    vm,
};

use super::{
    inputs::Sender,
    protocol::{Cache, Job},
};

pub(super) struct Prepared {
    pub job: Job,
    pub inputs: Option<Sender>,
    pub signing: Option<Arc<dyn bao_ssh_agent::KeyStore>>,
}

// [spec:ars:req:crabapple.isolation.signing]
pub struct Settings {
    token_file: PathBuf,
    hostname: String,
    slot: String,
    host: String,
    image: String,
    env: BTreeMap<String, String>,
    agent: Vec<String>,
    files: Vec<SharedFile>,
    cache: Option<Cache>,
    cache_policy: crate::slot::cache::Policy,
    signing: Option<Arc<dyn bao_ssh_agent::KeyStore>>,
}

impl Settings {
    pub fn new(
        config: &Config,
        slot: &Slot,
        image: &Meta,
        cache_uuid: Option<&str>,
    ) -> Result<Self> {
        ensure!(
            config.cache.paths.is_empty() == cache_uuid.is_none(),
            "configured cache paths require an assigned cache volume"
        );
        for cache in &config.cache.paths {
            for input in &config.files {
                ensure!(
                    !std::path::Path::new(cache).starts_with(&input.guest)
                        && !std::path::Path::new(&input.guest).starts_with(cache),
                    "macOS cache and file destinations must not overlap"
                );
            }
        }
        let signing = config
            .ssh_agent
            .as_ref()
            .map(|settings| {
                settings
                    .transit()
                    .map(|store| Arc::new(store) as Arc<dyn bao_ssh_agent::KeyStore>)
            })
            .transpose()?;
        let host = nix::unistd::gethostname()?.to_string_lossy().into_owned();
        let hostname = vm::guest_hostname(&host, &slot.name);
        let pool = config.pool(slot);
        let mut env: BTreeMap<_, _> = image.env.iter().cloned().collect();
        env.extend(
            pool.env
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        for (key, value) in &env {
            ensure!(
                !key.is_empty() && !key.contains(['=', '\0']) && !value.contains('\0'),
                "invalid macOS job environment"
            );
            ensure!(
                !key.starts_with("ARSONIST_BOOTSTRAP_")
                    && !key.starts_with("BUILDKITE_AGENT_SPAWN")
                    && !key.starts_with("BUILDKITE_AGENT_DISCONNECT")
                    && key != "BUILDKITE_AGENT_CONFIG"
                    && key != "BUILDKITE_ADDITIONAL_HOOKS_PATHS",
                "{key} overrides managed one-job operation"
            );
        }
        env.insert("BUILDKITE_AGENT_NAME".into(), hostname.clone());
        env.insert("BUILDKITE_AGENT_TAGS".into(), pool.tags.join(","));
        let mut agent = vec!["buildkite-agent".into(), "start".into()];
        for arg in &config.buildkite.args {
            let flag = arg.split('=').next().unwrap_or(arg);
            ensure!(
                !arg.contains('\0')
                    && flag != "--"
                    && !flag.starts_with("-c")
                    && flag != "--config"
                    && !flag.starts_with("--spawn")
                    && !flag.starts_with("--disconnect")
                    && flag != "--reflect-exit-status"
                    && flag != "--additional-hooks-paths",
                "buildkite.args contains an override of managed one-job operation"
            );
            agent.push(arg.clone());
        }
        agent.extend(
            [
                "--config=/dev/null",
                "--spawn=1",
                "--disconnect-after-job",
                "--reflect-exit-status",
            ]
            .map(String::from),
        );
        let cache = if let Some(uuid) = cache_uuid {
            let cache = Cache {
                volume_uuid: uuid.into(),
                paths: config.cache.paths.clone(),
            };
            cache.validate()?;
            Some(cache)
        } else {
            None
        };
        Ok(Self {
            token_file: config.buildkite.token_file.clone(),
            hostname,
            slot: slot.name.clone(),
            host,
            image: image.image.clone(),
            env,
            agent,
            files: config.files.clone(),
            cache,
            cache_policy: crate::slot::cache::Policy::new(config, slot, &image.image),
            signing,
        })
    }

    pub fn cache_inspection(&self) -> Option<super::cache::Inspection> {
        self.cache.as_ref().map(|cache| super::cache::Inspection {
            volume_uuid: cache.volume_uuid.clone(),
            policy: self.cache_policy.clone(),
        })
    }

    #[cfg(feature = "macos-vm-tests")]
    pub fn with_test_signer(mut self, store: Arc<dyn bao_ssh_agent::KeyStore>) -> Self {
        self.signing = Some(store);
        self
    }

    pub(super) fn prepare(&self) -> Result<Prepared> {
        let mut token = String::new();
        File::open(&self.token_file)
            .with_context(|| format!("reading {}", self.token_file.display()))?
            .take(8193)
            .read_to_string(&mut token)?;
        ensure!(token.len() <= 8192, "Buildkite token exceeds limit");
        let token = token.trim();
        ensure!(
            !token.is_empty() && !token.contains(['\n', '\r', '\0']),
            "invalid Buildkite token"
        );
        let mut env = self.env.clone();
        env.insert("BUILDKITE_AGENT_TOKEN".into(), token.into());
        let (manifest, inputs) = if self.files.is_empty() {
            (None, None)
        } else {
            let (manifest, sender) = Sender::prepare(&self.files)?;
            (Some(manifest), Some(sender))
        };
        Ok(Prepared {
            job: Job {
                hostname: self.hostname.clone(),
                slot: self.slot.clone(),
                host: self.host.clone(),
                image: self.image.clone(),
                arsonist: env!("CARGO_PKG_VERSION").into(),
                env,
                agent: self.agent.clone(),
                inputs: manifest,
                cache: self.cache.clone(),
                signing: self.signing.is_some(),
            },
            inputs,
            signing: self.signing.clone(),
        })
    }
}
