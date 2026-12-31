//! The host's side of the guests' ssh agent.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use arsonist_config::{Config, Slot, SshAgent};
use bao_ssh_agent::{Agent, Background, KeyStore, Transit};

/// Slots only: a sandbox lease can carry a slot's name, so it takes
/// `SlotLease::ssh_agent_socket` instead.
pub fn ssh_agent_socket(config: &Config, name: &str) -> PathBuf {
    config
        .state_dir
        .join("run")
        .join(format!("{name}.ssh-agent.sock"))
}

/// Kept from boot to boot, with its OpenBao login, while the config asks for the same key.
#[derive(Default)]
pub struct SshAgents {
    transit: Option<(SshAgent, Arc<Transit>)>,
    background: Option<Background>,
}

impl SshAgents {
    /// The agent for a named slot's next boot, if the config wants one.
    pub fn agent_for_name(
        &mut self,
        config: &Config,
        slot_name: &str,
    ) -> Result<Option<(&Background, Agent)>> {
        self.transit = match (&config.ssh_agent, self.transit.take()) {
            (Some(wanted), Some((had, kept))) if had == *wanted => Some((had, kept)),
            (Some(wanted), _) => Some((wanted.clone(), Arc::new(wanted.transit()?))),
            (None, _) => None,
        };
        if self.transit.is_some() && self.background.is_none() {
            self.background = Some(Background::new().context("starting the ssh agent")?);
        }
        Ok(self
            .transit
            .as_ref()
            .zip(self.background.as_ref())
            .map(|((_, transit), background)| {
                let store: Arc<dyn KeyStore> = transit.clone();
                (background, Agent::new(store, slot_name))
            }))
    }

    pub fn agent(&mut self, config: &Config, slot: &Slot) -> Result<Option<(&Background, Agent)>> {
        self.agent_for_name(config, &slot.name)
    }
}
