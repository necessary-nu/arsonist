use anyhow::{Context, Result, bail, ensure};

use super::link::Link;
use protocol::{GuestEvent, GuestMessage, HostCommand, HostMessage, MAX_FRAME, VERSION};

pub mod cache;
mod inputs;
pub mod protocol;
pub mod settings;
mod signing;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Hello,
    Binding,
    InspectingCache,
    RejectedCache,
    Inputs,
    Configured,
    Running,
    Finished(bool),
}

pub struct Session {
    boot: String,
    phase: Phase,
    guest_sequence: u64,
    host_sequence: u64,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    inputs: Option<inputs::Sender>,
    cache: Option<cache::Inspection>,
    cache_reset: Option<String>,
    signing: Option<signing::Broker>,
    revoked: bool,
}

impl Session {
    pub fn new(boot: String, cache: Option<cache::Inspection>) -> Self {
        Self {
            boot,
            phase: Phase::Hello,
            guest_sequence: 0,
            host_sequence: 0,
            incoming: vec![],
            outgoing: vec![],
            inputs: None,
            cache,
            cache_reset: None,
            signing: None,
            revoked: false,
        }
    }

    pub fn cache_reset(&self) -> Option<&str> {
        self.cache_reset.as_deref()
    }

    pub fn ready(&self) -> bool {
        matches!(self.phase, Phase::Running | Phase::Finished(_))
    }

    pub fn completed(&self) -> Option<bool> {
        match self.phase {
            Phase::Finished(success) => Some(success),
            _ => None,
        }
    }

    /// The caller must supply only this boot's private Link; boot IDs do not authenticate a peer.
    // [spec:ars:req:crabapple.guest.protocol]
    // [spec:ars:req:crabapple.isolation.signing]
    pub fn poll(&mut self, link: &mut Link, settings: &settings::Settings) -> Result<()> {
        ensure!(!self.revoked, "guest session has been revoked");
        let result = self.poll_inner(link, settings);
        if result.is_err() {
            self.revoke()?;
        }
        result
    }

    // [spec:ars:req:crabapple.isolation.signing]
    pub fn revoke(&mut self) -> Result<()> {
        self.revoked = true;
        self.incoming.clear();
        self.outgoing.clear();
        self.inputs = None;
        if let Some(signing) = &mut self.signing {
            signing.revoke()?;
        }
        Ok(())
    }

    fn poll_inner(&mut self, link: &mut Link, settings: &settings::Settings) -> Result<()> {
        let mut bytes = [0; 4096];
        if let Some(count) = link.receive(&mut bytes)? {
            self.incoming.extend_from_slice(&bytes[..count]);
        }
        for _ in 0..16 {
            let Some(end) = self.incoming.iter().position(|byte| *byte == b'\n') else {
                break;
            };
            ensure!(end <= MAX_FRAME, "guest control frame exceeds limit");
            let message = serde_json::from_slice(&self.incoming[..end])
                .context("invalid guest control frame")?;
            self.incoming.drain(..=end);
            self.accept(message, || settings.prepare())?;
        }
        ensure!(
            self.incoming.len() <= MAX_FRAME,
            "guest control buffer exceeds limit"
        );
        if self.phase == Phase::Inputs && self.outgoing.len() <= MAX_FRAME {
            match self
                .inputs
                .as_mut()
                .context("missing guest input source")?
                .next()?
            {
                Some(command) => self.queue(command)?,
                None => {
                    self.queue(HostCommand::InputsDone {})?;
                    self.inputs = None;
                    self.phase = Phase::Configured;
                }
            }
        }
        if !self.outgoing.is_empty() {
            let sent = link.send(&self.outgoing)?;
            self.outgoing.drain(..sent);
        }
        if !self.revoked
            && self.outgoing.len() <= MAX_FRAME
            && let Some(signing) = &mut self.signing
            && let Some(command) = signing.poll()?
        {
            self.queue(command)?;
        }
        Ok(())
    }

    /// False means no job configuration was released, or the agent has already completed.
    pub fn drain(&mut self) -> Result<bool> {
        if self.revoked {
            return Ok(false);
        }
        if matches!(
            self.phase,
            Phase::Inputs | Phase::Configured | Phase::Running
        ) {
            if let Err(error) = self.queue(HostCommand::Drain {}) {
                self.revoke()?;
                return Err(error);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn accept(
        &mut self,
        message: GuestMessage,
        job: impl FnOnce() -> Result<settings::Prepared>,
    ) -> Result<()> {
        ensure!(!self.revoked, "guest session has been revoked");
        ensure!(
            message.version == VERSION,
            "unsupported guest protocol version"
        );
        ensure!(
            message.sequence == self.guest_sequence,
            "out-of-order or replayed guest event"
        );
        if self.phase == Phase::Hello {
            ensure!(
                message.boot_id.is_none() && matches!(message.event, GuestEvent::Hello {}),
                "guest must begin with a fresh hello"
            );
            self.queue(HostCommand::Challenge {})?;
            self.phase = Phase::Binding;
        } else {
            ensure!(
                message.boot_id.as_deref() == Some(&self.boot),
                "guest event belongs to another boot"
            );
            match (self.phase, message.event) {
                (Phase::Binding, GuestEvent::BootstrapReady {}) => {
                    if let Some(cache) = &self.cache {
                        self.queue(HostCommand::InspectCache {
                            volume_uuid: cache.volume_uuid.clone(),
                        })?;
                        self.phase = Phase::InspectingCache;
                    } else {
                        self.configure(job()?)?;
                    }
                }
                (
                    Phase::InspectingCache,
                    GuestEvent::CacheStatus {
                        volume_uuid,
                        status,
                    },
                ) => {
                    let cache = self.cache.as_ref().context("missing cache inspection")?;
                    if let Some(reason) = cache.assess(&volume_uuid, status)? {
                        self.cache_reset = Some(reason);
                        self.phase = Phase::RejectedCache;
                    } else {
                        self.configure(job()?)?;
                    }
                }
                (Phase::Configured, GuestEvent::AgentReady {}) => self.phase = Phase::Running,
                (Phase::Running, GuestEvent::Completed { success }) => {
                    self.phase = Phase::Finished(success);
                    self.revoke()?;
                }
                (Phase::Configured | Phase::Running, GuestEvent::SigningOpen { channel }) => {
                    self.signing
                        .as_mut()
                        .context("signing is not configured")?
                        .open(channel)?;
                }
                (
                    Phase::Configured | Phase::Running,
                    GuestEvent::SigningRequest { channel, data },
                ) => {
                    self.signing
                        .as_mut()
                        .context("signing is not configured")?
                        .request(channel, &data)?;
                }
                (Phase::Configured | Phase::Running, GuestEvent::SigningClose { channel }) => {
                    self.signing
                        .as_mut()
                        .context("signing is not configured")?
                        .close(channel)?;
                }
                (
                    Phase::Binding
                    | Phase::InspectingCache
                    | Phase::Inputs
                    | Phase::Configured
                    | Phase::Running,
                    GuestEvent::Failed { message },
                ) => {
                    bail!("guest bootstrap failed: {message}");
                }
                _ => bail!("guest event is invalid in the current boot state"),
            }
        }
        self.guest_sequence = self
            .guest_sequence
            .checked_add(1)
            .context("guest sequence exhausted")?;
        Ok(())
    }

    fn queue(&mut self, command: HostCommand) -> Result<()> {
        let mut bytes = serde_json::to_vec(&HostMessage {
            version: VERSION,
            boot_id: self.boot.clone(),
            sequence: self.host_sequence,
            command,
        })?;
        ensure!(
            bytes.len() <= MAX_FRAME,
            "guest configuration exceeds frame limit"
        );
        bytes.push(b'\n');
        ensure!(
            self.outgoing.len() + bytes.len() <= MAX_FRAME * 2,
            "guest control output is blocked"
        );
        self.host_sequence = self
            .host_sequence
            .checked_add(1)
            .context("host sequence exhausted")?;
        self.outgoing.extend(bytes);
        Ok(())
    }

    fn configure(&mut self, prepared: settings::Prepared) -> Result<()> {
        ensure!(
            prepared.job.signing == prepared.signing.is_some(),
            "signing grant does not match configuration"
        );
        ensure!(
            prepared.job.cache.as_ref().map(|cache| &cache.volume_uuid)
                == self.cache.as_ref().map(|cache| &cache.volume_uuid),
            "job cache does not match the inspected volume"
        );
        let phase = if prepared.inputs.is_some() {
            Phase::Inputs
        } else {
            Phase::Configured
        };
        self.signing = prepared
            .signing
            .map(|store| signing::Broker::new(store, &self.boot))
            .transpose()?;
        self.queue(HostCommand::Configure {
            job: Box::new(prepared.job),
        })?;
        self.inputs = prepared.inputs;
        self.phase = phase;
        Ok(())
    }
}

#[cfg(test)]
mod cache_tests;
#[cfg(test)]
mod tests;
