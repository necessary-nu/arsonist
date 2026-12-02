use anyhow::{Context, Result, bail, ensure};

use super::link::Link;
use protocol::{GuestEvent, GuestMessage, HostCommand, HostMessage, Job, MAX_FRAME, VERSION};

pub mod protocol;
pub mod settings;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Hello,
    Binding,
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
}

impl Session {
    pub fn new(boot: String) -> Self {
        Self {
            boot,
            phase: Phase::Hello,
            guest_sequence: 0,
            host_sequence: 0,
            incoming: vec![],
            outgoing: vec![],
        }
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
    pub fn poll(&mut self, link: &mut Link, settings: &settings::Settings) -> Result<()> {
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
            self.accept(message, || settings.job())?;
        }
        ensure!(
            self.incoming.len() <= MAX_FRAME,
            "guest control buffer exceeds limit"
        );
        if !self.outgoing.is_empty() {
            let sent = link.send(&self.outgoing)?;
            self.outgoing.drain(..sent);
        }
        Ok(())
    }

    /// False means no job configuration was released, or the agent has already completed.
    pub fn drain(&mut self) -> Result<bool> {
        if matches!(self.phase, Phase::Configured | Phase::Running) {
            self.queue(HostCommand::Drain {})?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn accept(&mut self, message: GuestMessage, job: impl FnOnce() -> Result<Job>) -> Result<()> {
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
                    self.queue(HostCommand::Configure { job: job()? })?;
                    self.phase = Phase::Configured;
                }
                (Phase::Configured, GuestEvent::AgentReady {}) => self.phase = Phase::Running,
                (Phase::Running, GuestEvent::Completed { success }) => {
                    self.phase = Phase::Finished(success)
                }
                (
                    Phase::Binding | Phase::Configured | Phase::Running,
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
}

#[cfg(test)]
mod tests;
