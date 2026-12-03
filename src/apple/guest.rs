use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};

use super::session::protocol::{
    CacheStatus, GuestEvent, GuestMessage, HostCommand, HostMessage, Job, MAX_FRAME, VERSION,
};

mod agent;
mod cache;
mod hooks;
mod inputs;
mod paths;
mod run;
mod signing;
mod state;

pub use hooks::notify_ready;
pub use run::run;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Challenge,
    Configuration,
    InspectingCache,
    CacheReady,
    Inputs,
    Agent,
    Running,
    Finished,
}

pub enum Request {
    InspectCache(String),
    Configure(Box<Job>),
    InputChunk { offset: u64, data: String },
    InputsDone,
    Drain,
    SigningReply { channel: u64, data: String },
    SigningClose(u64),
}

pub struct Bootstrap {
    stream: TcpStream,
    state: PathBuf,
    boot: Option<String>,
    phase: Phase,
    draining: bool,
    host_sequence: u64,
    guest_sequence: u64,
    input: Vec<u8>,
    cache_uuid: Option<String>,
}

// [spec:ars:req:crabapple.guest.protocol]
impl Bootstrap {
    /// Accept only Arsonist's gateway on the assigned private NIC. The NIC's
    /// endpoint binding authenticates the host; an IP address or boot ID alone cannot.
    pub fn accept(stream: TcpStream, gateway: Ipv4Addr, state: &Path) -> Result<Self> {
        ensure!(
            stream.peer_addr()?.ip() == IpAddr::V4(gateway),
            "unexpected bootstrap peer"
        );
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_millis(25)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        let mut client = Self {
            stream,
            state: state.into(),
            boot: None,
            phase: Phase::Challenge,
            draining: false,
            host_sequence: 0,
            guest_sequence: 0,
            input: vec![],
            cache_uuid: None,
        };
        client.send(GuestEvent::Hello {})?;
        Ok(client)
    }

    pub fn poll(&mut self) -> Result<Option<Request>> {
        ensure!(
            self.phase != Phase::Finished,
            "bootstrap is already finished"
        );
        let Some(message) = self.receive()? else {
            return Ok(None);
        };
        ensure!(message.version == VERSION, "unsupported bootstrap version");
        ensure!(
            message.sequence == self.host_sequence,
            "replayed or out-of-order host command"
        );
        if self.phase == Phase::Challenge {
            ensure!(
                matches!(message.command, HostCommand::Challenge {})
                    && !message.boot_id.is_empty()
                    && message.boot_id.len() <= 128
                    && message
                        .boot_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
                "expected a valid boot challenge"
            );
            self.boot = Some(message.boot_id);
            state::consume(&self.state, self.boot.as_deref().unwrap())?;
            self.send(GuestEvent::BootstrapReady {})?;
            self.phase = Phase::Configuration;
            self.host_sequence += 1;
            return Ok(None);
        }
        ensure!(
            self.boot.as_deref() == Some(&message.boot_id),
            "host command belongs to another boot"
        );
        let request = match (self.phase, message.command) {
            (Phase::Configuration, HostCommand::InspectCache { volume_uuid }) => {
                super::session::protocol::Cache::validate_uuid(&volume_uuid)?;
                self.cache_uuid = Some(volume_uuid.clone());
                self.phase = Phase::InspectingCache;
                Some(Request::InspectCache(volume_uuid))
            }
            (Phase::Configuration | Phase::CacheReady, HostCommand::Configure { job }) => {
                ensure!(
                    job.cache.as_ref().map(|cache| &cache.volume_uuid) == self.cache_uuid.as_ref(),
                    "job cache was not inspected for this boot"
                );
                self.phase = if job.inputs.is_some() {
                    Phase::Inputs
                } else {
                    Phase::Agent
                };
                Some(Request::Configure(job))
            }
            (Phase::Inputs, HostCommand::InputChunk { offset, data }) => {
                Some(Request::InputChunk { offset, data })
            }
            (Phase::Inputs, HostCommand::InputsDone {}) => {
                self.phase = Phase::Agent;
                Some(Request::InputsDone)
            }
            (Phase::Inputs | Phase::Agent | Phase::Running, HostCommand::Drain {}) => {
                let first = !self.draining;
                self.draining = true;
                first.then_some(Request::Drain)
            }
            (Phase::Agent | Phase::Running, HostCommand::SigningReply { channel, data }) => {
                Some(Request::SigningReply { channel, data })
            }
            (Phase::Agent | Phase::Running, HostCommand::SigningClose { channel }) => {
                Some(Request::SigningClose(channel))
            }
            _ => bail!("host command is invalid in the current bootstrap state"),
        };
        self.host_sequence = self
            .host_sequence
            .checked_add(1)
            .context("host sequence exhausted")?;
        Ok(request)
    }

    pub fn agent_ready(&mut self) -> Result<()> {
        ensure!(
            self.phase == Phase::Agent,
            "agent readiness is out of order"
        );
        self.send(GuestEvent::AgentReady {})?;
        self.phase = Phase::Running;
        Ok(())
    }

    pub fn cache_status(&mut self, status: CacheStatus) -> Result<()> {
        ensure!(
            self.phase == Phase::InspectingCache,
            "cache report is out of order"
        );
        let ready = matches!(status, CacheStatus::Ready { .. });
        self.send(GuestEvent::CacheStatus {
            volume_uuid: self
                .cache_uuid
                .clone()
                .context("missing cache inspection identity")?,
            status,
        })?;
        self.phase = if ready {
            Phase::CacheReady
        } else {
            Phase::Finished
        };
        Ok(())
    }

    pub fn completed(&mut self, success: bool) -> Result<()> {
        ensure!(
            self.phase == Phase::Running,
            "agent completed before readiness"
        );
        self.send(GuestEvent::Completed { success })?;
        self.phase = Phase::Finished;
        Ok(())
    }

    pub fn failed(&mut self, message: String) -> Result<()> {
        ensure!(
            self.boot.is_some() && self.phase != Phase::Finished,
            "failure has no active boot"
        );
        ensure!(message.len() <= 2048, "bootstrap error exceeds limit");
        self.send(GuestEvent::Failed { message })?;
        self.phase = Phase::Finished;
        Ok(())
    }

    fn send(&mut self, event: GuestEvent) -> Result<()> {
        let mut bytes = serde_json::to_vec(&GuestMessage {
            version: VERSION,
            boot_id: self.boot.clone(),
            sequence: self.guest_sequence,
            event,
        })?;
        ensure!(bytes.len() <= MAX_FRAME, "guest event exceeds limit");
        bytes.push(b'\n');
        self.stream.write_all(&bytes)?;
        self.guest_sequence = self
            .guest_sequence
            .checked_add(1)
            .context("guest sequence exhausted")?;
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<HostMessage>> {
        if !self.input.contains(&b'\n') {
            ensure!(self.input.len() <= MAX_FRAME, "host command exceeds limit");
            let mut buffer = [0; 4096];
            let capacity = buffer.len().min(MAX_FRAME + 1 - self.input.len());
            match self.stream.read(&mut buffer[..capacity]) {
                Ok(0) => bail!("host control connection closed"),
                Ok(count) => self.input.extend_from_slice(&buffer[..count]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            }
        }
        let Some(end) = self.input.iter().position(|&b| b == b'\n') else {
            ensure!(self.input.len() <= MAX_FRAME, "host command exceeds limit");
            return Ok(None);
        };
        let message =
            serde_json::from_slice(&self.input[..end]).context("invalid host control frame")?;
        self.input.drain(..=end);
        Ok(Some(message))
    }
}

#[cfg(test)]
mod tests;
