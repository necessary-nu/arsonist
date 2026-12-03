use std::{
    os::unix::net::UnixStream,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use bao_ssh_agent::{Agent, Background, Grant, KeyStore};
use base64::{Engine, engine::general_purpose::STANDARD};
use indexmap::IndexMap;

use super::protocol::HostCommand;
use crate::apple::signing::{Channel, MAX_CHANNELS, decode};

pub(super) struct Broker {
    background: Background,
    agent: Agent,
    channels: IndexMap<u64, Connection>,
    highest: u64,
    cursor: usize,
}

struct Connection {
    grant: Grant,
    channel: Channel,
    pending: Option<Instant>,
}

// [spec:ars:req:crabapple.isolation.signing]
impl Broker {
    pub fn new(store: Arc<dyn KeyStore>, boot: &str) -> Result<Self> {
        Ok(Self {
            background: Background::new()?,
            agent: Agent::new(store, boot),
            channels: IndexMap::new(),
            highest: 0,
            cursor: 0,
        })
    }

    pub fn open(&mut self, id: u64) -> Result<()> {
        ensure!(
            self.highest.checked_add(1) == Some(id),
            "signing channel identity is out of order"
        );
        ensure!(
            self.channels.len() < MAX_CHANNELS,
            "too many signing channels"
        );
        let (server, client) = UnixStream::pair()?;
        let grant = self.background.serve_channel(server, self.agent.clone())?;
        let channel = Channel::new(client)?;
        self.channels.insert(
            id,
            Connection {
                grant,
                channel,
                pending: None,
            },
        );
        self.highest = id;
        Ok(())
    }

    pub fn request(&mut self, id: u64, data: &str) -> Result<()> {
        let connection = self
            .channels
            .get_mut(&id)
            .context("unknown signing channel")?;
        ensure!(
            connection.pending.is_none(),
            "signing request is already pending"
        );
        connection.channel.send(&decode(data)?)?;
        connection.pending = Some(Instant::now());
        Ok(())
    }

    pub fn close(&mut self, id: u64) -> Result<()> {
        ensure!(id > 0 && id <= self.highest, "unknown signing channel");
        if let Some(connection) = self.channels.swap_remove(&id) {
            connection.grant.revoke()?;
        }
        Ok(())
    }

    pub fn poll(&mut self) -> Result<Option<HostCommand>> {
        for _ in 0..self.channels.len() {
            self.cursor %= self.channels.len();
            let (&id, connection) = self.channels.get_index_mut(self.cursor).unwrap();
            self.cursor += 1;
            match connection.poll() {
                Ok(Some(data)) => {
                    return Ok(Some(HostCommand::SigningReply {
                        channel: id,
                        data: STANDARD.encode(data),
                    }));
                }
                Ok(None) => {}
                Err(_) => {
                    self.close(id)?;
                    return Ok(Some(HostCommand::SigningClose { channel: id }));
                }
            }
        }
        Ok(None)
    }

    pub fn revoke(&mut self) -> Result<()> {
        let mut failure = None;
        for (_, connection) in self.channels.drain(..) {
            if let Err(error) = connection.grant.revoke() {
                failure.get_or_insert(error);
            }
        }
        if let Some(error) = failure {
            return Err(error.into());
        }
        Ok(())
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.revoke();
    }
}

impl Connection {
    fn poll(&mut self) -> Result<Option<Vec<u8>>> {
        ensure!(!self.grant.is_finished(), "signing channel is closed");
        let Some(started) = self.pending else {
            return Ok(None);
        };
        ensure!(
            started.elapsed() < Duration::from_secs(30),
            "signing request timed out"
        );
        if !self.channel.flush()? {
            return Ok(None);
        }
        let response = self.channel.receive()?;
        if response.is_some() {
            self.pending = None;
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
