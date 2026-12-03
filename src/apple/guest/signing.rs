use std::{
    fs, io,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use indexmap::IndexMap;

use super::{Bootstrap, Phase};
use crate::apple::{
    session::protocol::GuestEvent,
    signing::{Channel, MAX_CHANNELS, decode},
};

pub(super) struct Signing {
    listener: UnixListener,
    path: PathBuf,
    channels: IndexMap<u64, Connection>,
    highest: u64,
    cursor: usize,
}

struct Connection {
    channel: Channel,
    pending: bool,
}

impl Signing {
    pub fn new(state: &Path) -> Result<Self> {
        let path = state.join("ssh-agent.sock");
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            path,
            channels: IndexMap::new(),
            highest: 0,
            cursor: 0,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn poll(&mut self, bootstrap: &mut Bootstrap) -> Result<()> {
        ensure!(
            matches!(bootstrap.phase, Phase::Agent | Phase::Running),
            "signing is not bound to a running bootstrap"
        );
        if self.channels.len() < MAX_CHANNELS {
            match self.listener.accept() {
                Ok((socket, _)) => {
                    let id = self
                        .highest
                        .checked_add(1)
                        .context("signing channel identity exhausted")?;
                    let channel = Channel::new(socket)?;
                    bootstrap.send(GuestEvent::SigningOpen { channel: id })?;
                    self.channels.insert(
                        id,
                        Connection {
                            channel,
                            pending: false,
                        },
                    );
                    self.highest = id;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error.into()),
            }
        }
        for _ in 0..self.channels.len() {
            self.cursor %= self.channels.len();
            let (&id, connection) = self.channels.get_index_mut(self.cursor).unwrap();
            self.cursor += 1;
            match connection.poll() {
                Ok(Some(data)) => {
                    bootstrap.send(GuestEvent::SigningRequest {
                        channel: id,
                        data: STANDARD.encode(data),
                    })?;
                    return Ok(());
                }
                Ok(None) => {}
                Err(_) => {
                    self.channels.swap_remove(&id);
                    bootstrap.send(GuestEvent::SigningClose { channel: id })?;
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub fn reply(&mut self, id: u64, data: &str) -> Result<()> {
        ensure!(
            id > 0 && id <= self.highest,
            "unknown signing response channel"
        );
        let bytes = decode(data)?;
        if let Some(connection) = self.channels.get_mut(&id) {
            ensure!(connection.pending, "unexpected signing reply");
            connection.channel.send(&bytes)?;
            connection.pending = false;
        }
        Ok(())
    }

    pub fn close(&mut self, id: u64) -> Result<()> {
        ensure!(
            id > 0 && id <= self.highest,
            "unknown signing close channel"
        );
        self.channels.swap_remove(&id);
        Ok(())
    }
}

impl Drop for Signing {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Connection {
    fn poll(&mut self) -> Result<Option<Vec<u8>>> {
        if !self.channel.flush()? || self.pending {
            return Ok(None);
        }
        let request = self.channel.receive()?;
        self.pending = request.is_some();
        Ok(request)
    }
}

#[cfg(test)]
mod tests;
