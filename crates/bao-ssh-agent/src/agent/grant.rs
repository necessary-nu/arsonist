use std::{io, net::Shutdown, os::unix::net::UnixStream, sync::Arc};

use anyhow::{Result, ensure};
use ssh_agent_lib::{
    agent::Session,
    proto::{Request, Response},
    ssh_encoding::{Decode, Encode},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinHandle,
};

use super::{Agent, Background};

pub const MAX_CHANNEL_MESSAGE: usize = 32 * 1024;

/// Authority for one already-authenticated connection, revoked when dropped.
/// Unlike Serving, revocation closes the established connection itself.
pub struct Grant {
    socket: Arc<UnixStream>,
    task: JoinHandle<()>,
}

impl Grant {
    /// An already-running backend call may finish, but cannot deliver its reply
    /// after the socket has been shut down. Repeated revocation is safe.
    pub fn revoke(&self) -> io::Result<()> {
        let result = self.socket.shutdown(Shutdown::Both);
        self.task.abort();
        match result {
            Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(()),
            result => result,
        }
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        let _ = self.revoke();
    }
}

struct Close(Arc<UnixStream>);

impl Drop for Close {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

impl Background {
    /// The caller must bind this connection to its owner before granting it.
    /// This API opens no listener and authenticates no supplied boot identifier.
    pub fn serve_channel(&self, socket: UnixStream, agent: Agent) -> Result<Grant> {
        socket.set_nonblocking(true)?;
        let shutdown = Arc::new(socket.try_clone()?);
        let close = Close(shutdown.clone());
        let socket = {
            let _runtime = self.runtime.enter();
            tokio::net::UnixStream::from_std(socket)?
        };
        let task = self.runtime.spawn(async move {
            let _close = close;
            let label = agent.label.clone();
            if let Err(error) = serve(socket, agent).await {
                log::debug!("{label}: signing channel closed: {error:#}");
            }
        });
        Ok(Grant {
            socket: shutdown,
            task,
        })
    }
}

async fn serve(mut socket: tokio::net::UnixStream, mut agent: Agent) -> Result<()> {
    loop {
        let mut header = [0; 4];
        if socket.read(&mut header[..1]).await? == 0 {
            return Ok(());
        }
        socket.read_exact(&mut header[1..]).await?;
        let length = u32::from_be_bytes(header) as usize;
        ensure!(
            length > 0 && length <= MAX_CHANNEL_MESSAGE,
            "invalid signing message length"
        );
        let mut bytes = vec![0; length];
        socket.read_exact(&mut bytes).await?;
        let mut input = bytes.as_slice();
        let request = Request::decode(&mut input)?;
        ensure!(input.is_empty(), "trailing signing message data");
        let response = match agent.handle(request).await {
            Ok(response) => response,
            Err(ssh_agent_lib::error::AgentError::ExtensionFailure) => Response::ExtensionFailure,
            Err(_) => Response::Failure,
        };
        let length = response.encoded_len()?;
        ensure!(
            length <= MAX_CHANNEL_MESSAGE,
            "signing response exceeds limit"
        );
        let mut bytes = Vec::with_capacity(length + 4);
        (length as u32).encode(&mut bytes)?;
        response.encode(&mut bytes)?;
        socket.write_all(&bytes).await?;
    }
}

#[cfg(test)]
mod tests;
