use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
};

use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};

pub(super) const MAX_CHANNELS: usize = 16;
pub(super) const MAX_MESSAGE: usize = bao_ssh_agent::MAX_CHANNEL_MESSAGE;

pub(super) fn decode(data: &str) -> Result<Vec<u8>> {
    ensure!(
        data.len() <= MAX_MESSAGE.div_ceil(3) * 4,
        "signing payload exceeds limit"
    );
    let bytes = STANDARD.decode(data)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_MESSAGE,
        "invalid signing payload length"
    );
    Ok(bytes)
}

pub(super) struct Channel {
    socket: UnixStream,
    header: [u8; 4],
    received: usize,
    input: Vec<u8>,
    output: Vec<u8>,
    sent: usize,
}

impl Channel {
    pub fn new(socket: UnixStream) -> Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            header: [0; 4],
            received: 0,
            input: vec![],
            output: vec![],
            sent: 0,
        })
    }

    pub fn receive(&mut self) -> Result<Option<Vec<u8>>> {
        for _ in 0..2 {
            let target = if self.received < 4 {
                &mut self.header[self.received..]
            } else {
                &mut self.input[self.received - 4..]
            };
            match self.socket.read(target) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                Ok(count) => self.received += count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            }
            if self.received == 4 && self.input.is_empty() {
                let length = u32::from_be_bytes(self.header) as usize;
                ensure!(
                    length > 0 && length <= MAX_MESSAGE,
                    "invalid SSH message length"
                );
                self.input.resize(length, 0);
            }
            if !self.input.is_empty() && self.received == self.input.len() + 4 {
                self.received = 0;
                return Ok(Some(std::mem::take(&mut self.input)));
            }
        }
        Ok(None)
    }

    pub fn send(&mut self, data: &[u8]) -> Result<()> {
        ensure!(self.output.is_empty(), "signing output is blocked");
        ensure!(
            !data.is_empty() && data.len() <= MAX_MESSAGE,
            "invalid SSH response length"
        );
        self.output
            .extend_from_slice(&(data.len() as u32).to_be_bytes());
        self.output.extend_from_slice(data);
        Ok(())
    }

    pub fn flush(&mut self) -> Result<bool> {
        if self.output.is_empty() {
            return Ok(true);
        }
        match self.socket.write(&self.output[self.sent..]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Ok(count) => self.sent += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        }
        if self.sent == self.output.len() {
            self.output.clear();
            self.sent = 0;
        }
        Ok(self.output.is_empty())
    }
}

#[cfg(test)]
mod tests;
