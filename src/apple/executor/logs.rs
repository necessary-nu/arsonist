use std::io::{self, PipeReader, PipeWriter, Read, Write};

use anyhow::{Context, Result};
use nix::fcntl::{FcntlArg, OFlag, fcntl};

pub(in crate::apple) struct Logs(PipeReader);

impl Logs {
    pub fn pipe() -> Result<(Self, PipeWriter)> {
        let (reader, writer) = io::pipe()?;
        fcntl(&reader, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        Ok((Self(reader), writer))
    }

    pub fn relay(&mut self) -> Result<()> {
        self.drain(&mut io::stderr().lock())
            .context("relaying executor logs")
    }

    fn drain(&mut self, output: &mut impl Write) -> io::Result<()> {
        let mut bytes = [0; 4096];
        // Bound each batch even if the executor writes continuously or a helper retains the pipe.
        for _ in 0..16 {
            match self.0.read(&mut bytes) {
                Ok(0) => break,
                Ok(count) => output.write_all(&bytes[..count])?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
