use std::{
    fs::{self, File},
    io::{Read, Seek},
    path::Path,
};

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use nix::fcntl::{FcntlArg, FdFlag, fcntl};

use super::protocol::{HostCommand, INPUT_CHUNK, Inputs};
use crate::{config::SharedFile, initramfs::Cpio};

pub(super) struct Sender {
    archive: File,
    offset: u64,
}

impl Sender {
    pub fn prepare(files: &[SharedFile]) -> Result<(Inputs, Self)> {
        let (descriptor, path) = nix::unistd::mkstemp(Path::new("/tmp/arsonist-inputs-XXXXXX"))?;
        let mut archive = File::from(descriptor);
        fs::remove_file(path)?;
        fcntl(&archive, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        crate::apple::permissions::require_no_acl(&archive)?;
        let mut cpio = Cpio::new(&mut archive);
        for (index, input) in files.iter().enumerate() {
            cpio.copy_from_host(&input.host, &index.to_string())?;
        }
        cpio.finish()?;
        let inputs = Inputs {
            paths: files.iter().map(|file| file.guest.clone()).collect(),
            size: archive.metadata()?.len(),
        };
        archive.rewind()?;
        Ok((inputs, Self { archive, offset: 0 }))
    }

    pub fn next(&mut self) -> Result<Option<HostCommand>> {
        let mut bytes = vec![0; INPUT_CHUNK];
        let length = self.archive.read(&mut bytes)?;
        if length == 0 {
            return Ok(None);
        }
        let command = HostCommand::InputChunk {
            offset: self.offset,
            data: STANDARD.encode(&bytes[..length]),
        };
        self.offset += length as u64;
        Ok(Some(command))
    }
}
