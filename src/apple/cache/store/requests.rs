use std::{fs, fs::File};

use anyhow::{Result, ensure};
use nix::fcntl::OFlag;
use serde::{Deserialize, Serialize};

use super::files::{Directory, Identity};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    name: String,
    identity: Identity,
}

pub(super) fn create(directory: &Directory) -> Result<()> {
    let (descriptor, _) = nix::unistd::mkstemp(&directory.path.join("reset-XXXXXX"))?;
    File::from(descriptor).sync_all()?;
    directory.file.sync_all()?;
    Ok(())
}

pub(super) fn snapshot(directory: &Directory) -> Result<Vec<Request>> {
    let mut requests = vec![];
    for entry in fs::read_dir(&directory.path)? {
        ensure!(requests.len() < 512, "too many pending cache resets");
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid cache reset filename"))?;
        validate(&name)?;
        directory.file(&name, OFlag::O_RDONLY)?;
        requests.push(Request {
            identity: directory
                .identity(&name)?
                .ok_or_else(|| anyhow::anyhow!("reset request disappeared"))?,
            name,
        });
    }
    Ok(requests)
}

pub(super) fn consume(directory: &Directory, requests: &[Request]) -> Result<()> {
    for request in requests {
        validate(&request.name)?;
        match directory.identity(&request.name)? {
            None => continue,
            Some(identity) => ensure!(
                identity == request.identity,
                "cache reset request was replaced"
            ),
        }
        directory.file(&request.name, OFlag::O_RDONLY)?;
        directory.unlink(&request.name)?;
    }
    Ok(())
}

fn validate(name: &str) -> Result<()> {
    ensure!(
        name.len() == 12
            && name.starts_with("reset-")
            && name[6..].bytes().all(|b| b.is_ascii_alphanumeric()),
        "invalid cache reset filename"
    );
    Ok(())
}
