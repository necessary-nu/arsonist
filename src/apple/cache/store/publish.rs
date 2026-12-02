use anyhow::{Result, ensure};
use nix::{
    fcntl::OFlag,
    unistd::{UnlinkatFlags, unlinkat},
};
use serde::{Deserialize, Serialize};

use super::{
    files::{Directory, Identity},
    requests::{self, Request},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    version: u32,
    previous: Option<Identity>,
    prepared: Identity,
    requests: Vec<Request>,
}

pub(super) fn begin(
    root: &Directory,
    previous: Option<&Directory>,
    prepared: &Directory,
    requests: Vec<Request>,
) -> Result<()> {
    root.write(
        "publish.json",
        &Publication {
            version: 1,
            previous: previous.map(Directory::own_identity).transpose()?,
            prepared: prepared.own_identity()?,
            requests,
        },
    )
}

pub(super) fn recover(root: &Directory, requests: &Directory) -> Result<()> {
    if root.identity("publish.json")?.is_none() {
        return Ok(());
    }
    let publication: Publication = root.read("publish.json")?;
    ensure!(
        publication.version == 1,
        "unsupported cache publication record"
    );
    if root.identity("current")? == publication.previous {
        ensure!(
            root.identity("next")? == Some(publication.prepared),
            "prepared cache directory changed"
        );
        let next = root.child("next", false)?;
        super::read_generation(&next)?;
        if let Some(previous) = publication.previous {
            let current = root.child("current", false)?;
            ensure!(
                current.own_identity()? == previous,
                "previous cache directory changed"
            );
            super::read_generation(&current)?;
            root.rename("next", "current", libc::RENAME_SWAP)?;
        } else {
            root.rename("next", "current", libc::RENAME_EXCL)?;
        }
    }
    ensure!(
        root.identity("current")? == Some(publication.prepared),
        "cache publication ownership is uncertain"
    );
    super::read_generation(&root.child("current", false)?)?;
    if let Some(retired) = root.identity("next")? {
        ensure!(
            Some(retired) == publication.previous,
            "retired cache directory changed"
        );
        let next = root.child("next", false)?;
        ensure!(
            next.identity("lease.json")?.is_none(),
            "retired cache retains unresolved boot ownership"
        );
        for name in ["cache.img", "manifest.json"] {
            if next.identity(name)?.is_some() {
                next.file(name, OFlag::O_RDONLY)?;
                next.unlink(name)?;
            }
        }
        unlinkat(&root.file, "next", UnlinkatFlags::RemoveDir)?;
        root.file.sync_all()?;
    }
    requests::consume(requests, &publication.requests)?;
    root.unlink("publish.json")?;
    Ok(())
}
