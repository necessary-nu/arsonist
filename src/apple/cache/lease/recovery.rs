use std::io::Read;

use serde::{Deserialize, Serialize};

use super::*;
use crate::apple::permissions::Identity;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Recovery {
    pub store_path: PathBuf,
    pub boot_path: PathBuf,
    pub slot_uid: u32,
    store: Identity,
    boot: Identity,
    image: Identity,
    record: Identity,
    contents: Vec<u8>,
    bytes: u64,
    owner_uid: u32,
    owner_gid: u32,
}

impl Recovery {
    pub fn capture(lease: &Lease) -> Result<Self> {
        ensure!(
            lease.phase == Phase::Attached,
            "cache reclaim already started"
        );
        check_directory(&lease.store_path, &lease.store, lease.identity.uid())?;
        check_directory(&lease.boot_path, &lease.boot, lease.slot_uid)?;
        check_named(&lease.store, c"lease.json", &lease.record)?;
        check_named(&lease.boot, c"cache.img", &lease.image)?;
        check_image(&lease.image, &lease.identity, lease.slot_uid)?;
        Ok(Self {
            store_path: lease.store_path.clone(),
            boot_path: lease.boot_path.clone(),
            slot_uid: lease.slot_uid,
            store: Identity::of(&lease.store.metadata()?),
            boot: Identity::of(&lease.boot.metadata()?),
            image: Identity::of(&lease.identity),
            record: Identity::of(&lease.record.metadata()?),
            contents: lease.contents.clone(),
            bytes: lease.identity.len(),
            owner_uid: lease.identity.uid(),
            owner_gid: lease.identity.gid(),
        })
    }

    /// The caller holds slot ownership and the cache store lock after proving termination.
    pub fn reclaim(&self) -> Result<()> {
        ensure!(
            self.owner_uid == nix::unistd::geteuid().as_raw(),
            "cache supervisor changed"
        );
        let store = directory(&self.store_path, self.owner_uid)?;
        ensure!(
            Identity::of(&store.metadata()?) == self.store,
            "cache store changed"
        );
        let record = match openat(
            &store,
            "lease.json",
            FLAGS | OFlag::O_RDONLY | OFlag::O_NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => Some(File::from(fd)),
            Err(Errno::ENOENT) => None,
            Err(error) => return Err(error.into()),
        };
        if let Some(record) = &record {
            let metadata = record.metadata()?;
            ensure!(
                metadata.is_file()
                    && Identity::of(&metadata) == self.record
                    && metadata.uid() == self.owner_uid
                    && metadata.mode() & 0o7777 == 0o600
                    && metadata.nlink() == 1,
                "cache lease changed"
            );
            permissions::require_no_acl(record)?;
            let mut contents = vec![];
            record
                .take(self.contents.len() as u64 + 1)
                .read_to_end(&mut contents)?;
            ensure!(contents == self.contents, "cache lease binding changed");
        }
        let image = match openat(
            &store,
            "cache.img",
            FLAGS | OFlag::O_RDWR | OFlag::O_NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(Errno::ENOENT) => {
                ensure!(record.is_some(), "cache disk and lease are both missing");
                let boot = self.open_boot()?;
                let image = File::from(openat(
                    &boot,
                    "cache.img",
                    FLAGS | OFlag::O_RDWR | OFlag::O_NONBLOCK,
                    Mode::empty(),
                )?);
                self.check_image(&image)?;
                check_named(&boot, c"cache.img", &image)?;
                image.sync_all()?;
                move_image(&boot, &store)?;
                boot.sync_all()?;
                store.sync_all()?;
                image
            }
            Err(error) => return Err(error.into()),
        };
        self.check_image(&image)?;
        check_named(&store, c"cache.img", &image)?;
        if let Some(record) = &record {
            let boot = self.open_boot()?;
            ensure!(
                matches!(
                    fstatat(&boot, "cache.img", AtFlags::AT_SYMLINK_NOFOLLOW),
                    Err(Errno::ENOENT)
                ),
                "boot still has a cache disk"
            );
            assign(&image, self.owner_uid, self.owner_gid)?;
            image.sync_all()?;
            boot.sync_all()?;
            store.sync_all()?;
            check_named(&store, c"lease.json", record)?;
            unlinkat(&store, "lease.json", UnlinkatFlags::NoRemoveDir)?;
        } else {
            let metadata = image.metadata()?;
            ensure!(
                metadata.uid() == self.owner_uid && metadata.gid() == self.owner_gid,
                "released cache ownership changed"
            );
        }
        store.sync_all()?;
        Ok(())
    }

    fn open_boot(&self) -> Result<File> {
        let boot = directory(&self.boot_path, self.slot_uid)?;
        ensure!(
            Identity::of(&boot.metadata()?) == self.boot,
            "cache boot directory changed"
        );
        Ok(boot)
    }

    fn check_image(&self, image: &File) -> Result<()> {
        let metadata = image.metadata()?;
        ensure!(
            Identity::of(&metadata) == self.image
                && metadata.len() == self.bytes
                && (metadata.uid() == self.slot_uid || metadata.uid() == self.owner_uid),
            "cache image changed"
        );
        check_image(image, &metadata, metadata.uid())
    }
}
