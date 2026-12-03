use std::{ffi::CString, fs::File, io::Read, os::unix::fs::MetadataExt};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use crabapple::protocol::{Launch, VERSION};
use objc2::AnyThread;
use objc2_foundation::{NSData, NSProcessInfo};
use objc2_virtualization::{VZMacHardwareModel, VZMacMachineIdentifier};

use crate::{
    backend::Backend,
    config::{Config, Slot},
    images::{self, Meta, Version},
};

mod files;

pub struct Generation {
    pub metadata: Meta,
    disk: File,
    nvram: File,
}

impl Generation {
    // [spec:ars:req:crabapple.images.bundle]
    pub fn open(version: &Version) -> Result<Self> {
        let directory = files::directory(&version.dir)?;
        let directory_metadata = directory.metadata()?;
        ensure!(
            (directory_metadata.uid() == nix::unistd::geteuid().as_raw()
                || directory_metadata.uid() == 0)
                && directory_metadata.mode() & 0o022 == 0,
            "image generation must be controlled by its publisher"
        );
        let mut bytes = vec![];
        files::immutable_file(&directory, c"image.json")?
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 64 * 1024, "image manifest exceeds 64 KiB");
        let metadata: Meta = serde_json::from_slice(&bytes)?;
        ensure!(
            metadata == version.meta,
            "image generation changed while it was selected"
        );
        metadata
            .macos
            .as_ref()
            .context("image generation is not a macOS image")?
            .validate()?;
        Ok(Self {
            metadata,
            disk: files::immutable_file(&directory, c"disk.img")?,
            nvram: files::immutable_file(&directory, c"nvram.bin")?,
        })
    }

    // [spec:ars:req:crabapple.host.compatibility]
    pub fn check_host(&self) -> Result<()> {
        let metadata = self
            .metadata
            .macos
            .as_ref()
            .context("missing macOS metadata")?;
        let host = NSProcessInfo::processInfo().operatingSystemVersion();
        metadata.check_host_version([
            host.majorVersion.try_into()?,
            host.minorVersion.try_into()?,
            host.patchVersion.try_into()?,
        ])?;
        // SAFETY: The immutable framework model stays on this thread and retains its serialized bytes.
        let model = unsafe {
            VZMacHardwareModel::initWithDataRepresentation(
                VZMacHardwareModel::alloc(),
                &NSData::with_bytes(&STANDARD.decode(&metadata.hardware_model)?),
            )
        }
        .context("invalid macOS hardware model")?;
        // SAFETY: This only queries the immutable model created above.
        ensure!(
            unsafe { model.isSupported() },
            "image hardware model is unsupported on this host"
        );
        Ok(())
    }
}

pub struct Prepared {
    pub launch: Launch,
    pub executable: std::path::PathBuf,
    pub uid: u32,
    pub image: Meta,
    directory: files::Directory,
    pub(crate) sandbox: super::sandbox::cleanup::Cleanup,
    discard_started: std::cell::Cell<bool>,
}

pub(crate) mod disposal;

impl Prepared {
    // [spec:ars:req:crabapple.images.clone]
    pub fn for_slot(config: &Config, slot: &Slot, generation: &Generation) -> Result<Self> {
        ensure!(
            config.backend == Backend::Crabapple,
            "macOS boot requires the Crabapple backend"
        );
        let current = nix::unistd::getuid();
        let uid = config.slot_uid(slot);
        ensure!(
            current == nix::unistd::geteuid()
                && uid > 0
                && (current.is_root() || current.as_raw() == uid),
            "cannot prepare the configured unprivileged slot identity"
        );
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))?
            .context("slot identity has no account")?;
        generation.check_host()?;
        let mut entropy = [0u8; 16];
        // SAFETY: The writable buffer is smaller than getentropy's 256-byte limit.
        ensure!(
            unsafe { libc::getentropy(entropy.as_mut_ptr().cast(), entropy.len()) } == 0,
            "creating boot identity: {}",
            std::io::Error::last_os_error()
        );
        let suffix: String = entropy.iter().map(|byte| format!("{byte:02x}")).collect();
        let boot_id = format!("{}-{suffix}", slot.name);
        let template = &config
            .crabapple
            .as_ref()
            .context("missing Crabapple configuration")?
            .executable;
        let sandbox = super::sandbox::Sandbox::prepare(template, &boot_id, &user)?;
        let data = &sandbox.data;
        let data_file = files::directory(data)
            .context("slot's signed executor sandbox has not been initialized")?;
        let data_metadata = data_file.metadata()?;
        ensure!(
            data_metadata.uid() == uid && data_metadata.mode() & 0o022 == 0,
            "slot sandbox must be controlled by its identity"
        );
        let boots = files::Directory::create(&data_file, data, c"boots", true)?;
        let owner = boots.file.metadata()?.uid();
        ensure!(
            owner == uid || owner == current.as_raw(),
            "boot parent belongs to another identity"
        );
        files::assign(&boots.file, uid, user.gid.as_raw())?;
        let directory = files::Directory::create(
            &boots.file,
            &boots.path,
            &CString::new(boot_id.as_bytes())?,
            false,
        )?;
        let result = (|| {
            for (file, name) in [
                (&generation.disk, c"disk.img"),
                (&generation.nvram, c"nvram.bin"),
            ] {
                files::clone_disk(file, &directory.file, name, uid, user.gid.as_raw())?;
            }
            files::assign(&directory.file, uid, user.gid.as_raw())?;
            #[cfg(feature = "macos-vm-tests")]
            if let Some(input) = std::env::var_os("ARSONIST_TEST_CONFINEMENT_INPUT") {
                use std::io::Write;
                ensure!(
                    !current.is_root() && current.as_raw() == uid,
                    "test fixtures require the current unprivileged user"
                );
                let mut bytes = vec![];
                File::open(input)?.take(65537).read_to_end(&mut bytes)?;
                ensure!(
                    bytes.len() <= 65536,
                    "confinement fixture exceeds its bound"
                );
                let mut output = files::open_at(
                    &directory.file,
                    c"confinement-test.json",
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                )?;
                output.write_all(&bytes)?;
                files::open_at(
                    &directory.file,
                    c"confinement-allowed.img",
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                )?
                .set_len(1024 * 1024)?;
            }
            // SAFETY: The new immutable machine identity is serialized on the thread that creates it.
            let machine_identifier =
                unsafe { VZMacMachineIdentifier::new().dataRepresentation().to_vec() };
            let pool = config.pool(slot);
            let launch = Launch {
                version: VERSION,
                boot_id,
                directory: directory.path.clone(),
                cpu_count: pool.vcpus().try_into()?,
                memory_mib: pool.memory_mib(),
                hardware_model: generation
                    .metadata
                    .macos
                    .as_ref()
                    .context("missing macOS metadata")?
                    .hardware_model
                    .clone(),
                machine_identifier: STANDARD.encode(machine_identifier),
                mac_address: config.network.subnet.slot(slot.index)?.guest_mac,
                cache: false,
            };
            launch.validate()?;
            Ok(launch)
        })();
        match result {
            Ok(launch) => Ok(Self {
                launch,
                executable: sandbox.executable,
                uid,
                image: generation.metadata.clone(),
                directory,
                sandbox: sandbox.cleanup,
                discard_started: std::cell::Cell::new(false),
            }),
            Err(error) => {
                directory
                    .remove()
                    .context("removing incomplete boot preparation")?;
                sandbox.cleanup.remove()?;
                Err(error)
            }
        }
    }

    /// Only call before launching or after the supervisor establishes that the VM has stopped.
    pub fn discard(&self) -> Result<()> {
        self.sandbox
            .verify_boot(&self.launch.boot_id, &self.launch.directory, self.uid)?;
        if !self.discard_started.get() {
            self.sandbox.check_present()?;
            self.discard_started.set(true);
        }
        self.sandbox.remove()
    }
}

pub fn prepare(config: &Config, slot: &Slot) -> Result<Option<Prepared>> {
    let Some(version) =
        images::current_version(&images::image_dir(config, &config.pool(slot).image))?
    else {
        return Ok(None);
    };
    Prepared::for_slot(config, slot, &Generation::open(&version)?).map(Some)
}

#[cfg(test)]
mod tests;
