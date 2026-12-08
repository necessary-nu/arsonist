use std::{
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};

use super::Metadata;
use crate::{
    backend::Backend,
    images::{Meta, download_layers, parse_env},
    layers,
    registry::{Client, Platform, Reference, Resolved},
};

pub const DISK_FILE: &str = "disk.vhdx";
pub const LAYERCHAIN_FILE: &str = "layerchain.json";
const DEFAULT_SANDBOX_VHDX_BYTES: u64 = 20 << 30;

/// Per-boot writable storage prepared from an immutable Windows generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootClone {
    Container {
        layers: Vec<PathBuf>,
        sandbox_folder: PathBuf,
    },
    Hyperv {
        boot_vhdx: PathBuf,
    },
}

// [spec:ars:req:arrowslit.images.vm]
pub fn build_vm(
    client: &mut Client,
    reference: &Reference,
    resolved: &Resolved,
    directory: &Path,
) -> Result<Meta> {
    let config = client.image_config(reference, &resolved.manifest)?;
    Platform::WindowsAmd64.check(&config)?;
    let blobs = download_layers(client, reference, resolved, directory)?;
    let metadata = extract_vm_bundle(&blobs, directory)?;
    fs::remove_dir_all(directory.join("blobs"))?;
    Ok(Meta {
        image: reference.pinned(&resolved.digest),
        env: parse_env(config.config.env.as_deref().unwrap_or_default()),
        entrypoint: config.config.entrypoint.unwrap_or_default(),
        cmd: config.config.cmd.unwrap_or_default(),
        user: config.config.user.filter(|s| !s.is_empty()),
        working_dir: config.config.working_dir.filter(|s| !s.is_empty()),
        macos: None,
        windows: Some(metadata),
    })
}

// [spec:ars:req:arrowslit.images.container]
pub fn build_container(
    client: &mut Client,
    reference: &Reference,
    resolved: &Resolved,
    directory: &Path,
) -> Result<Meta> {
    let config = client.image_config(reference, &resolved.manifest)?;
    Platform::WindowsAmd64.check(&config)?;
    let blobs = download_layers(client, reference, resolved, directory)?;
    let metadata = unpack_container_layers(&blobs, directory)?;
    fs::remove_dir_all(directory.join("blobs"))?;
    Ok(Meta {
        image: reference.pinned(&resolved.digest),
        env: parse_env(config.config.env.as_deref().unwrap_or_default()),
        entrypoint: config.config.entrypoint.unwrap_or_default(),
        cmd: config.config.cmd.unwrap_or_default(),
        user: config.config.user.filter(|s| !s.is_empty()),
        working_dir: config.config.working_dir.filter(|s| !s.is_empty()),
        macos: None,
        windows: Some(metadata),
    })
}

// [spec:ars:req:arrowslit.images.vm]
fn extract_vm_bundle(blobs: &[PathBuf], directory: &Path) -> Result<Metadata> {
    let plan = layers::plan(blobs)?;
    let mut raw_meta = Limited {
        bytes: Vec::new(),
        limit: 64 * 1024,
    };
    ensure!(
        layers::extract(blobs, &plan, "windows.json", &mut raw_meta)?,
        "Windows VM image lacks regular /windows.json"
    );
    let metadata: Metadata =
        serde_json::from_slice(&raw_meta.bytes).context("invalid /windows.json")?;
    if let Some(template) = &metadata.secure_boot_template {
        arrowslit::validate_uuid(template)?;
    }

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(DISK_FILE))?;
    let mut output = Sparse::new(file);
    ensure!(
        layers::extract(blobs, &plan, DISK_FILE, &mut output)?,
        "Windows VM image lacks regular /{DISK_FILE}"
    );
    let file = output.finish()?;
    ensure!(file.metadata()?.len() > 0, "Windows /{DISK_FILE} is empty");
    file.sync_all()?;
    #[cfg(windows)]
    arrowslit::confinement::apply_readonly_base_dacl(&directory.join(DISK_FILE))?;
    Ok(metadata)
}

// [spec:ars:req:arrowslit.images.container]
fn unpack_container_layers(blobs: &[PathBuf], directory: &Path) -> Result<Metadata> {
    ensure!(!blobs.is_empty(), "Windows container image has no layers");
    let layers_root = directory.join("layers");
    fs::create_dir_all(&layers_root)?;

    let mut parent_chain: Vec<String> = Vec::new();
    let mut ordered_top_to_base: Vec<String> = Vec::with_capacity(blobs.len());

    for (idx, blob) in blobs.iter().enumerate() {
        let rel = format!("layers/layer-{idx:03}");
        let layer_dir = directory.join(&rel);
        fs::create_dir_all(&layer_dir)?;
        unpack_layer_tar(blob, &layer_dir)?;

        let chain_json = serde_json::to_vec_pretty(&parent_chain)?;
        fs::write(layer_dir.join(LAYERCHAIN_FILE), chain_json)?;

        let abs = fs::canonicalize(&layer_dir).unwrap_or_else(|_| layer_dir.clone());
        parent_chain.insert(0, abs.to_string_lossy().into_owned());
        ordered_top_to_base.insert(0, rel);
    }

    Ok(Metadata {
        layers: ordered_top_to_base,
        enable_ui: false,
        ..Default::default()
    })
}

fn unpack_layer_tar(blob: &Path, dest: &Path) -> Result<()> {
    let reader = layers::open_layer(blob)?;
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let rel = safe_relative_path(&entry.path()?)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dest.join(&rel);
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry_type.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&target)?;
            io::copy(&mut entry, &mut out)?;
        }
    }
    Ok(())
}

fn safe_relative_path(raw: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => bail!("layer path {:?} escapes target directory", raw),
        }
    }
    Ok(out)
}

/// Prepare a private writable boot clone without modifying `version_dir`.
// [spec:ars:req:arrowslit.images.clone]
pub fn prepare_boot_clone(
    backend: Backend,
    version_dir: &Path,
    meta: &Metadata,
    boot_dir: &Path,
) -> Result<BootClone> {
    prepare_boot_clone_with(
        backend,
        version_dir,
        meta,
        boot_dir,
        |child, parent| {
            #[cfg(windows)]
            {
                arrowslit::hcs::create_differencing_vhdx(child, parent)
            }
            #[cfg(not(windows))]
            {
                let _ = (child, parent);
                bail!("differencing VHDX creation requires Windows")
            }
        },
        |path, bytes| {
            #[cfg(windows)]
            {
                arrowslit::hcs::create_dynamic_vhdx(path, bytes)
            }
            #[cfg(not(windows))]
            {
                let _ = (path, bytes);
                bail!("sandbox VHDX creation requires Windows")
            }
        },
    )
}

fn prepare_boot_clone_with(
    backend: Backend,
    version_dir: &Path,
    meta: &Metadata,
    boot_dir: &Path,
    make_diff: impl FnOnce(&Path, &Path) -> Result<()>,
    make_sandbox: impl FnOnce(&Path, u64) -> Result<()>,
) -> Result<BootClone> {
    fs::create_dir_all(boot_dir)?;
    match backend {
        Backend::WindowsHyperv => {
            let base = version_dir.join(DISK_FILE);
            ensure!(base.is_file(), "base VHDX missing at {}", base.display());
            let boot_vhdx = boot_dir.join(DISK_FILE);
            make_diff(&boot_vhdx, &base)?;
            Ok(BootClone::Hyperv { boot_vhdx })
        }
        Backend::WindowsContainer => {
            ensure!(
                !meta.layers.is_empty(),
                "container image metadata has no layers"
            );
            let mut layers = Vec::with_capacity(meta.layers.len());
            for rel in &meta.layers {
                let p = version_dir.join(rel);
                ensure!(p.is_dir(), "container layer missing at {}", p.display());
                layers.push(p);
            }
            let sandbox_folder = boot_dir.join("sandbox");
            fs::create_dir_all(&sandbox_folder)?;
            make_sandbox(
                &sandbox_folder.join("sandbox.vhdx"),
                DEFAULT_SANDBOX_VHDX_BYTES,
            )?;
            Ok(BootClone::Container {
                layers,
                sandbox_folder,
            })
        }
        other => bail!("{other:?} is not a Windows backend"),
    }
}

struct Sparse {
    file: File,
    length: u64,
}

impl Sparse {
    fn new(file: File) -> Self {
        Self { file, length: 0 }
    }

    fn finish(self) -> io::Result<File> {
        self.file.set_len(self.length)?;
        Ok(self.file)
    }
}

impl Write for Sparse {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = self
            .length
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("disk length overflow"))?;
        if bytes.iter().all(|b| *b == 0) {
            self.file.seek(SeekFrom::Start(length))?;
        } else {
            self.file.write_all(bytes)?;
        }
        self.length = length;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

struct Limited {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("Windows metadata exceeds limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_tar(path: &Path, entries: &[(&str, &[u8])]) {
        let mut builder = tar::Builder::new(File::create(path).unwrap());
        for (name, data) in entries {
            let mut hdr = tar::Header::new_ustar();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder.append_data(&mut hdr, name, *data).unwrap();
        }
        builder.finish().unwrap();
    }

    // [spec:ars:req:arrowslit.images.vm/test]
    // [spec:ars:req:arrowslit.images.clone/test]
    #[test]
    fn vm_bundle_extracts_vhdx_and_clones_privately() {
        let root = temp_dir("arsonist-win-vm");
        let layer = root.join("layer.tar");
        let meta_json =
            br#"{"secure_boot_template":"1734c6e8-3154-4dda-ba5f-a874cc483422","enable_vtpm":true}"#;
        write_tar(
            &layer,
            &[("windows.json", meta_json), (DISK_FILE, b"vhdx-bytes")],
        );

        let gen_dir = root.join("gen");
        fs::create_dir_all(&gen_dir).unwrap();
        let meta = extract_vm_bundle(&[layer], &gen_dir).unwrap();
        assert!(meta.enable_vtpm);
        assert_eq!(fs::read(gen_dir.join(DISK_FILE)).unwrap(), b"vhdx-bytes");

        let boot_dir = root.join("boot");
        let clone = prepare_boot_clone_with(
            Backend::WindowsHyperv,
            &gen_dir,
            &meta,
            &boot_dir,
            |child, parent| {
                assert_eq!(parent, gen_dir.join(DISK_FILE));
                fs::write(child, b"diff-vhdx")?;
                Ok(())
            },
            |_, _| panic!("unexpected sandbox call"),
        )
        .unwrap();
        assert_eq!(
            clone,
            BootClone::Hyperv {
                boot_vhdx: boot_dir.join(DISK_FILE)
            }
        );
        assert_eq!(fs::read(gen_dir.join(DISK_FILE)).unwrap(), b"vhdx-bytes");
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:arrowslit.images.container/test]
    // [spec:ars:req:arrowslit.images.clone/test]
    #[test]
    fn container_layers_write_layerchain_and_clone_sandbox() {
        let root = temp_dir("arsonist-win-ctr");
        let l0 = root.join("l0.tar");
        let l1 = root.join("l1.tar");
        write_tar(&l0, &[("Files/base.txt", b"base")]);
        write_tar(&l1, &[("Files/app.txt", b"app")]);

        let gen_dir = root.join("gen");
        fs::create_dir_all(&gen_dir).unwrap();
        let meta = unpack_container_layers(&[l0, l1], &gen_dir).unwrap();
        assert_eq!(meta.layers, ["layers/layer-001", "layers/layer-000"]);

        let chain0: Vec<String> = serde_json::from_slice(
            &fs::read(gen_dir.join("layers/layer-000/layerchain.json")).unwrap(),
        )
        .unwrap();
        assert!(chain0.is_empty());
        let chain1: Vec<String> = serde_json::from_slice(
            &fs::read(gen_dir.join("layers/layer-001/layerchain.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(chain1.len(), 1);
        assert!(chain1[0].ends_with("layer-000"));

        let boot_dir = root.join("boot");
        let clone = prepare_boot_clone_with(
            Backend::WindowsContainer,
            &gen_dir,
            &meta,
            &boot_dir,
            |_, _| panic!("unexpected diff call"),
            |sandbox_vhdx, _| {
                fs::write(sandbox_vhdx, b"sandbox")?;
                Ok(())
            },
        )
        .unwrap();
        match clone {
            BootClone::Container {
                layers,
                sandbox_folder,
            } => {
                assert_eq!(layers.len(), 2);
                assert!(sandbox_folder.join("sandbox.vhdx").is_file());
            }
            BootClone::Hyperv { .. } => panic!("expected container clone"),
        }
        fs::remove_dir_all(root).unwrap();
    }
}
