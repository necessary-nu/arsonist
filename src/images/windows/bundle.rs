use std::{
    fs::{self, File, OpenOptions},
    io::{self, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use arrowslit::staging::{self, EntryKind, StagingTree};

use super::{
    Metadata,
    names::{check_layer_names, layer_names},
};
use crate::{
    backend::Backend,
    images::{Meta, download_layers, parse_env},
    layers,
    registry::{Client, Platform, Reference, Resolved},
};

pub const DISK_FILE: &str = "disk.vhdx";
pub const DISK_QCOW2_FILE: &str = "disk.qcow2";
pub const OVMF_VARS_FILE: &str = "ovmf_vars.fd";
pub const KVM_OVERLAY_FILE: &str = "boot.qcow2";
pub const LAYERCHAIN_FILE: &str = "layerchain.json";

fn manifest_layer_names(resolved: &Resolved) -> Result<Vec<String>> {
    layer_names(resolved.manifest.layers.iter().map(|l| l.digest.as_str()))
}

/// Locate a direct KVM VM base disk (`disk.qcow2` or `disk.vhdx`) inside a
/// published generation directory and return `(path, qemu_format)`.
pub fn kvm_base_disk(version_dir: &Path) -> Option<(PathBuf, &'static str)> {
    let qcow2 = version_dir.join(DISK_QCOW2_FILE);
    if qcow2.is_file() {
        return Some((qcow2, "qcow2"));
    }
    let vhdx = version_dir.join(DISK_FILE);
    if vhdx.is_file() {
        return Some((vhdx, "vhdx"));
    }
    None
}

/// Return the image-bundled `ovmf_vars.fd` template if the generation provided one.
pub fn kvm_ovmf_vars(version_dir: &Path) -> Option<PathBuf> {
    let vars = version_dir.join(OVMF_VARS_FILE);
    vars.is_file().then_some(vars)
}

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
        reference: None,
        platform: Some(crate::registry::Platform::WindowsAmd64),
        env: parse_env(config.config.env.as_deref().unwrap_or_default()),
        entrypoint: config.config.entrypoint.unwrap_or_default(),
        cmd: config.config.cmd.unwrap_or_default(),
        user: config.config.user.filter(|s| !s.is_empty()),
        working_dir: config.config.working_dir.filter(|s| !s.is_empty()),
        macos: None,
        windows: Some(metadata),
        local: None,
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
    let names = manifest_layer_names(resolved)?;
    let metadata = unpack_container_layers_with(&blobs, &names, directory, cfg!(windows))?;
    fs::remove_dir_all(directory.join("blobs"))?;
    Ok(Meta {
        image: reference.pinned(&resolved.digest),
        reference: None,
        platform: Some(crate::registry::Platform::WindowsAmd64),
        env: parse_env(config.config.env.as_deref().unwrap_or_default()),
        entrypoint: config.config.entrypoint.unwrap_or_default(),
        cmd: config.config.cmd.unwrap_or_default(),
        user: config.config.user.filter(|s| !s.is_empty()),
        working_dir: config.config.working_dir.filter(|s| !s.is_empty()),
        macos: None,
        windows: Some(metadata),
        local: None,
    })
}

// [spec:ars:req:windows-kvm.images.vm]
pub fn build_kvm(
    client: &mut Client,
    reference: &Reference,
    resolved: &Resolved,
    directory: &Path,
) -> Result<Meta> {
    let config = client.image_config(reference, &resolved.manifest)?;
    Platform::WindowsAmd64.check(&config)?;
    let blobs = download_layers(client, reference, resolved, directory)?;
    let plan = layers::plan(&blobs)?;
    let mut probe_meta = Limited {
        bytes: Vec::new(),
        limit: 64 * 1024,
    };
    let metadata = if layers::extract(&blobs, &plan, "windows.json", &mut probe_meta)? {
        extract_kvm_vm_bundle_with_meta(&blobs, &plan, &probe_meta.bytes, directory)?
    } else {
        stage_kvm_container_blobs(&blobs, &manifest_layer_names(resolved)?, directory)?
    };
    fs::remove_dir_all(directory.join("blobs"))?;
    Ok(Meta {
        image: reference.pinned(&resolved.digest),
        reference: None,
        platform: Some(crate::registry::Platform::WindowsAmd64),
        env: parse_env(config.config.env.as_deref().unwrap_or_default()),
        entrypoint: config.config.entrypoint.unwrap_or_default(),
        cmd: config.config.cmd.unwrap_or_default(),
        user: config.config.user.filter(|s| !s.is_empty()),
        working_dir: config.config.working_dir.filter(|s| !s.is_empty()),
        macos: None,
        windows: Some(metadata),
        local: None,
    })
}

// [spec:ars:req:windows-kvm.images.vm]
fn extract_kvm_vm_bundle_with_meta(
    blobs: &[PathBuf],
    plan: &layers::Plan,
    raw_meta: &[u8],
    directory: &Path,
) -> Result<Metadata> {
    let metadata: Metadata = serde_json::from_slice(raw_meta).context("invalid /windows.json")?;
    if let Some(template) = &metadata.secure_boot_template {
        arrowslit::validate_uuid(template)?;
    }

    let mut extracted_disk = false;
    for disk_name in [DISK_QCOW2_FILE, DISK_FILE] {
        let dest = directory.join(disk_name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)?;
        let mut output = Sparse::new(file);
        if layers::extract(blobs, plan, disk_name, &mut output)? {
            let file = output.finish()?;
            ensure!(file.metadata()?.len() > 0, "Windows /{disk_name} is empty");
            file.sync_all()?;
            extracted_disk = true;
            break;
        }
        drop(output);
        let _ = fs::remove_file(&dest);
    }
    ensure!(
        extracted_disk,
        "Windows KVM VM image lacks regular /{DISK_QCOW2_FILE} or /{DISK_FILE}"
    );

    let mut ovmf_vars = Limited {
        bytes: Vec::new(),
        limit: 16 * 1024 * 1024,
    };
    if layers::extract(blobs, plan, OVMF_VARS_FILE, &mut ovmf_vars)? && !ovmf_vars.bytes.is_empty()
    {
        fs::write(directory.join(OVMF_VARS_FILE), &ovmf_vars.bytes)?;
    }
    Ok(metadata)
}

/// Stage raw Windows OCI container layer blobs for UVM prep-boot
/// finalization, each named for the folder its layer will be stored in.
// [spec:ars:req:arrowslit.images.windows-paths]
fn stage_kvm_container_blobs(
    blobs: &[PathBuf],
    names: &[String],
    directory: &Path,
) -> Result<Metadata> {
    ensure!(!blobs.is_empty(), "Windows container image has no layers");
    ensure!(blobs.len() == names.len(), "one name per layer blob");
    check_layer_names(names)?;
    let oci_dir = directory.join("oci-layers");
    fs::create_dir_all(&oci_dir)?;
    let mut ordered_top_to_base = Vec::with_capacity(blobs.len());
    for (blob, name) in blobs.iter().zip(names) {
        let name = format!("{name}.blob");
        let dest = oci_dir.join(&name);
        if fs::rename(blob, &dest).is_err() {
            fs::copy(blob, &dest)?;
        }
        ordered_top_to_base.insert(0, format!("oci-layers/{name}"));
    }
    Ok(Metadata {
        layers: ordered_top_to_base,
        enable_ui: false,
        ..Default::default()
    })
}

/// Create an O(1) `qcow2` backing-file overlay referencing `base_disk` without
/// mutating `base_disk`.
// [spec:ars:req:windows-kvm.images.vm]
pub fn create_qcow2_overlay(
    qemu_img: &Path,
    base_disk: &Path,
    base_format: &str,
    overlay: &Path,
) -> Result<()> {
    ensure!(
        base_disk.is_file(),
        "base disk missing at {}",
        base_disk.display()
    );
    ensure!(
        matches!(base_format, "qcow2" | "vhdx" | "raw"),
        "unsupported backing disk format {base_format:?}"
    );
    if let Some(parent) = overlay.parent() {
        fs::create_dir_all(parent)?;
    }
    let abs_base = fs::canonicalize(base_disk).unwrap_or_else(|_| base_disk.to_path_buf());
    let output = std::process::Command::new(qemu_img)
        .args(["create", "-f", "qcow2", "-F", base_format, "-b"])
        .arg(&abs_base)
        .arg(overlay)
        .output()
        .with_context(|| format!("running {}", qemu_img.display()))?;
    ensure!(
        output.status.success(),
        "qemu-img create overlay failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

/// Prepare a fresh per-boot `qcow2` overlay for a `windows-kvm` VM generation.
// [spec:ars:req:windows-kvm.images.vm]
pub fn prepare_kvm_boot_overlay(
    qemu_img: &Path,
    version_dir: &Path,
    boot_dir: &Path,
) -> Result<PathBuf> {
    let (base_disk, base_format) = kvm_base_disk(version_dir).with_context(|| {
        format!(
            "generation {} has neither {DISK_QCOW2_FILE} nor {DISK_FILE}",
            version_dir.display()
        )
    })?;
    let overlay = boot_dir.join(KVM_OVERLAY_FILE);
    create_qcow2_overlay(qemu_img, &base_disk, base_format, &overlay)?;
    Ok(overlay)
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

#[cfg(test)]
fn unpack_container_layers(
    blobs: &[PathBuf],
    names: &[String],
    directory: &Path,
) -> Result<Metadata> {
    unpack_container_layers_with(blobs, names, directory, false)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct WinEntryMeta {
    pub(super) raw_sd: Option<Vec<u8>>,
    pub(super) sddl: Option<String>,
    pub(super) file_attr: Option<u32>,
    pub(super) reparse: Option<Vec<u8>>,
    pub(super) mount_point: bool,
    pub(super) eas: Vec<(String, Vec<u8>)>,
}

fn strip_verbatim(path: &Path) -> PathBuf {
    path.to_string_lossy()
        .strip_prefix(r"\\?\")
        .map_or_else(|| path.to_path_buf(), PathBuf::from)
}

/// Unpacks `blobs` (base first) into `directory\layers\<name>`, each into
/// the folder [`layer_names`] named for it.
// [spec:ars:req:arrowslit.images.container]
// [spec:ars:req:arrowslit.images.windows-paths]
fn unpack_container_layers_with(
    blobs: &[PathBuf],
    names: &[String],
    directory: &Path,
    stage_children: bool,
) -> Result<Metadata> {
    ensure!(!blobs.is_empty(), "Windows container image has no layers");
    ensure!(blobs.len() == names.len(), "one name per layer blob");
    check_layer_names(names)?;
    #[cfg(windows)]
    arrowslit::layer::enable_backup_restore_privileges();
    let layers_root = directory.join("layers");
    fs::create_dir_all(&layers_root)?;

    let mut parent_chain: Vec<String> = Vec::new();
    let mut ordered_top_to_base: Vec<String> = Vec::with_capacity(blobs.len());

    for (idx, (blob, name)) in blobs.iter().zip(names).enumerate() {
        let rel = format!("layers/{name}");
        let layer_dir = layers_root.join(name);

        if stage_children && idx > 0 {
            // vmcompute records the path it imports a child layer at, so the
            // archive waits for the layer's permanent path.
            let staged = layers_root.join(staged_blob(name));
            if fs::rename(blob, &staged).is_err() {
                fs::copy(blob, &staged)?;
            }
        } else {
            fs::create_dir_all(&layer_dir)?;
            unpack_layer_tar(blob, &layer_dir)?;
            let chain_json = serde_json::to_vec_pretty(&parent_chain)?;
            staging::create_file(&layer_dir.join(LAYERCHAIN_FILE))?.write_all(&chain_json)?;
            let abs =
                strip_verbatim(&fs::canonicalize(&layer_dir).unwrap_or_else(|_| layer_dir.clone()));
            parent_chain.insert(0, abs.to_string_lossy().into_owned());
        }

        ordered_top_to_base.insert(0, rel);
    }

    Ok(Metadata {
        layers: ordered_top_to_base,
        enable_ui: false,
        ..Default::default()
    })
}

/// Where a child layer's archive waits in the layers directory until the
/// layer is imported at its permanent path.
pub(super) fn staged_blob(name: &str) -> String {
    format!(".{name}.blob")
}

/// Unpack `blobs` (base first) into `directory\layers\<name>` and finalize
/// them there, for a `directory` already at its permanent path.
#[cfg(windows)]
pub fn build_container_layers_in_place(
    blobs: &[PathBuf],
    names: &[String],
    directory: &Path,
) -> Result<()> {
    let meta = unpack_container_layers_with(blobs, names, directory, true)?;
    finalize_container_layers(directory, &meta)
}

/// Finalize Windows container layers at their permanent `version_dir` path
/// (after renaming out of `.partial`) so `vmcompute.dll`'s differencing VHDX
/// chains (`blank.vhdx`, `SystemTemplate.vhdx`) and `layerchain.json` record
/// the final directory paths.
#[cfg(windows)]
pub fn finalize_container_layers(version_dir: &Path, meta: &Metadata) -> Result<()> {
    if meta.layers.is_empty() {
        return Ok(());
    }
    arrowslit::layer::enable_backup_restore_privileges();
    let layers_root = version_dir.join("layers");
    let mut parent_paths: Vec<PathBuf> = Vec::new();
    let mut parent_chain: Vec<String> = Vec::new();

    // `meta.layers` is ordered top-to-base; finalize base-to-top.
    for (idx, rel) in meta.layers.iter().rev().enumerate() {
        let name = rel
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .context("invalid layer name in metadata")?;
        let layer_dir = layers_root.join(name);
        if idx == 0 {
            arrowslit::layer::process_base_layer(&layer_dir)?;
        } else {
            super::child::import(&layers_root, name, &parent_paths)?;
        }
        let chain_json = serde_json::to_vec_pretty(&parent_chain)?;
        fs::write(layer_dir.join(LAYERCHAIN_FILE), chain_json)?;
        let abs =
            strip_verbatim(&fs::canonicalize(&layer_dir).unwrap_or_else(|_| layer_dir.clone()));
        parent_chain.insert(0, abs.to_string_lossy().into_owned());
        parent_paths.insert(0, abs);
    }
    Ok(())
}

/// Destroy Windows container layers under `version_dir/layers` (top-to-base) so
/// `fs::remove_dir_all` can cleanly remove pruned or aborted versions.
pub fn destroy_container_layers(version_dir: &Path) {
    #[cfg(windows)]
    {
        let layers_root = version_dir.join("layers");
        for name in layers_top_first(&layers_root) {
            let _ = arrowslit::layer::destroy_layer(&layers_root, &name);
        }
    }
    #[cfg(not(windows))]
    let _ = version_dir;
}

/// The layer folders under `layers_root`, top first by the length of the
/// chain each records. A layer with no chain yet is the one a failed
/// conversion was making, above every other.
#[cfg(any(windows, test))]
fn layers_top_first(layers_root: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(layers_root) else {
        return Vec::new();
    };
    let mut layers: Vec<(usize, String)> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| !name.starts_with('.'))
        .map(|name| {
            let depth = fs::read(layers_root.join(&name).join(LAYERCHAIN_FILE))
                .ok()
                .and_then(|chain| serde_json::from_slice::<Vec<String>>(&chain).ok())
                .map_or(usize::MAX, |chain| chain.len());
            (depth, name)
        })
        .collect();
    layers.sort_by(|a, b| b.cmp(a));
    layers.into_iter().map(|(_, name)| name).collect()
}

pub(super) fn parse_win_pax_meta<R: io::Read>(
    entry: &mut tar::Entry<'_, R>,
) -> Result<WinEntryMeta> {
    let mut meta = WinEntryMeta::default();
    if let Ok(Some(exts)) = entry.pax_extensions() {
        for ext in exts {
            let Ok(ext) = ext else { continue };
            let Ok(key) = ext.key() else { continue };
            let Ok(val) = ext.value() else { continue };
            if let Some(ea_name) = key.strip_prefix("MSWINDOWS.xattr.") {
                use base64::Engine;
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(val.trim()) {
                    meta.eas.push((ea_name.to_owned(), bytes));
                }
                continue;
            }
            match key {
                "MSWINDOWS.rawsd" => {
                    use base64::Engine;
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(val.trim())
                    {
                        meta.raw_sd = Some(bytes);
                    }
                }
                "MSWINDOWS.sd" => {
                    meta.sddl = Some(val.to_owned());
                }
                "MSWINDOWS.fileattr" => {
                    if let Ok(v) = val.trim().parse::<u32>() {
                        meta.file_attr = Some(v);
                    }
                }
                "MSWINDOWS.mountpoint" => {
                    meta.mount_point = true;
                }
                "MSWINDOWS.reparsepoint" => {
                    use base64::Engine;
                    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(val.trim())
                    {
                        meta.reparse = Some(bytes);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(meta)
}

/// Restores an entry's Windows metadata. A reparse point that does not land
/// fails the layer, since the entry would be a different kind of node; the
/// rest stays best-effort.
#[cfg(windows)]
pub(super) fn apply_win_entry_meta(target: &Path, meta: &WinEntryMeta) -> Result<()> {
    if !meta.eas.is_empty() {
        let _ = arrowslit::layer::apply_extended_attributes(target, &meta.eas);
    }
    if let Some(reparse) = &meta.reparse {
        arrowslit::layer::apply_reparse_point(target, reparse)?;
    }
    if let Some(raw_sd) = &meta.raw_sd {
        let _ = arrowslit::layer::apply_raw_security_descriptor(target, raw_sd);
    } else if let Some(sddl) = &meta.sddl {
        let _ = arrowslit::layer::sddl_to_security_descriptor(sddl)
            .and_then(|raw| arrowslit::layer::apply_raw_security_descriptor(target, &raw));
    }
    if let Some(attrs) = meta.file_attr {
        let _ = arrowslit::layer::apply_file_attributes(target, attrs);
    }
    Ok(())
}

#[cfg(not(windows))]
pub(super) fn apply_win_entry_meta(_target: &Path, _meta: &WinEntryMeta) -> Result<()> {
    Ok(())
}

/// Unpacks one untrusted layer archive into `dest`. Every entry is admitted
/// to a [`StagingTree`] before anything is written, and every write goes
/// through the `staging` helpers, which refuse to traverse links on disk.
// [spec:ars:req:arrowslit.images.extraction-confinement]
fn unpack_layer_tar(blob: &Path, dest: &Path) -> Result<()> {
    #[cfg(windows)]
    let dest = PathBuf::from(arrowslit::layer::extended_length_path(dest));
    #[cfg(not(windows))]
    let dest = dest.to_path_buf();
    let reader = layers::open_layer(blob)?;
    let mut archive = tar::Archive::new(reader);
    let mut tree = StagingTree::default();
    tree.reserve(LAYERCHAIN_FILE);
    let mut deferred_dirs: Vec<(Vec<String>, WinEntryMeta)> = Vec::new();
    let mut deferred_hardlinks: Vec<(Vec<String>, String, WinEntryMeta)> = Vec::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = utf8_name(&entry.path_bytes())?;
        let entry_type = entry.header().entry_type();
        let link = match entry.link_name_bytes() {
            Some(link) if entry_type.is_hard_link() => utf8_name(&link)?,
            _ => String::new(),
        };
        let kind = if entry_type.is_dir() {
            EntryKind::Directory
        } else if entry_type.is_file() {
            EntryKind::File
        } else if entry_type.is_symlink() {
            EntryKind::Symlink
        } else if entry_type.is_hard_link() {
            EntryKind::HardLink(&link)
        } else {
            continue;
        };
        let meta = parse_win_pax_meta(&mut entry)?;
        let Some(components) = tree.admit(&name, kind, meta.reparse.is_some())? else {
            continue;
        };
        let Some((file_name, parents)) = components.split_last() else {
            continue;
        };

        match kind {
            EntryKind::Directory => {
                staging::create_dirs(&dest, &components)?;
                deferred_dirs.push((components, meta));
            }
            EntryKind::File => {
                let target = staging::create_dirs(&dest, parents)?.join(file_name);
                io::copy(&mut entry, &mut staging::create_file(&target)?)?;
                apply_win_entry_meta(&target, &meta)?;
            }
            EntryKind::Symlink => {
                let target = staging::create_dirs(&dest, parents)?.join(file_name);
                // The link target is stored as the link's payload and never
                // resolved here.
                #[cfg(windows)]
                if let Some(link) = entry.link_name_bytes() {
                    let is_dir =
                        meta.mount_point || meta.file_attr.is_some_and(|a| (a & 0x10) != 0);
                    let link = String::from_utf8_lossy(&link);
                    arrowslit::layer::create_symlink(&target, &link, is_dir)?;
                    apply_win_entry_meta(&target, &meta)?;
                }
                #[cfg(not(windows))]
                let _ = target;
            }
            EntryKind::HardLink(source) => {
                staging::create_dirs(&dest, parents)?;
                deferred_hardlinks.push((components, source.to_owned(), meta));
            }
            EntryKind::Whiteout => unreachable!("no entry is admitted as a whiteout here"),
        }
    }

    // A source, and any hard link between it and its regular file, may come
    // later in the archive, so links are resolved once the whole tree is
    // known, each straight to the regular file.
    // [spec:ars:req:arrowslit.images.hard-link-chains]
    for (components, source, meta) in deferred_hardlinks {
        let source = tree.hard_link_source(&source)?;
        #[cfg(windows)]
        if let Some((file_name, parents)) = components.split_last() {
            let existing = staging::existing_file(&dest, &source)?;
            let target = staging::existing_dirs(&dest, parents)?.join(file_name);
            arrowslit::layer::create_hardlink(&target, &existing)?;
            apply_win_entry_meta(&target, &meta)?;
        }
        #[cfg(not(windows))]
        let _ = (components, source, meta);
    }

    // Apply directory metadata deepest-first so restrictive Windows DACLs on
    // ancestor directories never block child extraction or metadata updates.
    deferred_dirs.sort_by_key(|(components, _)| std::cmp::Reverse(components.len()));
    for (components, meta) in deferred_dirs {
        let dir = staging::existing_dirs(&dest, &components)?;
        apply_win_entry_meta(&dir, &meta)?;
    }
    Ok(())
}

pub(super) fn utf8_name(raw: &[u8]) -> Result<String> {
    String::from_utf8(raw.to_vec()).with_context(|| {
        format!(
            "layer entry name {:?} is not UTF-8",
            String::from_utf8_lossy(raw)
        )
    })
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
        |boot_dir, sandbox_name, layers| {
            #[cfg(windows)]
            {
                arrowslit::layer::create_sandbox_layer(boot_dir, sandbox_name, layers)
            }
            #[cfg(not(windows))]
            {
                let _ = (boot_dir, sandbox_name, layers);
                bail!("sandbox layer creation requires Windows")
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
    make_sandbox: impl FnOnce(&Path, &str, &[PathBuf]) -> Result<()>,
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
                let mut p = version_dir.to_path_buf();
                for part in rel.split(['/', '\\']) {
                    if !part.is_empty() {
                        p.push(part);
                    }
                }
                ensure!(p.is_dir(), "container layer missing at {}", p.display());
                layers.push(p);
            }
            make_sandbox(boot_dir, "sandbox", &layers)?;
            let sandbox_folder = boot_dir.join("sandbox");
            fs::create_dir_all(&sandbox_folder)?;
            let parent_paths: Vec<String> = layers
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            fs::write(
                sandbox_folder.join(LAYERCHAIN_FILE),
                serde_json::to_vec_pretty(&parent_paths)?,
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

    struct Scratch(PathBuf);

    impl std::ops::Deref for Scratch {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl AsRef<Path> for Scratch {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(prefix: &str) -> Scratch {
        let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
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
            |_, _, _| panic!("unexpected sandbox call"),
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

    // [spec:ars:req:windows-kvm.images.vm/test]
    #[test]
    fn kvm_bundle_extracts_and_creates_overlay() {
        let root = temp_dir("arsonist-win-kvm-img");
        let qemu_img = Path::new("/usr/bin/qemu-img");
        let has_qemu_img = qemu_img.is_file();
        let base_bytes = if has_qemu_img {
            let base_qcow2 = root.join("src.qcow2");
            let created = std::process::Command::new(qemu_img)
                .args(["create", "-f", "qcow2"])
                .arg(&base_qcow2)
                .arg("4M")
                .status()
                .unwrap();
            assert!(created.success());
            fs::read(&base_qcow2).unwrap()
        } else {
            b"qcow2-stub-bytes".to_vec()
        };

        let layer = root.join("layer.tar");
        let meta_json = br#"{"enable_vtpm":true,"enable_ui":false,"os_build":26100}"#;
        write_tar(
            &layer,
            &[
                ("windows.json", meta_json),
                (DISK_QCOW2_FILE, &base_bytes),
                (OVMF_VARS_FILE, b"ovmf-vars-template"),
            ],
        );

        let gen_dir = root.join("gen");
        fs::create_dir_all(&gen_dir).unwrap();
        let plan = layers::plan(std::slice::from_ref(&layer)).unwrap();
        let meta = extract_kvm_vm_bundle_with_meta(&[layer], &plan, meta_json, &gen_dir).unwrap();
        assert!(meta.enable_vtpm);
        assert_eq!(meta.os_build, Some(26100));
        assert_eq!(
            kvm_base_disk(&gen_dir),
            Some((gen_dir.join(DISK_QCOW2_FILE), "qcow2"))
        );
        assert_eq!(kvm_ovmf_vars(&gen_dir), Some(gen_dir.join(OVMF_VARS_FILE)));

        if has_qemu_img {
            let boot_dir = root.join("boot");
            let overlay = prepare_kvm_boot_overlay(qemu_img, &gen_dir, &boot_dir).unwrap();
            assert!(overlay.is_file());
            assert_eq!(fs::read(gen_dir.join(DISK_QCOW2_FILE)).unwrap(), base_bytes);

            let info = std::process::Command::new(qemu_img)
                .args(["info", "--output=json"])
                .arg(&overlay)
                .output()
                .unwrap();
            assert!(info.status.success());
            let info_json: serde_json::Value = serde_json::from_slice(&info.stdout).unwrap();
            assert_eq!(info_json["format"], "qcow2");
            assert_eq!(info_json["backing-filename-format"], "qcow2");
            assert!(
                info_json["backing-filename"]
                    .as_str()
                    .unwrap()
                    .ends_with(DISK_QCOW2_FILE)
            );
        }

        // Also verify container blob staging when no windows.json is present.
        let ctr_dir = root.join("ctr");
        fs::create_dir_all(&ctr_dir).unwrap();
        let raw_blob = root.join("blob0");
        fs::write(&raw_blob, b"tar-bytes").unwrap();
        let names = layer_names([D0]).unwrap();
        let ctr_meta = stage_kvm_container_blobs(&[raw_blob], &names, &ctr_dir).unwrap();
        let staged = format!("oci-layers/{}.blob", names[0]);
        assert_eq!(ctr_meta.layers, [staged.as_str()]);
        assert!(ctr_dir.join(staged).is_file());

        fs::remove_dir_all(root).unwrap();
    }

    const D0: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const D1: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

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
        let names = layer_names([D0, D1]).unwrap();
        let meta = unpack_container_layers(&[l0, l1], &names, &gen_dir).unwrap();
        let (base, top) = (&names[0], &names[1]);
        assert_eq!(
            meta.layers,
            [format!("layers/{top}"), format!("layers/{base}")]
        );

        let layers_root = gen_dir.join("layers");
        let chain = |name: &str| -> Vec<String> {
            serde_json::from_slice(&fs::read(layers_root.join(name).join(LAYERCHAIN_FILE)).unwrap())
                .unwrap()
        };
        assert!(chain(base).is_empty());
        assert_eq!(chain(top).len(), 1);
        assert!(chain(top)[0].ends_with(base.as_str()));
        assert_eq!(
            layers_top_first(&layers_root),
            [top.as_str(), base.as_str()]
        );
        // A layer a failed conversion left without its chain goes first.
        fs::create_dir(layers_root.join("0-unchained")).unwrap();
        fs::create_dir(layers_root.join(format!(".{base}.import"))).unwrap();
        assert_eq!(
            layers_top_first(&layers_root),
            ["0-unchained", top.as_str(), base.as_str()]
        );

        let boot_dir = root.join("boot");
        let clone = prepare_boot_clone_with(
            Backend::WindowsContainer,
            &gen_dir,
            &meta,
            &boot_dir,
            |_, _| panic!("unexpected diff call"),
            |dir, name, layers| {
                assert_eq!(layers.len(), 2);
                let sb = dir.join(name);
                fs::create_dir_all(&sb)?;
                fs::write(sb.join("sandbox.vhdx"), b"sandbox")?;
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

    /// One raw archive entry; names are written verbatim, bypassing the
    /// checks `tar::Builder` applies, as a hostile archive would.
    enum Raw<'a> {
        File(&'a str, &'a [u8]),
        Dir(&'a str),
        Symlink(&'a str, String),
        HardLink(&'a str, String),
        /// A PAX record for the next entry.
        Pax(&'a str, String),
    }

    fn write_raw_tar(path: &Path, entries: &[Raw<'_>]) {
        let mut builder = tar::Builder::new(File::create(path).unwrap());
        for entry in entries {
            let (kind, name, link, data): (_, &str, &str, &[u8]) = match entry {
                Raw::File(name, data) => (tar::EntryType::Regular, name, "", data),
                Raw::Dir(name) => (tar::EntryType::Directory, name, "", &[]),
                Raw::Symlink(name, link) => (tar::EntryType::Symlink, name, link, &[]),
                Raw::HardLink(name, link) => (tar::EntryType::Link, name, link, &[]),
                Raw::Pax(key, value) => {
                    builder
                        .append_pax_extensions([(*key, value.as_bytes())])
                        .unwrap();
                    continue;
                }
            };
            let mut hdr = tar::Header::new_ustar();
            hdr.set_entry_type(kind);
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            let old = hdr.as_old_mut();
            old.name[..name.len()].copy_from_slice(name.as_bytes());
            old.linkname[..link.len()].copy_from_slice(link.as_bytes());
            hdr.set_cksum();
            builder.append(&hdr, data).unwrap();
        }
        builder.finish().unwrap();
    }

    /// An `MSWINDOWS.reparsepoint` record: base64 `IO_REPARSE_TAG_MOUNT_POINT`
    /// data naming `target`.
    fn junction_record(target: &str) -> Raw<'static> {
        use base64::Engine;
        let wide = |s: &str| -> Vec<u8> {
            s.encode_utf16()
                .chain(Some(0))
                .flat_map(u16::to_le_bytes)
                .collect()
        };
        let (substitute, print) = (wide(&format!(r"\??\{target}")), wide(target));
        let mut buf = Vec::new();
        buf.extend_from_slice(&0xA000_0003u32.to_le_bytes());
        buf.extend_from_slice(&((8 + substitute.len() + print.len()) as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        for field in [0, substitute.len() - 2, substitute.len(), print.len() - 2] {
            buf.extend_from_slice(&(field as u16).to_le_bytes());
        }
        buf.extend_from_slice(&substitute);
        buf.extend_from_slice(&print);
        let value = base64::engine::general_purpose::STANDARD.encode(buf);
        Raw::Pax("MSWINDOWS.reparsepoint", value)
    }

    /// Every archive the converter must refuse, each aimed at `outside`.
    fn adversarial_layers(outside: &Path) -> Vec<(&'static str, Vec<Raw<'static>>)> {
        let out = outside.to_string_lossy().into_owned();
        let secret = outside.join("secret").to_string_lossy().into_owned();
        vec![
            (
                "absolute link, then a file beneath it",
                vec![
                    Raw::Symlink("Files/abs", out.clone()),
                    Raw::File("Files/abs/evil.dll", b"evil"),
                ],
            ),
            (
                "relative link, then a file beneath it",
                vec![
                    Raw::Symlink("Files/rel", "../../outside".into()),
                    Raw::File("Files/rel/evil.dll", b"evil"),
                ],
            ),
            (
                "relative link, then a directory beneath it in another case",
                vec![
                    Raw::Symlink("Files/rel", r"..\..\outside".into()),
                    Raw::Dir("FILES/REL/sub/"),
                ],
            ),
            (
                "link followed by a regular file at the same path",
                vec![
                    Raw::Symlink("Files/f", secret.clone()),
                    Raw::File("Files/f", b"overwritten"),
                ],
            ),
            (
                "reparse metadata on a file, then a file beneath it",
                vec![
                    junction_record(&out),
                    Raw::File("Files/r", b""),
                    Raw::File("Files/r/evil.dll", b"evil"),
                ],
            ),
            (
                "reparse metadata on a directory, then a file beneath it",
                vec![
                    junction_record(&out),
                    Raw::Dir("Files/j/"),
                    Raw::File("Files/j/evil.dll", b"evil"),
                ],
            ),
            (
                "parent link in the entry name",
                vec![Raw::File("Files/../../outside/evil.dll", b"evil")],
            ),
            (
                "drive-qualified entry name",
                vec![Raw::File(r"C:\outside\evil.dll", b"evil")],
            ),
            (
                "alternate data stream",
                vec![
                    Raw::File("Files/a.txt", b"a"),
                    Raw::File("Files/a.txt:evil", b"evil"),
                ],
            ),
            (
                "hard link to a relative path outside",
                vec![Raw::HardLink("Files/h", "../outside/secret".into())],
            ),
            (
                "hard links that loop",
                vec![
                    Raw::HardLink("Files/a", "Files/b".into()),
                    Raw::HardLink("Files/b", "Files/a".into()),
                ],
            ),
            (
                "hard link chain ending at a link",
                vec![
                    Raw::HardLink("Files/a", "Files/b".into()),
                    Raw::HardLink("Files/b", "Files/l".into()),
                    Raw::Symlink("Files/l", secret.clone()),
                ],
            ),
            (
                "hard link to an absolute path",
                vec![Raw::HardLink("Files/h", secret)],
            ),
            (
                "hard link through a link",
                vec![
                    Raw::Symlink("Files/l", out),
                    Raw::HardLink("Files/h", "Files/l/secret".into()),
                ],
            ),
            (
                "duplicate regular file",
                vec![
                    Raw::File("Files/a", b"first"),
                    Raw::File("Files/A", b"second"),
                ],
            ),
            (
                "entry over the converter's layer chain",
                vec![Raw::File("layerchain.json", b"[]")],
            ),
        ]
    }

    fn outside_untouched(outside: &Path) -> bool {
        let names: Vec<_> = fs::read_dir(outside)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names == ["secret"]
            && fs::read(outside.join("secret")).unwrap() == b"secret"
            && !fs::metadata(outside.join("secret"))
                .unwrap()
                .permissions()
                .readonly()
    }

    // [spec:ars:req:arrowslit.images.extraction-confinement/test]
    #[test]
    fn adversarial_layers_are_refused_without_escaping() {
        for idx in 0..adversarial_layers(Path::new("outside")).len() {
            let root = temp_dir("arsonist-win-adversarial");
            let outside = root.join("outside");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("secret"), b"secret").unwrap();
            let (case, entries) = adversarial_layers(&outside).swap_remove(idx);
            let blob = root.join("layer.tar");
            write_raw_tar(&blob, &entries);
            let dest = root.join("dest");
            fs::create_dir_all(&dest).unwrap();
            assert!(unpack_layer_tar(&blob, &dest).is_err(), "{case}: accepted");
            assert!(outside_untouched(&outside), "{case}: escaped");
            fs::remove_dir_all(root).unwrap();
        }
    }

    // [spec:ars:req:arrowslit.images.hard-link-chains/test]
    #[test]
    fn hard_link_chains_unpack_in_any_archive_order() {
        let root = temp_dir("arsonist-win-chains");
        let blob = root.join("layer.tar");
        let (a, b, c) = (
            "Files/DriverStore/a.inf_loc",
            "Files/DriverStore/b.inf_loc",
            "Files/WinSxS/c.inf_loc",
        );
        write_raw_tar(
            &blob,
            &[
                Raw::HardLink(c, b.into()),
                Raw::HardLink(b, a.into()),
                Raw::File(a, b"payload"),
            ],
        );
        let dest = root.join("dest");
        fs::create_dir_all(&dest).unwrap();
        unpack_layer_tar(&blob, &dest).unwrap();
        #[cfg(windows)]
        for link in [b, c] {
            assert_eq!(fs::read(dest.join(link)).unwrap(), b"payload");
        }
        fs::remove_dir_all(root).unwrap();
    }

    // [spec:ars:req:arrowslit.images.extraction-confinement/test]
    #[cfg(unix)]
    #[test]
    fn planted_link_in_staging_is_never_traversed() {
        let root = temp_dir("arsonist-win-planted");
        let (outside, dest) = (root.join("outside"), root.join("dest"));
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&dest).unwrap();
        fs::write(outside.join("secret"), b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("Files")).unwrap();
        let blob = root.join("layer.tar");
        write_raw_tar(&blob, &[Raw::File("Files/evil.dll", b"evil")]);
        assert!(unpack_layer_tar(&blob, &dest).is_err());
        assert!(outside_untouched(&outside));
        fs::remove_dir_all(root).unwrap();
    }

    /// Live NTFS checks: links, junctions and reparse data are really created
    /// here, so these need a privileged Windows host
    /// (`cargo test --features windows-vm-tests images::windows`).
    #[cfg(all(windows, feature = "windows-vm-tests"))]
    mod ntfs {
        use super::*;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

        // [spec:ars:req:arrowslit.images.extraction-confinement/test]
        #[test]
        fn planted_junction_in_staging_is_never_traversed() {
            let root = temp_dir("arsonist-ntfs-junction");
            let (outside, dest) = (root.join("outside"), root.join("dest"));
            fs::create_dir_all(&outside).unwrap();
            fs::create_dir_all(&dest).unwrap();
            fs::write(outside.join("secret"), b"secret").unwrap();
            let made = std::process::Command::new("cmd")
                .arg("/C")
                .arg("mklink")
                .arg("/J")
                .arg(dest.join("Files"))
                .arg(&outside)
                .status()
                .unwrap();
            assert!(made.success());
            for entries in [
                vec![Raw::File("Files/evil.dll", b"evil")],
                vec![Raw::Dir("files/sub/")],
                vec![Raw::Symlink("Files/l", "C:\\".into())],
            ] {
                let blob = root.join("layer.tar");
                write_raw_tar(&blob, &entries);
                assert!(unpack_layer_tar(&blob, &dest).is_err());
                assert!(outside_untouched(&outside));
            }
            fs::remove_dir_all(root).unwrap();
        }

        // [spec:ars:req:arrowslit.images.extraction-confinement/test]
        #[test]
        fn links_are_created_without_touching_their_targets() {
            let root = temp_dir("arsonist-ntfs-links");
            let (outside, dest) = (root.join("outside"), root.join("dest"));
            fs::create_dir_all(&outside).unwrap();
            fs::create_dir_all(&dest).unwrap();
            fs::write(outside.join("secret"), b"secret").unwrap();
            let secret = outside.join("secret").to_string_lossy().into_owned();
            let blob = root.join("layer.tar");
            write_raw_tar(
                &blob,
                &[
                    Raw::File("Files/a.dll", b"payload"),
                    Raw::HardLink("Files/b.dll", "Files/a.dll".into()),
                    Raw::Symlink("Files/abs", secret.clone()),
                    Raw::Symlink("Files/rel", r"..\..\outside\secret".into()),
                    junction_record(&secret),
                    Raw::Dir("Files/mount/"),
                ],
            );
            unpack_layer_tar(&blob, &dest).unwrap();
            assert_eq!(fs::read(dest.join("Files/b.dll")).unwrap(), b"payload");
            for link in ["Files/abs", "Files/rel"] {
                assert!(fs::symlink_metadata(dest.join(link)).unwrap().is_symlink());
            }
            let mount = dest.join("Files/mount");
            assert_ne!(attributes(&mount) & FILE_ATTRIBUTE_REPARSE_POINT, 0);
            assert!(fs::read_link(&mount).unwrap().ends_with("secret"));
            assert!(outside_untouched(&outside));

            // Attributes meant for a link must land on the link.
            let attr_blob = root.join("attrs.tar");
            let attr_dest = root.join("attrs");
            fs::create_dir_all(&attr_dest).unwrap();
            write_raw_tar(
                &attr_blob,
                &[
                    Raw::Pax("MSWINDOWS.fileattr", "3".into()),
                    Raw::Symlink("Files/abs", secret),
                ],
            );
            unpack_layer_tar(&attr_blob, &attr_dest).unwrap();
            assert_eq!(attributes(&attr_dest.join("Files/abs")) & 3, 3);
            assert!(outside_untouched(&outside));
            fs::remove_dir_all(root).unwrap();
        }

        fn attributes(path: &Path) -> u32 {
            use std::os::windows::fs::MetadataExt;
            fs::symlink_metadata(path).unwrap().file_attributes()
        }
    }
}
