//! OCI image configuration merging, layer ordering, manifest/index assembly,
//! and atomic output writers (`--oci`, `--files`, `--load`, `--push`)
//! ([spec:ars:req:build.image.config], [spec:ars:req:build.image.order],
//! [spec:ars:req:build.image.docker], [spec:ars:req:build.load],
//! [spec:ars:req:build.write]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use super::args::{
    BuildContext, ResolvedCommand, ResolvedFetchSource, ResolvedImage, ResolvedImageBase,
    ResolvedImageHealthcheck, ResolvedOn, ResolvedPart, ResolvedPartKind, expand_image_env,
};
use super::fetch::{
    FetchOptions, LiveLockLookup, RetryPolicy, build_fetch_tree_from_locked, extract_image_layers,
};
use super::files::{build_root_files_part, collect_step_source};
use super::key::{DagNode, default_jobs, execute_dag};
use super::layer::{
    BUILD_EPOCH, PartPaths, PathManifest, check_conflicts, format_conflicts, write_layer_compressed,
};
use super::lock::{LockFile, UpdateMode, lock_path_for, sync_lock, utc_now};
use super::model::{BuildPlatform, Compression, Recipe};
use super::step::{
    CacheKey, CachePool, InPlaceRunner, StepKind, StepMode, StepRunner, StepSpec, WithPart,
    build_step_argv, build_step_spec, check_required_secrets, check_step_platforms, execute_step,
    in_arsonist_guest, resolve_step_secrets, select_step_mode,
};
use super::store::{
    LocalStore, OCI_LAYER_GZIP_MEDIA_TYPE, OCI_LAYER_ZSTD_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE,
    PartAction, PartRecord, ReuseSource, default_local_store_dir, ensure_local_layer,
    part_dependencies, plan_parts, push_remote_record, resolve_store_repo,
};
use super::vm_runner::VmStepRunner;
use crate::config::Config;
use crate::images::{Local, Meta, Version, publish_built_local};
use crate::layers;
use crate::registry::{
    BlobSource, Client, Credentials, IndexPayload, Platform, PlatformImage, PushBlob, PushReport,
    Reference, push_image, sha256_hex,
};
use crate::tarball::{self, Header, TarWriter};

/// Docker's `maxLayerDepth`; images exceeding this layer count are refused.
// [spec:ars:req:build.image.order]
pub const MAX_IMAGE_LAYERS: usize = 125;

/// Annotation naming the recipe part that produced an added layer.
// [spec:ars:req:build.image.order]
pub const ANNOTATION_PART: &str = "nu.necessary.arsonist.part";

/// Annotation marking a layer as order-independent among similarly marked layers.
// [spec:ars:req:build.image.order]
pub const ANNOTATION_ORDER: &str = "nu.necessary.arsonist.order";

pub const ORDER_ANY: &str = "any";
pub const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
pub const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
const BUILD_CREATED_RFC3339: &str = "2000-01-01T00:00:00Z";

/// Full OCI / Docker image configuration JSON.
// [spec:ars:req:build.image.config]
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciImageConfig {
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(default)]
    pub config: OciContainerConfig,
    #[serde(default)]
    pub rootfs: OciRootfs,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<OciHistory>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciContainerConfig {
    #[serde(rename = "User", default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(
        rename = "ExposedPorts",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exposed_ports: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(rename = "Env", default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<String>>,
    #[serde(
        rename = "Entrypoint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<Vec<String>>,
    #[serde(rename = "Volumes", default, skip_serializing_if = "Option::is_none")]
    pub volumes: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(
        rename = "WorkingDir",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_dir: Option<String>,
    #[serde(rename = "Labels", default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(
        rename = "StopSignal",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub stop_signal: Option<String>,
    #[serde(rename = "Shell", default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<Vec<String>>,
    #[serde(
        rename = "Healthcheck",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub healthcheck: Option<OciHealthcheck>,
    #[serde(rename = "OnBuild", default, skip_serializing_if = "Option::is_none")]
    pub on_build: Option<Vec<String>>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciHealthcheck {
    #[serde(rename = "Test", default, skip_serializing_if = "Vec::is_empty")]
    pub test: Vec<String>,
    #[serde(rename = "Interval", default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<i64>,
    #[serde(rename = "Timeout", default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<i64>,
    #[serde(
        rename = "StartPeriod",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub start_period: Option<i64>,
    #[serde(
        rename = "StartInterval",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub start_interval: Option<i64>,
    #[serde(rename = "Retries", default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<u32>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRootfs {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub diff_ids: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciHistory {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_layer: Option<bool>,
}

/// Parse a recipe duration (`30s`, `1m30s`, `500ms`, `1h`) into nanoseconds.
pub fn parse_duration_ns(raw: &str) -> Result<i64> {
    let mut rest = raw;
    let mut total_ns: i64 = 0;
    ensure!(!rest.is_empty(), "empty duration");
    while !rest.is_empty() {
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .with_context(|| format!("duration {raw:?} is missing a unit (ms, s, m, h)"))?;
        ensure!(digits_end > 0, "invalid duration {raw:?}");
        let val: i64 = rest[..digits_end]
            .parse()
            .with_context(|| format!("invalid duration number in {raw:?}"))?;
        let after = &rest[digits_end..];
        let (mult, unit_len) = if after.starts_with("ms") {
            (1_000_000i64, 2)
        } else if after.starts_with('s') {
            (1_000_000_000i64, 1)
        } else if after.starts_with('m') {
            (60_000_000_000i64, 1)
        } else if after.starts_with('h') {
            (3_600_000_000_000i64, 1)
        } else {
            bail!("unsupported duration unit in {raw:?}");
        };
        total_ns = total_ns
            .checked_add(
                val.checked_mul(mult)
                    .with_context(|| format!("duration overflow in {raw:?}"))?,
            )
            .with_context(|| format!("duration overflow in {raw:?}"))?;
        rest = &after[unit_len..];
    }
    Ok(total_ns)
}

fn normalize_exposed_port(port: &str) -> String {
    if port.contains('/') {
        port.to_owned()
    } else {
        format!("{port}/tcp")
    }
}

/// Merge a recipe [`ResolvedImage`]'s configuration onto its optional base
/// image's [`OciImageConfig`] ([spec:ars:req:build.image.config]).
///
/// - Refuses any base with `ONBUILD` triggers, naming them.
/// - `env`, `labels`, `expose`, and `volumes` add to the base's.
/// - Any other field replaces the base's.
/// - Setting `entrypoint` drops the base's `command` (unless `command` is also set).
/// - `@system` parts' own `env` and `user` are never included here.
// [spec:ars:req:build.image.config]
pub fn merge_image_config(
    base: Option<&OciImageConfig>,
    image: &ResolvedImage,
    diff_ids: Vec<String>,
) -> Result<OciImageConfig> {
    let mut cfg = match base {
        Some(b) => {
            if let Some(triggers) = &b.config.on_build
                && !triggers.is_empty()
            {
                bail!(
                    "image `{}`: base image has unsupported ONBUILD triggers: {}",
                    image.name,
                    triggers.join("; ")
                );
            }
            let mut c = b.config.clone();
            c.on_build = None;
            c
        }
        None => OciContainerConfig::default(),
    };

    // Env: additive, preserving order and letting `{NAME}` read listed args or
    // the base image's environment.
    if !image.env_templates.is_empty() {
        let mut env_map: IndexMap<String, String> = IndexMap::new();
        if let Some(existing) = &cfg.env {
            for entry in existing {
                if let Some((k, v)) = entry.split_once('=') {
                    env_map.insert(k.to_owned(), v.to_owned());
                }
            }
        }
        let base_lookup: BTreeMap<String, String> = env_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (k, tmpl) in &image.env_templates {
            let expanded = expand_image_env(tmpl, &image.args, &base_lookup)
                .map_err(|e| anyhow::anyhow!("image `{}` env `{k}`: {e}", image.name))?;
            env_map.insert(k.clone(), expanded);
        }
        cfg.env = Some(
            env_map
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect(),
        );
    }

    // Labels: additive.
    if !image.labels.is_empty() {
        let labels = cfg.labels.get_or_insert_with(BTreeMap::new);
        for (k, v) in &image.labels {
            labels.insert(k.clone(), v.clone());
        }
    }

    // ExposedPorts: additive.
    if !image.expose.is_empty() {
        let ports = cfg.exposed_ports.get_or_insert_with(BTreeMap::new);
        for p in &image.expose {
            ports.insert(normalize_exposed_port(p), serde_json::json!({}));
        }
    }

    // Volumes: additive.
    if !image.volumes.is_empty() {
        let vols = cfg.volumes.get_or_insert_with(BTreeMap::new);
        for v in &image.volumes {
            vols.insert(v.clone(), serde_json::json!({}));
        }
    }

    // Replacement fields.
    if let Some(user) = &image.user {
        cfg.user = Some(user.clone());
    }
    if let Some(workdir) = &image.workdir {
        cfg.working_dir = Some(workdir.clone());
    }
    if let Some(ep) = &image.entrypoint {
        cfg.entrypoint = Some(ep.clone());
        // Setting `entrypoint` drops the base's `command`.
        cfg.cmd = None;
    }
    if let Some(cmd) = &image.command {
        cfg.cmd = Some(cmd.clone());
    }
    if let Some(sig) = &image.stop_signal {
        cfg.stop_signal = Some(sig.clone());
    }
    if let Some(shell) = &image.shell {
        cfg.shell = Some(shell.clone());
    }
    if let Some(hc) = &image.healthcheck {
        match hc {
            ResolvedImageHealthcheck::None => {
                cfg.healthcheck = None;
            }
            ResolvedImageHealthcheck::Check {
                run,
                interval,
                timeout,
                start_period,
                start_interval,
                retries,
            } => {
                let test = match run {
                    ResolvedCommand::Script(s) => vec!["CMD-SHELL".into(), s.clone()],
                    ResolvedCommand::Exec(argv) => {
                        let mut v = Vec::with_capacity(argv.len() + 1);
                        v.push("CMD".into());
                        v.extend(argv.iter().cloned());
                        v
                    }
                };
                cfg.healthcheck = Some(OciHealthcheck {
                    test,
                    interval: interval.as_deref().map(parse_duration_ns).transpose()?,
                    timeout: timeout.as_deref().map(parse_duration_ns).transpose()?,
                    start_period: start_period.as_deref().map(parse_duration_ns).transpose()?,
                    start_interval: start_interval
                        .as_deref()
                        .map(parse_duration_ns)
                        .transpose()?,
                    retries: *retries,
                });
            }
        }
    }

    let mut history = base.map(|b| b.history.clone()).unwrap_or_default();
    let added_history_count = diff_ids.len().saturating_sub(history.len());
    for _ in 0..added_history_count {
        history.push(OciHistory {
            created: Some(BUILD_CREATED_RFC3339.into()),
            created_by: Some("arsonist build".into()),
            empty_layer: None,
        });
    }

    Ok(OciImageConfig {
        architecture: image.platform.arch().to_owned(),
        os: "linux".to_owned(),
        created: Some(BUILD_CREATED_RFC3339.into()),
        config: cfg,
        rootfs: OciRootfs {
            kind: "layers".into(),
            diff_ids,
        },
        history,
    })
}

/// One layer contributing to an assembled image.
#[derive(Debug, Clone)]
pub struct ImageLayerInput {
    pub digest: String,
    pub diff_id: String,
    pub size: u64,
    pub media_type: String,
    pub blob: BlobSource,
    pub mount_from: Option<String>,
    /// Set for layers coming from the image's `add` list (never base layers).
    pub added_part: Option<String>,
}

/// One added part's metadata for conflict checking and layer descriptors.
#[derive(Debug, Clone)]
pub struct AddedPartInput {
    pub part_name: String,
    pub replaces: Vec<String>,
    pub record: PartRecord,
    pub blob: BlobSource,
    pub mount_from: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OciManifestDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OciImageManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub config: OciManifestDescriptor,
    pub layers: Vec<OciManifestDescriptor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OciIndexPlatform {
    architecture: String,
    os: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct OciIndexDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    platform: Option<OciIndexPlatform>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OciImageIndex {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: String,
    manifests: Vec<OciIndexDescriptor>,
}

/// A finished single-platform OCI image ready for `--oci`, `--load`, `--push`,
/// or index assembly.
#[derive(Debug, Clone)]
pub struct AssembledPlatformImage {
    pub name: String,
    pub platform: BuildPlatform,
    pub config: OciImageConfig,
    pub config_bytes: Vec<u8>,
    pub config_digest: String,
    pub manifest_bytes: Vec<u8>,
    pub manifest_digest: String,
    pub base_layers: Vec<ImageLayerInput>,
    pub added_layers: Vec<ImageLayerInput>,
    pub checked: bool,
}

impl AssembledPlatformImage {
    pub fn all_layers(&self) -> impl Iterator<Item = &ImageLayerInput> {
        self.base_layers.iter().chain(self.added_layers.iter())
    }

    pub fn to_push_image(&self) -> PlatformImage {
        let mut blobs = Vec::with_capacity(self.base_layers.len() + self.added_layers.len() + 1);
        for l in self.all_layers() {
            blobs.push(PushBlob {
                digest: l.digest.clone(),
                size: l.size,
                source: l.blob.clone(),
                mount_from: l.mount_from.clone(),
            });
        }
        blobs.push(PushBlob {
            digest: self.config_digest.clone(),
            size: self.config_bytes.len() as u64,
            source: BlobSource::Bytes(self.config_bytes.clone()),
            mount_from: None,
        });
        PlatformImage {
            platform: self.platform.as_str().to_owned(),
            blobs,
            manifest_media_type: OCI_MANIFEST_MEDIA_TYPE.to_owned(),
            manifest_bytes: self.manifest_bytes.clone(),
            manifest_digest: self.manifest_digest.clone(),
            checked: self.checked,
        }
    }
}

/// Build the [`StepSpec`] to execute an image's `check` inside the finished
/// image with the image's own user, workdir, environment, shell, and no
/// network ([spec:ars:req:build.image.check]).
// [spec:ars:req:build.image.check]
pub fn build_image_check_spec(
    image: &ResolvedImage,
    assembled: &AssembledPlatformImage,
    all_layer_blobs: Vec<PathBuf>,
) -> Option<StepSpec> {
    let cmd = image.check.as_ref()?;
    let env: Vec<(String, String)> = assembled
        .config
        .config
        .env
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let user = assembled
        .config
        .config
        .user
        .clone()
        .unwrap_or_else(|| "root".to_owned());
    let workdir = assembled
        .config
        .config
        .working_dir
        .clone()
        .unwrap_or_else(|| "/".to_owned());
    let argv = build_step_argv(cmd, assembled.config.config.shell.as_deref());

    Some(StepSpec {
        part_name: format!("check:{}", image.name),
        kind: StepKind::Run,
        platform: image.platform,
        on_layers: all_layer_blobs,
        with_parts: Vec::new(),
        system_files: None,
        source: None,
        argv,
        env,
        user,
        workdir,
        network: crate::sandbox::network::NetworkMode::None,
        caches: Vec::new(),
        secrets: Vec::new(),
        ssh_agent: false,
        vcpus: None,
        memory_mib: None,
        scratch_bytes: None,
        timeout: None,
        interactive_shell: false,
    })
}

/// Run an image's `check` on `runner` in the finished image before anything
/// leaves the machine; marks `assembled.checked = true` only when the check
/// exits 0 ([spec:ars:req:build.image.check]).
// [spec:ars:req:build.image.check]
pub fn run_image_check(
    image: &ResolvedImage,
    assembled: &mut AssembledPlatformImage,
    all_layer_blobs: Vec<PathBuf>,
    runner: &dyn StepRunner,
) -> Result<()> {
    let Some(spec) = build_image_check_spec(image, assembled, all_layer_blobs) else {
        assembled.checked = true;
        return Ok(());
    };
    ensure!(
        runner.runnable_platforms().contains(&image.platform),
        "image `{}` check requires platform `{}` (cannot run on this machine)",
        image.name,
        image.platform
    );
    let res = runner.run_step(&spec).with_context(|| {
        format!(
            "running check for image `{}` ({})",
            image.name, image.platform
        )
    })?;
    if res.timed_out {
        bail!(
            "check for image `{}` ({}) timed out\n{}",
            image.name,
            image.platform,
            res.output
        );
    }
    if res.exit_code != 0 {
        bail!(
            "check for image `{}` ({}) failed with exit status {}\n{}",
            image.name,
            image.platform,
            res.exit_code,
            res.output
        );
    }
    assembled.checked = true;
    Ok(())
}

/// Assemble a single-platform OCI image: verify conflicts, enforce the
/// 125-layer limit, order layers (base first, then `add` in recipe order with
/// `nu.necessary.arsonist.part` and `nu.necessary.arsonist.order = any`), and
/// merge configuration ([spec:ars:req:build.image.order],
/// [spec:ars:req:build.image.config], [spec:ars:req:build.image.docker]).
// [spec:ars:req:build.image.order]
// [spec:ars:req:build.image.docker]
pub fn assemble_platform_image(
    image: &ResolvedImage,
    base_config: Option<&OciImageConfig>,
    base_manifest: &PathManifest,
    base_layers: Vec<ImageLayerInput>,
    added_parts: Vec<AddedPartInput>,
) -> Result<AssembledPlatformImage> {
    // 1. Order-independent conflict check across added parts and the base.
    let part_paths: Vec<PartPaths> = added_parts
        .iter()
        .map(|p| PartPaths {
            name: p.part_name.clone(),
            manifest: p.record.manifest.clone(),
            replaces: p.replaces.clone(),
        })
        .collect();
    if let Err(conflicts) = check_conflicts(Some(base_manifest), &part_paths) {
        bail!(
            "image `{}` ({}) has conflicting parts:\n{}",
            image.name,
            image.platform,
            format_conflicts(&conflicts)
        );
    }

    // 2. Enforce Docker's 125-layer depth limit.
    let total_layers = base_layers.len() + added_parts.len();
    ensure!(
        total_layers <= MAX_IMAGE_LAYERS,
        "image `{}` ({}) has {total_layers} layers; at most {MAX_IMAGE_LAYERS} are allowed by Docker",
        image.name,
        image.platform
    );

    // 3. Build layer descriptors and diff_ids in order: base, then `add`.
    let mut layer_descriptors = Vec::with_capacity(total_layers);
    let mut diff_ids = Vec::with_capacity(total_layers);
    for bl in &base_layers {
        diff_ids.push(bl.diff_id.clone());
        layer_descriptors.push(OciManifestDescriptor {
            media_type: bl.media_type.clone(),
            digest: bl.digest.clone(),
            size: bl.size,
            annotations: BTreeMap::new(),
        });
    }

    let mut added_layers = Vec::with_capacity(added_parts.len());
    for ap in added_parts {
        let mut annotations = BTreeMap::new();
        annotations.insert(ANNOTATION_PART.to_owned(), ap.part_name.clone());
        annotations.insert(ANNOTATION_ORDER.to_owned(), ORDER_ANY.to_owned());
        diff_ids.push(ap.record.diff_id.clone());
        layer_descriptors.push(OciManifestDescriptor {
            media_type: ap.record.layer_media_type.clone(),
            digest: ap.record.layer_digest.clone(),
            size: ap.record.layer_size,
            annotations,
        });
        added_layers.push(ImageLayerInput {
            digest: ap.record.layer_digest,
            diff_id: ap.record.diff_id,
            size: ap.record.layer_size,
            media_type: ap.record.layer_media_type,
            blob: ap.blob,
            mount_from: ap.mount_from,
            added_part: Some(ap.part_name),
        });
    }

    // 4. Merge configuration.
    let config = merge_image_config(base_config, image, diff_ids)?;
    let config_bytes = serde_json::to_vec(&config).context("serializing OCI image config")?;
    let config_digest = format!("sha256:{}", sha256_hex(&config_bytes));

    // 5. Build OCI Image Manifest.
    let mut manifest_annotations = BTreeMap::new();
    for (k, v) in &image.annotations {
        manifest_annotations.insert(k.clone(), v.clone());
    }
    let manifest = OciImageManifest {
        schema_version: 2,
        media_type: OCI_MANIFEST_MEDIA_TYPE.to_owned(),
        config: OciManifestDescriptor {
            media_type: OCI_CONFIG_MEDIA_TYPE.to_owned(),
            digest: config_digest.clone(),
            size: config_bytes.len() as u64,
            annotations: BTreeMap::new(),
        },
        layers: layer_descriptors,
        annotations: manifest_annotations,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).context("serializing OCI image manifest")?;
    let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));

    Ok(AssembledPlatformImage {
        name: image.name.clone(),
        platform: image.platform,
        config,
        config_bytes,
        config_digest,
        manifest_bytes,
        manifest_digest,
        base_layers,
        added_layers,
        checked: image.check.is_none(),
    })
}

/// Build an OCI Image Index for a multi-platform image
/// ([spec:ars:req:build.image.docker]).
// [spec:ars:req:build.image.docker]
pub fn build_image_index(platforms: &[AssembledPlatformImage]) -> Result<IndexPayload> {
    ensure!(
        platforms.len() > 1,
        "build_image_index requires at least 2 platforms"
    );
    let manifests = platforms
        .iter()
        .map(|p| OciIndexDescriptor {
            media_type: OCI_MANIFEST_MEDIA_TYPE.to_owned(),
            digest: p.manifest_digest.clone(),
            size: p.manifest_bytes.len() as u64,
            platform: Some(OciIndexPlatform {
                architecture: p.platform.arch().to_owned(),
                os: "linux".to_owned(),
            }),
            annotations: BTreeMap::new(),
        })
        .collect();
    let index = OciImageIndex {
        schema_version: 2,
        media_type: OCI_INDEX_MEDIA_TYPE.to_owned(),
        manifests,
    };
    let bytes = serde_json::to_vec(&index).context("serializing OCI image index")?;
    let digest = format!("sha256:{}", sha256_hex(&bytes));
    Ok(IndexPayload {
        media_type: OCI_INDEX_MEDIA_TYPE.to_owned(),
        bytes,
        digest,
    })
}

fn read_blob_source(src: &BlobSource) -> Result<Vec<u8>> {
    match src {
        BlobSource::Bytes(b) => Ok(b.clone()),
        BlobSource::File(p) => fs::read(p).with_context(|| format!("reading {}", p.display())),
    }
}

/// Write an image (single-platform manifest or multi-platform index) as an
/// atomic tar of an OCI layout readable by `docker load`
/// ([spec:ars:req:build.write], [spec:ars:req:build.image.docker]).
// [spec:ars:req:build.write]
// [spec:ars:req:build.image.docker]
pub fn write_oci_tar(
    dest: &Path,
    ref_name: Option<&str>,
    platforms: &[AssembledPlatformImage],
    index: Option<&IndexPayload>,
) -> Result<()> {
    ensure!(
        !platforms.is_empty(),
        "cannot write an OCI tar with no platforms"
    );
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let tmp = temp_sibling(dest, "oci.tmp");
    let res = write_oci_tar_to_file(&tmp, ref_name, platforms, index);
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, dest).with_context(|| {
        let _ = fs::remove_file(&tmp);
        format!("renaming {} to {}", tmp.display(), dest.display())
    })?;
    Ok(())
}

fn write_oci_tar_to_file(
    path: &Path,
    ref_name: Option<&str>,
    platforms: &[AssembledPlatformImage],
    index: Option<&IndexPayload>,
) -> Result<()> {
    let file = File::create(path).with_context(|| format!("creating {}", path.display()))?;
    let mut tar = TarWriter::new(BufWriter::new(file));

    // oci-layout
    let layout_bytes = br#"{"imageLayoutVersion":"1.0.0"}"#;
    write_tar_file(&mut tar, "oci-layout", layout_bytes, 0o644)?;

    // Top-level index.json
    let mut top_annotations = BTreeMap::new();
    let mut repo_tags = Vec::new();
    if let Some(name) = ref_name {
        let canonical = Reference::parse(name)
            .map(|mut r| {
                if r.tag.is_none() && r.digest.is_none() {
                    r.tag = Some("latest".into());
                }
                r.to_string()
            })
            .unwrap_or_else(|_| name.to_owned());
        top_annotations.insert("io.containerd.image.name".to_owned(), canonical.clone());
        top_annotations.insert("org.opencontainers.image.ref.name".to_owned(), canonical);
        repo_tags.push(name.to_owned());
    }
    let top_descriptor = if let Some(idx) = index {
        OciIndexDescriptor {
            media_type: idx.media_type.clone(),
            digest: idx.digest.clone(),
            size: idx.bytes.len() as u64,
            platform: None,
            annotations: top_annotations,
        }
    } else {
        let p = &platforms[0];
        OciIndexDescriptor {
            media_type: OCI_MANIFEST_MEDIA_TYPE.to_owned(),
            digest: p.manifest_digest.clone(),
            size: p.manifest_bytes.len() as u64,
            platform: Some(OciIndexPlatform {
                architecture: p.platform.arch().to_owned(),
                os: "linux".to_owned(),
            }),
            annotations: top_annotations,
        }
    };
    let root_index = OciImageIndex {
        schema_version: 2,
        media_type: OCI_INDEX_MEDIA_TYPE.to_owned(),
        manifests: vec![top_descriptor],
    };
    let root_index_bytes = serde_json::to_vec(&root_index)?;
    write_tar_file(&mut tar, "index.json", &root_index_bytes, 0o644)?;

    // Also emit Docker's `manifest.json` referencing the same OCI blobs so
    // classic graphdriver (`overlay2`) Docker daemons can `docker load` it too.
    let primary = platforms
        .iter()
        .find(|p| p.platform == host_build_platform())
        .unwrap_or(&platforms[0]);
    let cfg_hex = primary
        .config_digest
        .strip_prefix("sha256:")
        .with_context(|| format!("unsupported config digest {:?}", primary.config_digest))?;
    let layer_paths: Vec<String> = primary
        .all_layers()
        .map(|l| {
            let hex = l
                .digest
                .strip_prefix("sha256:")
                .with_context(|| format!("unsupported layer digest {:?}", l.digest))?;
            Ok(format!("blobs/sha256/{hex}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let docker_manifest = serde_json::json!([{
        "Config": format!("blobs/sha256/{cfg_hex}"),
        "RepoTags": repo_tags,
        "Layers": layer_paths,
    }]);
    let docker_manifest_bytes = serde_json::to_vec(&docker_manifest)?;
    write_tar_file(&mut tar, "manifest.json", &docker_manifest_bytes, 0o644)?;

    // Write every unique blob under blobs/sha256/<hex>.
    let mut written_blobs: HashSet<String> = HashSet::new();
    let mut write_blob =
        |tar: &mut TarWriter<BufWriter<File>>, digest: &str, bytes: &[u8]| -> Result<()> {
            if !written_blobs.insert(digest.to_owned()) {
                return Ok(());
            }
            let hex = digest
                .strip_prefix("sha256:")
                .with_context(|| format!("unsupported digest {digest:?}"))?;
            write_tar_file(tar, &format!("blobs/sha256/{hex}"), bytes, 0o644)
        };

    if let Some(idx) = index {
        write_blob(&mut tar, &idx.digest, &idx.bytes)?;
    }
    for plat in platforms {
        write_blob(&mut tar, &plat.manifest_digest, &plat.manifest_bytes)?;
        write_blob(&mut tar, &plat.config_digest, &plat.config_bytes)?;
        for layer in plat.all_layers() {
            let bytes = read_blob_source(&layer.blob)?;
            write_blob(&mut tar, &layer.digest, &bytes)?;
        }
    }

    let mut w = tar.finish().context("finishing OCI layout tar")?;
    w.flush()?;
    Ok(())
}

fn write_tar_file<W: Write>(
    tar: &mut TarWriter<W>,
    path: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<()> {
    let h = Header {
        path: path.as_bytes(),
        typeflag: tarball::REGULAR,
        mode,
        uid: 0,
        gid: 0,
        size: bytes.len() as u64,
        mtime: BUILD_EPOCH,
        ..Header::default()
    };
    let mut cur = io::Cursor::new(bytes);
    tar.append(&h, &mut cur)
        .with_context(|| format!("writing tar entry {path}"))
}

/// Write an image's added parts (never its base) as plain files into `dest`
/// atomically so no partial directory is ever left behind
/// ([spec:ars:req:build.write]).
// [spec:ars:req:build.write]
pub fn write_files_dir(dest: &Path, added_layer_blobs: &[PathBuf]) -> Result<()> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let stage = temp_sibling(dest, "files.tmp");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).with_context(|| format!("creating {}", stage.display()))?;

    let extract_res = extract_layers_to_dir(added_layer_blobs, &stage);
    if let Err(e) = extract_res {
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }

    // Atomic replacement: if `dest` already exists, move it aside to a backup
    // sibling, rename `stage` into `dest`, and then remove the backup.
    let backup = temp_sibling(dest, "files.old");
    let had_existing = dest.exists();
    if had_existing {
        let _ = fs::remove_dir_all(&backup);
        fs::rename(dest, &backup).with_context(|| {
            let _ = fs::remove_dir_all(&stage);
            format!("moving existing {} aside", dest.display())
        })?;
    }
    if let Err(e) = fs::rename(&stage, dest) {
        if had_existing {
            let _ = fs::rename(&backup, dest);
        }
        let _ = fs::remove_dir_all(&stage);
        return Err(e)
            .with_context(|| format!("renaming {} to {}", stage.display(), dest.display()));
    }
    if had_existing {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(())
}

fn extract_layers_to_dir(blobs: &[PathBuf], stage: &Path) -> Result<()> {
    if blobs.is_empty() {
        return Ok(());
    }
    let plan = layers::plan(blobs)?;
    let (rx, tx) = io::pipe().context("creating layer extraction pipe")?;
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> Result<()> {
            let mut bw = BufWriter::with_capacity(64 * 1024, tx);
            layers::write_tar(blobs, &plan, &mut bw)?;
            bw.flush()?;
            Ok(())
        });

        let extract_res = extract_tar_stream(io::BufReader::with_capacity(64 * 1024, rx), stage);
        let write_res = writer
            .join()
            .map_err(|_| anyhow::anyhow!("layer stream writer thread panicked"))?;
        extract_res?;
        write_res?;
        Ok(())
    })
}

#[cfg(unix)]
fn apply_unix_metadata(
    target: &Path,
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<u64>,
    is_root: bool,
) {
    // Restore ownership before mode so lchown does not strip setuid/setgid bits.
    if is_root && (uid.is_some() || gid.is_some()) {
        let _ = std::os::unix::fs::lchown(target, uid, gid);
    }
    if let Some(m) = mode {
        let _ = fs::set_permissions(target, fs::Permissions::from_mode(m));
    }
    if let Some(secs) = mtime {
        let ts = nix::sys::time::TimeSpec::new(secs as i64, 0);
        let _ = nix::sys::stat::utimensat(
            nix::fcntl::AT_FDCWD,
            target,
            &ts,
            &ts,
            nix::sys::stat::UtimensatFlags::NoFollowSymlink,
        );
    }
}

struct ExtractedDirMeta {
    path: PathBuf,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<u64>,
}

fn extract_tar_stream<R: Read>(reader: R, stage: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    #[cfg(unix)]
    let is_root = nix::unistd::geteuid().is_root();
    let mut dir_metas: Vec<ExtractedDirMeta> = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path()?.into_owned();
        let rel = super::layer::canonical_path(&raw_path.to_string_lossy())
            .with_context(|| format!("unsafe path in layer: {}", raw_path.display()))?;
        let target = stage.join(&rel);
        let etype = entry.header().entry_type();
        let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
        let uid = entry.header().uid().ok().map(|v| v as u32);
        let gid = entry.header().gid().ok().map(|v| v as u32);
        let mtime = entry.header().mtime().ok();

        match etype {
            tar::EntryType::Directory => {
                fs::create_dir_all(&target)?;
                dir_metas.push(ExtractedDirMeta {
                    path: target,
                    mode,
                    uid,
                    gid,
                    mtime,
                });
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                if fs::symlink_metadata(&target).is_ok() {
                    let _ = fs::remove_file(&target);
                }
                let mut out = File::create(&target)?;
                io::copy(&mut entry, &mut out)?;
                #[cfg(not(unix))]
                if let Some(secs) = mtime {
                    let _ = out.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(secs));
                }
                drop(out);
                #[cfg(unix)]
                apply_unix_metadata(&target, Some(mode), uid, gid, mtime, is_root);
                #[cfg(not(unix))]
                let _ = (mode, uid, gid);
            }
            tar::EntryType::Symlink => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                if fs::symlink_metadata(&target).is_ok() {
                    let _ = fs::remove_file(&target);
                }
                if let Some(link) = entry.link_name()? {
                    #[cfg(unix)]
                    {
                        symlink(&link, &target)?;
                        apply_unix_metadata(&target, None, uid, gid, mtime, is_root);
                    }
                    #[cfg(not(unix))]
                    let _ = (link, uid, gid, mtime);
                }
            }
            tar::EntryType::Link => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                if fs::symlink_metadata(&target).is_ok() {
                    let _ = fs::remove_file(&target);
                }
                if let Some(link) = entry.link_name()?
                    && let Some(canon_link) = super::layer::canonical_path(&link.to_string_lossy())
                {
                    let src = stage.join(canon_link);
                    if fs::symlink_metadata(&src).is_ok() {
                        fs::hard_link(&src, &target)?;
                    }
                }
            }
            _ => {}
        }
    }
    #[cfg(unix)]
    for d in dir_metas.into_iter().rev() {
        apply_unix_metadata(&d.path, Some(d.mode), d.uid, d.gid, d.mtime, is_root);
    }
    #[cfg(not(unix))]
    let _ = dir_metas;
    Ok(())
}

fn temp_sibling(path: &Path, suffix: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "out".into());
    parent.join(format!(".{name}.{suffix}.{}.{seq}", std::process::id()))
}

/// Publish a built platform image as `local/<image>` into arsonist's local
/// image store ([spec:ars:req:build.load]).
// [spec:ars:req:build.load]
pub fn load_local_image(
    config: &Config,
    image_name: &str,
    assembled: &AssembledPlatformImage,
    layer_blobs: &[PathBuf],
    source_path: &Path,
) -> Result<Version> {
    let platform = build_platform_to_registry(assembled.platform);
    let env: Vec<(String, String)> = assembled
        .config
        .config
        .env
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let meta = Meta {
        image: String::new(),
        reference: None,
        platform: Some(platform),
        env,
        entrypoint: assembled
            .config
            .config
            .entrypoint
            .clone()
            .unwrap_or_default(),
        cmd: assembled.config.config.cmd.clone().unwrap_or_default(),
        user: assembled.config.config.user.clone(),
        working_dir: assembled.config.config.working_dir.clone(),
        macos: None,
        windows: None,
        local: Some(Local {
            source: source_path.to_path_buf(),
            imported_at: now,
        }),
    };
    publish_built_local(
        config,
        image_name,
        platform,
        &assembled.manifest_digest,
        layer_blobs,
        meta,
    )
}

pub fn build_platform_to_registry(p: BuildPlatform) -> Platform {
    match p {
        BuildPlatform::LinuxAmd64 => Platform::LinuxAmd64,
        BuildPlatform::LinuxArm64 => Platform::LinuxArm64,
    }
}

pub fn host_build_platform() -> BuildPlatform {
    match std::env::consts::ARCH {
        "aarch64" => BuildPlatform::LinuxArm64,
        _ => BuildPlatform::LinuxAmd64,
    }
}

/// Options for running an end-to-end recipe build.
#[derive(Debug, Clone)]
pub struct BuildRequest {
    pub recipe_path: PathBuf,
    pub images: Vec<String>,
    pub platforms: Vec<BuildPlatform>,
    pub args: BTreeMap<String, String>,
    pub secrets: BTreeMap<String, Vec<u8>>,
    pub tags: Vec<String>,
    pub locked: bool,
    pub update: UpdateMode,
    pub rebuilds: Vec<String>,
    pub plan_only: bool,
    pub jobs: Option<usize>,
    pub in_place: bool,
    pub push: bool,
    pub load: bool,
    pub oci_out: Option<PathBuf>,
    pub files_out: Option<PathBuf>,
    pub local_store_dir: Option<PathBuf>,
}

/// Per-step timing recorded by a recipe build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildStepTiming {
    pub name: String,
    pub cached: bool,
    pub duration_ms: u64,
    pub ok: bool,
}

/// Live progress events emitted during [`run_build_observed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildProgressEvent {
    StepStarted {
        step: String,
    },
    StepLog {
        step: String,
        line: String,
    },
    StepFinished {
        step: String,
        cached: bool,
        duration_ms: u64,
        ok: bool,
    },
}

/// Result of executing a [`BuildRequest`].
#[derive(Debug)]
pub struct BuildOutcome {
    pub plan_lines: Vec<String>,
    pub lock_changes: Vec<String>,
    pub pushed: Vec<PushReport>,
    pub loaded: Vec<Version>,
    pub steps: Vec<BuildStepTiming>,
    pub image_digests: IndexMap<String, String>,
    pub lock_styx: Option<String>,
}

enum ChosenRunner {
    Vm(Box<VmStepRunner>),
    InPlace(InPlaceRunner),
}

impl ChosenRunner {
    fn as_dyn(&self) -> &dyn StepRunner {
        match self {
            Self::Vm(v) => v.as_ref(),
            Self::InPlace(i) => i,
        }
    }
}

fn choose_default_runner(
    config: Option<&Config>,
    in_place: bool,
    step_names: &[String],
    store_key: &str,
    cache_root: &Path,
) -> Result<ChosenRunner> {
    let mut vm =
        VmStepRunner::try_from_config(config, store_key.to_owned(), cache_root.to_path_buf());
    let mut kernel_pull_err: Option<anyhow::Error> = None;
    if vm.is_none()
        && !in_place
        && !in_arsonist_guest()
        && let Some(cfg) = config
        && VmStepRunner::can_pull_kernel(cfg)
    {
        let reg_platform = build_platform_to_registry(host_build_platform());
        match crate::images::ensure_kernel(cfg, reg_platform) {
            Ok(_) => {
                vm = VmStepRunner::try_from_config(
                    Some(cfg),
                    store_key.to_owned(),
                    cache_root.to_path_buf(),
                );
            }
            Err(err) => kernel_pull_err = Some(err),
        }
    }
    let mode = select_step_mode(vm.is_some(), in_place, in_arsonist_guest(), step_names).map_err(
        |err| match kernel_pull_err {
            Some(pull_err) => err.context(format!(
                "pulling Linux kernel for build VM failed: {pull_err:#}"
            )),
            None => err,
        },
    )?;
    match mode {
        StepMode::Vm => Ok(ChosenRunner::Vm(Box::new(
            vm.expect("select_step_mode returned Vm only when vm.is_some()"),
        ))),
        StepMode::InPlace => Ok(ChosenRunner::InPlace(InPlaceRunner::with_context(
            cache_root.to_path_buf(),
            store_key.to_owned(),
        ))),
    }
}

/// Options for opening an interactive shell in a part's step system
/// (`arsonist build shell PART`) ([spec:ars:req:build.step.failure]).
#[derive(Debug, Clone)]
pub struct ShellRequest {
    pub recipe_path: PathBuf,
    pub part: String,
    pub platform: Option<BuildPlatform>,
    pub args: BTreeMap<String, String>,
    pub secrets: BTreeMap<String, Vec<u8>>,
    pub in_place: bool,
    pub local_store_dir: Option<PathBuf>,
}

/// Prepare a part's upstream dependencies and open an interactive shell in its
/// step environment (`arsonist build shell PART`)
/// ([spec:ars:req:build.step.failure]).
pub fn run_build_shell(
    req: &ShellRequest,
    config: Option<&Config>,
    creds: Credentials,
) -> Result<i32> {
    let report = super::validate::load_recipe(&req.recipe_path).map_err(|diags| {
        let msg = diags
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        anyhow::anyhow!("{msg}")
    })?;
    let recipe = report.recipe;
    ensure!(
        recipe.parts.contains_key(&req.part),
        "unknown part `{}` in {}",
        req.part,
        req.recipe_path.display()
    );
    let host_plat = host_build_platform();
    let plat = req.platform.unwrap_or(host_plat);
    let ctx = BuildContext::for_host(plat);

    // Collect the target part and all transitive dependencies.
    let mut needed_parts: HashMap<(String, BuildPlatform), ResolvedPart> = HashMap::new();
    let mut stack = vec![req.part.clone()];
    while let Some(name) = stack.pop() {
        let key = (name.clone(), plat);
        if needed_parts.contains_key(&key) {
            continue;
        }
        let rp = recipe.resolve_part(&name, &ctx, &req.args).map_err(|d| {
            anyhow::anyhow!(
                "{}",
                d.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        })?;
        for dep in part_dependencies(&rp) {
            stack.push(dep);
        }
        needed_parts.insert(key, rp);
    }

    let target_rp = needed_parts[&(req.part.clone(), plat)].clone();
    let (step, kind, system_files) = match &target_rp.kind {
        ResolvedPartKind::Run { step, .. } => (step.clone(), StepKind::Run, None),
        ResolvedPartKind::System { step, files, .. } => {
            let sys_files = files
                .as_deref()
                .map(|f| build_root_files_part(&target_rp.root, f))
                .transpose()?;
            (step.clone(), StepKind::System, sys_files)
        }
        _ => bail!(
            "part `{}` is not a `@run` or `@system` step; `arsonist build shell` only opens step parts",
            req.part
        ),
    };

    check_required_secrets(std::slice::from_ref(&target_rp), &req.secrets)?;

    // Sync lock file for the target part and its dependencies.
    let resolved_parts: Vec<ResolvedPart> = needed_parts.values().cloned().collect();
    let lock_path = lock_path_for(&req.recipe_path);
    let current_lock = LockFile::load(&lock_path)?;
    let all_part_names: BTreeSet<String> = recipe.parts.keys().cloned().collect();
    let tokens = BTreeMap::new();
    let now = utc_now();
    let mut lock_client = Client::new(creds.clone(), build_platform_to_registry(host_plat));
    let mut lookup = LiveLockLookup::new(&mut lock_client);
    let sync = sync_lock(
        &current_lock,
        &[],
        &resolved_parts,
        &all_part_names,
        &mut lookup,
        &tokens,
        false,
        &UpdateMode::None,
        &[],
        &now,
    )?;
    if sync.changed {
        sync.lock.write(&lock_path)?;
    }

    let local = LocalStore::new(
        req.local_store_dir
            .clone()
            .unwrap_or_else(default_local_store_dir),
    );
    let store_repo = resolve_store_repo(&recipe, &[])?;
    let store_key = store_repo
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_else(|| "local".to_owned());

    let chosen = choose_default_runner(
        config,
        req.in_place,
        std::slice::from_ref(&req.part),
        &store_key,
        local.root(),
    )?;
    let step_runner = chosen.as_dyn();
    check_step_platforms(
        std::slice::from_ref(&target_rp),
        host_plat,
        &step_runner.runnable_platforms(),
    )?;

    // Build any missing upstream dependencies of `req.part`.
    let dep_parts: Vec<ResolvedPart> = resolved_parts
        .iter()
        .filter(|p| p.name != req.part)
        .cloned()
        .collect();
    let mut remote_client = store_repo
        .as_ref()
        .map(|_| Client::new(creds.clone(), build_platform_to_registry(host_plat)));
    let plan = {
        let remote_opt = match (remote_client.as_mut(), store_repo.as_ref()) {
            (Some(c), Some(r)) => Some((c, r)),
            _ => None,
        };
        plan_parts(
            &dep_parts,
            &sync.lock,
            &local,
            remote_opt,
            host_plat.as_str(),
        )?
    };
    let mut records: HashMap<(String, BuildPlatform), (PartRecord, ReuseSource)> = HashMap::new();
    let mut to_make: Vec<DagNode> = Vec::new();
    let mut planned_map: HashMap<String, (&ResolvedPart, &super::store::PlannedPart)> =
        HashMap::new();
    for pp in &plan.parts {
        match &pp.action {
            PartAction::Reuse { source, record } => {
                records.insert(
                    (pp.part.clone(), pp.platform),
                    ((**record).clone(), *source),
                );
            }
            PartAction::Make { .. } => {
                let id = format!("{}@{}", pp.part, pp.platform);
                let rp = &needed_parts[&(pp.part.clone(), pp.platform)];
                let deps = part_dependencies(rp)
                    .into_iter()
                    .filter(|d| !records.contains_key(&(d.clone(), pp.platform)))
                    .map(|d| format!("{d}@{}", pp.platform))
                    .collect();
                to_make.push(DagNode {
                    id: id.clone(),
                    deps,
                });
                planned_map.insert(id, (rp, pp));
            }
        }
    }
    let cache_pool = CachePool::new(local.root());
    if !to_make.is_empty() {
        let shared_records = Mutex::new(records.clone());
        let outcome = execute_dag(&to_make, default_jobs(), |id| {
            let (rp, pp) = planned_map[id];
            let tree = match &rp.kind {
                ResolvedPartKind::Files { files, .. } => build_root_files_part(&rp.root, files)?,
                ResolvedPartKind::System {
                    run: None,
                    files: Some(files),
                    ..
                } => build_root_files_part(&rp.root, files)?,
                ResolvedPartKind::Run { step: s, run, .. } => {
                    let rec_snap = shared_records.lock().unwrap().clone();
                    let cache_keys: Vec<CacheKey> = s
                        .cache
                        .iter()
                        .map(|(_, cname)| CacheKey {
                            name: cname.clone(),
                            platform: rp.platform,
                            store: store_key.clone(),
                        })
                        .collect();
                    let _leases = cache_pool.acquire_all(&cache_keys)?;
                    let secs = resolve_step_secrets(&rp.name, &s.secrets, &req.secrets)?;
                    run_part_step(
                        rp,
                        s,
                        StepKind::Run,
                        run,
                        None,
                        secs,
                        &needed_parts,
                        &rec_snap,
                        &sync.lock,
                        &local,
                        store_repo.as_ref(),
                        &creds,
                        host_plat,
                        step_runner,
                    )?
                }
                ResolvedPartKind::System {
                    step: s,
                    run,
                    files,
                } => {
                    let sys_f = files
                        .as_deref()
                        .map(|f| build_root_files_part(&rp.root, f))
                        .transpose()?;
                    let cmd = run
                        .as_ref()
                        .cloned()
                        .unwrap_or_else(|| ResolvedCommand::Script("true".into()));
                    let rec_snap = shared_records.lock().unwrap().clone();
                    let cache_keys: Vec<CacheKey> = s
                        .cache
                        .iter()
                        .map(|(_, cname)| CacheKey {
                            name: cname.clone(),
                            platform: rp.platform,
                            store: store_key.clone(),
                        })
                        .collect();
                    let _leases = cache_pool.acquire_all(&cache_keys)?;
                    let secs = resolve_step_secrets(&rp.name, &s.secrets, &req.secrets)?;
                    run_part_step(
                        rp,
                        s,
                        StepKind::System,
                        &cmd,
                        sys_f,
                        secs,
                        &needed_parts,
                        &rec_snap,
                        &sync.lock,
                        &local,
                        store_repo.as_ref(),
                        &creds,
                        host_plat,
                        step_runner,
                    )?
                }
                ResolvedPartKind::Fetch {
                    from,
                    files,
                    unpack,
                    strip,
                    sha256,
                    token,
                    ..
                } => match from {
                    ResolvedFetchSource::Image(img_ref) => {
                        let mut c =
                            Client::new(creds.clone(), build_platform_to_registry(rp.platform));
                        let pinned = resolve_locked_image_ref(img_ref, &sync.lock)?;
                        let resolved = c.resolve(&pinned)?;
                        let td = temp_sibling(local.root(), "fetch-img");
                        fs::create_dir_all(&td)?;
                        let mut blobs = Vec::new();
                        for (idx, layer) in resolved.manifest.layers.iter().enumerate() {
                            let bp = td.join(format!("l{idx}"));
                            c.blob_to_file(&pinned, layer, &bp)?;
                            blobs.push(bp);
                        }
                        let src = extract_image_layers(&blobs);
                        let _ = fs::remove_dir_all(&td);
                        super::files::build_files_tree(&src?, files)?
                    }
                    _ => {
                        let locked = sync
                            .lock
                            .fetches
                            .get(&rp.name)
                            .and_then(|m| m.get(&rp.platform))
                            .with_context(|| {
                                format!(
                                    "missing lock entry for part `{}` ({})",
                                    rp.name, rp.platform
                                )
                            })?;
                        let submodules = matches!(
                            from,
                            ResolvedFetchSource::Git {
                                submodules: true,
                                ..
                            }
                        );
                        build_fetch_tree_from_locked(
                            locked,
                            FetchOptions {
                                recipe_sha256: sha256.as_deref(),
                                token: token.as_deref(),
                                unpack: *unpack,
                                strip: *strip,
                                submodules,
                                retry: RetryPolicy::default(),
                            },
                            files,
                        )?
                    }
                },
            };
            let mut layer_bytes = Vec::new();
            let written = write_layer_compressed(&tree, Compression::Gzip, &mut layer_bytes)?;
            let record = PartRecord::from_written(
                &rp.name,
                rp.platform,
                pp.key.clone(),
                pp.inputs.clone(),
                written,
                Compression::Gzip,
            );
            local.put_record(&record, &layer_bytes)?;
            shared_records.lock().unwrap().insert(
                (rp.name.clone(), rp.platform),
                (record.clone(), ReuseSource::Local),
            );
            Ok(record)
        })?;
        for (id, rec) in outcome.completed {
            let (rp, _) = planned_map[&id];
            records.insert((rp.name.clone(), rp.platform), (rec, ReuseSource::Local));
        }
        if !outcome.failed.is_empty() {
            let summary = outcome
                .failed
                .iter()
                .map(|(id, e)| format!("{id}: {e:#}"))
                .collect::<Vec<_>>()
                .join("\n");
            bail!(
                "building dependencies for shell `{}` failed:\n{summary}",
                req.part
            );
        }
    }

    let cache_keys: Vec<CacheKey> = step
        .cache
        .iter()
        .map(|(_, cname)| CacheKey {
            name: cname.clone(),
            platform: target_rp.platform,
            store: store_key.clone(),
        })
        .collect();
    let _leases = cache_pool.acquire_all(&cache_keys)?;
    let step_secrets = resolve_step_secrets(&target_rp.name, &step.secrets, &req.secrets)?;

    let shell_argv = step
        .shell
        .as_ref()
        .and_then(|s| s.first().cloned())
        .map(|bin| vec![bin])
        .unwrap_or_else(|| vec!["/bin/sh".into()]);
    let base = match &step.on {
        ResolvedOn::Image(img_ref) => pull_base_image(
            img_ref,
            target_rp.platform,
            &sync.lock,
            &local,
            &creds,
            true,
        )?,
        ResolvedOn::Part(part_name) => resolve_system_chain(
            part_name,
            target_rp.platform,
            &needed_parts,
            &records,
            &sync.lock,
            &local,
            store_repo.as_ref(),
            &creds,
            true,
        )?,
    };
    let base_env: Vec<(String, String)> = base
        .config
        .as_ref()
        .and_then(|c| c.config.env.as_deref())
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let mut with_parts = Vec::with_capacity(step.with.len());
    for wname in &step.with {
        let (rec, source) = records
            .get(&(wname.clone(), target_rp.platform))
            .with_context(|| {
                format!(
                    "missing record for `with` part `{wname}` ({})",
                    target_rp.platform
                )
            })?;
        let blob_path = match source {
            ReuseSource::Local => local.blob_path(&rec.layer_digest)?,
            ReuseSource::Store => {
                let repo = store_repo
                    .as_ref()
                    .context("remote reused part without store repository")?;
                let mut c = Client::new(
                    creds.clone(),
                    build_platform_to_registry(target_rp.platform),
                );
                ensure_local_layer(&local, &mut c, repo, rec)?
            }
        };
        let replaces = needed_parts
            .get(&(wname.clone(), target_rp.platform))
            .map(|p| match &p.kind {
                ResolvedPartKind::Files { replaces, .. }
                | ResolvedPartKind::Fetch { replaces, .. }
                | ResolvedPartKind::Run { replaces, .. } => replaces.clone(),
                ResolvedPartKind::System { .. } => Vec::new(),
            })
            .unwrap_or_default();
        with_parts.push(WithPart {
            name: wname.clone(),
            replaces,
            manifest: rec.manifest.clone(),
            layer_blob: blob_path,
        });
    }
    let source_tree = step
        .source
        .as_ref()
        .map(|sf| collect_step_source(&target_rp.root, sf))
        .transpose()?;
    let spec = build_step_spec(
        &target_rp,
        &step,
        kind,
        &ResolvedCommand::Exec(shell_argv),
        host_plat,
        &base_env,
        None,
        base.local_paths,
        with_parts,
        system_files,
        source_tree,
        step_secrets,
        true,
    )?;
    step_runner.run_shell(&spec)
}

/// Execute a full recipe build and assemble, write, load, or push the
/// requested images.
pub fn run_build(
    req: &BuildRequest,
    config: Option<&Config>,
    creds: Credentials,
) -> Result<BuildOutcome> {
    run_build_with_runner(req, config, creds, None)
}

/// Execute a full recipe build using an explicit [`StepRunner`] for `@run` and
/// `@system` steps.
pub fn run_build_with_runner(
    req: &BuildRequest,
    config: Option<&Config>,
    creds: Credentials,
    runner: Option<&dyn StepRunner>,
) -> Result<BuildOutcome> {
    run_build_observed(req, config, creds, runner, None)
}

/// Execute a full recipe build while forwarding live per-step progress events.
// [spec:ars:req:remote.builds]
pub fn run_build_observed(
    req: &BuildRequest,
    config: Option<&Config>,
    creds: Credentials,
    runner: Option<&dyn StepRunner>,
    on_event: Option<&(dyn Fn(BuildProgressEvent) + Send + Sync)>,
) -> Result<BuildOutcome> {
    let report = super::validate::load_recipe(&req.recipe_path).map_err(|diags| {
        let msg = diags
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        anyhow::anyhow!("{msg}")
    })?;
    for w in &report.warnings {
        eprintln!("{w}");
    }
    let recipe = report.recipe;

    // Select images.
    let image_names: Vec<String> = if req.images.is_empty() {
        recipe.images.keys().cloned().collect()
    } else {
        for name in &req.images {
            ensure!(
                recipe.images.contains_key(name),
                "unknown image `{name}` in {}",
                req.recipe_path.display()
            );
        }
        req.images.clone()
    };
    ensure!(
        !image_names.is_empty(),
        "recipe {} defines no images",
        req.recipe_path.display()
    );
    if (req.oci_out.is_some() || req.files_out.is_some()) && image_names.len() > 1 {
        bail!("--oci and --files require a single image; pass --image NAME");
    }

    // Resolve images per requested platform.
    let mut resolved_images: Vec<ResolvedImage> = Vec::new();
    let mut needed_parts: HashMap<(String, BuildPlatform), ResolvedPart> = HashMap::new();
    for img_name in &image_names {
        let img_def = &recipe.images[img_name];
        let plats: Vec<BuildPlatform> = if req.platforms.is_empty() {
            img_def.value.platforms.iter().map(|p| p.value).collect()
        } else {
            for p in &req.platforms {
                ensure!(
                    img_def.value.platforms.iter().any(|ip| ip.value == *p),
                    "image `{img_name}` does not list platform `{p}`"
                );
            }
            req.platforms.clone()
        };
        for plat in plats {
            let ctx = BuildContext::for_host(plat);
            let resolved = recipe
                .resolve_image(img_name, &ctx, &req.args)
                .map_err(|d| {
                    anyhow::anyhow!(
                        "{}",
                        d.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join("\n")
                    )
                })?;
            collect_needed_parts(&recipe, &resolved, &ctx, &req.args, &mut needed_parts)?;
            resolved_images.push(resolved);
        }
    }

    let resolved_parts: Vec<ResolvedPart> = needed_parts.values().cloned().collect();

    // Reconcile lock file.
    let lock_path = lock_path_for(&req.recipe_path);
    let current_lock = LockFile::load(&lock_path)?;
    let all_part_names: BTreeSet<String> = recipe.parts.keys().cloned().collect();
    let tokens = BTreeMap::new();
    let now = utc_now();
    let host_plat = host_build_platform();
    let mut lock_client = Client::new(creds.clone(), build_platform_to_registry(host_plat));
    let mut lookup = LiveLockLookup::new(&mut lock_client);
    let sync = sync_lock(
        &current_lock,
        &resolved_images,
        &resolved_parts,
        &all_part_names,
        &mut lookup,
        &tokens,
        req.locked,
        &req.update,
        &req.rebuilds,
        &now,
    )?;
    if sync.changed && !req.plan_only {
        sync.lock.write(&lock_path)?;
    }

    let local = LocalStore::new(
        req.local_store_dir
            .clone()
            .unwrap_or_else(default_local_store_dir),
    );
    let store_repo = resolve_store_repo(&recipe, &resolved_images)?;
    let builder_platform = host_plat.as_str();

    // Plan parts (local store, then remote store if configured).
    let mut remote_client = store_repo
        .as_ref()
        .map(|_| Client::new(creds.clone(), build_platform_to_registry(host_plat)));
    let plan = {
        let remote_opt = match (remote_client.as_mut(), store_repo.as_ref()) {
            (Some(c), Some(r)) => Some((c, r)),
            _ => None,
        };
        plan_parts(
            &resolved_parts,
            &sync.lock,
            &local,
            remote_opt,
            builder_platform,
        )?
    };
    let plan_lines: Vec<String> = plan.parts.iter().map(|p| p.format_line()).collect();

    if req.plan_only {
        return Ok(BuildOutcome {
            plan_lines,
            lock_changes: sync.changes,
            pushed: Vec::new(),
            loaded: Vec::new(),
            steps: Vec::new(),
            image_digests: IndexMap::new(),
            lock_styx: Some(sync.lock.render()),
        });
    }

    // Determine compression per part from the images that add it.
    let mut part_compression: HashMap<(String, BuildPlatform), Compression> = HashMap::new();
    for img in &resolved_images {
        for pname in &img.add {
            part_compression
                .entry((pname.clone(), img.platform))
                .or_insert(img.compression);
        }
    }

    // Make missing parts in parallel up to --jobs.
    let jobs = req.jobs.unwrap_or_else(default_jobs);
    let mut records: HashMap<(String, BuildPlatform), (PartRecord, ReuseSource)> = HashMap::new();
    let mut to_make: Vec<DagNode> = Vec::new();
    let mut planned_map: HashMap<String, (&ResolvedPart, &super::store::PlannedPart)> =
        HashMap::new();

    let recorded_steps = Mutex::new(Vec::<BuildStepTiming>::new());
    for pp in &plan.parts {
        match &pp.action {
            PartAction::Reuse { source, record } => {
                records.insert(
                    (pp.part.clone(), pp.platform),
                    ((**record).clone(), *source),
                );
                let step = format!("{}@{}", pp.part, pp.platform);
                if let Some(cb) = on_event {
                    cb(BuildProgressEvent::StepStarted { step: step.clone() });
                    cb(BuildProgressEvent::StepFinished {
                        step: step.clone(),
                        cached: true,
                        duration_ms: 0,
                        ok: true,
                    });
                }
                recorded_steps.lock().unwrap().push(BuildStepTiming {
                    name: step,
                    cached: true,
                    duration_ms: 0,
                    ok: true,
                });
            }
            PartAction::Make { .. } => {
                let id = format!("{}@{}", pp.part, pp.platform);
                let rp = &needed_parts[&(pp.part.clone(), pp.platform)];
                let deps = part_dependencies(rp)
                    .into_iter()
                    .filter(|d| {
                        let dep_key = (d.clone(), pp.platform);
                        !records.contains_key(&dep_key)
                    })
                    .map(|d| format!("{d}@{}", pp.platform))
                    .collect();
                to_make.push(DagNode {
                    id: id.clone(),
                    deps,
                });
                planned_map.insert(id, (rp, pp));
            }
        }
    }

    if !to_make.is_empty() {
        let step_parts_to_make: Vec<ResolvedPart> = to_make
            .iter()
            .filter_map(|n| {
                let (rp, _) = planned_map[&n.id];
                matches!(
                    rp.kind,
                    ResolvedPartKind::Run { .. } | ResolvedPartKind::System { run: Some(_), .. }
                )
                .then(|| rp.clone())
            })
            .collect();
        let store_key = store_repo
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "local".to_owned());
        let owned_runner: Option<ChosenRunner>;
        let active_runner: Option<&dyn StepRunner> = if !step_parts_to_make.is_empty() {
            check_required_secrets(&step_parts_to_make, &req.secrets)?;
            let step_names: Vec<String> =
                step_parts_to_make.iter().map(|p| p.name.clone()).collect();
            let chosen: &dyn StepRunner = match runner {
                Some(r) => r,
                None => {
                    owned_runner = Some(choose_default_runner(
                        config,
                        req.in_place,
                        &step_names,
                        &store_key,
                        local.root(),
                    )?);
                    owned_runner.as_ref().unwrap().as_dyn()
                }
            };
            check_step_platforms(&step_parts_to_make, host_plat, &chosen.runnable_platforms())?;
            Some(chosen)
        } else {
            runner
        };

        let cache_pool = CachePool::new(local.root());
        let shared_records = Mutex::new(records.clone());
        let outcome = execute_dag(&to_make, jobs, |id| {
            let (rp, pp) = planned_map[id];
            let step_started = Instant::now();
            if let Some(cb) = on_event {
                cb(BuildProgressEvent::StepStarted {
                    step: id.to_owned(),
                });
            }
            let built: Result<PartRecord> = (|| {
                let compression = part_compression
                    .get(&(rp.name.clone(), rp.platform))
                    .copied()
                    .unwrap_or(Compression::Gzip);
                let tree = match &rp.kind {
                    ResolvedPartKind::Files { files, .. } => {
                        build_root_files_part(&rp.root, files)?
                    }
                    ResolvedPartKind::Fetch {
                        from,
                        files,
                        unpack,
                        strip,
                        sha256,
                        token,
                        ..
                    } => match from {
                        ResolvedFetchSource::Image(img_ref) => {
                            let mut c =
                                Client::new(creds.clone(), build_platform_to_registry(rp.platform));
                            let pinned = resolve_locked_image_ref(img_ref, &sync.lock)?;
                            let resolved = c.resolve(&pinned)?;
                            let td = temp_sibling(local.root(), "fetch-img");
                            fs::create_dir_all(&td)?;
                            let mut blobs = Vec::new();
                            for (idx, layer) in resolved.manifest.layers.iter().enumerate() {
                                let bp = td.join(format!("l{idx}"));
                                c.blob_to_file(&pinned, layer, &bp)?;
                                blobs.push(bp);
                            }
                            let src = extract_image_layers(&blobs);
                            let _ = fs::remove_dir_all(&td);
                            super::files::build_files_tree(&src?, files)?
                        }
                        ResolvedFetchSource::Url(_)
                        | ResolvedFetchSource::Github { .. }
                        | ResolvedFetchSource::Git { .. } => {
                            let locked = sync
                                .lock
                                .fetches
                                .get(&rp.name)
                                .and_then(|m| m.get(&rp.platform))
                                .with_context(|| {
                                    format!(
                                        "missing lock entry for part `{}` ({})",
                                        rp.name, rp.platform
                                    )
                                })?;
                            let submodules = matches!(
                                from,
                                ResolvedFetchSource::Git {
                                    submodules: true,
                                    ..
                                }
                            );
                            build_fetch_tree_from_locked(
                                locked,
                                FetchOptions {
                                    recipe_sha256: sha256.as_deref(),
                                    token: token.as_deref(),
                                    unpack: *unpack,
                                    strip: *strip,
                                    submodules,
                                    retry: RetryPolicy::default(),
                                },
                                files,
                            )?
                        }
                    },
                    ResolvedPartKind::System {
                        run: None,
                        files: Some(files),
                        ..
                    } => build_root_files_part(&rp.root, files)?,
                    ResolvedPartKind::Run { step, run, .. } => {
                        let step_runner = active_runner.context("step runner missing")?;
                        let rec_snap = shared_records.lock().unwrap().clone();
                        let cache_keys: Vec<CacheKey> = step
                            .cache
                            .iter()
                            .map(|(_, cname)| CacheKey {
                                name: cname.clone(),
                                platform: rp.platform,
                                store: store_key.clone(),
                            })
                            .collect();
                        let _cache_leases = cache_pool.acquire_all(&cache_keys)?;
                        let step_secrets =
                            resolve_step_secrets(&rp.name, &step.secrets, &req.secrets)?;
                        run_part_step(
                            rp,
                            step,
                            StepKind::Run,
                            run,
                            None,
                            step_secrets,
                            &needed_parts,
                            &rec_snap,
                            &sync.lock,
                            &local,
                            store_repo.as_ref(),
                            &creds,
                            host_plat,
                            step_runner,
                        )?
                    }
                    ResolvedPartKind::System { step, run, files } => {
                        let step_runner = active_runner.context("step runner missing")?;
                        let sys_files = files
                            .as_deref()
                            .map(|f| build_root_files_part(&rp.root, f))
                            .transpose()?;
                        let cmd = run
                            .as_ref()
                            .cloned()
                            .unwrap_or_else(|| ResolvedCommand::Script("true".into()));
                        let rec_snap = shared_records.lock().unwrap().clone();
                        let cache_keys: Vec<CacheKey> = step
                            .cache
                            .iter()
                            .map(|(_, cname)| CacheKey {
                                name: cname.clone(),
                                platform: rp.platform,
                                store: store_key.clone(),
                            })
                            .collect();
                        let _cache_leases = cache_pool.acquire_all(&cache_keys)?;
                        let step_secrets =
                            resolve_step_secrets(&rp.name, &step.secrets, &req.secrets)?;
                        run_part_step(
                            rp,
                            step,
                            StepKind::System,
                            &cmd,
                            sys_files,
                            step_secrets,
                            &needed_parts,
                            &rec_snap,
                            &sync.lock,
                            &local,
                            store_repo.as_ref(),
                            &creds,
                            host_plat,
                            step_runner,
                        )?
                    }
                };
                let mut layer_bytes = Vec::new();
                let written = write_layer_compressed(&tree, compression, &mut layer_bytes)?;
                let record = PartRecord::from_written(
                    &rp.name,
                    rp.platform,
                    pp.key.clone(),
                    pp.inputs.clone(),
                    written,
                    compression,
                );
                local.put_record(&record, &layer_bytes)?;
                shared_records.lock().unwrap().insert(
                    (rp.name.clone(), rp.platform),
                    (record.clone(), ReuseSource::Local),
                );
                Ok(record)
            })();
            let duration_ms = step_started.elapsed().as_millis() as u64;
            let ok = built.is_ok();
            if let Some(cb) = on_event {
                let line = match &built {
                    Ok(rec) => format!("built {} ({})", id, rec.layer_digest),
                    Err(err) => format!("failed {id}: {err:#}"),
                };
                cb(BuildProgressEvent::StepLog {
                    step: id.to_owned(),
                    line,
                });
                cb(BuildProgressEvent::StepFinished {
                    step: id.to_owned(),
                    cached: false,
                    duration_ms,
                    ok,
                });
            }
            recorded_steps.lock().unwrap().push(BuildStepTiming {
                name: id.to_owned(),
                cached: false,
                duration_ms,
                ok,
            });
            built
        })?;

        for (id, rec) in outcome.completed {
            let (rp, _) = planned_map[&id];
            records.insert((rp.name.clone(), rp.platform), (rec, ReuseSource::Local));
        }
        if !outcome.failed.is_empty() {
            let summary = outcome
                .failed
                .iter()
                .map(|(id, e)| format!("{id}: {e:#}"))
                .collect::<Vec<_>>()
                .join("\n");
            bail!("build failed:\n{summary}");
        }
    }

    // Group resolved images by recipe image name and assemble EVERY platform
    // first so all `check` steps run before anything leaves the machine.
    let mut by_image: IndexMap<String, Vec<ResolvedImage>> = IndexMap::new();
    for img in resolved_images {
        by_image.entry(img.name.clone()).or_default().push(img);
    }

    struct PreparedImage {
        name: String,
        plat_images: Vec<ResolvedImage>,
        assembled_platforms: Vec<AssembledPlatformImage>,
        local_blobs_by_plat: HashMap<BuildPlatform, (Vec<PathBuf>, Vec<PathBuf>)>,
        all_tags: Vec<String>,
    }

    let mut prepared_images = Vec::with_capacity(by_image.len());
    let mut needs_check_runner = false;
    let mut check_names = Vec::new();

    for (img_name, plat_images) in by_image {
        let mut assembled_platforms = Vec::with_capacity(plat_images.len());
        let mut local_blobs_by_plat: HashMap<BuildPlatform, (Vec<PathBuf>, Vec<PathBuf>)> =
            HashMap::new();
        let mut target_tags: Vec<String> = Vec::new();

        for img in &plat_images {
            if target_tags.is_empty() {
                target_tags = img.tags.clone();
            }
            if img.check.is_some() {
                needs_check_runner = true;
                let label = format!("check:{}", img.name);
                if !check_names.contains(&label) {
                    check_names.push(label);
                }
            }
            let need_local_blobs = req.oci_out.is_some()
                || req.files_out.is_some()
                || img.check.is_some()
                || (req.load && img.platform == host_plat);

            // Resolve base OCI image (if any).
            let base = match &img.base {
                ResolvedImageBase::None => PulledBase::default(),
                ResolvedImageBase::Image(base_ref) => pull_base_image(
                    base_ref,
                    img.platform,
                    &sync.lock,
                    &local,
                    &creds,
                    need_local_blobs,
                )?,
                ResolvedImageBase::Part(part_name) => resolve_system_chain(
                    part_name,
                    img.platform,
                    &needed_parts,
                    &records,
                    &sync.lock,
                    &local,
                    store_repo.as_ref(),
                    &creds,
                    need_local_blobs,
                )?,
            };
            let PulledBase {
                config: base_config,
                manifest: base_manifest,
                layers: base_layers,
                local_paths: base_local_paths,
            } = base;

            // Assemble added parts in recipe order.
            let mut added_parts = Vec::with_capacity(img.add.len());
            let mut added_local_paths = Vec::with_capacity(img.add.len());
            for part_name in &img.add {
                let (rec, source) = records
                    .get(&(part_name.clone(), img.platform))
                    .with_context(|| {
                        format!("missing record for part `{part_name}` ({})", img.platform)
                    })?;
                let rp = &needed_parts[&(part_name.clone(), img.platform)];
                let replaces = match &rp.kind {
                    ResolvedPartKind::Files { replaces, .. }
                    | ResolvedPartKind::Fetch { replaces, .. }
                    | ResolvedPartKind::Run { replaces, .. } => replaces.clone(),
                    ResolvedPartKind::System { .. } => Vec::new(),
                };
                let want_media_type = match img.compression {
                    Compression::Gzip => OCI_LAYER_GZIP_MEDIA_TYPE,
                    Compression::Zstd => OCI_LAYER_ZSTD_MEDIA_TYPE,
                };
                let mut part_record = rec.clone();
                let need_recompress = part_record.layer_media_type != want_media_type;
                let (blob, mount_from) = match source {
                    ReuseSource::Local => {
                        let p = local.blob_path(&part_record.layer_digest)?;
                        if need_recompress {
                            let (re_path, re_digest, re_size) =
                                recompress_layer_blob(&p, img.compression, &local)?;
                            part_record.layer_digest = re_digest;
                            part_record.layer_size = re_size;
                            part_record.layer_media_type = want_media_type.to_owned();
                            added_local_paths.push(re_path.clone());
                            (BlobSource::File(re_path), None)
                        } else {
                            added_local_paths.push(p.clone());
                            (
                                BlobSource::File(p),
                                store_repo.as_ref().map(|r| r.repository.clone()),
                            )
                        }
                    }
                    ReuseSource::Store => {
                        let repo = store_repo
                            .as_ref()
                            .context("remote reused part without store repository")?;
                        if need_local_blobs || need_recompress {
                            let mut c = Client::new(
                                creds.clone(),
                                build_platform_to_registry(img.platform),
                            );
                            let p = ensure_local_layer(&local, &mut c, repo, &part_record)?;
                            if need_recompress {
                                let (re_path, re_digest, re_size) =
                                    recompress_layer_blob(&p, img.compression, &local)?;
                                part_record.layer_digest = re_digest;
                                part_record.layer_size = re_size;
                                part_record.layer_media_type = want_media_type.to_owned();
                                added_local_paths.push(re_path.clone());
                                (BlobSource::File(re_path), None)
                            } else {
                                added_local_paths.push(p.clone());
                                (BlobSource::File(p), Some(repo.repository.clone()))
                            }
                        } else {
                            // Never download a remotely stored layer when only naming/mounting it.
                            (
                                BlobSource::File(local.blob_path(&part_record.layer_digest)?),
                                Some(repo.repository.clone()),
                            )
                        }
                    }
                };
                added_parts.push(AddedPartInput {
                    part_name: part_name.clone(),
                    replaces,
                    record: part_record,
                    blob,
                    mount_from,
                });
            }

            let assembled = assemble_platform_image(
                img,
                base_config.as_ref(),
                &base_manifest,
                base_layers,
                added_parts,
            )?;
            local_blobs_by_plat.insert(img.platform, (base_local_paths, added_local_paths));
            assembled_platforms.push(assembled);
        }

        let mut all_tags = target_tags;
        for t in &req.tags {
            if !all_tags.contains(t) {
                all_tags.push(t.clone());
            }
        }

        prepared_images.push(PreparedImage {
            name: img_name,
            plat_images,
            assembled_platforms,
            local_blobs_by_plat,
            all_tags,
        });
    }

    // Run every image's `check` across ALL platforms BEFORE any part record or
    // image is pushed, loaded, or written ([spec:ars:req:build.image.check]).
    if needs_check_runner {
        let check_store_key = store_repo
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "local".to_owned());
        let owned_check: Option<ChosenRunner>;
        let check_runner: &dyn StepRunner = match runner {
            Some(r) => r,
            None => {
                owned_check = Some(choose_default_runner(
                    config,
                    req.in_place,
                    &check_names,
                    &check_store_key,
                    local.root(),
                )?);
                owned_check.as_ref().unwrap().as_dyn()
            }
        };
        for prep in &mut prepared_images {
            for (img, assembled) in prep
                .plat_images
                .iter()
                .zip(prep.assembled_platforms.iter_mut())
            {
                let (base_paths, added_paths) = &prep.local_blobs_by_plat[&img.platform];
                let mut all_blobs = base_paths.clone();
                all_blobs.extend(added_paths.iter().cloned());
                run_image_check(img, assembled, all_blobs, check_runner)?;
            }
        }
    }

    // All checks passed: publish part records to remote store (only with --push).
    if req.push
        && let Some(repo) = &store_repo
    {
        let mut client = Client::new(creds.clone(), build_platform_to_registry(host_plat));
        for (rec, source) in records.values() {
            if matches!(source, ReuseSource::Local) {
                let blob_path = local.blob_path(&rec.layer_digest)?;
                push_remote_record(&mut client, repo, rec, BlobSource::File(blob_path))?;
            }
        }
    }

    let mut pushed = Vec::new();
    let mut loaded = Vec::new();
    let mut image_digests = IndexMap::new();

    for prep in prepared_images {
        let img_name = prep.name;
        let assembled_platforms = prep.assembled_platforms;
        let local_blobs_by_plat = prep.local_blobs_by_plat;
        let all_tags = prep.all_tags;

        let index = if assembled_platforms.len() > 1 {
            Some(build_image_index(&assembled_platforms)?)
        } else {
            None
        };
        if let Some(digest) = index.as_ref().map(|idx| idx.digest.clone()).or_else(|| {
            assembled_platforms
                .first()
                .map(|p| p.manifest_digest.clone())
        }) {
            image_digests.insert(img_name.clone(), digest);
        }

        if let Some(oci_path) = &req.oci_out {
            let ref_name = req
                .tags
                .first()
                .or_else(|| all_tags.first())
                .cloned()
                .unwrap_or_else(|| format!("local/{img_name}:latest"));
            write_oci_tar(
                oci_path,
                Some(&ref_name),
                &assembled_platforms,
                index.as_ref(),
            )?;
        }

        if let Some(files_dir) = &req.files_out {
            let chosen_plat = if local_blobs_by_plat.contains_key(&host_plat) {
                host_plat
            } else {
                assembled_platforms[0].platform
            };
            let (_, added_paths) = &local_blobs_by_plat[&chosen_plat];
            write_files_dir(files_dir, added_paths)?;
        }

        if req.load {
            let cfg = config.context("--load requires an arsonist config file")?;
            let host_assembled = assembled_platforms
                .iter()
                .find(|p| p.platform == host_plat)
                .with_context(|| {
                    format!("image `{img_name}` has no build for host platform {host_plat}")
                })?;
            let (base_paths, added_paths) = &local_blobs_by_plat[&host_plat];
            let mut all_blobs = base_paths.clone();
            all_blobs.extend(added_paths.iter().cloned());
            let ver =
                load_local_image(cfg, &img_name, host_assembled, &all_blobs, &req.recipe_path)?;
            loaded.push(ver);
        }

        if req.push {
            ensure!(
                !all_tags.is_empty(),
                "image `{img_name}` has no `name` and no `--tag` was given for --push"
            );
            let refs: Vec<Reference> = all_tags
                .iter()
                .map(|t| Reference::parse(t))
                .collect::<Result<Vec<_>>>()?;
            let push_plats: Vec<PlatformImage> = assembled_platforms
                .iter()
                .map(AssembledPlatformImage::to_push_image)
                .collect();
            let mut client = Client::new(creds.clone(), build_platform_to_registry(host_plat));
            let rep = push_image(&mut client, &push_plats, index.as_ref(), &refs)?;
            pushed.push(rep);
        }
    }

    Ok(BuildOutcome {
        plan_lines,
        lock_changes: sync.changes,
        pushed,
        loaded,
        steps: recorded_steps.into_inner().unwrap_or_default(),
        image_digests,
        lock_styx: Some(sync.lock.render()),
    })
}

fn collect_needed_parts(
    recipe: &Recipe,
    image: &ResolvedImage,
    ctx: &BuildContext,
    overrides: &BTreeMap<String, String>,
    out: &mut HashMap<(String, BuildPlatform), ResolvedPart>,
) -> Result<()> {
    let mut stack: Vec<String> = image.add.clone();
    if let ResolvedImageBase::Part(p) = &image.base {
        stack.push(p.clone());
    }
    while let Some(name) = stack.pop() {
        let key = (name.clone(), image.platform);
        if out.contains_key(&key) {
            continue;
        }
        let rp = recipe.resolve_part(&name, ctx, overrides).map_err(|d| {
            anyhow::anyhow!(
                "{}",
                d.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        })?;
        for dep in part_dependencies(&rp) {
            stack.push(dep);
        }
        out.insert(key, rp);
    }
    Ok(())
}

fn resolve_locked_image_ref(raw: &str, lock: &LockFile) -> Result<Reference> {
    let parsed = Reference::parse(raw)?;
    if parsed.digest.is_some() {
        return Ok(parsed);
    }
    let locked = lock
        .images
        .get(raw)
        .with_context(|| format!("image {raw:?} is missing from lock file"))?;
    Ok(Reference {
        registry: parsed.registry,
        repository: parsed.repository,
        tag: None,
        digest: Some(locked.digest.clone()),
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_system_chain(
    part_name: &str,
    platform: BuildPlatform,
    needed_parts: &HashMap<(String, BuildPlatform), ResolvedPart>,
    records: &HashMap<(String, BuildPlatform), (PartRecord, ReuseSource)>,
    lock: &LockFile,
    local: &LocalStore,
    store_repo: Option<&Reference>,
    creds: &Credentials,
    need_local_blobs: bool,
) -> Result<PulledBase> {
    let mut chain = Vec::new();
    let mut current = part_name.to_owned();
    let base_img_ref = loop {
        let rp = needed_parts
            .get(&(current.clone(), platform))
            .with_context(|| format!("unknown base part `{current}` ({platform})"))?;
        chain.push(current.clone());
        match &rp.kind {
            ResolvedPartKind::System { step, .. } => match &step.on {
                ResolvedOn::Part(next) => current = next.clone(),
                ResolvedOn::Image(img) => break img.clone(),
            },
            _ => bail!("base part `{current}` is not a `@system` part"),
        }
    };
    chain.reverse();

    let mut base = pull_base_image(
        &base_img_ref,
        platform,
        lock,
        local,
        creds,
        need_local_blobs,
    )?;
    let mut combined: BTreeMap<String, super::layer::PathEntry> = base
        .manifest
        .entries
        .into_iter()
        .map(|e| (e.path.clone(), e))
        .collect();

    for sys_name in chain {
        let (rec, source) = records
            .get(&(sys_name.clone(), platform))
            .with_context(|| {
                format!("missing record for `@system` part `{sys_name}` ({platform})")
            })?;
        for entry in &rec.manifest.entries {
            combined.insert(entry.path.clone(), entry.clone());
        }
        let blob_path = match source {
            ReuseSource::Local => local.blob_path(&rec.layer_digest)?,
            ReuseSource::Store => {
                if need_local_blobs {
                    let repo = store_repo.context("remote reused part without store repository")?;
                    let mut c = Client::new(creds.clone(), build_platform_to_registry(platform));
                    ensure_local_layer(local, &mut c, repo, rec)?
                } else {
                    local.blob_path(&rec.layer_digest)?
                }
            }
        };
        if need_local_blobs {
            base.local_paths.push(blob_path.clone());
        }
        base.layers.push(ImageLayerInput {
            digest: rec.layer_digest.clone(),
            diff_id: rec.diff_id.clone(),
            size: rec.layer_size,
            media_type: rec.layer_media_type.clone(),
            blob: BlobSource::File(blob_path),
            mount_from: store_repo.map(|r| r.repository.clone()),
            added_part: None,
        });
    }
    base.manifest = PathManifest {
        entries: combined.into_values().collect(),
    };
    Ok(base)
}

#[allow(clippy::too_many_arguments)]
fn run_part_step(
    rp: &ResolvedPart,
    step: &super::args::ResolvedStep,
    kind: StepKind,
    cmd: &ResolvedCommand,
    system_files: Option<super::layer::Tree>,
    secrets: Vec<super::step::StepSecret>,
    needed_parts: &HashMap<(String, BuildPlatform), ResolvedPart>,
    records: &HashMap<(String, BuildPlatform), (PartRecord, ReuseSource)>,
    lock: &LockFile,
    local: &LocalStore,
    store_repo: Option<&Reference>,
    creds: &Credentials,
    host_plat: BuildPlatform,
    runner: &dyn StepRunner,
) -> Result<super::layer::Tree> {
    let base = match &step.on {
        ResolvedOn::Image(img_ref) => {
            pull_base_image(img_ref, rp.platform, lock, local, creds, true)?
        }
        ResolvedOn::Part(part_name) => resolve_system_chain(
            part_name,
            rp.platform,
            needed_parts,
            records,
            lock,
            local,
            store_repo,
            creds,
            true,
        )?,
    };
    let base_env: Vec<(String, String)> = base
        .config
        .as_ref()
        .and_then(|c| c.config.env.as_deref())
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let mut with_parts = Vec::with_capacity(step.with.len());
    for wname in &step.with {
        let (rec, source) = records
            .get(&(wname.clone(), rp.platform))
            .with_context(|| {
                format!("missing record for `with` part `{wname}` ({})", rp.platform)
            })?;
        let blob_path = match source {
            ReuseSource::Local => local.blob_path(&rec.layer_digest)?,
            ReuseSource::Store => {
                let repo = store_repo.context("remote reused part without store repository")?;
                let mut c = Client::new(creds.clone(), build_platform_to_registry(rp.platform));
                ensure_local_layer(local, &mut c, repo, rec)?
            }
        };
        let replaces = needed_parts
            .get(&(wname.clone(), rp.platform))
            .map(|p| match &p.kind {
                ResolvedPartKind::Files { replaces, .. }
                | ResolvedPartKind::Fetch { replaces, .. }
                | ResolvedPartKind::Run { replaces, .. } => replaces.clone(),
                ResolvedPartKind::System { .. } => Vec::new(),
            })
            .unwrap_or_default();
        with_parts.push(WithPart {
            name: wname.clone(),
            replaces,
            manifest: rec.manifest.clone(),
            layer_blob: blob_path,
        });
    }
    let source = step
        .source
        .as_ref()
        .map(|s| collect_step_source(&rp.root, s))
        .transpose()?;
    let spec = build_step_spec(
        rp,
        step,
        kind,
        cmd,
        host_plat,
        &base_env,
        None,
        base.local_paths,
        with_parts,
        system_files,
        source,
        secrets,
        false,
    )?;
    execute_step(&spec, &base.manifest, runner)
}

#[derive(Default)]
struct PulledBase {
    config: Option<OciImageConfig>,
    manifest: PathManifest,
    layers: Vec<ImageLayerInput>,
    local_paths: Vec<PathBuf>,
}

fn pull_base_image(
    base_ref: &str,
    platform: BuildPlatform,
    lock: &LockFile,
    local: &LocalStore,
    creds: &Credentials,
    need_local_blobs: bool,
) -> Result<PulledBase> {
    let pinned = resolve_locked_image_ref(base_ref, lock)?;
    let mut client = Client::new(creds.clone(), build_platform_to_registry(platform));
    let resolved = client.resolve(&pinned)?;
    let cfg_bytes = client.raw_image_config(&pinned, &resolved.manifest)?;
    let base_cfg: OciImageConfig = serde_json::from_slice(&cfg_bytes)
        .with_context(|| format!("parsing base image config for {base_ref}"))?;

    let mut base_layers = Vec::with_capacity(resolved.manifest.layers.len());
    let mut local_paths = Vec::new();
    let mut combined_entries = BTreeMap::new();

    for (idx, desc) in resolved.manifest.layers.iter().enumerate() {
        let diff_id = base_cfg
            .rootfs
            .diff_ids
            .get(idx)
            .cloned()
            .unwrap_or_else(|| desc.digest.clone());
        // Download base layers locally so we can inspect paths for conflict
        // checking and bundle them into --oci / --load outputs.
        let path = if local.has_verified_blob(&desc.digest, desc.size)? {
            local.blob_path(&desc.digest)?
        } else {
            let p = local.blob_path(&desc.digest)?;
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = temp_sibling(&p, "base.dl");
            if let Err(e) = client.blob_to_file(&pinned, desc, &tmp) {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
            fs::rename(&tmp, &p)?;
            p
        };

        let reader = layers::open_layer(&path)?;
        let layer_manifest = PathManifest::from_tar(reader)?;
        for entry in layer_manifest.entries {
            combined_entries.insert(entry.path.clone(), entry);
        }

        let media_type = detect_blob_media_type(&path)?;
        if need_local_blobs {
            local_paths.push(path.clone());
        }
        base_layers.push(ImageLayerInput {
            digest: desc.digest.clone(),
            diff_id,
            size: desc.size,
            media_type,
            blob: BlobSource::File(path),
            mount_from: Some(pinned.repository.clone()),
            added_part: None,
        });
    }

    let base_manifest = PathManifest {
        entries: combined_entries.into_values().collect(),
    };
    Ok(PulledBase {
        config: Some(base_cfg),
        manifest: base_manifest,
        layers: base_layers,
        local_paths,
    })
}

fn recompress_layer_blob(
    src_path: &Path,
    compression: Compression,
    local: &LocalStore,
) -> Result<(PathBuf, String, u64)> {
    let mut raw_tar = Vec::new();
    layers::open_layer(src_path)?.read_to_end(&mut raw_tar)?;
    let mut out = Vec::new();
    match compression {
        Compression::Gzip => {
            let mut gz = flate2::GzBuilder::new()
                .mtime(0)
                .write(&mut out, flate2::Compression::default());
            gz.write_all(&raw_tar)?;
            gz.finish()?;
        }
        Compression::Zstd => {
            ruzstd::encoding::compress(
                &raw_tar[..],
                &mut out,
                ruzstd::encoding::CompressionLevel::Fastest,
            );
        }
    }
    let digest = format!("sha256:{}", sha256_hex(&out));
    let size = out.len() as u64;
    let path = local.put_blob(&digest, &out)?;
    Ok((path, digest, size))
}

fn detect_blob_media_type(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        Ok(OCI_LAYER_ZSTD_MEDIA_TYPE.to_owned())
    } else {
        Ok(OCI_LAYER_GZIP_MEDIA_TYPE.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use anyhow::ensure;

    use super::*;
    use crate::build::key::{KEY_FORMAT_VERSION, KeyInputs};
    use crate::build::layer::{Tree, TreeEntry, write_layer_gzip, write_layer_zstd};
    use crate::build::parse_recipe_str;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "arsonist-image-test-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn dummy_inputs() -> KeyInputs {
        KeyInputs {
            format_version: KEY_FORMAT_VERSION,
            kind: "files".into(),
            execution_platform: None,
            fields: BTreeMap::new(),
            args: BTreeMap::new(),
            images: BTreeMap::new(),
            parts: BTreeMap::new(),
            fetch: None,
            root_files: BTreeMap::new(),
            rebuild_at: None,
        }
    }

    fn make_added(
        name: &str,
        path: &str,
        content: &[u8],
        compression: Compression,
    ) -> AddedPartInput {
        let mut tree = Tree::new();
        tree.insert(path, TreeEntry::file(content.to_vec(), 0o755, 0, 0))
            .unwrap();
        let mut bytes = Vec::new();
        let written = write_layer_compressed(&tree, compression, &mut bytes).unwrap();
        let inputs = dummy_inputs();
        let key = inputs.key().unwrap();
        let record = PartRecord::from_written(
            name,
            BuildPlatform::LinuxAmd64,
            key,
            inputs,
            written,
            compression,
        );
        AddedPartInput {
            part_name: name.to_owned(),
            replaces: Vec::new(),
            record,
            blob: BlobSource::Bytes(bytes),
            mount_from: None,
        }
    }

    // [spec:ars:req:build.image.config/test]
    #[test]
    fn image_config_merges_replaces_and_refuses_onbuild() -> Result<()> {
        struct Facts {
            env_merged_with_base_placeholder: bool,
            labels_expose_volumes_added: bool,
            entrypoint_cleared_base_cmd: bool,
            user_workdir_stop_healthcheck_replaced: bool,
            onbuild_base_refused_naming_trigger: bool,
            base_none_starts_empty: bool,
        }

        fn produce() -> Facts {
            let td = TestDir::new("config");
            let recipe = parse_recipe_str(
                &td.path().join("build.styx"),
                r#"
parts {
  a @files{ files { "/app/run" @text{ content "hi" } } }
}
images {
  app {
    platforms (linux/amd64)
    base @image"ubuntu:24.04"
    add (a)
    env {
      PATH "/opt/bin:{PATH}"
      EXTRA "yes"
    }
    labels {
      "org.new" "2"
    }
    expose ("8080")
    volumes ("/data")
    user "1000:1000"
    workdir "/app"
    entrypoint ("/app/run")
    stop_signal "SIGINT"
    healthcheck {
      run "true"
      interval "15s"
      retries 3
    }
  }
  scratch {
    platforms (linux/amd64)
    base @none
    add (a)
  }
}
"#,
            )
            .unwrap()
            .recipe;

            let ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
            let img = recipe.resolve_image("app", &ctx, &BTreeMap::new()).unwrap();
            let scratch = recipe
                .resolve_image("scratch", &ctx, &BTreeMap::new())
                .unwrap();

            let base_cfg = OciImageConfig {
                architecture: "amd64".into(),
                os: "linux".into(),
                created: None,
                config: OciContainerConfig {
                    env: Some(vec!["PATH=/usr/bin".into(), "BASE=1".into()]),
                    labels: Some(BTreeMap::from([("org.base".into(), "1".into())])),
                    exposed_ports: Some(BTreeMap::from([("80/tcp".into(), serde_json::json!({}))])),
                    volumes: Some(BTreeMap::from([("/var/log".into(), serde_json::json!({}))])),
                    user: Some("0".into()),
                    working_dir: Some("/".into()),
                    cmd: Some(vec!["/bin/sh".into()]),
                    stop_signal: Some("SIGTERM".into()),
                    ..Default::default()
                },
                rootfs: OciRootfs::default(),
                history: Vec::new(),
            };

            let merged =
                merge_image_config(Some(&base_cfg), &img, vec!["sha256:aaa".into()]).unwrap();
            let env = merged.config.env.unwrap_or_default();
            let env_merged_with_base_placeholder = env
                .contains(&"PATH=/opt/bin:/usr/bin".to_owned())
                && env.contains(&"BASE=1".to_owned())
                && env.contains(&"EXTRA=yes".to_owned());
            let labels = merged.config.labels.unwrap_or_default();
            let ports = merged.config.exposed_ports.unwrap_or_default();
            let vols = merged.config.volumes.unwrap_or_default();
            let labels_expose_volumes_added = labels.get("org.base").map(String::as_str)
                == Some("1")
                && labels.get("org.new").map(String::as_str) == Some("2")
                && ports.contains_key("80/tcp")
                && ports.contains_key("8080/tcp")
                && vols.contains_key("/var/log")
                && vols.contains_key("/data");
            let entrypoint_cleared_base_cmd = merged.config.entrypoint
                == Some(vec!["/app/run".to_owned()])
                && merged.config.cmd.is_none();
            let user_workdir_stop_healthcheck_replaced =
                merged.config.user.as_deref() == Some("1000:1000")
                    && merged.config.working_dir.as_deref() == Some("/app")
                    && merged.config.stop_signal.as_deref() == Some("SIGINT")
                    && merged.config.healthcheck.as_ref().is_some_and(|h| {
                        h.interval == Some(15_000_000_000) && h.retries == Some(3)
                    });

            let mut onbuild_base = base_cfg.clone();
            onbuild_base.config.on_build = Some(vec!["RUN echo surprise".into()]);
            let err = merge_image_config(Some(&onbuild_base), &img, vec![]).unwrap_err();
            let onbuild_base_refused_naming_trigger = err.to_string().contains("ONBUILD")
                && err.to_string().contains("RUN echo surprise");

            let empty_merged =
                merge_image_config(None, &scratch, vec!["sha256:aaa".into()]).unwrap();
            let base_none_starts_empty = empty_merged.config.env.is_none()
                && empty_merged.config.labels.is_none()
                && empty_merged.config.cmd.is_none();

            Facts {
                env_merged_with_base_placeholder,
                labels_expose_volumes_added,
                entrypoint_cleared_base_cmd,
                user_workdir_stop_healthcheck_replaced,
                onbuild_base_refused_naming_trigger,
                base_none_starts_empty,
            }
        }

        fn check(
            Facts {
                env_merged_with_base_placeholder,
                labels_expose_volumes_added,
                entrypoint_cleared_base_cmd,
                user_workdir_stop_healthcheck_replaced,
                onbuild_base_refused_naming_trigger,
                base_none_starts_empty,
            }: Facts,
        ) -> Result<()> {
            ensure!(env_merged_with_base_placeholder);
            ensure!(labels_expose_volumes_added);
            ensure!(entrypoint_cleared_base_cmd);
            ensure!(user_workdir_stop_healthcheck_replaced);
            ensure!(onbuild_base_refused_naming_trigger);
            ensure!(base_none_starts_empty);
            Ok(())
        }

        check(produce())
    }

    // [spec:ars:req:build.image.order/test]
    #[test]
    fn image_orders_layers_annotates_added_and_enforces_125_limit() -> Result<()> {
        struct Facts {
            order_is_base_then_add: bool,
            added_descriptors_have_part_and_order_any: bool,
            base_descriptor_has_no_order_annotation: bool,
            exceeding_125_layers_refused: bool,
        }

        fn produce() -> Facts {
            let td = TestDir::new("order");
            let recipe = parse_recipe_str(
                &td.path().join("build.styx"),
                r#"
parts {
  p1 @files{ files { "/opt/one" @text{ content "1" } } }
  p2 @files{ files { "/opt/two" @text{ content "2" } } }
}
images {
  app {
    platforms (linux/amd64)
    base @none
    add (p1 p2)
  }
}
"#,
            )
            .unwrap()
            .recipe;
            let ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
            let img = recipe.resolve_image("app", &ctx, &BTreeMap::new()).unwrap();

            let base_layer = ImageLayerInput {
                digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .into(),
                diff_id: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .into(),
                size: 10,
                media_type: OCI_LAYER_GZIP_MEDIA_TYPE.into(),
                blob: BlobSource::Bytes(vec![0; 10]),
                mount_from: None,
                added_part: None,
            };
            let p1 = make_added("p1", "/opt/one", b"1", Compression::Gzip);
            let p2 = make_added("p2", "/opt/two", b"2", Compression::Gzip);
            let d1 = p1.record.layer_digest.clone();
            let d2 = p2.record.layer_digest.clone();

            let assembled = assemble_platform_image(
                &img,
                None,
                &PathManifest::default(),
                vec![base_layer.clone()],
                vec![p1, p2],
            )
            .unwrap();
            let manifest: OciImageManifest =
                serde_json::from_slice(&assembled.manifest_bytes).unwrap();

            let order_is_base_then_add = manifest.layers.len() == 3
                && manifest.layers[0].digest == base_layer.digest
                && manifest.layers[1].digest == d1
                && manifest.layers[2].digest == d2;
            let base_descriptor_has_no_order_annotation = manifest.layers[0].annotations.is_empty();
            let added_descriptors_have_part_and_order_any = manifest.layers[1]
                .annotations
                .get(ANNOTATION_PART)
                .map(String::as_str)
                == Some("p1")
                && manifest.layers[1]
                    .annotations
                    .get(ANNOTATION_ORDER)
                    .map(String::as_str)
                    == Some(ORDER_ANY)
                && manifest.layers[2]
                    .annotations
                    .get(ANNOTATION_PART)
                    .map(String::as_str)
                    == Some("p2")
                && manifest.layers[2]
                    .annotations
                    .get(ANNOTATION_ORDER)
                    .map(String::as_str)
                    == Some(ORDER_ANY);

            // 126 layers must be refused.
            let too_many_bases = vec![base_layer; 125];
            let extra = make_added("p1", "/opt/one", b"1", Compression::Gzip);
            let err = assemble_platform_image(
                &img,
                None,
                &PathManifest::default(),
                too_many_bases,
                vec![extra],
            )
            .unwrap_err();
            let exceeding_125_layers_refused = err.to_string().contains("125");

            Facts {
                order_is_base_then_add,
                added_descriptors_have_part_and_order_any,
                base_descriptor_has_no_order_annotation,
                exceeding_125_layers_refused,
            }
        }

        fn check(
            Facts {
                order_is_base_then_add,
                added_descriptors_have_part_and_order_any,
                base_descriptor_has_no_order_annotation,
                exceeding_125_layers_refused,
            }: Facts,
        ) -> Result<()> {
            ensure!(order_is_base_then_add);
            ensure!(added_descriptors_have_part_and_order_any);
            ensure!(base_descriptor_has_no_order_annotation);
            ensure!(exceeding_125_layers_refused);
            Ok(())
        }

        check(produce())
    }

    // [spec:ars:req:build.image.docker/test]
    #[test]
    fn oci_images_support_gzip_zstd_whiteouts_and_index() -> Result<()> {
        struct Facts {
            zstd_layer_roundtrips_and_marks_media_type: bool,
            gzip_layer_marks_media_type: bool,
            whiteout_encoded_as_oci: bool,
            single_platform_is_manifest_and_multi_is_index: bool,
        }

        fn produce() -> Facts {
            let td = TestDir::new("docker");
            let mut tree = Tree::new();
            tree.insert(
                "/etc/hello",
                TreeEntry::file(b"zstd-body".to_vec(), 0o644, 0, 0),
            )
            .unwrap();
            tree.insert("/etc/gone", TreeEntry::whiteout()).unwrap();

            let mut zstd_bytes = Vec::new();
            let z_written = write_layer_zstd(&tree, &mut zstd_bytes).unwrap();
            let z_path = td.path().join("layer.zst");
            fs::write(&z_path, &zstd_bytes).unwrap();
            let mut tar_entries = Vec::new();
            let mut ar = tar::Archive::new(layers::open_layer(&z_path).unwrap());
            for e in ar.entries().unwrap() {
                let e = e.unwrap();
                tar_entries.push(e.path().unwrap().to_string_lossy().into_owned());
            }
            let zstd_layer_roundtrips_and_marks_media_type = zstd_bytes
                .starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
                && tar_entries.contains(&"etc/hello".to_owned());
            let whiteout_encoded_as_oci = tar_entries.contains(&"etc/.wh.gone".to_owned());

            let mut gz_bytes = Vec::new();
            let _ = write_layer_gzip(&tree, &mut gz_bytes).unwrap();
            let gzip_layer_marks_media_type = gz_bytes.starts_with(&[0x1f, 0x8b]);

            let recipe = parse_recipe_str(
                &td.path().join("build.styx"),
                r#"
parts { p @files{ files { "/opt/f" @text{ content "x" } } } }
images {
  app {
    platforms (linux/amd64 linux/arm64)
    base @none
    add (p)
    compression zstd
  }
}
"#,
            )
            .unwrap()
            .recipe;

            let amd_img = recipe
                .resolve_image(
                    "app",
                    &BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64"),
                    &BTreeMap::new(),
                )
                .unwrap();
            let arm_img = recipe
                .resolve_image(
                    "app",
                    &BuildContext::with_builder(BuildPlatform::LinuxArm64, "linux", "arm64"),
                    &BTreeMap::new(),
                )
                .unwrap();
            let a_amd = assemble_platform_image(
                &amd_img,
                None,
                &PathManifest::default(),
                Vec::new(),
                vec![make_added("p", "/opt/f", b"x", Compression::Zstd)],
            )
            .unwrap();
            let a_arm = assemble_platform_image(
                &arm_img,
                None,
                &PathManifest::default(),
                Vec::new(),
                vec![make_added("p", "/opt/f", b"x", Compression::Zstd)],
            )
            .unwrap();
            let m_amd: OciImageManifest = serde_json::from_slice(&a_amd.manifest_bytes).unwrap();
            let idx = build_image_index(&[a_amd.clone(), a_arm.clone()]).unwrap();
            let parsed_idx: OciImageIndex = serde_json::from_slice(&idx.bytes).unwrap();

            let single_platform_is_manifest_and_multi_is_index = m_amd.media_type
                == OCI_MANIFEST_MEDIA_TYPE
                && m_amd.layers[0].media_type == OCI_LAYER_ZSTD_MEDIA_TYPE
                && parsed_idx.media_type == OCI_INDEX_MEDIA_TYPE
                && parsed_idx.manifests.len() == 2
                && parsed_idx.manifests[0]
                    .platform
                    .as_ref()
                    .is_some_and(|p| p.architecture == "amd64")
                && parsed_idx.manifests[1]
                    .platform
                    .as_ref()
                    .is_some_and(|p| p.architecture == "arm64")
                && !z_written.diff_id.is_empty();

            Facts {
                zstd_layer_roundtrips_and_marks_media_type,
                gzip_layer_marks_media_type,
                whiteout_encoded_as_oci,
                single_platform_is_manifest_and_multi_is_index,
            }
        }

        fn check(
            Facts {
                zstd_layer_roundtrips_and_marks_media_type,
                gzip_layer_marks_media_type,
                whiteout_encoded_as_oci,
                single_platform_is_manifest_and_multi_is_index,
            }: Facts,
        ) -> Result<()> {
            ensure!(zstd_layer_roundtrips_and_marks_media_type);
            ensure!(gzip_layer_marks_media_type);
            ensure!(whiteout_encoded_as_oci);
            ensure!(single_platform_is_manifest_and_multi_is_index);
            Ok(())
        }

        check(produce())
    }

    // [spec:ars:req:build.write/test]
    #[test]
    fn oci_tar_and_files_dir_write_atomically() -> Result<()> {
        struct Facts {
            oci_tar_has_layout_index_and_blobs: bool,
            files_dir_has_added_parts_only: bool,
            failed_write_leaves_no_partial_file: bool,
        }

        fn produce() -> Facts {
            let td = TestDir::new("write");
            let recipe = parse_recipe_str(
                &td.path().join("build.styx"),
                r#"
parts {
  p @files{ files { "/opt/bin/hello" @text{ content "hello-world", mode "0755" } } }
}
images {
  app {
    platforms (linux/amd64)
    base @none
    add (p)
  }
}
"#,
            )
            .unwrap()
            .recipe;
            let ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
            let img = recipe.resolve_image("app", &ctx, &BTreeMap::new()).unwrap();
            let added = make_added("p", "/opt/bin/hello", b"hello-world", Compression::Gzip);
            let layer_bytes = match &added.blob {
                BlobSource::Bytes(b) => b.clone(),
                BlobSource::File(p) => fs::read(p).unwrap(),
            };
            let layer_file = td.path().join("p.tar.gz");
            fs::write(&layer_file, &layer_bytes).unwrap();

            let assembled = assemble_platform_image(
                &img,
                None,
                &PathManifest::default(),
                Vec::new(),
                vec![added],
            )
            .unwrap();

            let oci_path = td.path().join("out.tar");
            write_oci_tar(&oci_path, Some("local/app:latest"), &[assembled], None).unwrap();
            let mut ar = tar::Archive::new(File::open(&oci_path).unwrap());
            let names: Vec<String> = ar
                .entries()
                .unwrap()
                .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
                .collect();
            let oci_tar_has_layout_index_and_blobs = names.contains(&"oci-layout".to_owned())
                && names.contains(&"index.json".to_owned())
                && names
                    .iter()
                    .filter(|n| n.starts_with("blobs/sha256/"))
                    .count()
                    == 3;

            let files_dir = td.path().join("exported");
            write_files_dir(&files_dir, &[layer_file]).unwrap();
            let files_dir_has_added_parts_only =
                fs::read(files_dir.join("opt/bin/hello")).unwrap() == b"hello-world";

            // Failing --oci write (missing blob file) leaves no partial file behind.
            let bad_path = td.path().join("should-not-exist.tar");
            let bad_added = AddedPartInput {
                part_name: "bad".into(),
                replaces: Vec::new(),
                record: make_added("bad", "/x", b"x", Compression::Gzip).record,
                blob: BlobSource::File(td.path().join("missing-blob")),
                mount_from: None,
            };
            let bad_assembled = assemble_platform_image(
                &img,
                None,
                &PathManifest::default(),
                Vec::new(),
                vec![bad_added],
            )
            .unwrap();
            let err = write_oci_tar(&bad_path, None, &[bad_assembled], None);
            let failed_write_leaves_no_partial_file = err.is_err() && !bad_path.exists();

            Facts {
                oci_tar_has_layout_index_and_blobs,
                files_dir_has_added_parts_only,
                failed_write_leaves_no_partial_file,
            }
        }

        fn check(
            Facts {
                oci_tar_has_layout_index_and_blobs,
                files_dir_has_added_parts_only,
                failed_write_leaves_no_partial_file,
            }: Facts,
        ) -> Result<()> {
            ensure!(oci_tar_has_layout_index_and_blobs);
            ensure!(files_dir_has_added_parts_only);
            ensure!(failed_write_leaves_no_partial_file);
            Ok(())
        }

        check(produce())
    }

    // [spec:ars:req:build.load/test]
    #[test]
    fn load_publishes_local_image_generation_with_retention() -> Result<()> {
        struct Facts {
            published_under_local_name: bool,
            current_points_to_newest_generation: bool,
            config_metadata_preserved: bool,
        }

        fn produce() -> Facts {
            let td = TestDir::new("load");
            let state_dir = td.path().join("state");
            let backend_cfg = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                "backend = \"crabapple\"\nplatform = \"linux/arm64\"\n"
            } else {
                ""
            };
            let config = Config::parse(
                &format!(
                    "{backend_cfg}state_dir = '{}'\n[pools.a]\nimage = \"x\"\ncount = 0\nmemory = \"1G\"\n",
                    state_dir.display()
                ),
                Path::new("config.toml"),
                8,
            )
            .unwrap();

            let recipe = parse_recipe_str(
                &td.path().join("build.styx"),
                r#"
parts {
  p @files{ files { "/opt/app" @text{ content "v1" } } }
}
images {
  myapp {
    platforms (linux/amd64 linux/arm64)
    base @none
    add (p)
    env { APP_MODE "prod" }
    workdir "/opt"
  }
}
"#,
            )
            .unwrap()
            .recipe;
            let host_plat = host_build_platform();
            let ctx = BuildContext::for_host(host_plat);
            let img = recipe
                .resolve_image("myapp", &ctx, &BTreeMap::new())
                .unwrap();

            let mut a1 = assemble_platform_image(
                &img,
                None,
                &PathManifest::default(),
                Vec::new(),
                vec![make_added("p", "/opt/app", b"v1", Compression::Gzip)],
            )
            .unwrap();
            a1.platform = host_plat;

            // Publish generation 1 (no layer blobs on non-Linux CI where mkfs.erofs is absent).
            let v1 = load_local_image(&config, "myapp", &a1, &[], &td.path().join("build.styx"))
                .unwrap();

            let mut a2 = assemble_platform_image(
                &img,
                None,
                &PathManifest::default(),
                Vec::new(),
                vec![make_added("p", "/opt/app", b"v2", Compression::Gzip)],
            )
            .unwrap();
            a2.platform = host_plat;
            let v2 = load_local_image(&config, "myapp", &a2, &[], &td.path().join("build.styx"))
                .unwrap();

            let reg_plat = build_platform_to_registry(host_plat);
            let cur = crate::images::current_image(&config, "local/myapp", reg_plat)
                .unwrap()
                .unwrap();

            Facts {
                published_under_local_name: v1.meta.reference.as_deref() == Some("local/myapp")
                    && v2.meta.reference.as_deref() == Some("local/myapp"),
                current_points_to_newest_generation: cur.meta.image == v2.meta.image
                    && v1.meta.image != v2.meta.image,
                config_metadata_preserved: cur.meta.working_dir.as_deref() == Some("/opt")
                    && cur
                        .meta
                        .env
                        .contains(&("APP_MODE".to_owned(), "prod".to_owned())),
            }
        }

        fn check(
            Facts {
                published_under_local_name,
                current_points_to_newest_generation,
                config_metadata_preserved,
            }: Facts,
        ) -> Result<()> {
            ensure!(published_under_local_name);
            ensure!(current_points_to_newest_generation);
            ensure!(config_metadata_preserved);
            Ok(())
        }

        check(produce())
    }

    // [spec:ars:req:build.image.check/test]
    #[test]
    fn image_check_runs_before_outputs_and_aborts_on_failure() -> Result<()> {
        struct Facts {
            check_uses_image_user_env_workdir_and_no_network: bool,
            failed_platform_aborts_all_outputs: bool,
            passing_checks_write_outputs: bool,
        }

        struct CheckMockRunner {
            fail_arm64: bool,
            seen: Mutex<Vec<StepSpec>>,
        }

        impl StepRunner for CheckMockRunner {
            fn runnable_platforms(&self) -> Vec<BuildPlatform> {
                vec![BuildPlatform::LinuxAmd64, BuildPlatform::LinuxArm64]
            }
            fn run_step(&self, spec: &StepSpec) -> Result<super::super::step::StepRunResult> {
                self.seen.lock().unwrap().push(spec.clone());
                let fail = self.fail_arm64 && spec.platform == BuildPlatform::LinuxArm64;
                Ok(super::super::step::StepRunResult {
                    exit_code: if fail { 1 } else { 0 },
                    timed_out: false,
                    output: if fail {
                        "arm64 check failed".into()
                    } else {
                        "ok".into()
                    },
                    capture_tar: Vec::new(),
                })
            }
            fn run_shell(&self, _spec: &StepSpec) -> Result<i32> {
                Ok(0)
            }
        }

        fn produce() -> Facts {
            let td = TestDir::new("image-check");
            let recipe_path = td.path().join("build.styx");
            fs::write(
                &recipe_path,
                r#"
parts {
  p @files{ files { "/app/ok" @text{ content "yes" } } }
}
images {
  app {
    platforms (linux/amd64 linux/arm64)
    base @none
    add (p)
    user "1000:1000"
    workdir "/app"
    env { APP_CHECK "1" }
    check "test -f /app/ok"
  }
}
"#,
            )
            .unwrap();

            let oci_fail = td.path().join("fail.tar");
            let files_fail = td.path().join("fail-files");
            let fail_runner = CheckMockRunner {
                fail_arm64: true,
                seen: Mutex::new(Vec::new()),
            };
            let req_fail = BuildRequest {
                recipe_path: recipe_path.clone(),
                images: vec![],
                platforms: vec![],
                args: BTreeMap::new(),
                secrets: BTreeMap::new(),
                tags: vec![],
                locked: false,
                update: UpdateMode::None,
                rebuilds: vec![],
                plan_only: false,
                jobs: Some(2),
                in_place: false,
                push: false,
                load: false,
                oci_out: Some(oci_fail.clone()),
                files_out: Some(files_fail.clone()),
                local_store_dir: Some(td.path().join("store")),
            };
            let err =
                run_build_with_runner(&req_fail, None, Credentials::default(), Some(&fail_runner));
            let seen = fail_runner.seen.lock().unwrap().clone();
            let check_uses_image_user_env_workdir_and_no_network = !seen.is_empty()
                && seen.iter().all(|s| {
                    s.user == "1000:1000"
                        && s.workdir == "/app"
                        && s.network == crate::sandbox::network::NetworkMode::None
                        && s.env.contains(&("APP_CHECK".to_owned(), "1".to_owned()))
                });
            let failed_platform_aborts_all_outputs =
                err.is_err() && !oci_fail.exists() && !files_fail.exists();

            let oci_ok = td.path().join("ok.tar");
            let files_ok = td.path().join("ok-files");
            let pass_runner = CheckMockRunner {
                fail_arm64: false,
                seen: Mutex::new(Vec::new()),
            };
            let req_ok = BuildRequest {
                oci_out: Some(oci_ok.clone()),
                files_out: Some(files_ok.clone()),
                ..req_fail
            };
            let ok =
                run_build_with_runner(&req_ok, None, Credentials::default(), Some(&pass_runner));
            let passing_checks_write_outputs = ok.is_ok()
                && oci_ok.exists()
                && files_ok.join("app/ok").exists()
                && pass_runner.seen.lock().unwrap().len() == 2;

            Facts {
                check_uses_image_user_env_workdir_and_no_network,
                failed_platform_aborts_all_outputs,
                passing_checks_write_outputs,
            }
        }

        fn check(
            Facts {
                check_uses_image_user_env_workdir_and_no_network,
                failed_platform_aborts_all_outputs,
                passing_checks_write_outputs,
            }: Facts,
        ) -> Result<()> {
            ensure!(check_uses_image_user_env_workdir_and_no_network);
            ensure!(failed_platform_aborts_all_outputs);
            ensure!(passing_checks_write_outputs);
            Ok(())
        }

        check(produce())
    }

    #[test]
    fn extract_layers_streams_and_preserves_mtime_and_mode() -> Result<()> {
        let td = TestDir::new("extract-meta");
        let layer_path = td.path().join("layer.tar");
        {
            let mut f = File::create(&layer_path)?;
            let mut tw = TarWriter::new(&mut f);

            let dir_h = Header {
                path: b"var/lib/apt/lists",
                typeflag: tarball::DIRECTORY,
                mode: 0o755,
                uid: 0,
                gid: 0,
                size: 0,
                mtime: 1_700_000_000,
                ..Header::default()
            };
            tw.append(&dir_h, &mut io::empty())?;

            let body = b"Origin: Debian\n";
            let file_h = Header {
                path: b"var/lib/apt/lists/InRelease",
                typeflag: tarball::REGULAR,
                mode: 0o644,
                uid: 0,
                gid: 0,
                size: body.len() as u64,
                mtime: 1_700_000_123,
                ..Header::default()
            };
            tw.append(&file_h, &mut io::Cursor::new(body))?;

            let link_h = Header {
                path: b"var/lib/apt/lists/latest",
                typeflag: tarball::SYMLINK,
                mode: 0o777,
                uid: 0,
                gid: 0,
                size: 0,
                mtime: 1_700_000_456,
                link: b"InRelease",
                ..Header::default()
            };
            tw.append(&link_h, &mut io::empty())?;
            tw.finish()?;
        }

        let out_dir = td.path().join("extracted");
        write_files_dir(&out_dir, &[layer_path])?;

        let file_mtime = fs::symlink_metadata(out_dir.join("var/lib/apt/lists/InRelease"))?
            .modified()?
            .duration_since(UNIX_EPOCH)?
            .as_secs();
        ensure!(file_mtime == 1_700_000_123, "got file mtime {file_mtime}");

        #[cfg(unix)]
        {
            let dir_mtime = fs::symlink_metadata(out_dir.join("var/lib/apt/lists"))?
                .modified()?
                .duration_since(UNIX_EPOCH)?
                .as_secs();
            ensure!(dir_mtime == 1_700_000_000, "got dir mtime {dir_mtime}");

            let link_mtime = fs::symlink_metadata(out_dir.join("var/lib/apt/lists/latest"))?
                .modified()?
                .duration_since(UNIX_EPOCH)?
                .as_secs();
            ensure!(
                link_mtime == 1_700_000_456,
                "got symlink mtime {link_mtime}"
            );
        }
        Ok(())
    }
}
