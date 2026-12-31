//! Local and OCI registry part record store, reuse resolution, and build
//! planning ([spec:ars:req:build.reuse], [spec:ars:req:build.store],
//! [spec:ars:req:build.explain]).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::args::{ResolvedImage, ResolvedPart, ResolvedPartKind};
use super::key::{
    ChangeReason, KEY_FORMAT_VERSION, KeyContext, KeyInputs, compute_part_key, diff_inputs,
};
use super::layer::{PathManifest, WrittenLayer};
use super::lock::LockFile;
use super::model::{BuildPlatform, Compression, Recipe};
use crate::registry::{BlobSource, Client, Descriptor, PushBlob, Reference, sha256_hex};

/// OCI `artifactType` and config media type for stored part records.
// [spec:ars:req:build.store]
pub const PART_RECORD_MEDIA_TYPE: &str = "application/vnd.necessary.arsonist.part.v1+json";
pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const OCI_LAYER_ZSTD_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+zstd";

const MAX_PART_CONFIG_BYTES: u64 = 16 << 20;

/// Metadata stored for a finished part under its key (locally and as the
/// config blob of `part-<key>` in the OCI `store`).
// [spec:ars:req:build.reuse]
// [spec:ars:req:build.store]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartRecord {
    pub part: String,
    pub platform: String,
    pub key: String,
    pub key_format: u32,
    /// Uncompressed tar SHA-256 (`sha256:...`).
    pub diff_id: String,
    pub uncompressed_size: u64,
    /// Compressed layer blob SHA-256 (`sha256:...`).
    pub layer_digest: String,
    pub layer_size: u64,
    pub layer_media_type: String,
    /// Paths contained in this part's layer for order-independent conflict
    /// checks without downloading the layer blob.
    pub manifest: PathManifest,
    /// Exact inputs that produced `key`, for `explain` diffs.
    pub inputs: KeyInputs,
}

impl PartRecord {
    pub fn from_written(
        part: &str,
        platform: BuildPlatform,
        key: String,
        inputs: KeyInputs,
        written: WrittenLayer,
        compression: Compression,
    ) -> Self {
        let layer_media_type = match compression {
            Compression::Gzip => OCI_LAYER_GZIP_MEDIA_TYPE.to_owned(),
            Compression::Zstd => OCI_LAYER_ZSTD_MEDIA_TYPE.to_owned(),
        };
        Self {
            part: part.to_owned(),
            platform: platform.as_str().to_owned(),
            key,
            key_format: KEY_FORMAT_VERSION,
            diff_id: written.diff_id,
            uncompressed_size: written.uncompressed_size,
            layer_digest: written.digest,
            layer_size: written.size,
            layer_media_type,
            manifest: written.manifest,
            inputs,
        }
    }

    pub fn tag(&self) -> String {
        part_record_tag(&self.key)
    }
}

/// Tag used in the OCI `store` repository for a part record.
// [spec:ars:req:build.store]
pub fn part_record_tag(key: &str) -> String {
    format!("part-{key}")
}

/// Resolve the recipe's remote `store` repository: explicit `recipe.store`, or
/// by default the repository of the first image's first name
/// ([spec:ars:req:build.store]).
// [spec:ars:req:build.store]
pub fn resolve_store_repo(
    recipe: &Recipe,
    resolved_images: &[ResolvedImage],
) -> Result<Option<Reference>> {
    if let Some(raw) = &recipe.store {
        let mut r = Reference::parse(&raw.value)
            .with_context(|| format!("invalid store repository {:?}", raw.value))?;
        r.tag = None;
        r.digest = None;
        return Ok(Some(r));
    }
    let first_tag = resolved_images
        .first()
        .and_then(|img| img.tags.first())
        .cloned();
    if let Some(tag) = first_tag {
        let mut r =
            Reference::parse(&tag).with_context(|| format!("invalid image name {tag:?}"))?;
        r.tag = None;
        r.digest = None;
        return Ok(Some(r));
    }
    Ok(None)
}

/// Default local cache directory for part records and blobs on this machine.
pub fn default_local_store_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("arsonist").join("build");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".cache")
            .join("arsonist")
            .join("build");
    }
    std::env::temp_dir().join("arsonist-build-cache")
}

/// On-disk part record and layer blob store.
///
/// Layout:
/// - `<dir>/records/<key>.json` — [`PartRecord`]
/// - `<dir>/blobs/sha256/<hex>` — compressed layer blob verified by digest
/// - `<dir>/latest/<part>__<os>_<arch>.json` — last known [`KeyInputs`] for `explain`
// [spec:ars:req:build.reuse]
#[derive(Debug, Clone)]
pub struct LocalStore {
    root: PathBuf,
}

impl LocalStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn record_path(&self, key: &str) -> PathBuf {
        self.root.join("records").join(format!("{key}.json"))
    }

    /// Path where a blob with `digest` (`sha256:<hex>`) is cached locally.
    pub fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        let hex = digest
            .strip_prefix("sha256:")
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .with_context(|| format!("unsupported blob digest {digest:?}"))?;
        Ok(self.root.join("blobs").join("sha256").join(hex))
    }

    fn latest_path(&self, part: &str, platform: &str) -> PathBuf {
        let safe_plat = platform.replace('/', "_");
        self.root
            .join("latest")
            .join(format!("{part}__{safe_plat}.json"))
    }

    /// Look up a cached [`PartRecord`] by key, ensuring its local layer blob is
    /// still present and matches `record.layer_digest` and `record.layer_size`.
    // [spec:ars:req:build.reuse]
    pub fn get_record_with_layer(&self, key: &str) -> Result<Option<PartRecord>> {
        let path = self.record_path(key);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let record: PartRecord =
            serde_json::from_slice(&raw).with_context(|| format!("parsing {}", path.display()))?;
        if record.key != key {
            return Ok(None);
        }
        if !self.has_verified_blob(&record.layer_digest, record.layer_size)? {
            return Ok(None);
        }
        Ok(Some(record))
    }

    /// Check whether the local blob exists, has `expected_size`, and hashes to
    /// `digest`.
    pub fn has_verified_blob(&self, digest: &str, expected_size: u64) -> Result<bool> {
        let path = self.blob_path(digest)?;
        let Ok(meta) = fs::metadata(&path) else {
            return Ok(false);
        };
        if meta.len() != expected_size {
            return Ok(false);
        }
        let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        Ok(format!("sha256:{}", sha256_hex(&bytes)) == digest)
    }

    /// Store a blob atomically and verify its digest matches `expected_digest`.
    pub fn put_blob(&self, expected_digest: &str, bytes: &[u8]) -> Result<PathBuf> {
        let actual = format!("sha256:{}", sha256_hex(bytes));
        ensure!(
            actual == expected_digest,
            "blob digest mismatch: got {actual}, expected {expected_digest}"
        );
        let path = self.blob_path(expected_digest)?;
        atomic_write(&path, bytes)?;
        Ok(path)
    }

    /// Persist a finished [`PartRecord`] and its layer blob atomically, and
    /// update the latest-inputs index for `explain`.
    // [spec:ars:req:build.reuse]
    pub fn put_record(&self, record: &PartRecord, layer_bytes: &[u8]) -> Result<()> {
        self.put_blob(&record.layer_digest, layer_bytes)?;
        let json = serde_json::to_vec_pretty(record).context("serializing part record")?;
        atomic_write(&self.record_path(&record.key), &json)?;
        self.remember_inputs(&record.part, &record.platform, &record.inputs)?;
        Ok(())
    }

    /// Remember the latest known [`KeyInputs`] for `(part, platform)` so the
    /// next build can explain what changed.
    // [spec:ars:req:build.explain]
    pub fn remember_inputs(&self, part: &str, platform: &str, inputs: &KeyInputs) -> Result<()> {
        let json = serde_json::to_vec_pretty(inputs).context("serializing key inputs")?;
        atomic_write(&self.latest_path(part, platform), &json)
    }

    /// Read the last known [`KeyInputs`] for `(part, platform)`, if any.
    // [spec:ars:req:build.explain]
    pub fn previous_inputs(&self, part: &str, platform: &str) -> Option<KeyInputs> {
        let path = self.latest_path(part, platform);
        let raw = fs::read(path).ok()?;
        serde_json::from_slice(&raw).ok()
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    static NEXT_TMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let seq = NEXT_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PartRecordManifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: String,
    #[serde(rename = "artifactType")]
    artifact_type: String,
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
}

/// Look up a remote part record `part-<key>` in `store_repo` WITHOUT
/// downloading its layer blob; checks via `HEAD` that the layer blob is still
/// present in `store_repo` ([spec:ars:req:build.reuse],
/// [spec:ars:req:build.store]).
// [spec:ars:req:build.reuse]
// [spec:ars:req:build.store]
pub fn fetch_remote_record(
    client: &mut Client,
    store_repo: &Reference,
    key: &str,
) -> Result<Option<PartRecord>> {
    let tag = part_record_tag(key);
    let Some((manifest_bytes, _)) =
        client.get_manifest_optional(store_repo, &tag, OCI_MANIFEST_MEDIA_TYPE)?
    else {
        return Ok(None);
    };
    let manifest: PartRecordManifest = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("parsing part record manifest {tag} in {store_repo}"))?;
    if manifest.artifact_type != PART_RECORD_MEDIA_TYPE || manifest.layers.len() != 1 {
        return Ok(None);
    }
    let config_bytes =
        client.get_blob_bytes(store_repo, &manifest.config.digest, MAX_PART_CONFIG_BYTES)?;
    let record: PartRecord = serde_json::from_slice(&config_bytes)
        .with_context(|| format!("parsing part record config for {tag}"))?;
    if record.key != key {
        return Ok(None);
    }
    let layer_desc = &manifest.layers[0];
    if layer_desc.digest != record.layer_digest || layer_desc.size != record.layer_size {
        bail!(
            "store record {tag} layer descriptor ({}, {}) disagrees with record ({}, {})",
            layer_desc.digest,
            layer_desc.size,
            record.layer_digest,
            record.layer_size
        );
    }
    // Check that the layer blob still exists in the store without downloading it.
    if !client.blob_exists(store_repo, &record.layer_digest)? {
        return Ok(None);
    }
    Ok(Some(record))
}

/// Upload a part's layer blob, config blob, and `part-<key>` OCI manifest into
/// `store_repo`, strictly uploading the layer BEFORE the manifest
/// ([spec:ars:req:build.store]).
///
/// Callers MUST invoke this only when `--push` is active.
// [spec:ars:req:build.store]
pub fn push_remote_record(
    client: &mut Client,
    store_repo: &Reference,
    record: &PartRecord,
    layer_source: BlobSource,
) -> Result<()> {
    // 1. Upload the layer blob first.
    client.ensure_blob(
        store_repo,
        &PushBlob {
            digest: record.layer_digest.clone(),
            size: record.layer_size,
            source: layer_source,
            mount_from: None,
        },
    )?;

    // 2. Upload the record JSON as the manifest config blob.
    let config_bytes = serde_json::to_vec(record).context("serializing part record config")?;
    let config_digest = format!("sha256:{}", sha256_hex(&config_bytes));
    let config_size = config_bytes.len() as u64;
    client.ensure_blob(
        store_repo,
        &PushBlob {
            digest: config_digest.clone(),
            size: config_size,
            source: BlobSource::Bytes(config_bytes),
            mount_from: None,
        },
    )?;

    // 3. Publish the OCI manifest under tag `part-<key>` last.
    let manifest = PartRecordManifest {
        schema_version: 2,
        media_type: OCI_MANIFEST_MEDIA_TYPE.to_owned(),
        artifact_type: PART_RECORD_MEDIA_TYPE.to_owned(),
        config: OciDescriptor {
            media_type: PART_RECORD_MEDIA_TYPE.to_owned(),
            digest: config_digest,
            size: config_size,
        },
        layers: vec![OciDescriptor {
            media_type: record.layer_media_type.clone(),
            digest: record.layer_digest.clone(),
            size: record.layer_size,
        }],
    };
    let manifest_bytes = serde_json::to_vec(&manifest).context("serializing part manifest")?;
    client.put_manifest(
        store_repo,
        &record.tag(),
        OCI_MANIFEST_MEDIA_TYPE,
        &manifest_bytes,
    )?;
    Ok(())
}

/// Download a remotely reused part's layer blob into `local`, checking that
/// its bytes match `record.layer_digest` and `record.layer_size`
/// ([spec:ars:req:build.store]).
// [spec:ars:req:build.store]
pub fn ensure_local_layer(
    local: &LocalStore,
    client: &mut Client,
    store_repo: &Reference,
    record: &PartRecord,
) -> Result<PathBuf> {
    if local.has_verified_blob(&record.layer_digest, record.layer_size)? {
        return local.blob_path(&record.layer_digest);
    }
    let path = local.blob_path(&record.layer_digest)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("dl.{}", std::process::id()));
    let desc = Descriptor {
        digest: record.layer_digest.clone(),
        size: record.layer_size,
    };
    let res = client.blob_to_file(store_repo, &desc, &tmp);
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| {
            format!(
                "downloading layer {} for part `{}` from {store_repo}",
                record.layer_digest, record.part
            )
        });
    }
    fs::rename(&tmp, &path)
        .with_context(|| format!("moving downloaded blob to {}", path.display()))?;
    Ok(path)
}

/// Where a reused part record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReuseSource {
    Local,
    Store,
}

/// Planned action for one `(part, platform)`.
// [spec:ars:req:build.explain]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartAction {
    Reuse {
        source: ReuseSource,
        record: Box<PartRecord>,
    },
    Make {
        reasons: Vec<ChangeReason>,
    },
}

/// One planned part decision with its computed key, inputs, and action.
// [spec:ars:req:build.explain]
#[derive(Debug, Clone)]
pub struct PlannedPart {
    pub part: String,
    pub platform: BuildPlatform,
    pub key: String,
    pub inputs: KeyInputs,
    pub action: PartAction,
}

impl PlannedPart {
    pub fn format_line(&self) -> String {
        let short_key = &self.key[..self.key.len().min(12)];
        match &self.action {
            PartAction::Reuse {
                source: ReuseSource::Local,
                ..
            } => format!(
                "reuse  {} ({}) [{} local]",
                self.part, self.platform, short_key
            ),
            PartAction::Reuse {
                source: ReuseSource::Store,
                ..
            } => format!(
                "reuse  {} ({}) [{} store]",
                self.part, self.platform, short_key
            ),
            PartAction::Make { reasons } => {
                let why = reasons
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                format!(
                    "make   {} ({}) [{}]: {why}",
                    self.part, self.platform, short_key
                )
            }
        }
    }
}

/// Complete build plan for a set of resolved parts, computable without
/// fetching, running, or writing anything (`--plan`)
/// ([spec:ars:req:build.explain], [spec:ars:req:build.reuse]).
#[derive(Debug, Clone)]
pub struct BuildPlan {
    pub parts: Vec<PlannedPart>,
}

impl BuildPlan {
    pub fn format_report(&self) -> String {
        self.parts
            .iter()
            .map(PlannedPart::format_line)
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn by_key(&self) -> HashMap<(String, BuildPlatform), &PlannedPart> {
        self.parts
            .iter()
            .map(|p| ((p.part.clone(), p.platform), p))
            .collect()
    }
}

/// Return the part names that `part` directly depends on (`on PART`, `with`).
pub fn part_dependencies(part: &ResolvedPart) -> Vec<String> {
    let mut deps = Vec::new();
    let step = match &part.kind {
        ResolvedPartKind::Run { step, .. } | ResolvedPartKind::System { step, .. } => Some(step),
        ResolvedPartKind::Files { .. } | ResolvedPartKind::Fetch { .. } => None,
    };
    if let Some(step) = step {
        if let super::args::ResolvedOn::Part(p) = &step.on {
            deps.push(p.clone());
        }
        for w in &step.with {
            if !deps.contains(w) {
                deps.push(w.clone());
            }
        }
    }
    deps
}

/// Return true when a remote store read failure is an expected
/// unreadable/missing repository error (401/403/404/NAME_UNKNOWN) that should
/// degrade cleanly to a cache miss during planning rather than aborting.
fn is_unreadable_store_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}");
    msg.contains("HTTP 401")
        || msg.contains("HTTP 403")
        || msg.contains("HTTP 404")
        || msg.contains("401 Unauthorized")
        || msg.contains("403 Forbidden")
        || msg.contains("NAME_UNKNOWN")
}

/// Compute keys and reuse/make decisions for `parts` (in dependency order per
/// platform) without executing any step, downloading any fetch, or writing to
/// any store ([spec:ars:req:build.reuse], [spec:ars:req:build.explain]).
// [spec:ars:req:build.reuse]
// [spec:ars:req:build.explain]
pub fn plan_parts(
    parts: &[ResolvedPart],
    lock: &LockFile,
    local: &LocalStore,
    mut remote: Option<(&mut Client, &Reference)>,
    builder_platform: &str,
) -> Result<BuildPlan> {
    // Group parts by platform and topologically sort each platform's DAG so
    // dependent parts always see their upstream keys.
    let mut by_platform: BTreeMap<BuildPlatform, Vec<&ResolvedPart>> = BTreeMap::new();
    for p in parts {
        by_platform.entry(p.platform).or_default().push(p);
    }

    let mut planned = Vec::with_capacity(parts.len());

    for (platform, plat_parts) in by_platform {
        let lookup: HashMap<&str, &ResolvedPart> =
            plat_parts.iter().map(|p| (p.name.as_str(), *p)).collect();
        let dag: Vec<super::key::DagNode> = plat_parts
            .iter()
            .map(|p| super::key::DagNode {
                id: p.name.clone(),
                deps: part_dependencies(p)
                    .into_iter()
                    .filter(|d| lookup.contains_key(d.as_str()))
                    .collect(),
            })
            .collect();
        let order = super::key::topo_sort(&dag)?;
        let mut computed_keys: BTreeMap<String, String> = BTreeMap::new();

        for name in order {
            let part = lookup[name.as_str()];
            let kctx = KeyContext {
                lock,
                part_keys: &computed_keys,
                builder_platform,
            };
            let (key, inputs) = compute_part_key(part, &kctx)?;
            computed_keys.insert(part.name.clone(), key.clone());

            let action = if let Some(record) = local.get_record_with_layer(&key)? {
                PartAction::Reuse {
                    source: ReuseSource::Local,
                    record: Box::new(record),
                }
            } else {
                let mut remote_hit = None;
                if let Some((client, repo)) = remote.as_mut() {
                    match fetch_remote_record(client, repo, &key) {
                        Ok(hit) => remote_hit = hit,
                        Err(err) if is_unreadable_store_error(&err) => {
                            eprintln!(
                                "warning: remote store {repo} is not readable ({err:#}); continuing without remote reuse"
                            );
                            remote = None;
                        }
                        Err(err) => return Err(err),
                    }
                }
                if let Some(record) = remote_hit {
                    PartAction::Reuse {
                        source: ReuseSource::Store,
                        record: Box::new(record),
                    }
                } else {
                    let prev = local.previous_inputs(&part.name, platform.as_str());
                    let reasons = diff_inputs(prev.as_ref(), &inputs);
                    PartAction::Make { reasons }
                }
            };

            planned.push(PlannedPart {
                part: part.name.clone(),
                platform,
                key,
                inputs,
                action,
            });
        }
    }

    Ok(BuildPlan { parts: planned })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use anyhow::ensure;

    use super::*;
    use crate::build::args::BuildContext;
    use crate::build::layer::{Tree, TreeEntry, write_layer_gzip};
    use crate::build::parse_recipe_str;
    use crate::registry::{Credentials, Platform};

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "arsonist-store-test-{tag}-{}-{n}",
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

    #[derive(Default)]
    struct MockStoreState {
        blobs: HashMap<String, Vec<u8>>,
        manifests: HashMap<String, Vec<u8>>,
        log: Vec<String>,
        corrupt_blob: Option<String>,
        delete_blob: Option<String>,
        forbid_all: bool,
    }

    fn start_mock_store() -> (String, Arc<Mutex<MockStoreState>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockStoreState::default()));
        let state_bg = Arc::clone(&state);

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st = Arc::clone(&state_bg);
                thread::spawn(move || handle_req(stream, st));
            }
        });
        (format!("127.0.0.1:{}", addr.port()), state)
    }

    fn handle_req(mut stream: std::net::TcpStream, state: Arc<Mutex<MockStoreState>>) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let path = parts.next().unwrap_or("").to_owned();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            let _ = reader.read_exact(&mut body);
        }

        let mut st = state.lock().unwrap();
        st.log.push(format!("{method} {path}"));
        if st.forbid_all {
            let _ = write!(
                stream,
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            return;
        }

        // Blob upload start: POST /v2/<repo>/blobs/uploads/
        if method == "POST" && path.contains("/blobs/uploads/") {
            let loc = path.split('?').next().unwrap().to_owned() + "u1";
            let _ = write!(
                stream,
                "HTTP/1.1 202 Accepted\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            return;
        }
        // Blob upload finish: PUT /v2/<repo>/blobs/uploads/u1?digest=...
        if method == "PUT" && path.contains("/blobs/uploads/u1") {
            let digest = path
                .split_once("digest=")
                .map(|(_, d)| d.to_owned())
                .unwrap_or_default();
            st.blobs.insert(digest.clone(), body);
            let _ = write!(
                stream,
                "HTTP/1.1 201 Created\r\nDocker-Content-Digest: {digest}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            return;
        }
        // Blob HEAD/GET: /v2/<repo>/blobs/<digest>
        if let Some((_, digest)) = path.split_once("/blobs/") {
            if st.delete_blob.as_deref() == Some(digest) {
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                return;
            }
            if let Some(bytes) = st.blobs.get(digest) {
                let out = if method == "GET" && st.corrupt_blob.as_deref() == Some(digest) {
                    let mut b = bytes.clone();
                    if let Some(first) = b.first_mut() {
                        *first ^= 0xff;
                    }
                    b
                } else {
                    bytes.clone()
                };
                if method == "HEAD" {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        out.len()
                    );
                } else {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        out.len()
                    );
                    let _ = stream.write_all(&out);
                }
            } else {
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
            return;
        }
        // Manifest PUT/GET: /v2/<repo>/manifests/<ref>
        if let Some((_, reference)) = path.split_once("/manifests/") {
            if method == "PUT" {
                let d = format!("sha256:{}", sha256_hex(&body));
                st.manifests.insert(reference.to_owned(), body);
                let _ = write!(
                    stream,
                    "HTTP/1.1 201 Created\r\nDocker-Content-Digest: {d}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            } else if let Some(bytes) = st.manifests.get(reference) {
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: {OCI_MANIFEST_MEDIA_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(bytes);
            } else {
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        }
    }

    fn make_part_layer(content: &[u8]) -> (WrittenLayer, Vec<u8>) {
        let mut tree = Tree::new();
        tree.insert("/opt/data", TreeEntry::file(content.to_vec(), 0o644, 0, 0))
            .unwrap();
        let mut buf = Vec::new();
        let written = write_layer_gzip(&tree, &mut buf).unwrap();
        (written, buf)
    }

    // [spec:ars:req:build.reuse/test]
    #[test]
    fn reuse_skips_unchanged_parts_and_avoids_layer_download() -> Result<()> {
        struct Facts {
            second_build_reuses_both: bool,
            changed_part_and_dependent_rebuild_only: bool,
            remote_reuse_never_downloads_layer: bool,
            missing_remote_layer_forces_make: bool,
            plan_does_not_write_store: bool,
        }

        fn produce() -> Facts {
            let td = TestDir::new("reuse");
            let root = td.path().join("src");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("a.txt"), b"alpha").unwrap();
            fs::write(root.join("b.txt"), b"beta").unwrap();

            let recipe_text = r#"
parts {
  a @files{ files { "/etc/a" "a.txt" } }
  b @files{ files { "/etc/b" "b.txt" } }
  c @run{
    on @image"ubuntu:24.04"
    with (a)
    run "echo build"
  }
}
images {
  app {
    platforms (linux/amd64)
    base @none
    add (a b c)
  }
}
"#;
            let recipe = parse_recipe_str(&root.join("build.styx"), recipe_text)
                .unwrap()
                .recipe;
            let mut lock = LockFile::default();
            lock.images.insert(
                "ubuntu:24.04".into(),
                crate::build::lock::LockedImage {
                    digest:
                        "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                            .into(),
                    at: "2026-12-25T00:00:00Z".into(),
                },
            );
            let ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
            let ov = BTreeMap::new();
            let resolved: Vec<ResolvedPart> = ["a", "b", "c"]
                .iter()
                .map(|n| recipe.resolve_part(n, &ctx, &ov).unwrap())
                .collect();

            let local1 = LocalStore::new(td.path().join("local1"));
            let plan1 = plan_parts(&resolved, &lock, &local1, None, "linux/amd64").unwrap();
            // `--plan` wrote nothing into local1.
            let plan_does_not_write_store = !local1.root().exists();

            // Record all 3 parts locally AND push them to a mock remote store.
            let (host, state) = start_mock_store();
            let store_repo = Reference::parse(&format!("{host}/org/cache")).unwrap();
            let mut client = Client::new(Credentials::default(), Platform::LinuxAmd64);

            for p in &plan1.parts {
                let (written, bytes) = make_part_layer(p.part.as_bytes());
                let rec = PartRecord::from_written(
                    &p.part,
                    p.platform,
                    p.key.clone(),
                    p.inputs.clone(),
                    written,
                    Compression::Gzip,
                );
                local1.put_record(&rec, &bytes).unwrap();
                push_remote_record(&mut client, &store_repo, &rec, BlobSource::Bytes(bytes))
                    .unwrap();
            }

            // Second plan on local1 reuses all three parts.
            let plan2 = plan_parts(&resolved, &lock, &local1, None, "linux/amd64").unwrap();
            let second_build_reuses_both = plan2.parts.iter().all(|p| {
                matches!(
                    p.action,
                    PartAction::Reuse {
                        source: ReuseSource::Local,
                        ..
                    }
                )
            });

            // Modify `a.txt`: `a` and dependent `c` become Make; `b` is still Reused!
            fs::write(root.join("a.txt"), b"alpha-v2").unwrap();
            let plan3 = plan_parts(&resolved, &lock, &local1, None, "linux/amd64").unwrap();
            let by_name: HashMap<&str, &PartAction> = plan3
                .parts
                .iter()
                .map(|p| (p.part.as_str(), &p.action))
                .collect();
            let changed_part_and_dependent_rebuild_only = matches!(
                by_name["a"],
                PartAction::Make { reasons } if reasons.iter().any(|r| matches!(r, ChangeReason::File { .. }))
            ) && matches!(
                by_name["b"],
                PartAction::Reuse { .. }
            ) && matches!(
                by_name["c"],
                PartAction::Make { reasons } if reasons.iter().any(|r| matches!(r, ChangeReason::Part { name } if name == "a"))
            );

            // Reset `a.txt` and plan on a fresh machine (empty local2) against remote store.
            fs::write(root.join("a.txt"), b"alpha").unwrap();
            state.lock().unwrap().log.clear();
            let local2 = LocalStore::new(td.path().join("local2"));
            let plan_remote = plan_parts(
                &resolved,
                &lock,
                &local2,
                Some((&mut client, &store_repo)),
                "linux/amd64",
            )
            .unwrap();
            let log = state.lock().unwrap().log.clone();
            // Layer digests must only be HEAD-checked, never GET-downloaded during planning.
            let layer_digests: Vec<String> = plan_remote
                .parts
                .iter()
                .filter_map(|p| match &p.action {
                    PartAction::Reuse {
                        source: ReuseSource::Store,
                        record,
                    } => Some(record.layer_digest.clone()),
                    _ => None,
                })
                .collect();
            let remote_reuse_never_downloads_layer = layer_digests.len() == 3
                && layer_digests
                    .iter()
                    .all(|d| !log.iter().any(|l| l.starts_with("GET ") && l.contains(d)));

            // If the layer blob is deleted from the remote store, the part is NOT reused.
            let target_digest = layer_digests[0].clone();
            state.lock().unwrap().delete_blob = Some(target_digest);
            let plan_missing = plan_parts(
                &resolved,
                &lock,
                &local2,
                Some((&mut client, &store_repo)),
                "linux/amd64",
            )
            .unwrap();
            let missing_remote_layer_forces_make = plan_missing
                .parts
                .iter()
                .any(|p| matches!(p.action, PartAction::Make { .. }));

            Facts {
                second_build_reuses_both,
                changed_part_and_dependent_rebuild_only,
                remote_reuse_never_downloads_layer,
                missing_remote_layer_forces_make,
                plan_does_not_write_store,
            }
        }

        fn check(
            Facts {
                second_build_reuses_both,
                changed_part_and_dependent_rebuild_only,
                remote_reuse_never_downloads_layer,
                missing_remote_layer_forces_make,
                plan_does_not_write_store,
            }: Facts,
        ) -> Result<()> {
            ensure!(second_build_reuses_both);
            ensure!(changed_part_and_dependent_rebuild_only);
            ensure!(remote_reuse_never_downloads_layer);
            ensure!(missing_remote_layer_forces_make);
            ensure!(plan_does_not_write_store);
            Ok(())
        }

        check(produce())
    }

    // [spec:ars:req:build.store/test]
    #[test]
    fn store_uploads_layer_before_tag_and_checks_digest() -> Result<()> {
        struct Facts {
            layer_uploaded_before_manifest: bool,
            manifest_tagged_part_key: bool,
            default_store_uses_first_image_first_name: bool,
            explicit_store_overrides_default: bool,
            corrupted_remote_layer_rejected: bool,
            valid_remote_layer_downloaded: bool,
        }

        fn produce() -> Facts {
            let td = TestDir::new("store");
            let (host, state) = start_mock_store();
            let store_repo = Reference::parse(&format!("{host}/org/app")).unwrap();
            let mut client = Client::new(Credentials::default(), Platform::LinuxAmd64);

            let (written, bytes) = make_part_layer(b"hello-layer");
            let inputs = KeyInputs {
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
            };
            let key = inputs.key().unwrap();
            let rec = PartRecord::from_written(
                "app",
                BuildPlatform::LinuxAmd64,
                key.clone(),
                inputs,
                written,
                Compression::Gzip,
            );

            push_remote_record(&mut client, &store_repo, &rec, BlobSource::Bytes(bytes)).unwrap();
            let log = state.lock().unwrap().log.clone();
            let layer_pos = log
                .iter()
                .position(|l| l.starts_with("PUT ") && l.contains(&rec.layer_digest));
            let manifest_tag = format!("part-{key}");
            let manifest_pos = log
                .iter()
                .position(|l| l.starts_with("PUT ") && l.contains(&manifest_tag));

            let layer_uploaded_before_manifest =
                matches!((layer_pos, manifest_pos), (Some(lp), Some(mp)) if lp < mp);
            let manifest_tagged_part_key =
                state.lock().unwrap().manifests.contains_key(&manifest_tag);

            // Default store = first image's first name's repository.
            let recipe_path = td.path().join("build.styx");
            let recipe_default = parse_recipe_str(
                &recipe_path,
                r#"
parts { a @files{ files { "/x" @text{ content "hi" } } } }
images {
  first {
    name ("ghcr.io/org/first:1.0" "ghcr.io/org/other:1.0")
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
            let img = recipe_default
                .resolve_image("first", &ctx, &BTreeMap::new())
                .unwrap();
            let default_repo = resolve_store_repo(&recipe_default, &[img])
                .unwrap()
                .unwrap();
            let default_store_uses_first_image_first_name =
                default_repo.registry == "ghcr.io" && default_repo.repository == "org/first";

            let recipe_explicit = parse_recipe_str(
                &recipe_path,
                r#"
store "ghcr.io/org/build-cache"
parts { a @files{ files { "/x" @text{ content "hi" } } } }
images {
  first {
    name ("ghcr.io/org/first:1.0")
    platforms (linux/amd64)
    base @none
    add (a)
  }
}
"#,
            )
            .unwrap()
            .recipe;
            let explicit_repo = resolve_store_repo(&recipe_explicit, &[]).unwrap().unwrap();
            let explicit_store_overrides_default = explicit_repo.registry == "ghcr.io"
                && explicit_repo.repository == "org/build-cache";

            // Corrupted layer bytes from remote store MUST be rejected on digest verification.
            let local = LocalStore::new(td.path().join("local"));
            state.lock().unwrap().corrupt_blob = Some(rec.layer_digest.clone());
            let corrupted_remote_layer_rejected =
                ensure_local_layer(&local, &mut client, &store_repo, &rec).is_err();

            // Clean layer bytes succeed and pass digest verification.
            state.lock().unwrap().corrupt_blob = None;
            let valid_remote_layer_downloaded =
                ensure_local_layer(&local, &mut client, &store_repo, &rec).is_ok();

            Facts {
                layer_uploaded_before_manifest,
                manifest_tagged_part_key,
                default_store_uses_first_image_first_name,
                explicit_store_overrides_default,
                corrupted_remote_layer_rejected,
                valid_remote_layer_downloaded,
            }
        }

        fn check(
            Facts {
                layer_uploaded_before_manifest,
                manifest_tagged_part_key,
                default_store_uses_first_image_first_name,
                explicit_store_overrides_default,
                corrupted_remote_layer_rejected,
                valid_remote_layer_downloaded,
            }: Facts,
        ) -> Result<()> {
            ensure!(layer_uploaded_before_manifest);
            ensure!(manifest_tagged_part_key);
            ensure!(default_store_uses_first_image_first_name);
            ensure!(explicit_store_overrides_default);
            ensure!(corrupted_remote_layer_rejected);
            ensure!(valid_remote_layer_downloaded);
            Ok(())
        }

        check(produce())
    }

    #[test]
    fn unreadable_remote_store_degrades_to_make() -> Result<()> {
        let td = TestDir::new("forbid-store");
        let root = td.path().join("src");
        fs::create_dir_all(&root)?;
        fs::write(root.join("a.txt"), b"alpha")?;

        let recipe = parse_recipe_str(
            &root.join("build.styx"),
            r#"
parts {
  a @files{ files { "/etc/a" "a.txt" } }
}
images {
  app {
    platforms (linux/amd64)
    base @none
    add (a)
  }
}
"#,
        )
        .map_err(|d| anyhow::anyhow!("parse failed: {d:?}"))?
        .recipe;
        let ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
        let resolved = vec![
            recipe
                .resolve_part("a", &ctx, &BTreeMap::new())
                .map_err(|d| anyhow::anyhow!("resolve failed: {d:?}"))?,
        ];
        let local = LocalStore::new(td.path().join("local"));

        let (host, state) = start_mock_store();
        state.lock().unwrap().forbid_all = true;
        let store_repo = Reference::parse(&format!("{host}/org/private-app"))?;
        let mut client = Client::new(Credentials::default(), Platform::LinuxAmd64);

        let plan = plan_parts(
            &resolved,
            &LockFile::default(),
            &local,
            Some((&mut client, &store_repo)),
            "linux/amd64",
        )?;
        ensure!(plan.parts.len() == 1);
        ensure!(matches!(plan.parts[0].action, PartAction::Make { .. }));
        Ok(())
    }
}
