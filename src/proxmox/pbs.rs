//! Host-side Proxmox Backup Server (PBS) volume backup and atomic restore via
//! `proxmox-backup-client`, keeping all token secrets, fingerprints, and
//! encryption keys off the command line and out of logs.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use arsonist_base::time::utc_now;
use arsonist_client::remote::{VolumeBackupRequest, VolumeBackupResult, VolumeRestoreRequest};
use serde::Deserialize;

use super::zfs::{ZfsCli, with_volume_snapshot};
use crate::config::Config;
#[cfg(unix)]
use crate::stack::StackVolumes;

static EPHEMERAL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Optional `[proxmox]` host configuration table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxmoxConfig {
    pub pbs: Option<PbsConfig>,
}

/// `[proxmox.pbs]` default repository and credential paths for PBS backups.
// [spec:ars:req:proxmox.pbs.backup]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PbsConfig {
    pub repository: String,
    pub namespace: Option<String>,
    pub fingerprint: Option<String>,
    pub token_file: Option<PathBuf>,
    pub encryption_key_file: Option<PathBuf>,
}

impl ProxmoxConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(pbs) = &self.pbs {
            ensure!(
                !pbs.repository.trim().is_empty(),
                "proxmox.pbs.repository must not be empty"
            );
            if let Some(path) = &pbs.token_file {
                ensure!(
                    path.is_absolute(),
                    "proxmox.pbs.token_file {} must be absolute",
                    path.display()
                );
            }
            if let Some(path) = &pbs.encryption_key_file {
                ensure!(
                    path.is_absolute(),
                    "proxmox.pbs.encryption_key_file {} must be absolute",
                    path.display()
                );
            }
        }
        Ok(())
    }
}

/// One `proxmox-backup-client` execution request. Secrets MUST live only in
/// `env` or mode-`0600` ephemeral files—never in `args`.
#[derive(Debug, Clone)]
pub struct PbsInvocation {
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Abstraction over `proxmox-backup-client` for deterministic unit tests.
pub trait PbsClient {
    fn run(&mut self, invocation: &PbsInvocation) -> Result<String>;
}

pub struct HostPbsClient;

impl PbsClient for HostPbsClient {
    fn run(&mut self, invocation: &PbsInvocation) -> Result<String> {
        let mut cmd = Command::new("proxmox-backup-client");
        cmd.args(&invocation.args);
        for (key, val) in &invocation.env {
            cmd.env(key, val);
        }
        let output = cmd
            .output()
            .context("spawning proxmox-backup-client (is proxmox-backup-client installed?)")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "proxmox-backup-client failed ({}): {}",
                output.status,
                stderr.trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Mode-`0600` ephemeral file for an AES-256-GCM encryption key passed to
/// `proxmox-backup-client --keyfile`, zeroed and unlinked on Drop.
// [spec:ars:req:proxmox.pbs.backup]
struct EphemeralKeyFile {
    path: PathBuf,
}

impl EphemeralKeyFile {
    fn create(dir: &Path, key_bytes: &[u8]) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let seq = EPHEMERAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = dir.join(format!(".pbs-key-{}-{nanos}-{seq}", std::process::id()));
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        open.mode(0o600);
        let mut file = open
            .open(&path)
            .with_context(|| format!("creating ephemeral key file {}", path.display()))?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(key_bytes)?;
        file.sync_all()?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralKeyFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.path) {
            let zeros = vec![0u8; meta.len().min(64 * 1024) as usize];
            if let Ok(mut f) = OpenOptions::new().write(true).open(&self.path) {
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

struct PbsSecrets {
    env: Vec<(String, String)>,
    keyfile: Option<EphemeralKeyFile>,
}

fn prepare_pbs_env_and_key(pbs: Option<&PbsConfig>, key_dir: &Path) -> Result<PbsSecrets> {
    let mut env = Vec::new();
    let mut keyfile = None;
    if let Some(cfg) = pbs {
        if let Some(token_path) = &cfg.token_file {
            let token = fs::read_to_string(token_path)
                .with_context(|| format!("reading PBS token file {}", token_path.display()))?;
            let trimmed = token.trim();
            ensure!(!trimmed.is_empty(), "PBS token file is empty");
            env.push(("PBS_PASSWORD".into(), trimmed.to_owned()));
        }
        if let Some(fp) = &cfg.fingerprint
            && !fp.trim().is_empty()
        {
            env.push(("PBS_FINGERPRINT".into(), fp.trim().to_owned()));
        }
        if let Some(enc_path) = &cfg.encryption_key_file {
            let key_bytes = fs::read(enc_path).with_context(|| {
                format!("reading PBS encryption key file {}", enc_path.display())
            })?;
            ensure!(!key_bytes.is_empty(), "PBS encryption key file is empty");
            keyfile = Some(EphemeralKeyFile::create(key_dir, &key_bytes)?);
        }
    }
    Ok(PbsSecrets { env, keyfile })
}

fn validate_staged_image(path: &Path) -> Result<u64> {
    let meta = fs::metadata(path)
        .with_context(|| format!("reading restored staging image {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "restored staging path is not a regular file"
    );
    let len = meta.len();
    ensure!(
        len > 0 && len.is_multiple_of(512),
        "restored staging image has invalid size {len} bytes (expected non-zero 512-byte sectors)"
    );
    Ok(len)
}

/// Backs up a stack volume to Proxmox Backup Server via `proxmox-backup-client`,
/// using an atomic ZFS snapshot when backed by ZFS or a quiesced locked volume
/// image otherwise, and passing all secrets strictly via child env vars or a
/// mode-`0600` ephemeral key file removed on exit.
// [spec:ars:req:proxmox.pbs.backup]
#[cfg(unix)]
pub fn backup_stack_volume<Z: ZfsCli, P: PbsClient>(
    config: &Config,
    stack: &str,
    volume: &str,
    request: &VolumeBackupRequest,
    zfs: &mut Z,
    pbs_client: &mut P,
) -> Result<VolumeBackupResult> {
    let pbs_cfg = config.proxmox.as_ref().and_then(|p| p.pbs.as_ref());
    let repository = if !request.repository.trim().is_empty() {
        request.repository.trim().to_owned()
    } else if let Some(cfg) = pbs_cfg {
        cfg.repository.clone()
    } else {
        bail!("no PBS repository supplied and no [proxmox.pbs] table configured");
    };
    let namespace = request
        .namespace
        .clone()
        .or_else(|| pbs_cfg.and_then(|c| c.namespace.clone()));
    let backup_id = request
        .backup_id
        .clone()
        .unwrap_or_else(|| format!("{stack}-{volume}"));

    let volumes = StackVolumes::new(&config.state_dir, stack)?;
    let lease = volumes.lock_existing(volume)?;
    let PbsSecrets { env, keyfile } = prepare_pbs_env_and_key(pbs_cfg, volumes.dir())?;
    let archive_name = format!("{volume}.img");

    let (bytes_uploaded, snapshot) =
        with_volume_snapshot(&lease.path, zfs, |snap_path, _zfs_snap| {
            let bytes = fs::metadata(snap_path)
                .or_else(|_| fs::metadata(&lease.path))
                .map(|m| m.len())
                .unwrap_or(0);
            let mut args = vec![
                "backup".into(),
                format!("{archive_name}:{}", snap_path.display()),
                "--repository".into(),
                repository.clone(),
                "--backup-type".into(),
                "host".into(),
                "--backup-id".into(),
                backup_id.clone(),
            ];
            if let Some(ns) = &namespace {
                args.push("--ns".into());
                args.push(ns.clone());
            }
            if let Some(kf) = &keyfile {
                args.push("--keyfile".into());
                args.push(kf.path().display().to_string());
            }
            let stdout = pbs_client.run(&PbsInvocation {
                args,
                env: env.clone(),
            })?;
            let snap_id = stdout
                .lines()
                .find_map(|line| {
                    let trimmed = line.trim();
                    trimmed
                        .strip_prefix("Starting backup: ")
                        .or_else(|| trimmed.strip_prefix("snapshot: "))
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| format!("host/{backup_id}/{}", utc_now()));
            Ok((bytes, snap_id))
        })?;

    drop(keyfile);
    Ok(VolumeBackupResult {
        snapshot,
        bytes_uploaded,
    })
}

/// Restores a PBS snapshot into a private staging image via
/// `proxmox-backup-client`, refuses while the volume is locked by a running
/// stack unit, verifies image integrity before atomically swapping it into
/// place, and leaves the existing volume intact on any failure.
// [spec:ars:req:proxmox.pbs.restore]
#[cfg(unix)]
pub fn restore_stack_volume<P: PbsClient>(
    config: &Config,
    stack: &str,
    volume: &str,
    request: &VolumeRestoreRequest,
    pbs_client: &mut P,
) -> Result<u64> {
    ensure!(
        !request.snapshot.trim().is_empty(),
        "PBS restore requires a snapshot identifier"
    );
    let pbs_cfg = config.proxmox.as_ref().and_then(|p| p.pbs.as_ref());
    let repository = if !request.repository.trim().is_empty() {
        request.repository.trim().to_owned()
    } else if let Some(cfg) = pbs_cfg {
        cfg.repository.clone()
    } else {
        bail!("no PBS repository supplied and no [proxmox.pbs] table configured");
    };
    let namespace = request
        .namespace
        .clone()
        .or_else(|| pbs_cfg.and_then(|c| c.namespace.clone()));

    let volumes = StackVolumes::new(&config.state_dir, stack)?;
    // Refuses immediately if locked by a running stack unit or earlier boot VM.
    let lease = volumes.lock_for_write(volume)?;
    let PbsSecrets { env, keyfile } = prepare_pbs_env_and_key(pbs_cfg, volumes.dir())?;

    let staging = lease.path.with_extension("pbs-restore.tmp");
    let _ = fs::remove_file(&staging);
    let archive_name = format!("{volume}.img");
    let mut args = vec![
        "restore".into(),
        request.snapshot.clone(),
        archive_name,
        staging.display().to_string(),
        "--repository".into(),
        repository,
    ];
    if let Some(ns) = &namespace {
        args.push("--ns".into());
        args.push(ns.clone());
    }
    if let Some(kf) = &keyfile {
        args.push("--keyfile".into());
        args.push(kf.path().display().to_string());
    }

    let outcome = (|| -> Result<u64> {
        pbs_client.run(&PbsInvocation { args, env })?;
        #[cfg(unix)]
        if staging.exists() {
            fs::set_permissions(&staging, fs::Permissions::from_mode(0o600))?;
        }
        let len = validate_staged_image(&staging)?;
        File::open(&staging)?.sync_all()?;
        fs::rename(&staging, &lease.path)
            .with_context(|| format!("swapping restored image into {}", lease.path.display()))?;
        File::open(volumes.dir())?.sync_all()?;
        Ok(len)
    })();

    drop(keyfile);
    if outcome.is_err() {
        let _ = fs::remove_file(&staging);
    }
    outcome
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::stack::Endpoint;
    use crate::stack::testing::{DIGEST, temp_dir};

    struct FakeZfs {
        listing: String,
        active: BTreeSet<String>,
    }

    impl ZfsCli for FakeZfs {
        fn run(&mut self, args: &[&str]) -> Result<String> {
            match args {
                ["list", "-H", "-o", "name,mountpoint"] => Ok(self.listing.clone()),
                ["snapshot", snap] => {
                    self.active.insert((*snap).to_owned());
                    Ok(String::new())
                }
                ["destroy", snap] => {
                    self.active.remove(*snap);
                    Ok(String::new())
                }
                other => bail!("unexpected zfs call: {other:?}"),
            }
        }
    }

    struct FakePbs {
        last_args: Vec<String>,
        last_env: Vec<(String, String)>,
        keyfile_mode: Option<u32>,
        keyfile_path: Option<PathBuf>,
        restore_payload: Option<Vec<u8>>,
        fail_next: bool,
    }

    impl PbsClient for FakePbs {
        fn run(&mut self, inv: &PbsInvocation) -> Result<String> {
            self.last_args = inv.args.clone();
            self.last_env = inv.env.clone();
            if let Some(pos) = inv.args.iter().position(|a| a == "--keyfile")
                && let Some(p) = inv.args.get(pos + 1)
            {
                let path = PathBuf::from(p);
                self.keyfile_mode = Some(fs::metadata(&path).unwrap().permissions().mode() & 0o777);
                self.keyfile_path = Some(path);
            }
            if self.fail_next {
                bail!("simulated PBS transport error");
            }
            if inv.args.first().map(String::as_str) == Some("restore")
                && let Some(dst) = inv.args.get(3)
                && let Some(bytes) = &self.restore_payload
            {
                fs::write(dst, bytes)?;
            }
            Ok("Starting backup: host/app-data/2026-01-01T00:00:00Z\n".into())
        }
    }

    // [spec:ars:req:proxmox.pbs.backup/test]
    // [spec:ars:req:proxmox.pbs.restore/test]
    #[test]
    fn pbs_backup_isolates_secrets_and_restore_swaps_atomically() -> Result<(), String> {
        struct Facts {
            backup_snapshot: String,
            secret_in_args: bool,
            token_in_env: bool,
            fingerprint_in_env: bool,
            keyfile_mode_0600: bool,
            keyfile_removed_after_exit: bool,
            zfs_orphans: usize,
            locked_restore_refused: bool,
            corrupt_restore_kept_original: bool,
            failed_restore_kept_original: bool,
            good_restore_swapped: bool,
        }
        fn produce() -> Facts {
            let state = temp_dir("pbs-vol");
            let token_secret = "PBS-API-TOKEN-SECRET-999";
            let fingerprint = "aa:bb:cc:dd:ee:ff";
            let token_file = state.join("pbs.token");
            let key_file = state.join("pbs.enc");
            fs::write(&token_file, format!("{token_secret}\n")).unwrap();
            fs::write(
                &key_file,
                b"{\"kdf\":\"none\",\"data\":\"secret-key-bytes\"}",
            )
            .unwrap();

            let cfg_text = format!(
                r#"
state_dir = "{state}"
[stacks]
kernel = "ghcr.io/example/kernel@{DIGEST}"
[proxmox.pbs]
repository = "backup@pbs!arsonist@pbs.lan:store"
namespace = "prod"
fingerprint = "{fingerprint}"
token_file = "{token}"
encryption_key_file = "{key}"
"#,
                state = state.display(),
                token = token_file.display(),
                key = key_file.display(),
            );
            let cfg = Config::parse(&cfg_text, Path::new("c.toml"), 4).unwrap();

            let volumes = StackVolumes::new(&state, "app").unwrap();
            let original = vec![0x41u8; 4096];
            let mut cursor = std::io::Cursor::new(original.as_slice());
            volumes
                .import("data", Endpoint::Stream(&mut cursor))
                .unwrap();

            let mut zfs = FakeZfs {
                listing: format!("rpool/ars\t{}\n", state.display()),
                active: BTreeSet::new(),
            };
            let mut pbs = FakePbs {
                last_args: Vec::new(),
                last_env: Vec::new(),
                keyfile_mode: None,
                keyfile_path: None,
                restore_payload: None,
                fail_next: false,
            };

            let backup_res = backup_stack_volume(
                &cfg,
                "app",
                "data",
                &VolumeBackupRequest {
                    repository: String::new(),
                    namespace: None,
                    backup_id: None,
                },
                &mut zfs,
                &mut pbs,
            )
            .unwrap();

            let args_joined = pbs.last_args.join(" ");
            let secret_in_args = args_joined.contains(token_secret)
                || args_joined.contains(fingerprint)
                || args_joined.contains("secret-key-bytes");
            let token_in_env = pbs
                .last_env
                .iter()
                .any(|(k, v)| k == "PBS_PASSWORD" && v == token_secret);
            let fingerprint_in_env = pbs
                .last_env
                .iter()
                .any(|(k, v)| k == "PBS_FINGERPRINT" && v == fingerprint);
            let keyfile_mode_0600 = pbs.keyfile_mode == Some(0o600);
            let keyfile_removed_after_exit = pbs.keyfile_path.as_ref().is_some_and(|p| !p.exists());
            let zfs_orphans = zfs.active.len();

            let restore_req = VolumeRestoreRequest {
                repository: String::new(),
                namespace: None,
                snapshot: backup_res.snapshot.clone(),
            };

            // 1. Refuse restore while volume is locked by a running stack unit.
            let held = volumes.lock_existing("data").unwrap();
            let locked_restore_refused =
                restore_stack_volume(&cfg, "app", "data", &restore_req, &mut pbs).is_err();
            drop(held);

            // 2. Truncated/corrupt image leaves original volume intact.
            pbs.restore_payload = Some(vec![0x99u8; 123]);
            let corrupt_err =
                restore_stack_volume(&cfg, "app", "data", &restore_req, &mut pbs).is_err();
            let vol_path = volumes.dir().join("data.img");
            let corrupt_restore_kept_original =
                corrupt_err && fs::read(&vol_path).unwrap() == original;

            // 3. PBS transport failure leaves original volume intact.
            pbs.fail_next = true;
            let fail_err =
                restore_stack_volume(&cfg, "app", "data", &restore_req, &mut pbs).is_err();
            let failed_restore_kept_original = fail_err && fs::read(&vol_path).unwrap() == original;

            // 4. Valid restore atomically swaps in the new image.
            let restored_bytes = vec![0x5Au8; 4096];
            pbs.fail_next = false;
            pbs.restore_payload = Some(restored_bytes.clone());
            let restored_len =
                restore_stack_volume(&cfg, "app", "data", &restore_req, &mut pbs).unwrap();
            let good_restore_swapped =
                restored_len == 4096 && fs::read(&vol_path).unwrap() == restored_bytes;

            let _ = fs::remove_dir_all(&state);
            Facts {
                backup_snapshot: backup_res.snapshot,
                secret_in_args,
                token_in_env,
                fingerprint_in_env,
                keyfile_mode_0600,
                keyfile_removed_after_exit,
                zfs_orphans,
                locked_restore_refused,
                corrupt_restore_kept_original,
                failed_restore_kept_original,
                good_restore_swapped,
            }
        }
        fn check(
            Facts {
                backup_snapshot,
                secret_in_args,
                token_in_env,
                fingerprint_in_env,
                keyfile_mode_0600,
                keyfile_removed_after_exit,
                zfs_orphans,
                locked_restore_refused,
                corrupt_restore_kept_original,
                failed_restore_kept_original,
                good_restore_swapped,
            }: Facts,
        ) -> Result<(), String> {
            if !backup_snapshot.starts_with("host/app-data/") {
                return Err(format!("unexpected snapshot name: {backup_snapshot}"));
            }
            if secret_in_args {
                return Err("PBS secret material appeared on command line".into());
            }
            if !(token_in_env
                && fingerprint_in_env
                && keyfile_mode_0600
                && keyfile_removed_after_exit)
            {
                return Err(format!(
                    "secret isolation check failed: token={token_in_env} fp={fingerprint_in_env} mode={keyfile_mode_0600} removed={keyfile_removed_after_exit}"
                ));
            }
            if zfs_orphans != 0 {
                return Err(format!(
                    "expected 0 ZFS snapshot orphans, got {zfs_orphans}"
                ));
            }
            if !locked_restore_refused {
                return Err("expected restore to refuse a locked volume".into());
            }
            if !(corrupt_restore_kept_original && failed_restore_kept_original) {
                return Err("failed/corrupt restore did not preserve original volume".into());
            }
            if !good_restore_swapped {
                return Err("valid restore did not atomically swap volume image".into());
            }
            Ok(())
        }
        check(produce())
    }
}
