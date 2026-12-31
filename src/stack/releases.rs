//! Immutable, monotonically numbered stack releases stored under
//! `state_dir/stacks/<stack>/releases/`, with history retention, unified
//! diffing, and grant/image-checked rollback.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use arsonist_base::time::utc_now;
use arsonist_client::remote::{DeployStrategy, StackReleaseInfo};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::file::{DeployMode, Stack};
use super::{
    StacksLock, check_grant, check_member_names, check_network_grant, create_private_dir,
    write_private_file,
};
use crate::config::Config;

pub const DEFAULT_RELEASE_HISTORY: usize = 10;
const RELEASES_DIR: &str = "releases";
const STATE_FILE: &str = "state.json";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseState {
    next: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active: Option<u64>,
}

/// One immutable numbered release of a stack.
// [spec:ars:def:stack.release]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackRelease {
    pub release: u64,
    pub created_at: String,
    pub deploy: DeployMode,
    pub image_digests: IndexMap<String, String>,
    pub definition_sha256: String,
    /// Resolved stack definition; host `env_files` are stored by path only,
    /// never as plaintext secret contents.
    pub stack: Stack,
}

impl StackRelease {
    /// Converts this release record into the remote API wire representation.
    pub fn to_info(&self) -> StackReleaseInfo {
        StackReleaseInfo {
            release: self.release,
            created_at: self.created_at.clone(),
            deploy: match self.deploy {
                DeployMode::Replace => DeployStrategy::Replace,
                DeployMode::Overlap => DeployStrategy::Overlap,
            },
            image_digests: self.image_digests.clone(),
            definition_sha256: self.definition_sha256.clone(),
        }
    }
}

fn dir(lock: &StacksLock, stack: &str) -> PathBuf {
    lock.dir().join(stack).join(RELEASES_DIR)
}

fn release_path(lock: &StacksLock, stack: &str, release: u64) -> PathBuf {
    dir(lock, stack).join(format!("{release}.json"))
}

fn state_path(lock: &StacksLock, stack: &str) -> PathBuf {
    dir(lock, stack).join(STATE_FILE)
}

fn load_state(lock: &StacksLock, stack: &str) -> Result<ReleaseState> {
    let path = state_path(lock, stack);
    match fs::read(&path) {
        Ok(bytes) => {
            let mut st: ReleaseState = serde_json::from_slice(&bytes)
                .with_context(|| format!("reading {}", path.display()))?;
            if st.next == 0 {
                st.next = 1;
            }
            Ok(st)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(ReleaseState {
            next: 1,
            active: None,
        }),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn stack_deploy_mode(stack: &Stack) -> DeployMode {
    if stack.units().any(|(_, _, unit)| unit.is_overlap()) {
        DeployMode::Overlap
    } else {
        DeployMode::Replace
    }
}

fn stack_image_digests(stack: &Stack) -> IndexMap<String, String> {
    stack
        .units()
        .map(|(name, _, unit)| (name.to_owned(), unit.image.clone()))
        .collect()
}

fn definition_digest(stack: &Stack) -> Result<String> {
    let bytes = serde_json::to_vec(stack)?;
    let sum = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for byte in sum {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn write_immutable_release(path: &PathBuf, release: &StackRelease) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(release)?;
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    open.mode(0o600);
    let mut file = open
        .open(path)
        .with_context(|| format!("creating immutable release {}", path.display()))?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", path.display()))
}

/// Persists a new immutable release record BEFORE advancing the stack's active
/// pointer, then prunes older releases beyond `history_limit` (at least 1).
// [spec:ars:def:stack.release]
// [spec:ars:req:stack.release.history]
pub fn record_release(
    lock: &StacksLock,
    stack: &Stack,
    history_limit: usize,
) -> Result<StackRelease> {
    stack.validate()?;
    let keep = history_limit.max(1);
    let rdir = dir(lock, &stack.name);
    create_private_dir(&rdir)?;

    let mut state = load_state(lock, &stack.name)?;
    let number = state.next.max(1);
    let record = StackRelease {
        release: number,
        created_at: utc_now(),
        deploy: stack_deploy_mode(stack),
        image_digests: stack_image_digests(stack),
        definition_sha256: definition_digest(stack)?,
        stack: stack.clone(),
    };

    // Write the immutable release file first so a crash never advances the pointer
    // to a missing record.
    write_immutable_release(&release_path(lock, &stack.name, number), &record)?;

    state.next = number + 1;
    state.active = Some(number);
    write_private_file(
        &state_path(lock, &stack.name),
        &serde_json::to_vec_pretty(&state)?,
    )?;

    prune_old_releases(lock, &stack.name, keep, state.active)?;
    Ok(record)
}

fn prune_old_releases(
    lock: &StacksLock,
    stack: &str,
    keep: usize,
    active: Option<u64>,
) -> Result<()> {
    let mut numbers = release_numbers(lock, stack)?;
    numbers.sort_unstable();
    if numbers.len() <= keep {
        return Ok(());
    }
    let drop_count = numbers.len() - keep;
    for num in numbers.into_iter().take(drop_count) {
        if Some(num) == active {
            continue;
        }
        let path = release_path(lock, stack, num);
        if let Err(err) = fs::remove_file(&path)
            && err.kind() != ErrorKind::NotFound
        {
            return Err(err).with_context(|| format!("pruning release {}", path.display()));
        }
    }
    Ok(())
}

fn release_numbers(lock: &StacksLock, stack: &str) -> Result<Vec<u64>> {
    let rdir = dir(lock, stack);
    let entries = match fs::read_dir(&rdir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("listing {}", rdir.display())),
    };
    let mut nums = Vec::new();
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(stem) = name.strip_suffix(".json")
            && let Ok(num) = stem.parse::<u64>()
        {
            nums.push(num);
        }
    }
    nums.sort_unstable();
    Ok(nums)
}

/// Returns the active release number for `stack`, if its retained file exists.
pub fn active_release(lock: &StacksLock, stack: &str) -> Result<Option<u64>> {
    let state = load_state(lock, stack)?;
    Ok(state
        .active
        .filter(|num| release_path(lock, stack, *num).is_file()))
}

/// Lists all retained releases for `stack`, ordered from oldest to newest.
// [spec:ars:req:stack.release.history]
pub fn list_releases(lock: &StacksLock, stack: &str) -> Result<Vec<StackRelease>> {
    let mut out = Vec::new();
    for num in release_numbers(lock, stack)? {
        out.push(load_release(lock, stack, num)?);
    }
    Ok(out)
}

/// Loads one retained release record for `stack`.
// [spec:ars:def:stack.release]
pub fn load_release(lock: &StacksLock, stack: &str, release: u64) -> Result<StackRelease> {
    let path = release_path(lock, stack, release);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            bail!("stack {stack} has no retained release {release}");
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let record: StackRelease =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    ensure!(
        record.release == release && record.stack.name == stack,
        "{} holds release {} of {:?}, expected {release} of {stack:?}",
        path.display(),
        record.release,
        record.stack.name
    );
    Ok(record)
}

/// Returns every pinned image reference kept across all retained releases of all
/// stacks so `prune_store` does not evict images needed for rollback.
pub fn retained_release_images(lock: &StacksLock) -> Result<Vec<String>> {
    let mut images = BTreeSet::new();
    let entries = match fs::read_dir(lock.dir()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("listing {}", lock.dir().display())),
    };
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if !dir(lock, &name).is_dir() {
            continue;
        }
        for rel in list_releases(lock, &name)? {
            for image in rel.image_digests.values() {
                images.insert(image.clone());
            }
        }
    }
    Ok(images.into_iter().collect())
}

/// Renders a canonical, secret-free textual representation of a release for
/// diffing. Host `env_files` appear only as path references, never contents.
fn render_release_text(rel: &StackRelease) -> Result<String> {
    toml::to_string_pretty(&rel.stack).context("serializing stack release for diff")
}

/// Computes a unified diff between two retained releases of `stack`.
// [spec:ars:req:stack.release.history]
pub fn diff_releases(lock: &StacksLock, stack: &str, from: u64, to: u64) -> Result<String> {
    let a = load_release(lock, stack, from)?;
    let b = load_release(lock, stack, to)?;
    let left_text = render_release_text(&a)?;
    let right_text = render_release_text(&b)?;
    let left: Vec<&str> = left_text.lines().collect();
    let right: Vec<&str> = right_text.lines().collect();
    Ok(unified_diff(
        &format!("release-{from}"),
        &format!("release-{to}"),
        &left,
        &right,
    ))
}

fn unified_diff(from_label: &str, to_label: &str, a: &[&str], b: &[&str]) -> String {
    let (n, m) = (a.len(), b.len());
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut ops = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            ops.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(('-', a[i]));
            i += 1;
        } else {
            ops.push(('+', b[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(('-', a[i]));
        i += 1;
    }
    while j < m {
        ops.push(('+', b[j]));
        j += 1;
    }
    if ops.iter().all(|(kind, _)| *kind == ' ') {
        return String::new();
    }
    let mut out = format!("--- {from_label}\n+++ {to_label}\n@@ -1,{n} +1,{m} @@\n");
    for (kind, line) in ops {
        out.push(kind);
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Resolves the target release for rollback (explicit `target` or the most
/// recent retained release before `active`) and validates it against current
/// host grants and image availability via `check_image`.
// [spec:ars:req:stack.release.rollback]
pub fn prepare_rollback(
    config: &Config,
    lock: &StacksLock,
    stack: &str,
    target: Option<u64>,
    mut check_image: impl FnMut(&str) -> Result<()>,
) -> Result<StackRelease> {
    let target_num = match target {
        Some(n) => n,
        None => {
            let active = active_release(lock, stack)?;
            let nums = release_numbers(lock, stack)?;
            let prev = match active {
                Some(cur) => nums.into_iter().rfind(|n| *n < cur),
                None => nums.into_iter().next_back(),
            };
            prev.with_context(|| {
                format!("stack {stack} has no earlier retained release to roll back to")
            })?
        }
    };
    let release = load_release(lock, stack, target_num)?;
    check_grant(&release.stack, config.stacks()?).with_context(|| {
        format!("rollback to release {target_num} violates current host grants")
    })?;
    check_network_grant(&release.stack, config).with_context(|| {
        format!("rollback to release {target_num} violates current network grants")
    })?;
    let registered = super::registration::load_all(lock)?;
    check_member_names(&release.stack, &registered)?;
    for (unit_name, _, unit) in release.stack.units() {
        check_image(&unit.image).with_context(|| {
            format!(
                "rollback to release {target_num} refused: unit {unit_name} image {} is unavailable",
                unit.image
            )
        })?;
    }
    Ok(release)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::stack::testing::{DIGEST, temp_dir};

    fn sample_config(
        state_dir: &Path,
        secret_dir: &Path,
        max_vcpus: u32,
        history: usize,
    ) -> Config {
        let text = format!(
            r#"
state_dir = "{state}"
[stacks]
kernel = "ghcr.io/example/kernel@{DIGEST}"
release_history = {history}
[stacks.grants.app]
vcpus = {max_vcpus}
memory = "4G"
paths = ["{secrets}"]
"#,
            state = state_dir.display(),
            secrets = secret_dir.display(),
        );
        Config::parse(&text, Path::new("c.toml"), 8).unwrap()
    }

    fn sample_stack(secret_file: &Path, image_hex: &str, vcpus: u32, overlap: bool) -> Stack {
        let deploy = if overlap {
            "\ndeploy = \"overlap\""
        } else {
            ""
        };
        let ready = if overlap {
            "\n[services.web.ready]\ntcp = 8080"
        } else {
            ""
        };
        let text = format!(
            r#"
name = "app"
[services.web]
image = "ghcr.io/example/web@sha256:{image_hex}"
vcpus = {vcpus}
memory = "512M"{deploy}
[services.web.env_files]
API_SECRET = "{secret}"{ready}
"#,
            secret = secret_file.display(),
        );
        Stack::parse(&text, Path::new("/srv/app/stack.toml")).unwrap()
    }

    // [spec:ars:def:stack.release/test]
    // [spec:ars:req:stack.release.history/test]
    // [spec:ars:req:stack.release.rollback/test]
    #[test]
    fn releases_persist_retain_diff_and_validate_rollback() -> Result<(), String> {
        struct Facts {
            retained_numbers: Vec<u64>,
            active_num: Option<u64>,
            diff_text: String,
            secret_leaked: bool,
            rollback_ok_release: u64,
            rollback_overlap_preserved: bool,
            grant_tightened_refused: bool,
            missing_image_refused: bool,
        }
        fn produce() -> Facts {
            let state = temp_dir("releases");
            let secret_dir = state.join("secrets");
            fs::create_dir_all(&secret_dir).unwrap();
            let secret_file = secret_dir.join("secret.env");
            let secret_val = "SUPER-SECRET-TOKEN-VALUE";
            fs::write(&secret_file, secret_val).unwrap();

            let cfg = sample_config(&state, &secret_dir, 4, 3);
            let lock = StacksLock::acquire(&state).unwrap();

            // Record 5 releases with history_limit = 3; releases 1 and 2 prune.
            for idx in 1..=5u8 {
                let hex = format!("{idx:02x}").repeat(32);
                let vcpus = if idx == 4 { 4 } else { 2 };
                let overlap = idx == 4;
                let stack = sample_stack(&secret_file, &hex, vcpus, overlap);
                let rec =
                    record_release(&lock, &stack, cfg.stacks().unwrap().release_history).unwrap();
                assert_eq!(rec.release, u64::from(idx));
            }

            let listed = list_releases(&lock, "app").unwrap();
            let retained_numbers = listed.iter().map(|r| r.release).collect();
            let active_num = active_release(&lock, "app").unwrap();
            let diff_text = diff_releases(&lock, "app", 4, 5).unwrap();
            let raw_rel5 = fs::read_to_string(release_path(&lock, "app", 5)).unwrap();
            let secret_leaked = diff_text.contains(secret_val) || raw_rel5.contains(secret_val);

            // Default rollback selects release 4 (previous before active 5).
            let chosen = prepare_rollback(&cfg, &lock, "app", None, |_| Ok(())).unwrap();
            let rollback_ok_release = chosen.release;
            let rollback_overlap_preserved = chosen.deploy == DeployMode::Overlap;

            // Tightening vcpus grant to 2 refuses rollback to release 4 (which needs 4 vCPUs).
            let tighter = sample_config(&state, &secret_dir, 2, 3);
            let grant_tightened_refused =
                prepare_rollback(&tighter, &lock, "app", Some(4), |_| Ok(())).is_err();

            // Missing image digest refuses rollback cleanly.
            let missing_image_refused = prepare_rollback(&cfg, &lock, "app", Some(4), |_| {
                bail!("digest not in store")
            })
            .is_err();

            drop(lock);
            let _ = fs::remove_dir_all(&state);
            Facts {
                retained_numbers,
                active_num,
                diff_text,
                secret_leaked,
                rollback_ok_release,
                rollback_overlap_preserved,
                grant_tightened_refused,
                missing_image_refused,
            }
        }
        fn check(
            Facts {
                retained_numbers,
                active_num,
                diff_text,
                secret_leaked,
                rollback_ok_release,
                rollback_overlap_preserved,
                grant_tightened_refused,
                missing_image_refused,
            }: Facts,
        ) -> Result<(), String> {
            if retained_numbers != vec![3, 4, 5] {
                return Err(format!(
                    "expected retained [3,4,5], got {retained_numbers:?}"
                ));
            }
            if active_num != Some(5) {
                return Err(format!("expected active 5, got {active_num:?}"));
            }
            if !diff_text.contains("--- release-4")
                || !diff_text.contains("+++ release-5")
                || !diff_text.contains("deploy = \"overlap\"")
            {
                return Err(format!("unexpected diff:\n{diff_text}"));
            }
            if secret_leaked {
                return Err("plaintext secret leaked into release or diff".into());
            }
            if rollback_ok_release != 4 || !rollback_overlap_preserved {
                return Err(format!(
                    "expected rollback to release 4 with overlap, got {rollback_ok_release} / {rollback_overlap_preserved}"
                ));
            }
            if !grant_tightened_refused {
                return Err("expected tightened grant to refuse rollback".into());
            }
            if !missing_image_refused {
                return Err("expected unavailable image digest to refuse rollback".into());
            }
            Ok(())
        }
        check(produce())
    }
}
