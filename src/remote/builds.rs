//! Remote recipe build runner, history registry, and NDJSON event streaming.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use arsonist_base::time::utc_now;
use arsonist_build::image::{
    BuildProgressEvent, BuildRequest as EngineBuildRequest, run_build_observed,
};
use arsonist_build::lock::UpdateMode;
use arsonist_build::model::BuildPlatform;
use arsonist_build::validate::load_recipe;
use arsonist_client::remote::{
    BuildDetail, BuildEvent, BuildRequest as RemoteBuildRequest, BuildState, BuildStepStatus,
    BuildSummary, validate_segment,
};

use crate::build::host::ConfiguredHost;
use crate::config::Config;
use crate::registry::Credentials;
use crate::sandbox::daemon::admission::{Admission, Permit};
use crate::sandbox::daemon::routes::write_error;

const MAX_RETAINED_BUILDS: usize = 64;
const NDJSON_HEAD: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n";

struct BuildRecord {
    detail: BuildDetail,
    events: Vec<BuildEvent>,
}

impl BuildRecord {
    fn is_terminal(&self) -> bool {
        matches!(
            self.detail.summary.state,
            BuildState::Succeeded | BuildState::Failed | BuildState::Cancelled
        )
    }
}

#[derive(Default)]
struct BuildStore {
    order: VecDeque<String>,
    entries: BTreeMap<String, BuildRecord>,
}

/// Manages active and recent remote recipe builds and notifies NDJSON event
/// subscribers as steps progress.
// [spec:ars:req:remote.builds]
pub struct BuildRegistry {
    store: Mutex<BuildStore>,
    notify: Condvar,
    next_seq: AtomicU64,
}

impl Default for BuildRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl BuildRegistry {
    pub fn new() -> Self {
        Self {
            store: Mutex::new(BuildStore::default()),
            notify: Condvar::new(),
            next_seq: AtomicU64::new(1),
        }
    }

    fn next_id(&self) -> String {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        format!("bld-{millis}-{seq}")
    }

    fn load_credentials(config: &Config) -> Credentials {
        if config.images.auth_file.exists() {
            return Credentials::load(&config.images.auth_file).unwrap_or_default();
        }
        Credentials::default()
    }

    /// Validates `request`, records a new build job, spawns its execution
    /// thread, and returns its initial [`BuildSummary`].
    // [spec:ars:req:remote.builds]
    pub fn start(
        self: &Arc<Self>,
        config: Arc<Config>,
        request: RemoteBuildRequest,
    ) -> Result<BuildSummary> {
        ensure!(
            !request.recipe_styx.trim().is_empty(),
            "recipe_styx must not be empty"
        );
        let platforms = match &request.platform {
            Some(raw) => vec![
                raw.parse::<BuildPlatform>()
                    .map_err(|msg| anyhow::anyhow!(msg))?,
            ],
            None => Vec::new(),
        };

        let id = self.next_id();
        let build_dir = config.state_dir.join("remote").join("builds").join(&id);
        fs::create_dir_all(&build_dir)
            .with_context(|| format!("creating {}", build_dir.display()))?;
        let recipe_path = build_dir.join("image.styx");
        fs::write(&recipe_path, request.recipe_styx.as_bytes())
            .with_context(|| format!("writing {}", recipe_path.display()))?;

        let report = load_recipe(&recipe_path).map_err(|diags| {
            let _ = fs::remove_dir_all(&build_dir);
            let msg = diags
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            anyhow::anyhow!("invalid recipe: {msg}")
        })?;
        let recipe = report.recipe;
        let image_name = match &request.image {
            Some(name) => {
                if !recipe.images.contains_key(name) {
                    let _ = fs::remove_dir_all(&build_dir);
                    anyhow::bail!("unknown image `{name}` in recipe");
                }
                name.clone()
            }
            None => recipe.images.keys().next().cloned().ok_or_else(|| {
                let _ = fs::remove_dir_all(&build_dir);
                anyhow::anyhow!("recipe defines no images")
            })?,
        };

        let summary = BuildSummary {
            id: id.clone(),
            image: image_name.clone(),
            state: BuildState::Queued,
            started_at: utc_now(),
            finished_at: None,
            digest: None,
        };
        let detail = BuildDetail {
            summary: summary.clone(),
            steps: Vec::new(),
            lock_styx: None,
        };

        {
            let mut store = self.store.lock().unwrap();
            store.order.push_front(id.clone());
            store.entries.insert(
                id.clone(),
                BuildRecord {
                    detail,
                    events: Vec::new(),
                },
            );
            while store.order.len() > MAX_RETAINED_BUILDS {
                if let Some(oldest) = store.order.back().cloned() {
                    let terminal = store
                        .entries
                        .get(&oldest)
                        .is_some_and(BuildRecord::is_terminal);
                    if terminal {
                        store.order.pop_back();
                        store.entries.remove(&oldest);
                    } else {
                        break;
                    }
                }
            }
        }
        self.notify.notify_all();

        let local_store_dir = config.state_dir.join("remote").join("build-store");
        let engine_req = EngineBuildRequest {
            recipe_path,
            images: request.image.into_iter().collect(),
            platforms,
            args: request.args.into_iter().collect(),
            secrets: BTreeMap::new(),
            tags: Vec::new(),
            locked: false,
            update: UpdateMode::None,
            rebuilds: Vec::new(),
            plan_only: false,
            jobs: None,
            in_place: false,
            push: request.push,
            load: request.load,
            oci_out: None,
            files_out: None,
            local_store_dir: Some(local_store_dir),
        };

        let registry = Arc::clone(self);
        let run_id = id.clone();
        thread::Builder::new()
            .name(format!("arsonist-build-{run_id}"))
            .spawn(move || {
                registry.execute_job(&run_id, &image_name, config, engine_req, build_dir);
            })
            .context("spawning remote build worker")?;

        Ok(summary)
    }

    fn execute_job(
        &self,
        id: &str,
        image_name: &str,
        config: Arc<Config>,
        engine_req: EngineBuildRequest,
        _build_dir: PathBuf,
    ) {
        self.set_state(id, BuildState::Running);
        let creds = Self::load_credentials(&config);
        let on_event = |ev: BuildProgressEvent| self.record_progress(id, ev);
        let host = ConfiguredHost(Some(&config));
        match run_build_observed(&engine_req, &host, creds, None, Some(&on_event)) {
            Ok(outcome) => {
                let digest = outcome
                    .image_digests
                    .get(image_name)
                    .or_else(|| outcome.image_digests.values().next())
                    .cloned()
                    .unwrap_or_default();
                let mut store = self.store.lock().unwrap();
                if let Some(rec) = store.entries.get_mut(id) {
                    rec.detail.summary.state = BuildState::Succeeded;
                    rec.detail.summary.finished_at = Some(utc_now());
                    rec.detail.summary.digest = (!digest.is_empty()).then(|| digest.clone());
                    rec.detail.lock_styx = outcome.lock_styx.clone();
                    rec.events.push(BuildEvent::Completed {
                        digest,
                        lock_styx: outcome.lock_styx,
                    });
                }
                self.notify.notify_all();
            }
            Err(err) => {
                let message = format!("{err:#}");
                let mut store = self.store.lock().unwrap();
                if let Some(rec) = store.entries.get_mut(id) {
                    rec.detail.summary.state = BuildState::Failed;
                    rec.detail.summary.finished_at = Some(utc_now());
                    rec.events.push(BuildEvent::Failed { message });
                }
                self.notify.notify_all();
            }
        }
    }

    fn set_state(&self, id: &str, state: BuildState) {
        let mut store = self.store.lock().unwrap();
        if let Some(rec) = store.entries.get_mut(id) {
            rec.detail.summary.state = state;
        }
        self.notify.notify_all();
    }

    fn record_progress(&self, id: &str, progress: BuildProgressEvent) {
        let mut store = self.store.lock().unwrap();
        let Some(rec) = store.entries.get_mut(id) else {
            return;
        };
        match progress {
            BuildProgressEvent::StepStarted { step } => {
                if !rec.detail.steps.iter().any(|s| s.name == step) {
                    rec.detail.steps.push(BuildStepStatus {
                        name: step.clone(),
                        cached: false,
                        duration_ms: 0,
                        state: BuildState::Running,
                    });
                }
                rec.events.push(BuildEvent::StepStarted { step });
            }
            BuildProgressEvent::StepLog { step, line } => {
                rec.events.push(BuildEvent::StepLog { step, line });
            }
            BuildProgressEvent::StepFinished {
                step,
                cached,
                duration_ms,
                ok,
            } => {
                let state = if ok {
                    BuildState::Succeeded
                } else {
                    BuildState::Failed
                };
                if let Some(existing) = rec.detail.steps.iter_mut().find(|s| s.name == step) {
                    existing.cached = cached;
                    existing.duration_ms = duration_ms;
                    existing.state = state;
                } else {
                    rec.detail.steps.push(BuildStepStatus {
                        name: step.clone(),
                        cached,
                        duration_ms,
                        state,
                    });
                }
                rec.events.push(BuildEvent::StepFinished {
                    step,
                    cached,
                    duration_ms,
                    ok,
                });
            }
        }
        self.notify.notify_all();
    }

    /// Returns recent and active builds, newest first.
    // [spec:ars:req:remote.builds]
    pub fn list(&self) -> Vec<BuildSummary> {
        let store = self.store.lock().unwrap();
        store
            .order
            .iter()
            .filter_map(|id| store.entries.get(id).map(|r| r.detail.summary.clone()))
            .collect()
    }

    /// Returns full detail (status, per-step timings, digest, lockfile) for `id`.
    // [spec:ars:req:remote.builds]
    pub fn get(&self, id: &str) -> Option<BuildDetail> {
        if validate_segment("build id", id).is_err() {
            return None;
        }
        let store = self.store.lock().unwrap();
        store.entries.get(id).map(|r| r.detail.clone())
    }

    /// Streams NDJSON [`BuildEvent`] lines for `id` until completion, exchanging
    /// the request permit for a bounded stream permit.
    // [spec:ars:req:remote.builds]
    pub(crate) fn stream_events(
        &self,
        id: &str,
        mut writer: &mut dyn Write,
        admission: &Admission,
        admitted: &mut Permit,
    ) -> Result<()> {
        if validate_segment("build id", id).is_err() || self.get(id).is_none() {
            return write_error(&mut writer, 404, "Not Found", "unknown build");
        }
        if !admitted.exchange(&admission.streams) {
            return write_error(
                &mut writer,
                503,
                "Service Unavailable",
                "daemon is streaming as many builds as it admits",
            );
        }
        if writer.write_all(NDJSON_HEAD.as_bytes()).is_err() {
            return Ok(());
        }
        let _ = writer.flush();

        let mut cursor = 0usize;
        loop {
            let (batch, done) = {
                let mut store = self.store.lock().unwrap();
                loop {
                    let Some(rec) = store.entries.get(id) else {
                        return Ok(());
                    };
                    if cursor < rec.events.len() || rec.is_terminal() {
                        let slice = rec.events[cursor..].to_vec();
                        cursor = rec.events.len();
                        break (slice, rec.is_terminal());
                    }
                    let (guard, _) = self
                        .notify
                        .wait_timeout(store, Duration::from_secs(1))
                        .unwrap();
                    store = guard;
                }
            };
            for event in batch {
                let mut line = serde_json::to_vec(&event)?;
                line.push(b'\n');
                if writer.write_all(&line).is_err() || writer.flush().is_err() {
                    return Ok(());
                }
            }
            if done {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use indexmap::IndexMap;

    use super::*;
    use crate::sandbox::daemon::admission::Limits;

    const INLINE_RECIPE: &str = r#"
parts {
  hello @files{
    files {
      "/opt/hello.txt" @text{ content "hi-remote-build", mode "0644" }
    }
  }
}
images {
  demo {
    platforms (linux/amd64)
    base @none
    add (hello)
  }
}
"#;

    // [spec:ars:req:remote.builds/test]
    #[test]
    fn remote_builds_run_list_detail_and_stream_events() -> Result<(), String> {
        struct Facts {
            first_detail: BuildDetail,
            second_detail: BuildDetail,
            listed_ids: Vec<String>,
            events: Vec<BuildEvent>,
            bad_recipe_rejected: bool,
        }
        fn produce() -> Facts {
            let dir =
                std::env::temp_dir().join(format!("arsonist-remote-builds-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let cfg_toml = format!("state_dir = \"{}\"\n[sandbox]\n", dir.display());
            let config = Arc::new(Config::parse(&cfg_toml, Path::new("c.toml"), 4).unwrap());
            let registry = Arc::new(BuildRegistry::new());

            let bad_recipe_rejected = registry
                .start(
                    config.clone(),
                    RemoteBuildRequest {
                        recipe_styx: "not valid styx {{{".into(),
                        image: None,
                        platform: None,
                        args: IndexMap::new(),
                        push: false,
                        load: false,
                    },
                )
                .is_err();

            let make_req = || RemoteBuildRequest {
                recipe_styx: INLINE_RECIPE.into(),
                image: Some("demo".into()),
                platform: Some("linux/amd64".into()),
                args: IndexMap::new(),
                push: false,
                load: false,
            };

            let first = registry.start(config.clone(), make_req()).unwrap();
            let admission = Admission::new(Limits {
                requests: 4,
                streams: 4,
                request_timeout: Duration::from_secs(5),
            });
            let mut permit = admission.requests.try_acquire().unwrap();
            let mut stream_buf = Vec::new();
            registry
                .stream_events(&first.id, &mut stream_buf, &admission, &mut permit)
                .unwrap();

            let body = String::from_utf8(stream_buf).unwrap();
            let (_, ndjson) = body.split_once("\r\n\r\n").unwrap();
            let events: Vec<BuildEvent> = ndjson
                .lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let first_detail = registry.get(&first.id).unwrap();

            // Second build reuses the cached part from the local store.
            let second = registry.start(config, make_req()).unwrap();
            let mut permit2 = admission.requests.try_acquire().unwrap();
            let mut stream_buf2 = Vec::new();
            registry
                .stream_events(&second.id, &mut stream_buf2, &admission, &mut permit2)
                .unwrap();
            let second_detail = registry.get(&second.id).unwrap();

            let listed_ids = registry.list().into_iter().map(|b| b.id).collect();
            let _ = fs::remove_dir_all(&dir);
            Facts {
                first_detail,
                second_detail,
                listed_ids,
                events,
                bad_recipe_rejected,
            }
        }
        fn check(
            Facts {
                first_detail,
                second_detail,
                listed_ids,
                events,
                bad_recipe_rejected,
            }: Facts,
        ) -> Result<(), String> {
            if !bad_recipe_rejected {
                return Err("expected invalid recipe to be rejected".into());
            }
            if first_detail.summary.state != BuildState::Succeeded
                || first_detail
                    .summary
                    .digest
                    .as_deref()
                    .is_none_or(|d| !d.starts_with("sha256:"))
                || first_detail.lock_styx.is_none()
                || first_detail.steps.len() != 1
                || first_detail.steps[0].cached
            {
                return Err(format!("unexpected first build detail: {first_detail:?}"));
            }
            if second_detail.summary.state != BuildState::Succeeded
                || second_detail.steps.len() != 1
                || !second_detail.steps[0].cached
            {
                return Err(format!("expected cached second build: {second_detail:?}"));
            }
            if listed_ids.len() != 2 || listed_ids[0] != second_detail.summary.id {
                return Err(format!("unexpected build list order: {listed_ids:?}"));
            }
            let saw_started = events
                .iter()
                .any(|e| matches!(e, BuildEvent::StepStarted { .. }));
            let saw_finished = events
                .iter()
                .any(|e| matches!(e, BuildEvent::StepFinished { ok: true, .. }));
            let saw_completed = events
                .iter()
                .any(|e| matches!(e, BuildEvent::Completed { digest, .. } if digest.starts_with("sha256:")));
            if !(saw_started && saw_finished && saw_completed) {
                return Err(format!("missing expected build events: {events:?}"));
            }
            Ok(())
        }
        check(produce())
    }
}
